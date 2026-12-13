// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package systrap

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostsyscall"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/arch"
)

type fallbackLeaderState uint8

const (
	fallbackDetached fallbackLeaderState = iota
	fallbackAttached
	fallbackStopped
	fallbackExiting
	fallbackReaped
)

const fallbackRetirementTimeout = 5 * time.Second

func (t *syscallThread) attachFallback() error {
	if errno := hostsyscall.RawSyscallErrno(unix.SYS_PTRACE, unix.PTRACE_ATTACH, uintptr(t.thread.tid), 0); errno != 0 {
		return fmt.Errorf("unable to attach: %w", errno)
	}
	t.leaderState = fallbackAttached
	sig, err := t.waitFallbackStop()
	if err != nil {
		return err
	}
	if sig != unix.SIGSTOP {
		return fmt.Errorf("wait failed: expected SIGSTOP, got %v", sig)
	}
	if err := t.thread.init(); err != nil {
		return err
	}
	return t.unmaskAllSignalsAttached()
}

func (t *syscallThread) waitFallbackLeader(options int) (unix.WaitStatus, error) {
	for {
		var status unix.WaitStatus
		pid, err := unix.Wait4(int(t.thread.tid), &status, options, nil)
		switch err {
		case unix.EINTR:
			if options&unix.WNOHANG != 0 {
				return 0, nil
			}
			continue
		case unix.ECHILD:
			t.leaderState = fallbackReaped
			t.subproc.markDead()
			return 0, errDeadSubprocess
		case nil:
			if pid != 0 && (status.Exited() || status.Signaled()) {
				t.leaderState = fallbackReaped
				t.subproc.markDead()
				return status, errDeadSubprocess
			}
			return status, nil
		default:
			return 0, fmt.Errorf("wait for fallback tracee: %w", err)
		}
	}
}

func (t *syscallThread) waitFallbackStop() (unix.Signal, error) {
	status, err := t.waitFallbackLeader(unix.WALL | unix.WUNTRACED)
	if err != nil {
		return 0, err
	}
	return t.recordFallbackStop(status)
}

func (t *syscallThread) recordFallbackStop(status unix.WaitStatus) (unix.Signal, error) {
	if !status.Stopped() {
		return 0, fmt.Errorf("wait for fallback tracee: expected a stop, got %v", status)
	}
	t.leaderState = fallbackStopped
	sig := status.StopSignal()
	if sig != unix.SIGTRAP {
		return sig, nil
	}
	if status.TrapCause() == unix.PTRACE_EVENT_EXIT {
		t.leaderState = fallbackExiting
		return 0, errDeadSubprocess
	}
	return sig | unix.Signal(status.TrapCause()<<8), nil
}

func (t *syscallThread) continueFallback() (unix.Signal, error) {
	sig, _, err := t.resumeToFallbackStop()
	return sig, err
}

func (t *syscallThread) resumeToFallbackStop() (unix.Signal, bool, error) {
	resumed := false
	for {
		if err := t.thread.ptraceContinue(); err != nil {
			return 0, resumed, err
		}
		resumed = true
		t.leaderState = fallbackAttached
		sig, err := t.waitFallbackStop()
		if err != nil || sig != unix.SIGTRAP {
			return sig, resumed, err
		}
		var info linux.SignalInfo
		if err := t.thread.getSignalInfo(&info); err != nil {
			return 0, resumed, fmt.Errorf("cannot read syscall trap siginfo: %w", err)
		}
		if info.Code == syscallCompletionTrapCode {
			return sig, resumed, nil
		}
	}
}

// retireFallbackLeader is the sole reaper of fallback leaders. The Sentry
// owns this direct child and its PID through the terminal wait. syscallThreadMu
// excludes other leader operations until then. When attached, the caller must
// also own the tracing OS thread.
func (t *syscallThread) retireFallbackLeader(deadline time.Time) error {
	t.subproc.markDead()
	if t.leaderState == fallbackReaped {
		return nil
	}
	if t.leaderState == fallbackDetached {
		switch _, err := t.waitFallbackLeader(unix.WNOHANG); err {
		case errDeadSubprocess:
			return nil
		case nil:
		default:
			return err
		}
	}
	if t.leaderState != fallbackExiting {
		p := t.thread
		if err := unix.Tgkill(int(p.tgid), int(p.tid), unix.SIGKILL); err != nil && err != unix.ESRCH {
			return fmt.Errorf("kill syscall leader: %w", err)
		}
	}
	if err := t.waitForFallbackTraceExit(deadline, t.advanceFallbackStop); err != nil {
		return err
	}
	for t.leaderState != fallbackReaped {
		status, err := t.waitFallbackLeader(unix.WNOHANG)
		switch {
		case err == errDeadSubprocess:
			return nil
		case err != nil:
			return err
		case status != 0:
			return fmt.Errorf("wait for detached syscall leader: nonterminal status %v", status)
		case !time.Now().Before(deadline):
			return fmt.Errorf("wait for detached syscall leader: %w", unix.ETIMEDOUT)
		}
		time.Sleep(time.Millisecond)
	}
	return nil
}

func (t *syscallThread) waitForFallbackTraceExit(deadline time.Time, advanceStop func() error) error {
	for t.leaderState != fallbackDetached && t.leaderState != fallbackReaped {
		if t.leaderState == fallbackStopped || t.leaderState == fallbackExiting {
			if err := advanceStop(); err != nil {
				return err
			}
			if t.leaderState == fallbackDetached {
				return nil
			}
		}
		status, err := t.waitFallbackLeader(unix.WALL | unix.WUNTRACED | unix.WNOHANG)
		switch {
		case err == errDeadSubprocess:
			return nil
		case err != nil:
			return err
		case !time.Now().Before(deadline):
			return fmt.Errorf("wait for fallback tracee: %w", unix.ETIMEDOUT)
		case status == 0:
			time.Sleep(time.Millisecond)
		default:
			if _, err := t.recordFallbackStop(status); err != nil && err != errDeadSubprocess {
				return err
			}
		}
	}
	return nil
}

func (t *syscallThread) continueExitingTracee() error {
	err := t.thread.ptraceContinue()
	if err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	t.leaderState = fallbackAttached
	return nil
}

// SIGKILL can wake an ordinary stop, but an exit event can still stop
// the tracee. Continue it, or detach it before waiting as the parent.
func (t *syscallThread) advanceFallbackStop() error {
	err := t.continueExitingTracee()
	if err == nil {
		return nil
	}
	switch errno := hostsyscall.RawSyscallErrno(unix.SYS_PTRACE, unix.PTRACE_DETACH, uintptr(t.thread.tid), 0); errno {
	case 0:
		t.leaderState = fallbackDetached
	case unix.ESRCH:
		t.leaderState = fallbackAttached
	default:
		return errors.Join(err, fmt.Errorf("detach dying fallback tracee: %w", errno))
	}
	return nil
}

// terminateUnsafeFallback stops the Sentry when it cannot establish that every
// process that shares a stub VM is terminal. Such a process keeps the stub
// mappings of the memory file. The memory manager releases guest ranges
// without waiting for the stub, and the memory file can then give these
// ranges to other address spaces. Retiring only the address space does not
// remove these mappings.
func terminateUnsafeFallback(err error) {
	log.Warningf("Systrap cannot establish that a failed stub no longer uses its mappings: %v", err)
	os.Exit(1)
}

func (t *syscallThread) trackFallbackWorker(p *thread) error {
	p.fallbackTrace = &syscallThread{subproc: t.subproc, thread: p, leaderState: fallbackAttached}
	fd, err := unix.PidfdOpen(int(p.tid), 0)
	if err != nil {
		return fmt.Errorf("open pidfd for the ptraced sysmsg worker %d: %w", p.tid, err)
	}
	if t.fallbackWorkers == nil {
		t.fallbackWorkers = make(map[*thread]int)
	}
	t.fallbackWorkers[p] = fd
	return nil
}

func (t *syscallThread) retireFallbackWorker(p *thread, deadline time.Time) error {
	fd := t.fallbackWorkers[p]
	if err := unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0); err != nil && err != unix.ESRCH {
		return fmt.Errorf("kill sysmsg worker %d: %w", p.tid, err)
	}
	trace := p.fallbackTrace
	if err := trace.waitForFallbackTraceExit(deadline, trace.advanceFallbackStop); err != nil {
		return err
	}
	if err := waitFallbackWorkerExit(fd, deadline); err != nil {
		return fmt.Errorf("wait for sysmsg worker %d: %w", p.tid, err)
	}
	delete(t.fallbackWorkers, p)
	if err := unix.Close(fd); err != nil {
		p.Warningf("close sysmsg worker pidfd: %v", err)
	}
	return nil
}

const fallbackWorkerWaitOptions = unix.WALL | unix.WEXITED | unix.WNOHANG

// Linux 5.3 supports pidfd_open but not waitid(P_PIDFD). Probe the worker
// wait on the Sentry itself: it must return ECHILD and cannot consume a
// status that belongs to the leader's tracer.
func checkFallbackPidfdSupport() (retErr error) {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		return fmt.Errorf("fallback requires pidfd_open: %w", err)
	}
	defer func() {
		if err := unix.Close(fd); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close fallback pidfd probe: %w", err))
		}
	}()
	for {
		var info unix.Siginfo
		switch err := unix.Waitid(linux.P_PIDFD, fd, &info, fallbackWorkerWaitOptions, nil); err {
		case unix.EINTR:
			continue
		case unix.ECHILD:
			return nil
		case nil:
			return fmt.Errorf("waitid(P_PIDFD) on self unexpectedly succeeded")
		default:
			return fmt.Errorf("fallback requires waitid(P_PIDFD): %w", err)
		}
	}
}

func waitFallbackWorkerExit(fd int, deadline time.Time) error {
	poll := [...]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		remaining := unix.NsecToTimespec(int64(max(time.Until(deadline), 0)))
		n, err := unix.Ppoll(poll[:], &remaining, nil)
		if err == unix.EINTR && time.Now().Before(deadline) {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return unix.ETIMEDOUT
		}
		if poll[0].Revents&(unix.POLLIN|unix.POLLHUP) == 0 {
			return fmt.Errorf("unexpected pidfd poll events: %#x", poll[0].Revents)
		}
		// A readable pidfd can still refer to a zombie, and the Sentry may
		// adopt the worker when its leader dies.
		var info unix.Siginfo
		err = unix.Waitid(linux.P_PIDFD, fd, &info, fallbackWorkerWaitOptions, nil)
		switch {
		case err == unix.ECHILD || (err == nil && info.Signo != 0):
			return nil
		case err != nil && err != unix.EINTR:
			return err
		case !time.Now().Before(deadline):
			return unix.ETIMEDOUT
		}
	}
}

func (s *subprocess) closeWorkerInterruptAdmission() {
	s.sysmsgThreadsMu.Lock()
	s.markDead()
	s.sysmsgThreadsMu.Unlock()
}

// quiesceFallbackSubprocess requires syscallThreadMu and drains admitted worker
// interrupts before retiring the stub VM.
func (t *syscallThread) quiesceFallbackSubprocess() error {
	if t.leaderState == fallbackReaped && len(t.fallbackWorkers) == 0 {
		t.subproc.markDead()
		return nil
	}
	t.subproc.closeWorkerInterruptAdmission()
	deadline := time.Now().Add(fallbackRetirementTimeout)
	if err := t.retireFallbackLeader(deadline); err != nil {
		return err
	}
	for worker := range t.fallbackWorkers {
		if err := t.retireFallbackWorker(worker, deadline); err != nil {
			return err
		}
	}
	return nil
}

func (s *subprocess) abortSysmsgSetup(p *thread, cause error) {
	leader := s.syscallThread
	if leader.ptraceRequests {
		if _, tracked := leader.fallbackWorkers[p]; tracked {
			leader.failFallbackLeader(cause)
		}
		return
	}
	if err := leader.retireVMWithUnpublishedWorker(p); err != nil {
		terminateUnsafeFallback(errors.Join(cause, err))
	}
}

// retireVMWithUnpublishedWorker requires syscallThreadMu and the worker's
// original tracer. Retire the leader while ptrace still pins the worker's
// identity. If the Sentry adopts the worker, its terminal wait then reaps
// the worker rather than leaving a second wait for the real parent.
func (t *syscallThread) retireVMWithUnpublishedWorker(p *thread) error {
	if err := t.quiesceFallbackSubprocess(); err != nil {
		return err
	}
	return p.fallbackTrace.retireUnpublishedWorker()
}

// retireUnpublishedWorker requires the original tracer. Without a pidfd, it
// must keep the worker traced until its terminal wait.
func (t *syscallThread) retireUnpublishedWorker() error {
	p := t.thread
	switch t.leaderState {
	case fallbackReaped:
		return nil
	case fallbackDetached:
		return fmt.Errorf("unpublished sysmsg worker %d is no longer traced", p.tid)
	case fallbackExiting:
	default:
		if err := unix.Tgkill(int(p.tgid), int(p.tid), unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("kill unpublished sysmsg worker %d: %w", p.tid, err)
		}
	}
	return t.waitForFallbackTraceExit(time.Now().Add(fallbackRetirementTimeout), t.continueExitingTracee)
}

func (t *syscallThread) failFallbackLeader(cause error) error {
	if err := t.quiesceFallbackSubprocess(); err != nil {
		terminateUnsafeFallback(errors.Join(cause, err))
	}
	t.thread.Warningf("ptrace syscall leader failed: %v", cause)
	return errDeadSubprocess
}

// syscallByPtrace only trusts the return register at the stub's breakpoint.
func (t *syscallThread) syscallByPtrace(sysno uintptr, args ...arch.SyscallArgument) (uintptr, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := t.attachFallback(); err != nil {
		return 0, t.failFallbackLeader(err)
	}
	rval, err := t.thread.injectSyscallIgnoringInterrupt(&t.thread.initRegs, t.continueFallback, sysno, args...)
	if err != nil && sysno == unix.SYS_MUNMAP {
		return 0, t.failFallbackLeader(err)
	}
	switch err.(type) {
	case nil, unix.Errno:
	default:
		if !errors.Is(err, errStubSeccompRejected) {
			return 0, t.failFallbackLeader(err)
		}
	}
	if rearmErr := t.rearmLeader(); rearmErr != nil {
		return 0, t.failFallbackLeader(rearmErr)
	}
	return rval, err
}

func (t *syscallThread) rearmLeader() error {
	if err := t.detachToIdleLoop(); err != nil {
		return err
	}
	t.leaderState = fallbackDetached
	if err := t.resumeIdleLoop(); err != nil {
		return err
	}
	if t.seccompNotify.Load() >= 0 {
		return t.waitForSeccompNotify()
	}
	return nil
}

func (t *syscallThread) finishFallbackRequest() error {
	switch t.leaderState {
	case fallbackDetached, fallbackReaped:
		return nil
	case fallbackStopped:
		if err := t.rearmLeader(); err != nil {
			t.failFallbackLeader(err)
			return err
		}
		return nil
	default:
		return t.failFallbackLeader(errDeadSubprocess)
	}
}
