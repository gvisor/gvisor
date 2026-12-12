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
	"fmt"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostsyscall"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

var idleStubLimit = defaultIdleStubLimit

type requestStop struct {
	done chan struct{}
}

type failedSysmsgThread struct {
	thread     *thread
	stackRange memmap.FileRange
}

const stubExitTimeout = 10 * time.Second

func (t *thread) pin() error {
	fd, err := unix.PidfdOpen(int(t.tid), 0)
	if err != nil {
		return fmt.Errorf("pidfd_open(%d): %w", t.tid, err)
	}
	t.pidfd = fd + 1
	return nil
}

func (t *thread) signal(sig unix.Signal) error {
	return unix.PidfdSendSignal(t.pidfd-1, sig, nil, 0)
}

func (t *thread) killPinned() {
	if err := t.signal(unix.SIGKILL); err != nil && err != unix.ESRCH {
		t.Warningf("cannot signal stub through pidfd: %v", err)
	}
}

func (t *thread) closePidfd() {
	if t.pidfd != 0 {
		_ = unix.Close(t.pidfd - 1)
		t.pidfd = 0
	}
}

// waitPinned confirms exit even for workers that the Sentry cannot reap.
func (t *thread) waitPinned(deadline time.Time) bool {
	if t.pidfd == 0 {
		return false
	}
	fds := [1]unix.PollFd{{Fd: int32(t.pidfd - 1), Events: unix.POLLIN}}
	for {
		timeout := unix.NsecToTimespec(max(0, time.Until(deadline).Nanoseconds()))
		n, err := unix.Ppoll(fds[:], &timeout, nil)
		if err == unix.EINTR && time.Now().Before(deadline) {
			continue
		}
		if err != nil || n != 1 || fds[0].Revents&(unix.POLLIN|unix.POLLHUP) == 0 {
			t.Warningf("cannot confirm stub process exit: poll events=%#x, err=%v", fds[0].Revents, err)
			return false
		}
		break
	}
	for {
		var info unix.Siginfo
		err := unix.Waitid(unix.P_PIDFD, t.pidfd-1, &info, unix.WEXITED|unix.WNOHANG|unix.WALL, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil && err != unix.ECHILD {
			t.Warningf("cannot reap exited stub process through pidfd: %v", err)
		}
		return true
	}
}

// finishTrace runs on the original tracer. Retain that OS thread until the
// tracee detaches or a terminal wait proves the trace relationship is gone.
func (t *thread) finishTrace(advance func() bool) {
	nextWarning := time.Now().Add(stubExitTimeout)
	for {
		if advance() {
			return
		}
		if t.ptraceExitStopped {
			// Detach can fail at an exit stop. Only its original tracer can
			// continue it, and an exit stop cannot return to userspace.
			errno := hostsyscall.RawSyscallErrno(unix.SYS_PTRACE, unix.PTRACE_CONT, uintptr(t.tid), 0)
			switch errno {
			case 0:
				t.ptraceExitStopped = false
			case unix.ESRCH:
				// The terminal wait may already be ready.
			default:
				panic(fmt.Sprintf("cannot continue exit stop of %d: %v", t.tid, errno))
			}
		}
		var status unix.WaitStatus
		pid, err := unix.Wait4(int(t.tid), &status, unix.WALL|linux.WNOTHREAD|unix.WNOHANG, nil)
		if err == unix.ECHILD || (pid == int(t.tid) && (status.Exited() || status.Signaled())) {
			t.ptraceExitStopped = false
			return
		}
		if err != nil && err != unix.EINTR && err != unix.EAGAIN {
			panic(fmt.Sprintf("cannot collect tracee %d: %v", t.tid, err))
		}
		if pid == int(t.tid) && status.TrapCause() == unix.PTRACE_EVENT_EXIT {
			t.ptraceExitStopped = true
		}
		if !time.Now().Before(nextWarning) {
			t.Warningf("cannot release original trace of %d: retirement continues on the original tracer", t.tid)
			nextWarning = time.Now().Add(stubExitTimeout)
		}
		if pid == 0 {
			time.Sleep(time.Millisecond)
		}
	}
}

func (t *thread) releaseFailedTrace() {
	t.finishTrace(func() bool { return t.detachSignal(unix.SIGSTOP) == nil })
}

func (t *thread) terminateTraced() {
	if t.pidfd != 0 {
		t.killPinned()
	} else {
		// PTRACE_KILL checks this calling OS thread's trace ownership, and
		// the unpinned clone is at its initial delivery stop (or already
		// exiting).
		if errno := hostsyscall.RawSyscallErrno(unix.SYS_PTRACE, unix.PTRACE_KILL, uintptr(t.tid), 0); errno != 0 && errno != unix.ESRCH {
			panic(fmt.Sprintf("cannot kill unpinned tracee %d: %v", t.tid, errno))
		}
	}
	t.finishTrace(func() bool {
		errno := hostsyscall.RawSyscallErrno(unix.SYS_PTRACE, unix.PTRACE_CONT, uintptr(t.tid), 0)
		if errno == 0 {
			t.ptraceExitStopped = false
		}
		return false
	})
}

func (t *thread) destroyTraced() {
	t.terminateTraced()
	t.closePidfd()
}

func (t *thread) retireAmbiguousClone() {
	t.terminateTraced()
	t.awaitPinnedExit()
	// The group wait below cannot advance the already-consumed stops of
	// retained failed workers, so retire them on their original tracer first.
	if t.owner != nil {
		t.owner.retireFailedSysmsgWorkers()
	}

	// The source created its own session before bootstrapping. Its stubs
	// inherit that process group. __WCLONE excludes detached SIGCHLD
	// children, but not ptrace children; __WNOTHREAD selects this tracer.
	if t.pgid <= 0 {
		panic("ambiguous clone without source process group")
	}
	for {
		var status unix.WaitStatus
		pid, err := unix.Wait4(-int(t.pgid), &status, linux.WCLONE|linux.WNOTHREAD|unix.WNOHANG, nil)
		switch {
		case err == unix.ECHILD:
			return
		case err == unix.EINTR:
			continue
		case err != nil || pid == 0:
			time.Sleep(time.Millisecond)
		case status.Stopped():
			child := &thread{tgid: int32(pid), tid: int32(pid), pgid: t.pgid,
				ptraceExitStopped: status.TrapCause() == unix.PTRACE_EVENT_EXIT}
			if err := child.pin(); err != nil {
				child.Warningf("retiring ambiguous clone through original tracer: %v", err)
			}
			child.destroyTraced()
		}
	}
}

func (s *subprocess) retainFailedSysmsgWorker(t *thread, stackRange memmap.FileRange) {
	s.failedSysmsgMu.Lock()
	if !s.failedSysmsgTraceHeld {
		runtime.LockOSThread()
		s.failedSysmsgTraceHeld = true
	}
	s.failedSysmsgThreads = append(s.failedSysmsgThreads, failedSysmsgThread{thread: t, stackRange: stackRange})
	s.failedSysmsgMu.Unlock()
	s.kickSysmsgMu.Lock()
	s.numFailedSysmsgWorkers++
	s.kickSysmsgMu.Unlock()
}

// destroyIdle destroys an unpublished or unreferenced stub. It must not be
// called on the source.
// After the foreground deadline, the same worker still owns cleanup.
// The returned channel closes after all retirement cleanup completes.
func (s *subprocess) destroyIdle() <-chan struct{} {
	if s == globalPool.source {
		panic("systrap: destroyIdle called on the source stub")
	}
	s.dead.Store(true)
	done := make(chan struct{})
	go func() { // S/R-SAFE: Platform-related.
		s.destroyStub()
		close(done)
	}()
	timer := time.NewTimer(stubExitTimeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		s.syscallThread.thread.Warningf("stub cleanup is still waiting for its participants")
	}
	return done
}

func (s *subprocess) destroyStub() {
	s.dead.Store(true)
	s.aliveMu.Lock()
	s.tearingDown = true
	s.aliveMu.Unlock()

	stop := requestStop{done: make(chan struct{})}
	s.requests <- stop
	<-stop.done

	// Workers use SIGKILL as the exit signal. Never kill one while its
	// leader lives, and never rely on PDEATHSIG for an incomplete clone.
	s.sysmsgThreadsMu.RLock()
	for _, t := range s.sysmsgThreads {
		t.thread.killPinned()
	}
	for _, t := range s.sysmsgThreads {
		t.thread.awaitPinnedExit()
	}
	s.sysmsgThreadsMu.RUnlock()
	s.freeStubMappings()
}

// retireFailedSysmsgWorkers runs on the original tracer after the leader exits.
func (s *subprocess) retireFailedSysmsgWorkers() {
	s.failedSysmsgMu.Lock()
	if !s.failedSysmsgTraceHeld {
		s.failedSysmsgMu.Unlock()
		return
	}
	failed := s.failedSysmsgThreads
	s.failedSysmsgTraceHeld = false
	s.failedSysmsgMu.Unlock()
	defer runtime.UnlockOSThread()
	for _, f := range failed {
		f.thread.terminateTraced()
	}
}

// awaitPinnedExit retains the pidfd until exit is confirmed.
func (t *thread) awaitPinnedExit() {
	for !t.waitPinned(time.Now().Add(stubExitTimeout)) {
		time.Sleep(time.Second)
	}
}

// freeStubMappings is called only after every CLONE_VM participant exits.
func (s *subprocess) freeStubMappings() {
	t := s.syscallThread
	t.thread.closePidfd()
	closeSeccompNotifyFD(&t.seccompNotify)
	if t.sentryAddr != 0 {
		unmapFromSentry(t.sentryAddr, syscallThreadMessageSize)
		t.sentryAddr = 0
	}
	if t.stackRange.Length() != 0 {
		s.memoryFile.DecRef(t.stackRange)
	}

	s.sysmsgThreadsMu.Lock()
	for _, t := range s.sysmsgThreads {
		t.thread.closePidfd()
		t.unmapStackFromSentry()
		s.memoryFile.DecRef(t.stackRange)
	}
	clear(s.sysmsgThreads)
	s.sysmsgThreadsMu.Unlock()

	s.failedSysmsgMu.Lock()
	for _, f := range s.failedSysmsgThreads {
		f.thread.closePidfd()
		if f.stackRange.Length() != 0 {
			s.memoryFile.DecRef(f.stackRange)
		}
	}
	s.failedSysmsgThreads = nil
	s.failedSysmsgMu.Unlock()

	if s.contextQueue != nil {
		unmapFromSentry(uintptr(unsafe.Pointer(s.contextQueue)), uintptr(s.contextQueueRange.Length()))
		s.contextQueue = nil
		s.memoryFile.DecRef(s.contextQueueRange)
	}
	if s.threadContextRegion != 0 {
		unmapFromSentry(s.threadContextRegion, uintptr(s.threadContextRange.Length()))
		s.threadContextRegion = 0
		s.memoryFile.DecRef(s.threadContextRange)
	}
}

func unmapFromSentry(addr, length uintptr) {
	if _, _, errno := unix.Syscall(unix.SYS_MUNMAP, addr, length, 0); errno != 0 {
		panic(fmt.Sprintf("systrap: munmap(%#x, %#x) of a stub region failed: %v", addr, length, errno))
	}
}
