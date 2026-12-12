// Copyright 2018 The gVisor Authors.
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

//go:build linux
// +build linux

package systrap

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/bpf"
	"gvisor.dev/gvisor/pkg/hostsyscall"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/platform/systrap/stubfilter"
)

// createStub creates a fresh stub processes.
//
// Precondition: the runtime OS thread must be locked.
func createStub() (*thread, error) {
	t, err := attachedThread(unix.CLONE_FILES | uintptr(unix.SIGCHLD))
	if err != nil {
		return nil, err
	}
	// On ARM, disable pointer authentication. This will be inherited by future
	// stub processes.
	//
	// TODO(gvisor.dev/issue/13542): Preserve PAC keys across checkpoint/restore.
	if err := t.disablePointerAuth(); err != nil {
		t.destroyTraced()
		return nil, err
	}
	return t, nil
}

// attachedThread returns a new attached thread.
//
// Precondition: the runtime OS thread must be locked.
func attachedThread(flags uintptr) (*thread, error) {
	vars := stubfilter.StubProcessVars(stubLayout())
	return forkStub(flags, renderStubFilter(stubfilter.StubProcessName, vars))
}

// In the child, this function must not acquire any locks, because they might
// have been locked at the time of the fork. This means no rescheduling, no
// malloc calls, and no new stack segments.  For the same reason compiler does
// not race instrument it.
//
//go:norace
func forkStub(flags uintptr, instrs []bpf.Instruction) (*thread, error) {
	// Declare all variables up front in order to ensure that there's no
	// need for allocations between beforeFork & afterFork.
	var (
		pid             uintptr
		ppid            uintptr
		errno           unix.Errno
		disableDumpable bool
	)
	var pidfd int32

	// Remember the current ppid for the pdeathsig race.
	ppid, _ = hostsyscall.RawSyscall(unix.SYS_GETPID, 0, 0, 0)

	// Only mark non-dumpable when we have CAP_SYS_PTRACE, otherwise
	// Linux will reject PTRACE_ATTACH (e.g. in unit tests).
	disableDumpable = hasCapSysPtrace()

	// Among other things, beforeFork masks all signals.
	beforeFork()

	// Do the clone.
	pid, errno = cloneStubWithPidfd(flags, &pidfd)
	if errno != 0 {
		afterFork()
		return nil, errno
	}

	// Is this the parent?
	if pid != 0 {
		// Among other things, restore signal mask.
		afterFork()

		// Initialize the first thread.
		t := &thread{
			tgid:  int32(pid),
			tid:   int32(pid),
			pgid:  int32(pid),
			pidfd: int(pidfd) + 1,
		}
		if sig, err := t.waitStopped(); err != nil {
			t.retireUnattachedStub()
			return nil, fmt.Errorf("wait failed: %w", err)
		} else if sig != unix.SIGSTOP {
			t.retireUnattachedStub()
			return nil, fmt.Errorf("wait failed: expected SIGSTOP, got %v", sig)
		}
		if err := t.attach(); err != nil {
			t.retireUnattachedStub()
			return nil, err
		}
		t.grabInitRegs()
		_, err := t.syscallIgnoreInterrupt(&t.initRegs, unix.SYS_MUNMAP,
			arch.SyscallArgument{Value: stubROMapEnd},
			arch.SyscallArgument{Value: maximumUserAddress - stubROMapEnd})
		if err != nil {
			t.destroyTraced()
			return nil, err
		}

		return t, nil
	}

	// Move the stub to a new session (and thus a new process group). This
	// prevents the stub from getting PTY job control signals intended only
	// for the sentry process. We must call this before restoring signal
	// mask.
	if errno := hostsyscall.RawSyscallErrno(unix.SYS_SETSID, 0, 0, 0); errno != 0 {
		hostsyscall.RawSyscall(unix.SYS_EXIT, uintptr(errno), 0, 0)
	}

	// afterForkInChild resets all signals to their default dispositions
	// and restores the signal mask to its pre-fork state.
	afterForkInChild()

	if errno := sysmsgSigactions(stubSysmsgStart); errno != 0 {
		hostsyscall.RawSyscall(unix.SYS_EXIT, uintptr(errno), 0, 0)
	}

	// Explicitly unmask all signals to ensure that the tracer can see
	// them.
	if errno := unmaskAllSignals(); errno != 0 {
		hostsyscall.RawSyscall(unix.SYS_EXIT, uintptr(errno), 0, 0)
	}

	// Enable CPUID faulting and drop caps before applying seccomp filters.
	enableCpuidFault()
	if errno := dropAllCapsInChild(); errno != 0 {
		hostsyscall.RawSyscall(unix.SYS_EXIT, uintptr(errno), 0, 0)
	}
	if disableDumpable {
		if errno := disableDumpableInChild(); errno != 0 {
			hostsyscall.RawSyscall(unix.SYS_EXIT, uintptr(errno), 0, 0)
		}
	}

	// Set an aggressive BPF filter for the stub and all its children. See
	// stubfilter.StubProcess.
	if errno := seccomp.SetFilterInChild(instrs); errno != 0 {
		hostsyscall.RawSyscall(unix.SYS_EXIT, uintptr(errno), 0, 0)
	}

	// Call the stub; should not return.
	stubCall(stubInitProcess, ppid)
	panic("unreachable")
}

func (t *thread) retireUnattachedStub() {
	// The startup goroutine owns the backing file until this child
	// exits, even if its caller has already timed out.
	t.killPinned()
	t.awaitPinnedExit()
	t.closePidfd()
}

func (t *thread) prepareForkedChild() error {
	sig, err := t.waitForStop()
	if err != nil {
		if !errors.Is(err, unix.ECHILD) {
			t.destroyTraced()
		}
		return err
	}
	if sig != unix.SIGSTOP {
		t.destroyTraced()
		return fmt.Errorf("first stop of the new process: expected SIGSTOP, got %v", sig)
	}
	if err := t.pin(); err != nil {
		t.destroyTraced()
		return err
	}
	if err := t.detachSignal(0); err != nil {
		t.destroyTraced()
		return err
	}
	return nil
}

// errNoForkEvent is returned when the kernel reports no new process for the
// clone of a stub process.
var errNoForkEvent = errors.New("the kernel reported no new process")

// createStub creates a stub processes as a child of an existing subprocesses.
//
// Precondition: the runtime OS thread must be locked.
//
// Postcondition: the returned thread is in group-stop and has no tracer.
func (t *thread) createStub() (*thread, error) {
	// There's no need to lock the runtime thread here, as this can only be
	// called from a context that is already locked.

	// Pass the expected PPID to the child via R15.
	regs := t.initRegs
	initChildProcessPPID(&regs, t.tgid)

	// Call fork in a subprocess.
	//
	// The new child must set up PDEATHSIG to ensure it dies if this
	// process dies. The child does this itself: it runs untraced
	// after the tracer detaches it, sets up PDEATHSIG, and stops itself with SIGSTOP.
	cloneRegs := createSyscallRegs(&regs, unix.SYS_CLONE,
		arch.SyscallArgument{Value: uintptr(unix.CLONE_FILES | unix.CLONE_PARENT | uintptr(unix.SIGCHLD))})
	childT, err := t.cloneSyscall(&cloneRegs)
	if err != nil {
		if childT != nil {
			childT.destroyTraced()
		}
		return nil, fmt.Errorf("creating stub process: %w", err)
	}
	if childT == nil {
		return nil, fmt.Errorf("creating stub process: %w", errNoForkEvent)
	}
	if err := childT.prepareForkedChild(); err != nil {
		return nil, fmt.Errorf("preparing forked stub: %w", err)
	}

	// Wait for the child to enter group-stop, so that attaching later
	// doesn't stop its bootstrapping.
	if _, err := childT.waitStopped(); err != nil {
		childT.destroy()
		return nil, fmt.Errorf("cannot wait for the group-stop of the new stub process: %w", err)
	}

	return childT, nil
}

func (s *subprocess) createStub() (*thread, error) {
	cancel := make(chan struct{})
	defer close(cancel)
	req := requestStub{done: make(chan *thread), cancel: cancel}
	timer := time.NewTimer(stubExitTimeout)
	defer timer.Stop()
	select {
	case s.requests <- req:
	case <-timer.C:
		return nil, fmt.Errorf("waiting to request a stub from the source: %w", errDeadSubprocess)
	}

	var childT *thread
	select {
	case childT = <-req.done:
	case <-timer.C:
		return nil, fmt.Errorf("waiting for the source to create its stub: %w", errDeadSubprocess)
	}
	if childT == nil {
		return nil, fmt.Errorf("createStub: failed to get clone")
	}
	if err := childT.attach(); err != nil {
		childT.destroy()
		return nil, err
	}
	childT.grabInitRegs()

	return childT, nil
}
