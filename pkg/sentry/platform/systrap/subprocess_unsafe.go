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

//go:build go1.18
// +build go1.18

// //go:linkname directives type-checked by checklinkname. Any other
// non-linkname assumptions outside the Go 1 compatibility guarantee should
// have an accompanied vet check or version guard build tag.

package systrap

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostsyscall"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform/systrap/sysmsg"
)

//go:linkname beforeFork syscall.runtime_BeforeFork
func beforeFork()

//go:linkname afterFork syscall.runtime_AfterFork
func afterFork()

//go:linkname afterForkInChild syscall.runtime_AfterForkInChild
func afterForkInChild()

// cputicks is implemented in assembly.
func cputicks() int64

// spinloop is implemented in assembly.
func spinloop()

// getThreadContextFromID returns a ThreadContext struct that corresponds to the
// given ID.
//
// Precondition: cid must be a valid thread context ID that has a mapping for it
// that exists in s.contexts.
func (s *subprocess) getThreadContextFromID(cid uint64) *sysmsg.ThreadContext {
	tcSlot := s.threadContextRegion + uintptr(cid)*sysmsg.AllocatedSizeofThreadContextStruct
	return (*sysmsg.ThreadContext)(unsafe.Pointer(tcSlot))
}

func mmapContextQueueForSentry(memoryFile *pgalloc.MemoryFile, opts pgalloc.AllocOpts) (memmap.FileRange, *contextQueue) {
	fr, err := memoryFile.Allocate(uint64(stubContextQueueRegionLen), opts)
	if err != nil {
		panic("failed to allocate a new subprocess context memory region")
	}
	addr, errno := hostsyscall.RawSyscall6(
		unix.SYS_MMAP,
		0,
		uintptr(fr.Length()),
		unix.PROT_WRITE|unix.PROT_READ,
		unix.MAP_SHARED|unix.MAP_FILE,
		uintptr(memoryFile.FD()), uintptr(fr.Start))
	if errno != 0 {
		panic(fmt.Sprintf("mmap failed for subprocess context memory region: %v", errno))
	}

	return fr, (*contextQueue)(unsafe.Pointer(addr))
}

func saveFPState(ctx *sharedContext, ac *arch.Context64) {
	fpState := ac.FloatingPointData().BytePointer()
	dst := unsafe.Slice(fpState, archState.FpLen())
	src := ctx.shared.FPState[:]
	copy(dst, src)
}

// restoreFPStateDecoupledContext writes FPState from c to the thread context
// shared memory region if there is any need to do so.
func restoreFPState(ctx *sharedContext, c *platformContext, ac *arch.Context64) {
	if !c.needRestoreFPState {
		return
	}
	c.needRestoreFPState = false
	ctx.setFPStateChanged()

	fpState := ac.FloatingPointData().BytePointer()
	src := unsafe.Slice(fpState, archState.FpLen())
	dst := ctx.shared.FPState[:]
	copy(dst, src)
}

// waitForStop blocks until the thread stops and consumes the stop event,
// returning the signal that stopped it.
//
// Exit status must remain wait-owned so teardown can safely signal and reap
// the original child.
func (t *thread) waitForStop() (unix.Signal, error) {
	for {
		siginfo := linux.SignalInfo{}
		_, _, errno := unix.Syscall6(
			unix.SYS_WAITID,
			unix.P_PID,
			uintptr(int(t.tid)),
			uintptr(unsafe.Pointer(&siginfo)),
			uintptr(unix.WALL|unix.WSTOPPED|unix.WEXITED|unix.WNOWAIT),
			0, 0)
		if errno == unix.EINTR || errno == unix.EAGAIN {
			continue
		}
		if errno != 0 {
			return 0, fmt.Errorf("waitid for thread %d: %w", t.tid, errno)
		}
		if siginfo.Code != linux.CLD_TRAPPED && siginfo.Code != linux.CLD_STOPPED {
			return 0, fmt.Errorf("thread %d died before stopping: %w", t.tid, errDeadSubprocess)
		}

		// Consume only the stop event; never consume a terminal exit
		// status here.
		siginfo = linux.SignalInfo{}
		_, _, errno = unix.Syscall6(
			unix.SYS_WAITID,
			unix.P_PID,
			uintptr(int(t.tid)),
			uintptr(unsafe.Pointer(&siginfo)),
			uintptr(unix.WALL|unix.WSTOPPED|unix.WNOHANG),
			0, 0)
		if errno == unix.EINTR || errno == unix.EAGAIN {
			continue
		}
		if errno != 0 {
			return 0, fmt.Errorf("waitid (consume stop) for thread %d: %w", t.tid, errno)
		}
		if siginfo.PID() == 0 {
			// The stop raced with exit; repeat to observe the
			// terminal event without consuming it.
			continue
		}
		if siginfo.Status() != 0 {
			sig := unix.Signal(siginfo.Status())
			t.ptraceExitStopped = sig == unix.SIGTRAP|unix.PTRACE_EVENT_EXIT<<8
			return sig, nil
		}
	}
}

// alive returns true if the subprocess is alive.
func (s *subprocess) alive() bool {
	if s.dead.Load() {
		return false
	}

	// Probe the stable process handle without consuming exit or ptrace status.
	siginfo := linux.SignalInfo{}
	_, _, errno := unix.Syscall6(
		unix.SYS_WAITID,
		unix.P_PIDFD,
		uintptr(s.syscallThread.thread.pidfd-1),
		uintptr(unsafe.Pointer(&siginfo)),
		uintptr(unix.WEXITED|unix.WNOHANG|unix.WNOWAIT),
		0, 0)
	if errno == 0 && (siginfo.PID() == 0 || (siginfo.Code != linux.CLD_EXITED && siginfo.Code != linux.CLD_KILLED && siginfo.Code != linux.CLD_DUMPED)) {
		return true
	}

	// Final teardown owns the terminal reap; do not reap here.
	s.dead.Store(true)
	return false
}

// wakeAllContexts transitions all active context slots in ContextStateNone to
// ContextStateUnexpectedDeath and wakes their futex.
func (s *subprocess) wakeAllContexts() {
	if s.threadContextRegion == 0 {
		return
	}
	for i := uint64(0); i < maxGuestContexts; i++ {
		tc := s.getThreadContextFromID(i)
		if tc.State.CompareAndSwap(sysmsg.ContextStateNone, sysmsg.ContextStateUnexpectedDeath) {
			futexWakeUint32((*uint32)(unsafe.Pointer(&tc.State)))
		}
	}
}
