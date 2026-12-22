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

package time

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/bpf"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/sync"
)

//go:linkname beforeFork syscall.runtime_BeforeFork
func beforeFork()

//go:linkname afterFork syscall.runtime_AfterFork
func afterFork()

// probeClone creates the probe process with clone(flags, stack). The probe
// process sets no_new_privs, installs the seccomp filter prog, calls the
// clock_gettime function fn(CLOCK_MONOTONIC, ts) and exits with one of the
// probe* statuses. It runs only code in probeClone and fn. If fn is 0,
// probeClone uses the clock_gettime function of the host VDSO. If fn is 0 and
// the host VDSO has no clock_gettime function, probeClone returns pid 0 and
// errno 0, and does not create a process.
//
// probeClone is implemented in assembly.
//
//go:noescape
func probeClone(fn, flags, stack uintptr, prog *linux.SockFprog, ts *unix.Timespec) (pid, errno uintptr)

// Exit statuses of the probe process. The assembly gets them from go_asm.h.
const (
	probeReadsClock = iota
	probeSyscall
	probeNoNewPrivsFailed
	probeFilterFailed
	probeClockFailed
)

// probe is the memory that the probe process shares with this process. It is
// a global variable so that it does not move while the probe process uses
// it. The stack is much larger than the stack that a VDSO clock_gettime
// function uses.
var probe struct {
	mu     sync.Mutex
	stack  [16 << 10]byte
	filter [6]bpf.Instruction
	prog   linux.SockFprog
	ts     unix.Timespec
}

// hostVDSOReadsClock caches the result of probeHostVDSO for the host VDSO.
var hostVDSOReadsClock = sync.OnceValues(func() (reads, known bool) {
	reads, err := probeHostVDSO(0)
	if err != nil {
		log.Infof("Unable to determine whether the host VDSO reads the clock without system calls: %v", err)
	}
	return reads, err == nil
})

// HostVDSOReadsClock reports whether clock_gettime(CLOCK_MONOTONIC) in the
// host VDSO returns without making the clock_gettime system call. known is
// false if this is not known, for example because the host VDSO has no
// clock_gettime function.
//
// The first call examines a call to the host VDSO in a child process whose
// seccomp filter fails clock_gettime system calls with EPERM. Later calls wait
// for the first call and return its result.
//
// Preconditions: The first call happens before a seccomp filter of the process
// denies clone, wait4, prctl, seccomp or exit_group.
func HostVDSOReadsClock() (reads, known bool) {
	return hostVDSOReadsClock()
}

// probeHostVDSO implements HostVDSOReadsClock without the cache. fn is as for
// probeClone.
//
//go:norace
func probeHostVDSO(fn uintptr) (bool, error) {
	probe.mu.Lock()
	defer probe.mu.Unlock()
	probe.filter = [...]bpf.Instruction{
		// A = seccomp_data.arch
		bpf.Stmt(bpf.Ld|bpf.Abs|bpf.W, 4),
		// if (A != LINUX_AUDIT_ARCH) goto deny
		bpf.Jump(bpf.Jmp|bpf.Jeq|bpf.K, seccomp.LINUX_AUDIT_ARCH, 0, 2),
		// A = seccomp_data.nr
		bpf.Stmt(bpf.Ld|bpf.Abs|bpf.W, 0),
		// if (A != SYS_clock_gettime) goto allow
		bpf.Jump(bpf.Jmp|bpf.Jeq|bpf.K, unix.SYS_CLOCK_GETTIME, 0, 1),
		// deny:
		bpf.Stmt(bpf.Ret|bpf.K, uint32(linux.SECCOMP_RET_ERRNO)|uint32(unix.EPERM)),
		// allow:
		bpf.Stmt(bpf.Ret|bpf.K, uint32(linux.SECCOMP_RET_ALLOW)),
	}
	probe.prog = linux.SockFprog{
		Len:    uint16(len(probe.filter)),
		Filter: (*linux.BPFInstruction)(unsafe.Pointer(&probe.filter[0])),
	}
	// Stack pointers must be 16-byte aligned.
	stackTop := (uintptr(unsafe.Pointer(&probe.stack[0])) + uintptr(len(probe.stack))) &^ 15

	// The probe process shares the memory and file descriptor table of this
	// process, so that creating it copies neither. It inherits the signal
	// mask, so beforeFork blocks all signals: the signal handlers of this
	// process cannot run in it. It does not block, so wait4 returns.
	beforeFork()
	pid, errno := probeClone(fn, uintptr(unix.SIGCHLD|unix.CLONE_VM|unix.CLONE_FILES), stackTop, &probe.prog, &probe.ts)
	afterFork()
	if errno != 0 {
		return false, fmt.Errorf("clone: %w", unix.Errno(errno))
	}
	if pid == 0 {
		return false, fmt.Errorf("the host VDSO has no clock_gettime function")
	}
	var status unix.WaitStatus
	_, err := unix.Wait4(int(pid), &status, 0, nil)
	for err == unix.EINTR {
		_, err = unix.Wait4(int(pid), &status, 0, nil)
	}
	if err != nil {
		return false, fmt.Errorf("wait4: %w", err)
	}
	if !status.Exited() {
		return false, fmt.Errorf("probe process did not exit: wait status %#x", uint32(status))
	}
	switch s := status.ExitStatus(); s {
	case probeReadsClock:
		return true, nil
	case probeSyscall:
		return false, nil
	case probeNoNewPrivsFailed:
		return false, fmt.Errorf("probe process could not set no_new_privs")
	case probeFilterFailed:
		return false, fmt.Errorf("probe process could not install a seccomp filter")
	case probeClockFailed:
		return false, fmt.Errorf("probe process could not read the clock")
	default:
		return false, fmt.Errorf("probe process exited with status %d", s)
	}
}
