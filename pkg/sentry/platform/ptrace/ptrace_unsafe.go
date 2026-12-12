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

package ptrace

import (
	"encoding/binary"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	pkgcontext "gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/arch/fpu"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// getRegs gets the general purpose register set.
func (t *thread) getRegs(regs *arch.Registers) error {
	iovec := unix.Iovec{
		Base: (*byte)(unsafe.Pointer(regs)),
		Len:  uint64(unsafe.Sizeof(*regs)),
	}
	_, _, errno := unix.RawSyscall6(
		unix.SYS_PTRACE,
		unix.PTRACE_GETREGSET,
		uintptr(t.tid),
		linux.NT_PRSTATUS,
		uintptr(unsafe.Pointer(&iovec)),
		0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// setRegs sets the general purpose register set.
func (t *thread) setRegs(regs *arch.Registers) error {
	iovec := unix.Iovec{
		Base: (*byte)(unsafe.Pointer(regs)),
		Len:  uint64(unsafe.Sizeof(*regs)),
	}
	_, _, errno := unix.RawSyscall6(
		unix.SYS_PTRACE,
		unix.PTRACE_SETREGSET,
		uintptr(t.tid),
		linux.NT_PRSTATUS,
		uintptr(unsafe.Pointer(&iovec)),
		0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// getFPRegs gets the floating-point data via the GETREGSET ptrace unix.
func (t *thread) getFPRegs(fpState *fpu.State, ac *archContext) error {
	iovec := unix.Iovec{
		Base: fpState.BytePointer(),
		Len:  ac.floatingPointLength(),
	}
	_, _, errno := unix.RawSyscall6(
		unix.SYS_PTRACE,
		unix.PTRACE_GETREGSET,
		uintptr(t.tid),
		ac.floatingPointRegSet(),
		uintptr(unsafe.Pointer(&iovec)),
		0, 0)
	if errno != 0 {
		return errno
	}
	if runtime.GOARCH == "arm64" {
		arm64HostToCanonicalFPState(*fpState)
	}
	return nil
}

// setFPRegs sets the floating-point data via the SETREGSET ptrace unix.
func (t *thread) setFPRegs(fpState *fpu.State, ac *archContext) error {
	iovec := unix.Iovec{
		Base: fpState.BytePointer(),
		Len:  ac.floatingPointLength(),
	}
	if runtime.GOARCH == "arm64" {
		s := *fpState
		fpsr := binary.LittleEndian.Uint32(s[0:])
		fpcr := binary.LittleEndian.Uint32(s[8:])
		copy(s[:512], s[16:528])
		binary.LittleEndian.PutUint32(s[512:], fpsr)
		binary.LittleEndian.PutUint32(s[516:], fpcr)
		binary.LittleEndian.PutUint64(s[520:], 0)
	}
	_, _, errno := unix.RawSyscall6(
		unix.SYS_PTRACE,
		unix.PTRACE_SETREGSET,
		uintptr(t.tid),
		ac.floatingPointRegSet(),
		uintptr(unsafe.Pointer(&iovec)),
		0, 0)
	if runtime.GOARCH == "arm64" {
		arm64HostToCanonicalFPState(*fpState)
	}
	if errno != 0 {
		return errno
	}
	return nil
}

// arm64HostToCanonicalFPState converts Linux NT_PRFPREG's V0..V31, FPSR, FPCR
// into the ring0 layout's two 8-byte FPSR/FPCR slots and V0..V31, in place.
func arm64HostToCanonicalFPState(s fpu.State) {
	fpsr := binary.LittleEndian.Uint32(s[512:])
	fpcr := binary.LittleEndian.Uint32(s[516:])
	copy(s[16:528], s[:512])
	binary.LittleEndian.PutUint64(s[0:], uint64(fpsr))
	binary.LittleEndian.PutUint64(s[8:], uint64(fpcr))
}

// getSignalInfo retrieves information about the signal that caused the stop.
func (t *thread) getSignalInfo(si *linux.SignalInfo) error {
	_, _, errno := unix.RawSyscall6(
		unix.SYS_PTRACE,
		unix.PTRACE_GETSIGINFO,
		uintptr(t.tid),
		0,
		uintptr(unsafe.Pointer(si)),
		0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// clone creates a new thread from this one.
//
// The returned thread will be stopped and available for any system thread to
// call attach on it.
//
// Precondition: the OS thread must be locked and own t.
func (t *thread) clone() (*thread, error) {
	r, ok := hostarch.Addr(stackPointer(&t.initRegs)).RoundUp()
	if !ok {
		return nil, unix.EINVAL
	}
	rval, err := t.syscallIgnoreInterrupt(
		&t.initRegs,
		unix.SYS_CLONE,
		arch.SyscallArgument{Value: uintptr(
			unix.CLONE_FILES |
				unix.CLONE_FS |
				unix.CLONE_SIGHAND |
				unix.CLONE_THREAD |
				unix.CLONE_PTRACE |
				unix.CLONE_VM)},
		// The stack pointer is just made up, but we have it be
		// something sensible so the kernel doesn't think we're
		// up to no good. Which we are.
		arch.SyscallArgument{Value: uintptr(r)},
		arch.SyscallArgument{},
		arch.SyscallArgument{},
		// We use these registers initially, but really they
		// could be anything. We're going to stop immediately.
		arch.SyscallArgument{Value: uintptr(unsafe.Pointer(&t.initRegs))})
	if err != nil {
		return nil, err
	}

	return &thread{
		tgid: t.tgid,
		tid:  int32(rval),
		cpu:  ^uint32(0),
	}, nil
}

// getEventMessage retrieves a message about the ptrace event that just happened.
func (t *thread) getEventMessage() (uintptr, error) {
	var msg uintptr
	_, _, errno := unix.RawSyscall6(
		unix.SYS_PTRACE,
		unix.PTRACE_GETEVENTMSG,
		uintptr(t.tid),
		0,
		uintptr(unsafe.Pointer(&msg)),
		0, 0)
	if errno != 0 {
		return msg, errno
	}
	return msg, nil
}

const (
	// Linux limits an arm64 expanded signal frame to 64 KiB. Leave
	// room for the frame record and for hosts with 64 KiB pages.
	faultStackSize = 128 << 10

	// faultStackReserve preserves the guest address limit used to render
	// the ptrace stub's seccomp policy.
	faultStackReserve = 2 << 30
)

// faultStackBase returns the base of the fault-capture scratch area
// immediately below the ptrace stub. Capture serializes scratch use
// within each subprocess, so the area can be shared by its threads.
func faultStackBase() uintptr { return stubStart - faultStackSize }

var faultTrapPC uintptr

//go:nosplit
//go:norace
func installFaultHandlers() unix.Errno {
	action := linux.SigAction{
		Handler:  uint64(faultTrapPC),
		Restorer: uint64(faultTrapPC),
	}
	for _, signo := range [...]linux.Signal{linux.SIGSEGV, linux.SIGBUS, linux.SIGILL, linux.SIGFPE, linux.SIGTRAP} {
		if capturesFault(signo) {
			action.Flags = linux.SA_SIGINFO | linux.SA_RESTORER
			if signo == linux.SIGTRAP {
				action.Flags |= linux.SA_NODEFER
			}
			_, _, errno := unix.RawSyscall6(unix.SYS_RT_SIGACTION, uintptr(signo), uintptr(unsafe.Pointer(&action)), 0, 8, 0, 0)
			if errno != 0 {
				return errno
			}
		}
	}
	return 0
}

func (t *thread) faultSignalMask(req uintptr, mask *linux.SignalSet) error {
	_, _, errno := unix.RawSyscall6(unix.SYS_PTRACE, req, uintptr(t.tid), 8, uintptr(unsafe.Pointer(mask)), 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// captureFault consumes the original host signal-delivery stop, not a replay
// of the guest instruction. All guest threads that share this mm must be
// stopped from before the stack is mapped until after it is unmapped.
func (s *subprocess) captureFault(ctx pkgcontext.Context, t *thread, regs *arch.Registers, info *linux.SignalInfo) (platform.Fault, error) {
	s.beginFaultCapture(ctx, t)
	defer s.finishFaultCapture()
	base := faultStackBase()

	mapped, err := s.syscall(unix.SYS_MMAP,
		arch.SyscallArgument{Value: base},
		arch.SyscallArgument{Value: faultStackSize},
		arch.SyscallArgument{Value: unix.PROT_READ | unix.PROT_WRITE},
		arch.SyscallArgument{Value: unix.MAP_PRIVATE | unix.MAP_ANONYMOUS | unix.MAP_FIXED_NOREPLACE},
		arch.SyscallArgument{Value: ^uintptr(0)},
		arch.SyscallArgument{})
	if err != nil {
		return platform.Fault{}, fmt.Errorf("mapping ptrace fault stack: %w", err)
	}
	defer func() {
		if _, unmapErr := s.syscall(unix.SYS_MUNMAP, arch.SyscallArgument{Value: mapped}, arch.SyscallArgument{Value: faultStackSize}); unmapErr != nil {
			t.dumpAndPanic(fmt.Sprintf("unmapping ptrace fault stack: %v", unmapErr))
		}
	}()
	if mapped != base {
		return platform.Fault{}, fmt.Errorf("ptrace fault stack mapped at %#x instead of %#x", mapped, base)
	}

	var oldMask linux.SignalSet
	if err := t.faultSignalMask(linux.PTRACE_GETSIGMASK, &oldMask); err != nil {
		return platform.Fault{}, fmt.Errorf("reading ptrace signal mask: %w", err)
	}
	signo := linux.Signal(info.Signo)
	mask := ^linux.SignalSetOf(signo) &^ (linux.SignalSetOf(linux.SIGTRAP) | linux.SignalSetOf(linux.SIGSEGV) | linux.SignalSetOf(linux.SIGBUS))
	if err := t.faultSignalMask(linux.PTRACE_SETSIGMASK, &mask); err != nil {
		return platform.Fault{}, fmt.Errorf("isolating ptrace fault signal: %w", err)
	}
	defer func() {
		if restoreErr := t.faultSignalMask(linux.PTRACE_SETSIGMASK, &oldMask); restoreErr != nil {
			t.dumpAndPanic(fmt.Sprintf("restoring ptrace signal mask: %v", restoreErr))
		}
	}()

	temporary := *regs
	setFaultStack(&temporary, mapped+faultStackSize)
	if err := t.setRegs(&temporary); err != nil {
		return platform.Fault{}, fmt.Errorf("setting ptrace fault stack: %w", err)
	}
	defer func() {
		if restoreErr := t.setRegs(regs); restoreErr != nil {
			t.dumpAndPanic(fmt.Sprintf("restoring ptrace guest registers: %v", restoreErr))
		}
	}()

	for deliver := uintptr(signo); ; deliver = 0 {
		// CONT disables the host single-step request. The next guest
		// switch selects SYSEMU_SINGLESTEP from the saved guest registers.
		if _, _, errno := unix.RawSyscall6(unix.SYS_PTRACE, unix.PTRACE_CONT, uintptr(t.tid), 0, deliver, 0, 0); errno != 0 {
			return platform.Fault{}, fmt.Errorf("delivering native fault under ptrace: %w", errno)
		}
		stop := t.wait(stopped)
		if stop == unix.SIGSTOP {
			continue
		}
		if stop != unix.SIGTRAP {
			return platform.Fault{}, fmt.Errorf("native ptrace fault handler stopped with %v", stop)
		}
		break
	}
	var trap linux.SignalInfo
	if err := t.getSignalInfo(&trap); err != nil {
		return platform.Fault{}, fmt.Errorf("reading ptrace fault handler stop: %w", err)
	}
	if err := t.getRegs(&temporary); err != nil {
		return platform.Fault{}, fmt.Errorf("reading ptrace fault handler registers: %w", err)
	}
	return t.nativeFault(&temporary, &trap, info)
}

func (t *thread) peekFaultFrame(addr uintptr, dst []byte) error {
	base := faultStackBase()
	if addr < base || addr > base+faultStackSize || uintptr(len(dst)) > base+faultStackSize-addr {
		return fmt.Errorf("native ptrace fault record at %#x outside capture stack", addr)
	}
	if n, err := unix.PtracePeekData(int(t.tid), addr, dst); err != nil {
		return fmt.Errorf("reading native ptrace fault record: %w", err)
	} else if n != len(dst) {
		return fmt.Errorf("short native ptrace fault record: got %d bytes, want %d", n, len(dst))
	}
	return nil
}
