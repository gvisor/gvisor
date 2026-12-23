// Copyright 2020 The gVisor Authors.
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

//go:build amd64
// +build amd64

package kvm

import (
	"fmt"
	"os"
	"reflect"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/hostsyscall"
	"gvisor.dev/gvisor/pkg/hosttid"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/ring0"
	"gvisor.dev/gvisor/pkg/ring0/pagetables"
	"gvisor.dev/gvisor/pkg/safecopy"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/platform/kvm/testutil"
	"gvisor.dev/gvisor/pkg/usermem"
)

func TestGetCS(t *testing.T) {
	cs := getcs()
	if cs != 0x33 {
		t.Fatalf("cs = 0x%x", cs)
	}
}

func TestSegments(t *testing.T) {
	applicationTest(t, true, testutil.AddrOfTwiddleSegments(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		testutil.SetTestSegments(regs)
		for {
			var si linux.SignalInfo
			if _, err := c.SwitchToUser(ring0.SwitchOpts{
				Registers:          regs,
				FloatingPointState: &dummyFPState,
				PageTables:         pt,
				FullRestore:        true,
			}, &si); err == platform.ErrContextInterrupt {
				continue // Retry.
			} else if err != nil {
				t.Errorf("application segment check with full restore got unexpected error: %v", err)
			}
			if err := testutil.CheckTestSegments(regs); err != nil {
				t.Errorf("application segment check with full restore failed: %v", err)
			}
			break // Done.
		}
		return false
	})
}

func vmcall(ax uintptr) uintptr
func vmmcall(ax uintptr) uintptr

func BenchmarkVMCall(b *testing.B) {
	vmcallIsSupported := cpuid.HostFeatureSet().Intel()
	kvmTest(b, nil, func(c *vCPU) bool {
		for i := 0; i < b.N; i++ {
			bluepill(c)
			if vmcallIsSupported {
				vmcall(0)
			} else {
				vmmcall(0)
			}
		}
		return false
	})
}

// stmxcsr reads the MXCSR control and status register.
func stmxcsr(addr *uint32)

func TestMXCSR(t *testing.T) {
	applicationTest(t, true, testutil.AddrOfSyscallLoop(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		var si linux.SignalInfo
		switchOpts := ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
			FullRestore:        true,
		}

		const mxcsrControllMask = uint32(0x1f80)
		mxcsrBefore := uint32(0)
		mxcsrAfter := uint32(0)
		stmxcsr(&mxcsrBefore)
		if mxcsrBefore == 0 {
			// goruntime sets mxcsr to 0x1f80 and it never changes
			// the control configuration.
			panic("mxcsr is zero")
		}
		switchOpts.FloatingPointState.SetMXCSR(0)
		if _, err := c.SwitchToUser(
			switchOpts, &si); err == platform.ErrContextInterrupt {
			return true // Retry.
		} else if err != nil {
			t.Errorf("application syscall failed: %v", err)
		}
		stmxcsr(&mxcsrAfter)
		if mxcsrAfter&mxcsrControllMask != mxcsrBefore&mxcsrControllMask {
			t.Errorf("mxcsr = %x (expected %x)", mxcsrBefore, mxcsrAfter)
		}
		return false
	})
}

//go:nosplit
func nestedVirtIsOn(c *vCPU, fs *cpuid.FeatureSet) bool {
	bluepill(c)
	return fs.HasFeature(cpuid.X86FeatureVMX) || fs.HasFeature(cpuid.X86FeatureSVM)

}

func TestKernelCPUID(t *testing.T) {
	bluepillTest(t, func(c *vCPU) {
		fs := cpuid.FeatureSet{
			Function: &cpuid.Native{},
		}
		if nestedVirtIsOn(c, &fs) {
			t.Fatalf("Nested virtualization is enabled")
		}
	})
}

// disallowedVDSOExit returns a description of the last guest exit of c and
// whether it indicates that a vDSO time call did not run entirely in guest
// mode: an exception, or a system call that reads the time.
//
// A guest kernel system call sets the vector to ^0 and saves the system call
// number in Orig_rax; an exception saves its vector instead.
func disallowedVDSOExit(c *vCPU) (string, bool) {
	regs := c.CPU.Registers()
	if vector := c.CPU.Vector(); vector != ^uintptr(0) {
		return fmt.Sprintf("exception %d at rip %#x, fault address %#x", vector, regs.Rip, c.CPU.FaultAddr()), true
	}
	switch sysno := regs.Orig_rax; sysno {
	case unix.SYS_CLOCK_GETTIME, unix.SYS_GETTIMEOFDAY, unix.SYS_TIME:
		return fmt.Sprintf("time system call %d at rip %#x", sysno, regs.Rip), true
	default:
		return fmt.Sprintf("system call %d at rip %#x", sysno, regs.Rip), false
	}
}

func getVCPUEvents(t *testing.T, c *vCPU) kvmVcpuEvents {
	t.Helper()
	var events kvmVcpuEvents
	if errno := hostsyscall.RawSyscallErrno(
		unix.SYS_IOCTL,
		uintptr(c.fd),
		KVM_GET_VCPU_EVENTS,
		uintptr(unsafe.Pointer(&events))); errno != 0 {
		t.Fatalf("KVM_GET_VCPU_EVENTS failed: %v", errno)
	}
	return events
}

func setVCPUEvents(t *testing.T, c *vCPU, events *kvmVcpuEvents) {
	t.Helper()
	if errno := hostsyscall.RawSyscallErrno(
		unix.SYS_IOCTL,
		uintptr(c.fd),
		KVM_SET_VCPU_EVENTS,
		uintptr(unsafe.Pointer(events))); errno != 0 {
		t.Fatalf("KVM_SET_VCPU_EVENTS failed: %v", errno)
	}
}

func TestKVMVcpuEvents(t *testing.T) {
	wantSize := uintptr((KVM_GET_VCPU_EVENTS >> 16) & 0x3fff)
	if gotSize := unsafe.Sizeof(kvmVcpuEvents{}); gotSize != wantSize {
		t.Fatalf("sizeof(kvmVcpuEvents) = %d, want %d", gotSize, wantSize)
	}
	bluepillTest(t, func(c *vCPU) {
		redpill()

		events := getVCPUEvents(t, c)
		events.interrupt.shadow = 1
		events.flags |= _KVM_VCPUEVENT_VALID_SHADOW
		setVCPUEvents(t, c, &events)

		// Intel VMX reports 1 (MOV SS); AMD SVM tracks a single
		// interrupt-shadow bit and reports 3 (MOV SS | STI).
		if got := getVCPUEvents(t, c).interrupt.shadow; got&1 == 0 {
			t.Fatalf("interrupt.shadow = %d, want bit 0 set", got)
		}

		events = getVCPUEvents(t, c)
		events.interrupt.shadow = 0
		events.flags |= _KVM_VCPUEVENT_VALID_SHADOW
		setVCPUEvents(t, c, &events)

		if got := getVCPUEvents(t, c).interrupt.shadow; got != 0 {
			t.Fatalf("interrupt.shadow = %d, want 0", got)
		}
	})
}

// TestSigbusInMovSSShadow verifies that an access to unbacked memory made by
// the instruction right after MOV SS (i.e. inside its interrupt shadow)
// produces SIGBUS at that instruction.
func TestSigbusInMovSSShadow(t *testing.T) {
	memfd, err := memutil.CreateMemFD("kvm_movss_sigbus", 0)
	if err != nil {
		t.Fatalf("CreateMemFD failed: %v", err)
	}
	memfile := os.NewFile(uintptr(memfd), "kvm_movss_sigbus")
	defer memfile.Close()

	// Map two pages over a one-page file: the second page is unbacked and
	// any access to it raises SIGBUS.
	const pageSize = uintptr(hostarch.PageSize)
	const mapLen = 2 * pageSize
	if err := memfile.Truncate(int64(pageSize)); err != nil {
		t.Fatalf("Truncate failed: %v", err)
	}

	// movl $0x2b, %eax; movl %eax, %ss
	movSS := []byte{0xb8, 0x2b, 0x00, 0x00, 0x00, 0x8e, 0xd0}

	for _, tc := range []struct {
		name string
		// code is placed in the first page at codeOff.
		code    func(pageSize uintptr) (code []byte, codeOff uintptr)
		setRegs func(regs *arch.Registers, addr uintptr)
		// wantRIP is the expected RIP offset from addr.
		wantRIP func(pageSize uintptr) uintptr
	}{
		{
			// The load from the unbacked page is the instruction in the
			// MOV SS shadow.
			name: "DataLoad",
			code: func(uintptr) ([]byte, uintptr) {
				// movq (%rdi), %rbx; syscall
				return append(append([]byte{}, movSS...), 0x48, 0x8b, 0x1f, 0x0f, 0x05), 0
			},
			setRegs: func(regs *arch.Registers, addr uintptr) {
				regs.Rdi = uint64(addr + pageSize)
			},
			wantRIP: func(uintptr) uintptr { return uintptr(len(movSS)) },
		},
		{
			// MOV SS is the last instruction in the first page, so the
			// fetch of the next instruction from the unbacked page
			// happens in the MOV SS shadow.
			name: "InstructionFetch",
			code: func(pageSize uintptr) ([]byte, uintptr) {
				return movSS, pageSize - uintptr(len(movSS))
			},
			setRegs: func(*arch.Registers, uintptr) {},
			wantRIP: func(pageSize uintptr) uintptr { return pageSize },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			applicationTest(t, true, testutil.AddrOfSyscallLoop(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
				addr, _, errno := unix.RawSyscall6(
					unix.SYS_MMAP,
					0,
					mapLen,
					unix.PROT_READ|unix.PROT_WRITE,
					unix.MAP_SHARED|unix.MAP_FILE,
					memfile.Fd(),
					0)
				if errno != 0 {
					t.Fatalf("mmap failed: %v", errno)
				}
				defer unix.RawSyscall(unix.SYS_MUNMAP, addr, mapLen, 0)

				code, codeOff := tc.code(pageSize)
				copy(unsafe.Slice((*byte)(unsafe.Pointer(addr+codeOff)), len(code)), code)

				for {
					testutil.SetTestRegs(regs)
					regs.Rip = uint64(addr + codeOff)
					tc.setRegs(regs, addr)

					var si linux.SignalInfo
					_, err := c.SwitchToUser(ring0.SwitchOpts{
						Registers:          regs,
						FloatingPointState: &dummyFPState,
						PageTables:         pt,
						FullRestore:        true,
					}, &si)
					if err == platform.ErrContextInterrupt {
						continue // Retry.
					}
					if err != platform.ErrContextSignal || si.Signo != int32(unix.SIGBUS) {
						t.Fatalf("SwitchToUser got (%v, signo=%d), want (%v, SIGBUS)", err, si.Signo, platform.ErrContextSignal)
					}
					break
				}
				if want := uint64(addr + tc.wantRIP(pageSize)); regs.Rip != want {
					t.Errorf("regs.Rip = %#x, want %#x", regs.Rip, want)
				}
				return false
			})
		})
	}
}

func wrDR0(val uint64)
func wrDR7(val uint64)

const (
	// dr7LocalRW0 enables DR0 locally for 2-byte read/write data accesses
	// (L0 | LE | reserved bit 10 | R/W0=0b11 | LEN0=0b01).
	dr7LocalRW0 = uint64(0x1 | 0x100 | 0x400 | (0x3 << 16) | (0x1 << 18))
)

// switchToUserWithWatchpoint enters guest user mode with a hardware data
// watchpoint armed on addr and clears the watchpoint before returning.
//
//go:nosplit
func switchToUserWithWatchpoint(c *vCPU, switchOpts ring0.SwitchOpts, addr uint64) ring0.Vector {
	entersyscall()
	bluepill(c)
	wrDR0(addr)
	wrDR6(_DR6_RESERVED)
	wrDR7(dr7LocalRW0)
	vec := c.CPU.SwitchToUser(switchOpts)
	wrDR7(0)
	wrDR0(0)
	wrDR6(_DR6_RESERVED)
	exitsyscall()
	return vec
}

// deferredWatchpointTest runs targetFn with a hardware data watchpoint on the
// selector word read by MOV (AX), SS so that #DB is deferred across the MOV SS
// shadow onto the first instruction of the subsequent ring 0 entry point.
func deferredWatchpointTest(t *testing.T, targetFn uintptr, wantVec ring0.Vector) {
	ssSelector := uint16(ring0.Udata)
	ssAddr := uint64(reflect.ValueOf(&ssSelector).Pointer())
	var userStack [64]uint64
	stackTop := uint64(reflect.ValueOf(&userStack[len(userStack)-1]).Pointer())

	applicationTest(t, true, targetFn, func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		regs.Rax = ssAddr
		regs.Rsp = stackTop
		// Set an unmapped canonical user GS base so any ring 0 entry path
		// that dereferences GS before SWAP_GS faults immediately.
		regs.Gs_base = 0x1000
		switchOpts := ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
			FullRestore:        true,
		}
		if c.PCIDs != nil {
			var requireFlushPCID bool
			switchOpts.UserPCID, requireFlushPCID = c.PCIDs.Assign(switchOpts.PageTables)
			switchOpts.KernelPCID = fixedKernelPCID
			switchOpts.Flush = switchOpts.Flush || requireFlushPCID
		}
		vec := switchToUserWithWatchpoint(c, switchOpts, ssAddr)
		runtime.KeepAlive(&ssSelector)
		runtime.KeepAlive(&userStack)
		if vec == ring0.Vector(bounce) {
			return true // Retry.
		}
		if vec != wantVec {
			code, user := c.ErrorCode()
			t.Errorf("SwitchToUser returned vector %v (want %v): rip=%#x (target=%#x, off=%#x) errCode=%#x user=%v cs=%#x ss=%#x eflags=%#x",
				vec, wantVec, regs.Rip, targetFn, regs.Rip-uint64(targetFn), code, user, regs.Cs, regs.Ss, regs.Eflags)
		}
		if regs.Rip >= uint64(ring0.KernelStartAddress) || regs.Rsp >= uint64(ring0.KernelStartAddress) {
			t.Errorf("unexpected kernel address in user registers: rip=%#x rsp=%#x", regs.Rip, regs.Rsp)
		}
		return false
	})
}

func TestDeferredDBOnSyscall(t *testing.T) {
	deferredWatchpointTest(t, testutil.AddrOfLoadSSSyscall(), ring0.Syscall)
}

func TestDeferredDBOnInt3(t *testing.T) {
	deferredWatchpointTest(t, testutil.AddrOfLoadSSInt3(), ring0.Breakpoint)
}

// TestApplicationSigbus verifies that handling a user-mode NMI (SIGBUS on an
// unbacked file page) clears the CPU's architectural NMI-blocking state, so
// subsequent NMIs in ring 0 (safecopy) and in user mode after SYSRET are not
// blocked.
func TestApplicationSigbus(t *testing.T) {
	memfd, err := memutil.CreateMemFD(fmt.Sprintf("kvm_sigbus_test_%d", os.Getpid()), 0)
	if err != nil {
		t.Fatalf("error creating memfd: %v", err)
	}
	memfile := os.NewFile(uintptr(memfd), "kvm_sigbus_test")
	defer memfile.Close()
	if err := memfile.Truncate(0); err != nil {
		t.Fatalf("error truncating memfd: %v", err)
	}

	buf := make([]byte, hostarch.PageSize)
	applicationTest(t, true, testutil.AddrOfTouch(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		addr, _, errno := unix.RawSyscall6(
			unix.SYS_MMAP,
			0,
			hostarch.PageSize,
			unix.PROT_READ|unix.PROT_WRITE,
			unix.MAP_SHARED|unix.MAP_FILE,
			memfile.Fd(),
			0)
		if errno != 0 {
			t.Fatalf("error mapping file: %v", errno)
		}
		defer unix.RawSyscall(unix.SYS_MUNMAP, addr, hostarch.PageSize, 0)

		// 1. Trigger a user-mode SIGBUS (NMI) via IRET (FullRestore: true).
		for {
			regs.Rip = uint64(testutil.AddrOfTouch())
			regs.Rax = uint64(addr)
			var si linux.SignalInfo
			_, err := c.SwitchToUser(ring0.SwitchOpts{
				Registers:          regs,
				FloatingPointState: &dummyFPState,
				PageTables:         pt,
				FullRestore:        true,
			}, &si)
			if err == platform.ErrContextInterrupt {
				continue
			}
			if err != platform.ErrContextSignal || si.Signo != int32(unix.SIGBUS) {
				t.Fatalf("first SwitchToUser got (%v, %+v), want (%v, SIGBUS)", err, si, platform.ErrContextSignal)
			}
			break
		}

		// Handling the user-mode NMI must have cleared the NMI-blocking
		// latch. Leave guest mode without executing IRET and check it.
		redpill()
		if masked := getVCPUEvents(t, c).nmi.masked; masked != 0 {
			t.Fatalf("nmi.masked = %d after a user-mode NMI, want 0", masked)
		}

		// 2. Trigger a ring-0 safecopy SIGBUS (NMI) on the same vCPU.
		wantBus := safecopy.BusError{addr}
		bluepill(c)
		if _, err := safecopy.CopyIn(buf, unsafe.Pointer(addr)); err != wantBus {
			t.Fatalf("safecopy.CopyIn got %v, want %v", err, wantBus)
		}

		// 3. Trigger another user-mode SIGBUS via SYSRET (FullRestore: false) followed
		// by a third user-mode SIGBUS via SYSRET on the same vCPU.
		for i := 0; i < 2; i++ {
			for {
				regs.Rip = uint64(testutil.AddrOfTouch())
				regs.Rax = uint64(addr)
				var si linux.SignalInfo
				_, err := c.SwitchToUser(ring0.SwitchOpts{
					Registers:          regs,
					FloatingPointState: &dummyFPState,
					PageTables:         pt,
					FullRestore:        false,
				}, &si)
				if err == platform.ErrContextInterrupt {
					continue
				}
				if err != platform.ErrContextSignal || si.Signo != int32(unix.SIGBUS) {
					t.Fatalf("SYSRET SwitchToUser #%d got (%v, %+v), want (%v, SIGBUS)", i, err, si, platform.ErrContextSignal)
				}
				break
			}
		}
		return false
	})
}

func TestNonCanonicalSwitchPreservesTLBFlush(t *testing.T) {
	kvmTest(t, func(k *KVM) {
		rawAS, err := k.NewAddressSpace(platform.AddressSpaceOptions{})
		if err != nil {
			t.Fatalf("NewAddressSpace failed: %v", err)
		}
		defer rawAS.Release()
		// A new address space has a pending flush on every vCPU.
		as := rawAS.(*addressSpace)

		ac := arch.New(arch.AMD64)
		ac.StateData().Regs.Rip = 0xcccc000000000000
		if _, _, err := k.NewContext(nil).Switch(nil, &testMemoryManager{as: as}, ac, -1); err != platform.ErrContextSignal {
			t.Fatalf("Switch got %v, want %v", err, platform.ErrContextSignal)
		}
		// Reserved vCPUs never run application code, so they are not in the
		// dirty set.
		for _, c := range k.machine.vCPUsByID[:k.machine.userVCPUs] {
			if c != nil && !as.Touch(c) {
				t.Errorf("vCPU %d: pending TLB flush consumed by rejected Switch", c.id)
			}
		}
	}, func(*vCPU) bool { return false })
}

func setTestSwitchingToUser(*vCPU) {}

// spinGuestUntil enters guest ring 0 under entersyscall/exitsyscall so the Go
// runtime can schedule peer goroutines (even under GOMAXPROCS=1) and run GC
// while c remains in guest ring 0 waiting for done.
//
//go:nosplit
func spinGuestUntil(c *vCPU, entered, done *atomicbitops.Bool) (exitsBefore, exitsAfter uint64, stateBefore, stateAfter uint32, gotWindow uint8) {
	entersyscall()
	bluepill(c)
	exitsBefore = c.guestExits.Load()
	stateBefore = c.state.Load()
	if stateBefore != vCPUUser|vCPUGuest {
		redpill()
		exitsyscall()
		return
	}
	entered.Store(true)
	for !done.Load() {
	}
	stateAfter = c.state.Load()
	exitsAfter = c.guestExits.Load()
	gotWindow = c.runData.requestInterruptWindow
	redpill()
	exitsyscall()
	return
}

// TestBluepillAsyncKickAndMovSS verifies that bluepillGuestExit clears any
// pending requestInterruptWindow, that asynchronous preemption kicks delivered
// in guest ring 0 (both with active == nil and active != nil) are dropped
// without arming requestInterruptWindow, that bluepillShouldArmInterruptWindow
// handles each flag and RFLAGS combination, and that a sustained multi-page
// ring 3 MOV SS sled is interrupted cleanly by both synchronous bounces and
// asynchronous preemption kicks.
func TestBluepillAsyncKickAndMovSS(t *testing.T) {
	// Part 1: bluepillGuestExit clears requestInterruptWindow.
	kvmTest(t, nil, func(c *vCPU) bool {
		for {
			bluepill(c)
			c.runData.requestInterruptWindow = 1
			if c.state.Load() == vCPUUser|vCPUGuest {
				break
			}
			c.runData.requestInterruptWindow = 0
		}
		exitsBefore := c.guestExits.Load()
		redpill()
		if got := c.guestExits.Load(); got <= exitsBefore {
			t.Fatalf("redpill did not trigger guest exit: exits %d -> %d", exitsBefore, got)
		}
		if got := c.runData.requestInterruptWindow; got != 0 {
			t.Fatalf("requestInterruptWindow after redpill = %d, want 0", got)
		}
		return false
	})

	// Part 2: async bounceSignal delivered while genuinely staying in guest
	// ring 0 (verified via state and guestExits) is dropped without arming
	// requestInterruptWindow, both with active == nil and active != nil.
	for _, withActive := range []bool{false, true} {
		kvmTest(t, func(k *KVM) {
			var dummyAS addressSpace
			var (
				entered    atomicbitops.Bool
				done       atomicbitops.Bool
				targetTID  atomicbitops.Uint64
				kicksSent  atomicbitops.Int32
				guestError atomicbitops.Int32
			)

			// Launch the kicker goroutine before entering guest mode so the
			// guest thread executes zero syscalls while kicks are delivered.
			kickerDone := make(chan struct{})
			c := k.machine.Get()
			defer k.machine.Put(c)
			if withActive {
				c.active.set(&dummyAS)
				defer c.active.set(nil)
			}
			targetTID.Store(hosttid.Current())

			go func() {
				defer close(kickerDone)
				for !entered.Load() && !done.Load() {
					runtime.Gosched()
				}
				if done.Load() {
					return
				}
				tid := int(targetTID.Load())
				for i := 0; i < 5; i++ {
					if c.state.Load() != vCPUUser|vCPUGuest {
						guestError.Store(1)
					}
					if err := unix.Tgkill(os.Getpid(), tid, bounceSignal); err == nil {
						kicksSent.Add(1)
					}
					time.Sleep(time.Millisecond)
				}
				done.Store(true)
			}()

			exitsBefore, exitsAfter, stateBefore, stateAfter, gotWindow := spinGuestUntil(c, &entered, &done)
			done.Store(true)
			<-kickerDone

			if stateBefore != vCPUUser|vCPUGuest {
				t.Fatalf("withActive=%t: after bluepill state=%d, want %d", withActive, stateBefore, vCPUUser|vCPUGuest)
			}
			if guestError.Load() != 0 || stateAfter != vCPUUser|vCPUGuest || exitsAfter != exitsBefore {
				t.Fatalf("withActive=%t: thread did not stay in guest ring 0 during kicks: guestError=%d stateAfter=%d exits=%d->%d",
					withActive, guestError.Load(), stateAfter, exitsBefore, exitsAfter)
			}
			if kicksSent.Load() != 5 {
				t.Fatalf("withActive=%t: kicksSent=%d, want 5", withActive, kicksSent.Load())
			}
			if gotWindow != 0 {
				t.Fatalf("withActive=%t: async kick in ring 0 armed requestInterruptWindow=%d, want 0", withActive, gotWindow)
			}

			// Verify bluepillShouldArmInterruptWindow across flag combinations
			// and kernel-mode RFLAGS (saved by redpill above).
			origIfFlag := c.runData.ifFlag
			origReady := c.runData.readyForInterruptInjection
			defer func() {
				c.runData.ifFlag = origIfFlag
				c.runData.readyForInterruptInjection = origReady
			}()
			c.runData.ifFlag = 0
			c.runData.readyForInterruptInjection = 0
			if bluepillShouldArmInterruptWindow(c) {
				t.Errorf("bluepillShouldArmInterruptWindow(ifFlag=0) = true, want false")
			}
			c.runData.ifFlag = 1
			c.runData.readyForInterruptInjection = 1
			if bluepillShouldArmInterruptWindow(c) {
				t.Errorf("bluepillShouldArmInterruptWindow(ready=1) = true, want false")
			}
			c.runData.ifFlag = 1
			c.runData.readyForInterruptInjection = 0
			if bluepillShouldArmInterruptWindow(c) {
				t.Errorf("bluepillShouldArmInterruptWindow(ifFlag=1, ready=0, kernel RFLAGS) = true, want false")
			}
		}, func(*vCPU) bool { return false })
	}

	// Part 3: Multi-page (4 MiB, ~2M consecutive MOV SS instructions per pass)
	// ring 3 MOV SS sled is interrupted cleanly by both synchronous Interrupt
	// (BounceToKernel) and asynchronous preemption kicks.
	kvmTest(t, func(k *KVM) {
		m := k.machine
		as := newMappedAddressSpace(t, k)
		defer as.Release()
		mm := &testMemoryManager{as: as}

		const sledSize = 1024 * hostarch.PageSize // 4 MiB
		addr, _, errno := unix.RawSyscall6(
			unix.SYS_MMAP,
			0,
			sledSize,
			unix.PROT_READ|unix.PROT_WRITE,
			unix.MAP_PRIVATE|unix.MAP_ANONYMOUS,
			^uintptr(0),
			0)
		if errno != 0 {
			t.Fatalf("mmap failed: %v", errno)
		}
		defer unix.RawSyscall(unix.SYS_MUNMAP, addr, sledSize, 0)

		// Prologue: movl $0x2b, %eax (5 bytes), followed by ~2M copies of
		// movl %eax, %ss (2 bytes each), followed by jmp rel32 back to the
		// first movl %eax, %ss so consecutive MOV SS instructions keep the
		// interrupt shadow armed across multiple preemptWaiterInterval ticks.
		sled := unsafe.Slice((*byte)(unsafe.Pointer(addr)), sledSize)
		copy(sled[0:5], []byte{0xb8, 0x2b, 0x00, 0x00, 0x00})
		off := 5
		for off+7 <= len(sled) {
			sled[off] = 0x8e
			sled[off+1] = 0xd0
			off += 2
		}
		rel := int32(5 - (off + 5))
		sled[off] = 0xe9
		sled[off+1] = byte(rel)
		sled[off+2] = byte(rel >> 8)
		sled[off+3] = byte(rel >> 16)
		sled[off+4] = byte(rel >> 24)

		_, _, releaseAll := holdHostUserVCPUs(m, m.userVCPUs-1)
		defer releaseAll()

		pc := k.NewContext(nil).(*platformContext)
		ac := arch.New(arch.AMD64)

		// First verify synchronous Interrupt (BounceToKernel) breaks the
		// sustained MOV SS sled immediately via bluepillClearInterruptShadow.
		func() {
			pc.PrepareSleep()
			testutil.SetTestRegs(&ac.StateData().Regs)
			ac.StateData().Regs.Rip = uint64(addr)

			switchErr := make(chan error, 1)
			switchRunning := true
			go func() {
				_, _, err := pc.Switch(nil, mm, ac, -1)
				switchErr <- err
			}()
			defer func() {
				if switchRunning {
					pc.Interrupt()
					<-switchErr
				}
			}()
			waitForCondition(t, 5*time.Second, "MOV SS sled to enter guest user mode for sync interrupt", func() bool {
				cpu := pc.cpu.Load()
				return cpu != nil && cpu.active.get() != nil && cpu.state.Load() == vCPUUser|vCPUGuest
			})
			pc.Interrupt()
			select {
			case err := <-switchErr:
				switchRunning = false
				if err != platform.ErrContextInterrupt {
					t.Fatalf("sync Interrupt on MOV SS sled got %v, want %v", err, platform.ErrContextInterrupt)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("timed out interrupting 4 MiB ring 3 MOV SS sled")
			}
		}()

		// Then verify asynchronous runPreemptor kicks break the sustained sled
		// cleanly across multiple iterations.
		for iter := 0; iter < 3; iter++ {
			func() {
				pc.PrepareSleep()
				testutil.SetTestRegs(&ac.StateData().Regs)
				ac.StateData().Regs.Rip = uint64(addr)

				switchErr := make(chan error, 1)
				switchRunning := true
				waiterDone := make(chan struct{})
				waiterStarted := false
				waiterFinished := false
				defer func() {
					// Stop the spinning Switch first so waiterDone cannot block
					// when m.userVCPUs == 1 (where releaseAll frees 0 vCPUs).
					if switchRunning {
						pc.Interrupt()
						<-switchErr
					}
					if waiterStarted && !waiterFinished {
						releaseAll()
						<-waiterDone
					}
				}()

				go func() {
					_, _, err := pc.Switch(nil, mm, ac, -1)
					switchErr <- err
				}()
				waitForCondition(t, 5*time.Second, "MOV SS sled to enter guest user mode", func() bool {
					cpu := pc.cpu.Load()
					return cpu != nil && cpu.active.get() != nil && cpu.state.Load() == vCPUUser|vCPUGuest
				})

				waiterStarted = true
				go func() {
					defer close(waiterDone)
					c := m.Get()
					m.Put(c)
				}()

				select {
				case err := <-switchErr:
					switchRunning = false
					if err != platform.ErrContextInterrupt {
						t.Fatalf("iter %d: MOV SS Switch got %v, want %v", iter, err, platform.ErrContextInterrupt)
					}
				case <-time.After(10 * time.Second):
					t.Fatalf("iter %d: timed out preempting 4 MiB ring 3 MOV SS sled", iter)
				}
				<-waiterDone
				waiterFinished = true
				if pc.nonPreemptedRuns != maxNonPreemptedBurst {
					t.Errorf("iter %d: nonPreemptedRuns=%d, want %d", iter, pc.nonPreemptedRuns, maxNonPreemptedBurst)
				}
			}()
		}
		releaseAll()
		assertMachineQueuesClean(t, m)
	}, func(*vCPU) bool { return false })
}

type cpuidTestMemoryManager struct {
	testMemoryManager
	copyIn func(addr hostarch.Addr, dst []byte) (int, error)
}

func (m *cpuidTestMemoryManager) CopyIn(_ context.Context, addr hostarch.Addr, dst []byte, _ usermem.IOOpts) (int, error) {
	return m.copyIn(addr, dst)
}

// TestCPUIDLoopBurstCap verifies that tryCPUIDError exits under contention
// count toward nonPreemptedRuns both when CPUID emulation rejects a #GP and
// when emulated CPUID instructions restart inside Switch.
func TestCPUIDLoopBurstCap(t *testing.T) {
	kvmTest(t, func(k *KVM) {
		m := k.machine
		if m.userVCPUs < 2 {
			t.Skipf("need at least 2 user vCPUs, got %d", m.userVCPUs)
		}
		as := newMappedAddressSpace(t, k)
		defer as.Release()

		addr, _, errno := unix.RawSyscall6(
			unix.SYS_MMAP,
			0,
			hostarch.PageSize,
			unix.PROT_READ|unix.PROT_WRITE,
			unix.MAP_PRIVATE|unix.MAP_ANONYMOUS,
			^uintptr(0),
			0)
		if errno != 0 {
			t.Fatalf("mmap failed: %v", errno)
		}
		defer unix.RawSyscall(unix.SYS_MUNMAP, addr, hostarch.PageSize, 0)

		// Place maxNonPreemptedBurst 2-byte (hlt; nop) pairs followed by
		// syscall (0x0f 0x05). Ring 3 hlt raises #GP(0), which switchToUser
		// returns as tryCPUIDError.
		page := unsafe.Slice((*byte)(unsafe.Pointer(addr)), hostarch.PageSize)
		for i := 0; i < maxNonPreemptedBurst; i++ {
			page[2*i] = 0xf4   // hlt
			page[2*i+1] = 0x90 // nop
		}
		syscallOffset := 2 * maxNonPreemptedBurst
		page[syscallOffset] = 0x0f
		page[syscallOffset+1] = 0x05 // syscall

		heldCPUs, _, releaseAll := holdHostUserVCPUs(m, m.userVCPUs-1)
		defer releaseAll()

		// Create steady contention via a pinned waiter on a held vCPU so
		// hasPreemptDemand() is true while 1 vCPU remains free for pc.
		pinnedWaiter := newTestWaiter()
		pinnedDone := make(chan struct{})
		go func() {
			defer close(pinnedDone)
			if c := m.getForUser(pinnedWaiter, false /* preempted */, heldCPUs[0].id); c != nil {
				m.Put(c)
			}
		}()
		defer func() {
			pinnedWaiter.interrupted.Store(true)
			pinnedWaiter.wake()
			<-pinnedDone
		}()
		waitForCondition(t, 5*time.Second, "pinned waiter to create contention", func() bool {
			return m.hasPreemptDemand()
		})

		ctx := context.WithValue(context.Background(), cpuid.CtxFeatureSet, cpuid.HostFeatureSet())
		pc := k.NewContext(nil).(*platformContext)
		ac := arch.New(arch.AMD64)

		// Part 1: non-CPUID #GP returns ErrContextSignal and still increments
		// nonPreemptedRuns up to maxNonPreemptedBurst.
		rawMM := &cpuidTestMemoryManager{
			testMemoryManager: testMemoryManager{as: as},
			copyIn: func(readAddr hostarch.Addr, dst []byte) (int, error) {
				off := int(uintptr(readAddr) - addr)
				return copy(dst, page[off:]), nil
			},
		}
		for i := 1; i <= maxNonPreemptedBurst; i++ {
			testutil.SetTestRegs(&ac.StateData().Regs)
			ac.StateData().Regs.Rip = uint64(addr)
			_, _, err := pc.Switch(ctx, rawMM, ac, -1)
			if err != platform.ErrContextSignal {
				t.Fatalf("iter %d: Switch on ring 3 hlt got %v, want %v", i, err, platform.ErrContextSignal)
			}
			if int(pc.nonPreemptedRuns) != i {
				t.Fatalf("iter %d: nonPreemptedRuns=%d, want %d", i, pc.nonPreemptedRuns, i)
			}
		}

		// Part 2: emulated CPUID restarts inside Switch count toward
		// nonPreemptedRuns and trigger demotion once maxNonPreemptedBurst is
		// reached.
		emulatedCalls := 0
		emulateMM := &cpuidTestMemoryManager{
			testMemoryManager: testMemoryManager{as: as},
			copyIn: func(_ hostarch.Addr, dst []byte) (int, error) {
				emulatedCalls++
				return copy(dst, arch.CPUIDInstruction[:]), nil
			},
		}

		// Sub-burst (maxNonPreemptedBurst-1 emulated CPUIDs + 1 syscall): the
		// final syscall executes with preempted=false, reaching the burst cap.
		pc.nonPreemptedRuns = 0
		emulatedCalls = 0
		testutil.SetTestRegs(&ac.StateData().Regs)
		ac.StateData().Regs.Rip = uint64(addr) + 2
		if _, _, err := pc.Switch(ctx, emulateMM, ac, -1); err != nil {
			t.Fatalf("sub-burst emulated CPUID Switch got %v, want nil", err)
		}
		if emulatedCalls != maxNonPreemptedBurst-1 {
			t.Fatalf("sub-burst emulatedCalls=%d, want %d", emulatedCalls, maxNonPreemptedBurst-1)
		}
		if pc.nonPreemptedRuns != maxNonPreemptedBurst {
			t.Fatalf("sub-burst nonPreemptedRuns=%d, want %d", pc.nonPreemptedRuns, maxNonPreemptedBurst)
		}

		// Full burst (maxNonPreemptedBurst emulated CPUIDs + 1 syscall): the
		// maxNonPreemptedBurst-th CPUID reaches the cap, so the final syscall
		// restart runs with preempted=true and resets nonPreemptedRuns to 0.
		pc.nonPreemptedRuns = 0
		emulatedCalls = 0
		testutil.SetTestRegs(&ac.StateData().Regs)
		ac.StateData().Regs.Rip = uint64(addr)
		if _, _, err := pc.Switch(ctx, emulateMM, ac, -1); err != nil {
			t.Fatalf("full-burst emulated CPUID Switch got %v, want nil", err)
		}
		if emulatedCalls != maxNonPreemptedBurst {
			t.Fatalf("full-burst emulatedCalls=%d, want %d", emulatedCalls, maxNonPreemptedBurst)
		}
		if wantRip := uint64(addr) + uint64(syscallOffset) + 2; ac.StateData().Regs.Rip != wantRip {
			t.Fatalf("full-burst Rip=%#x, want %#x", ac.StateData().Regs.Rip, wantRip)
		}
		if pc.nonPreemptedRuns != 0 {
			t.Fatalf("full-burst nonPreemptedRuns=%d, want 0 after preempted demotion", pc.nonPreemptedRuns)
		}

		pinnedWaiter.interrupted.Store(true)
		pinnedWaiter.wake()
		<-pinnedDone
		releaseAll()
		assertMachineQueuesClean(t, m)
	}, func(*vCPU) bool { return false })
}
