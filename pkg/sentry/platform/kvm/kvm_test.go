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

package kvm

import (
	"math/rand"
	"os"
	"reflect"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/eventfd"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/hosttid"
	"gvisor.dev/gvisor/pkg/ring0"
	"gvisor.dev/gvisor/pkg/ring0/pagetables"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/arch/fpu"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/platform/kvm/testutil"
	"gvisor.dev/gvisor/pkg/sentry/platform/platformdesc"
	ktime "gvisor.dev/gvisor/pkg/sentry/time"
	"gvisor.dev/gvisor/pkg/sync"
)

// dummyFPState is initialized in TestMain.
var dummyFPState fpu.State

type testHarness interface {
	Errorf(format string, args ...any)
	Fatalf(format string, args ...any)
}

// kvmTest is kvmTestWithConfig with the default Config.
func kvmTest(t testHarness, setup func(*KVM), fn func(*vCPU) bool) {
	kvmTestWithConfig(t, Config{}, setup, fn)
}

// kvmTestWithConfig creates a KVM instance with config, calls setup on it if
// non-nil, and then calls fn with a vCPU until fn returns false.
func kvmTestWithConfig(t testHarness, config Config, setup func(*KVM), fn func(*vCPU) bool) {
	// Create the machine.
	desc, err := platformdesc.Lookup("kvm")
	if err != nil {
		t.Fatalf("error looking up platform: %v", err)
	}
	deviceFile, err := desc.OpenDevice("")
	if err != nil {
		t.Fatalf("error opening device file: %v", err)
	}
	k, err := New(deviceFile, config)
	if err != nil {
		t.Fatalf("error creating KVM instance: %v", err)
	}
	defer k.machine.Destroy()

	// Call additional setup.
	if setup != nil {
		setup(k)
	}

	var c *vCPU // For recovery.
	defer func() {
		redpill()
		if c != nil {
			k.machine.Put(c)
		}
	}()
	for {
		c = k.machine.Get()
		if !fn(c) {
			break
		}

		// We put the vCPU here and clear the value so that the
		// deferred recovery will not re-put it above.
		k.machine.Put(c)
		c = nil
	}
}

func bluepillTest(t testHarness, fn func(*vCPU)) {
	kvmTest(t, nil, func(c *vCPU) bool {
		bluepill(c)
		fn(c)
		return false
	})
}

func TestKernelSyscall(t *testing.T) {
	bluepillTest(t, func(c *vCPU) {
		redpill() // Leave guest mode.
		if got := c.state.Load(); got != vCPUUser {
			t.Errorf("vCPU not in ready state: got %v", got)
		}
	})
}

func hostFault() {
	defer func() {
		recover()
	}()
	var foo *int
	*foo = 0
}

func TestKernelFault(t *testing.T) {
	hostFault() // Ensure recovery works.
	bluepillTest(t, func(c *vCPU) {
		hostFault()
		if got := c.state.Load(); got != vCPUUser {
			t.Errorf("vCPU not in ready state: got %v", got)
		}
	})
}

func TestKernelFloatingPoint(t *testing.T) {
	bluepillTest(t, func(c *vCPU) {
		if !testutil.FloatingPointWorks() {
			t.Errorf("floating point does not work, and it should!")
		}
	})
}

func applicationTest(t testHarness, useHostMappings bool, targetFn uintptr, fn func(*vCPU, *arch.Registers, *pagetables.PageTables) bool) {
	// Initialize registers & page tables.
	var (
		regs arch.Registers
		pt   *pagetables.PageTables
	)
	testutil.SetTestTarget(&regs, targetFn)

	kvmTest(t, func(k *KVM) {
		// Create new page tables.
		as, err := k.NewAddressSpace(platform.AddressSpaceOptions{})
		if err != nil {
			t.Fatalf("can't create new address space: %v", err)
		}
		pt = as.(*addressSpace).pageTables

		if useHostMappings {
			// Apply the physical mappings to these page tables.
			// (This is normally dangerous, since they point to
			// physical pages that may not exist. This shouldn't be
			// done for regular user code, but is fine for test
			// purposes.)
			applyPhysicalRegions(func(pr physicalRegion) bool {
				pt.Map(hostarch.Addr(pr.virtual), pr.length, pagetables.MapOpts{
					AccessType: hostarch.AnyAccess,
					User:       true,
				}, pr.physical)
				return true // Keep iterating.
			})
		}
	}, func(c *vCPU) bool {
		// Invoke the function with the extra data.
		return fn(c, &regs, pt)
	})
}

func TestApplicationSyscall(t *testing.T) {
	applicationTest(t, true, testutil.AddrOfSyscallLoop(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		var si linux.SignalInfo
		if _, err := c.SwitchToUser(ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
			FullRestore:        true,
		}, &si); err == platform.ErrContextInterrupt {
			return true // Retry.
		} else if err != nil {
			t.Errorf("application syscall with full restore failed: %v", err)
		}
		return false
	})
	applicationTest(t, true, testutil.AddrOfSyscallLoop(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		var si linux.SignalInfo
		if _, err := c.SwitchToUser(ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
		}, &si); err == platform.ErrContextInterrupt {
			return true // Retry.
		} else if err != nil {
			t.Errorf("application syscall with partial restore failed: %v", err)
		}
		return false
	})
}

func TestApplicationFault(t *testing.T) {
	applicationTest(t, true, testutil.AddrOfTouch(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		testutil.SetTouchTarget(regs, nil) // Cause fault.
		var si linux.SignalInfo
		if _, err := c.SwitchToUser(ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
			FullRestore:        true,
		}, &si); err == platform.ErrContextInterrupt {
			return true // Retry.
		} else if err != platform.ErrContextSignal || si.Signo != int32(unix.SIGSEGV) {
			t.Errorf("application fault with full restore got (%v, %v), expected (%v, SIGSEGV)", err, si, platform.ErrContextSignal)
		}
		return false
	})
	applicationTest(t, true, testutil.AddrOfTouch(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		testutil.SetTouchTarget(regs, nil) // Cause fault.
		var si linux.SignalInfo
		if _, err := c.SwitchToUser(ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
		}, &si); err == platform.ErrContextInterrupt {
			return true // Retry.
		} else if err != platform.ErrContextSignal || si.Signo != int32(unix.SIGSEGV) {
			t.Errorf("application fault with partial restore got (%v, %v), expected (%v, SIGSEGV)", err, si, platform.ErrContextSignal)
		}
		return false
	})
}

func TestRegistersSyscall(t *testing.T) {
	applicationTest(t, true, testutil.AddrOfTwiddleRegsSyscall(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		testutil.SetTestRegs(regs) // Fill values for all registers.
		for {
			var si linux.SignalInfo
			if _, err := c.SwitchToUser(ring0.SwitchOpts{
				Registers:          regs,
				FloatingPointState: &dummyFPState,
				PageTables:         pt,
			}, &si); err == platform.ErrContextInterrupt {
				continue // Retry.
			} else if err != nil {
				t.Errorf("application register check with partial restore got unexpected error: %v", err)
			}
			if err := testutil.CheckTestRegs(regs, false); err != nil {
				t.Errorf("application register check with partial restore failed: %v", err)
			}
			break // Done.
		}
		return false
	})
}

func TestRegistersFault(t *testing.T) {
	applicationTest(t, true, testutil.AddrOfTwiddleRegsFault(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		testutil.SetTestRegs(regs) // Fill values for all registers.
		for {
			var si linux.SignalInfo
			if _, err := c.SwitchToUser(ring0.SwitchOpts{
				Registers:          regs,
				FloatingPointState: &dummyFPState,
				PageTables:         pt,
				FullRestore:        true,
			}, &si); err == platform.ErrContextInterrupt {
				continue // Retry.
			} else if err != platform.ErrContextSignal || si.Signo != int32(unix.SIGSEGV) {
				t.Errorf("application register check with full restore got unexpected error: %v", err)
			}
			if err := testutil.CheckTestRegs(regs, true); err != nil {
				t.Errorf("application register check with full restore failed: %v", err)
			}
			break // Done.
		}
		return false
	})
}

func TestBounce(t *testing.T) {
	applicationTest(t, true, testutil.AddrOfSpinLoop(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		go func() {
			time.Sleep(time.Millisecond)
			c.BounceToKernel()
		}()
		var si linux.SignalInfo
		if _, err := c.SwitchToUser(ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
		}, &si); err != platform.ErrContextInterrupt {
			t.Errorf("application partial restore: got %v, wanted %v", err, platform.ErrContextInterrupt)
		}
		return false
	})
	applicationTest(t, true, testutil.AddrOfSpinLoop(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		go func() {
			time.Sleep(time.Millisecond)
			c.BounceToKernel()
		}()
		var si linux.SignalInfo
		if _, err := c.SwitchToUser(ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
			FullRestore:        true,
		}, &si); err != platform.ErrContextInterrupt {
			t.Errorf("application full restore: got %v, wanted %v", err, platform.ErrContextInterrupt)
		}
		return false
	})
}

func TestBounceStress(t *testing.T) {
	applicationTest(t, true, testutil.AddrOfSpinLoop(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		randomSleep := func() {
			// O(hundreds of microseconds) is appropriate to ensure
			// different overlaps and different schedules.
			if n := rand.Intn(1000); n > 100 {
				time.Sleep(time.Duration(n) * time.Microsecond)
			}
		}
		for i := 0; i < 1000; i++ {
			// Start an asynchronously executing goroutine that
			// calls Bounce at pseudo-random point in time.
			// This should wind up calling Bounce when the
			// kernel is in various stages of the switch.
			go func() {
				randomSleep()
				c.BounceToKernel()
			}()
			randomSleep()
			var si linux.SignalInfo
			if _, err := c.SwitchToUser(ring0.SwitchOpts{
				Registers:          regs,
				FloatingPointState: &dummyFPState,
				PageTables:         pt,
			}, &si); err != platform.ErrContextInterrupt {
				t.Errorf("application partial restore: got %v, wanted %v", err, platform.ErrContextInterrupt)
			}
			c.unlock()
			randomSleep()
			c.lock()
		}
		return false
	})
}

func TestInvalidate(t *testing.T) {
	var data uintptr // Used below.
	applicationTest(t, true, testutil.AddrOfTouch(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		testutil.SetTouchTarget(regs, &data) // Read legitimate value.
		for {
			var si linux.SignalInfo
			if _, err := c.SwitchToUser(ring0.SwitchOpts{
				Registers:          regs,
				FloatingPointState: &dummyFPState,
				PageTables:         pt,
			}, &si); err == platform.ErrContextInterrupt {
				continue // Retry.
			} else if err != nil {
				t.Errorf("application partial restore: got %v, wanted nil", err)
			}
			break // Done.
		}
		// Unmap the page containing data & invalidate.
		pt.Unmap(hostarch.Addr(reflect.ValueOf(&data).Pointer() & ^uintptr(hostarch.PageSize-1)), hostarch.PageSize)
		for {
			var si linux.SignalInfo
			if _, err := c.SwitchToUser(ring0.SwitchOpts{
				Registers:          regs,
				FloatingPointState: &dummyFPState,
				PageTables:         pt,
				Flush:              true,
			}, &si); err == platform.ErrContextInterrupt {
				continue // Retry.
			} else if err != platform.ErrContextSignal {
				t.Errorf("application partial restore: got %v, wanted %v", err, platform.ErrContextSignal)
			}
			break // Success.
		}
		return false
	})
}

// IsFault returns true iff the given signal represents a fault.
func IsFault(err error, si *linux.SignalInfo) bool {
	return err == platform.ErrContextSignal && si.Signo == int32(unix.SIGSEGV)
}

func TestEmptyAddressSpace(t *testing.T) {
	applicationTest(t, false, testutil.AddrOfSyscallLoop(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		var si linux.SignalInfo
		if _, err := c.SwitchToUser(ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
		}, &si); err == platform.ErrContextInterrupt {
			return true // Retry.
		} else if !IsFault(err, &si) {
			t.Errorf("first fault with partial restore failed got %v", err)
			t.Logf("registers: %#v", &regs)
		}
		return false
	})
	applicationTest(t, false, testutil.AddrOfSyscallLoop(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		var si linux.SignalInfo
		if _, err := c.SwitchToUser(ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
			FullRestore:        true,
		}, &si); err == platform.ErrContextInterrupt {
			return true // Retry.
		} else if !IsFault(err, &si) {
			t.Errorf("first fault with full restore failed got %v", err)
			t.Logf("registers: %#v", &regs)
		}
		return false
	})
}

func TestWrongVCPU(t *testing.T) {
	kvmTest(t, nil, func(c1 *vCPU) bool {
		kvmTest(t, nil, func(c2 *vCPU) bool {
			// Basic test, one then the other.
			bluepill(c1)
			bluepill(c2)
			if c1.guestExits.Load() == 0 {
				// Check: vCPU1 will exit due to redpill() in bluepill(c2).
				// Don't allow the test to proceed if this fails.
				t.Fatalf("wrong vCPU#1 exits: vCPU1=%+v,vCPU2=%+v", c1, c2)
			}

			// Alternate vCPUs; we expect to need to trigger the
			// wrong vCPU path on each switch.
			for i := 0; i < 100; i++ {
				bluepill(c1)
				bluepill(c2)
			}
			if count := c1.guestExits.Load(); count < 90 {
				t.Errorf("wrong vCPU#1 exits: vCPU1=%+v,vCPU2=%+v", c1, c2)
			}
			if count := c2.guestExits.Load(); count < 90 {
				t.Errorf("wrong vCPU#2 exits: vCPU1=%+v,vCPU2=%+v", c1, c2)
			}
			return false
		})
		return false
	})
	kvmTest(t, nil, func(c1 *vCPU) bool {
		kvmTest(t, nil, func(c2 *vCPU) bool {
			bluepill(c1)
			bluepill(c2)
			return false
		})
		return false
	})
}

func TestRdtsc(t *testing.T) {
	var i int // Iteration count.
	kvmTest(t, nil, func(c *vCPU) bool {
		start := ktime.Rdtsc()
		bluepill(c)
		guest := ktime.Rdtsc()
		redpill()
		end := ktime.Rdtsc()
		if start > guest || guest > end {
			t.Errorf("inconsistent time: start=%d, guest=%d, end=%d", start, guest, end)
		}
		i++
		return i < 100
	})
}

func TestRdtscWithOffset(t *testing.T) {
	const offset = uint64(10_000_000_000)
	i := 0
	kvmTestWithConfig(t, Config{TSCOffset: offset}, nil, func(c *vCPU) bool {
		start := uint64(ktime.Rdtsc())
		bluepill(c)
		guest := uint64(ktime.Rdtsc())
		redpill()
		end := uint64(ktime.Rdtsc())
		if start+offset > guest || guest > end+offset {
			t.Errorf("inconsistent time with offset: start+offset=%d, guest=%d, end+offset=%d", start+offset, guest, end+offset)
		}
		i++
		return i < 100
	})
}

func TestTSCDomainWithOffset(t *testing.T) {
	kvmTestWithConfig(t, Config{}, func(k *KVM) {
		if k.machine.tscOffsetHostVA != 0 {
			t.Errorf("machine without a TSC offset got tscOffsetHostVA %#x, want 0", k.machine.tscOffsetHostVA)
		}
	}, func(*vCPU) bool {
		return false
	})

	const offset = uint64(1_000_000_000_000)
	defer ktime.SetTSCOffset(0)
	i := 0
	kvmTestWithConfig(t, Config{TSCOffset: offset}, func(*KVM) {
		if err := ktime.SetTSCOffset(int64(offset)); err != nil {
			t.Fatalf("SetTSCOffset(%d) failed: %v", offset, err)
		}
	}, func(c *vCPU) bool {
		start := ktime.TSC()
		bluepill(c)
		exitsBefore := c.guestExits.Load()
		guest := ktime.TSC()
		exitsAfter := c.guestExits.Load()
		redpill()
		end := ktime.TSC()

		if exitsAfter != exitsBefore {
			t.Fatalf("iter %d: TSC() in guest mode triggered a VM exit (exitsBefore=%d, exitsAfter=%d)", i, exitsBefore, exitsAfter)
		}
		if start > guest || guest > end {
			t.Fatalf("iter %d: inconsistent TSC domains: start=%d, guest=%d, end=%d", i, start, guest, end)
		}
		i++
		return i < 100
	})
}

func TestKernelVDSO(t *testing.T) {
	// Note that the target passed here is irrelevant, we never execute SwitchToUser.
	applicationTest(t, true, testutil.AddrOfGetpid(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		// iteration does not include machine.Get() / machine.Put().
		const n = 100
		for i := 0; i < n; i++ {
			bluepill(c)
			time.Now()
		}
		if c.guestExits.Load() >= n {
			t.Errorf("vdso calls trigger vmexit")
		}
		return false
	})
}

func TestKernelVDSOWithTSCOffset(t *testing.T) {
	offsets := []struct {
		name   string
		offset uint64
	}{
		{"PositiveOffset", 1_000_000_000_000},
		{"NegativeOffset", ^uint64(1_000_000_000_000) + 1},
	}
	for _, tc := range offsets {
		t.Run(tc.name, func(t *testing.T) {
			const n = 50
			i, exited := 0, 0
			kvmTestWithConfig(t, Config{TSCOffset: tc.offset}, nil, func(c *vCPU) bool {
				tBefore := time.Now()
				bluepill(c)
				exitsBefore := c.guestExits.Load()
				tGuest := time.Now()
				exitsAfter := c.guestExits.Load()
				// Classify the exit while the vCPU state still
				// describes it.
				var exitDesc string
				var disallowed bool
				if exitsAfter != exitsBefore {
					exitDesc, disallowed = disallowedVDSOExit(c)
				}
				redpill()
				tAfter := time.Now()

				// time.Now must not fault or fall back to a time
				// system call in guest mode. Other exits are
				// tolerated: the Go scheduler may preempt the
				// goroutine at a function prologue inside time.Now,
				// and then makes system calls such as futex.
				if exitsAfter != exitsBefore {
					if disallowed {
						t.Fatalf("iter %d: time.Now() in GR0 triggered VM-exit: %s", i, exitDesc)
					}
					t.Logf("iter %d: tolerated VM-exit during time.Now() in GR0: %s", i, exitDesc)
					exited++
				}
				if tGuest.Before(tBefore) || tAfter.Before(tGuest) {
					t.Fatalf("iter %d: GR0 time not monotonic with HR3: tBefore=%v, tGuest=%v, tAfter=%v", i, tBefore, tGuest, tAfter)
				}
				// Verify wall-clock time is also uncorrupted by the ~333s TSC offset.
				wallDiff := tGuest.Round(0).Sub(tBefore.Round(0))
				if wallDiff < 0 || wallDiff > time.Second {
					t.Fatalf("iter %d: GR0 wall-clock time diverged from HR3: diff=%v (tBefore=%v, tGuest=%v)", i, wallDiff, tBefore, tGuest)
				}
				i++
				return i < n
			})
			// A fault or fallback on every call is not tolerated,
			// including ones that disallowedVDSOExit cannot identify.
			if exited == n {
				t.Errorf("time.Now() in GR0 triggered a VM-exit in all %d iterations", n)
			}
		})
	}
}

func TestIoeventfd(t *testing.T) {
	efd, err := eventfd.Create()
	if err != nil {
		t.Fatalf("%v", err)
	}
	defer efd.Close()
	want := uint64(0)
	kvmTest(t, nil, func(c *vCPU) bool {
		if err := c.machine.ioeventfdEnable(&efd); err != nil {
			t.Errorf("failed to enable ioeventfd: %v", err)
			return false
		}
		defer c.machine.ioeventfdDisable(&efd)
		var firstErr, lastErr error
		const n = 100
		for i := 0; i < n; i++ {
			bluepill(c)
			err := efd.MMIOWrite(1)
			if err == nil {
				want++
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
			lastErr = err
		}
		if want == 0 {
			t.Errorf("ioeventfd failed to perform MMIO write %d times; first error: %v; last error: %v", n, firstErr, lastErr)
		}
		return false
	})
	if want != 0 {
		if got, err := efd.Read(); err != nil || got != want {
			t.Errorf("Eventfd.Read: got (%d, %v), want (%d, nil)", got, err, want)
		}
	}
}

func BenchmarkApplicationSyscall(b *testing.B) {
	var (
		i int // Iteration includes machine.Get() / machine.Put().
		a int // Count for ErrContextInterrupt.
	)
	applicationTest(b, true, testutil.AddrOfSyscallLoop(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		var si linux.SignalInfo
		if _, err := c.SwitchToUser(ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
		}, &si); err == platform.ErrContextInterrupt {
			a++
			return true // Ignore.
		} else if err != nil {
			b.Fatalf("benchmark failed: %v", err)
		}
		i++
		return i < b.N
	})
	if a != 0 {
		b.Logf("ErrContextInterrupt occurred %d times (in %d iterations).", a, a+i)
	}
}

func BenchmarkKernelSyscall(b *testing.B) {
	// Note that the target passed here is irrelevant, we never execute SwitchToUser.
	applicationTest(b, true, testutil.AddrOfGetpid(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		// iteration does not include machine.Get() / machine.Put().
		for i := 0; i < b.N; i++ {
			bluepill(c)
			testutil.Getpid()
		}
		return false
	})
}

func BenchmarkSentrySyscall(b *testing.B) {
	// Note that the target passed here is irrelevant, we never execute SwitchToUser.
	applicationTest(b, true, testutil.AddrOfGetpid(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		// iteration does not include machine.Get() / machine.Put().
		for i := 0; i < b.N; i++ {
			testutil.Getpid()
		}
		return false
	})
}

func BenchmarkHostMMap(b *testing.B) {
	kvmTest(b, nil, func(c *vCPU) bool {
		// iteration does not include machine.Get() / machine.Put().
		for i := 0; i < b.N; i++ {
			addr, _, errno := unix.Syscall6(unix.SYS_MMAP, 0, hostarch.PageSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANONYMOUS|unix.MAP_PRIVATE, 0, 0)
			if errno != 0 {
				b.Fatalf("mmap failed: %s", errno)
			}
			_, _, errno = unix.Syscall(unix.SYS_MUNMAP, addr, hostarch.PageSize, 0)
			if errno != 0 {
				b.Fatalf("munmap failed: %s", errno)
			}
		}
		return false
	})
}

func BenchmarkKernelVDSO(b *testing.B) {
	// Note that the target passed here is irrelevant, we never execute SwitchToUser.
	applicationTest(b, true, testutil.AddrOfGetpid(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		// iteration does not include machine.Get() / machine.Put().
		for i := 0; i < b.N; i++ {
			bluepill(c)
			time.Now()
		}
		return false
	})
}

func BenchmarkWorldSwitchToUserRoundtrip(b *testing.B) {
	// see BenchmarkApplicationSyscall.
	var (
		i int
		a int
	)
	applicationTest(b, true, testutil.AddrOfSyscallLoop(), func(c *vCPU, regs *arch.Registers, pt *pagetables.PageTables) bool {
		var si linux.SignalInfo
		if _, err := c.SwitchToUser(ring0.SwitchOpts{
			Registers:          regs,
			FloatingPointState: &dummyFPState,
			PageTables:         pt,
		}, &si); err == platform.ErrContextInterrupt {
			a++
			return true // Ignore.
		} else if err != nil {
			b.Fatalf("benchmark failed: %v", err)
		}
		// This will intentionally cause the world switch. By executing
		// a host syscall here, we force the transition between guest
		// and host mode.
		testutil.Getpid()
		i++
		return i < b.N
	})
	if a != 0 {
		b.Logf("ErrContextInterrupt occurred %d times (in %d iterations).", a, a+i)
	}
}

// testFile is a memmap.File backed by host memory. addressSpace.MapFile calls
// only MapInternal and MemoryType.
type testFile struct {
	memmap.File
	mem []byte
}

// MapInternal implements memmap.File.MapInternal.
func (f *testFile) MapInternal(fr memmap.FileRange, at hostarch.AccessType) (safemem.BlockSeq, error) {
	return safemem.BlockSeqOf(safemem.BlockFromSafeSlice(f.mem[fr.Start:fr.End])), nil
}

// MemoryType implements memmap.File.MemoryType.
func (*testFile) MemoryType() hostarch.MemoryType {
	return hostarch.MemoryTypeWriteBack
}

// spinningVCPUs is the number of vCPUs that run application code in
// holdAllUserVCPUs. It is small, so that the vCPU threads do not use more CPUs
// than the host has.
const spinningVCPUs = 4

// holdAllUserVCPUs holds all vCPUs that can run application code, each on its
// own OS thread. Up to spinningVCPUs threads run testutil.AddrOfSpinLoop in a
// new address space that maps all host memory, in a loop like the one in
// platformContext.Switch. The other threads hold their vCPUs in host mode.
// holdAllUserVCPUs returns when all of these vCPUs are in use and the spinning
// vCPUs are in guest mode. The caller must call release to release the vCPUs,
// and then call as.Release when no page table update uses as.
func holdAllUserVCPUs(t *testing.T, k *KVM) (as *addressSpace, release func()) {
	m := k.machine
	as = newMappedAddressSpace(t, k)
	var regs arch.Registers
	testutil.SetTestTarget(&regs, testutil.AddrOfSpinLoop())

	stop := make(chan struct{})
	spinning := min(spinningVCPUs, m.userVCPUs)
	var (
		mu      sync.Mutex
		current = make([]*vCPU, spinning) // Protected by mu.
		exited  = make([]bool, spinning)  // Protected by mu.
	)
	var held, done sync.WaitGroup
	held.Add(m.userVCPUs)
	done.Add(m.userVCPUs)
	for i := 0; i < m.userVCPUs; i++ {
		if i >= spinning {
			go func() {
				defer done.Done()
				c := m.Get()
				held.Done()
				<-stop
				m.Put(c)
			}()
			continue
		}
		go func() {
			defer done.Done()
			defer func() {
				mu.Lock()
				exited[i] = true
				mu.Unlock()
			}()
			regs := regs
			fpState := fpu.NewState()
			for first := true; ; first = false {
				c := m.Get()
				mu.Lock()
				current[i] = c
				mu.Unlock()
				if first {
					held.Done()
				}
				c.active.set(as)
				var si linux.SignalInfo
				_, err := c.SwitchToUser(ring0.SwitchOpts{
					Registers:          &regs,
					FloatingPointState: &fpState,
					PageTables:         as.pageTables,
					Flush:              as.Touch(c),
				}, &si)
				c.active.set(nil)
				c.userExits.Add(1)
				m.Put(c)
				if err != platform.ErrContextInterrupt {
					t.Errorf("spin loop: got %v, want %v", err, platform.ErrContextInterrupt)
					return
				}
				select {
				case <-stop:
					return
				default:
				}
			}
		}()
	}
	held.Wait()
	release = func() {
		close(stop)
		for i := 0; i < spinning; i++ {
			for {
				mu.Lock()
				c, e := current[i], exited[i]
				mu.Unlock()
				if e {
					break
				}
				c.BounceToKernel()
				time.Sleep(time.Millisecond)
			}
		}
		done.Wait()
	}

	deadline := time.Now().Add(30 * time.Second)
	for i := 0; i < spinning; i++ {
		mu.Lock()
		c := current[i]
		mu.Unlock()
		for c.state.Load() != vCPUUser|vCPUGuest {
			if time.Now().After(deadline) {
				release()
				as.Release()
				t.Fatalf("vCPU %d did not enter guest mode: state %d", c.id, c.state.Load())
			}
			time.Sleep(time.Millisecond)
		}
	}
	return as, release
}

// waitOrFail fails t if ch is not closed within timeout.
func waitOrFail(t *testing.T, ch <-chan struct{}, timeout time.Duration, what string) bool {
	select {
	case <-ch:
		return true
	case <-time.After(timeout):
		t.Errorf("%s did not complete while all vCPUs that can run application code were in use", what)
		return false
	}
}

// TestPageTablesWithAllUserVCPUsInUse checks that page table updates do not
// wait for vCPUs that run application code.
func TestPageTablesWithAllUserVCPUsInUse(t *testing.T) {
	kvmTest(t, func(k *KVM) {
		m := k.machine
		if m.userVCPUs == m.maxVCPUs {
			t.Skipf("no vCPU is reserved: userVCPUs=%d maxVCPUs=%d", m.userVCPUs, m.maxVCPUs)
		}
		as, stop := holdAllUserVCPUs(t, k)

		f := &testFile{mem: make([]byte, 2*hostarch.PageSize)}
		start := (reflect.ValueOf(&f.mem[0]).Pointer() + hostarch.PageSize - 1) &^ (hostarch.PageSize - 1)
		off := uint64(start - reflect.ValueOf(&f.mem[0]).Pointer())
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			c := m.getForPageTables()
			if c.id < m.userVCPUs {
				t.Errorf("got vCPU %d, want a reserved vCPU (ID >= %d)", c.id, m.userVCPUs)
			}
			bluepill(c)
			m.putForPageTables(c)
			if got := c.state.Load(); got != vCPUReady {
				t.Errorf("reserved vCPU state after putForPageTables: got %d, want %d", got, vCPUReady)
			}
			// The range is already mapped (to the same memory), so
			// MapFile replaces the mapping, and MapFile and Unmap both
			// bounce the vCPUs that spin in as (see
			// addressSpace.invalidate).
			addr := hostarch.Addr(start)
			fr := memmap.FileRange{Start: off, End: off + uint64(hostarch.PageSize)}
			if err := as.MapFile(addr, f, fr, hostarch.ReadWrite, true /* precommit */); err != nil {
				t.Errorf("MapFile failed: %v", err)
			}
			as.Unmap(addr, uint64(hostarch.PageSize))
		}()
		waitOrFail(t, finished, 60*time.Second, "page table update")

		m.mu.RLock()
		for tid, c := range m.vCPUsByTID {
			if c.id >= m.userVCPUs {
				t.Errorf("reserved vCPU %d is in vCPUsByTID for TID %d", c.id, tid)
			}
		}
		m.mu.RUnlock()

		// Get does not return a reserved vCPU, and preempts a spinning user
		// vCPU rather than waiting indefinitely. The goroutine releases the
		// vCPU before sending the ID, so that the check below sees a free vCPU
		// that can run application code.
		gotID := make(chan int, 1)
		getDone := make(chan struct{})
		go func() {
			defer close(getDone)
			c := m.Get()
			m.Put(c)
			gotID <- c.id
		}()
		select {
		case id := <-gotID:
			if id >= m.userVCPUs {
				t.Errorf("Get returned reserved vCPU %d while all vCPUs that can run application code were in use", id)
			}
		case <-time.After(30 * time.Second):
			t.Errorf("Get did not preempt a spinning user vCPU")
		}

		// Release the vCPUs first: a page table update or Get that timed out
		// then completes, and only then is as released.
		stop()
		<-finished
		<-getDone
		as.Release()

		// With vCPUs that can run application code available, the
		// reserved vCPUs are not used.
		reservedCheckID := make(chan int, 1)
		go func() {
			c := m.getForPageTables()
			m.putForPageTables(c)
			reservedCheckID <- c.id
		}()
		if id := <-reservedCheckID; id >= m.userVCPUs {
			t.Errorf("got reserved vCPU %d while vCPUs that can run application code were available", id)
		}
	}, func(*vCPU) bool {
		return false
	})
}

// TestReservedVCPUContention checks that page table updates wait for and
// share reserved vCPUs correctly.
func TestReservedVCPUContention(t *testing.T) {
	kvmTest(t, func(k *KVM) {
		m := k.machine
		reserved := m.maxVCPUs - m.userVCPUs
		if reserved == 0 {
			t.Skipf("no vCPU is reserved: userVCPUs=%d maxVCPUs=%d", m.userVCPUs, m.maxVCPUs)
		}
		holderAS, stop := holdAllUserVCPUs(t, k)

		users := make([]atomicbitops.Int32, m.maxVCPUs)
		workers := 4*reserved + 1
		const iterations = 200
		var wg sync.WaitGroup
		wg.Add(workers)
		for i := 0; i < workers; i++ {
			go func() {
				defer wg.Done()
				as, err := k.NewAddressSpace(platform.AddressSpaceOptions{})
				if err != nil {
					t.Errorf("can't create new address space: %v", err)
					return
				}
				defer as.Release()
				for j := 0; j < iterations; j++ {
					c := m.getForPageTables()
					if c.id < m.userVCPUs {
						t.Errorf("got vCPU %d, want a reserved vCPU (ID >= %d)", c.id, m.userVCPUs)
					}
					if n := users[c.id].Add(1); n != 1 {
						t.Errorf("reserved vCPU %d has %d users", c.id, n)
					}
					bluepill(c)
					users[c.id].Add(-1)
					m.putForPageTables(c)
					as.(*addressSpace).Unmap(hostarch.Addr(hostarch.PageSize), uint64(hostarch.PageSize))
				}
			}()
		}
		finished := make(chan struct{})
		go func() {
			wg.Wait()
			close(finished)
		}()
		ok := waitOrFail(t, finished, 60*time.Second, "concurrent page table updates")
		stop()
		<-finished
		holderAS.Release()
		if !ok {
			return
		}
		for _, c := range m.vCPUsByID[m.userVCPUs:] {
			if got := c.state.Load(); got != vCPUReady {
				t.Errorf("reserved vCPU %d state: got %d, want %d", c.id, got, vCPUReady)
			}
		}
	}, func(*vCPU) bool {
		return false
	})
}

type testMemoryManager struct {
	platform.MemoryManager
	as platform.AddressSpace
}

func (m *testMemoryManager) AddressSpace() platform.AddressSpace {
	return m.as
}

func newMappedAddressSpace(t *testing.T, k *KVM) *addressSpace {
	t.Helper()
	pas, err := k.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		t.Fatalf("NewAddressSpace failed: %v", err)
	}
	as := pas.(*addressSpace)
	applyPhysicalRegions(func(pr physicalRegion) bool {
		as.pageTables.Map(hostarch.Addr(pr.virtual), pr.length, pagetables.MapOpts{
			AccessType: hostarch.AnyAccess,
			User:       true,
		}, pr.physical)
		return true
	})
	return as
}

func newTestWaiter() *userWaiter {
	w := &userWaiter{}
	w.waiter.Init()
	return w
}

// assertMachineQueuesClean verifies that all user vCPU wait queues, counters,
// and handoff flags have returned to zero.
func assertMachineQueuesClean(t *testing.T, m *machine) {
	t.Helper()
	m.mu.RLock()
	defer m.mu.RUnlock()
	if got := m.waiters.Load(); got != 0 {
		t.Errorf("m.waiters = %#x, want 0", got)
	}
	if got := m.normalWaiters.count; got != 0 {
		t.Errorf("m.normalWaiters.count = %d, want 0", got)
	}
	if got := m.preemptedWaiters.count; got != 0 {
		t.Errorf("m.preemptedWaiters.count = %d, want 0", got)
	}
	if got := m.normalGrantsSincePreempted; got != 0 {
		t.Errorf("m.normalGrantsSincePreempted = %d, want 0", got)
	}
	for _, c := range m.vCPUsByID[:m.userVCPUs] {
		if c == nil {
			continue
		}
		if c.handedOff {
			t.Errorf("vCPU %d: handedOff = true, want false", c.id)
		}
		if got := c.pinnedWaiters.count; got != 0 {
			t.Errorf("vCPU %d: pinnedWaiters.count = %d, want 0", c.id, got)
		}
		if got := c.pinnedWaitersCount.Load(); got != 0 {
			t.Errorf("vCPU %d: pinnedWaitersCount = %d, want 0", c.id, got)
		}
		if got := c.unpinnedGrantsSincePinned; got != 0 {
			t.Errorf("vCPU %d: unpinnedGrantsSincePinned = %d, want 0", c.id, got)
		}
	}
}

// holdHostUserVCPUs holds count user vCPUs in host mode (not guest user mode).
// Sending on release unblocks one holder; calling releaseAll closes release
// once and waits for all holders to return their vCPUs.
func holdHostUserVCPUs(m *machine, count int) (heldCPUs []*vCPU, release chan<- struct{}, releaseAll func()) {
	ch := make(chan struct{})
	heldCPUs = make([]*vCPU, count)
	var held, done sync.WaitGroup
	held.Add(count)
	done.Add(count)
	for i := 0; i < count; i++ {
		go func() {
			defer done.Done()
			c := m.Get()
			heldCPUs[i] = c
			held.Done()
			<-ch
			m.Put(c)
		}()
	}
	held.Wait()
	closeCh := sync.OnceFunc(func() { close(ch) })
	releaseAll = func() {
		closeCh()
		done.Wait()
	}
	return heldCPUs, ch, releaseAll
}

// waitForCondition polls fn until it returns true or timeout elapses.
func waitForCondition(t *testing.T, timeout time.Duration, what string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !fn() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestUserVCPUPreemption verifies that callers waiting for a user vCPU preempt
// spinning vCPUs, that the on-demand preemptor exits once contention clears,
// and that a subsequent contention episode restarts the preemptor cleanly.
func TestUserVCPUPreemption(t *testing.T) {
	kvmTest(t, func(k *KVM) {
		m := k.machine
		for episode := 0; episode < 2; episode++ {
			as, stop := holdAllUserVCPUs(t, k)

			const waiters = 8
			var wg sync.WaitGroup
			wg.Add(waiters)
			for i := 0; i < waiters; i++ {
				go func() {
					defer wg.Done()
					c := m.Get()
					if c.id >= m.userVCPUs {
						t.Errorf("episode %d: Get returned reserved vCPU %d (userVCPUs=%d)", episode, c.id, m.userVCPUs)
					}
					m.Put(c)
				}()
			}

			finished := make(chan struct{})
			go func() {
				wg.Wait()
				close(finished)
			}()
			_ = waitOrFail(t, finished, 30*time.Second, "user vCPU preemption")
			stop()
			<-finished
			as.Release()

			waitForCondition(t, 5*time.Second, "preemptor to stop after contention clears", func() bool {
				m.mu.RLock()
				defer m.mu.RUnlock()
				return m.preemptorDone == nil
			})
			assertMachineQueuesClean(t, m)
		}
	}, func(*vCPU) bool {
		return false
	})
}

// TestDestroyWithActivePreemptor verifies that machine.Destroy cleanly stops
// an active runPreemptor goroutine before tearing down vCPUs.
func TestDestroyWithActivePreemptor(t *testing.T) {
	desc, err := platformdesc.Lookup("kvm")
	if err != nil {
		t.Fatalf("error looking up platform: %v", err)
	}
	deviceFile, err := desc.OpenDevice("")
	if err != nil {
		t.Fatalf("error opening device file: %v", err)
	}
	k, err := New(deviceFile, Config{})
	if err != nil {
		t.Fatalf("error creating KVM instance: %v", err)
	}
	m := k.machine
	destroyOnce := sync.OnceFunc(m.Destroy)
	defer destroyOnce()

	// Hold only a single vCPU and queue one pinned waiter on it so releasing
	// before Destroy only joins 2 goroutines (well within the 32ms idle-tick
	// hysteresis window even on large hosts or under -race). Retry a few times
	// if a host scheduling hiccup exceeds the hysteresis window before Destroy.
	activeBeforeDestroy := false
	for attempt := 0; attempt < 5 && !activeBeforeDestroy; attempt++ {
		func() {
			heldCPUs, _, releaseAll := holdHostUserVCPUs(m, 1)
			defer releaseAll()

			waiterDone := make(chan struct{})
			go func() {
				defer close(waiterDone)
				c := m.getForUser(newTestWaiter(), false /* preempted */, heldCPUs[0].id)
				m.Put(c)
			}()
			defer func() {
				releaseAll()
				<-waiterDone
			}()

			waitForCondition(t, 5*time.Second, "preemptor to start", func() bool {
				m.mu.RLock()
				defer m.mu.RUnlock()
				return m.preemptorDone != nil && m.totalUserWaiters() == 1
			})

			// Return all vCPUs before Destroy (Destroy's precondition). Because
			// of idle-tick hysteresis, runPreemptor is still running when
			// Destroy begins.
			releaseAll()
			<-waiterDone

			m.mu.RLock()
			activeBeforeDestroy = m.preemptorDone != nil
			m.mu.RUnlock()
		}()
	}
	if !activeBeforeDestroy {
		t.Fatalf("runPreemptor already exited before Destroy; cannot verify active teardown")
	}

	destroyOnce()

	m.mu.RLock()
	done := m.preemptorDone
	stopCh := m.preemptorStop
	m.mu.RUnlock()
	if stopCh != nil || done != nil {
		t.Fatalf("after Destroy: preemptorStop=%v preemptorDone=%v, want nil nil", stopCh, done)
	}
}

// TestTwoTierVCPUQueue verifies normal-over-preempted priority and FIFO
// ordering within normalWaiters.
func TestTwoTierVCPUQueue(t *testing.T) {
	kvmTest(t, func(k *KVM) {
		m := k.machine
		_, release, releaseAll := holdHostUserVCPUs(m, m.userVCPUs)
		defer releaseAll()

		preemptedGot := make(chan struct{})
		preemptedDone := make(chan struct{})
		go func() {
			defer close(preemptedDone)
			c := m.getForUser(newTestWaiter(), true /* preempted */, -1)
			close(preemptedGot)
			m.Put(c)
		}()
		defer func() {
			releaseAll()
			<-preemptedDone
		}()
		waitForCondition(t, 5*time.Second, "preempted waiter to queue", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.preemptedWaiters.count == 1
		})

		normal1Got := make(chan struct{})
		releaseNormal1 := make(chan struct{})
		releaseNormal1Fn := sync.OnceFunc(func() { close(releaseNormal1) })
		normal1Done := make(chan struct{})
		go func() {
			defer close(normal1Done)
			c := m.getForUser(newTestWaiter(), false /* preempted */, -1)
			close(normal1Got)
			<-releaseNormal1
			m.Put(c)
		}()
		defer func() {
			releaseNormal1Fn()
			releaseAll()
			<-normal1Done
		}()
		waitForCondition(t, 5*time.Second, "first normal waiter to queue", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.normalWaiters.count == 1
		})

		normal2Got := make(chan struct{})
		releaseNormal2 := make(chan struct{})
		releaseNormal2Fn := sync.OnceFunc(func() { close(releaseNormal2) })
		normal2Done := make(chan struct{})
		go func() {
			defer close(normal2Done)
			c := m.getForUser(newTestWaiter(), false /* preempted */, -1)
			close(normal2Got)
			<-releaseNormal2
			m.Put(c)
		}()
		defer func() {
			releaseNormal1Fn()
			releaseNormal2Fn()
			releaseAll()
			<-normal2Done
		}()
		waitForCondition(t, 5*time.Second, "second normal waiter to queue", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.normalWaiters.count == 2
		})

		// Releasing one vCPU must wake the first normal waiter in FIFO order.
		release <- struct{}{}
		select {
		case <-normal1Got:
		case <-normal2Got:
			t.Fatalf("second normal waiter acquired vCPU ahead of first normal waiter")
		case <-preemptedGot:
			t.Fatalf("preempted waiter acquired vCPU ahead of queued normal waiters")
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for first normal waiter to acquire vCPU")
		}

		// Releasing normal1 wakes normal2 ahead of preempted.
		releaseNormal1Fn()
		select {
		case <-normal2Got:
		case <-preemptedGot:
			t.Fatalf("preempted waiter acquired vCPU ahead of second normal waiter")
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for second normal waiter to acquire vCPU")
		}

		// Releasing normal2 wakes the preempted waiter.
		releaseNormal2Fn()
		select {
		case <-preemptedGot:
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for preempted waiter to acquire vCPU")
		}
		<-preemptedDone
		assertMachineQueuesClean(t, m)
	}, func(*vCPU) bool {
		return false
	})
}

// TestCrossTierFairnessCap verifies that queued normal waiters are served for
// exactly maxNormalGrantsPerPreempted grants before a queued preempted waiter
// is served even while normalWaiters remains populated, and that
// normalGrantsSincePreempted resets when additional preempted waiters remain.
func TestCrossTierFairnessCap(t *testing.T) {
	kvmTest(t, func(k *KVM) {
		m := k.machine
		_, _, releaseOthers := holdHostUserVCPUs(m, m.userVCPUs-1)
		defer releaseOthers()

		// Hold the final user vCPU initially so all test waiters queue.
		_, _, releaseLast := holdHostUserVCPUs(m, 1)
		defer releaseLast()

		type grantEvent struct {
			preempted bool
			release   chan struct{}
		}
		const (
			numPreempted = 2
			numNormals   = maxNormalGrantsPerPreempted + 3
		)
		grants := make(chan grantEvent, numNormals+numPreempted)
		abort := make(chan struct{})
		closeAbort := sync.OnceFunc(func() { close(abort) })

		var preemptedWG sync.WaitGroup
		preemptedWG.Add(numPreempted)
		for i := 0; i < numPreempted; i++ {
			go func() {
				defer preemptedWG.Done()
				c := m.getForUser(newTestWaiter(), true /* preempted */, -1)
				rel := make(chan struct{})
				grants <- grantEvent{preempted: true, release: rel}
				select {
				case <-rel:
				case <-abort:
				}
				m.Put(c)
			}()
		}
		defer func() {
			closeAbort()
			releaseLast()
			releaseOthers()
			preemptedWG.Wait()
		}()
		waitForCondition(t, 5*time.Second, "preempted waiters to queue", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.preemptedWaiters.count == numPreempted
		})

		var normalsWG sync.WaitGroup
		normalsWG.Add(numNormals)
		for i := 0; i < numNormals; i++ {
			go func() {
				defer normalsWG.Done()
				c := m.getForUser(newTestWaiter(), false /* preempted */, -1)
				rel := make(chan struct{})
				grants <- grantEvent{preempted: false, release: rel}
				select {
				case <-rel:
				case <-abort:
				}
				m.Put(c)
			}()
		}
		defer func() {
			closeAbort()
			releaseLast()
			releaseOthers()
			normalsWG.Wait()
		}()
		waitForCondition(t, 5*time.Second, "normal waiters to queue", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.normalWaiters.count == numNormals
		})

		// Release the single contested vCPU and step through each handoff.
		// Verify maxNormalGrantsPerPreempted normal grants, then 1 preempted
		// grant (resetting normalGrantsSincePreempted while the 2nd preempted
		// waiter remains queued), then another normal grant.
		releaseLast()
		for step := 0; step < maxNormalGrantsPerPreempted+2; step++ {
			select {
			case ev := <-grants:
				wantPreempted := step == maxNormalGrantsPerPreempted
				if ev.preempted != wantPreempted {
					close(ev.release)
					t.Fatalf("grant %d: preempted=%t, want %t", step, ev.preempted, wantPreempted)
				}
				if wantPreempted {
					m.mu.RLock()
					remainingNormals := m.normalWaiters.count
					remainingPreempted := m.preemptedWaiters.count
					resetCount := m.normalGrantsSincePreempted
					m.mu.RUnlock()
					if remainingNormals == 0 || remainingPreempted == 0 {
						close(ev.release)
						t.Fatalf("queues unexpectedly empty at cap: normals=%d preempted=%d", remainingNormals, remainingPreempted)
					}
					if resetCount != 0 {
						close(ev.release)
						t.Fatalf("normalGrantsSincePreempted = %d after preempted grant, want 0", resetCount)
					}
				}
				close(ev.release)
			case <-time.After(10 * time.Second):
				t.Fatalf("timed out waiting for grant %d", step)
			}
		}

		// Drain remaining waiters.
		closeAbort()
		normalsWG.Wait()
		preemptedWG.Wait()
		releaseOthers()
		assertMachineQueuesClean(t, m)
	}, func(*vCPU) bool {
		return false
	})
}

// TestNonPreemptedBurstCap verifies nonPreemptedRuns accounting under
// contention, resetting when contention clears, queuing in preemptedWaiters
// once maxNonPreemptedBurst is reached, PrepareYield deferral behind normal
// waiters, and Prepare* hook state transitions.
func TestNonPreemptedBurstCap(t *testing.T) {
	kvmTest(t, func(k *KVM) {
		m := k.machine
		if m.userVCPUs < 2 {
			t.Skipf("need at least 2 user vCPUs, got %d", m.userVCPUs)
		}
		as := newMappedAddressSpace(t, k)
		defer as.Release()
		mm := &testMemoryManager{as: as}

		// Hold m.userVCPUs-1 vCPUs in host mode, leaving 1 user vCPU free.
		heldCPUs, _, releaseOthers := holdHostUserVCPUs(m, m.userVCPUs-1)
		defer releaseOthers()

		pc := k.NewContext(nil).(*platformContext)
		ac := arch.New(arch.Host)
		testutil.SetTestTarget(&ac.StateData().Regs, testutil.AddrOfSyscallLoop())

		// Uncontended Switch keeps nonPreemptedRuns at 0.
		if _, _, err := pc.Switch(nil, mm, ac, -1); err != nil {
			t.Fatalf("uncontended Switch failed: %v", err)
		}
		if pc.nonPreemptedRuns != 0 {
			t.Fatalf("uncontended Switch: nonPreemptedRuns=%d, want 0", pc.nonPreemptedRuns)
		}

		// Queue one pinned waiter on a held vCPU so hasPreemptDemand() is true
		// while the 1 remaining user vCPU stays available for pc.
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
			return m.pinnedUserWaiters() == 1
		})

		// Drive pc.nonPreemptedRuns up to maxNonPreemptedBurst via voluntary
		// syscalls under contention.
		for i := 1; i <= maxNonPreemptedBurst; i++ {
			if _, _, err := pc.Switch(nil, mm, ac, -1); err != nil {
				t.Fatalf("contended Switch %d failed: %v", i, err)
			}
			if int(pc.nonPreemptedRuns) != i {
				t.Fatalf("after contended Switch %d: nonPreemptedRuns=%d, want %d", i, pc.nonPreemptedRuns, i)
			}
		}

		// While contention still holds, hold the last remaining vCPU so pc's
		// next Switch must queue in preemptedWaiters and reset nonPreemptedRuns
		// to 0 even when hasPreemptDemand() is true.
		_, _, releaseLast := holdHostUserVCPUs(m, 1)
		defer releaseLast()

		switchDone := make(chan error, 1)
		switchRunning := true
		go func() {
			_, _, err := pc.Switch(nil, mm, ac, -1)
			switchDone <- err
		}()
		defer func() {
			if switchRunning {
				pc.Interrupt()
				releaseLast()
				<-switchDone
			}
		}()
		waitForCondition(t, 5*time.Second, "burst-capped context to queue in preemptedWaiters", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.preemptedWaiters.count == 1 && m.normalWaiters.count == 0
		})

		// Release the last vCPU while pinnedWaiter keeps hasPreemptDemand()
		// true; pc acquires the vCPU and must keep nonPreemptedRuns == 0 for
		// this preempted-tier run.
		releaseLast()
		err := <-switchDone
		switchRunning = false
		if err != nil && err != platform.ErrContextInterrupt {
			t.Fatalf("burst-capped Switch failed: %v", err)
		}
		if pc.nonPreemptedRuns != 0 {
			t.Fatalf("after burst-capped Switch under contention: nonPreemptedRuns=%d, want 0", pc.nonPreemptedRuns)
		}

		// Cancel pinnedWaiter so contention clears, then verify
		// nonPreemptedRuns resets to 0 on an uncontended Switch.
		pinnedWaiter.interrupted.Store(true)
		pinnedWaiter.wake()
		<-pinnedDone

		pc.nonPreemptedRuns = 5
		if _, _, err := pc.Switch(nil, mm, ac, -1); err != nil {
			t.Fatalf("uncontended reset Switch failed: %v", err)
		}
		if pc.nonPreemptedRuns != 0 {
			t.Fatalf("uncontended Switch did not reset nonPreemptedRuns: got %d, want 0", pc.nonPreemptedRuns)
		}

		// Verify PrepareYield causes the next Switch under contention to defer
		// behind a queued normal waiter.
		_, _, releaseYieldHold := holdHostUserVCPUs(m, 1)
		defer releaseYieldHold()

		pc.PrepareYield()
		yieldDone := make(chan error, 1)
		yieldRunning := true
		go func() {
			_, _, err := pc.Switch(nil, mm, ac, -1)
			yieldDone <- err
		}()
		defer func() {
			if yieldRunning {
				pc.Interrupt()
				releaseYieldHold()
				<-yieldDone
			}
		}()
		waitForCondition(t, 5*time.Second, "yielding context to queue in preemptedWaiters", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.preemptedWaiters.count == 1
		})

		normalGot := make(chan struct{})
		normalRelease := make(chan struct{})
		closeNormalRelease := sync.OnceFunc(func() { close(normalRelease) })
		normalDone := make(chan struct{})
		go func() {
			defer close(normalDone)
			c := m.getForUser(newTestWaiter(), false /* preempted */, -1)
			close(normalGot)
			<-normalRelease
			m.Put(c)
		}()
		defer func() {
			closeNormalRelease()
			releaseYieldHold()
			<-normalDone
		}()
		waitForCondition(t, 5*time.Second, "normal waiter to queue ahead of yielding context", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.normalWaiters.count == 1
		})

		releaseYieldHold()
		select {
		case <-normalGot:
		case err := <-yieldDone:
			yieldRunning = false
			t.Fatalf("yielding context ran ahead of normal waiter (err=%v)", err)
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for normal waiter ahead of yielding context")
		}
		closeNormalRelease()
		<-normalDone
		err = <-yieldDone
		yieldRunning = false
		if err != nil && err != platform.ErrContextInterrupt {
			t.Fatalf("yielding Switch failed: %v", err)
		}

		// Verify all Prepare* hook state transitions.
		for _, tc := range []struct {
			name     string
			fn       func()
			wantRuns uint8
		}{
			{"PrepareSleep", pc.PrepareSleep, 0},
			{"PrepareUninterruptibleSleep", pc.PrepareUninterruptibleSleep, 0},
			{"PrepareStop", pc.PrepareStop, 0},
			{"PrepareExecve", pc.PrepareExecve, 0},
			{"PrepareYield", pc.PrepareYield, maxNonPreemptedBurst},
		} {
			pc.nonPreemptedRuns = maxNonPreemptedBurst
			pc.rseqClean = true
			tc.fn()
			if pc.nonPreemptedRuns != tc.wantRuns || pc.rseqClean {
				t.Errorf("%s: got nonPreemptedRuns=%d rseqClean=%t, want %d false", tc.name, pc.nonPreemptedRuns, pc.rseqClean, tc.wantRuns)
			}
		}
		releaseOthers()
		assertMachineQueuesClean(t, m)
	}, func(*vCPU) bool {
		return false
	})
}

// TestSwitchPreemptionEndToEnd verifies that runPreemptor kicks a context
// spinning inside platformContext.Switch and attributes the exit via
// preemptedExit, while an external Interrupt does not set the preemption burst
// penalty.
func TestSwitchPreemptionEndToEnd(t *testing.T) {
	kvmTest(t, func(k *KVM) {
		m := k.machine
		as := newMappedAddressSpace(t, k)
		defer as.Release()
		mm := &testMemoryManager{as: as}

		_, _, releaseOthers := holdHostUserVCPUs(m, m.userVCPUs-1)
		defer releaseOthers()

		// Part 1: preempted by runPreemptor while another caller waits.
		pc := k.NewContext(nil).(*platformContext)
		ac := arch.New(arch.Host)
		testutil.SetTestTarget(&ac.StateData().Regs, testutil.AddrOfSpinLoop())

		switchErr := make(chan error, 1)
		switchRunning := true
		waiterDone := make(chan struct{})
		waiterStarted := false
		defer func() {
			// Stop the spinning Switch first so waiterDone cannot block when
			// m.userVCPUs == 1 (where releaseOthers frees 0 vCPUs).
			if switchRunning {
				pc.Interrupt()
				<-switchErr
			}
			if waiterStarted {
				releaseOthers()
				<-waiterDone
			}
		}()
		go func() {
			_, _, err := pc.Switch(nil, mm, ac, -1)
			switchErr <- err
		}()
		waitForCondition(t, 5*time.Second, "spinner to enter SwitchToUser", func() bool {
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
				t.Fatalf("preempted Switch: got %v, want %v", err, platform.ErrContextInterrupt)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for runPreemptor to kick spinning Switch")
		}
		<-waiterDone
		waiterStarted = false
		if pc.nonPreemptedRuns != maxNonPreemptedBurst {
			t.Errorf("preempted Switch did not set nonPreemptedRuns=%d, got %d", maxNonPreemptedBurst, pc.nonPreemptedRuns)
		}

		// Part 2: external Interrupt (no waiters, no runPreemptor kick) must
		// return ErrContextInterrupt without setting nonPreemptedRuns to
		// maxNonPreemptedBurst.
		pc.PrepareSleep()
		testutil.SetTestTarget(&ac.StateData().Regs, testutil.AddrOfSpinLoop())
		switchRunning = true
		go func() {
			_, _, err := pc.Switch(nil, mm, ac, -1)
			switchErr <- err
		}()
		waitForCondition(t, 5*time.Second, "spinner to re-enter SwitchToUser", func() bool {
			cpu := pc.cpu.Load()
			return cpu != nil && cpu.active.get() != nil && cpu.state.Load() == vCPUUser|vCPUGuest
		})
		pc.Interrupt()
		select {
		case err := <-switchErr:
			switchRunning = false
			if err != platform.ErrContextInterrupt {
				t.Fatalf("interrupted Switch: got %v, want %v", err, platform.ErrContextInterrupt)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for external Interrupt to bounce Switch")
		}
		if pc.nonPreemptedRuns != 0 {
			t.Errorf("external Interrupt set nonPreemptedRuns=%d, want 0", pc.nonPreemptedRuns)
		}
		releaseOthers()
		assertMachineQueuesClean(t, m)
	}, func(*vCPU) bool {
		return false
	})
}

// TestInterruptibleGetForUser verifies that platformContext.Interrupt wakes a
// goroutine blocked waiting for a user vCPU without waiting for any vCPU to be
// released.
func TestInterruptibleGetForUser(t *testing.T) {
	kvmTest(t, func(k *KVM) {
		m := k.machine
		as := newMappedAddressSpace(t, k)
		defer as.Release()
		mm := &testMemoryManager{as: as}

		// Hold all user vCPUs in host mode so runPreemptor will not kick them.
		_, _, releaseAll := holdHostUserVCPUs(m, m.userVCPUs)
		defer releaseAll()

		pc := k.NewContext(nil).(*platformContext)
		ac := arch.New(arch.Host)
		testutil.SetTestTarget(&ac.StateData().Regs, testutil.AddrOfSyscallLoop())

		errCh := make(chan error, 1)
		running := true
		go func() {
			_, _, err := pc.Switch(nil, mm, ac, -1)
			errCh <- err
		}()
		defer func() {
			if running {
				pc.Interrupt()
				releaseAll()
				<-errCh
			}
		}()
		waitForCondition(t, 5*time.Second, "context to block in getForUser", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.normalWaiters.count == 1
		})

		pc.Interrupt()
		select {
		case err := <-errCh:
			running = false
			if err != platform.ErrContextInterrupt {
				t.Fatalf("interrupted blocked Switch: got %v, want %v", err, platform.ErrContextInterrupt)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("Interrupt did not wake blocked getForUser caller")
		}

		releaseAll()
		assertMachineQueuesClean(t, m)
	}, func(*vCPU) bool {
		return false
	})
}

// TestInterruptedAfterHandoffAndDekkerStress verifies that interrupting a
// waiter after a vCPU was directly handed off clears handedOff and forwards the
// vCPU to the next queued waiter, and stress-tests concurrent Interrupt calls
// against contended Switch calls.
func TestInterruptedAfterHandoffAndDekkerStress(t *testing.T) {
	kvmTest(t, func(k *KVM) {
		m := k.machine
		as := newMappedAddressSpace(t, k)
		defer as.Release()
		mm := &testMemoryManager{as: as}

		// Part 1: Deterministic interrupt after direct handoff.
		_, _, releaseOthers := holdHostUserVCPUs(m, m.userVCPUs-1)
		defer releaseOthers()

		// Hold the last user vCPU on this OS thread in host mode.
		c0 := m.Get()
		c0Released := false
		releaseC0 := func() {
			if !c0Released {
				c0Released = true
				m.Put(c0)
			}
		}
		defer releaseC0()

		w1 := newTestWaiter()
		w1Res := make(chan *vCPU, 1)
		w1Done := make(chan struct{})
		go func() {
			defer close(w1Done)
			c := m.getForUser(w1, false /* preempted */, -1)
			w1Res <- c
			if c != nil {
				m.Put(c)
			}
		}()
		defer func() {
			w1.interrupted.Store(true)
			w1.wake()
			releaseC0()
			releaseOthers()
			<-w1Done
		}()
		waitForCondition(t, 5*time.Second, "w1 to queue", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.normalWaiters.count == 1
		})

		w2 := newTestWaiter()
		w2Got := make(chan int, 1)
		w2Done := make(chan struct{})
		go func() {
			defer close(w2Done)
			c := m.getForUser(w2, false /* preempted */, -1)
			if c != nil {
				w2Got <- c.id
				m.Put(c)
			} else {
				w2Got <- -1
			}
		}()
		defer func() {
			w2.interrupted.Store(true)
			w2.wake()
			w1.interrupted.Store(true)
			w1.wake()
			releaseC0()
			releaseOthers()
			<-w2Done
		}()
		waitForCondition(t, 5*time.Second, "w2 to queue", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.normalWaiters.count == 2
		})

		// Hand off c0 to w1 under m.mu, then mark w1 interrupted before waking
		// it so w1 deterministically executes the post-handoff cancel branch.
		m.mu.Lock()
		_ = c0.unlock()
		runtime.UnlockOSThread()
		c0Released = true
		handed := m.releaseUserVCPULocked(c0)
		if handed != w1 || !c0.handedOff || w1.grantedCPU != c0 {
			m.mu.Unlock()
			t.Fatalf("unexpected handoff state: handed=%v handedOff=%t grantedCPU=%v", handed, c0.handedOff, w1.grantedCPU)
		}
		w1.interrupted.Store(true)
		m.mu.Unlock()
		w1.wake()

		select {
		case got := <-w1Res:
			if got != nil {
				t.Fatalf("interrupted w1 returned vCPU %d, want nil", got.id)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for interrupted w1")
		}
		select {
		case gotID := <-w2Got:
			if gotID != c0.id {
				t.Fatalf("w2 acquired vCPU %d, want forwarded vCPU %d", gotID, c0.id)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("w1 did not forward c0 to w2 after post-handoff interrupt")
		}
		<-w1Done
		<-w2Done
		assertMachineQueuesClean(t, m)

		// Part 2: Concurrent Interrupt vs contended Switch Dekker stress.
		const numWorkers = 4
		const numInterrupts = 400
		stop := make(chan struct{})
		closeStop := sync.OnceFunc(func() { close(stop) })
		pcs := make([]*platformContext, numWorkers)
		var (
			started        atomicbitops.Int32
			switchAttempts atomicbitops.Int32
			interruptHits  atomicbitops.Int32
			wg             sync.WaitGroup
		)
		defer func() {
			closeStop()
			for _, pc := range pcs {
				if pc != nil {
					pc.Interrupt()
				}
			}
			releaseOthers()
			wg.Wait()
		}()
		wg.Add(numWorkers)
		for i := 0; i < numWorkers; i++ {
			pc := k.NewContext(nil).(*platformContext)
			pcs[i] = pc
			ac := arch.New(arch.Host)
			testutil.SetTestTarget(&ac.StateData().Regs, testutil.AddrOfSyscallLoop())
			go func() {
				defer wg.Done()
				started.Add(1)
				for {
					select {
					case <-stop:
						return
					default:
					}
					_, _, err := pc.Switch(nil, mm, ac, -1)
					switchAttempts.Add(1)
					if err == platform.ErrContextInterrupt {
						interruptHits.Add(1)
					} else if err != nil {
						t.Errorf("Dekker stress Switch failed: %v", err)
						return
					}
				}
			}()
		}

		waitForCondition(t, 5*time.Second, "Dekker stress workers to start switching", func() bool {
			return started.Load() == numWorkers && switchAttempts.Load() >= numWorkers
		})
		for i := 0; i < numInterrupts; i++ {
			pcs[i%numWorkers].Interrupt()
			if i%8 == 0 {
				runtime.Gosched()
			}
		}
		closeStop()
		for _, pc := range pcs {
			pc.Interrupt()
		}
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		if !waitOrFail(t, done, 15*time.Second, "Dekker interrupt stress workers") {
			for _, pc := range pcs {
				pc.Interrupt()
			}
			releaseOthers()
			<-done
			return
		}
		if interruptHits.Load() == 0 {
			t.Errorf("Dekker stress observed 0 ErrContextInterrupt returns across %d attempts", switchAttempts.Load())
		}
		releaseOthers()
		assertMachineQueuesClean(t, m)
	}, func(*vCPU) bool {
		return false
	})
}

// TestWaiterListMiddleTailRemovalAndCancellation verifies userWaiterList
// middle/tail unlink integrity and preemptedWaiters cancellation resetting
// normalGrantsSincePreempted when the queue empties.
func TestWaiterListMiddleTailRemovalAndCancellation(t *testing.T) {
	kvmTest(t, func(k *KVM) {
		m := k.machine
		_, release, releaseAll := holdHostUserVCPUs(m, m.userVCPUs)
		defer releaseAll()

		// Queue [w1, w2, w3] in normalWaiters, cancel middle (w2) and tail
		// (w3), then queue w4 and verify FIFO order [w1, w4].
		w1 := newTestWaiter()
		w2 := newTestWaiter()
		w3 := newTestWaiter()
		w4 := newTestWaiter()
		var wg sync.WaitGroup
		gotOrder := make(chan int, 2)
		startWaiter := func(id int, w *userWaiter) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c := m.getForUser(w, false /* preempted */, -1)
				if c != nil {
					gotOrder <- id
					m.Put(c)
				}
			}()
		}
		defer func() {
			for _, w := range []*userWaiter{w1, w2, w3, w4} {
				w.interrupted.Store(true)
				w.wake()
			}
			releaseAll()
			wg.Wait()
		}()

		startWaiter(1, w1)
		waitForCondition(t, 5*time.Second, "w1 to queue", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.normalWaiters.count == 1
		})
		startWaiter(2, w2)
		waitForCondition(t, 5*time.Second, "w2 to queue", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.normalWaiters.count == 2
		})
		startWaiter(3, w3)
		waitForCondition(t, 5*time.Second, "w3 to queue", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.normalWaiters.count == 3
		})

		// Interrupt middle (w2) first and confirm middle-unlink integrity
		// before cancelling tail (w3).
		w2.interrupted.Store(true)
		w2.wake()
		waitForCondition(t, 5*time.Second, "w2 (middle) to dequeue", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.normalWaiters.count == 2 && m.normalWaiters.head == w1 && m.normalWaiters.tail == w3
		})
		w3.interrupted.Store(true)
		w3.wake()
		waitForCondition(t, 5*time.Second, "w3 (tail) to dequeue", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.normalWaiters.count == 1 && m.normalWaiters.head == w1 && m.normalWaiters.tail == w1
		})

		startWaiter(4, w4)
		waitForCondition(t, 5*time.Second, "w4 to queue after tail unlink", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.normalWaiters.count == 2 && m.normalWaiters.head == w1 && m.normalWaiters.tail == w4
		})

		// Also verify cancelling the sole preemptedWaiter resets
		// normalGrantsSincePreempted, and cancelling the sole pinned waiter on
		// a vCPU resets unpinnedGrantsSincePinned.
		wp := newTestWaiter()
		wpDone := make(chan struct{})
		go func() {
			defer close(wpDone)
			if c := m.getForUser(wp, true /* preempted */, -1); c != nil {
				m.Put(c)
			}
		}()
		defer func() {
			wp.interrupted.Store(true)
			wp.wake()
			<-wpDone
		}()
		waitForCondition(t, 5*time.Second, "wp to queue", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.preemptedWaiters.count == 1
		})
		m.mu.Lock()
		m.normalGrantsSincePreempted = maxNormalGrantsPerPreempted
		m.mu.Unlock()
		wp.interrupted.Store(true)
		wp.wake()
		<-wpDone
		m.mu.RLock()
		resetCount := m.normalGrantsSincePreempted
		m.mu.RUnlock()
		if resetCount != 0 {
			t.Fatalf("normalGrantsSincePreempted = %d after preempted waiter cancelled, want 0", resetCount)
		}

		target := m.vCPUsByID[0]
		wpin := newTestWaiter()
		wpinDone := make(chan struct{})
		go func() {
			defer close(wpinDone)
			if c := m.getForUser(wpin, false /* preempted */, target.id); c != nil {
				m.Put(c)
			}
		}()
		defer func() {
			wpin.interrupted.Store(true)
			wpin.wake()
			<-wpinDone
		}()
		waitForCondition(t, 5*time.Second, "wpin to queue", func() bool {
			return target.pinnedWaitersCount.Load() == 1
		})
		m.mu.Lock()
		target.unpinnedGrantsSincePinned = maxNormalGrantsPerPinned
		m.mu.Unlock()
		wpin.interrupted.Store(true)
		wpin.wake()
		<-wpinDone
		m.mu.RLock()
		pinnedReset := target.unpinnedGrantsSincePinned
		m.mu.RUnlock()
		if pinnedReset != 0 {
			t.Fatalf("unpinnedGrantsSincePinned = %d after pinned waiter cancelled, want 0", pinnedReset)
		}

		// Release one vCPU and verify w1 wakes before w4.
		release <- struct{}{}
		recvOrder := func(label string) int {
			select {
			case id := <-gotOrder:
				return id
			case <-time.After(5 * time.Second):
				t.Fatalf("timed out waiting for %s FIFO grant", label)
				return 0
			}
		}
		first := recvOrder("first")
		second := recvOrder("second")
		if first != 1 || second != 4 {
			t.Fatalf("FIFO order after middle/tail removal = [%d, %d], want [1, 4]", first, second)
		}
		wg.Wait()
		releaseAll()
		assertMachineQueuesClean(t, m)
	}, func(*vCPU) bool {
		return false
	})
}

// spinGuestWaiterSetup waits under entersyscall/exitsyscall while c is in
// vCPUGuest|vCPUWaiter so the peer waiter goroutine can run even under
// GOMAXPROCS=1 or concurrent GC without deadlocking.
//
//go:nosplit
func spinGuestWaiterSetup(c *vCPU, startWait, waiting *atomicbitops.Bool) bool {
	entersyscall()
	startWait.Store(true)
	for !waiting.Load() {
	}
	for i := 0; i < 10000 && c.state.Load() == vCPUGuest|vCPUWaiter; i++ {
	}
	exitsyscall()
	return c.state.Load() == vCPUGuest|vCPUWaiter
}

// TestLockExitsGuestWaiterAndNoOrphanedWaiterBit verifies that neither
// tryFastGet nor vCPU.lock can transition vCPUGuest|vCPUWaiter into
// vCPUUser|vCPUGuest|vCPUWaiter without a bounce signal, and instead exit
// guest mode to wake waiters cleanly.
func TestLockExitsGuestWaiterAndNoOrphanedWaiterBit(t *testing.T) {
	kvmTest(t, func(k *KVM) {
		m := k.machine
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		// setupGuestWaiter puts c into vCPUGuest|vCPUWaiter with a separate
		// goroutine waiting in c.waitUntilNot without issuing any host syscall
		// on the guest-mode OS thread (which would implicitly exit guest mode).
		setupGuestWaiter := func() (*vCPU, <-chan struct{}) {
			for attempt := 0; attempt < 10; attempt++ {
				c := m.Get()
				var (
					ready     atomicbitops.Bool
					startWait atomicbitops.Bool
					waiting   atomicbitops.Bool
				)
				waiterDone := make(chan struct{})
				go func(c *vCPU) {
					defer close(waiterDone)
					ready.Store(true)
					for !startWait.Load() {
						runtime.Gosched()
					}
					waiting.Store(true)
					c.waitUntilNot(vCPUGuest | vCPUWaiter)
				}(c)
				for !ready.Load() {
					runtime.Gosched()
				}

				bluepill(c)
				m.Put(c)
				if !c.state.CompareAndSwap(vCPUGuest, vCPUGuest|vCPUWaiter) {
					startWait.Store(true)
					redpill()
					<-waiterDone
					continue
				}
				if spinGuestWaiterSetup(c, &startWait, &waiting) {
					return c, waiterDone
				}
				// A spurious host signal or GC exited guest mode during setup;
				// retry.
				<-waiterDone
			}
			t.Fatalf("failed to keep vCPU in vCPUGuest|vCPUWaiter across setup")
			return nil, nil
		}

		// Case 1: tryFastGet observes vCPUGuest|vCPUWaiter, exits guest mode
		// via redpill to wake the waiter, and returns nil.
		c, waiterDone := setupGuestWaiter()
		exitsBefore1 := c.guestExits.Load()
		if got := m.tryFastGet(-1); got != nil {
			m.Put(got)
			t.Fatalf("tryFastGet succeeded on vCPUGuest|vCPUWaiter, want nil")
		}
		select {
		case <-waiterDone:
		case <-time.After(5 * time.Second):
			t.Fatalf("tryFastGet did not wake waiter on vCPUGuest|vCPUWaiter")
		}
		if got := c.guestExits.Load(); got <= exitsBefore1 {
			t.Fatalf("tryFastGet did not exit guest mode: guestExits %d -> %d", exitsBefore1, got)
		}
		if got := c.state.Load(); got != vCPUReady {
			t.Fatalf("state after tryFastGet redpill = %d, want %d", got, vCPUReady)
		}

		// Case 2: vCPU.lock on vCPUGuest|vCPUWaiter exits guest mode, wakes
		// the waiter before unlock, and transitions cleanly to vCPUUser (never
		// vCPUUser|vCPUGuest|vCPUWaiter).
		c, waiterDone2 := setupGuestWaiter()
		m.mu.RLock()
		if got := c.state.Load(); got != vCPUGuest|vCPUWaiter {
			m.mu.RUnlock()
			redpill()
			<-waiterDone2
			t.Fatalf("state before vCPU.lock = %d, want %d", got, vCPUGuest|vCPUWaiter)
		}
		exitsBefore2 := c.guestExits.Load()
		c.lock()
		m.mu.RUnlock()
		gotState := c.state.Load()
		exitsAfter2 := c.guestExits.Load()
		defer func() { _ = c.unlock() }()

		select {
		case <-waiterDone2:
		case <-time.After(5 * time.Second):
			t.Fatalf("vCPU.lock did not wake waiter on vCPUGuest|vCPUWaiter before unlock")
		}
		if exitsAfter2 <= exitsBefore2 {
			t.Fatalf("vCPU.lock did not exit guest mode: guestExits %d -> %d", exitsBefore2, exitsAfter2)
		}
		if gotState != vCPUUser {
			t.Fatalf("state after vCPU.lock on vCPUGuest|vCPUWaiter = %d, want %d", gotState, vCPUUser)
		}
		assertMachineQueuesClean(t, m)
	}, func(*vCPU) bool {
		return false
	})
}

// TestRseqContentionNoLivelock verifies that multiple contexts running with
// rseqCPU >= 0 make steady forward progress under vCPU contention instead of
// livelocking on ErrContextCPUPreempted, that clean retries succeed even when
// another context touches the vCPU, that rseqClean is single-use and cleared
// by PrepareSleep, and that PreemptCPU/PreemptAllCPUs invalidate rseqClean and
// reject out-of-range CPU numbers safely.
func TestRseqContentionNoLivelock(t *testing.T) {
	kvmTestWithConfig(t, Config{UseCPUNums: true}, func(k *KVM) {
		m := k.machine
		as := newMappedAddressSpace(t, k)
		defer as.Release()
		mm := &testMemoryManager{as: as}

		_, _, releaseOthers := holdHostUserVCPUs(m, m.userVCPUs-1)
		defer releaseOthers()

		const numContexts = 4
		const targetSyscalls = 25
		stop := make(chan struct{})
		pcs := make([]*platformContext, numContexts)
		var wg sync.WaitGroup
		wg.Add(numContexts)
		for i := 0; i < numContexts; i++ {
			pc := k.NewContext(nil).(*platformContext)
			pcs[i] = pc
			go func() {
				defer wg.Done()
				ac := arch.New(arch.Host)
				testutil.SetTestTarget(&ac.StateData().Regs, testutil.AddrOfSyscallLoop())
				rseqCPU := int32(0)
				completed := 0
				for completed < targetSyscalls {
					select {
					case <-stop:
						return
					default:
					}
					_, _, err := pc.Switch(nil, mm, ac, rseqCPU)
					switch err {
					case nil:
						completed++
					case platform.ErrContextCPUPreempted:
						rseqCPU = pc.LastCPUNumber()
					case platform.ErrContextInterrupt:
					default:
						t.Errorf("unexpected Switch error: %v", err)
						return
					}
				}
			}()
		}

		finished := make(chan struct{})
		go func() {
			wg.Wait()
			close(finished)
		}()
		if !waitOrFail(t, finished, 20*time.Second, "rseq contended contexts") {
			close(stop)
			for _, pc := range pcs {
				pc.Interrupt()
			}
			releaseOthers()
			<-finished
			return
		}

		// Deterministic rseqClean checks on the single free vCPU:
		// 1. Clean retry succeeds on cpuID even after another context
		//    overwrites cpu.lastCtx.
		// 2. rseqClean is single-use: a subsequent overwrite triggers
		//    ErrContextCPUPreempted again.
		// 3. PrepareSleep invalidates rseqClean end-to-end.
		pc := k.NewContext(nil).(*platformContext)
		otherPC := k.NewContext(nil).(*platformContext)
		ac := arch.New(arch.Host)
		otherAC := arch.New(arch.Host)
		testutil.SetTestTarget(&ac.StateData().Regs, testutil.AddrOfSyscallLoop())
		testutil.SetTestTarget(&otherAC.StateData().Regs, testutil.AddrOfSyscallLoop())

		_, _, err := pc.Switch(nil, mm, ac, 9999 /* force initial mismatch */)
		if err != platform.ErrContextCPUPreempted {
			t.Fatalf("initial rseq mismatch: got %v, want %v", err, platform.ErrContextCPUPreempted)
		}
		cpuID := pc.LastCPUNumber()
		// Overwrite cpu.lastCtx with another context.
		if _, _, err := otherPC.Switch(nil, mm, otherAC, -1); err != nil {
			t.Fatalf("otherPC.Switch failed: %v", err)
		}
		// Clean retry must still succeed on cpuID without ErrContextCPUPreempted.
		if _, _, err := pc.Switch(nil, mm, ac, cpuID); err != nil {
			t.Fatalf("clean rseq retry after otherPC: got %v, want nil", err)
		}
		if got := pc.LastCPUNumber(); got != cpuID {
			t.Fatalf("clean rseq retry ran on CPU %d, want %d", got, cpuID)
		}
		// rseqClean was consumed by entering user mode; another overwrite must
		// report ErrContextCPUPreempted.
		if _, _, err := otherPC.Switch(nil, mm, otherAC, -1); err != nil {
			t.Fatalf("second otherPC.Switch failed: %v", err)
		}
		if _, _, err := pc.Switch(nil, mm, ac, cpuID); err != platform.ErrContextCPUPreempted {
			t.Fatalf("post-consumption rseq Switch: got %v, want %v", err, platform.ErrContextCPUPreempted)
		}
		// PrepareSleep clears rseqClean, so overwriting lastCtx again causes
		// ErrContextCPUPreempted.
		cpuID = pc.LastCPUNumber()
		pc.PrepareSleep()
		if _, _, err := otherPC.Switch(nil, mm, otherAC, -1); err != nil {
			t.Fatalf("third otherPC.Switch failed: %v", err)
		}
		if _, _, err := pc.Switch(nil, mm, ac, cpuID); err != platform.ErrContextCPUPreempted {
			t.Fatalf("Switch after PrepareSleep + overwrite: got %v, want %v", err, platform.ErrContextCPUPreempted)
		}

		// Release host-mode vCPU holders before PreemptAllCPUs, which bounces
		// every vCPU and waits for any vCPUUser holder to enter guest or Put.
		releaseOthers()

		// Verify out-of-range PreemptCPU calls return EINVAL safely.
		if err := k.PreemptCPU(-1); err != unix.EINVAL {
			t.Errorf("PreemptCPU(-1) = %v, want %v", err, unix.EINVAL)
		}
		if err := k.PreemptCPU(int32(m.userVCPUs)); err != unix.EINVAL {
			t.Errorf("PreemptCPU(userVCPUs) = %v, want %v", err, unix.EINVAL)
		}

		// Verify explicit PreemptCPU invalidates rseqClean on the exact cpuID.
		_, _, err = pc.Switch(nil, mm, ac, 9999 /* force initial mismatch */)
		if err != platform.ErrContextCPUPreempted {
			t.Fatalf("PreemptCPU setup mismatch: got %v, want %v", err, platform.ErrContextCPUPreempted)
		}
		cpuID = pc.LastCPUNumber()
		if err := k.PreemptCPU(cpuID); err != nil {
			t.Fatalf("PreemptCPU(%d) failed: %v", cpuID, err)
		}
		_, _, err = pc.Switch(nil, mm, ac, cpuID)
		if err != platform.ErrContextCPUPreempted {
			t.Fatalf("Switch after PreemptCPU: got %v, want %v", err, platform.ErrContextCPUPreempted)
		}

		// Verify PreemptAllCPUs invalidates rseqClean as well.
		cpuID = pc.LastCPUNumber()
		if err := k.PreemptAllCPUs(); err != nil {
			t.Fatalf("PreemptAllCPUs failed: %v", err)
		}
		_, _, err = pc.Switch(nil, mm, ac, cpuID)
		if err != platform.ErrContextCPUPreempted {
			t.Fatalf("Switch after PreemptAllCPUs: got %v, want %v", err, platform.ErrContextCPUPreempted)
		}
		assertMachineQueuesClean(t, m)
	}, func(*vCPU) bool {
		return false
	})
}

// TestMultiVCPUPinnedRoutingAndRseq verifies per-vCPU pinned waiter routing
// across multiple user vCPUs: bounded maxNormalGrantsPerPinned fairness and
// pinned FIFO order, unpinned callers avoiding pinned vCPUs (including
// guest-mode detach), tryFastGet mismatch handling, runPreemptor not kicking
// unrelated spinning vCPUs when only pinned waiters exist, and runPreemptor
// kicking a spinning vCPU directly for a pinned waiter.
func TestMultiVCPUPinnedRoutingAndRseq(t *testing.T) {
	kvmTestWithConfig(t, Config{UseCPUNums: true}, func(k *KVM) {
		m := k.machine
		if m.userVCPUs < 2 {
			t.Skipf("need at least 2 user vCPUs, got %d", m.userVCPUs)
		}
		as := newMappedAddressSpace(t, k)
		defer as.Release()
		mm := &testMemoryManager{as: as}

		// Hold all user vCPUs initially so every vCPU is initialized and we
		// have distinct IDs v0 and v1.
		heldCPUs, _, releaseAll := holdHostUserVCPUs(m, m.userVCPUs)
		v0ID := heldCPUs[0].id
		v1ID := heldCPUs[1].id
		releaseAll()

		// Verify tryFastGet succeeds on matching preferredCPU and returns nil
		// when the OS thread is bound to a different vCPU than preferredCPU.
		runtime.LockOSThread()
		cBound := m.Get()
		otherID := v0ID
		if cBound.id == otherID {
			otherID = v1ID
		}
		m.Put(cBound)
		if got := m.tryFastGet(cBound.id); got != cBound {
			if got != nil {
				m.Put(got)
			}
			runtime.UnlockOSThread()
			t.Fatalf("tryFastGet(%d) = %v, want bound vCPU %d", cBound.id, got, cBound.id)
		}
		m.Put(cBound)
		if got := m.tryFastGet(otherID); got != nil {
			m.Put(got)
			runtime.UnlockOSThread()
			t.Fatalf("tryFastGet(%d) returned vCPU %d while bound to %d", otherID, got.id, cBound.id)
		}
		runtime.UnlockOSThread()

		// Subtest 1: maxNormalGrantsPerPinned fairness cap, pinned FIFO order,
		// and unpinnedGrantsSincePinned reset with 2 queued pinned waiters.
		heldOthers, _, releaseOthers := holdHostUserVCPUs(m, m.userVCPUs-1)
		defer releaseOthers()

		lastHeld, _, releaseLast := holdHostUserVCPUs(m, 1)
		defer releaseLast()
		targetCPU := lastHeld[0]

		type grantEvent struct {
			pinnedID int
			cpuID    int
			release  chan struct{}
		}
		const numUnpinned = maxNormalGrantsPerPinned + 3
		grants := make(chan grantEvent, numUnpinned+2)
		abort := make(chan struct{})
		closeAbort := sync.OnceFunc(func() { close(abort) })

		var pinnedWG sync.WaitGroup
		defer func() {
			closeAbort()
			releaseLast()
			releaseOthers()
			pinnedWG.Wait()
		}()
		for pID := 1; pID <= 2; pID++ {
			pinnedWG.Add(1)
			go func() {
				defer pinnedWG.Done()
				c := m.getForUser(newTestWaiter(), false /* preempted */, targetCPU.id)
				rel := make(chan struct{})
				grants <- grantEvent{pinnedID: pID, cpuID: c.id, release: rel}
				select {
				case <-rel:
				case <-abort:
				}
				m.Put(c)
			}()
			waitForCondition(t, 5*time.Second, "pinned waiter to queue on targetCPU", func() bool {
				return int(targetCPU.pinnedWaitersCount.Load()) == pID
			})
		}

		var unpinnedWG sync.WaitGroup
		unpinnedWG.Add(numUnpinned)
		for i := 0; i < numUnpinned; i++ {
			go func() {
				defer unpinnedWG.Done()
				c := m.getForUser(newTestWaiter(), false /* preempted */, -1)
				rel := make(chan struct{})
				grants <- grantEvent{pinnedID: 0, cpuID: c.id, release: rel}
				select {
				case <-rel:
				case <-abort:
				}
				m.Put(c)
			}()
		}
		defer func() {
			closeAbort()
			releaseLast()
			releaseOthers()
			unpinnedWG.Wait()
		}()
		waitForCondition(t, 5*time.Second, "unpinned waiters to queue", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.normalWaiters.count == numUnpinned
		})

		releaseLast()
		for step := 0; step < maxNormalGrantsPerPinned+2; step++ {
			select {
			case ev := <-grants:
				wantPinned := step == maxNormalGrantsPerPinned
				if (ev.pinnedID != 0) != wantPinned {
					close(ev.release)
					t.Fatalf("grant %d: pinnedID=%d, wantPinned=%t", step, ev.pinnedID, wantPinned)
				}
				if wantPinned {
					if ev.pinnedID != 1 || ev.cpuID != targetCPU.id {
						close(ev.release)
						t.Fatalf("first pinned grant got (id=%d, cpu=%d), want (1, %d)", ev.pinnedID, ev.cpuID, targetCPU.id)
					}
					m.mu.RLock()
					resetCount := targetCPU.unpinnedGrantsSincePinned
					m.mu.RUnlock()
					if resetCount != 0 {
						close(ev.release)
						t.Fatalf("unpinnedGrantsSincePinned = %d after pinned grant, want 0", resetCount)
					}
				}
				close(ev.release)
			case <-time.After(10 * time.Second):
				t.Fatalf("timed out waiting for pinned fairness grant %d", step)
			}
		}
		closeAbort()
		unpinnedWG.Wait()
		pinnedWG.Wait()

		// Subtest 2: runPreemptor must not kick an unrelated spinning vCPU when
		// only a pinned waiter on another (host-held) vCPU is waiting, AND must
		// kick that spinning vCPU when a pinned waiter targets it directly.
		pinnedTargetID := heldOthers[0].id
		spinPC := k.NewContext(nil).(*platformContext)
		spinAC := arch.New(arch.Host)
		testutil.SetTestTarget(&spinAC.StateData().Regs, testutil.AddrOfSpinLoop())
		spinErr := make(chan error, 1)
		spinRunning := true
		go func() {
			_, _, err := spinPC.Switch(nil, mm, spinAC, -1)
			spinErr <- err
		}()
		defer func() {
			if spinRunning {
				spinPC.Interrupt()
				<-spinErr
			}
		}()
		waitForCondition(t, 5*time.Second, "unrelated spinner to enter guest user mode", func() bool {
			cpu := spinPC.cpu.Load()
			return cpu != nil && cpu.active.get() != nil && cpu.state.Load() == vCPUUser|vCPUGuest
		})
		spinCPU := spinPC.cpu.Load()
		exitsBefore := spinCPU.userExits.Load()

		wPinnedOther := newTestWaiter()
		wPinnedOtherDone := make(chan struct{})
		go func() {
			defer close(wPinnedOtherDone)
			if c := m.getForUser(wPinnedOther, false /* preempted */, pinnedTargetID); c != nil {
				m.Put(c)
			}
		}()
		defer func() {
			wPinnedOther.interrupted.Store(true)
			wPinnedOther.wake()
			<-wPinnedOtherDone
		}()
		waitForCondition(t, 5*time.Second, "pinned-only waiter and preemptor", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.preemptorDone != nil && m.pinnedUserWaiters() == 1 && m.unpinnedUserWaiters() == 0
		})

		time.Sleep(5 * preemptWaiterInterval)
		if got := spinCPU.userExits.Load(); got != exitsBefore {
			t.Errorf("unrelated spinning vCPU %d was kicked while only pinned waiter on vCPU %d waited: userExits %d -> %d", spinCPU.id, pinnedTargetID, exitsBefore, got)
		}
		if got := spinCPU.preemptedExit.Load(); got != 0 {
			t.Errorf("unrelated spinning vCPU %d had preemptedExit=%d, want 0", spinCPU.id, got)
		}
		wPinnedOther.interrupted.Store(true)
		wPinnedOther.wake()
		<-wPinnedOtherDone

		// Queue a pinned waiter directly targeting spinCPU.id (still with
		// unpinnedDemand == 0) and verify runPreemptor kicks spinCPU.
		wPinnedSpinGot := make(chan int, 1)
		wPinnedSpinDone := make(chan struct{})
		go func() {
			defer close(wPinnedSpinDone)
			c := m.getForUser(newTestWaiter(), false /* preempted */, spinCPU.id)
			wPinnedSpinGot <- c.id
			m.Put(c)
		}()
		defer func() {
			spinPC.Interrupt()
			<-wPinnedSpinDone
		}()
		select {
		case err := <-spinErr:
			spinRunning = false
			if err != platform.ErrContextInterrupt {
				t.Fatalf("pinned kick of spinner: got %v, want %v", err, platform.ErrContextInterrupt)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("runPreemptor did not kick spinning vCPU %d for pinned waiter", spinCPU.id)
		}
		if gotID := <-wPinnedSpinGot; gotID != spinCPU.id {
			t.Fatalf("pinned waiter got vCPU %d, want %d", gotID, spinCPU.id)
		}
		<-wPinnedSpinDone
		releaseOthers()

		// Subtest 3: Wait for runPreemptor from Subtest 2 to exit so it cannot
		// reclaim boundCPU before tryFastGet/getForUser run. Then verify that
		// an unpinned caller whose OS thread is bound to a vCPU with a queued
		// pinned waiter fails tryFastGet(-1), acquires a different free vCPU in
		// getForUser, and hands off boundCPU; also verify detachVCPULocked
		// exits guest mode directly when called on a vCPUGuest vCPU.
		waitForCondition(t, 5*time.Second, "preemptor to exit before Subtest 3", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.preemptorDone == nil
		})
		func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			boundCPU := m.Get()
			boundID := boundCPU.id
			pw := newTestWaiter()
			// Temporarily suppress runPreemptor startup so enqueueWaiterLocked
			// makes zero allocations/syscalls and boundCPU stays bound in
			// vCPUGuest when tryFastGet(-1) runs.
			m.mu.Lock()
			origStop := m.preemptorStop
			m.preemptorStop = nil
			m.mu.Unlock()
			restoreStop := sync.OnceFunc(func() {
				m.mu.Lock()
				m.preemptorStop = origStop
				m.mu.Unlock()
			})
			defer restoreStop()

			bluepill(boundCPU)
			m.Put(boundCPU)
			if got := boundCPU.state.Load(); got != vCPUGuest {
				redpill()
				t.Fatalf("boundCPU state after uncontended Put = %d, want %d", got, vCPUGuest)
			}

			m.mu.Lock()
			_, _ = m.enqueueWaiterLocked(pw, false /* preempted */, boundID)
			m.mu.Unlock()
			defer func() {
				m.mu.Lock()
				if pw.queued {
					m.dequeuePinnedWaiterLocked(pw, boundCPU)
				}
				if pw.grantedCPU == boundCPU && boundCPU.handedOff {
					pw.grantedCPU = nil
					boundCPU.handedOff = false
				}
				m.mu.Unlock()
			}()
			if got := boundCPU.state.Load(); got != vCPUGuest {
				redpill()
				t.Fatalf("boundCPU exited guest mode before tryFastGet(-1): state=%d", got)
			}
			if got := m.tryFastGet(-1); got != nil {
				m.Put(got)
				t.Fatalf("tryFastGet(-1) succeeded on vCPU %d despite queued pinned waiter", boundID)
			}
			restoreStop()

			gotOther := m.getForUser(newTestWaiter(), false /* preempted */, -1)
			if gotOther == nil {
				t.Fatalf("unpinned getForUser returned nil with other vCPUs free")
			}
			if gotOther.id == boundID {
				m.Put(gotOther)
				t.Fatalf("unpinned getForUser took vCPU %d despite queued pinned waiter", boundID)
			}
			m.mu.Lock()
			handed := pw.grantedCPU
			if handed == boundCPU && boundCPU.handedOff {
				pw.grantedCPU = nil
				boundCPU.handedOff = false
			}
			m.mu.Unlock()
			m.Put(gotOther)
			if handed != boundCPU {
				t.Fatalf("pinned waiter grantedCPU=%v, want boundCPU (id=%d)", handed, boundID)
			}

			// Directly verify detachVCPULocked exits guest mode on a vCPUGuest
			// old vCPU and clears m.vCPUsByTID[tid].
			tid := hosttid.Current()
			dc := m.Get()
			bluepill(dc)
			m.Put(dc)
			m.mu.Lock()
			if got := dc.state.Load(); got != vCPUGuest {
				m.mu.Unlock()
				redpill()
				t.Fatalf("dc state before detachVCPULocked = %d, want %d", got, vCPUGuest)
			}
			detachExitsBefore := dc.guestExits.Load()
			m.detachVCPULocked(dc, tid)
			detachedTID := dc.ownerTID
			detachedMap := m.vCPUsByTID[tid]
			m.mu.Unlock()
			if got := dc.guestExits.Load(); got <= detachExitsBefore {
				t.Fatalf("detachVCPULocked did not redpill: guestExits %d -> %d", detachExitsBefore, got)
			}
			if got := dc.state.Load(); got != vCPUReady {
				t.Fatalf("dc state after detachVCPULocked = %d, want %d", got, vCPUReady)
			}
			if detachedTID != 0 || detachedMap != nil {
				t.Fatalf("after detachVCPULocked: ownerTID=%d mapEntry=%v, want 0 nil", detachedTID, detachedMap)
			}
		}()
		assertMachineQueuesClean(t, m)

		// Subtest 4: End-to-end Switch(..., rseqCPU >= 0) preferredCPU routing
		// with >=2 free vCPUs (forcing tryFastGet miss by binding this thread
		// to a different vCPU first), plus runPreemptor idle vCPUReady reclaim.
		routePC := k.NewContext(nil).(*platformContext)
		otherPC := k.NewContext(nil).(*platformContext)
		routeAC := arch.New(arch.Host)
		otherAC := arch.New(arch.Host)
		testutil.SetTestTarget(&routeAC.StateData().Regs, testutil.AddrOfSyscallLoop())
		testutil.SetTestTarget(&otherAC.StateData().Regs, testutil.AddrOfSyscallLoop())

		_, _, err := routePC.Switch(nil, mm, routeAC, 0)
		if err != platform.ErrContextCPUPreempted {
			t.Fatalf("initial rseq Switch got %v, want %v", err, platform.ErrContextCPUPreempted)
		}
		wantCPU := routePC.LastCPUNumber()
		routeOtherID := (int(wantCPU) + 1) % m.userVCPUs
		// Touch the machine with another context, bind this thread to a
		// different vCPU, then retry routePC with rseqCPU == wantCPU while at
		// least 2 user vCPUs are free.
		if _, _, err := otherPC.Switch(nil, mm, otherAC, -1); err != nil {
			t.Fatalf("otherPC Switch failed: %v", err)
		}
		func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			if oc := m.getForUser(newTestWaiter(), false /* preempted */, routeOtherID); oc != nil {
				redpill()
				m.Put(oc)
			}
			if _, _, err := routePC.Switch(nil, mm, routeAC, wantCPU); err != nil {
				t.Fatalf("preferredCPU rseq retry Switch(cpu=%d) got %v, want nil", wantCPU, err)
			}
		}()
		if gotCPU := routePC.LastCPUNumber(); gotCPU != wantCPU {
			t.Fatalf("preferredCPU rseq retry ran on CPU %d, want %d", gotCPU, wantCPU)
		}

		// Verify runPreemptor's idle vCPUReady reclaim path hands off an idle
		// ready vCPU to a queued waiter even if handoffFreeUserVCPUsLocked was
		// not run.
		reclaimCPU := m.Get()
		redpill()
		m.Put(reclaimCPU)
		reclaimW := newTestWaiter()
		m.mu.Lock()
		reclaimStop, reclaimDone := m.enqueueWaiterLocked(reclaimW, false /* preempted */, reclaimCPU.id)
		m.mu.Unlock()
		if reclaimDone != nil {
			go m.runPreemptor(reclaimStop, reclaimDone)
		}
		defer func() {
			m.mu.Lock()
			if reclaimW.queued {
				m.dequeuePinnedWaiterLocked(reclaimW, reclaimCPU)
			}
			if reclaimW.grantedCPU != nil {
				reclaimW.grantedCPU.handedOff = false
				reclaimW.grantedCPU = nil
			}
			m.mu.Unlock()
		}()
		waitForCondition(t, 5*time.Second, "runPreemptor to reclaim idle vCPUReady", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return reclaimW.grantedCPU == reclaimCPU && reclaimCPU.handedOff
		})
		m.mu.Lock()
		reclaimCPU.handedOff = false
		reclaimW.grantedCPU = nil
		m.mu.Unlock()

		// Verify runPreemptor advances its unpinned round-robin cursor across
		// multiple spinning vCPUs even when a pinned waiter is active on
		// another vCPU.
		if m.userVCPUs >= 3 {
			heldRR, _, releaseRR := holdHostUserVCPUs(m, m.userVCPUs-2)
			defer releaseRR()

			var rrCtxs [2]*platformContext
			var rrErrs [2]chan error
			var rrRunning [2]bool
			defer func() {
				for i := range rrCtxs {
					if rrRunning[i] {
						rrCtxs[i].Interrupt()
						<-rrErrs[i]
					}
				}
			}()
			for i := 0; i < 2; i++ {
				pc := k.NewContext(nil).(*platformContext)
				rrCtxs[i] = pc
				ac := arch.New(arch.Host)
				testutil.SetTestTarget(&ac.StateData().Regs, testutil.AddrOfSpinLoop())
				ch := make(chan error, 1)
				rrErrs[i] = ch
				rrRunning[i] = true
				go func() {
					_, _, err := pc.Switch(nil, mm, ac, -1)
					ch <- err
				}()
				waitForCondition(t, 5*time.Second, "round-robin spinner to enter guest", func() bool {
					cpu := pc.cpu.Load()
					return cpu != nil && cpu.active.get() != nil && cpu.state.Load() == vCPUUser|vCPUGuest
				})
			}

			// Queue a pinned waiter on heldRR[0] alongside a single unpinned
			// waiter; wait for spinner A to be kicked, restart it, and verify
			// spinner B is also kicked when a second unpinned waiter arrives.
			rrPin := newTestWaiter()
			rrPinDone := make(chan struct{})
			go func() {
				defer close(rrPinDone)
				if c := m.getForUser(rrPin, false /* preempted */, heldRR[0].id); c != nil {
					m.Put(c)
				}
			}()
			defer func() {
				rrPin.interrupted.Store(true)
				rrPin.wake()
				<-rrPinDone
			}()
			waitForCondition(t, 5*time.Second, "pinned waiter on heldRR[0]", func() bool {
				return heldRR[0].pinnedWaitersCount.Load() == 1
			})

			kicked := [2]bool{}
			for round := 0; round < 6 && !(kicked[0] && kicked[1]); round++ {
				wDone := make(chan struct{})
				go func() {
					defer close(wDone)
					c := m.Get()
					m.Put(c)
				}()
				var idx int
				select {
				case err := <-rrErrs[0]:
					rrRunning[0] = false
					if err != platform.ErrContextInterrupt {
						t.Fatalf("round %d spinner 0 got %v, want %v", round, err, platform.ErrContextInterrupt)
					}
					idx = 0
				case err := <-rrErrs[1]:
					rrRunning[1] = false
					if err != platform.ErrContextInterrupt {
						t.Fatalf("round %d spinner 1 got %v, want %v", round, err, platform.ErrContextInterrupt)
					}
					idx = 1
				case <-time.After(10 * time.Second):
					t.Fatalf("round %d: timed out waiting for round-robin spinner kick", round)
				}
				<-wDone
				kicked[idx] = true
				if !(kicked[0] && kicked[1]) {
					pc := rrCtxs[idx]
					pc.PrepareSleep()
					ac := arch.New(arch.Host)
					testutil.SetTestTarget(&ac.StateData().Regs, testutil.AddrOfSpinLoop())
					rrRunning[idx] = true
					go func() {
						_, _, err := pc.Switch(nil, mm, ac, -1)
						rrErrs[idx] <- err
					}()
					waitForCondition(t, 5*time.Second, "restarted spinner to enter guest", func() bool {
						cpu := pc.cpu.Load()
						return cpu != nil && cpu.active.get() != nil && cpu.state.Load() == vCPUUser|vCPUGuest
					})
				}
			}
			for i := range rrCtxs {
				if rrRunning[i] {
					rrCtxs[i].Interrupt()
					<-rrErrs[i]
					rrRunning[i] = false
				}
			}
			rrPin.interrupted.Store(true)
			rrPin.wake()
			<-rrPinDone
			releaseRR()
			if !kicked[0] || !kicked[1] {
				t.Errorf("round-robin preemption only kicked spinners %v, want both [true true]", kicked)
			}
		}
		assertMachineQueuesClean(t, m)
	}, func(*vCPU) bool {
		return false
	})
}

// TestSingleVCPUReservedPriority verifies that when userVCPUs == maxVCPUs (no
// dedicated reserved vCPU), getForPageTables is prioritized ahead of queued
// user waiters and wakes runPreemptor to preempt a spinning user vCPU.
func TestSingleVCPUReservedPriority(t *testing.T) {
	kvmTest(t, func(k *KVM) {
		m := k.machine
		as := newMappedAddressSpace(t, k)
		defer as.Release()
		mm := &testMemoryManager{as: as}

		origUser, origMax, origByID := m.userVCPUs, m.maxVCPUs, m.vCPUsByID
		m.userVCPUs = 1
		m.maxVCPUs = 1
		m.vCPUsByID = origByID[:1]
		defer func() {
			// Wait for runPreemptor to exit before restoring slice/count fields
			// so -race never observes a write racing with preemptDemandSplit.
			waitForCondition(t, 5*time.Second, "single-vCPU preemptor to exit before restore", func() bool {
				m.mu.RLock()
				defer m.mu.RUnlock()
				return m.preemptorDone == nil
			})
			m.userVCPUs = origUser
			m.maxVCPUs = origMax
			m.vCPUsByID = origByID
		}()

		// Part 1: getForPageTables takes priority over a queued normal user
		// waiter when vCPU 0 is released.
		_, _, releaseHold := holdHostUserVCPUs(m, 1)
		defer releaseHold()

		normalGot := make(chan struct{})
		normalDone := make(chan struct{})
		go func() {
			defer close(normalDone)
			c := m.getForUser(newTestWaiter(), false /* preempted */, -1)
			close(normalGot)
			m.Put(c)
		}()
		defer func() {
			releaseHold()
			<-normalDone
		}()
		waitForCondition(t, 5*time.Second, "normal waiter to queue on single vCPU", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.normalWaiters.count == 1
		})

		ptGot := make(chan struct{})
		ptRelease := make(chan struct{})
		closePTRelease := sync.OnceFunc(func() { close(ptRelease) })
		ptPriorityDone := make(chan struct{})
		go func() {
			defer close(ptPriorityDone)
			c := m.getForPageTables()
			if c.id != 0 {
				t.Errorf("single-vCPU getForPageTables returned vCPU %d, want 0", c.id)
			}
			close(ptGot)
			<-ptRelease
			m.putForPageTables(c)
		}()
		defer func() {
			closePTRelease()
			releaseHold()
			<-ptPriorityDone
		}()
		waitForCondition(t, 5*time.Second, "getForPageTables to queue on single vCPU", func() bool {
			return m.reservedWaiters() == 1
		})

		releaseHold()
		select {
		case <-ptGot:
		case <-normalGot:
			t.Fatalf("normal user waiter acquired single vCPU ahead of getForPageTables")
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for getForPageTables priority on single vCPU")
		}
		closePTRelease()
		<-ptPriorityDone
		<-normalDone

		// Wait for runPreemptor from Part 1 to exit so Part 2 non-vacuously
		// verifies that getForPageTables itself starts runPreemptor.
		waitForCondition(t, 5*time.Second, "preemptor to exit before Part 2", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.preemptorDone == nil
		})

		// Part 2: getForPageTables alone wakes runPreemptor and preempts a
		// spinning user vCPU.
		pc := k.NewContext(nil).(*platformContext)
		ac := arch.New(arch.Host)
		testutil.SetTestTarget(&ac.StateData().Regs, testutil.AddrOfSpinLoop())

		stopSpin := make(chan struct{})
		closeStopSpin := sync.OnceFunc(func() { close(stopSpin) })
		spinDone := make(chan struct{})
		go func() {
			defer close(spinDone)
			for {
				select {
				case <-stopSpin:
					return
				default:
				}
				if _, _, err := pc.Switch(nil, mm, ac, -1); err != nil && err != platform.ErrContextInterrupt {
					t.Errorf("single-vCPU spinner failed: %v", err)
					return
				}
			}
		}()
		defer func() {
			closeStopSpin()
			pc.Interrupt()
			<-spinDone
		}()

		waitForCondition(t, 5*time.Second, "single-vCPU spinner to enter guest", func() bool {
			cpu := pc.cpu.Load()
			return cpu != nil && cpu.active.get() != nil && cpu.state.Load() == vCPUUser|vCPUGuest
		})

		ptDone := make(chan struct{})
		go func() {
			defer close(ptDone)
			c := m.getForPageTables()
			if c.id != 0 {
				t.Errorf("single-vCPU getForPageTables returned vCPU %d, want 0", c.id)
			}
			m.putForPageTables(c)
		}()
		if !waitOrFail(t, ptDone, 10*time.Second, "single-vCPU getForPageTables") {
			closeStopSpin()
			pc.Interrupt()
			<-spinDone
			<-ptDone
			return
		}

		closeStopSpin()
		pc.Interrupt()
		<-spinDone
		assertMachineQueuesClean(t, m)
	}, func(*vCPU) bool {
		return false
	})
}

// TestPreemptedWaitersFIFOAndSyscallSkip verifies FIFO ordering within
// preemptedWaiters, verifies scanVCPUForPreemption skips advancing userExits,
// and verifies that runPreemptor kicks a spinning vCPU without kicking
// actively syscalling contexts.
func TestPreemptedWaitersFIFOAndSyscallSkip(t *testing.T) {
	kvmTest(t, func(k *KVM) {
		m := k.machine
		as := newMappedAddressSpace(t, k)
		defer as.Release()
		mm := &testMemoryManager{as: as}

		// Part 1: FIFO ordering within preemptedWaiters.
		_, releaseAll, releaseAllDone := holdHostUserVCPUs(m, m.userVCPUs)
		defer releaseAllDone()

		p1Got := make(chan struct{})
		p1Release := make(chan struct{})
		closeP1 := sync.OnceFunc(func() { close(p1Release) })
		p1Done := make(chan struct{})
		go func() {
			defer close(p1Done)
			c := m.getForUser(newTestWaiter(), true /* preempted */, -1)
			close(p1Got)
			<-p1Release
			m.Put(c)
		}()
		defer func() {
			closeP1()
			releaseAllDone()
			<-p1Done
		}()
		waitForCondition(t, 5*time.Second, "p1 to queue", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.preemptedWaiters.count == 1
		})

		p2Got := make(chan struct{})
		p2Done := make(chan struct{})
		go func() {
			defer close(p2Done)
			c := m.getForUser(newTestWaiter(), true /* preempted */, -1)
			close(p2Got)
			m.Put(c)
		}()
		defer func() {
			closeP1()
			releaseAllDone()
			<-p2Done
		}()
		waitForCondition(t, 5*time.Second, "p2 to queue", func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.preemptedWaiters.count == 2
		})

		releaseAll <- struct{}{}
		select {
		case <-p1Got:
		case <-p2Got:
			t.Fatalf("second preempted waiter acquired vCPU ahead of first")
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for first preempted waiter")
		}
		closeP1()
		select {
		case <-p2Got:
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for second preempted waiter")
		}
		<-p1Done
		<-p2Done
		releaseAllDone()
		assertMachineQueuesClean(t, m)

		// Part 2: Direct check that scanVCPUForPreemption skips a vCPU whose
		// userExits advances between consecutive ticks, and respects
		// kickAllowed == false without clearing the snapshot tick.
		var dummyAS addressSpace
		synth := &vCPU{}
		synth.active.set(&dummyAS)
		setTestSwitchingToUser(synth)
		synth.state.Store(vCPUUser | vCPUGuest)
		synth.userExits.Store(10)
		var snap preemptSnapshot
		if m.scanVCPUForPreemption(synth, &snap, 2, true) {
			t.Fatalf("first scan unexpectedly kicked vCPU")
		}
		if snap.tick != 2 || snap.exits != 10 {
			t.Fatalf("after first scan: snap=%+v, want {tick:2 exits:10}", snap)
		}
		synth.userExits.Store(11)
		if m.scanVCPUForPreemption(synth, &snap, 3, true) {
			t.Fatalf("scan kicked vCPU despite advancing userExits")
		}
		if snap.tick != 3 || snap.exits != 11 {
			t.Fatalf("after advancing scan: snap=%+v, want {tick:3 exits:11}", snap)
		}
		if m.scanVCPUForPreemption(synth, &snap, 4, false) {
			t.Fatalf("scan kicked vCPU despite kickAllowed=false")
		}
		if snap.tick != 4 || snap.exits != 11 {
			t.Fatalf("after kickAllowed=false scan: snap=%+v, want {tick:4 exits:11}", snap)
		}

		// Part 3: End-to-end check that runPreemptor kicks a spinning vCPU
		// without issuing preemption kicks to actively syscalling contexts.
		if m.userVCPUs < 2 {
			return
		}
		_, _, releaseOthers := holdHostUserVCPUs(m, m.userVCPUs-2)
		defer releaseOthers()

		spinPC := k.NewContext(nil).(*platformContext)
		spinAC := arch.New(arch.Host)
		testutil.SetTestTarget(&spinAC.StateData().Regs, testutil.AddrOfSpinLoop())
		spinErr := make(chan error, 1)
		spinRunning := true
		go func() {
			_, _, err := spinPC.Switch(nil, mm, spinAC, -1)
			spinErr <- err
		}()
		defer func() {
			if spinRunning {
				spinPC.Interrupt()
				<-spinErr
			}
		}()

		waitForCondition(t, 5*time.Second, "spinner to enter guest user mode", func() bool {
			cpu := spinPC.cpu.Load()
			return cpu != nil && cpu.active.get() != nil && cpu.state.Load() == vCPUUser|vCPUGuest
		})

		const numSyscallers = 3
		stopSys := make(chan struct{})
		closeStopSys := sync.OnceFunc(func() { close(stopSys) })
		var (
			sysCount       atomicbitops.Int32
			sysPreempted   atomicbitops.Int32
			stoppingSignal atomicbitops.Bool
			sysWG          sync.WaitGroup
		)
		sysPCs := make([]*platformContext, numSyscallers)
		sysWG.Add(numSyscallers)
		for i := 0; i < numSyscallers; i++ {
			pc := k.NewContext(nil).(*platformContext)
			sysPCs[i] = pc
			ac := arch.New(arch.Host)
			testutil.SetTestTarget(&ac.StateData().Regs, testutil.AddrOfSyscallLoop())
			go func() {
				defer sysWG.Done()
				for {
					select {
					case <-stopSys:
						return
					default:
					}
					_, _, err := pc.Switch(nil, mm, ac, -1)
					if err == nil {
						sysCount.Add(1)
					} else if err == platform.ErrContextInterrupt {
						if !stoppingSignal.Load() {
							sysPreempted.Add(1)
						}
					} else {
						t.Errorf("syscaller failed: %v", err)
						return
					}
				}
			}()
		}
		defer func() {
			stoppingSignal.Store(true)
			closeStopSys()
			for _, pc := range sysPCs {
				pc.Interrupt()
			}
			sysWG.Wait()
		}()

		select {
		case err := <-spinErr:
			spinRunning = false
			if err != platform.ErrContextInterrupt {
				t.Fatalf("spinner Switch: got %v, want %v", err, platform.ErrContextInterrupt)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for spinner to be preempted")
		}
		stoppingSignal.Store(true)
		closeStopSys()
		for _, pc := range sysPCs {
			pc.Interrupt()
		}
		sysWG.Wait()
		if spinPC.nonPreemptedRuns != maxNonPreemptedBurst {
			t.Errorf("spinner nonPreemptedRuns=%d, want %d", spinPC.nonPreemptedRuns, maxNonPreemptedBurst)
		}
		if sysCount.Load() == 0 {
			t.Errorf("expected syscalling contexts to complete syscalls alongside spinner")
		}
		if got := sysPreempted.Load(); got >= sysCount.Load() {
			t.Errorf("syscalling contexts preempted too frequently: sysPreempted=%d sysCount=%d", got, sysCount.Load())
		}
		releaseOthers()
		assertMachineQueuesClean(t, m)
	}, func(*vCPU) bool {
		return false
	})
}

// TestPutRedpillBehavior verifies that Put keeps the vCPU in guest mode when
// uncontended (including when only reserved page-table waiters exist on
// multi-vCPU hosts) and exits guest mode when eligible user waiters are
// present.
func TestPutRedpillBehavior(t *testing.T) {
	kvmTest(t, func(k *KVM) {
		m := k.machine

		// Uncontended Put leaves a guest-mode vCPU in vCPUGuest. Keep this
		// goroutine locked to the OS thread across Put so the cleanup redpill
		// runs on the exact thread still in guest mode.
		runtime.LockOSThread()
		c := m.Get()
		bluepill(c)
		if got := c.state.Load(); got != vCPUUser|vCPUGuest {
			m.Put(c)
			runtime.UnlockOSThread()
			t.Fatalf("after bluepill: got state %d, want %d", got, vCPUUser|vCPUGuest)
		}
		m.Put(c)
		if got := c.state.Load(); got != vCPUGuest {
			t.Errorf("uncontended Put state: got %d, want %d", got, vCPUGuest)
		}
		redpill()
		runtime.UnlockOSThread()

		// On multi-vCPU hosts, a reserved page-table waiter must not force
		// user Put to redpill out of guest mode.
		if m.userVCPUs < m.maxVCPUs {
			runtime.LockOSThread()
			c = m.Get()
			bluepill(c)
			m.mu.Lock()
			m.incWaitersLocked(waiterShiftReserved, waiterFieldMask, waiterUnitReserved)
			m.mu.Unlock()
			exitsBefore := c.guestExits.Load()
			m.Put(c)
			m.mu.Lock()
			m.decWaitersLocked(waiterShiftReserved, waiterFieldMask, waiterUnitReserved)
			m.mu.Unlock()
			if got := c.state.Load(); got != vCPUGuest {
				t.Errorf("Put with reserved-only waiter on multi-vCPU host: state=%d, want %d", got, vCPUGuest)
			}
			if got := c.guestExits.Load(); got != exitsBefore {
				t.Errorf("Put with reserved-only waiter triggered redpill: guestExits %d -> %d", exitsBefore, got)
			}
			redpill()
			runtime.UnlockOSThread()
		}

		// Pinned waiters on a different vCPU must not force Put(c) to redpill
		// out of guest mode.
		if m.userVCPUs >= 2 {
			runtime.LockOSThread()
			c = m.Get()
			otherID := (c.id + 1) % m.userVCPUs
			otherCPU := m.vCPUsByID[otherID]
			bluepill(c)
			m.mu.Lock()
			otherCPU.pinnedWaitersCount.Add(1)
			m.incWaitersLocked(waiterShiftPinned, waiterFieldMask, waiterUnitPinned)
			m.mu.Unlock()
			exitsBefore := c.guestExits.Load()
			m.Put(c)
			m.mu.Lock()
			m.decWaitersLocked(waiterShiftPinned, waiterFieldMask, waiterUnitPinned)
			otherCPU.pinnedWaitersCount.Add(-1)
			m.mu.Unlock()
			if got := c.state.Load(); got != vCPUGuest {
				t.Errorf("Put with pinned waiter on other vCPU: state=%d, want %d", got, vCPUGuest)
			}
			if got := c.guestExits.Load(); got != exitsBefore {
				t.Errorf("Put with pinned waiter on other vCPU triggered redpill: guestExits %d -> %d", exitsBefore, got)
			}
			redpill()
			runtime.UnlockOSThread()
		}

		// Direct check of putContended's redpill: with c.handedOff == true and
		// m.mu uncontended, putSlow returns immediately without any futex
		// syscall, so Put(c) exits guest mode if and only if putContended calls
		// redpill() itself.
		runtime.LockOSThread()
		c = m.Get()
		bluepill(c)
		m.mu.Lock()
		c.handedOff = true
		m.incWaitersLocked(waiterShiftUser, waiterFieldMask, waiterUnitUser)
		m.mu.Unlock()
		directExitsBefore := c.guestExits.Load()
		m.Put(c)
		directExitsAfter := c.guestExits.Load()
		directStateAfter := c.state.Load()
		m.mu.Lock()
		m.decWaitersLocked(waiterShiftUser, waiterFieldMask, waiterUnitUser)
		c.handedOff = false
		m.mu.Unlock()
		redpill()
		runtime.UnlockOSThread()
		if directExitsAfter <= directExitsBefore || directStateAfter != vCPUReady {
			t.Fatalf("putContended did not redpill before putSlow: state=%d guestExits %d -> %d", directStateAfter, directExitsBefore, directExitsAfter)
		}

		// Contended Put exits guest mode so the handed-off vCPU is vCPUReady
		// and does not block the waiter waiting for a host syscall.
		_, _, releaseOthers := holdHostUserVCPUs(m, m.userVCPUs-1)
		defer releaseOthers()

		c = m.Get()
		cPut := false
		putC := func() {
			if !cPut {
				cPut = true
				m.Put(c)
			}
		}
		defer putC()

		waiterDone := make(chan struct{})
		go func() {
			defer close(waiterDone)
			wc := m.Get()
			m.Put(wc)
		}()
		defer func() {
			putC()
			releaseOthers()
			<-waiterDone
		}()
		waitForCondition(t, 5*time.Second, "waiter to queue", func() bool {
			return m.totalUserWaiters() == 1
		})

		// Enter guest mode only after the waiter is confirmed queued so Put
		// observes both vCPUGuest and a queued waiter.
		bluepill(c)
		if got := c.state.Load(); got != vCPUUser|vCPUGuest {
			t.Fatalf("before contended Put: got state %d, want %d", got, vCPUUser|vCPUGuest)
		}
		exitsBefore := c.guestExits.Load()
		putC()
		if got := c.guestExits.Load(); got <= exitsBefore {
			t.Errorf("contended Put did not redpill: guestExits %d -> %d", exitsBefore, got)
		}

		select {
		case <-waiterDone:
		case <-time.After(5 * time.Second):
			t.Fatalf("contended Put did not wake waiter promptly")
		}
		releaseOthers()
		assertMachineQueuesClean(t, m)
	}, func(*vCPU) bool {
		return false
	})
}

// TestOversubscribedSwitchSpinStress runs heavily oversubscribed spinning and
// syscalling platformContexts concurrently to verify progress and clean state
// under real KVM preemption and concurrent Put handoffs.
func TestOversubscribedSwitchSpinStress(t *testing.T) {
	kvmTest(t, func(k *KVM) {
		m := k.machine
		as := newMappedAddressSpace(t, k)
		defer as.Release()
		mm := &testMemoryManager{as: as}

		// Leave at most 4 user vCPUs active so the test always heavily
		// oversubscribes regardless of host core count.
		activeVCPUs := min(4, m.userVCPUs)
		_, _, releaseOthers := holdHostUserVCPUs(m, m.userVCPUs-activeVCPUs)
		defer releaseOthers()

		const (
			numSpinners    = 12
			numSyscallers  = 12
			targetSyscalls = 30
		)

		stop := make(chan struct{})
		closeStop := sync.OnceFunc(func() { close(stop) })
		var spinWG, sysWG sync.WaitGroup
		spinContexts := make([]*platformContext, numSpinners)
		sysContexts := make([]*platformContext, numSyscallers)

		spinWG.Add(numSpinners)
		for i := 0; i < numSpinners; i++ {
			pc := k.NewContext(nil).(*platformContext)
			spinContexts[i] = pc
			ac := arch.New(arch.Host)
			testutil.SetTestTarget(&ac.StateData().Regs, testutil.AddrOfSpinLoop())
			go func() {
				defer spinWG.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					if _, _, err := pc.Switch(nil, mm, ac, -1); err != nil && err != platform.ErrContextInterrupt {
						t.Errorf("spinner Switch failed: %v", err)
						return
					}
				}
			}()
		}

		sysWG.Add(numSyscallers)
		for i := 0; i < numSyscallers; i++ {
			pc := k.NewContext(nil).(*platformContext)
			sysContexts[i] = pc
			ac := arch.New(arch.Host)
			testutil.SetTestTarget(&ac.StateData().Regs, testutil.AddrOfSyscallLoop())
			go func() {
				defer sysWG.Done()
				for completed := 0; completed < targetSyscalls; {
					select {
					case <-stop:
						return
					default:
					}
					_, _, err := pc.Switch(nil, mm, ac, -1)
					if err == nil {
						completed++
					} else if err != platform.ErrContextInterrupt {
						t.Errorf("syscaller Switch failed: %v", err)
						return
					}
				}
			}()
		}

		finished := make(chan struct{})
		go func() {
			sysWG.Wait()
			close(finished)
		}()
		_ = waitOrFail(t, finished, 30*time.Second, "syscalling contexts under oversubscribed spinners")

		closeStop()
		for _, pc := range spinContexts {
			pc.Interrupt()
		}
		for _, pc := range sysContexts {
			pc.Interrupt()
		}
		spinWG.Wait()
		<-finished
		releaseOthers()

		assertMachineQueuesClean(t, m)
	}, func(*vCPU) bool {
		return false
	})
}

func TestMain(m *testing.M) {
	cpuid.Initialize()
	dummyFPState = fpu.NewState()
	os.Exit(m.Run())
}
