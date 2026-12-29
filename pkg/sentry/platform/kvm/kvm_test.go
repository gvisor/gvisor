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

func TestMachineGetPutWithWaiters(t *testing.T) {
	previousProcs := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(previousProcs)

	desc, err := platformdesc.Lookup("kvm")
	if err != nil {
		t.Fatalf("error looking up platform: %v", err)
	}
	deviceFile, err := desc.OpenDevice("")
	if err != nil {
		t.Fatalf("opening KVM device: %v", err)
	}
	k, err := New(deviceFile, Config{})
	if err != nil {
		t.Fatalf("creating KVM instance: %v", err)
	}

	acquired := make(chan struct{}, k.machine.userVCPUs)
	release := make(chan struct{})
	var holders sync.WaitGroup
	for range k.machine.userVCPUs {
		holders.Go(func() {
			cpu := k.machine.Get()
			acquired <- struct{}{}
			<-release
			k.machine.Put(cpu)
		})
	}
	for range k.machine.userVCPUs {
		<-acquired
	}

	const numWaiters = 3
	var waitersWG sync.WaitGroup
	for range numWaiters {
		waitersWG.Go(func() {
			cpu := k.machine.Get()
			k.machine.Put(cpu)
		})
	}
	deadline := time.Now().Add(60 * time.Second)
	for k.machine.availableWaiters.Load() < numWaiters {
		if time.Now().After(deadline) {
			t.Errorf("timed out waiting for %d waiters to block (got %d)", numWaiters, k.machine.availableWaiters.Load())
			break
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	holdersDone := make(chan struct{})
	go func() {
		defer close(holdersDone)
		holders.Wait()
	}()
	holdersOK := waitOrFail(t, holdersDone, 60*time.Second, "releasing held vCPUs")
	waitersDone := make(chan struct{})
	go func() {
		defer close(waitersDone)
		waitersWG.Wait()
	}()
	waitersOK := waitOrFail(t, waitersDone, 60*time.Second, "waking waiting callers")
	if !holdersOK || !waitersOK {
		// Avoid destroying the machine while workers may still be accessing it.
		return
	}
	k.machine.Destroy()
	if got := k.machine.availableWaiters.Load(); got != 0 {
		t.Errorf("available waiters after all workers returned: got %d, want 0", got)
	}
}

// TestMachineGetWaitersDoNotPinOSThreads verifies that goroutines blocked in
// machine.Get() park in the Go scheduler rather than occupying one host OS
// thread per waiter, both when all user vCPUs are held in host mode and when an
// idle vCPU has a guest exit in progress.
func TestMachineGetWaitersDoNotPinOSThreads(t *testing.T) {
	previousProcs := runtime.GOMAXPROCS(2)
	defer runtime.GOMAXPROCS(previousProcs)

	const numWaiters = 24

	t.Run("HeldInHostMode", func(t *testing.T) {
		desc, err := platformdesc.Lookup("kvm")
		if err != nil {
			t.Fatalf("error looking up platform: %v", err)
		}
		deviceFile, err := desc.OpenDevice("")
		if err != nil {
			t.Fatalf("opening KVM device: %v", err)
		}
		k, err := New(deviceFile, Config{MaxVCPUs: 2}) // 1 user vCPU + 1 reserved vCPU.
		if err != nil {
			t.Fatalf("creating KVM instance: %v", err)
		}

		acquired := make(chan struct{})
		release := make(chan struct{})
		holderDone := make(chan struct{})
		go func() {
			defer close(holderDone)
			cpu := k.machine.Get()
			close(acquired)
			<-release
			k.machine.Put(cpu)
		}()
		<-acquired

		beforeTasks, err := os.ReadDir("/proc/self/task")
		if err != nil {
			close(release)
			<-holderDone
			k.machine.Destroy()
			t.Fatalf("reading /proc/self/task: %v", err)
		}

		var waitersWG sync.WaitGroup
		for range numWaiters {
			waitersWG.Go(func() {
				cpu := k.machine.Get()
				k.machine.Put(cpu)
			})
		}
		deadline := time.Now().Add(60 * time.Second)
		for k.machine.availableWaiters.Load() < numWaiters {
			if time.Now().After(deadline) {
				t.Errorf("timed out waiting for %d waiters to block (got %d)", numWaiters, k.machine.availableWaiters.Load())
				break
			}
			time.Sleep(time.Millisecond)
		}
		k.machine.acquireMu.Lock()
		k.machine.acquireMu.Unlock()
		afterTasks, err := os.ReadDir("/proc/self/task")
		if err != nil {
			t.Errorf("reading /proc/self/task with waiters blocked: %v", err)
		} else if grew := len(afterTasks) - len(beforeTasks); grew >= numWaiters/2 {
			t.Errorf("blocking %d waiters spawned %d host OS threads (before=%d after=%d)", numWaiters, grew, len(beforeTasks), len(afterTasks))
		}

		close(release)
		holderOK := waitOrFail(t, holderDone, 60*time.Second, "releasing held vCPU")
		waitersDone := make(chan struct{})
		go func() {
			defer close(waitersDone)
			waitersWG.Wait()
		}()
		waitersOK := waitOrFail(t, waitersDone, 60*time.Second, "waking waiting callers")
		if holderOK && waitersOK {
			k.machine.Destroy()
		}
	})

	t.Run("IdleGuestExitPending", func(t *testing.T) {
		desc, err := platformdesc.Lookup("kvm")
		if err != nil {
			t.Fatalf("error looking up platform: %v", err)
		}
		deviceFile, err := desc.OpenDevice("")
		if err != nil {
			t.Fatalf("opening KVM device: %v", err)
		}
		k, err := New(deviceFile, Config{MaxVCPUs: 2}) // 1 user vCPU + 1 reserved vCPU.
		if err != nil {
			t.Fatalf("creating KVM instance: %v", err)
		}

		// Initialize the sole user vCPU, then place it into idle
		// vCPUGuest|vCPUWaiter under a synthetic TID not in vCPUsByTID so a
		// pending guest exit is simulated without sending any bounce signal.
		c := k.machine.Get()
		origTID := c.state.Load() >> vCPUTIDShift
		k.machine.Put(c)
		k.machine.vCPUsByTID.CompareAndSwap(origTID, c, nil)
		const fakeTID = uint64(1)
		c.state.Store((fakeTID << vCPUTIDShift) | vCPUGuest | vCPUWaiter)

		beforeTasks, err := os.ReadDir("/proc/self/task")
		if err != nil {
			c.state.Store((fakeTID << vCPUTIDShift) | vCPUReady)
			k.machine.Destroy()
			t.Fatalf("reading /proc/self/task: %v", err)
		}

		var waitersWG sync.WaitGroup
		for range numWaiters {
			waitersWG.Go(func() {
				cpu := k.machine.Get()
				k.machine.Put(cpu)
			})
		}
		deadline := time.Now().Add(60 * time.Second)
		for k.machine.availableWaiters.Load() < numWaiters {
			if time.Now().After(deadline) {
				t.Errorf("timed out waiting for %d waiters to block (got %d)", numWaiters, k.machine.availableWaiters.Load())
				break
			}
			time.Sleep(time.Millisecond)
		}
		// Acquiring acquireMu ensures every waiter has exited the critical
		// section into either the single BounceToHost call or cond.Wait.
		k.machine.acquireMu.Lock()
		bouncing := len(k.machine.bouncingVCPUs) > 0 && k.machine.bouncingVCPUs[0]
		k.machine.acquireMu.Unlock()
		if !bouncing {
			t.Errorf("expected bouncingVCPUs[0] to be true while guest exit is pending")
		}
		time.Sleep(20 * time.Millisecond)

		afterTasks, err := os.ReadDir("/proc/self/task")
		if err != nil {
			t.Errorf("reading /proc/self/task with pending guest exit: %v", err)
		} else if grew := len(afterTasks) - len(beforeTasks); grew >= numWaiters/2 {
			t.Errorf("pending guest exit with %d waiters spawned %d host OS threads (before=%d after=%d)", numWaiters, grew, len(beforeTasks), len(afterTasks))
		}

		// Complete the simulated guest exit and verify all waiters drain.
		c.state.Swap((fakeTID << vCPUTIDShift) | vCPUReady)
		c.notify()
		waitersDone := make(chan struct{})
		go func() {
			defer close(waitersDone)
			waitersWG.Wait()
		}()
		if waitOrFail(t, waitersDone, 60*time.Second, "waking waiters after pending guest exit") {
			k.machine.Destroy()
		}
	})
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
		if got := c.state.Load(); got&vCPUStateMask != vCPUUser {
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
		if got := c.state.Load(); got&vCPUStateMask != vCPUUser {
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
		m := c.machine
		// Lock to this thread so that m.Get() always gives us the same vCPU,
		// since applicationTest() => kvmTest() assumes that we return holding
		// c.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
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
			m.Put(c)
			randomSleep()
			if c2 := m.Get(); c != c2 {
				t.Fatalf("machine.Get() changed vCPUs from %p to %p", c, c2)
			}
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

// TestSingleVCPU verifies that two goroutines sharing a single vCPU do not
// deadlock when exiting guest mode and releasing the vCPU.
func TestSingleVCPU(t *testing.T) {
	// Create the machine.
	desc, err := platformdesc.Lookup("kvm")
	if err != nil {
		t.Fatalf("error looking up platform: %v", err)
	}
	deviceFile, err := desc.OpenDevice("")
	if err != nil {
		t.Fatalf("error opening device file: %v", err)
	}
	k, err := New(deviceFile, Config{
		MaxVCPUs: 1,
	})
	if err != nil {
		t.Fatalf("error creating KVM instance: %v", err)
	}

	// Ping-pong the single vCPU between two goroutines. The test verifies
	// forward progress and that exiting guest mode does not deadlock.
	stopC := make(chan struct{})
	var doneWG sync.WaitGroup
	var iterations atomicbitops.Uint64
	var wakeC [2]chan struct{}
	for i := range wakeC {
		wakeC[i] = make(chan struct{}, 1)
	}
	for i := range wakeC {
		doneWG.Add(1)
		go func(i int) {
			defer doneWG.Done()
			for {
				// Multiple ready channels in a select statement are chosen
				// from randomly, so have a separate non-blocking receive from
				// stopC first to ensure that it's honored in deterministic
				// time.
				select {
				case <-stopC:
					return
				default:
				}
				select {
				case <-stopC:
					return
				case <-wakeC[i]:
					c := k.machine.Get()
					bluepill(c)
					iterations.Add(1)
					wakeC[1-i] <- struct{}{}
					k.machine.Put(c)
				}
			}
		}(i)
	}
	wakeC[0] <- struct{}{}
	time.Sleep(500 * time.Millisecond)
	mid := iterations.Load()
	time.Sleep(500 * time.Millisecond)
	end := iterations.Load()
	if mid == 0 {
		t.Error("no ping-pong iterations completed on single vCPU")
	} else if end <= mid {
		t.Errorf("single vCPU ping-pong stalled at %d iterations", end)
	}
	close(stopC)
	done := make(chan struct{})
	go func() {
		defer close(done)
		doneWG.Wait()
	}()
	if waitOrFail(t, done, 60*time.Second, "stopping single vCPU ping-pong") {
		k.machine.Destroy()
	}
}

// TestQueuedGetNotStarvedByGuestModeReuse verifies that a queued Get caller
// makes progress even when another thread continuously acquires, enters guest
// mode, and releases the sole user vCPU.
func TestQueuedGetNotStarvedByGuestModeReuse(t *testing.T) {
	desc, err := platformdesc.Lookup("kvm")
	if err != nil {
		t.Fatalf("error looking up platform: %v", err)
	}
	deviceFile, err := desc.OpenDevice("")
	if err != nil {
		t.Fatalf("error opening device file: %v", err)
	}
	k, err := New(deviceFile, Config{
		MaxVCPUs: 2, // 1 user vCPU + 1 reserved vCPU.
	})
	if err != nil {
		t.Fatalf("error creating KVM instance: %v", err)
	}

	stopBusy := make(chan struct{})
	holderAcquired := make(chan struct{})
	waiterQueued := make(chan struct{})
	busyDone := make(chan struct{})
	go func() {
		defer close(busyDone)
		// Hold the sole user vCPU in host mode until the second caller is
		// queued in Get(), then enter guest mode and Put() so the contended
		// guest-mode release path is deterministically exercised before
		// continuing the busy guest-mode loop.
		c := k.machine.Get()
		close(holderAcquired)
		<-waiterQueued
		bluepill(c)
		k.machine.Put(c)

		for {
			select {
			case <-stopBusy:
				return
			default:
			}
			c := k.machine.Get()
			bluepill(c)
			k.machine.Put(c)
		}
	}()
	<-holderAcquired

	waiterDone := make(chan struct{})
	go func() {
		defer close(waiterDone)
		for range 50 {
			c := k.machine.Get()
			bluepill(c)
			k.machine.Put(c)
		}
	}()
	deadline := time.Now().Add(30 * time.Second)
	for k.machine.availableWaiters.Load() < 1 {
		if time.Now().After(deadline) {
			t.Errorf("timed out waiting for second caller to queue in Get()")
			break
		}
		time.Sleep(time.Millisecond)
	}
	k.machine.acquireMu.Lock()
	k.machine.acquireMu.Unlock()
	close(waiterQueued)

	waiterOK := waitOrFail(t, waiterDone, 30*time.Second, "queued Get against busy guest-mode thread")
	close(stopBusy)
	busyOK := waitOrFail(t, busyDone, 30*time.Second, "stopping busy guest-mode thread")
	if waiterOK && busyOK {
		k.machine.Destroy()
	}
}

// TestGetLast verifies when getLast reuses the given vCPU, and when it falls
// back to Get.
func TestGetLast(t *testing.T) {
	// setup creates a machine, and locks the subtest to one thread. It returns
	// the TID of that thread.
	setup := func(t *testing.T, userVCPUs int) (*machine, uint64) {
		t.Helper()
		desc, err := platformdesc.Lookup("kvm")
		if err != nil {
			t.Fatalf("error looking up platform: %v", err)
		}
		deviceFile, err := desc.OpenDevice("")
		if err != nil {
			t.Fatalf("opening KVM device: %v", err)
		}
		k, err := New(deviceFile, Config{MaxVCPUs: userVCPUs + 1})
		if err != nil {
			t.Fatalf("creating KVM instance: %v", err)
		}
		t.Cleanup(k.machine.Destroy)
		if k.machine.userVCPUs != userVCPUs {
			t.Skipf("got %d user vCPUs, need %d", k.machine.userVCPUs, userVCPUs)
		}
		runtime.LockOSThread()
		t.Cleanup(runtime.UnlockOSThread)
		return k.machine, uint64(unix.Gettid())
	}

	// getPut acquires and releases a vCPU on the current thread.
	getPut := func(m *machine) *vCPU {
		c := m.Get()
		m.Put(c)
		return c
	}

	// getPutOnOtherThread does the same on a thread that stays alive until the
	// test ends, so that the kernel can't reuse its TID.
	getPutOnOtherThread := func(t *testing.T, m *machine) *vCPU {
		vCPUs := make(chan *vCPU)
		done := make(chan struct{})
		t.Cleanup(func() { close(done) })
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			vCPUs <- getPut(m)
			<-done
		}()
		return <-vCPUs
	}

	// checkGetLast calls getLast(last) and checks the vCPU that it returns.
	checkGetLast := func(t *testing.T, m *machine, last, want *vCPU) {
		t.Helper()
		got := m.getLast(last)
		state := got.state.Load()
		m.Put(got)
		if got != want {
			t.Errorf("getLast returned vCPU %d, want %d", got.id, want.id)
		}
		if tid := uint64(unix.Gettid()); state&vCPUUser == 0 || state>>vCPUTIDShift != tid {
			t.Errorf("getLast returned a vCPU in state %#x, want vCPUUser set and TID %d", state, tid)
		}
	}

	t.Run("Nil", func(t *testing.T) {
		m, _ := setup(t, 2)
		checkGetLast(t, m, nil, getPut(m))
	})

	// Without its map entry, Get can't find the vCPU of this thread and returns
	// an unused one. This shows whether getLast used its argument.
	t.Run("OwnedSkipsMap", func(t *testing.T) {
		m, tid := setup(t, 2)
		own := getPut(m)
		m.vCPUsByTID.CompareAndSwap(tid, own, nil)
		checkGetLast(t, m, own, own)
	})

	t.Run("OwnedReadyYieldsToWaiters", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			waiters func(*machine) *atomicbitops.Int32
		}{
			{"User", func(m *machine) *atomicbitops.Int32 { return &m.availableWaiters }},
			{"Reserved", func(m *machine) *atomicbitops.Int32 { return &m.reservedWaiters }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				m, tid := setup(t, 2)
				own := getPut(m)
				m.vCPUsByTID.CompareAndSwap(tid, own, nil)
				tc.waiters(m).Add(1)
				defer tc.waiters(m).Add(-1)
				checkGetLast(t, m, own, m.vCPUsByID[1])
			})
		}
	})

	// A thread in guest mode must get the vCPU that it runs on, even if callers
	// are queued. Only the state says that the thread is in guest mode, because
	// a signal could end real guest mode at any time.
	t.Run("OwnedGuestIgnoresWaiters", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			waiters func(*machine) *atomicbitops.Int32
		}{
			{"User", func(m *machine) *atomicbitops.Int32 { return &m.availableWaiters }},
			{"Reserved", func(m *machine) *atomicbitops.Int32 { return &m.reservedWaiters }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				m, tid := setup(t, 2)
				own := getPut(m)
				m.vCPUsByTID.CompareAndSwap(tid, own, nil)
				own.state.Store(tid<<vCPUTIDShift | vCPUGuest)
				tc.waiters(m).Add(1)
				got := m.getLast(own)
				state := got.state.Load()
				tc.waiters(m).Add(-1)
				// Clear vCPUGuest, or Destroy waits for a guest exit.
				own.state.Store(tid<<vCPUTIDShift | vCPUReady)
				if got != own {
					m.Put(got)
					t.Errorf("getLast returned vCPU %d, want %d", got.id, own.id)
					return
				}
				if want := tid<<vCPUTIDShift | vCPUUser | vCPUGuest; state != want {
					t.Errorf("getLast returned vCPU in state %#x, want %#x", state, want)
				}
				runtime.UnlockOSThread() // Undo the thread lock from getLast.
			})
		}
	})

	t.Run("OwnedByOtherThread", func(t *testing.T) {
		m, _ := setup(t, 2)
		own := getPut(m)
		other := getPutOnOtherThread(t, m)
		if other == own {
			t.Fatalf("both threads got vCPU %d", own.id)
		}
		checkGetLast(t, m, other, own)
	})

	t.Run("OwnedByOtherThreadWithWaiters", func(t *testing.T) {
		t.Run("Guest", func(t *testing.T) {
			m, tid := setup(t, 2)
			own := getPut(m)
			other := getPutOnOtherThread(t, m)
			if other == own {
				t.Fatalf("both threads got vCPU %d", own.id)
			}
			own.state.Store(tid<<vCPUTIDShift | vCPUGuest)
			m.availableWaiters.Add(1)
			// Holding acquireMu verifies that the vCPUsByTID fast path reclaims
			// own without falling through to getSlow.
			m.acquireMu.Lock()
			got := m.getLast(other)
			m.acquireMu.Unlock()
			state := got.state.Load()
			m.availableWaiters.Add(-1)
			// Clear vCPUGuest, or Destroy waits for a guest exit.
			own.state.Store(tid<<vCPUTIDShift | vCPUReady)
			if got != own {
				m.Put(got)
				t.Errorf("getLast returned vCPU %d, want %d", got.id, own.id)
				return
			}
			if want := tid<<vCPUTIDShift | vCPUUser | vCPUGuest; state != want {
				t.Errorf("getLast returned vCPU in state %#x, want %#x", state, want)
			}
			runtime.UnlockOSThread() // Undo the thread lock from getLast.
		})

		t.Run("Ready", func(t *testing.T) {
			m, _ := setup(t, 2)
			other := getPut(m)
			ready := make(chan *vCPU)
			start := make(chan bool, 1)
			type result struct {
				cpu   *vCPU
				state uint64
				tid   uint64
			}
			done := make(chan result, 1)
			exited := make(chan struct{})
			go func() {
				defer close(exited)
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()
				own := getPut(m)
				ready <- own
				if !<-start {
					return
				}
				got := m.getLast(other)
				state := got.state.Load()
				tid := uint64(unix.Gettid())
				done <- result{cpu: got, state: state, tid: tid}
				m.Put(got)
			}()
			t.Cleanup(func() {
				close(start)
				<-exited
			})
			own := <-ready
			if other == own {
				t.Fatalf("both threads got vCPU %d", own.id)
			}
			m.availableWaiters.Add(1)
			defer m.availableWaiters.Add(-1)
			// Holding acquireMu blocks getSlow so a fast-path reuse would
			// return immediately instead of yielding.
			m.acquireMu.Lock()
			start <- true
			select {
			case res := <-done:
				m.acquireMu.Unlock()
				t.Fatalf("getLast reused vCPU %d on fast path while waiters were queued", res.cpu.id)
			case <-time.After(10 * time.Millisecond):
			}
			m.acquireMu.Unlock()
			res := <-done
			if res.cpu != own {
				t.Errorf("getLast returned vCPU %d, want %d", res.cpu.id, own.id)
			}
			if res.state&vCPUUser == 0 || res.state>>vCPUTIDShift != res.tid {
				t.Errorf("getLast returned vCPU in state %#x, want vCPUUser set and TID %d", res.state, res.tid)
			}
		})
	})

	// With one user vCPU, each thread steals it from the other.
	t.Run("Stolen", func(t *testing.T) {
		m, tid := setup(t, 1)
		c := getPut(m)
		if stolen := getPutOnOtherThread(t, m); stolen != c {
			t.Fatalf("other thread got vCPU %d, want %d", stolen.id, c.id)
		}
		otherTID := c.state.Load() >> vCPUTIDShift
		checkGetLast(t, m, c, c)
		if got := m.vCPUsByTID.Load(tid); got != c {
			t.Errorf("vCPUsByTID[%d] = %p, want %p", tid, got, c)
		}
		if got := m.vCPUsByTID.Load(otherTID); got != nil {
			t.Errorf("vCPUsByTID[%d] = vCPU %d, want nil", otherTID, got.id)
		}
	})
}

// TestExactTIDReuseWithConcurrentBounce verifies that concurrent bounce(true)
// transitions on a thread's vCPU do not cause exact-TID reuse to fail and
// orphan vCPUs in vCPUsByTID.
func TestExactTIDReuseWithConcurrentBounce(t *testing.T) {
	desc, err := platformdesc.Lookup("kvm")
	if err != nil {
		t.Fatalf("error looking up platform: %v", err)
	}
	deviceFile, err := desc.OpenDevice("")
	if err != nil {
		t.Fatalf("error opening device file: %v", err)
	}
	k, err := New(deviceFile, Config{
		MaxVCPUs: 4,
	})
	if err != nil {
		t.Fatalf("error creating KVM instance: %v", err)
	}
	defer k.machine.Destroy()

	stopC := make(chan struct{})
	var wg sync.WaitGroup
	// Bouncer goroutine repeatedly forces guest exits on all user vCPUs.
	wg.Go(func() {
		for {
			select {
			case <-stopC:
				return
			default:
			}
			for _, c := range k.machine.vCPUsByID[:k.machine.userVCPUs] {
				c.BounceToHost()
			}
		}
	})

	// Worker goroutines repeatedly acquire, enter guest mode, and release vCPUs.
	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() {
			for range 500 {
				c := k.machine.Get()
				bluepill(c)
				k.machine.Put(c)
			}
		})
	}
	workers.Wait()
	close(stopC)
	wg.Wait()

	// Verify every allocated user vCPU appears in vCPUsByTID exactly once.
	seen := make(map[*vCPU]struct{})
	entries := 0
	for _, c := range k.machine.vCPUsByTID.RangeRepeatable {
		entries++
		seen[c] = struct{}{}
	}
	k.machine.acquireMu.Lock()
	used := k.machine.usedVCPUs
	k.machine.acquireMu.Unlock()
	if entries != used || len(seen) != used {
		t.Errorf("vCPUsByTID entries=%d distinct=%d, want usedVCPUs=%d", entries, len(seen), used)
	}
}

func TestInvalidMaxVCPUs(t *testing.T) {
	desc, err := platformdesc.Lookup("kvm")
	if err != nil {
		t.Fatalf("error looking up platform: %v", err)
	}
	deviceFile, err := desc.OpenDevice("")
	if err != nil {
		t.Fatalf("error opening device file: %v", err)
	}
	defer deviceFile.Close()
	parked := false
	if _, err := New(deviceFile, Config{
		MaxVCPUs: -1,
		ParkFD:   func(int) { parked = true },
	}); err == nil {
		t.Fatal("New succeeded with a negative Config.MaxVCPUs")
	}
	if parked {
		t.Fatal("New called ParkFD for an invalid Config.MaxVCPUs")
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
	pas, err := k.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		t.Fatalf("can't create new address space: %v", err)
	}
	as = pas.(*addressSpace)
	// See applicationTest.
	applyPhysicalRegions(func(pr physicalRegion) bool {
		as.pageTables.Map(hostarch.Addr(pr.virtual), pr.length, pagetables.MapOpts{
			AccessType: hostarch.AnyAccess,
			User:       true,
		}, pr.physical)
		return true // Keep iterating.
	})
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
		for c.state.Load()&vCPUStateMask != vCPUUser|vCPUGuest {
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

		// Get does not return a reserved vCPU. The goroutine releases the
		// vCPU before it sends the ID, so that the check below sees a free
		// vCPU that can run application code.
		gotID := make(chan int, 1)
		go func() {
			c := m.Get()
			m.Put(c)
			gotID <- c.id
		}()
		select {
		case id := <-gotID:
			t.Errorf("Get returned vCPU %d while all vCPUs that can run application code were in use", id)
		case <-time.After(100 * time.Millisecond):
		}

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

		for tid, c := range m.vCPUsByTID.RangeRepeatable {
			if c.id >= m.userVCPUs {
				t.Errorf("reserved vCPU %d is in vCPUsByTID for TID %d", c.id, tid)
			}
		}

		// Release the vCPUs first: a page table update that timed out then
		// completes, and only then is as released.
		stop()
		<-finished
		as.Release()
		select {
		case id := <-gotID:
			if id >= m.userVCPUs {
				t.Errorf("Get returned reserved vCPU %d", id)
			}
		case <-time.After(30 * time.Second):
			t.Errorf("Get did not return after vCPUs were released")
		}

		// With vCPUs that can run application code available, the
		// reserved vCPUs are not used.
		go func() {
			c := m.getForPageTables()
			m.putForPageTables(c)
			gotID <- c.id
		}()
		if id := <-gotID; id >= m.userVCPUs {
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

func TestMain(m *testing.M) {
	cpuid.Initialize()
	dummyFPState = fpu.NewState()
	os.Exit(m.Run())
}
