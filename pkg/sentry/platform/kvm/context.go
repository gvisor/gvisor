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
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	pkgcontext "gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/ring0"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/platform/interrupt"
)

// platformContext is an implementation of the platform context.
//
// This is a thin wrapper around the machine.
type platformContext struct {
	// Hot per-Switch fields packed into the first cache line.

	// machine is the parent machine, and is immutable.
	machine *machine

	// interrupt is the interrupt platformContext.
	interrupt interrupt.Forwarder

	// cpu is the vCPU currently held by this context (or retained from the
	// last completed switch), or nil while waiting for a user vCPU or after an
	// interrupted slow-path switch.
	cpu atomic.Pointer[vCPU]

	// rseqCleanEpoch is the rseqPreemptEpoch observed on rseqCleanCPU when
	// rseqClean was set. Accessed only on this context's task goroutine.
	rseqCleanEpoch uint64

	// lastUsedCPU is the last CPU ID used by this platformContext.
	lastUsedCPU atomicbitops.Int32

	// rseqCleanCPU is the vCPU ID recorded when rseqClean was set. Accessed
	// only on this context's task goroutine.
	rseqCleanCPU int32

	// rseqClean is true when the last Switch returned ErrContextCPUPreempted
	// without entering user mode. Accessed only on this context's task
	// goroutine.
	rseqClean bool

	// nonPreemptedRuns counts consecutive Switch calls in the normal tier under
	// vCPU contention without sleeping. Reaching maxNonPreemptedBurst queues
	// the next Switch in the preempted tier. Accessed only on this context's
	// task goroutine.
	nonPreemptedRuns uint8

	// Cold fields accessed only under vCPU contention or on signal/fault exits.

	// waiter is the per-context queue node used when blocking for a user vCPU.
	waiter userWaiter

	// info is the linux.SignalInfo cached for this platformContext.
	info linux.SignalInfo
}

// maxNonPreemptedBurst is the maximum number of consecutive non-preempted
// Switch calls a context takes in the normal tier under contention before
// yielding one turn to the preempted tier.
const maxNonPreemptedBurst = 16

// NotifyInterrupt implements interrupt.Receiver.NotifyInterrupt.
//
// +checkescape:hard
func (c *platformContext) NotifyInterrupt() {
	if cpu := c.cpu.Load(); cpu != nil {
		cpu.NotifyInterrupt()
		return
	}
	// Context is waiting for (or transitioning into) a user vCPU. Mark the
	// waiter interrupted and wake it, then re-load c.cpu to close the Dekker
	// window with Switch publishing c.cpu.
	_ = c.waiter.interrupted.Swap(true)
	c.waiter.wake()
	if cpu := c.cpu.Load(); cpu != nil {
		cpu.NotifyInterrupt()
	}
}

// tryCPUIDError indicates that CPUID emulation should occur.
type tryCPUIDError struct{}

// Error implements error.Error.
func (tryCPUIDError) Error() string { return "cpuid emulation failed" }

// Switch runs the provided platformContext in the given address space.
func (c *platformContext) Switch(ctx pkgcontext.Context, mm platform.MemoryManager, ac *arch.Context64, rseqCPU int32) (*linux.SignalInfo, hostarch.AccessType, error) {
	as := mm.AddressSpace()
	localAS := as.(*addressSpace)

restart:
	preempted := c.nonPreemptedRuns >= maxNonPreemptedBurst
	rseqClean := c.rseqClean
	if rseqClean {
		c.rseqClean = false
	}
	preferredCPU := -1
	if !preempted && rseqClean && rseqCPU == c.rseqCleanCPU {
		preferredCPU = int(rseqCPU)
	}

	var cpu *vCPU
	if !preempted || !c.machine.hasPreemptDemand() {
		cpu = c.machine.tryFastGet(preferredCPU)
	}
	if cpu != nil {
		if c.cpu.Load() != cpu {
			c.cpu.Store(cpu)
		}
		// Enable interrupts (i.e. calls to vCPU.Notify).
		if !c.interrupt.Enable() {
			c.machine.Put(cpu) // Already preempted.
			return nil, hostarch.NoAccess, platform.ErrContextInterrupt
		}
	} else {
		// Slow/contended path: clear c.cpu and reset waiter interrupt state
		// before enabling interrupts so NotifyInterrupt wakes getForUser.
		if c.cpu.Load() != nil {
			c.cpu.Store(nil)
		}
		if c.waiter.interrupted.Load() {
			c.waiter.interrupted.Store(false)
		}
		c.waiter.drainWake()
		if !c.interrupt.Enable() {
			return nil, hostarch.NoAccess, platform.ErrContextInterrupt
		}

		cpu = c.machine.getForUser(&c.waiter, preempted, preferredCPU)
		if cpu == nil {
			c.interrupt.Disable()
			return nil, hostarch.NoAccess, platform.ErrContextInterrupt
		}

		// Publish cpu with a sequentially consistent Swap before re-checking
		// interrupted to pair with NotifyInterrupt.
		_ = c.cpu.Swap(cpu)
		if c.waiter.interrupted.Load() {
			c.cpu.Store(nil)
			c.interrupt.Disable()
			c.machine.Put(cpu)
			return nil, hostarch.NoAccess, platform.ErrContextInterrupt
		}
	}
	if preempted {
		c.nonPreemptedRuns = 0
	}

	// If this CPU was last used to run a different context or if this context
	// last ran on a different CPU, then we've been preempted, unless this is
	// a clean retry after ErrContextCPUPreempted on the same CPU with no
	// intervening PreemptAllCPUs/PreemptCPU.
	last := cpu.lastCtx.Swap(c)
	c.lastUsedCPU.Store(int32(cpu.id))
	if rseqCPU >= 0 {
		if int32(cpu.id) != rseqCPU || (last != c && !(rseqClean && c.rseqCleanCPU == int32(cpu.id) && cpu.rseqPreemptEpoch.Load() == c.rseqCleanEpoch)) {
			c.rseqClean = true
			c.rseqCleanCPU = int32(cpu.id)
			c.rseqCleanEpoch = cpu.rseqPreemptEpoch.Load()

			c.interrupt.Disable()
			c.machine.Put(cpu)
			return nil, hostarch.NoAccess, platform.ErrContextCPUPreempted
		}
	}

	// Check registers before localAS.Touch below, which consumes any pending
	// TLB flush.
	regs := &ac.StateData().Regs
	if !checkUserRegs(regs, &c.info) {
		c.interrupt.Disable()
		c.machine.Put(cpu)
		return &c.info, hostarch.NoAccess, platform.ErrContextSignal
	}

	// Set the active address space.
	//
	// This must be done prior to the call to Touch below. If the address
	// space is invalidated between this line and the call below, we will
	// flag on entry anyways. When the active address space below is
	// cleared, it indicates that we don't need an explicit interrupt and
	// that the flush can occur naturally on the next user entry.
	cpu.active.set(localAS)

	// Prepare switch options.
	switchOpts := ring0.SwitchOpts{
		Registers:          regs,
		FloatingPointState: ac.FloatingPointData(),
		PageTables:         localAS.pageTables,
		Flush:              localAS.Touch(cpu),
		FullRestore:        ac.FullRestore(),
	}

	// Take the blue pill.
	at, err := cpu.switchToUser(switchOpts, &c.info)

	// Clear the address space.
	cpu.active.set(nil)

	// Increment the number of user exits.
	exitNum := cpu.userExits.Add(1)
	userExitCounter.Increment()

	// Update per-context preemption accounting before releasing the vCPU.
	isTryCPUID := false
	if err != nil && err == platform.ErrContextInterrupt && cpu.preemptedExit.Load() == exitNum {
		c.nonPreemptedRuns = maxNonPreemptedBurst
	} else {
		if err != nil {
			_, isTryCPUID = err.(tryCPUIDError)
		}
		if c.machine.hasPreemptDemand() {
			if !preempted {
				c.nonPreemptedRuns++
			}
		} else if c.nonPreemptedRuns != 0 {
			c.nonPreemptedRuns = 0
		}
	}

	// Disable interrupt forwarding before releasing cpu so a concurrent
	// Interrupt does not bounce the next context that acquires cpu.
	c.interrupt.Disable()
	c.machine.Put(cpu)

	if isTryCPUID {
		// Does emulation work for the CPUID?
		//
		// We have to put the current vCPU, because
		// TryCPUIDEmulate needs to read a user memory and it
		// has to lock mm.activeMu for that, but it can race
		// with as.invalidate that bonce all vcpu-s to gr0 and
		// is called under mm.activeMu too.
		if platform.TryCPUIDEmulate(ctx, mm, ac) {
			goto restart
		}
		// If not a valid CPUID, then the signal should be
		// delivered as is and the information is filled.
		err = platform.ErrContextSignal
	}
	return &c.info, at, err
}

// Interrupt interrupts the running context.
func (c *platformContext) Interrupt() {
	c.interrupt.NotifyInterrupt()
}

// Preempt implements platform.Context.Preempt.
//
// User vCPU preemption is handled directly by machine.runPreemptor whenever
// callers wait for a user vCPU.
func (c *platformContext) Preempt() {}

// Release implements platform.Context.Release().
func (c *platformContext) Release() {}

// FullStateChanged implements platform.Context.FullStateChanged.
func (c *platformContext) FullStateChanged() {}

// PullFullState implements platform.Context.PullFullState.
func (c *platformContext) PullFullState(as platform.AddressSpace, ac *arch.Context64) error {
	return nil
}

// PrepareSleep implements platform.Context.PrepareSleep.
func (c *platformContext) PrepareSleep() {
	c.nonPreemptedRuns = 0
	c.rseqClean = false
}

// PrepareUninterruptibleSleep implements
// platform.Context.PrepareUninterruptibleSleep.
func (c *platformContext) PrepareUninterruptibleSleep() {
	c.PrepareSleep()
}

// PrepareStop implements platform.Context.PrepareStop.
func (c *platformContext) PrepareStop() {
	c.PrepareSleep()
}

// PrepareExecve implements platform.Context.PrepareExecve.
func (c *platformContext) PrepareExecve() {
	c.PrepareSleep()
}

// PrepareExit implements platform.Context.PrepareExit.
func (*platformContext) PrepareExit() {}

// PrepareYield implements platform.Context.PrepareYield.
func (c *platformContext) PrepareYield() {
	c.nonPreemptedRuns = maxNonPreemptedBurst
	c.rseqClean = false
}

// LastCPUNumber implements platform.Context.LastCPUNumber.
func (c *platformContext) LastCPUNumber() int32 {
	return c.lastUsedCPU.Load()
}
