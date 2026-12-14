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

// Package ptrace provides a ptrace-based implementation of the platform
// interface. This is useful for development and testing purposes primarily,
// and runs on stock kernels without special permissions.
//
// In a nutshell, it works as follows:
//
// The creation of a new address space creates a new child process with a single
// thread which is traced by a single goroutine.
//
// A context is just a collection of temporary variables. Calling Switch on a
// context does the following:
//
//	Locks the runtime thread.
//
//	Looks up a traced subprocess thread for the current runtime thread. If
//	none exists, the dedicated goroutine is asked to create a new stopped
//	thread in the subprocess. This stopped subprocess thread is then traced
//	by the current thread and this information is stored for subsequent
//	switches.
//
//	The context is then bound with information about the subprocess thread
//	so that the context may be appropriately interrupted via a signal.
//
//	The requested operation is performed in the traced subprocess thread
//	(e.g. set registers, execute, return).
package ptrace

import (
	"math"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/abi/linux"
	pkgcontext "gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/hostmm"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/platform/interrupt"
	"gvisor.dev/gvisor/pkg/sync"
)

var (
	// stubStart is the link address for our stub, and determines the
	// maximum user address. This is valid only after a call to stubInit.
	//
	// We attempt to link the stub here, and adjust downward as needed.
	stubStart uintptr = stubInitAddress

	// stubEnd is the first byte past the end of the stub, as with
	// stubStart this is valid only after a call to stubInit.
	stubEnd uintptr

	// stubInitialized controls one-time stub initialization.
	stubInitialized sync.Once
)

type context struct {
	archContext
	platform.NoCPUNumbers

	// signalInfo is the signal info, if and when a signal is received.
	signalInfo linux.SignalInfo

	// fault is the fault info, if and when a fault is received.
	fault platform.Fault

	// interrupt is the interrupt context.
	interrupt interrupt.Forwarder

	// thread is the subprocess thread this context used for its last switch.
	thread atomic.Pointer[thread]
}

// NewContext implements platform.Platform.NewContext.
func (*PTrace) NewContext(ctx pkgcontext.Context) platform.Context {
	c := new(context)
	c.archContext.init(ctx)
	c.interrupt.Dst = c
	return c
}

// NotifyInterrupt implements interrupt.Receiver.NotifyInterrupt.
func (c *context) NotifyInterrupt() {
	if t := c.thread.Load(); t != nil {
		t.NotifyInterrupt()
	}
}

// Switch runs the provided context in the given address space.
func (c *context) Switch(ctx pkgcontext.Context, mm platform.MemoryManager, ac *arch.Context64, cpu int32) (*linux.SignalInfo, platform.Fault, error) {
	s := mm.AddressSpace().(*subprocess)
	for {
		c.fault = platform.Fault{}
		isSyscall, err := s.switchToApp(ctx, c, ac)
		if err != nil || isSyscall {
			return nil, platform.Fault{}, err
		}
		si := c.signalInfo
		if si.Signo == int32(linux.SIGSEGV) && si.Code == linux.SI_KERNEL && platform.TryCPUIDEmulate(ctx, mm, ac) {
			continue
		}
		return &si, c.fault, platform.ErrContextSignal
	}
}

// Interrupt interrupts the running guest application associated with this context.
func (c *context) Interrupt() {
	c.interrupt.NotifyInterrupt()
}

// Preempt implements platform.Context.Preempt.
func (c *context) Preempt() {}

// Release implements platform.Context.Release().
func (c *context) Release() {}

// FullStateChanged implements platform.Context.FullStateChanged.
func (c *context) FullStateChanged() {}

// PullFullState implements platform.Context.PullFullState.
func (c *context) PullFullState(as platform.AddressSpace, ac *arch.Context64) error { return nil }

// PrepareSleep implements platform.Context.platform.PrepareSleep.
func (*context) PrepareSleep() {}

// PrepareUninterruptibleSleep implements
// platform.Context.platform.PrepareUninterruptibleSleep.
func (*context) PrepareUninterruptibleSleep() {}

// PrepareStop implements platform.Context.PrepareStop.
func (*context) PrepareStop() {}

// PrepareExecve implements platform.Context.PrepareExecve.
func (*context) PrepareExecve() {}

// PrepareExit implements platform.Context.PrepareExit.
func (*context) PrepareExit() {}

// PTrace represents a collection of ptrace subprocesses.
type PTrace struct {
	platform.MMapMinAddr
	platform.NoCPUPreemptionDetection
	platform.UseHostGlobalMemoryBarrier
	platform.NoCPUNumbers
}

// New returns a new ptrace-based implementation of the platform interface.
func New() (*PTrace, error) {
	return NewWithOptions(platform.Options{})
}

// NewWithOptions returns a new ptrace-based implementation of the platform interface with custom options.
func NewWithOptions(opts platform.Options) (*PTrace, error) {
	mbCh := hostmm.Probe(false)
	stubInitialized.Do(func() {
		configureAddressSpace()

		// Initialize the stub.
		stubInit()
		opts.StartupTimer.Reached("ptrace stub initialized")

		// Create the master process for the global pool. This must be
		// done before initializing any other processes.
		master, err := newSubprocess(createStub)
		if err != nil {
			// Should never happen.
			panic("unable to initialize ptrace master: " + err.Error())
		}
		opts.StartupTimer.Reached("ptrace master process created")

		// Set the master on the globalPool.
		globalPool.master = master
	})
	opts.StartupTimer.Reached("waiting for membarrier")
	memBarrier := <-mbCh
	opts.StartupTimer.Reached("host membarrier probed")
	return &PTrace{
		UseHostGlobalMemoryBarrier: platform.UseHostGlobalMemoryBarrier{MemBarrier: memBarrier},
	}, nil
}

// SupportsAddressSpaceIO implements platform.Platform.SupportsAddressSpaceIO.
func (*PTrace) SupportsAddressSpaceIO() bool {
	return false
}

// ReportsExactFaultAccess implements platform.Platform.ReportsExactFaultAccess.
// A patched SIGSYS implies an instruction fetch without a hardware record.
// For actual faults, nativeFault reads the original host signal frame.
func (*PTrace) ReportsExactFaultAccess() bool {
	return false
}

// MapUnit implements platform.Platform.MapUnit.
func (*PTrace) MapUnit() uint64 {
	// The host kernel manages page tables and arbitrary-sized mappings
	// have effectively the same cost.
	return 0
}

// MaxUserAddress returns the first address that may not be used by user
// applications.
func (*PTrace) MaxUserAddress() hostarch.Addr {
	return hostarch.Addr(stubStart - faultStackReserve)
}

// NewAddressSpace returns a new subprocess.
func (p *PTrace) NewAddressSpace(opts platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return newSubprocess(globalPool.master.createStub)
}

// ConcurrencyCount implements platform.Platform.ConcurrencyCount.
func (*PTrace) ConcurrencyCount() int {
	return math.MaxInt
}

type constructor struct{}

func (*constructor) New(opts platform.Options) (platform.Platform, error) {
	return NewWithOptions(opts)
}

func init() {
	platform.Register("ptrace", &constructor{})
}
