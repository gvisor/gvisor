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
	"fmt"
	"runtime"
	gosync "sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/hostsyscall"
	"gvisor.dev/gvisor/pkg/hosttid"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/metric"
	"gvisor.dev/gvisor/pkg/ring0"
	"gvisor.dev/gvisor/pkg/ring0/pagetables"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/sentry/platform/kvm/mmapfilter"
	ktime "gvisor.dev/gvisor/pkg/sentry/time"
	"gvisor.dev/gvisor/pkg/sighandling"
	"gvisor.dev/gvisor/pkg/sync"
)

// machine contains state associated with the VM as a whole.
type machine struct {
	// fd is the vm fd.
	fd int

	// machinePoolIndex is the index in the machinePool array.
	machinePoolIndex uint32

	// nextSlot is the next slot for setMemoryRegion.
	//
	// If nextSlot is ^uint32(0), then slots are currently being updated, and the
	// caller should retry.
	nextSlot atomicbitops.Uint32

	// upperSharedPageTables tracks the read-only shared upper of all the pagetables.
	upperSharedPageTables *pagetables.PageTables

	// kernel is the set of global structures.
	kernel ring0.Kernel

	// applicationCores is used to calculate userVCPUs.
	applicationCores int

	// acquireMu serializes the slow vCPU acquisition path and condition
	// variable waits. Uncontended exact-TID reuse and Put() remain lock-free.
	acquireMu sync.Mutex

	// available is notified under acquireMu when a user vCPU transitions to
	// vCPUReady while availableWaiters > 0.
	available sync.Cond

	// reservedAvailable is notified under acquireMu when any vCPU usable by
	// getForPageTables transitions to vCPUReady while reservedWaiters > 0.
	reservedAvailable sync.Cond

	// vCPUsByTID are the machine vCPUs.
	//
	// These are populated dynamically.
	vCPUsByTID vCPUsByTIDAtomicPtrMap

	// availableWaiters and reservedWaiters count goroutines currently waiting
	// for a vCPU in the slow path. Read lock-free on Get()/Put() fast paths so
	// uncontended callers incur zero atomic writes or mutex acquisitions.
	availableWaiters atomicbitops.Int32
	reservedWaiters  atomicbitops.Int32

	// vCPUsByID are the machine vCPUs, can be indexed by the vCPU's ID.
	vCPUsByID []*vCPU

	// usedVCPUs is the number of vCPUs that have been used from the
	// vCPUsByID pool.
	//
	// +checklocks:acquireMu
	usedVCPUs int

	// nextStealIdx rotates the slow-path scan over vCPUsByID[:usedVCPUs] for
	// fairer stealing.
	//
	// +checklocks:acquireMu
	nextStealIdx int

	// bouncingVCPUs[id] is true while a get() caller is running BounceToHost()
	// on user vCPU id to evict it from idle vCPUGuest. At most one waiter per
	// vCPU blocks synchronously in BounceToHost; additional waiters park on
	// sync.Cond so host OS thread count does not grow with the waiter queue.
	//
	// +checklocks:acquireMu
	bouncingVCPUs []bool

	// maxVCPUs is the number of vCPUs in the machine, including the vCPUs
	// that are reserved for page table updates.
	maxVCPUs int

	// userVCPUs is the number of vCPUs that can run application code:
	// vCPUsByID[:userVCPUs]. The vCPUs in vCPUsByID[userVCPUs:] are reserved
	// for page table updates (see getForPageTables). They are never in
	// vCPUsByTID, and they are free when their state is vCPUReady.
	userVCPUs int

	// maxSlots is the maximum number of memory slots supported by the machine.
	maxSlots int

	// tscControl checks whether cpu supports TSC scaling
	tscControl bool

	// usedSlots is the set of used physical addresses (not sorted).
	usedSlots []uintptr

	// useCPUNums indicates whether to enable the use vCPU numbers as CPU numbers.
	useCPUNums bool

	// tscOffset is the offset to apply to the guest TSC.
	tscOffset uint64

	// tscFrequency is the frequency in Hz at which the host TSC advances,
	// or zero if it could not be determined.
	tscFrequency uint64

	// shadowVDSO is a binary-patched copy of the host [vdso] mapped at vdsoVirt
	// in the guest page tables when tscOffset != 0.
	shadowVDSO []byte

	// vdsoVirt is the host virtual address of [vdso].
	vdsoVirt uintptr

	// tscOffsetHostVA and tscOffsetGuestVA are the pages returned by
	// time.EnableGuestAliasedOffset when tscOffset != 0, or zero otherwise.
	// The guest page tables map tscOffsetHostVA to the physical page backing
	// tscOffsetGuestVA.
	tscOffsetHostVA  uintptr
	tscOffsetGuestVA uintptr
}

// tidHasher is the hasher for vCPUsByTIDAtomicPtrMap.
type tidHasher struct{}

// Init initializes the tidHasher.
func (*tidHasher) Init() {}

// Hash returns the hash value for the given host TID.
//
// The host kernel assigns TIDs in order, so the TIDs of Sentry threads rarely
// collide in their low bits. Unlike the default hasher, this does not use SIMD
// instructions, which trap on arm64 when the Sentry runs in guest mode with
// FP/SIMD access disabled.
func (*tidHasher) Hash(tid uint64) uintptr {
	return uintptr(tid)
}

// Bits in vCPU.state:
const (
	// vCPUReady indicates that all low 32 state bits below are clear.
	vCPUReady = 0

	// vCPUUser indicates that the vCPU is in or about to enter user mode.
	vCPUUser = 1 << 0

	// vCPUGuest indicates the vCPU is in guest mode.
	vCPUGuest = 1 << 1

	// vCPUWaiter indicates that there is a waiter.
	//
	// If this is set, then notify must be called on any state transitions.
	vCPUWaiter = 1 << 2

	// vCPUTIDShift is the bit offset of the owning host TID in vCPU.state.
	vCPUTIDShift = 32

	// vCPUStateMask masks the lower 32 state bits in vCPU.state.
	vCPUStateMask = (uint64(1) << vCPUTIDShift) - 1
)

// Field values for the get_vcpu metric acquisition path used.
var (
	getVCPUAcquisitionFastReused = metric.FieldValue{"fast_reused"}
	getVCPUAcquisitionReused     = metric.FieldValue{"reused"}
	getVCPUAcquisitionUnused     = metric.FieldValue{"unused"}
	getVCPUAcquisitionStolen     = metric.FieldValue{"stolen"}
	getVCPUAcquisitionReserved   = metric.FieldValue{"reserved"}
)

var (
	// hostExitCounter is a metric that tracks how many times the sentry
	// performed a host to guest world switch.
	hostExitCounter = KVMProfiling.MustCreateNewUint64Metric(
		"/kvm/host_exits",
		metric.Uint64Metadata{
			Cumulative:  true,
			Description: "KVM host-to-guest world switch by Sentry.",
		})

	// userExitCounter is a metric that tracks how many times the sentry has
	// had an exit from userspace. Analogous to vCPU.userExits.
	userExitCounter = KVMProfiling.MustCreateNewUint64Metric(
		"/kvm/user_exits",
		metric.Uint64Metadata{
			Cumulative:  true,
			Description: "KVM sentry exits from userspace.",
		})

	// interruptCounter is a metric that tracks how many times execution returned
	// to the KVM host to handle a pending signal.
	interruptCounter = KVMProfiling.MustCreateNewUint64Metric(
		"/kvm/interrupts",
		metric.Uint64Metadata{
			Cumulative:  true,
			Description: "KVM signal handler invocations.",
		})

	// mmapCallCounter is a metric that tracks how many times the function
	// seccompMmapSyscall has been called.
	mmapCallCounter = KVMProfiling.MustCreateNewUint64Metric(
		"/kvm/mmap_calls",
		metric.Uint64Metadata{
			Cumulative:  true,
			Description: "KVM seccompMmapSyscall calls.",
		})

	// getVCPUCounter is a metric that tracks how many times different vCPU
	// acquisition paths are triggered.
	getVCPUCounter = KVMProfiling.MustCreateNewUint64Metric(
		"/kvm/get_vcpu",
		metric.Uint64Metadata{
			Cumulative:  true,
			Description: "KVM vCPU acquisitions per acquisition path.",
			Fields: []metric.Field{
				metric.NewField("acquisition_type", &getVCPUAcquisitionFastReused, &getVCPUAcquisitionReused, &getVCPUAcquisitionUnused, &getVCPUAcquisitionStolen, &getVCPUAcquisitionReserved),
			},
		})

	// asInvalidateDuration are durations of calling addressSpace.invalidate().
	asInvalidateDuration = KVMProfiling.MustCreateNewTimerMetric("/kvm/address_space_invalidate",
		metric.NewExponentialBucketer(15, uint64(time.Nanosecond*100), 1, 2),
		"Duration of KVM addressSpace.invalidate().")
)

// vCPU is a single KVM vCPU.
type vCPU struct {
	// CPU is the kernel CPU data.
	//
	// This must be the first element of this structure, it is referenced
	// by the bluepill code (see bluepill_amd64.s).
	ring0.CPU

	// id is the vCPU id.
	id int

	// fd is the vCPU fd.
	fd int

	// userExits is the count of user exits.
	userExits atomicbitops.Uint64

	// guestExits is the count of guest to host world switches.
	guestExits atomicbitops.Uint64

	// faults is a count of world faults (informational only).
	faults uint32

	// The bottom 32 bits of state is a bitset of state fields; see vCPUUser
	// and company above. The top 32 bits hold the host thread ID of the last
	// thread that acquired this vCPU; for user vCPUs the ID remains set even
	// after transitioning to vCPUReady so tryReuseExactTID and bounce can
	// observe it, while putForPageTables clears all 64 bits to vCPUReady.
	state atomicbitops.Uint64

	// runData for this vCPU.
	runData *runData

	// machine associated with this vCPU.
	machine *machine

	// active is the current addressSpace: this is set and read atomically,
	// it is used to elide unnecessary interrupts due to invalidations.
	active atomicAddressSpace

	// vCPUArchState is the architecture-specific state.
	vCPUArchState

	// dieState holds state related to vCPU death.
	dieState dieState

	// lastCtx is the last context that was scheduled on this vCPU
	lastCtx atomic.Pointer[platformContext]
}

type dieState struct {
	// message is thrown from die.
	message string

	// guestRegs is used to store register state during vCPU.die() to prevent
	// allocation inside nosplit function.
	guestRegs userRegs
}

// createVCPU creates and returns a new vCPU.
//
// Preconditions: must be called during machine initialization before vCPUs are
// published.
func (m *machine) createVCPU(id int) (*vCPU, error) {
	// Create the vCPU.
	fd, errno := hostsyscall.RawSyscall(unix.SYS_IOCTL, uintptr(m.fd), KVM_CREATE_VCPU, uintptr(id))
	if errno != 0 {
		return nil, fmt.Errorf("error creating new vCPU(id=%d): %w", id, errno)
	}

	c := &vCPU{
		id:      id,
		fd:      int(fd),
		machine: m,
	}
	c.CPU.Init(&m.kernel, c.id, c)
	m.vCPUsByID[c.id] = c

	// Ensure the signal mask is correct.
	if err := c.setSignalMask(); err != nil {
		panic(fmt.Sprintf("error setting signal mask for vCPU(id=%d): %v", id, err))
	}

	// Map the run data.
	runData, err := mapRunData(int(fd))
	if err != nil {
		panic(fmt.Sprintf("error mapping run data for vCPU(id=%d): %v", id, err))
	}
	c.runData = runData

	// Initialize architecture state.
	if err := c.initArchState(); err != nil {
		panic(fmt.Sprintf("error initializing vCPU(id=%d) state: %v", id, err))
	}

	return c, nil // Done.
}

// forceMappingEntireAddressSpace forces mapping the entire process address
// space to the VM.
var forceMappingEntireAddressSpace = false

// newMachine returns a new VM context.
func newMachine(vm int, config *Config) (*machine, error) {
	// Create the machine.
	m := &machine{
		fd:               vm,
		applicationCores: config.ApplicationCores,
		useCPUNums:       config.UseCPUNums,
		tscOffset:        config.TSCOffset,
	}
	m.available.L = &m.acquireMu
	m.reservedAvailable.L = &m.acquireMu
	if err := m.applyConfig(config); err != nil {
		if closeErr := unix.Close(m.fd); closeErr != nil {
			return nil, fmt.Errorf("setting config parameters: %w; closing VM: %v", err, closeErr)
		}
		return nil, fmt.Errorf("setting config parameters: %w", err)
	}

	// Set the number of vCPUs.
	m.initVCPUCounts()
	log.Debugf("The maximum number of vCPUs is %d, %d of which can run application code.", m.maxVCPUs, m.userVCPUs)
	m.vCPUsByID = make([]*vCPU, m.maxVCPUs)
	m.acquireMu.Lock()
	m.bouncingVCPUs = make([]bool, m.userVCPUs)
	m.acquireMu.Unlock()
	m.kernel.Init(m.maxVCPUs)

	// Pull the maximum slots.
	maxSlots, errno := hostsyscall.RawSyscall(unix.SYS_IOCTL, uintptr(m.fd), KVM_CHECK_EXTENSION, _KVM_CAP_MAX_MEMSLOTS)
	if errno != 0 {
		m.maxSlots = _KVM_NR_MEMSLOTS
	} else {
		m.maxSlots = int(maxSlots)
	}
	log.Debugf("The maximum number of slots is %d.", m.maxSlots)
	m.usedSlots = make([]uintptr, m.maxSlots)

	// Check TSC Scaling
	hasTSCControl, errno := hostsyscall.RawSyscall(unix.SYS_IOCTL, uintptr(m.fd), KVM_CHECK_EXTENSION, _KVM_CAP_TSC_CONTROL)
	m.tscControl = errno == 0 && hasTSCControl == 1
	log.Debugf("TSC scaling support: %t.", m.tscControl)

	// Destroy cannot be used on the error paths below: the machine is not
	// registered in machinePool yet, so release what was acquired directly.
	if err := m.initShadowVDSO(); err != nil {
		unix.Close(m.fd)
		return nil, err
	}
	if m.tscOffset != 0 {
		hostVA, guestVA, err := ktime.EnableGuestAliasedOffset()
		if err != nil {
			m.destroyShadowVDSO()
			unix.Close(m.fd)
			return nil, err
		}
		m.tscOffsetHostVA = hostVA
		m.tscOffsetGuestVA = guestVA
	}

	// Create the upper shared pagetables and kernel(sentry) pagetables.
	m.upperSharedPageTables = pagetables.New(newAllocator())
	m.mapUpperHalf(m.upperSharedPageTables)
	m.upperSharedPageTables.Allocator.(*allocator).base.Drain()
	m.upperSharedPageTables.MarkReadOnlyShared()
	m.kernel.PageTables = pagetables.NewWithUpper(newAllocator(), m.upperSharedPageTables, ring0.KernelStartAddress)
	config.StartupTimer.Reached("kvm page tables created")

	// On x86_64, we prefer not to map the entire sentry address space into
	// the VM due to memory overhead. It is about 3MB for a 40-bit address
	// space and about 250MB for 46-bit address spaces (modern CPUs).
	//
	// Before version 6.9, the memory overhead was two bytes per page.
	// This issue was fixed by commit a364c014a2c1 ("kvm/x86: allocate the
	// write-tracking metadata on-demand").
	//
	// If the entire address space isn't mapped into the VM, we need to
	// trap mmap system calls and map sentry memory regions on demand. This
	// introduces some overhead for mmap system calls, but considering that
	// mmap isn't called frequently, it seems better than the memory and
	// startup time overhead introduced by mapping the entire address
	// space.
	mapEntireAddressSpace := forceMappingEntireAddressSpace || mapEntireAddressSpaceDefault
	if mapEntireAddressSpace {
		archOverrideFaultBlocks()
	} else {
		// Install seccomp rules to trap runtime mmap system calls. They will
		// be handled by seccompMmapHandler.
		seccompMmapRules(m)
	}
	config.StartupTimer.Reached("kvm seccomp mmap rules installed")

	// Apply the physical mappings. Note that these mappings may point to
	// guest physical addresses that are not actually available. These
	// physical pages are mapped on demand, see kernel_unsafe.go.
	applyPhysicalRegions(func(pr physicalRegion) bool {
		// Map everything in the lower half.
		m.kernel.PageTables.Map(
			hostarch.Addr(pr.virtual),
			pr.length,
			pagetables.MapOpts{AccessType: hostarch.ReadWrite},
			pr.physical)

		return true // Keep iterating.
	})
	config.StartupTimer.Reached("kvm physical regions mapped")

	// Ensure that the currently mapped virtual regions are actually
	// available in the VM. Note that this doesn't guarantee no future
	// faults, however it should guarantee that everything is available to
	// ensure successful vCPU entry.
	mapRegion := func(vr virtualRegion, flags uint32) {
		for virtual := vr.virtual; virtual < vr.virtual+vr.length; {
			translateVirt := virtual
			if vr.filename == "[vdso]" && len(m.shadowVDSO) > 0 {
				translateVirt = m.shadowVDSOVirt() + (virtual - vr.virtual)
			}
			physical, length, ok := translateToPhysical(translateVirt)
			if !ok {
				// This must be an invalid region that was
				// knocked out by creation of the physical map.
				return
			}
			if virtual+length > vr.virtual+vr.length {
				// Cap the length to the end of the area.
				length = vr.virtual + vr.length - virtual
			}
			// Update page tables for executable mappings.
			if vr.accessType.Execute {
				if vr.accessType.Write {
					panic(fmt.Sprintf("executable mapping can't be writable: %#v", vr))
				}
				m.kernel.PageTables.Map(
					hostarch.Addr(virtual),
					length,
					pagetables.MapOpts{AccessType: vr.accessType},
					physical)
			}

			// Ensure the physical range is mapped.
			m.mapPhysical(physical, length)
			virtual += length
		}
	}

	// handleBluepillFault takes the slot spinlock and it is called from
	// seccompMmapHandler, so here we have to guarantee that mmap is not
	// called while we hold the slot spinlock.
	disableAsyncPreemption()

	applyVirtualRegions(func(vr virtualRegion) bool {
		if excludeVirtualRegion(vr) {
			return false // skip region.
		}
		// Take into account that the stack can grow down.
		if vr.filename == "[stack]" {
			vr.virtual -= 1 << 20
			vr.length += 1 << 20
		}

		mapRegion(vr, 0)
		return false
	})
	if len(m.shadowVDSO) > 0 {
		m.protectShadowVDSO()
	}
	m.mapTSCOffsetAlias()
	if mapEntireAddressSpace {
		for _, r := range physicalRegions {
			m.mapPhysical(r.physical, r.length)
		}
	}
	enableAsyncPreemption()
	config.StartupTimer.Reached("kvm virtual regions mapped")

	// Initialize architecture state. This creates all vCPUs.
	if err := m.initArchState(); err != nil {
		m.Destroy()
		return nil, err
	}
	config.StartupTimer.Reached("kvm arch state initialized")

	// Ensure the machine is cleaned up properly.
	runtime.SetFinalizer(m, (*machine).Destroy)
	return m, nil
}

// hasSlot returns true if the given address is mapped.
//
// This must be done via a linear scan.
//
//go:nosplit
func (m *machine) hasSlot(physical uintptr) bool {
	slotLen := int(m.nextSlot.Load())
	// When slots are being updated, nextSlot is ^uint32(0). As this situation
	// is less likely happen, we just set the slotLen to m.maxSlots, and scan
	// the whole usedSlots array.
	if slotLen == int(^uint32(0)) {
		slotLen = m.maxSlots
	}
	for i := 0; i < slotLen; i++ {
		if p := atomic.LoadUintptr(&m.usedSlots[i]); p == physical {
			return true
		}
	}
	return false
}

// mapPhysical checks for the mapping of a physical range, and installs one if
// not available. This attempts to be efficient for calls in the hot path.
//
// This throws on error.
//
//go:nosplit
func (m *machine) mapPhysical(physical, length uintptr) {
	for end := physical + length; physical < end; {
		virtualStart, physicalStart, length, pr := calculateBluepillFault(physical)
		if pr == nil {
			// Should never happen.
			throw("mapPhysical on unknown physical address")
			panic("unreachable") // nogo doesn't understand throw()
		}

		// Is this already mapped? Check the usedSlots.
		if !pr.mmio && !m.hasSlot(physicalStart) {
			m.mapMemorySlot(virtualStart, physicalStart, length, pr.readOnly)
		}

		// Move to the next chunk.
		physical = physicalStart + length
	}
}

// mapTSCOffsetAlias maps tscOffsetHostVA to the physical page backing
// tscOffsetGuestVA in the guest page tables, so that the TSC offset word reads
// as zero in guest mode. See time.EnableGuestAliasedOffset.
func (m *machine) mapTSCOffsetAlias() {
	if m.tscOffsetHostVA == 0 {
		return
	}
	physical, length, ok := translateToPhysical(m.tscOffsetGuestVA)
	if !ok || length < hostarch.PageSize {
		panic(fmt.Sprintf("impossible translation: tscOffsetGuestVA %x", m.tscOffsetGuestVA))
	}
	m.kernel.PageTables.Map(
		hostarch.Addr(m.tscOffsetHostVA),
		hostarch.PageSize,
		pagetables.MapOpts{AccessType: hostarch.Read},
		physical)
	m.mapPhysical(physical, hostarch.PageSize)
}

// Destroy frees associated resources.
//
// Destroy should only be called once all active users of the machine are gone.
// The machine object should not be used after calling Destroy.
//
// Precondition: all vCPUs must be returned to the machine.
func (m *machine) Destroy() {
	runtime.SetFinalizer(m, nil)

	// Destroy vCPUs.
	for _, c := range m.vCPUsByID {
		if c == nil {
			continue
		}

		// Ensure the vCPU is not still running in guest mode. This is
		// possible iff teardown has been done by other threads, and
		// somehow a single thread has not executed any system calls.
		c.BounceToHost()

		// Note that the runData may not be mapped if an error occurs
		// during the middle of initialization.
		if c.runData != nil {
			if err := unmapRunData(c.runData); err != nil {
				panic(fmt.Sprintf("error unmapping rundata: %v", err))
			}
		}
		if err := unix.Close(int(c.fd)); err != nil {
			panic(fmt.Sprintf("error closing vCPU fd: %v", err))
		}
	}

	machinePool[m.machinePoolIndex].Store(nil)
	seccompMmapSync()
	m.destroyShadowVDSO()

	// vCPUs are gone: teardown machine state.
	if err := unix.Close(m.fd); err != nil {
		panic(fmt.Sprintf("error closing VM fd: %v", err))
	}
}

// Get gets an available vCPU that can run application code.
//
// This will return with the OS thread locked.
//
// It is guaranteed that if any OS thread TID is in guest, m.vCPUsByTID[TID]
// points to the vCPU in which the OS thread TID is running, unless TID holds a
// reserved vCPU from getForPageTables. So if Get() returns with the current
// context in guest, the vCPU of it must be the same as what Get() returns.
func (m *machine) Get() *vCPU {
	return m.get(nil /* last */, false /* reserved */)
}

// getLast is equivalent to Get, but avoids the m.vCPUsByTID lookup if the
// current thread still owns last. last may be nil, and must not be a reserved
// vCPU.
//
// The TID in vCPU.state and m.vCPUsByTID change together under m.acquireMu, and
// only a thread itself assigns its TID to a user vCPU. Thus, if last.state
// contains the current TID, m.vCPUsByTID maps the current TID to last.
func (m *machine) getLast(last *vCPU) *vCPU {
	return m.get(last, false /* reserved */)
}

// tryReuseExactTID attempts to mark c as owned in user mode by tid. It retries
// while c is still assigned to tid so concurrent low-bit transitions (such as
// bounce setting vCPUWaiter or bluepillGuestExit clearing vCPUGuest) do not
// cause get() to fall through and overwrite m.vCPUsByTID[tid], which would
// orphan c or return a different vCPU while this thread is still in guest mode
// on c.
//
// If allowReadyReuse is false (because callers are queued waiting for a vCPU),
// tryReuseExactTID still reclaims c when vCPUGuest is set (required to
// preserve the guest-mode invariant of Get), but yields a vCPUReady vCPU to
// queued waiters.
func tryReuseExactTID(c *vCPU, tid uint64, allowReadyReuse bool) bool {
	for state := c.state.Load(); state>>vCPUTIDShift == tid; state = c.state.Load() {
		if !allowReadyReuse && state&vCPUGuest == 0 {
			return false
		}
		// If this succeeds, we can ignore vCPUGuest since it just indicates
		// that we're already in guest mode.
		if c.state.CompareAndSwap(state, state|vCPUUser) {
			return true
		}
	}
	return false
}

// tryAcquireLocked scans for an available user vCPU (and reserved vCPUs when
// reserved is true) and claims it for tid. If no vCPU is immediately ready,
// idleGuest reports a user vCPU observed sitting idle in vCPUGuest (vCPUUser
// clear) during the same scan, avoiding a TOCTOU window where an idle guest
// vCPU exits to vCPUReady between two separate scans.
//
// +checklocks:m.acquireMu
func (m *machine) tryAcquireLocked(tid, owned uint64, reserved bool) (*vCPU, *metric.FieldValue, *vCPU) {
	// Rotate the scan over m.vCPUsByID[:m.usedVCPUs] for fairer stealing
	// without probing empty/deleted hash slots in m.vCPUsByTID. We can't steal
	// vCPUs from other threads that are in guest mode.
	var idleGuest *vCPU
	var idleGuestIdx int
	if m.usedVCPUs > 0 {
		start := m.nextStealIdx % m.usedVCPUs
		for i := 0; i < m.usedVCPUs; i++ {
			idx := (start + i) % m.usedVCPUs
			c := m.vCPUsByID[idx]
			state := c.state.Load()
			if state&vCPUStateMask == vCPUReady && c.state.CompareAndSwap(state, owned) {
				m.nextStealIdx = (idx + 1) % m.usedVCPUs
				if origTID := state >> vCPUTIDShift; origTID != 0 {
					m.vCPUsByTID.CompareAndSwap(origTID, c, nil)
				}
				m.vCPUsByTID.Store(tid, c)
				return c, &getVCPUAcquisitionStolen, nil
			}
			if idleGuest == nil && (idx >= len(m.bouncingVCPUs) || !m.bouncingVCPUs[idx]) && state&(vCPUUser|vCPUGuest) == vCPUGuest {
				idleGuest = c
				idleGuestIdx = idx
			}
		}
	}

	if reserved {
		// This thread has no vCPU in m.vCPUsByTID, so it is not in
		// guest mode (see Get and putForPageTables).
		for _, c := range m.vCPUsByID[m.userVCPUs:] {
			if state := c.state.Load(); state&vCPUStateMask == vCPUReady && c.state.CompareAndSwap(state, owned) {
				return c, &getVCPUAcquisitionReserved, nil
			}
		}
	}

	if idleGuest != nil {
		m.nextStealIdx = (idleGuestIdx + 1) % m.usedVCPUs
	}
	return nil, nil, idleGuest
}

// get acquires an available vCPU and returns with the OS thread locked. If
// last is non-nil, it must not be a reserved vCPU, and get tries it before
// looking up the current thread in m.vCPUsByTID. If reserved is true, get can
// return a reserved vCPU.
func (m *machine) get(last *vCPU, reserved bool) *vCPU {
	runtime.LockOSThread()
	tid := hosttid.Current()

	// Check for an exact match. When waiters are queued, still reclaim if this
	// thread is in guest mode on the vCPU, but yield a vCPUReady vCPU to the
	// slow path so busy threads do not starve queued callers.
	allowReadyReuse := m.availableWaiters.Load() == 0 && m.reservedWaiters.Load() == 0
	if last != nil && tryReuseExactTID(last, tid, allowReadyReuse) {
		getVCPUCounter.Increment(&getVCPUAcquisitionFastReused)
		return last
	}
	if c := m.vCPUsByTID.Load(tid); c != nil && tryReuseExactTID(c, tid, allowReadyReuse) {
		getVCPUCounter.Increment(&getVCPUAcquisitionFastReused)
		return c
	}

	// Avoid concurrent scans when task goroutines migrate between host
	// threads. Unlock before contending so a locked goroutine doesn't pin a P.
	runtime.UnlockOSThread()
	return m.getSlow(reserved)
}

// getSlow acquires a vCPU under m.acquireMu and returns with the OS thread
// locked. If reserved is true, getSlow can return a reserved vCPU.
func (m *machine) getSlow(reserved bool) *vCPU {
	m.acquireMu.Lock()
	runtime.LockOSThread()
	tid := hosttid.Current()
	if c := m.vCPUsByTID.Load(tid); c != nil && tryReuseExactTID(c, tid, true /* allowReadyReuse */) {
		m.acquireMu.Unlock()
		getVCPUCounter.Increment(&getVCPUAcquisitionReused)
		return c
	}

	// Get vCPU from the m.vCPUsByID[:m.userVCPUs] pool.
	owned := (tid << vCPUTIDShift) | vCPUUser
	if m.usedVCPUs < m.userVCPUs {
		c := m.vCPUsByID[m.usedVCPUs]
		m.usedVCPUs++
		c.state.Store(owned)
		m.vCPUsByTID.Store(tid, c)
		m.acquireMu.Unlock()
		c.loadSegments()
		getVCPUCounter.Increment(&getVCPUAcquisitionUnused)
		return c
	}

	// Try to acquire an available vCPU before incrementing the waiter count.
	if c, acq, _ := m.tryAcquireLocked(tid, owned, reserved); c != nil {
		m.acquireMu.Unlock()
		c.loadSegments()
		getVCPUCounter.Increment(acq)
		return c
	}

	// Wait for an available vCPU. Increment the waiter count before the scan
	// below so concurrent Put() calls observe waiters > 0 (Dekker ordering
	// with Put's CAS) and exit guest mode / signal this condvar.
	waiters := &m.availableWaiters
	cond := &m.available
	if reserved {
		waiters = &m.reservedWaiters
		cond = &m.reservedAvailable
	}
	waiters.Add(1)
	var bounced *vCPU
	for {
		c, acq, idleGuest := m.tryAcquireLocked(tid, owned, reserved)
		if c != nil {
			waiters.Add(-1)
			if bounced != nil && c != bounced {
				m.signalWaitersLocked(true /* userVCPU */)
			}
			m.acquireMu.Unlock()
			c.loadSegments()
			getVCPUCounter.Increment(acq)
			return c
		}

		// If a user vCPU was released in vCPUGuest before waiters became
		// non-zero, bounce it out of guest mode so it transitions to vCPUReady
		// rather than parking indefinitely. At most one waiter per vCPU waits
		// synchronously on BounceToHost so additional waiters park as Go
		// goroutines on cond instead of occupying host OS threads. Page-table
		// callers skip this when dedicated reserved vCPUs exist so they never
		// block on user vCPUs.
		if idleGuest != nil && (!reserved || m.userVCPUs == m.maxVCPUs) {
			if len(m.bouncingVCPUs) < m.userVCPUs {
				m.bouncingVCPUs = make([]bool, m.userVCPUs)
			}
			m.bouncingVCPUs[idleGuest.id] = true
			runtime.UnlockOSThread()
			m.acquireMu.Unlock()
			idleGuest.BounceToHost()
			m.acquireMu.Lock()
			m.bouncingVCPUs[idleGuest.id] = false
			bounced = idleGuest
			runtime.LockOSThread()
			tid = hosttid.Current()
			owned = (tid << vCPUTIDShift) | vCPUUser
			if c := m.vCPUsByTID.Load(tid); c != nil && tryReuseExactTID(c, tid, true /* allowReadyReuse */) {
				waiters.Add(-1)
				if c != bounced {
					m.signalWaitersLocked(true /* userVCPU */)
				}
				m.acquireMu.Unlock()
				getVCPUCounter.Increment(&getVCPUAcquisitionReused)
				return c
			}
			continue
		}

		// All eligible vCPUs are currently held in vCPUUser (or already have a
		// bouncer in flight). Park as a Go goroutine (releasing the OS thread
		// first so waiting does not occupy a host thread) until
		// Put()/putForPageTables() signals cond.
		bounced = nil
		runtime.UnlockOSThread()
		cond.Wait()
		runtime.LockOSThread()
		tid = hosttid.Current()
		owned = (tid << vCPUTIDShift) | vCPUUser

		// Recheck for an exact match.
		if c := m.vCPUsByTID.Load(tid); c != nil && tryReuseExactTID(c, tid, true /* allowReadyReuse */) {
			waiters.Add(-1)
			m.acquireMu.Unlock()
			getVCPUCounter.Increment(&getVCPUAcquisitionReused)
			return c
		}
	}
}

// signalWaitersLocked signals one waiting caller on the matching condition
// variable while holding m.acquireMu.
//
// +checklocks:m.acquireMu
func (m *machine) signalWaitersLocked(userVCPU bool) {
	if userVCPU && m.availableWaiters.Load() != 0 {
		m.available.Signal()
	}
	if m.reservedWaiters.Load() != 0 {
		m.reservedAvailable.Signal()
	}
}

// notifyWaiters signals one waiting caller on the matching condition variable.
func (m *machine) notifyWaiters(userVCPU bool) {
	m.acquireMu.Lock()
	m.signalWaitersLocked(userVCPU)
	m.acquireMu.Unlock()
}

// Put puts the current vCPU.
func (m *machine) Put(c *vCPU) {
	// Fast path: optimistically clear vCPUUser while staying in guest mode.
	// Check waiter counts after the CAS (full barrier) so a concurrent waiter
	// that incremented availableWaiters/reservedWaiters before observing
	// vCPUUser is guaranteed to be seen here.
	if state := c.state.Load(); state&vCPUStateMask == vCPUUser|vCPUGuest && c.state.CompareAndSwap(state, state&^vCPUUser) {
		if m.availableWaiters.Load() == 0 && m.reservedWaiters.Load() == 0 {
			runtime.UnlockOSThread()
			return
		}
		// A caller is queued waiting for a vCPU. Exit guest mode now while
		// still on this locked OS thread so c transitions to vCPUReady and can
		// be handed off instead of staying pinned in vCPUGuest.
		redpill()
		runtime.UnlockOSThread()
		m.notifyWaiters(true /* userVCPU */)
		return
	}

	var (
		oldState uint64
		newState uint64
	)
	// Unset vCPUUser and vCPUWaiter; notify waiters. This needs to CAS since
	// we might leave guest mode between c.state.Load() and
	// c.state.CompareAndSwap().
	for {
		oldState = c.state.Load()
		if oldState&vCPUUser == 0 {
			panic("putting vCPU not locked by Get")
		}
		newState = oldState &^ (vCPUUser | vCPUWaiter)
		if c.state.CompareAndSwap(oldState, newState) {
			break
		}
	}
	hasWaiters := m.availableWaiters.Load() != 0 || m.reservedWaiters.Load() != 0
	if newState&vCPUStateMask == vCPUGuest && hasWaiters {
		redpill()
		newState &^= vCPUGuest
	}
	runtime.UnlockOSThread()
	if oldState&vCPUWaiter != 0 {
		c.notify()
	}
	if newState&vCPUStateMask == vCPUReady && hasWaiters {
		m.notifyWaiters(true /* userVCPU */)
	}
}

// getForPageTables gets a vCPU for page table updates.
//
// Unlike Get, getForPageTables does not wait for a vCPU that runs application
// code: application code can run without a return to the Sentry for an
// unbounded time. If all vCPUs that can run application code are in use,
// getForPageTables uses a reserved vCPU. Reserved vCPUs never run application
// code, and each caller holds one for one page table update only.
//
// This will return with the OS thread locked. The caller must release the vCPU
// with putForPageTables.
func (m *machine) getForPageTables() *vCPU {
	return m.get(nil /* last */, true /* reserved */)
}

// putForPageTables puts a vCPU returned by getForPageTables.
func (m *machine) putForPageTables(c *vCPU) {
	if c.id < m.userVCPUs {
		m.Put(c)
		return
	}

	// Leave guest mode, because reserved vCPUs are not in m.vCPUsByTID (see
	// Get). This also leaves c in vCPUReady, which makes it free.
	redpill()
	oldState := c.state.Swap(vCPUReady)
	if oldState&vCPUUser == 0 {
		panic("putting reserved vCPU not locked by getForPageTables")
	}
	runtime.UnlockOSThread()
	if oldState&vCPUWaiter != 0 {
		c.notify()
	}
	if m.reservedWaiters.Load() != 0 {
		m.notifyWaiters(false /* userVCPU */)
	}
}

const (
	// userVCPUsPerReservedVCPU is the number of vCPUs that can run
	// application code for each vCPU that is reserved for page table
	// updates.
	userVCPUsPerReservedVCPU = 16

	// maxReservedVCPUs is the maximum number of vCPUs that are reserved for
	// page table updates.
	maxReservedVCPUs = 4
)

// reservedVCPUsFor returns the number of vCPUs to reserve for page table
// updates if userVCPUs vCPUs can run application code.
func reservedVCPUsFor(userVCPUs int) int {
	return min(max(1, userVCPUs/userVCPUsPerReservedVCPU), maxReservedVCPUs)
}

// setVCPUCounts sets m.userVCPUs and m.maxVCPUs. userVCPUs is the requested
// number of vCPUs that can run application code, and must be between 1 and
// limit. limit is the maximum number of vCPUs that KVM supports.
func (m *machine) setVCPUCounts(userVCPUs, limit int) {
	if limit < 2 {
		log.Warningf("KVM supports only %d vCPU(s); no vCPU is reserved for page table updates, so memory management can stall while application code runs", limit)
		m.userVCPUs, m.maxVCPUs = limit, limit
		return
	}
	// If necessary, take the reserved vCPUs from the vCPUs that can run
	// application code. This loops at most maxReservedVCPUs times.
	for userVCPUs+reservedVCPUsFor(userVCPUs) > limit {
		userVCPUs--
	}
	m.userVCPUs = userVCPUs
	m.maxVCPUs = userVCPUs + reservedVCPUsFor(userVCPUs)
}

// newDirtySet returns a new dirty set.
func (m *machine) newDirtySet() *dirtySet {
	// Reserved vCPUs never run application code, so they are never dirty.
	return &dirtySet{
		vCPUMasks: make([]atomicbitops.Uint64, (m.userVCPUs+63)/64),
	}
}

// dropPageTables drops cached page table entries.
func (m *machine) dropPageTables(pt *pagetables.PageTables) {
	// Clear from all PCIDs.
	for _, c := range m.vCPUsByID {
		if c != nil && c.PCIDs != nil {
			c.PCIDs.Drop(pt)
		}
	}
}

// NotifyInterrupt implements interrupt.Receiver.NotifyInterrupt.
//
//go:nosplit
func (c *vCPU) NotifyInterrupt() {
	c.BounceToKernel()
}

// pid is used below in bounce.
var pid = unix.Getpid()

// bounce forces a return to the kernel or to host mode.
//
// This effectively unwinds the state machine.
func (c *vCPU) bounce(forceGuestExit bool) {
	origGuestExits := c.guestExits.Load()
	origUserExits := c.userExits.Load()
	for {
		switch state := c.state.Load(); state & vCPUStateMask {
		case vCPUReady, vCPUWaiter:
			// There is nothing to be done, we're already in the
			// kernel pre-acquisition. The Bounce criteria have
			// been satisfied.
			return
		case vCPUUser:
			// We need to register a waiter for the actual guest
			// transition. When the transition takes place, then we
			// can inject an interrupt to ensure a return to host
			// mode.
			c.state.CompareAndSwap(state, state|vCPUWaiter)
		case vCPUUser | vCPUWaiter:
			// Wait for the transition to guest mode. This should
			// come from the bluepill handler.
			c.waitUntilNot(state)
		case vCPUGuest, vCPUUser | vCPUGuest:
			if state&vCPUStateMask == vCPUGuest && !forceGuestExit {
				// The vCPU is already not acquired, so there's
				// no need to do a fresh injection here.
				return
			}
			// The vCPU is in user or kernel mode. Attempt to
			// register a notification on change.
			if !c.state.CompareAndSwap(state, state|vCPUWaiter) {
				break // Retry.
			}
			for {
				// We need to spin here until the signal is
				// delivered, because Tgkill can return EAGAIN
				// under memory pressure. Since we already
				// marked ourselves as a waiter, we need to
				// ensure that a signal is actually delivered.
				if err := unix.Tgkill(pid, int(state>>vCPUTIDShift), bounceSignal); err == nil {
					break
				} else if err.(unix.Errno) == unix.EAGAIN {
					continue
				} else {
					// Nothing else should be returned by tgkill.
					panic(fmt.Sprintf("unexpected tgkill error: %v", err))
				}
			}
		case vCPUGuest | vCPUWaiter, vCPUUser | vCPUGuest | vCPUWaiter:
			if state&vCPUStateMask == vCPUGuest|vCPUWaiter && !forceGuestExit {
				// See above.
				return
			}
			// Wait for the transition. This again should happen
			// from the bluepill handler, but on the way out.
			c.waitUntilNot(state)
		default:
			// Should not happen: the above is exhaustive.
			panic("invalid state in kvm.vCPU.bounce")
		}

		// Check if we've missed the state transition, but
		// we can safely return at this point in time.
		newGuestExits := c.guestExits.Load()
		newUserExits := c.userExits.Load()
		if newUserExits != origUserExits && (!forceGuestExit || newGuestExits != origGuestExits) {
			return
		}
	}
}

// BounceToKernel ensures that the vCPU bounces back to the kernel.
//
//go:nosplit
func (c *vCPU) BounceToKernel() {
	c.bounce(false)
}

// BounceToHost ensures that the vCPU is in host mode.
//
//go:nosplit
func (c *vCPU) BounceToHost() {
	c.bounce(true)
}

// setSystemTimeLegacy calibrates and sets an approximate system time.
func (c *vCPU) setSystemTimeLegacy() error {
	const minIterations = 10
	minimum := uint64(0)
	for iter := 0; ; iter++ {
		// Try to set the TSC to an estimate of where it will be
		// on the host during a "fast" system call iteration.
		start := uint64(ktime.Rdtsc())
		if err := c.setTSC(start + (minimum / 2) + c.machine.tscOffset); err != nil {
			return err
		}
		// See if this is our new minimum call time. Note that this
		// serves two functions: one, we make sure that we are
		// accurately predicting the offset we need to set. Second, we
		// don't want to do the final set on a slow call, which could
		// produce a really bad result.
		end := uint64(ktime.Rdtsc())
		if end < start {
			continue // Totally bogus: unstable TSC?
		}
		current := end - start
		if current < minimum || iter == 0 {
			minimum = current // Set our new minimum.
		}
		// Is this past minIterations and within ~10% of minimum?
		upperThreshold := (((minimum << 3) + minimum) >> 3)
		if iter >= minIterations && current <= upperThreshold {
			return nil
		}
	}
}

const machinePoolSize = 16

// machinePool is enumerated from the seccompMmapHandler signal handler
var (
	machinePool          [machinePoolSize]machineAtomicPtr
	machinePoolLen       atomicbitops.Uint32
	machinePoolMu        sync.Mutex
	seccompMmapRulesOnce gosync.Once
)

func sigsysHandler()
func addrOfSigsysHandler() uintptr

// seccompMmapRules adds seccomp rules to trap mmap system calls that will be
// handled in seccompMmapHandler.
func seccompMmapRules(m *machine) {
	seccompMmapRulesOnce.Do(func() {
		// Install the handler.
		if err := sighandling.ReplaceSignalHandler(unix.SIGSYS, addrOfSigsysHandler(), &savedSigsysHandler); err != nil {
			panic(fmt.Sprintf("Unable to set handler for signal %d: %v", unix.SIGSYS, err))
		}
		program, ok := GetPrecompiled(mmapfilter.ProgramName)
		if !ok {
			panic(fmt.Sprintf("precompiled seccomp program %q not found", mmapfilter.ProgramName))
		}
		instrs, err := program.RenderInstructions(nil)
		if err != nil {
			panic(fmt.Sprintf("cannot render precompiled seccomp program %q: %v", mmapfilter.ProgramName, err))
		}
		// Perform the actual installation.
		if err := seccomp.SetFilter(instrs); err != nil {
			panic(fmt.Sprintf("failed to set filter: %v", err))
		}
	})

	machinePoolMu.Lock()
	n := machinePoolLen.Load()
	i := uint32(0)
	for ; i < n; i++ {
		if machinePool[i].Load() == nil {
			break
		}
	}
	if i == n {
		if i == machinePoolSize {
			machinePoolMu.Unlock()
			panic("machinePool is full")
		}
		machinePoolLen.Add(1)
	}
	machinePool[i].Store(m)
	m.machinePoolIndex = i
	machinePoolMu.Unlock()
}

type kvmEnableCap struct {
	capability uint32
	flags      uint32
	args       [4]uint64
	pad        [64]uint8
}
