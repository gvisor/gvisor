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
	"math"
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
	"gvisor.dev/gvisor/pkg/syncevent"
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

	// maxVCPUs is the number of vCPUs in the machine, including the vCPUs
	// that are reserved for page table updates.
	maxVCPUs int

	// userVCPUs is the number of vCPUs that can run application code:
	// vCPUsByID[:userVCPUs]. The vCPUs in vCPUsByID[userVCPUs:] are reserved
	// for page table updates (see getForPageTables). They are never in
	// vCPUsByTID, and they are free when their state is vCPUReady.
	userVCPUs int

	// vCPUsByID are the machine vCPUs, can be indexed by the vCPU's ID.
	vCPUsByID []*vCPU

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

	// Separate cold config from the hot lock/queue block.
	_ [hostarch.CacheLineSize]byte

	mu sync.RWMutex

	// vCPUsByTID maps host TIDs to their currently bound user vCPUs.
	//
	// +checklocks:mu
	vCPUsByTID map[uint64]*vCPU

	// usedVCPUs is the number of vCPUs that have been used from the
	// vCPUsByID pool.
	//
	// +checklocks:mu
	usedVCPUs int

	// normalWaiters holds unpinned non-preempted callers waiting for a user
	// vCPU in FIFO order.
	//
	// +checklocks:mu
	normalWaiters userWaiterList

	// preemptedWaiters holds preempted or yielding callers waiting for a user
	// vCPU in FIFO order.
	//
	// +checklocks:mu
	preemptedWaiters userWaiterList

	// normalGrantsSincePreempted counts consecutive user vCPU grants to normal
	// callers while preemptedWaiters is non-empty, bounding cross-tier wait.
	//
	// +checklocks:mu
	normalGrantsSincePreempted int

	// handoffScans counts full unpinned handoffFreeUserVCPUsLocked scans
	// currently blocked in waitUntilNot with mu unlocked.
	//
	// +checklocks:mu
	handoffScans int

	// preemptorStop is closed and cleared by Destroy to stop any active
	// runPreemptor and prevent new ones from starting.
	//
	// +checklocks:mu
	preemptorStop chan struct{}

	// preemptorDone is non-nil while an on-demand runPreemptor goroutine is
	// active, and is closed when that goroutine exits.
	//
	// +checklocks:mu
	preemptorDone chan struct{}

	// reservedAvailable is notified when a vCPU is released while
	// getForPageTables callers wait.
	reservedAvailable sync.Cond

	// Isolate read-mostly fast-path contention counters from mu and queues.
	_ [hostarch.CacheLineSize]byte

	// waiters packs three 20-bit counters into one atomic word:
	//   - bits  0..19: unpinned user waiters (normalWaiters + preemptedWaiters)
	//   - bits 20..39: pinned normal waiters across all user vCPUs
	//   - bits 40..59: reserved waiters (getForPageTables waiters)
	//
	// +checklocks:mu
	// +checkatomic
	waiters atomicbitops.Uint64
}

// userWaiter represents a goroutine waiting to acquire a user vCPU.
type userWaiter struct {
	// waiter blocks until a vCPU is handed off or the wait is canceled.
	waiter syncevent.Waiter

	// interrupted reports whether this wait was canceled by an interrupt.
	interrupted atomicbitops.Bool

	// queued is true while this node is linked into a userWaiterList.
	// Protected by machine.mu.
	queued bool

	// grantedCPU is the vCPU reserved for this waiter. Protected by machine.mu.
	grantedCPU *vCPU

	// prev and next link this waiter into a userWaiterList. Protected by
	// machine.mu.
	prev *userWaiter
	next *userWaiter
}

// wake delivers a non-blocking wakeup signal to w.
//
// +checkescape:hard
func (w *userWaiter) wake() {
	w.waiter.Receiver().Notify(1)
}

// drainWake discards any pending wakeup event on w.
//
// +checkescape:hard
func (w *userWaiter) drainWake() {
	if w.waiter.Pending() != 0 {
		w.waiter.Ack(syncevent.AllEvents)
	}
}

// userWaiterList is an intrusive FIFO doubly-linked list of userWaiters.
// All methods require holding machine.mu.
type userWaiterList struct {
	head  *userWaiter
	tail  *userWaiter
	count int
}

// +checkescape:hard
func (l *userWaiterList) pushBack(w *userWaiter) {
	w.prev = l.tail
	w.next = nil
	if l.tail != nil {
		l.tail.next = w
	} else {
		l.head = w
	}
	l.tail = w
	l.count++
}

// +checkescape:hard
func (l *userWaiterList) remove(w *userWaiter) {
	if l.count <= 0 {
		panic("removing from empty userWaiterList")
	}
	if w.prev != nil {
		w.prev.next = w.next
	} else {
		l.head = w.next
	}
	if w.next != nil {
		w.next.prev = w.prev
	} else {
		l.tail = w.prev
	}
	w.prev = nil
	w.next = nil
	l.count--
}

// preemptSnapshot tracks per-vCPU progress across runPreemptor ticks.
// A snapshot is valid for scan iteration tick iff snapshot.tick == tick-1.
type preemptSnapshot struct {
	exits uint64
	tick  uint64
}

const (
	// vCPUReady is an alias for all the below clear.
	vCPUReady uint32 = 0

	// vCPUser indicates that the vCPU is in or about to enter user mode.
	vCPUUser uint32 = 1 << 0

	// vCPUGuest indicates the vCPU is in guest mode.
	vCPUGuest uint32 = 1 << 1

	// vCPUWaiter indicates that there is a waiter.
	//
	// If this is set, then notify must be called on any state transitions.
	vCPUWaiter uint32 = 1 << 2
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

	// tid is the last set tid.
	tid atomicbitops.Uint64

	// userExits is the count of user exits.
	userExits atomicbitops.Uint64

	// guestExits is the count of guest to host world switches.
	guestExits atomicbitops.Uint64

	// faults is a count of world faults (informational only).
	faults uint32

	// state is the vCPU state.
	//
	// This is a bitmask of the three fields (vCPU*) described above.
	state atomicbitops.Uint32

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

	// Separate hot per-syscall lastCtx from cross-core scheduling fields.
	_ [hostarch.CacheLineSize]byte

	// preemptedExit holds the expected post-exit userExits value of an
	// asynchronous preemption kick on this vCPU.
	preemptedExit atomicbitops.Uint64

	// rseqPreemptEpoch counts explicit CPU preemptions on this vCPU.
	rseqPreemptEpoch atomicbitops.Uint64

	// pinnedWaitersCount is the length of pinnedWaiters, readable atomically
	// without holding machine.mu. Mutated only under machine.mu.
	pinnedWaitersCount atomicbitops.Int32

	// unpinnedGrantsSincePinned counts consecutive unpinned normal grants on
	// this vCPU while pinnedWaiters is non-empty. Protected by machine.mu.
	unpinnedGrantsSincePinned uint8

	// handedOff is true while this vCPU is reserved for direct handoff to a
	// woken userWaiter. Protected by machine.mu.
	handedOff bool

	// ownerTID is the host TID key currently mapping to this vCPU in
	// machine.vCPUsByTID, or 0 if detached. Protected by machine.mu.
	ownerTID uint64

	// pinnedWaiters holds FIFO waiters requesting this specific vCPU ID.
	// Protected by machine.mu.
	pinnedWaiters userWaiterList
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
// Precondition: mu must be held.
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
		preemptorStop:    make(chan struct{}),
	}
	m.reservedAvailable.L = &m.mu

	if err := m.applyConfig(config); err != nil {
		panic(fmt.Sprintf("error setting config parameters: %s", err))
	}

	// Set the number of vCPUs.
	m.initVCPUCounts()
	log.Debugf("The maximum number of vCPUs is %d, %d of which can run application code.", m.maxVCPUs, m.userVCPUs)
	m.mu.Lock()
	m.vCPUsByTID = make(map[uint64]*vCPU, m.userVCPUs)
	m.mu.Unlock()
	m.vCPUsByID = make([]*vCPU, m.maxVCPUs)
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
	if err := m.initShadowVDSO(config.SelfMaps); err != nil {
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
	m.mapUpperHalf(config.SelfMaps, m.upperSharedPageTables)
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

	if err := applyVirtualRegions(config.SelfMaps, func(vr virtualRegion) bool {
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
	}); err != nil {
		panic(fmt.Sprintf("error parsing /proc/self/maps: %v", err))
	}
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

	// Stop any active preemptor before tearing down vCPUs.
	m.mu.Lock()
	var preemptorDone chan struct{}
	if m.preemptorStop != nil {
		close(m.preemptorStop)
		m.preemptorStop = nil
		preemptorDone = m.preemptorDone
	}
	m.mu.Unlock()
	if preemptorDone != nil {
		<-preemptorDone
	}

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

const (
	// preemptWaiterInterval is the quantum after which a spinning user vCPU
	// with no user-to-kernel exits is kicked while callers wait for a user
	// vCPU.
	preemptWaiterInterval = 4 * time.Millisecond

	// preemptorIdleTicks is the number of consecutive idle ticks before
	// runPreemptor exits.
	preemptorIdleTicks = 8

	// maxNormalGrantsPerPreempted is the maximum number of consecutive user
	// vCPU grants to normal-tier callers while preemptedWaiters is non-empty.
	maxNormalGrantsPerPreempted = 8

	// maxNormalGrantsPerPinned is the maximum number of consecutive unpinned
	// normal grants on a vCPU while pinnedWaiters is non-empty on that vCPU.
	maxNormalGrantsPerPinned = 2

	// Bit layout for machine.waiters.
	waiterShiftUser     = 0
	waiterShiftPinned   = 20
	waiterShiftReserved = 40
	waiterFieldMask     = (uint64(1) << 20) - 1

	waiterUnitUser     = uint64(1) << waiterShiftUser
	waiterUnitPinned   = uint64(1) << waiterShiftPinned
	waiterUnitReserved = uint64(1) << waiterShiftReserved

	waiterMaskUser     = waiterFieldMask << waiterShiftUser
	waiterMaskPinned   = waiterFieldMask << waiterShiftPinned
	waiterMaskReserved = waiterFieldMask << waiterShiftReserved
)

// +checkescape:hard
func (m *machine) unpinnedUserWaiters() int {
	return int((m.waiters.Load() >> waiterShiftUser) & waiterFieldMask)
}

// +checkescape:hard
func (m *machine) pinnedUserWaiters() int {
	return int((m.waiters.Load() >> waiterShiftPinned) & waiterFieldMask)
}

// +checkescape:hard
func (m *machine) reservedWaiters() int {
	return int((m.waiters.Load() >> waiterShiftReserved) & waiterFieldMask)
}

// +checkescape:hard
func (m *machine) totalUserWaiters() int {
	w := m.waiters.Load()
	return int((w>>waiterShiftUser)&waiterFieldMask) + int((w>>waiterShiftPinned)&waiterFieldMask)
}

// +checklocks:m.mu
// +checkescape:hard
func (m *machine) incWaitersLocked(shift uint, mask, unit uint64) {
	if (m.waiters.Load()>>shift)&mask == mask {
		panic("machine.waiters counter overflow")
	}
	m.waiters.Add(unit)
}

// +checklocks:m.mu
// +checkescape:hard
func (m *machine) decWaitersLocked(shift uint, mask, unit uint64) {
	if (m.waiters.Load()>>shift)&mask == 0 {
		panic("machine.waiters counter underflow")
	}
	m.waiters.Add(^uint64(unit - 1))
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
	if c := m.tryFastGet(-1); c != nil {
		return c
	}
	var w userWaiter
	w.waiter.Init()
	return m.getForUser(&w, false /* preempted */, -1 /* preferredCPU */)
}

// tryFastGet attempts to acquire the current OS thread's bound user vCPU on
// the uncontended read-lock fast path. If preferredCPU >= 0, only that vCPU ID
// is accepted. Returns nil if the fast path cannot satisfy the request.
//
// A non-nil return leaves the calling OS thread locked; the caller must
// release the vCPU with Put.
//
// +checkescape:hard
func (m *machine) tryFastGet(preferredCPU int) *vCPU {
	w := m.waiters.Load()
	if w != 0 && (w&waiterMaskUser != 0 || (w&waiterMaskReserved != 0 && m.userVCPUs == m.maxVCPUs)) {
		return nil
	}
	m.mu.RLock()
	w = m.waiters.Load()
	if w != 0 && (w&waiterMaskUser != 0 || (w&waiterMaskReserved != 0 && m.userVCPUs == m.maxVCPUs)) {
		m.mu.RUnlock()
		return nil
	}
	runtime.LockOSThread() // escapes: fast path does not allocate.
	tid := hosttid.Current()
	if c := m.vCPUsByTID[tid]; c != nil && (preferredCPU < 0 || c.id == preferredCPU) && (w&waiterMaskPinned == 0 || c.pinnedWaitersCount.Load() == 0) {
		if c.tryLockWithoutWaiter() {
			m.mu.RUnlock()
			getVCPUCounter.Increment(&getVCPUAcquisitionFastReused)
			return c
		}
	}
	runtime.UnlockOSThread()
	m.mu.RUnlock()
	return nil
}

// hasPreemptDemand reports whether any caller is waiting on user vCPUs (or on
// page-table updates on a single-vCPU host where userVCPUs == maxVCPUs).
//
// +checkescape:hard
func (m *machine) hasPreemptDemand() bool {
	w := m.waiters.Load()
	if w == 0 {
		return false
	}
	return w&(waiterMaskUser|waiterMaskPinned) != 0 || (w&waiterMaskReserved != 0 && m.userVCPUs == m.maxVCPUs)
}

// preemptDemandSplit returns the current (unpinned, pinned) user vCPU waiter
// counts from a single atomic snapshot. On hosts with no reserved vCPUs
// (userVCPUs == maxVCPUs), page-table waiters are included in unpinned demand.
//
// +checkescape:hard
func (m *machine) preemptDemandSplit() (unpinned, pinned int) {
	w := m.waiters.Load()
	if w == 0 {
		return 0, 0
	}
	unpinned = int((w >> waiterShiftUser) & waiterFieldMask)
	pinned = int((w >> waiterShiftPinned) & waiterFieldMask)
	if w&waiterMaskReserved != 0 && m.userVCPUs == m.maxVCPUs {
		unpinned += int((w >> waiterShiftReserved) & waiterFieldMask)
	}
	return unpinned, pinned
}

// startPreemptorLocked prepares an on-demand runPreemptor goroutine if none is
// active and the machine is not destroyed. When doneCh is non-nil, the caller
// must launch go m.runPreemptor(stopCh, doneCh) (after releasing m.mu, or
// immediately before Cond.Wait).
//
// +checklocks:m.mu
func (m *machine) startPreemptorLocked() (stopCh, doneCh chan struct{}) {
	if m.preemptorDone != nil || m.preemptorStop == nil || m.userVCPUs <= 0 {
		return nil, nil
	}
	done := make(chan struct{})
	m.preemptorDone = done
	return m.preemptorStop, done
}

// scanVCPUForPreemption inspects c at scan iteration tick and kicks it if
// userExits has not advanced since tick-1 and kickAllowed is true.
//
// +checkescape:hard
func (m *machine) scanVCPUForPreemption(c *vCPU, snap *preemptSnapshot, tick uint64, kickAllowed bool) bool {
	prevTick := snap.tick
	snap.tick = tick
	if !canKickAsync(c) || c.state.Load() != vCPUUser|vCPUGuest {
		snap.tick = 0
		return false
	}
	exits := c.userExits.Load()
	if prevTick == tick-1 && snap.exits == exits {
		if kickAllowed && c.kickToKernel(exits) {
			snap.tick = 0
			return true
		}
		return false
	}
	snap.exits = exits
	return false
}

// runPreemptor periodically kicks spinning user vCPUs in round-robin order
// while callers are blocked waiting for a user vCPU. It exits after
// preemptorIdleTicks consecutive idle ticks so uncontended workloads pay no
// background overhead.
func (m *machine) runPreemptor(stopCh, doneCh chan struct{}) {
	cleared := false
	defer func() {
		if !cleared {
			m.mu.Lock()
			m.preemptorDone = nil
			m.mu.Unlock()
		}
		close(doneCh)
	}()

	select {
	case <-stopCh:
		return
	default:
	}

	n := m.userVCPUs
	snapshots := make([]preemptSnapshot, n)

	cursor := 0
	idleTicks := 0
	tick := uint64(1)

	timer := time.NewTimer(preemptWaiterInterval)
	defer timer.Stop()

	for {
		unpinnedDemand, pinned := m.preemptDemandSplit()
		if unpinnedDemand+pinned <= 0 {
			idleTicks++
			if idleTicks >= preemptorIdleTicks {
				m.mu.Lock()
				unpinnedDemand, pinned = m.preemptDemandSplit()
				if unpinnedDemand+pinned <= 0 || m.preemptorStop == nil {
					m.preemptorDone = nil
					cleared = true
					m.mu.Unlock()
					return
				}
				m.mu.Unlock()
				idleTicks = 0
			}
		} else {
			idleTicks = 0
		}

		if unpinnedDemand+pinned > 0 {
			tick++
			nextCursor := cursor
			unpinnedKicked := 0

			for i := 0; i < n; i++ {
				idx := (cursor + i) % n
				c := m.vCPUsByID[idx]
				isPinned := pinned > 0 && c.pinnedWaitersCount.Load() > 0
				if !isPinned && unpinnedDemand <= 0 {
					continue
				}
				// Reclaim any idle vCPUReady vCPU that has eligible waiters.
				if c.state.Load() == vCPUReady {
					m.mu.Lock()
					var w *userWaiter
					if c.id < m.usedVCPUs && !c.handedOff && c.state.Load() == vCPUReady {
						w = m.releaseUserVCPULocked(c)
					}
					m.mu.Unlock()
					if w != nil {
						w.wake()
					}
					snapshots[idx].tick = 0
					continue
				}
				kickAllowed := isPinned || unpinnedKicked < unpinnedDemand
				if m.scanVCPUForPreemption(c, &snapshots[idx], tick, kickAllowed) {
					if !isPinned {
						unpinnedKicked++
						nextCursor = (idx + 1) % n
					}
				}
			}

			cursor = nextCursor
		} else {
			// Advance tick by 2 so all previous snapshots are invalidated
			// without zeroing the slice.
			tick += 2
		}

		select {
		case <-stopCh:
			return
		case <-timer.C:
			timer.Reset(preemptWaiterInterval)
		}
	}
}

// enqueueWaiterLocked links w into the appropriate wait queue and prepares
// runPreemptor if needed.
//
// Preconditions:
//   - !w.queued.
//   - If !preempted && preferredCPU >= 0, preferredCPU < m.userVCPUs.
//
// When doneCh is non-nil, the caller must launch go m.runPreemptor(stopCh,
// doneCh) after releasing m.mu.
//
// +checklocks:m.mu
func (m *machine) enqueueWaiterLocked(w *userWaiter, preempted bool, preferredCPU int) (stopCh, doneCh chan struct{}) {
	if w.queued {
		panic("userWaiter already queued")
	}
	w.grantedCPU = nil
	w.queued = true
	var (
		shift uint
		unit  uint64
	)
	switch {
	case preempted:
		m.preemptedWaiters.pushBack(w)
		shift, unit = waiterShiftUser, waiterUnitUser
	case preferredCPU >= 0:
		if preferredCPU >= m.userVCPUs {
			panic("preferredCPU out of range")
		}
		target := m.vCPUsByID[preferredCPU]
		target.pinnedWaiters.pushBack(w)
		// Publish pinnedWaitersCount before waiterUnitPinned in m.waiters so
		// Put's Dekker check observes the pinned waiter on target.
		target.pinnedWaitersCount.Add(1)
		shift, unit = waiterShiftPinned, waiterUnitPinned
	default:
		m.normalWaiters.pushBack(w)
		shift, unit = waiterShiftUser, waiterUnitUser
	}
	m.incWaitersLocked(shift, waiterFieldMask, unit)
	return m.startPreemptorLocked()
}

// dequeueUnpinnedWaiterLocked unlinks w from normalWaiters or preemptedWaiters.
//
// +checklocks:m.mu
// +checkescape:hard
func (m *machine) dequeueUnpinnedWaiterLocked(w *userWaiter, preempted bool) {
	if !w.queued {
		panic("userWaiter not queued")
	}
	w.queued = false
	if preempted {
		m.preemptedWaiters.remove(w)
		if m.preemptedWaiters.count == 0 {
			m.normalGrantsSincePreempted = 0
		}
	} else {
		m.normalWaiters.remove(w)
	}
	m.decWaitersLocked(waiterShiftUser, waiterFieldMask, waiterUnitUser)
}

// dequeuePinnedWaiterLocked unlinks w from target.pinnedWaiters.
//
// +checklocks:m.mu
// +checkescape:hard
func (m *machine) dequeuePinnedWaiterLocked(w *userWaiter, target *vCPU) {
	if !w.queued {
		panic("userWaiter not queued")
	}
	w.queued = false
	target.pinnedWaiters.remove(w)
	if target.pinnedWaitersCount.Add(-1) < 0 {
		panic("pinnedWaitersCount underflow")
	}
	m.decWaitersLocked(waiterShiftPinned, waiterFieldMask, waiterUnitPinned)
	if target.pinnedWaiters.count == 0 {
		target.unpinnedGrantsSincePinned = 0
	}
}

// dequeueWaiterLocked unlinks w from whichever queue it was enqueued in.
//
// +checklocks:m.mu
// +checkescape:hard
func (m *machine) dequeueWaiterLocked(w *userWaiter, preempted bool, preferredCPU int) {
	if !preempted && preferredCPU >= 0 {
		if preferredCPU >= m.userVCPUs {
			panic("preferredCPU out of range")
		}
		m.dequeuePinnedWaiterLocked(w, m.vCPUsByID[preferredCPU])
		return
	}
	m.dequeueUnpinnedWaiterLocked(w, preempted)
}

// recordUserGrantLocked updates cross-tier fairness accounting after a user
// vCPU grant.
//
// +checklocks:m.mu
// +checkescape:hard
func (m *machine) recordUserGrantLocked(preempted bool) {
	if preempted {
		m.normalGrantsSincePreempted = 0
	} else if m.preemptedWaiters.count > 0 {
		m.normalGrantsSincePreempted++
	}
}

// handoffUserVCPULocked reserves c for the highest-priority eligible waiter
// and returns that waiter so the caller can wake it after releasing m.mu.
// Returns nil if no queued waiter can accept c.
//
// Preconditions:
//   - c.id < m.userVCPUs.
//   - !c.handedOff.
//   - c.state.Load() == vCPUReady.
//
// +checklocks:m.mu
// +checkescape:hard
func (m *machine) handoffUserVCPULocked(c *vCPU) *userWaiter {
	if c.id >= m.userVCPUs || c.handedOff || c.state.Load() != vCPUReady {
		panic("invalid vCPU state for handoff")
	}

	var w *userWaiter
	preempted := false
	pinned := false
	switch {
	case m.preemptedWaiters.count > 0 && m.normalGrantsSincePreempted >= maxNormalGrantsPerPreempted:
		w = m.preemptedWaiters.head
		preempted = true
	case c.pinnedWaiters.count > 0 && (m.normalWaiters.count == 0 || c.unpinnedGrantsSincePinned >= maxNormalGrantsPerPinned):
		w = c.pinnedWaiters.head
		pinned = true
	case m.normalWaiters.count > 0:
		w = m.normalWaiters.head
		if c.pinnedWaiters.count > 0 {
			c.unpinnedGrantsSincePinned++
		}
	case m.preemptedWaiters.count > 0:
		w = m.preemptedWaiters.head
		preempted = true
	default:
		return nil
	}

	if pinned {
		m.dequeuePinnedWaiterLocked(w, c)
		c.unpinnedGrantsSincePinned = 0
	} else {
		m.dequeueUnpinnedWaiterLocked(w, preempted)
	}
	m.recordUserGrantLocked(preempted)
	if c.ownerTID != 0 {
		delete(m.vCPUsByTID, c.ownerTID)
		c.ownerTID = 0
	}
	c.handedOff = true
	w.grantedCPU = c
	return w
}

// releaseUserVCPULocked hands off a ready, unhanded-off user vCPU to the next
// eligible waiter, or signals reservedAvailable (giving reservedWaiters
// priority on single-vCPU hosts where userVCPUs == maxVCPUs).
//
// Preconditions:
//   - c.id < m.userVCPUs.
//   - !c.handedOff.
//   - c.state.Load() == vCPUReady.
//
// +checklocks:m.mu
// +checkescape:hard
func (m *machine) releaseUserVCPULocked(c *vCPU) *userWaiter {
	if m.userVCPUs == m.maxVCPUs && m.reservedWaiters() > 0 {
		m.reservedAvailable.Signal()
		return nil
	}
	if w := m.handoffUserVCPULocked(c); w != nil {
		return w
	}
	if m.reservedWaiters() > 0 {
		m.reservedAvailable.Signal()
	}
	return nil
}

// hasEligibleUserWaiterLocked reports whether any queued user waiter can
// accept c.
//
// +checklocksread:m.mu
// +checkescape:hard
func (m *machine) hasEligibleUserWaiterLocked(c *vCPU) bool {
	return m.unpinnedUserWaiters() > 0 || c.pinnedWaiters.count > 0
}

// handoffFreeUserVCPUsLocked scans for unallocated, ready, or idle guest-mode
// user vCPUs and hands them off to eligible queued waiters. If targetCPU >= 0,
// only vCPUsByID[targetCPU] is scanned. All non-blocking handoffs (unallocated
// and vCPUReady vCPUs) run before waiting on any idle vCPUGuest vCPU. If an
// idle guest vCPU must exit guest mode, m.mu is temporarily released around
// waitUntilNot after waking any collected waiters and launching runPreemptor if
// doneCh is non-nil.
//
// +checklocks:m.mu
func (m *machine) handoffFreeUserVCPUsLocked(self *userWaiter, targetCPU int, toWake []*userWaiter, stopCh, doneCh chan struct{}) ([]*userWaiter, chan struct{}) {
	if m.userVCPUs == m.maxVCPUs && m.reservedWaiters() > 0 {
		return toWake, doneCh
	}

	if targetCPU < 0 {
		for m.usedVCPUs < m.userVCPUs {
			c := m.vCPUsByID[m.usedVCPUs]
			w := m.handoffUserVCPULocked(c)
			if w == nil {
				break
			}
			m.usedVCPUs++
			if w != self {
				toWake = append(toWake, w)
			}
		}
	}

	start, end := 0, m.usedVCPUs
	if targetCPU >= 0 {
		if targetCPU >= m.usedVCPUs {
			return toWake, doneCh
		}
		start, end = targetCPU, targetCPU+1
	}

	// Phase 1: hand off all vCPUReady vCPUs without dropping m.mu so ready
	// vCPUs are never delayed behind an idle vCPUGuest wait.
	hasGuest := false
	for i := start; i < end; i++ {
		if m.totalUserWaiters() == 0 {
			break
		}
		c := m.vCPUsByID[i]
		if c.handedOff || !m.hasEligibleUserWaiterLocked(c) {
			continue
		}
		switch c.state.Load() {
		case vCPUReady:
			if w := m.handoffUserVCPULocked(c); w != nil && w != self {
				toWake = append(toWake, w)
			}
		case vCPUGuest, vCPUGuest | vCPUWaiter:
			hasGuest = true
		}
	}
	if !hasGuest {
		return toWake, doneCh
	}

	// Phase 2: wait for idle vCPUGuest vCPUs to exit guest mode with m.mu
	// released. Track active full scans in m.handoffScans so concurrent
	// unpinned arrivals do not elide scanning while m.mu is unlocked.
	for i := start; i < end; i++ {
		if m.totalUserWaiters() == 0 || (m.userVCPUs == m.maxVCPUs && m.reservedWaiters() > 0) {
			break
		}
		if self != nil && (self.grantedCPU != nil || self.interrupted.Load()) {
			break
		}
		c := m.vCPUsByID[i]
		if c.handedOff || !m.hasEligibleUserWaiterLocked(c) {
			continue
		}
		switch c.state.Load() {
		case vCPUReady:
			if w := m.handoffUserVCPULocked(c); w != nil && w != self {
				toWake = append(toWake, w)
			}
		case vCPUGuest:
			if !c.state.CompareAndSwap(vCPUGuest, vCPUGuest|vCPUWaiter) {
				i--
				continue
			}
			fallthrough
		case vCPUGuest | vCPUWaiter:
			if targetCPU < 0 {
				m.handoffScans++
			}
			m.unlockAndWake(toWake, nil, stopCh, doneCh)
			toWake = toWake[:0]
			doneCh = nil
			c.waitUntilNot(vCPUGuest | vCPUWaiter)
			m.mu.Lock()
			if targetCPU < 0 {
				m.handoffScans--
			}
			if !c.handedOff {
				switch c.state.Load() {
				case vCPUReady:
					if w := m.releaseUserVCPULocked(c); w != nil && w != self {
						toWake = append(toWake, w)
					}
				case vCPUGuest, vCPUGuest | vCPUWaiter:
					// Retry after EINTR unless self already completed or was
					// interrupted.
					if self == nil || (self.grantedCPU == nil && !self.interrupted.Load()) {
						i--
					}
				}
			}
		}
	}
	return toWake, doneCh
}

// stealGuestVCPULocked waits for a non-handed-off vCPU in vCPUGuest or
// vCPUGuest|vCPUWaiter to exit guest mode and transitions it to vCPUUser.
//
// +checklocks:m.mu
func (m *machine) stealGuestVCPULocked(c *vCPU) {
	for {
		switch c.state.Load() {
		case vCPUReady:
			if c.state.CompareAndSwap(vCPUReady, vCPUUser) {
				return
			}
		case vCPUGuest:
			if c.state.CompareAndSwap(vCPUGuest, vCPUGuest|vCPUWaiter) {
				c.waitUntilNot(vCPUGuest | vCPUWaiter)
			}
		case vCPUGuest | vCPUWaiter:
			c.waitUntilNot(vCPUGuest | vCPUWaiter)
		default:
			panic("unexpected vCPU state while stealing")
		}
	}
}

// bindVCPULocked binds c to tid in m.vCPUsByTID, detaching any prior ownerTID.
//
// +checklocks:m.mu
func (m *machine) bindVCPULocked(c *vCPU, tid uint64) {
	if c.ownerTID != 0 {
		delete(m.vCPUsByTID, c.ownerTID)
	}
	c.ownerTID = tid
	m.vCPUsByTID[tid] = c
}

// detachVCPULocked detaches old from tid (the caller's locked OS thread),
// exiting guest mode first if necessary so old is left in vCPUReady.
//
// Preconditions:
//   - The calling OS thread is locked to tid.
//   - m.vCPUsByTID[tid] == old.
//
// +checklocks:m.mu
// +checkescape:hard
func (m *machine) detachVCPULocked(old *vCPU, tid uint64) {
	if old.state.Load()&vCPUGuest != 0 {
		redpill()
	}
	delete(m.vCPUsByTID, tid)
	old.ownerTID = 0
}

// tryAcquireAnyUserVCPULocked acquires an existing TID-bound, unallocated,
// ready, or (if allowSteal is true) idle guest user vCPU and binds it to tid.
// If allowPinned is false, vCPUs with queued pinned waiters are skipped. The
// third return value is nil when tid has no prior vCPU or reuses it directly;
// otherwise it is the prior TID-bound vCPU (detached into vCPUReady if a
// different vCPU was acquired, or still bound if acquisition failed).
//
// Preconditions:
//   - The calling OS thread is locked to tid.
//
// +checklocks:m.mu
func (m *machine) tryAcquireAnyUserVCPULocked(tid uint64, allowPinned, allowSteal bool) (*vCPU, *metric.FieldValue, *vCPU) {
	old := m.vCPUsByTID[tid]
	if old != nil && (allowPinned || old.pinnedWaiters.count == 0) {
		old.lock()
		return old, &getVCPUAcquisitionReused, nil
	}

	var (
		c       *vCPU
		acqType *metric.FieldValue
	)
	if m.usedVCPUs < m.userVCPUs {
		c = m.vCPUsByID[m.usedVCPUs]
		m.usedVCPUs++
		c.lock()
		acqType = &getVCPUAcquisitionUnused
	} else {
		var guestCandidate *vCPU
		for _, cand := range m.vCPUsByID[:m.usedVCPUs] {
			if cand.handedOff {
				continue
			}
			if !allowPinned && cand.pinnedWaiters.count > 0 {
				continue
			}
			switch cand.state.Load() {
			case vCPUReady:
				if cand.state.CompareAndSwap(vCPUReady, vCPUUser) {
					c = cand
					acqType = &getVCPUAcquisitionUnused
				}
			case vCPUGuest, vCPUGuest | vCPUWaiter:
				if allowSteal && guestCandidate == nil {
					guestCandidate = cand
				}
			}
			if c != nil {
				break
			}
		}
		if c == nil && guestCandidate != nil {
			m.stealGuestVCPULocked(guestCandidate)
			c = guestCandidate
			acqType = &getVCPUAcquisitionStolen
		}
	}

	if c == nil {
		return nil, nil, old
	}
	if old != nil {
		m.detachVCPULocked(old, tid)
	}
	m.bindVCPULocked(c, tid)
	return c, acqType, old
}

// tryAcquireSpecificVCPULocked attempts a non-blocking acquisition of target
// (reusing old if old == target, or claiming target in vCPUReady) and binds it
// to tid. The third return value is nil when tid has no prior vCPU or reuses
// target directly; otherwise it is the prior TID-bound vCPU (detached into
// vCPUReady if target was acquired, or still bound if acquisition failed).
//
// Preconditions:
//   - The calling OS thread is locked to tid.
//
// +checklocks:m.mu
func (m *machine) tryAcquireSpecificVCPULocked(target *vCPU, tid uint64) (*vCPU, *metric.FieldValue, *vCPU) {
	old := m.vCPUsByTID[tid]
	if old == target {
		target.lock()
		return target, &getVCPUAcquisitionReused, nil
	}
	if target.handedOff || target.state.Load() != vCPUReady || !target.state.CompareAndSwap(vCPUReady, vCPUUser) {
		return nil, nil, old
	}

	if old != nil {
		m.detachVCPULocked(old, tid)
	}
	m.bindVCPULocked(target, tid)
	return target, &getVCPUAcquisitionUnused, old
}

// unlockAndWake releases m.mu, wakes all waiters in toWake (and next if
// non-nil), and starts runPreemptor if doneCh is non-nil.
//
// +checklocksrelease:m.mu
func (m *machine) unlockAndWake(toWake []*userWaiter, next *userWaiter, stopCh, doneCh chan struct{}) {
	m.mu.Unlock()
	for _, w := range toWake {
		w.wake()
	}
	if next != nil {
		next.wake()
	}
	if doneCh != nil {
		go m.runPreemptor(stopCh, doneCh)
	}
}

// getForUser acquires a user vCPU on the slow/contended path. If preempted is
// true, the caller queues in preemptedWaiters behind normalWaiters (subject to
// bounded cross-tier fairness). If preferredCPU >= 0 (only when !preempted),
// the caller requests that specific vCPU ID.
//
// Returns nil if w.interrupted is set before a vCPU is claimed. Otherwise
// returns with the calling OS thread locked.
func (m *machine) getForUser(w *userWaiter, preempted bool, preferredCPU int) *vCPU {
	if preempted || preferredCPU >= 0 || m.hasPreemptDemand() {
		// Exit guest mode before taking m.mu so any VM-exit happens outside
		// the global lock.
		redpillIfInGuest()
	}

	m.mu.Lock()
	if w.interrupted.Load() {
		m.mu.Unlock()
		return nil
	}
	if preempted || preferredCPU >= m.usedVCPUs {
		preferredCPU = -1
	}

	// Determine whether this newcomer must defer behind queued waiters.
	shouldDefer := false
	switch {
	case m.userVCPUs == m.maxVCPUs && m.reservedWaiters() > 0:
		shouldDefer = true
	case preempted:
		shouldDefer = m.totalUserWaiters() > 0
	case m.preemptedWaiters.count > 0 && m.normalGrantsSincePreempted >= maxNormalGrantsPerPreempted:
		shouldDefer = true
	case preferredCPU >= 0:
		target := m.vCPUsByID[preferredCPU]
		shouldDefer = target.pinnedWaiters.count > 0 || (m.normalWaiters.count > 0 && target.unpinnedGrantsSincePinned < maxNormalGrantsPerPinned)
	default:
		shouldDefer = m.normalWaiters.count > 0 || m.preemptedWaiters.count > 0
	}

	var old *vCPU
	if !shouldDefer {
		runtime.LockOSThread()
		tid := hosttid.Current()

		var (
			c       *vCPU
			acqType *metric.FieldValue
		)
		if preferredCPU >= 0 {
			c, acqType, old = m.tryAcquireSpecificVCPULocked(m.vCPUsByID[preferredCPU], tid)
		} else {
			c, acqType, old = m.tryAcquireAnyUserVCPULocked(tid, false /* allowPinned */, false /* allowSteal */)
		}
		if c != nil {
			m.recordUserGrantLocked(preempted)
			var next *userWaiter
			if old != nil {
				next = m.releaseUserVCPULocked(old)
			}
			m.mu.Unlock()
			if next != nil {
				next.wake()
			}
			if acqType != &getVCPUAcquisitionReused {
				c.loadSegments(tid)
			}
			getVCPUCounter.Increment(acqType)
			return c
		}

		// Exit guest mode on this locked OS thread before unlocking if it
		// still holds another idle vCPU (e.g., when preferredCPU was busy or
		// the bound vCPU had pinned waiters).
		if old != nil && old.state.Load()&vCPUGuest != 0 {
			redpill()
		}
		runtime.UnlockOSThread()
	}

	hadUnpinned := m.unpinnedUserWaiters() > 0
	hadHandoffScan := m.handoffScans > 0
	stopCh, doneCh := m.enqueueWaiterLocked(w, preempted, preferredCPU)

	var wakeBuf [4]*userWaiter
	toWake := wakeBuf[:0]
	if old != nil && !old.handedOff && old.state.Load() == vCPUReady {
		if next := m.releaseUserVCPULocked(old); next != nil && next != w {
			toWake = append(toWake, next)
		}
	}
	if w.grantedCPU == nil {
		if preferredCPU >= 0 {
			toWake, doneCh = m.handoffFreeUserVCPUsLocked(w, preferredCPU, toWake, stopCh, doneCh)
		} else if !hadUnpinned || hadHandoffScan {
			toWake, doneCh = m.handoffFreeUserVCPUsLocked(w, -1, toWake, stopCh, doneCh)
		}
	}

	for w.grantedCPU == nil {
		if w.interrupted.Load() {
			m.dequeueWaiterLocked(w, preempted, preferredCPU)
			m.unlockAndWake(toWake, nil, stopCh, doneCh)
			return nil
		}
		m.unlockAndWake(toWake, nil, stopCh, doneCh)
		toWake = wakeBuf[:0]
		stopCh, doneCh = nil, nil

		w.waiter.WaitAndAckAll()

		m.mu.Lock()
	}

	c := w.grantedCPU
	w.grantedCPU = nil
	if w.interrupted.Load() {
		c.handedOff = false
		next := m.releaseUserVCPULocked(c)
		m.unlockAndWake(toWake, next, stopCh, doneCh)
		return nil
	}

	runtime.LockOSThread()
	tid := hosttid.Current()
	old = m.vCPUsByTID[tid]
	if old != nil && preferredCPU < 0 && old.pinnedWaiters.count == 0 {
		// Reuse the OS thread's existing vCPU and pass c along to the next
		// waiter to avoid redpill and segment reloads.
		old.lock()
		c.handedOff = false
		next := m.releaseUserVCPULocked(c)
		m.unlockAndWake(toWake, next, stopCh, doneCh)
		getVCPUCounter.Increment(&getVCPUAcquisitionReused)
		return old
	}

	var next *userWaiter
	if old != nil {
		m.detachVCPULocked(old, tid)
		next = m.releaseUserVCPULocked(old)
	}
	c.handedOff = false
	if !c.state.CompareAndSwap(vCPUReady, vCPUUser) {
		panic("unexpected handed-off vCPU state")
	}
	m.bindVCPULocked(c, tid)
	m.unlockAndWake(toWake, next, stopCh, doneCh)
	c.loadSegments(tid)
	getVCPUCounter.Increment(&getVCPUAcquisitionUnused)
	return c
}

// Put puts the current vCPU.
//
// +checkescape:hard
func (m *machine) Put(c *vCPU) {
	inGuest := c.unlock()
	w := m.waiters.Load()
	if w == 0 {
		runtime.UnlockOSThread()
		return
	}
	m.putContended(c, w, inGuest)
}

// putContended handles Put when any waiter counter is non-zero in m.waiters. It
// takes ownership of unlocking the caller's OS thread.
//
//go:noinline
func (m *machine) putContended(c *vCPU, w uint64, inGuest bool) {
	needUserHandoff := w&waiterMaskUser != 0 ||
		(w&waiterMaskPinned != 0 && c.pinnedWaitersCount.Load() != 0) ||
		(w&waiterMaskReserved != 0 && m.userVCPUs == m.maxVCPUs)
	if !needUserHandoff {
		runtime.UnlockOSThread()
		if w&waiterMaskReserved != 0 {
			m.mu.RLock()
			if m.reservedWaiters() > 0 {
				m.reservedAvailable.Signal()
			}
			m.mu.RUnlock()
		}
		return
	}
	if inGuest {
		// Leave guest mode while still locked to c's OS thread so a woken
		// waiter can acquire c immediately in vCPUReady without waiting for
		// this thread's next host syscall.
		redpill()
	}
	runtime.UnlockOSThread()
	m.putSlow(c)
}

// putSlow handles Put when user waiters (or single-vCPU page-table waiters)
// may need c handed off.
func (m *machine) putSlow(c *vCPU) {
	m.mu.Lock()
	for {
		if c.handedOff {
			m.mu.Unlock()
			return
		}
		w := m.waiters.Load()
		hasReserved := w&waiterMaskReserved != 0
		singleVCPUReserved := hasReserved && m.userVCPUs == m.maxVCPUs
		hasEligibleUser := w&waiterMaskUser != 0 || c.pinnedWaiters.count > 0
		if !singleVCPUReserved && !hasEligibleUser {
			if hasReserved {
				m.reservedAvailable.Signal()
			}
			m.mu.Unlock()
			return
		}

		switch c.state.Load() {
		case vCPUReady:
			waiter := m.releaseUserVCPULocked(c)
			m.mu.Unlock()
			if waiter != nil {
				waiter.wake()
			}
			return
		case vCPUGuest:
			if !c.state.CompareAndSwap(vCPUGuest, vCPUGuest|vCPUWaiter) {
				continue
			}
			fallthrough
		case vCPUGuest | vCPUWaiter:
			// Release m.mu while waiting for the owning OS thread to exit
			// guest mode so other vCPUs do not stall.
			m.mu.Unlock()
			c.waitUntilNot(vCPUGuest | vCPUWaiter)
			m.mu.Lock()
		default:
			// Another caller already acquired c before we took m.mu.
			m.mu.Unlock()
			return
		}
	}
}

// getForPageTables gets a vCPU for page table updates.
//
// If all vCPUs that can run application code are in use, getForPageTables uses
// a reserved vCPU so page table updates avoid waiting for user vCPU preemption
// and do not disrupt running application vCPUs. Reserved vCPUs never run
// application code, and each caller holds one for one page table update only.
//
// This will return with the OS thread locked. The caller must release the vCPU
// with putForPageTables.
func (m *machine) getForPageTables() *vCPU {
	m.mu.RLock()
	runtime.LockOSThread()
	tid := hosttid.Current()
	if c := m.vCPUsByTID[tid]; c != nil {
		c.lock()
		m.mu.RUnlock()
		getVCPUCounter.Increment(&getVCPUAcquisitionFastReused)
		return c
	}
	runtime.UnlockOSThread()
	m.mu.RUnlock()

	m.mu.Lock()
	waiting := false
	for {
		runtime.LockOSThread()
		tid := hosttid.Current()

		// Try an available user vCPU (including TID reuse). Because
		// allowPinned is true, any TID-bound vCPU is reused directly and old is
		// always nil.
		if c, acqType, _ := m.tryAcquireAnyUserVCPULocked(tid, true /* allowPinned */, true /* allowSteal */); c != nil {
			if waiting {
				m.decWaitersLocked(waiterShiftReserved, waiterFieldMask, waiterUnitReserved)
			}
			m.mu.Unlock()
			if acqType != &getVCPUAcquisitionReused {
				c.loadSegments(tid)
			}
			getVCPUCounter.Increment(acqType)
			return c
		}

		// This thread has no vCPU in m.vCPUsByTID, so it is not in guest mode
		// (see Get and putForPageTables).
		for _, c := range m.vCPUsByID[m.userVCPUs:] {
			if c.state.Load() == vCPUReady && c.state.CompareAndSwap(vCPUReady, vCPUUser) {
				if waiting {
					m.decWaitersLocked(waiterShiftReserved, waiterFieldMask, waiterUnitReserved)
				}
				m.mu.Unlock()
				c.loadSegments(tid)
				getVCPUCounter.Increment(&getVCPUAcquisitionReserved)
				return c
			}
		}

		// Everything is busy. Unlock the OS thread while waiting to avoid
		// spawning additional system threads.
		runtime.UnlockOSThread()
		if !waiting {
			// Publish reserved waiter demand and re-scan once before sleeping
			// to pair with Put / putForPageTables's lock-free fast path.
			m.incWaitersLocked(waiterShiftReserved, waiterFieldMask, waiterUnitReserved)
			waiting = true
			continue
		}
		if m.userVCPUs == m.maxVCPUs {
			// Single-vCPU hosts have no reserved vCPU; start the preemptor so
			// a spinning user vCPU yields for page table updates.
			if stopCh, doneCh := m.startPreemptorLocked(); doneCh != nil {
				go m.runPreemptor(stopCh, doneCh)
			}
		}
		m.reservedAvailable.Wait()
	}
}

// putForPageTables puts a vCPU returned by getForPageTables.
//
// +checkescape:hard
func (m *machine) putForPageTables(c *vCPU) {
	if c.id < m.userVCPUs {
		m.Put(c)
		return
	}

	// Leave guest mode, because reserved vCPUs are not in m.vCPUsByTID (see
	// Get). This also leaves c in vCPUReady, which makes it free.
	redpill()
	_ = c.unlock()
	runtime.UnlockOSThread()

	if m.waiters.Load()&waiterMaskReserved == 0 {
		return
	}
	m.mu.RLock()
	if m.reservedWaiters() > 0 {
		m.reservedAvailable.Signal()
	}
	m.mu.RUnlock()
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
	m.mu.Lock()
	defer m.mu.Unlock()

	// Clear from all PCIDs.
	for _, c := range m.vCPUsByID {
		if c != nil && c.PCIDs != nil {
			c.PCIDs.Drop(pt)
		}
	}
}

// lock marks the vCPU as in user mode. If vCPUWaiter is set on a guest-mode
// vCPU, it exits guest mode on the owning OS thread first so bluepillGuestExit
// clears vCPUWaiter and wakes waiters before vCPUUser is set.
//
// Preconditions:
//   - The vCPU is owned by the current locked OS thread (or freshly allocated
//     in vCPUReady) with machine.mu held (read or write).
//
//go:nosplit
func (c *vCPU) lock() {
	for !c.tryLockWithoutWaiter() {
	}
}

// tryLockWithoutWaiter marks the vCPU as in user mode unless vCPUWaiter is
// set, in which case it exits guest mode to wake waiters and returns false.
//
// Preconditions:
//   - The vCPU is owned by the current locked OS thread (or freshly allocated
//     in vCPUReady) with machine.mu held (read or write).
//
//go:nosplit
func (c *vCPU) tryLockWithoutWaiter() bool {
	if c.state.CompareAndSwap(vCPUGuest, vCPUUser|vCPUGuest) {
		return true
	}
	return c.tryLockWithoutWaiterSlow()
}

// tryLockWithoutWaiterSlow handles tryLockWithoutWaiter when c is not in the
// uncontended vCPUGuest state.
//
//go:noinline
//go:nosplit
func (c *vCPU) tryLockWithoutWaiterSlow() bool {
	for {
		switch c.state.Load() {
		case vCPUGuest:
			if c.state.CompareAndSwap(vCPUGuest, vCPUUser|vCPUGuest) {
				return true
			}
		case vCPUReady:
			if c.state.CompareAndSwap(vCPUReady, vCPUUser) {
				return true
			}
		case vCPUGuest | vCPUWaiter:
			redpill()
			return false
		default:
			throw("invalid state")
		}
	}
}

// unlock clears the vCPUUser bit and reports whether the vCPU remains in guest
// mode.
//
//go:nosplit
func (c *vCPU) unlock() bool {
	if c.state.CompareAndSwap(vCPUUser|vCPUGuest, vCPUGuest) {
		// Happy path: no exits are forced, and we can continue executing in
		// guest mode with a single atomic access.
		return true
	}
	return c.unlockSlow()
}

// unlockSlow handles vCPU.unlock when c is not in the uncontended
// vCPUUser|vCPUGuest state.
//
//go:noinline
//go:nosplit
func (c *vCPU) unlockSlow() bool {
	origState := c.state.Load()
	for !c.state.CompareAndSwap(origState, origState&^vCPUUser) {
		origState = c.state.Load()
	}
	switch origState {
	case vCPUUser:
		// Normal host-mode state.
		return false
	case vCPUUser | vCPUGuest:
		return true
	case vCPUUser | vCPUGuest | vCPUWaiter:
		// Force a transition: this must trigger a notification when we
		// return from guest mode. We must clear vCPUWaiter here
		// anyways, because BounceToKernel will force a transition only
		// from ring3 to ring0, which will not clear this bit. Halt may
		// workaround the issue, but if there is no exception or
		// syscall in this period, BounceToKernel will hang.
		atomicbitops.AndUint32(&c.state, ^vCPUWaiter)
		c.notify()
		return false
	case vCPUUser | vCPUWaiter:
		// Waiting for the lock to be released; the responsibility is
		// on us to notify the waiter and clear the associated bit.
		atomicbitops.AndUint32(&c.state, ^vCPUWaiter)
		c.notify()
		return false
	default:
		throw("invalid state")
		return false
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
		switch state := c.state.Load(); state {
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
			if state == vCPUGuest && !forceGuestExit {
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
				if errno := hostsyscall.RawSyscallErrno(unix.SYS_TGKILL, uintptr(pid), uintptr(c.tid.Load()), uintptr(bounceSignal)); errno == 0 {
					break
				} else if errno == unix.EAGAIN {
					continue
				} else {
					// Nothing else should be returned by tgkill.
					throw("unexpected tgkill error")
				}
			}
		case vCPUGuest | vCPUWaiter, vCPUUser | vCPUGuest | vCPUWaiter:
			if state == vCPUGuest|vCPUWaiter && !forceGuestExit {
				// See above.
				return
			}
			// Wait for the transition. This again should happen
			// from the bluepill handler, but on the way out.
			c.waitUntilNot(state)
		default:
			// Should not happen: the above is exhaustive.
			panic("invalid state")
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

// kickToKernel asynchronously signals a vCPU executing guest user code at
// userExits == exits to return to the kernel without waiting for the exit to
// complete. It returns true if the signal was sent.
//
// +checkescape:hard
func (c *vCPU) kickToKernel(exits uint64) bool {
	if pid <= 0 || pid > math.MaxInt32 {
		return false
	}
	tid := c.tid.Load()
	if tid == 0 || tid > math.MaxInt32 {
		return false
	}
	// Verify state after loading tid so a vCPU handoff before the tid load
	// cannot direct the signal at another thread.
	if !canKickAsync(c) || c.userExits.Load() != exits || c.state.Load() != vCPUUser|vCPUGuest {
		return false
	}
	c.preemptedExit.Store(exits + 1)
	if errno := hostsyscall.RawSyscallErrno(unix.SYS_TGKILL, uintptr(pid), uintptr(tid), uintptr(bounceSignal)); errno != 0 {
		c.preemptedExit.Store(0)
		if errno != unix.EAGAIN && errno != unix.ESRCH {
			throw("unexpected tgkill error")
		}
		return false
	}
	return true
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
