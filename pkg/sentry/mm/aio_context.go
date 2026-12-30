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

package mm

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/usermem"
)

// aioManager creates and manages asynchronous I/O contexts.
//
// +stateify savable
type aioManager struct {
	mu aioManagerMutex `state:"nosave"`

	// contexts is the set of asynchronous I/O contexts.
	//
	// +checklocks:mu
	contexts map[uint32]*AIOContext

	// +checklocks:mu
	nextRingID uint32
}

// +checklocksexclude:mm.aioManager.mu
func (mm *MemoryManager) destroyAIOManager(ctx context.Context) {
	mm.aioManager.mu.Lock()
	defer mm.aioManager.mu.Unlock()

	for id, aio := range mm.aioManager.contexts {
		delete(mm.aioManager.contexts, id)
		aio.destroy(ctx)
	}
}

// +checklocksexclude:a.mu
func (a *aioManager) newAIOContext(events uint32, addr uint64, ring *aioMappable, view safemem.BlockSeq, reserved *atomicbitops.Int32) *AIOContext {
	a.mu.Lock()
	defer a.mu.Unlock()
	for a.contexts[a.nextRingID] != nil {
		a.nextRingID++
	}
	id := a.nextRingID
	a.nextRingID++
	ring.IncRef()
	ring.id = id
	ringHeader(view).ID = id
	aio := &AIOContext{
		reserved: reserved,
		ring:     ring, addr: addr, view: view,
		requestReady:   make(chan struct{}, 1),
		maxOutstanding: events,
	}
	a.contexts[id] = aio
	return aio
}

// +checklocks:a.mu
func (a *aioManager) lookupLocked(id uint32, addr uint64) *AIOContext {
	if aio := a.contexts[id]; aio != nil && aio.addr == addr {
		return aio
	}
	return nil
}

// AIOContext is a single asynchronous I/O context.
//
// +stateify savable
type AIOContext struct {
	// requestReady is the notification channel used for all requests.
	//
	// +checklocks:mu
	requestReady chan struct{} `state:"nosave"`

	mu aioContextMutex `state:"nosave"`

	// ring holds a reference until destruction, even if userspace unmaps it.
	ring *aioMappable
	// addr is the current handle, protected by aioManager.mu.
	addr uint64
	// +checklocks:mu
	view safemem.BlockSeq `state:"nosave"`
	// head and tail are validated indices. Only the shared head is input.
	// +checklocks:mu
	head uint32
	// +checklocks:mu
	tail uint32
	// +checklocks:mu
	pending        uint32
	maxOutstanding uint32
	// reserved is the kernel-wide count to which maxOutstanding was charged.
	reserved *atomicbitops.Int32

	// dead is set when the context is destroyed.
	//
	// +checklocks:mu
	dead bool `state:"zerovalue"`
}

// destroy marks the context dead.
//
// +checklocksexclude:aio.mu
func (aio *AIOContext) destroy(ctx context.Context) {
	aio.mu.Lock()
	defer aio.mu.Unlock()
	aio.dead = true
	aio.view = safemem.BlockSeq{}
	aio.ring.DecRef(ctx)
	aio.reserved.Add(-int32(aio.maxOutstanding))
	aio.checkForDone()
}

// +checklocks:aio.mu
func (aio *AIOContext) checkForDone() {
	if aio.dead && aio.pending == 0 {
		close(aio.requestReady)
		aio.requestReady = nil
	}
}

// Prepare reserves space for a new request, returning nil if available.
// Returns EAGAIN if the context is busy and EINVAL if the context is dead.
//
// +checklocksexclude:aio.mu
func (aio *AIOContext) Prepare() error {
	aio.mu.Lock()
	defer aio.mu.Unlock()
	if aio.dead {
		// Context died after the caller looked it up.
		return linuxerr.EINVAL
	}
	aio.refreshHead()
	if aio.pending+aio.available() >= aio.maxOutstanding {
		// Context is busy.
		return linuxerr.EAGAIN
	}
	aio.pending++
	return nil
}

// PopRequest pops a completed request if available, this function does not do
// any blocking. Returns false if no request is available.
//
// +checklocksexclude:aio.mu
func (aio *AIOContext) PopRequest() (*linux.IOEvent, bool) {
	aio.mu.Lock()
	defer aio.mu.Unlock()
	if aio.dead {
		return nil, false
	}
	aio.refreshHead()
	if aio.head == aio.tail {
		return nil, false
	}
	var ev linux.IOEvent
	ev.UnmarshalUnsafe(aio.eventSlot(aio.head))
	aio.head = aio.next(aio.head)
	ringHead(aio.view).Store(aio.head)
	return &ev, true
}

// FinishRequest publishes the record before waking either kind of waiter.
//
// +checklocksexclude:aio.mu
func (aio *AIOContext) FinishRequest(ev *linux.IOEvent) {
	aio.mu.Lock()
	defer aio.mu.Unlock()
	aio.pending--
	if aio.dead {
		aio.checkForDone()
		return
	}
	ev.MarshalUnsafe(aio.eventSlot(aio.tail))
	aio.tail = aio.next(aio.tail)
	ringTail(aio.view).Store(aio.tail)
	select {
	case aio.requestReady <- struct{}{}:
	default:
	}
}

// +checklocks:aio.mu
func (aio *AIOContext) refreshHead() {
	head := ringHead(aio.view).Load()
	if head < aio.ring.slots() && aio.distance(aio.head, head) <= aio.available() {
		aio.head = head
	}
}

func (aio *AIOContext) distance(from, to uint32) uint32 {
	if to >= from {
		return to - from
	}
	return aio.ring.slots() - from + to
}

// +checklocks:aio.mu
func (aio *AIOContext) available() uint32 { return aio.distance(aio.head, aio.tail) }

func (aio *AIOContext) next(i uint32) uint32 {
	if i+1 == aio.ring.slots() {
		return 0
	}
	return i + 1
}

// +checklocks:aio.mu
func (aio *AIOContext) eventSlot(i uint32) []byte {
	// Both the header and each event are 32 bytes; no slot crosses a page.
	return aio.view.DropFirst(linux.AIORingSize + int(i)*linux.IOEventSize).Head().TakeFirst(linux.IOEventSize).ToSlice()
}

// WaitChannel returns a channel that is notified when an AIO request is
// completed. Returns nil if the context is destroyed and there are no more
// outstanding requests.
//
// +checklocksexclude:aio.mu
func (aio *AIOContext) WaitChannel() chan struct{} {
	aio.mu.Lock()
	defer aio.mu.Unlock()
	return aio.requestReady
}

// Dead returns true if the context has been destroyed.
//
// +checklocksexclude:aio.mu
func (aio *AIOContext) Dead() bool {
	aio.mu.Lock()
	defer aio.mu.Unlock()
	return aio.dead
}

// CancelPendingRequest forgets about a request that hasn't yet completed.
//
// +checklocksexclude:aio.mu
func (aio *AIOContext) CancelPendingRequest() {
	aio.mu.Lock()
	defer aio.mu.Unlock()

	aio.pending--
	aio.checkForDone()
}

// aioMappable implements memmap.MappingIdentity and memmap.Mappable for AIO
// ring buffers.
//
// +stateify savable
type aioMappable struct {
	memmap.MappableNoHugepages

	aioMappableRefs

	// id is assigned while registering the context under aioManager.mu.
	id uint32
	mf *pgalloc.MemoryFile `state:"nosave"`
	fr memmap.FileRange
}

func (m *aioMappable) slots() uint32 {
	return uint32((m.fr.Length() - linux.AIORingSize) / uint64(linux.IOEventSize))
}

func newAIOMappable(ctx context.Context, mf *pgalloc.MemoryFile, events uint32) (*aioMappable, error) {
	// One extra slot distinguishes a full ring from an empty one.
	length := hostarch.Addr(linux.AIORingSize + (int(events)+1)*linux.IOEventSize).MustRoundUp()
	fr, err := mf.Allocate(uint64(length), pgalloc.AllocOpts{Kind: usage.Anonymous, MemCgID: pgalloc.MemoryCgroupIDFromContext(ctx)})
	if err != nil {
		return nil, err
	}
	m := aioMappable{mf: mf, fr: fr}
	m.InitRefs()
	return &m, nil
}

// DecRef implements refs.RefCounter.DecRef.
func (m *aioMappable) DecRef(ctx context.Context) {
	m.aioMappableRefs.DecRef(func() {
		m.mf.DecRef(m.fr)
	})
}

// MappedName implements memmap.MappingIdentity.MappedName.
func (m *aioMappable) MappedName(ctx context.Context) string {
	return "[aio]"
}

// DeviceID implements memmap.MappingIdentity.DeviceID.
func (m *aioMappable) DeviceID() uint64 {
	return 0
}

// InodeID implements memmap.MappingIdentity.InodeID.
func (m *aioMappable) InodeID() uint64 {
	return 0
}

// Msync implements memmap.MappingIdentity.Msync.
func (m *aioMappable) Msync(ctx context.Context, mr memmap.MappableRange) error {
	// Linux: aio_ring_fops.fsync == NULL
	return linuxerr.EINVAL
}

// AddMapping implements memmap.Mappable.AddMapping.
func (m *aioMappable) AddMapping(_ context.Context, _ memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, _ bool) error {
	// Don't allow mappings to be expanded (in Linux, fs/aio.c:aio_ring_mmap()
	// sets VM_DONTEXPAND).
	if offset != 0 || uint64(ar.Length()) != m.fr.Length() {
		return linuxerr.EFAULT
	}
	return nil
}

// RemoveMapping implements memmap.Mappable.RemoveMapping.
func (m *aioMappable) RemoveMapping(context.Context, memmap.MappingSpace, hostarch.AddrRange, uint64, bool) {
}

// CopyMapping implements memmap.Mappable.CopyMapping.
func (m *aioMappable) CopyMapping(ctx context.Context, ms memmap.MappingSpace, srcAR, dstAR hostarch.AddrRange, offset uint64, _ bool) error {
	// Don't allow mappings to be expanded (in Linux, fs/aio.c:aio_ring_mmap()
	// sets VM_DONTEXPAND).
	if offset != 0 || uint64(srcAR.Length()) != m.fr.Length() || uint64(dstAR.Length()) != m.fr.Length() {
		return linuxerr.EFAULT
	}
	// Require that the mapping correspond to a live AIOContext. Compare
	// Linux's fs/aio.c:aio_ring_mremap().
	mm, ok := ms.(*MemoryManager)
	if !ok {
		return linuxerr.EINVAL
	}
	am := &mm.aioManager
	am.mu.Lock()
	defer am.mu.Unlock()
	aio := am.lookupLocked(m.id, uint64(srcAR.Start))
	if aio == nil || aio.ring != m {
		return linuxerr.EINVAL
	}
	aio.addr = uint64(dstAR.Start)
	return nil
}

// Translate implements memmap.Mappable.Translate.
func (m *aioMappable) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	var err error
	if required.End > m.fr.Length() {
		err = &memmap.BusError{linuxerr.EFAULT}
	}
	if source := optional.Intersect(memmap.MappableRange{0, m.fr.Length()}); source.Length() != 0 {
		return []memmap.Translation{
			{
				Source: source,
				File:   m.mf,
				Offset: m.fr.Start + source.Start,
				Perms:  hostarch.AnyAccess,
			},
		}, err
	}
	return nil, err
}

// InvalidateUnsavable implements memmap.Mappable.InvalidateUnsavable.
func (m *aioMappable) InvalidateUnsavable(ctx context.Context) error {
	return nil
}

// NewAIOContext creates a new context for asynchronous I/O.
//
// NewAIOContext is analogous to Linux's fs/aio.c:ioctx_alloc().
//
// +checklocksexclude:mm.mappingMu
// +checklocksexclude:mm.activeMu
// +checklocksexclude:mm.aioManager.mu
func (mm *MemoryManager) NewAIOContext(ctx context.Context, events uint32, reserved *atomicbitops.Int32) (uint64, *AIOContext, error) {
	if events == 0 {
		return 0, nil, linuxerr.EINVAL
	}
	for {
		used := reserved.Load()
		if events > uint32(linux.AIOMaxNr-used) {
			return 0, nil, linuxerr.EAGAIN
		}
		if reserved.CompareAndSwap(used, used+int32(events)) {
			break
		}
	}
	addr, aio, err := mm.createAIOContext(ctx, events, reserved)
	if err != nil {
		reserved.Add(-int32(events))
	}
	return addr, aio, err
}

func (mm *MemoryManager) createAIOContext(ctx context.Context, events uint32, reserved *atomicbitops.Int32) (uint64, *AIOContext, error) {
	m, err := newAIOMappable(ctx, mm.mf, events)
	if err != nil {
		return 0, nil, err
	}
	defer m.DecRef(ctx)
	view, err := m.mf.MapInternal(m.fr, hostarch.ReadWrite)
	if err != nil {
		return 0, nil, err
	}
	*ringHeader(view) = linux.AIORing{Nr: m.slots(), Magic: linux.AIO_RING_MAGIC, CompatFeatures: 1, HeaderLength: linux.AIORingSize}
	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:          m.fr.Length(),
		MappingIdentity: m,
		Mappable:        m,
		DontFork:        true,
		Perms:           hostarch.ReadWrite,
		MaxPerms:        hostarch.ReadWrite,
	})
	if err != nil {
		return 0, nil, err
	}
	id := uint64(addr)
	return id, mm.aioManager.newAIOContext(events, id, m, view, reserved), nil
}

// DestroyAIOContext destroys an asynchronous I/O context. It returns the
// destroyed context. nil if the context does not exist.
//
// +checklocksexclude:mm.mappingMu
// +checklocksexclude:mm.activeMu
// +checklocksexclude:mm.aioManager.mu
func (mm *MemoryManager) DestroyAIOContext(ctx context.Context, id uint64) *AIOContext {
	ringID, err := mm.aioRingID(ctx, id)
	if err != nil {
		return nil
	}

	return mm.destroyAIOContext(ctx, ringID, func(aio *AIOContext) bool { return aio.addr == id })
}

// AbortAIOContext rolls back setup if copying the handle to the caller failed.
// The mapping or its user-writable header may already have changed.
func (mm *MemoryManager) AbortAIOContext(ctx context.Context, aio *AIOContext) {
	mm.destroyAIOContext(ctx, aio.ring.id, func(registered *AIOContext) bool { return registered == aio })
}

// +checklocksexclude:mm.mappingMu
// +checklocksexclude:mm.activeMu
// +checklocksexclude:mm.aioManager.mu
func (mm *MemoryManager) destroyAIOContext(ctx context.Context, ringID uint32, matches func(*AIOContext) bool) *AIOContext {
	// Serialize removal with mremap and address reuse by a new context.
	mm.mappingMu.Lock()
	mm.aioManager.mu.Lock()
	aio := mm.aioManager.contexts[ringID]
	if aio == nil || !matches(aio) {
		mm.aioManager.mu.Unlock()
		mm.mappingMu.Unlock()
		return nil
	}
	delete(mm.aioManager.contexts, ringID)
	aio.destroy(ctx)
	mm.aioManager.mu.Unlock()
	var dropped []memmap.MappingIdentity
	ar, ok := hostarch.Addr(aio.addr).ToRange(aio.ring.fr.Length())
	if ok && !mm.isSealedLocked(ar) {
		_, dropped = mm.unmapLocked(ctx, ar, dropped)
	}
	mm.mappingMu.Unlock()
	for _, identity := range dropped {
		identity.DecRef(ctx)
	}
	return aio
}

// LookupAIOContext returns the context and makes its ring available to the sentry.
//
// +checklocksexclude:mm.mappingMu
// +checklocksexclude:mm.activeMu
// +checklocksexclude:mm.aioManager.mu
func (mm *MemoryManager) LookupAIOContext(ctx context.Context, id uint64) (*AIOContext, error) {
	ringID, err := mm.aioRingID(ctx, id)
	if err != nil {
		return nil, linuxerr.EINVAL
	}
	mm.aioManager.mu.Lock()
	aio := mm.aioManager.lookupLocked(ringID, id)
	mm.aioManager.mu.Unlock()
	if aio == nil {
		return nil, linuxerr.EINVAL
	}
	aio.mu.Lock()
	defer aio.mu.Unlock()
	if aio.dead {
		return nil, linuxerr.EINVAL
	}
	// Rebuild the internal mapping lazily after checkpoint restore.
	if aio.view.IsEmpty() {
		view, err := aio.ring.mf.MapInternal(aio.ring.fr, hostarch.ReadWrite)
		if err != nil {
			return nil, err
		}
		aio.view = view
	}
	return aio, nil
}

// +checklocksexclude:mm.mappingMu
// +checklocksexclude:mm.activeMu
func (mm *MemoryManager) aioRingID(ctx context.Context, addr uint64) (uint32, error) {
	var buf [4]byte
	_, err := mm.CopyIn(ctx, hostarch.Addr(addr), buf[:], usermem.IOOpts{})
	return hostarch.ByteOrder.Uint32(buf[:]), err
}
