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

// Package shm implements sysv shared memory segments.
//
// Known missing features:
//
//   - SHM_LOCK/SHM_UNLOCK are no-ops. The sentry currently doesn't implement
//     memory locking in general.
//
//   - SHM_HUGETLB and related flags for shmget(2) are ignored. There's no easy
//     way to implement hugetlb support on a per-map basis, and it has no impact
//     on correctness.
//
//   - SHM_NORESERVE for shmget(2) is ignored, the sentry doesn't implement swap
//     so it's meaningless to reserve space for swap.
//
//   - No per-process segment size enforcement. This feature probably isn't used
//     much anyways, since Linux sets the per-process limits to the system-wide
//     limits by default.
//
// Lock ordering: mm.mappingMu -> shm registry lock -> shm lock -> creator index lock
package shm

import (
	goContext "context"
	"fmt"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/kernel/ipc"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// Registry tracks all shared memory segments in an IPC namespace. The registry
// provides the mechanisms for creating and finding segments, and reporting
// global shm parameters.
//
// +stateify savable
type Registry struct {
	// userNS owns the IPC namespace this registry belong to. Immutable.
	userNS *auth.UserNamespace

	// reg defines basic fields and operations needed for all SysV registries.
	// The registry owns one ref per registered segment.
	reg *ipc.Registry

	// Sum of the sizes of all existing segments rounded up to page size, in
	// units of page size.
	//
	// +checklocks:reg.Mu
	totalPages uint64

	// rmidForced mirrors kernel.shm_rmid_forced for this IPC namespace.
	//
	// +checklocks:reg.Mu
	rmidForced bool

	// released is set at the start of IPC namespace teardown. A proc sysctl
	// inode may retain the registry's identity without owning an IPC
	// namespace reference.
	released atomicbitops.Bool

	// +checklocks:reg.Mu
	sysctlUsers int

	// +checklocks:reg.Mu
	sysctlCaches map[SysctlCache]struct{}

	// creatorMu protects creators.
	creatorMu sync.Mutex `state:"nosave"`

	// The root IPC registry indexes segments by their creating task across
	// IPC namespaces. Task identity survives setns and is not a PID.
	//
	// +checklocks:creatorMu
	creators map[Creator]map[*Shm]struct{}
}

// Creator identifies a task throughout its lifetime.
type Creator interface{ ShmCreator() }

// PID identifies a process in every PID namespace in which it is visible,
// like Linux's struct pid.
type PID interface {
	// IDIn returns the process's ID in the PID namespace of ctx, or 0 if the
	// process is not visible there.
	IDIn(ctx context.Context) int32
}

// NewRegistry creates a new shm registry.
func NewRegistry(userNS *auth.UserNamespace) *Registry {
	return &Registry{
		userNS: userNS,
		reg:    ipc.NewRegistry(userNS),
	}
}

// FindByID looks up a segment given an ID.
//
// FindByID returns a reference on Shm.
//
// +checklocksexclude:r.reg.Mu
func (r *Registry) FindByID(id ipc.ID) *Shm {
	r.reg.Mu.Lock()
	defer r.reg.Mu.Unlock()
	mech := r.reg.FindByID(id)
	if mech == nil {
		return nil
	}
	s := mech.(*Shm)
	s.IncRef()
	return s
}

// +checklocks:r.reg.Mu
// +checklocks:s.mu
func (r *Registry) dissociateKeyLocked(s *Shm) {
	if s.obj.Key != linux.IPC_PRIVATE {
		r.reg.DissociateKey(s.obj.Key)
		s.obj.Key = linux.IPC_PRIVATE
	}
}

// FindOrCreate looks up or creates a segment in the registry. It's functionally
// analogous to open(2).
//
// FindOrCreate returns a reference on Shm.
//
// +checklocksexclude:r.reg.Mu
func (r *Registry) FindOrCreate(ctx context.Context, creatorIndex *Registry, creator Creator, pid int32, key ipc.Key, size uint64, mode linux.FileMode, private, create, exclusive bool) (*Shm, error) {
	if (create || private) && (size < linux.SHMMIN || size > linux.SHMMAX) {
		// "A new segment was to be created and size is less than SHMMIN or
		// greater than SHMMAX." - man shmget(2)
		//
		// Note that 'private' always implies the creation of a new segment
		// whether IPC_CREAT is specified or not.
		return nil, linuxerr.EINVAL
	}

	r.reg.Mu.Lock()
	defer r.reg.Mu.Unlock()

	if r.reg.ObjectCount() >= linux.SHMMNI {
		// "All possible shared memory IDs have been taken (SHMMNI) ..."
		//   - man shmget(2)
		return nil, linuxerr.ENOSPC
	}

	if !private {
		shm, err := r.reg.Find(ctx, key, mode, create, exclusive)
		if err != nil {
			return nil, err
		}

		// Validate shm-specific parameters.
		if shm != nil {
			shm := shm.(*Shm)
			if size > shm.size {
				// "A segment for the given key exists, but size is greater than
				// the size of that segment." - man shmget(2)
				return nil, linuxerr.EINVAL
			}
			shm.IncRef()
			return shm, nil
		}
	}

	var sizeAligned uint64
	if val, ok := hostarch.Addr(size).RoundUp(); ok {
		sizeAligned = uint64(val)
	} else {
		return nil, linuxerr.EINVAL
	}

	if numPages := sizeAligned >> hostarch.PageShift; r.totalPages+numPages > linux.SHMALL {
		// "... allocating a segment of the requested size would cause the
		// system to exceed the system-wide limit on shared memory (SHMALL)."
		//   - man shmget(2)
		return nil, linuxerr.ENOSPC
	}

	// Need to create a new segment.
	s, err := r.newShmLocked(ctx, creatorIndex, creator, pid, key, auth.CredentialsFromContext(ctx), mode, size)
	if err != nil {
		return nil, err
	}
	// The initial reference is held by the registry. Take another to return to
	// the caller.
	s.IncRef()
	return s, nil
}

// newShmLocked creates a new segment in the registry.
//
// +checklocks:r.reg.Mu
func (r *Registry) newShmLocked(ctx context.Context, creatorIndex *Registry, creator Creator, pid int32, key ipc.Key, creds *auth.Credentials, mode linux.FileMode, size uint64) (*Shm, error) {
	mf := pgalloc.MemoryFileFromContext(ctx)
	if mf == nil {
		panic(fmt.Sprintf("context.Context %T lacks non-nil value for key %T", ctx, pgalloc.CtxMemoryFile))
	}
	devID, ok := deviceIDFromContext(ctx)
	if !ok {
		panic(fmt.Sprintf("context.Context %T lacks value for key %T", ctx, CtxDeviceID))
	}

	effectiveSize := uint64(hostarch.Addr(size).MustRoundUp())
	fr, err := mf.Allocate(effectiveSize, pgalloc.AllocOpts{Kind: usage.Anonymous, MemCgID: pgalloc.MemoryCgroupIDFromContext(ctx)})
	if err != nil {
		return nil, err
	}

	shm := &Shm{
		mf:            mf,
		registry:      r,
		devID:         devID,
		size:          size,
		effectiveSize: effectiveSize,
		obj:           ipc.NewObject(r.reg.UserNS, ipc.Key(key), creds, creds, mode),
		fr:            fr,
		creatorPID:    pid,
		creator:       creator,
		creatorIndex:  creatorIndex,
		changeTime:    ktime.NowFromContext(ctx),
	}
	if err := r.reg.Register(shm); err != nil {
		mf.DecRef(fr)
		return nil, err
	}
	shm.InitRefs()
	r.totalPages += effectiveSize >> hostarch.PageShift
	creatorIndex.addCreatorSegment(creator, shm)

	return shm, nil
}

// IPCInfo reports global parameters for sysv shared memory segments on this
// system. See shmctl(IPC_INFO).
func (r *Registry) IPCInfo() *linux.ShmParams {
	return &linux.ShmParams{
		ShmMax: linux.SHMMAX,
		ShmMin: linux.SHMMIN,
		ShmMni: linux.SHMMNI,
		ShmSeg: linux.SHMSEG,
		ShmAll: linux.SHMALL,
	}
}

// ShmInfo reports linux-specific global parameters for sysv shared memory
// segments on this system. See shmctl(SHM_INFO).
//
// +checklocksexclude:r.reg.Mu
func (r *Registry) ShmInfo() *linux.ShmInfo {
	r.reg.Mu.Lock()
	defer r.reg.Mu.Unlock()

	return &linux.ShmInfo{
		UsedIDs: int32(r.reg.LastIDUsed()),
		ShmTot:  r.totalPages,
		ShmRss:  r.totalPages, // We could probably get a better estimate from memory accounting.
		ShmSwp:  0,            // No reclaim at the moment.
	}
}

func (r *Registry) addCreatorSegment(creator Creator, s *Shm) {
	r.creatorMu.Lock()
	defer r.creatorMu.Unlock()
	if r.creators == nil {
		r.creators = make(map[Creator]map[*Shm]struct{})
	}
	segments := r.creators[creator]
	if segments == nil {
		segments = make(map[*Shm]struct{})
		r.creators[creator] = segments
	}
	segments[s] = struct{}{}
}

func (r *Registry) removeCreatorSegment(creator Creator, s *Shm) {
	r.creatorMu.Lock()
	defer r.creatorMu.Unlock()
	segments := r.creators[creator]
	delete(segments, s)
	if len(segments) == 0 {
		delete(r.creators, creator)
	}
}

// CreatorExit orphans the exiting task's segments.
func (r *Registry) CreatorExit(ctx context.Context, creator Creator) {
	r.creatorMu.Lock()
	segments := r.creators[creator]
	delete(r.creators, creator)
	r.creatorMu.Unlock()
	for s := range segments {
		s.creatorExit(ctx)
	}
}

func (s *Shm) creatorExit(ctx context.Context) {
	r := s.registry
	r.reg.Mu.Lock()
	s.mu.Lock()
	s.creator = nil
	destroy := r.shouldDestroyLocked(s)
	if destroy {
		r.destroyLocked(s)
	}
	s.mu.Unlock()
	r.reg.Mu.Unlock()
	if destroy {
		s.DecRef(ctx)
	}
}

// SysctlCache holds procfs identities that expire with an IPC registry.
type SysctlCache interface {
	ShmRegistryReleased(ctx context.Context, r *Registry)
}

// RegisterSysctlCache requests notification when the IPC namespace exits.
// The caller must hold a reference to the namespace.
func (r *Registry) RegisterSysctlCache(cache SysctlCache) {
	r.reg.Mu.Lock()
	defer r.reg.Mu.Unlock()
	if r.sysctlCaches == nil {
		r.sysctlCaches = make(map[SysctlCache]struct{})
	}
	r.sysctlCaches[cache] = struct{}{}
}

// UnregisterSysctlCache removes a procfs instance that is shutting down.
func (r *Registry) UnregisterSysctlCache(cache SysctlCache) {
	r.reg.Mu.Lock()
	delete(r.sysctlCaches, cache)
	r.reg.Mu.Unlock()
}

// Release marks all segments for destruction on last detach.
//
// +checklocksexclude:r.reg.Mu
func (r *Registry) Release(ctx context.Context) {
	r.reg.Mu.Lock()
	r.released.Store(true)
	detached := r.sweepLocked(false)
	r.invalidateSysctlsIfIdleLocked(ctx)
	for _, s := range detached {
		s.DecRef(ctx)
	}
}

// BeginRmidForced registers an active reader of the shm_rmid_forced sysctl.
//
// +checklocksexclude:r.reg.Mu
func (r *Registry) BeginRmidForced() error {
	r.reg.Mu.Lock()
	defer r.reg.Mu.Unlock()
	if r.released.Load() {
		return linuxerr.ENOENT
	}
	r.sysctlUsers++
	return nil
}

// EndRmidForced ends a shm_rmid_forced sysctl read.
//
// +checklocksexclude:r.reg.Mu
func (r *Registry) EndRmidForced(ctx context.Context) {
	r.reg.Mu.Lock()
	r.sysctlUsers--
	r.invalidateSysctlsIfIdleLocked(ctx)
}

// +checklocksrelease:r.reg.Mu
func (r *Registry) invalidateSysctlsIfIdleLocked(ctx context.Context) {
	if !r.released.Load() || r.sysctlUsers != 0 {
		r.reg.Mu.Unlock()
		return
	}
	caches := r.sysctlCaches
	r.sysctlCaches = nil
	r.reg.Mu.Unlock()
	for cache := range caches {
		cache.ShmRegistryReleased(ctx, r)
	}
}

// RmidForcedRegistered reports whether the namespace's sysctl is still
// registered.
func (r *Registry) RmidForcedRegistered() bool { return !r.released.Load() }

// RmidForced reads the control and sweeps orphaned segments when enabled.
//
// +checklocksexclude:r.reg.Mu
func (r *Registry) RmidForced(ctx context.Context) (bool, error) {
	r.reg.Mu.Lock()
	if r.released.Load() && r.sysctlUsers == 0 {
		r.reg.Mu.Unlock()
		return false, linuxerr.ENOENT
	}
	enabled := r.rmidForced
	var detached []*Shm
	if enabled {
		detached = r.sweepLocked(true)
	}
	r.reg.Mu.Unlock()
	for _, s := range detached {
		s.DecRef(ctx)
	}
	return enabled, nil
}

// SetRmidForced updates the control and sweeps orphaned segments when enabled.
//
// +checklocksexclude:r.reg.Mu
func (r *Registry) SetRmidForced(ctx context.Context, enabled bool) error {
	r.reg.Mu.Lock()
	if r.released.Load() && r.sysctlUsers == 0 {
		r.reg.Mu.Unlock()
		return linuxerr.ENOENT
	}
	r.rmidForced = enabled
	var detached []*Shm
	if enabled {
		detached = r.sweepLocked(true)
	}
	r.reg.Mu.Unlock()
	for _, s := range detached {
		s.DecRef(ctx)
	}
	return nil
}

// +checklocks:r.reg.Mu
func (r *Registry) sweepLocked(orphansOnly bool) []*Shm {
	var detached []*Shm
	r.reg.ForAllObjects(func(o ipc.Mechanism) {
		s := o.(*Shm)
		s.mu.Lock()
		defer s.mu.Unlock()
		if orphansOnly {
			if s.creator != nil {
				return
			}
		} else {
			s.pendingDestruction = true
			r.dissociateKeyLocked(s) // +checklocksignore
		}
		if r.shouldDestroyLocked(s) { // +checklocksignore
			r.destroyLocked(s) // +checklocksignore
			detached = append(detached, s)
		}
	})
	return detached
}

// +checklocks:r.reg.Mu
// +checklocks:s.mu
func (r *Registry) shouldDestroyLocked(s *Shm) bool {
	return !s.removed && s.attachments.Load() == 0 && (s.pendingDestruction || r.rmidForced)
}

// destroyLocked removes the ID. The caller must drop the registry reference
// outside both locks.
//
// +checklocks:r.reg.Mu
// +checklocks:s.mu
func (r *Registry) destroyLocked(s *Shm) {
	r.dissociateKeyLocked(s)
	r.reg.DissociateID(s.obj.ID)
	r.totalPages -= s.effectiveSize >> hostarch.PageShift
	s.removed = true
	if s.creator != nil {
		s.creatorIndex.removeCreatorSegment(s.creator, s)
		s.creator = nil
	}
}

// Shm represents a single shared memory segment.
//
// Shm segments are backed directly by an allocation from platform memory.
// Segments are always mapped as a whole, greatly simplifying how mappings are
// tracked. However note that mremap and munmap calls may cause the vma for a
// segment to become fragmented; which requires special care when unmapping a
// segment. See mm/shm.go.
//
// Registry removal and the backing allocation's lifetime are independent.
//
// Shm implements memmap.Mappable and memmap.MappingIdentity.
//
// +stateify savable
type Shm struct {
	memmap.MappableNoHugepages

	// ShmRefs tracks registry, VMA identity and transient references.
	ShmRefs

	// mf is initialized during construction or afterLoad, then immutable while
	// the segment is in use.
	mf *pgalloc.MemoryFile `state:"nosave"`

	// registry points to the shm registry containing this segment. Immutable.
	registry *Registry

	// devID is the segment's device ID. Immutable.
	devID uint32

	// size is the requested size of the segment at creation, in
	// bytes. Immutable.
	size uint64

	// effectiveSize of the segment, rounding up to the next page
	// boundary. Immutable.
	//
	// Invariant: effectiveSize must be a multiple of hostarch.PageSize.
	effectiveSize uint64

	// fr is the range in mf that backs the contents of this segment. Immutable.
	fr memmap.FileRange

	attachments atomicbitops.Int64

	// mu protects mutable state below, including the mutable fields of obj.
	mu sync.Mutex `state:"nosave"`

	// obj points to common IPC metadata. The pointer is immutable; the ID is
	// assigned during registration, then immutable. The key, owner IDs, and mode
	// require mu after initialization.
	obj *ipc.Object

	// attachTime is updated on every successful shmat.
	//
	// +checklocks:mu
	attachTime ktime.Time

	// detachTime is updated on every successful shmdt.
	//
	// +checklocks:mu
	detachTime ktime.Time

	// changeTime is updated on every successful changes to the segment via
	// shmctl(IPC_SET).
	//
	// +checklocks:mu
	changeTime ktime.Time

	// creatorPID is the PID of the process that created the segment. Immutable.
	creatorPID int32

	// creatorIndex is the root IPC registry. Immutable.
	creatorIndex *Registry

	// creator is the creating task until it exits or the ID is removed.
	// +checklocks:mu
	creator Creator

	// lastAttachDetachPID identifies the process that last attached, split or
	// detached a mapping of the segment. IPC_STAT reports its ID in the caller's
	// PID namespace, like Linux's shm_lprid.
	//
	// +checklocks:mu
	lastAttachDetachPID PID

	// pendingDestruction records IPC_RMID: the key is gone, but the ID is
	// still usable until the last attachment ends.
	//
	// +checklocks:mu
	pendingDestruction bool

	// +checklocks:mu
	removed bool

	// +checklocks:mu
	ipcns refs.RefCounter
}

// afterLoad is invoked by stateify.
func (s *Shm) afterLoad(ctx goContext.Context) {
	s.mf = pgalloc.MemoryFileFromContext(ctx)
}

// ID returns object's ID.
func (s *Shm) ID() ipc.ID {
	return s.obj.ID
}

// Object implements ipc.Mechanism.Object.
func (s *Shm) Object() *ipc.Object {
	return s.obj
}

// Destroy implements ipc.Mechanism.Destroy. No work is performed on shm.Destroy
// because a different removal mechanism is used in shm. See Shm.MarkDestroyed.
//
// +checklocks:s.mu
func (s *Shm) Destroy() {
}

// Lock implements ipc.Mechanism.Lock.
//
// +checklocksacquire:s.mu
func (s *Shm) Lock() {
	s.mu.Lock()
}

// Unlock implements ipc.Mechanism.Unlock.
//
// +checklocksrelease:s.mu
func (s *Shm) Unlock() {
	s.mu.Unlock()
}

// +checklocks:s.mu
func (s *Shm) debugLocked() string {
	return fmt.Sprintf("Shm{id: %d, key: %d, size: %d bytes, refs: %d, destroyed: %v}",
		s.obj.ID, s.obj.Key, s.size, s.ReadRefs(), s.pendingDestruction)
}

// MappedName implements memmap.MappingIdentity.MappedName.
//
// +checklocksexclude:s.mu
func (s *Shm) MappedName(ctx context.Context) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fmt.Sprintf("SYSV%08d", s.obj.Key)
}

// DeviceID implements memmap.MappingIdentity.DeviceID.
func (s *Shm) DeviceID() uint64 {
	return uint64(s.devID)
}

// InodeID implements memmap.MappingIdentity.InodeID.
func (s *Shm) InodeID() uint64 {
	// "shmid gets reported as "inode#" in /proc/pid/maps. proc-ps tools use
	// this. Changing this will break them." -- Linux, ipc/shm.c:newseg()
	return uint64(s.obj.ID)
}

// DecRef drops a reference, freeing the backing allocation on the final drop.
func (s *Shm) DecRef(context.Context) {
	s.ShmRefs.DecRef(func() { s.mf.DecRef(s.fr) })
}

// Msync implements memmap.MappingIdentity.Msync. Msync is a no-op for shm
// segments.
func (s *Shm) Msync(context.Context, memmap.MappableRange) error {
	return nil
}

// +stateify savable
type mappingIdentity struct {
	*Shm
}

func (m *mappingIdentity) DecRef(ctx context.Context) {
	s := m.Shm
	if s.attachments.Load() == 0 {
		s.mu.Lock()
		ns := s.takeDetachedNamespaceLocked()
		s.mu.Unlock()
		if ns != nil {
			ns.DecRef(ctx)
		}
	}
	s.DecRef(ctx)
}

// +checklocks:s.mu
func (s *Shm) takeDetachedNamespaceLocked() refs.RefCounter {
	if s.attachments.Load() != 0 {
		return nil
	}
	ns := s.ipcns
	s.ipcns = nil
	return ns
}

// AddMapping implements memmap.Mappable.AddMapping.
//
// +checklocksexclude:s.mu
func (s *Shm) AddMapping(ctx context.Context, _ memmap.MappingSpace, _ hostarch.AddrRange, _ uint64, _ bool) error {
	s.OpenMapping(ctx)
	return nil
}

// OpenMapping records one mapping attachment on Shm.
//
// +checklocksexclude:s.mu
func (s *Shm) OpenMapping(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.attachments.Add(1)
	if clock := ktime.RealtimeClockFromContext(ctx); clock != nil {
		s.attachTime = clock.Now()
	}
	if pid := pidFromContext(ctx); pid != nil {
		s.lastAttachDetachPID = pid
	}
}

// RemoveMapping implements memmap.Mappable.RemoveMapping.
//
// +checklocksexclude:s.mu
// +checklocksexclude:s.registry.reg.Mu
func (s *Shm) RemoveMapping(ctx context.Context, _ memmap.MappingSpace, _ hostarch.AddrRange, _ uint64, _ bool) {
	r := s.registry
	r.reg.Mu.Lock()
	s.mu.Lock()
	// RemoveMapping may be called during task exit, when ctx
	// is context.Background. Gracefully handle missing clocks. Failing to
	// update the detach time in these cases is ok, since no one can observe the
	// omission.
	if clock := ktime.RealtimeClockFromContext(ctx); clock != nil {
		s.detachTime = clock.Now()
	}

	// If called from a non-task context we also won't have a process. Silently
	// skip updating the lastAttachDetachPID in that case.
	if pid := pidFromContext(ctx); pid != nil {
		s.lastAttachDetachPID = pid
	} else {
		log.Debugf("Couldn't obtain pid when removing mapping to %s, not updating the last detach pid.", s.debugLocked())
	}

	s.attachments.Add(-1)
	destroy := r.shouldDestroyLocked(s)
	if destroy {
		r.destroyLocked(s)
	}
	s.mu.Unlock()
	r.reg.Mu.Unlock()
	if destroy {
		// The VMA identity still holds a reference here, so this drop cannot
		// free the backing while mm.mappingMu is held.
		s.DecRef(ctx)
	}
}

// CopyMapping implements memmap.Mappable.CopyMapping.
func (s *Shm) CopyMapping(context.Context, memmap.MappingSpace, hostarch.AddrRange, hostarch.AddrRange, uint64, bool) error {
	return nil
}

// Translate implements memmap.Mappable.Translate.
func (s *Shm) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	var err error
	if required.End > s.fr.Length() {
		err = &memmap.BusError{linuxerr.EFAULT}
	}
	if source := optional.Intersect(memmap.MappableRange{0, s.fr.Length()}); source.Length() != 0 {
		return []memmap.Translation{
			{
				Source: source,
				File:   s.mf,
				Offset: s.fr.Start + source.Start,
				Perms:  hostarch.AnyAccess,
			},
		}, err
	}
	return nil, err
}

// InvalidateUnsavable implements memmap.Mappable.InvalidateUnsavable.
func (s *Shm) InvalidateUnsavable(ctx context.Context) error {
	return nil
}

// AttachOpts describes various flags passed to shmat(2).
type AttachOpts struct {
	Execute  bool
	Readonly bool
	Fixed    bool
	Remap    bool
}

// BeginAttach reserves an attachment to the segment and creates an mmap
// configuration for the segment with the requested attach options.
//
// The caller must call EndAttach after every MMap result, including on error,
// to release the reservation made by BeginAttach.
//
// Postconditions: The returned MMapOpts are valid only as long as a reference
// continues to be held on s.
//
// +checklocksexclude:s.mu
func (s *Shm) BeginAttach(ctx context.Context, ipcns refs.RefCounter, addr hostarch.Addr, opts AttachOpts) (memmap.MMapOpts, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.removed {
		return memmap.MMapOpts{}, linuxerr.EIDRM
	}

	creds := auth.CredentialsFromContext(ctx)
	ats := vfs.MayRead
	if !opts.Readonly {
		ats |= vfs.MayWrite
	}
	if opts.Execute {
		ats |= vfs.MayExec
	}
	if !s.obj.CheckPermissions(creds, ats) {
		// "The calling process does not have the required permissions for the
		// requested attach type, and does not have the CAP_IPC_OWNER capability
		// in the user namespace that governs its IPC namespace." - man shmat(2)
		return memmap.MMapOpts{}, linuxerr.EACCES
	}
	maxPerms := hostarch.AnyAccess
	if opts.Readonly {
		maxPerms.Write = false
	}
	if s.ipcns == nil {
		ipcns.IncRef()
		s.ipcns = ipcns
	}
	s.attachments.Add(1)
	noReplace := addr != 0 && !opts.Remap
	return memmap.MMapOpts{
		Length:    s.size,
		Offset:    0,
		Addr:      addr,
		Fixed:     opts.Fixed,
		Unmap:     opts.Fixed && !noReplace,
		NoReplace: noReplace,
		Perms: hostarch.AccessType{
			Read:    true,
			Write:   !opts.Readonly,
			Execute: opts.Execute,
		},
		MaxPerms:        maxPerms,
		Mappable:        s,
		MappingIdentity: &mappingIdentity{Shm: s},
	}, nil
}

// EndAttach releases the reservation made by BeginAttach.
//
// +checklocksexclude:s.mu
// +checklocksexclude:s.registry.reg.Mu
func (s *Shm) EndAttach(ctx context.Context) {
	r := s.registry
	r.reg.Mu.Lock()
	s.mu.Lock()
	s.attachments.Add(-1)
	ns := s.takeDetachedNamespaceLocked()
	destroy := r.shouldDestroyLocked(s)
	if destroy {
		r.destroyLocked(s)
	}
	s.mu.Unlock()
	r.reg.Mu.Unlock()
	if ns != nil {
		ns.DecRef(ctx)
	}
	if destroy {
		s.DecRef(ctx)
	}
}

// EffectiveSize returns the size of the underlying shared memory segment. This
// may be larger than the requested size at creation, due to rounding to page
// boundaries.
func (s *Shm) EffectiveSize() uint64 {
	return s.effectiveSize
}

// IPCStat returns information about a shm. See shmctl(IPC_STAT).
//
// +checklocksexclude:s.mu
func (s *Shm) IPCStat(ctx context.Context) (*linux.ShmidDS, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.removed {
		return nil, linuxerr.EIDRM
	}

	// "The caller must have read permission on the shared memory segment."
	//   - man shmctl(2)
	creds := auth.CredentialsFromContext(ctx)
	if !s.obj.CheckPermissions(creds, vfs.MayRead) {
		// "IPC_STAT or SHM_STAT is requested and shm_perm.mode does not allow
		// read access for shmid, and the calling process does not have the
		// CAP_IPC_OWNER capability in the user namespace that governs its IPC
		// namespace." - man shmctl(2)
		return nil, linuxerr.EACCES
	}

	var mode uint16
	if s.pendingDestruction {
		mode |= linux.SHM_DEST
	}

	var lpid int32
	if s.lastAttachDetachPID != nil {
		lpid = s.lastAttachDetachPID.IDIn(ctx)
	}

	ds := &linux.ShmidDS{
		ShmPerm: linux.IPCPerm{
			Key:  uint32(s.obj.Key),
			UID:  uint32(creds.UserNamespace.MapFromKUID(s.obj.OwnerUID)),
			GID:  uint32(creds.UserNamespace.MapFromKGID(s.obj.OwnerGID)),
			CUID: uint32(creds.UserNamespace.MapFromKUID(s.obj.CreatorUID)),
			CGID: uint32(creds.UserNamespace.MapFromKGID(s.obj.CreatorGID)),
			Mode: mode | uint16(s.obj.Mode),
			Seq:  0, // IPC sequences not supported.
		},
		ShmSegsz:   s.size,
		ShmAtime:   s.attachTime.TimeT(),
		ShmDtime:   s.detachTime.TimeT(),
		ShmCtime:   s.changeTime.TimeT(),
		ShmCpid:    s.creatorPID,
		ShmLpid:    lpid,
		ShmNattach: uint64(s.attachments.Load()),
	}

	return ds, nil
}

// Set modifies attributes for a segment. See shmctl(IPC_SET).
//
// +checklocksexclude:s.mu
func (s *Shm) Set(ctx context.Context, ds *linux.ShmidDS) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.removed {
		return linuxerr.EIDRM
	}

	if err := s.obj.Set(ctx, &ds.ShmPerm); err != nil {
		return err
	}

	s.changeTime = ktime.NowFromContext(ctx)
	return nil
}

// MarkDestroyed dissociates the key and removes the ID if there are no
// attachments. See shmctl(IPC_RMID).
//
// +checklocksexclude:s.mu
// +checklocksexclude:s.registry.reg.Mu
func (s *Shm) MarkDestroyed(ctx context.Context) error {
	creds := auth.CredentialsFromContext(ctx)
	r := s.registry
	r.reg.Mu.Lock()
	s.mu.Lock()
	if s.removed {
		s.mu.Unlock()
		r.reg.Mu.Unlock()
		return linuxerr.EIDRM
	}
	if !s.obj.CheckOwnership(creds) {
		s.mu.Unlock()
		r.reg.Mu.Unlock()
		return linuxerr.EPERM
	}
	s.pendingDestruction = true
	r.dissociateKeyLocked(s)
	destroy := r.shouldDestroyLocked(s)
	if destroy {
		r.destroyLocked(s)
	}
	s.mu.Unlock()
	r.reg.Mu.Unlock()
	if destroy {
		s.DecRef(ctx)
	}
	return nil
}
