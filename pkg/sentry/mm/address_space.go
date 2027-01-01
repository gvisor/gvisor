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
	"fmt"
	"time"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sync"
)

// AddressSpace returns the platform.AddressSpace bound to mm.
//
// Preconditions: mm.users != 0.
func (mm *MemoryManager) AddressSpace() platform.AddressSpace {
	return mm.as
}

// PrepareForPtrace prepares mm for ptrace access, preserving this state
// across fork and restore.
//
// Preconditions: The caller must hold a user reference on mm.
func (mm *MemoryManager) PrepareForPtrace(ctx context.Context) error {
	if err := mm.AddressSpace().PrepareForPtrace(ctx, mm); err != nil {
		return err
	}

	mm.activeMu.Lock()
	mm.syscallPatchingDisabled = true
	mm.activeMu.Unlock()
	return nil
}

// UserModifiedGS notifies the address space that the user has modified the GS
// register.
func (mm *MemoryManager) UserModifiedGS(ctx context.Context) error {
	as := mm.AddressSpace()
	if err := as.UserModifiedGS(ctx, mm); err != nil {
		return err
	}

	mm.activeMu.Lock()
	mm.syscallPatchingDisabled = true
	mm.activeMu.Unlock()
	return nil
}

// asyncLoadMapUnit bounds the ranges that are mapped at once while async page
// loading is in progress, in order to avoid calling
// platform.AddressSpace.MapFile() => mf.DataFD() or mf.MapInternal() with
// unnecessarily large ranges, resulting in unnecessarily long waits.
const asyncLoadMapUnit = 32 << 20

// mapASLocked maps addresses in ar into mm.as.
//
// Preconditions:
//   - ar.Length() != 0.
//   - ar must be page-aligned.
//   - pseg == mm.pmas.LowerBoundSegment(ar.Start).
//
// +checklocksread:mm.activeMu
func (mm *MemoryManager) mapASLocked(ctx context.Context, pseg pmaIterator, ar hostarch.AddrRange, platformEffect memmap.MMapPlatformEffect) error {
	if platformEffect == memmap.PlatformEffectCommit && ar.Length() > (1<<30) {
		// FIXME(b/445932215, b/445939339): Don't precommit very large ranges
		// via platform.AddressSpace.MapFile() for now, since holding locks
		// while doing so causes problems.
		platformEffect = memmap.PlatformEffectPopulate
	}
	// By default, map entire pmas at a time, under the assumption that there
	// is no cost to mapping more of a pma than necessary.
	mapAR := hostarch.AddrRange{0, ^hostarch.Addr(hostarch.PageSize - 1)}
	setMapUnit := func(mapUnit uint64) {
		mapMask := hostarch.Addr(mapUnit - 1)
		mapAR.Start = ar.Start &^ mapMask
		// If rounding ar.End up overflows, just keep the existing mapAR.End.
		if end := (ar.End + mapMask) &^ mapMask; end >= ar.End {
			mapAR.End = end
		}
	}
	if platformEffect != memmap.PlatformEffectDefault {
		// When explicitly committing, only map ar, since overmapping may incur
		// unexpected resource usage. When explicitly populating, do the same
		// since an underlying device file may be sensitive to the mapped
		// range.
		mapAR = ar
	} else if mapUnit := mm.p.MapUnit(); mapUnit != 0 {
		// Limit the range we map to ar, aligned to mapUnit.
		setMapUnit(mapUnit)
	} else if mf, ok := pseg.ValuePtr().file.(*pgalloc.MemoryFile); ok && mf.IsAsyncLoading() {
		setMapUnit(asyncLoadMapUnit)
	}
	if checkInvariants {
		if !mapAR.IsSupersetOf(ar) {
			panic(fmt.Sprintf("mapAR %#v is not a superset of ar %#v", mapAR, ar))
		}
	}

	// Since this checks ar.End and not mapAR.End, we will never map a pma that
	// is not required.
	for pseg.Ok() && pseg.Start() < ar.End {
		pma := pseg.ValuePtr()
		pmaAR := pseg.Range()
		pmaMapAR := pmaAR.Intersect(mapAR)
		perms := pma.effectivePerms
		if pma.needCOW {
			perms.Write = false
		}
		if perms.Any() { // MapFile precondition
			// If the length of the mapping exceeds singleMapThreshold, call
			// AddressSpace.MapFile() on singleMapThreshold-aligned chunks so
			// we can check ctx.Killed() reasonably frequently.
			const singleMapThreshold = 1 << 30
			if pmaMapAR.Length() <= singleMapThreshold {
				if err := mm.as.MapFile(pmaMapAR.Start, pma.file, pseg.fileRangeOf(pmaMapAR), perms, platformEffect == memmap.PlatformEffectCommit); err != nil {
					return err
				}
				if ctx.Killed() {
					return linuxerr.EINTR
				}
			} else {
				for windowStart := pmaMapAR.Start &^ (singleMapThreshold - 1); windowStart < pmaMapAR.End; windowStart += singleMapThreshold {
					windowAR := hostarch.AddrRange{windowStart, windowStart + singleMapThreshold}
					thisMapAR := pmaMapAR.Intersect(windowAR)
					if err := mm.as.MapFile(thisMapAR.Start, pma.file, pseg.fileRangeOf(thisMapAR), perms, platformEffect == memmap.PlatformEffectCommit); err != nil {
						return err
					}
					if ctx.Killed() {
						return linuxerr.EINTR
					}
				}
			}
		}
		pseg = pseg.NextSegment()
	}
	return nil
}

// retryFaultLocked handles a failed platform mapping on a user fault.
// Return the original error if there is no safe retry.
//
// +checklocksread:mm.activeMu
func (mm *MemoryManager) retryFaultLocked(ctx context.Context, pseg pmaIterator, ar hostarch.AddrRange, err error) error {
	as, ok := mm.as.(platform.EvictableAddressSpace)
	if !ok {
		return err
	}
	switch file := pseg.ValuePtr().file.(type) {
	case *pgalloc.MemoryFile:
		if mm.faultCooldown.CompareAndSwap(0, faultsBeforeEviction) {
			mm.evictMappingsLocked(as)
		} else if pseg.Range().Length() == ar.Length() {
			return err
		}
		// Even without eviction, one page of a large PMA may fit.
		// Avoid mapping later windows that could fail again.
		return mm.mapASLocked(ctx, pseg, ar, memmap.PlatformEffectPopulate)
	case memmap.RetryableFile:
		// Preserve the original alignment, including for hugetlbfs.
		if file.CanRetryMapping() && mm.faultCooldown.CompareAndSwap(0, faultsBeforeEviction) {
			mm.evictMappingsLocked(as)
			return mm.mapASLocked(ctx, pseg, ar, memmap.PlatformEffectDefault)
		}
	}
	return err
}

var evictionLogger = sync.OnceValue(func() log.Logger {
	return log.BasicRateLimitedLogger(time.Minute)
})

// evictMappingsLocked drops only platform mappings. PMAs keep their file
// references, permissions and copy-on-write state. Leave host files alone.
// Even regular files, e.g. hugetlbfs, may have alignment requirements.
//
// +checklocksread:mm.activeMu
func (mm *MemoryManager) evictMappingsLocked(as platform.EvictableAddressSpace) {
	evictionLogger().Warningf("PERF: Host mapping operation failed with ENOMEM. Evicting refaultable mappings. Check vm.max_map_count.")
	// As in invalidateLocked, include gaps between PMAs to reduce host
	// calls for sparse mappings. Stop at every other kind of backing file.
	var run hostarch.AddrRange
	for seg := mm.pmas.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
		if _, ok := seg.ValuePtr().file.(*pgalloc.MemoryFile); ok {
			if run.Length() == 0 {
				run.Start = seg.Start()
			}
			run.End = seg.End()
		} else if run.Length() != 0 {
			as.Evict(run)
			run = hostarch.AddrRange{}
		}
	}
	if run.Length() != 0 {
		as.Evict(run)
	}
}

// unmapASLocked removes all AddressSpace mappings for addresses in ar.
//
// +checklocksread:mm.activeMu
func (mm *MemoryManager) unmapASLocked(ar hostarch.AddrRange) {
	if ar.Length() == 0 {
		return
	}
	if mm.as == nil {
		// Being called from mm.DecUsers() after AddressSpace release.
		return
	}
	// unmapASLocked doesn't require vmas or pmas to exist for ar, so it can be
	// passed ranges that include addresses that can't be mapped by the
	// application.
	ar = ar.Intersect(mm.applicationAddrRange())
	if as, ok := mm.as.(platform.EvictableAddressSpace); ok {
		// An explicit invalidation may free space for future faults.
		if mm.faultCooldown.Load() != 0 {
			mm.faultCooldown.Store(0)
		}
		if as.TryUnmap(ar) {
			return
		}
		// Even an unmap may need an extra host mapping to split a range.
		// Eviction is best-effort, but this invalidation is mandatory.
		mm.evictMappingsLocked(as)
	}
	mm.as.Unmap(ar.Start, uint64(ar.Length()))
}
