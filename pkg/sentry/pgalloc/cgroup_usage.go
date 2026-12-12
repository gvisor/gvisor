// Copyright 2026 The gVisor Authors.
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

package pgalloc

import (
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

// CgroupMemoryStats extends MemoryStats with additional per-cgroup statistics.
type CgroupMemoryStats struct {
	usage.MemoryStats
	UnevictablePageCache uint64
}

// CgroupUsage reports resident memory file and host mapping charges for the
// requested owners, or all owners including uncharged pages if dst is nil.
//
// +checklocksexclude:f.mu
func (f *MemoryFile) CgroupUsage(dst map[uint32]CgroupMemoryStats) (CgroupMemoryStats, error) {
	var ids map[uint32]struct{}
	if dst != nil {
		ids = make(map[uint32]struct{}, len(dst))
		for id := range dst {
			ids[id] = struct{}{}
			if f.opts.DisableMemoryAccounting {
				dst[id] = CgroupMemoryStats{}
			}
		}
	}
	err := f.UpdateUsage(ids)
	f.mu.Lock()
	defer f.mu.Unlock()
	var total CgroupMemoryStats
	if !f.opts.DisableMemoryAccounting {
		if dst == nil {
			total.Mapped = usage.MemoryAccounting.RTMapped.Load()
		} else {
			usage.MemoryAccounting.CopyMappedBytes(ids, func(id uint32, n uint64) {
				dst[id] = CgroupMemoryStats{MemoryStats: usage.MemoryStats{Mapped: n}}
				total.Mapped += n
			})
		}
	}
	for s := f.memAcct.FirstSegment(); s.Ok(); s = s.NextSegment() {
		ma := s.ValuePtr()
		if ma.wasteOrReleasing || !ma.knownCommitted || (ma.kind == usage.Mapped && !f.opts.DisableMemoryAccounting) {
			continue
		}
		stats, ok := dst[ma.memCgID]
		if dst != nil && !ok {
			continue
		}
		n := s.Range().Length()
		pinned := ma.kind == usage.PageCache && !ma.reclaimableCache
		if dst != nil {
			stats.AddBytes(ma.kind, n)
			if pinned {
				stats.UnevictablePageCache += n
			}
			dst[ma.memCgID] = stats
		}
		total.AddBytes(ma.kind, n)
		if pinned {
			total.UnevictablePageCache += n
		}
	}
	return total, err
}

// ReparentCgroupCharges transfers every range owned by retired to ancestor,
// including ranges whose commitment has not yet been observed.
// +checklocksexclude:f.mu
func (f *MemoryFile) ReparentCgroupCharges(retired, ancestor uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for s := f.memAcct.FirstSegment(); s.Ok(); s = s.NextSegment() {
		ma := s.ValuePtr()
		if ma.memCgID != retired {
			continue
		}
		if ma.knownCommitted && !f.opts.DisableMemoryAccounting {
			usage.MemoryAccounting.ReassignCgroup(s.Range().Length(), ma.kind, retired, ancestor)
		}
		ma.memCgID = ancestor
	}
	for _, info := range f.evictable {
		if info.hostOwner == retired {
			info.hostOwner = ancestor
		}
		for seg := info.ranges.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
			if seg.Value().memCgID == retired {
				seg.ValuePtr().memCgID = ancestor
			}
		}
	}
	if !f.opts.DisableMemoryAccounting {
		usage.MemoryAccounting.ReparentMapped(retired, ancestor)
	}
}

// PageCacheReclaimability describes whether a cache owner can evict the range.
type PageCacheReclaimability bool

const (
	// PageCachePinned identifies cache excluded from eviction.
	PageCachePinned PageCacheReclaimability = false
	// PageCacheReclaimable identifies cache available to the eviction path.
	PageCacheReclaimable PageCacheReclaimability = true
)

// SetPageCacheReclaimability updates the eviction state of the pages in fr
// and the corresponding range er in user's cache.
//
// +checklocksexclude:f.mu
func (f *MemoryFile) SetPageCacheReclaimability(user EvictableMemoryUser, er EvictableRange, fr memmap.FileRange, state PageCacheReclaimability) {
	f.mu.Lock()
	defer f.mu.Unlock()
	info := f.evictable[user]
	if info != nil {
		info.ranges.RemoveRange(er)
	} else if state == PageCacheReclaimable {
		info = &evictableMemoryUserInfo{}
		f.evictable[user] = info
	}
	f.memAcct.MutateFullRange(fr, func(s memAcctIterator) bool {
		ma := s.ValuePtr()
		ma.reclaimableCache = bool(state)
		if state == PageCacheReclaimable {
			start := er.Start + (s.Start() - fr.Start)
			info.ranges.InsertRange(EvictableRange{Start: start, End: start + s.Range().Length()}, evictableRangeSetValue{memCgID: ma.memCgID})
		}
		return true
	})
	if info == nil || info.evicting {
		return
	}
	if info.ranges.IsEmpty() {
		delete(f.evictable, user)
		return
	}
	if state == PageCacheReclaimable {
		switch f.opts.DelayedEviction {
		case DelayedEvictionDisabled:
			f.startEvictionGoroutineLocked(user, info)
		case DelayedEvictionEnabled:
			if !f.opts.UseHostMemcgPressure {
				f.releaseCond.Signal()
			}
		}
	}
}

// TakeEvictableRanges removes and returns user's evictable ranges charged to
// memCgIDs. A nil memCgIDs selects one range for host eviction.
//
// +checklocksexclude:f.mu
func (f *MemoryFile) TakeEvictableRanges(user EvictableMemoryUser, memCgIDs map[uint32]struct{}) []EvictableRange {
	f.mu.Lock()
	defer f.mu.Unlock()
	info := f.evictable[user]
	if info == nil || info.ranges.IsEmpty() {
		return nil
	}
	if memCgIDs == nil {
		seg := info.ranges.LastSegment()
		info.hostRange = seg.Range()
		info.hostOwner = seg.Value().memCgID
		info.ranges.Remove(seg)
		return []EvictableRange{info.hostRange}
	}
	var ranges []EvictableRange
	for seg := info.ranges.FirstSegment(); seg.Ok(); {
		if _, ok := memCgIDs[seg.Value().memCgID]; !ok {
			seg = seg.NextSegment()
			continue
		}
		ranges = append(ranges, seg.Range())
		seg = info.ranges.Remove(seg).NextSegment()
	}
	if !info.evicting && info.ranges.IsEmpty() {
		delete(f.evictable, user)
	}
	return ranges
}

// ReclaimCgroupCache asks cache owners to evict pages charged to memCgIDs.
// It drops the memory file lock before calling Evict.
//
// +checklocksexclude:f.mu
func (f *MemoryFile) ReclaimCgroupCache(ctx context.Context, memCgIDs map[uint32]struct{}) {
	var users []EvictableMemoryUser
	f.mu.Lock()
	for user, info := range f.evictable {
		if _, ok := memCgIDs[info.hostOwner]; ok && info.hostRange.Length() != 0 {
			users = append(users, user)
			continue
		}
		for seg := info.ranges.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
			if _, ok := memCgIDs[seg.Value().memCgID]; ok {
				users = append(users, user)
				break
			}
		}
	}
	f.mu.Unlock()
	for _, user := range users {
		user.Evict(ctx, memCgIDs)
	}
}
