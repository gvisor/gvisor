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
	"fmt"

	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

// CgroupMemoryStats extends MemoryStats with additional per-cgroup statistics.
type CgroupMemoryStats struct {
	usage.MemoryStats
	UnevictablePageCache uint64
	LastCharge           uint64
}

// CgroupUsage updates dst with resident bytes by cgroup ID in this memory
// file. Entries must be initialized to zero. If dst is nil, CgroupUsage
// scans and returns the aggregate for this file, including uncharged pages.
// On a scan error it returns the last known usage and the error.
//
// +checklocksexclude:f.mu
func (f *MemoryFile) CgroupUsage(dst map[uint32]CgroupMemoryStats) (CgroupMemoryStats, error) {
	var ids map[uint32]struct{}
	if dst != nil {
		ids = make(map[uint32]struct{}, len(dst))
		for id := range dst {
			ids[id] = struct{}{}
		}
	}
	err := f.UpdateUsage(ids)
	f.mu.Lock()
	defer f.mu.Unlock()
	var total CgroupMemoryStats
	for id, stats := range dst {
		stats.LastCharge = f.reclaim.lastCharge[id]
		dst[id] = stats
	}
	for s := f.memAcct.FirstSegment(); s.Ok(); s = s.NextSegment() {
		ma := s.ValuePtr()
		if ma.wasteOrReleasing || (!ma.knownCommitted && !ma.reclaimableCache) {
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

// +checklocks:f.mu
func (f *MemoryFile) recordChargeLocked(id uint32) {
	if id == 0 || f.reclaim.policy == nil {
		return
	}
	if f.reclaim.lastCharge == nil {
		f.reclaim.lastCharge = make(map[uint32]uint64)
	}
	f.reclaim.chargeSeq++
	f.reclaim.lastCharge[id] = f.reclaim.chargeSeq
}

// ReparentCgroupCharges transfers every range owned by retired to ancestor,
// including ranges whose commitment has not yet been observed.
// +checklocksexclude:f.mu
func (f *MemoryFile) ReparentCgroupCharges(retired, ancestor uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reclaim.generation++
	if seq := f.reclaim.lastCharge[retired]; seq > f.reclaim.lastCharge[ancestor] {
		f.reclaim.lastCharge[ancestor] = seq
	}
	delete(f.reclaim.lastCharge, retired)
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
}

// PageCacheReclaimability describes whether a cache owner can evict the range.
type PageCacheReclaimability bool

const (
	// PageCachePinned identifies cache excluded from eviction.
	PageCachePinned PageCacheReclaimability = false
	// PageCacheReclaimable identifies cache available to the eviction path.
	PageCacheReclaimable PageCacheReclaimability = true
)

// SetPageCacheReclaimability updates cache ranges in MemoryFile coordinates.
// +checklocksexclude:f.mu
func (f *MemoryFile) SetPageCacheReclaimability(fr memmap.FileRange, state PageCacheReclaimability) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.memAcct.FindSegment(fr.Start)
	for fr.Start < fr.End {
		if !s.Ok() {
			panic(fmt.Sprintf("missing memory accounting segment at %v", fr.Start))
		}
		s = f.memAcct.Isolate(s, fr)
		ma := s.ValuePtr()
		if state == PageCacheReclaimable && !ma.reclaimableCache && !ma.knownCommitted {
			f.recordChargeLocked(ma.memCgID)
		}
		ma.reclaimableCache = bool(state)
		s = f.memAcct.MergePrev(s)
		fr.Start = s.End()
		if fr.Start == fr.End {
			f.memAcct.MergeNext(s)
			return
		}
		s, _ = s.NextNonEmpty()
	}
}
