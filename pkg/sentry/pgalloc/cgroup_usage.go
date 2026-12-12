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
			dst[id] = CgroupMemoryStats{}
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
			for id, stats := range dst {
				stats.Mapped = usage.MemoryAccounting.MappedBytes(id)
				total.Mapped += stats.Mapped
				dst[id] = stats
			}
		}
	}
	for s := f.memAcct.FirstSegment(); s.Ok(); s = s.NextSegment() {
		ma := s.ValuePtr()
		if !ma.knownCommitted || (ma.kind == usage.Mapped && !f.opts.DisableMemoryAccounting) {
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

// SetPageCacheReclaimability updates cache ranges in MemoryFile coordinates.
// +checklocksexclude:f.mu
func (f *MemoryFile) SetPageCacheReclaimability(fr memmap.FileRange, state PageCacheReclaimability) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.memAcct.MutateFullRange(fr, func(s memAcctIterator) bool {
		s.ValuePtr().reclaimableCache = bool(state)
		return true
	})
}
