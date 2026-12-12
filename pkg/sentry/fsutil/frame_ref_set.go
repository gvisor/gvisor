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

package fsutil

import (
	"math"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sync"
)

// FrameRefSegInfo holds reference count and memory cgroup id of the segment.
//
// +stateify savable
type FrameRefSegInfo struct {
	// refs indicates the reference count of the segment.
	refs     uint64
	owner    *usage.MappedCharge
	retained bool
}

// FrameRefSetFunctions implements segment.Functions for FrameRefSet.
type FrameRefSetFunctions struct{}

// MinKey implements segment.Functions.MinKey.
func (FrameRefSetFunctions) MinKey() uint64 {
	return 0
}

// MaxKey implements segment.Functions.MaxKey.
func (FrameRefSetFunctions) MaxKey() uint64 {
	return math.MaxUint64
}

// ClearValue implements segment.Functions.ClearValue.
func (FrameRefSetFunctions) ClearValue(val *FrameRefSegInfo) {
	val.owner = nil
}

// Merge implements segment.Functions.Merge.
func (FrameRefSetFunctions) Merge(_ memmap.FileRange, val1 FrameRefSegInfo, _ memmap.FileRange, val2 FrameRefSegInfo) (FrameRefSegInfo, bool) {
	if val1 != val2 {
		return FrameRefSegInfo{}, false
	}
	return val1, true
}

// Split implements segment.Functions.Split.
func (FrameRefSetFunctions) Split(_ memmap.FileRange, val FrameRefSegInfo, _ uint64) (FrameRefSegInfo, FrameRefSegInfo) {
	return val, val
}

// MappedFileAccounting tracks references and charges shared by mappings of
// the same file ranges.
//
// +stateify savable
type MappedFileAccounting struct {
	mu sync.Mutex `state:"nosave"`
	// +checklocks:mu
	frames FrameRefSet
}

// IncRef adds a reference on fr and charges newly referenced ranges as mapped
// memory to the memory cgroup of ctx.
func (a *MappedFileAccounting) IncRef(ctx context.Context, fr memmap.FileRange) {
	charge := pgalloc.MemoryCgroupChargeFromContext(ctx)
	a.mu.Lock()
	defer a.mu.Unlock()
	s := &a.frames
	seg, gap := s.Find(fr.Start)
	for {
		switch {
		case seg.Ok() && seg.Start() < fr.End:
			seg = s.Isolate(seg, fr)
			seg.ValuePtr().refs++
			seg, gap = seg.NextNonEmpty()
		case gap.Ok() && gap.Start() < fr.End:
			newRange := gap.Range().Intersect(fr)
			owner := usage.MemoryAccounting.IncMapped(newRange.Length(), charge.ID)
			frInfo := FrameRefSegInfo{refs: 1, owner: owner}
			seg, gap = s.InsertWithoutMerging(gap, newRange, frInfo).NextNonEmpty()
		default:
			s.MergeOutsideRange(fr)
			return
		}
	}
}

// DecRef removes a reference on fr and releases the mapped charges of ranges
// that lose their last reference and are not retained.
func (a *MappedFileAccounting) DecRef(fr memmap.FileRange) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := &a.frames
	seg := s.FindSegment(fr.Start)

	for seg.Ok() && seg.Start() < fr.End {
		seg = s.Isolate(seg, fr)
		info := seg.ValuePtr()
		info.refs--
		if info.refs == 0 && !info.retained {
			usage.MemoryAccounting.DecMapped(seg.Range().Length(), seg.ValuePtr().owner)
			seg = s.Remove(seg).NextSegment()
		} else {
			seg = seg.NextSegment()
		}
	}
	s.MergeOutsideRange(fr)
}

// RetainMappedCharges keeps the mapped charges of all tracked ranges after
// their references drop, so restore can charge them to the same owners.
func (f *MmapCachedFile) RetainMappedCharges() {
	f.refsMu.Lock()
	defer f.refsMu.Unlock()
	a := f.memAcct
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for seg := a.frames.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
		seg.ValuePtr().retained = true
	}
}

// ReleaseRetainedCharges stops retaining the charges in mr and releases those
// of unreferenced ranges.
func (f *MmapCachedFile) ReleaseRetainedCharges(mr memmap.MappableRange) {
	f.refsMu.Lock()
	defer f.refsMu.Unlock()
	a := f.memAcct
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	fr := memmap.FileRange{Start: mr.Start, End: mr.End}
	s := &a.frames
	for seg := s.LowerBoundSegment(fr.Start); seg.Ok() && seg.Start() < fr.End; {
		if !seg.ValuePtr().retained {
			seg = seg.NextSegment()
			continue
		}
		seg = s.Isolate(seg, fr)
		info := seg.ValuePtr()
		info.retained = false
		if info.refs == 0 {
			usage.MemoryAccounting.DecMapped(seg.Range().Length(), info.owner)
			seg = s.Remove(seg).NextSegment()
		} else {
			seg = seg.NextSegment()
		}
	}
	s.MergeOutsideRange(fr)
}

// TakeRetainedCharge releases the first retained charge and returns its range
// and owner, or false if no charges remain. Every remaining range must be
// retained and unreferenced.
func (f *MmapCachedFile) TakeRetainedCharge() (memmap.MappableRange, uint32, bool) {
	f.refsMu.Lock()
	defer f.refsMu.Unlock()
	a := f.memAcct
	if a == nil {
		return memmap.MappableRange{}, 0, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	seg := a.frames.FirstSegment()
	if !seg.Ok() {
		return memmap.MappableRange{}, 0, false
	}
	info := seg.Value()
	if !info.retained || info.refs != 0 {
		panic("cannot transfer a live host mapping to the page cache")
	}
	mr := memmap.MappableRange{Start: seg.Start(), End: seg.End()}
	a.frames.Remove(seg)
	usage.MemoryAccounting.DecMapped(mr.Length(), info.owner)
	return mr, info.owner.ID(), true
}
