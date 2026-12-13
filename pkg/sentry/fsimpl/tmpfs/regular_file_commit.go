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

package tmpfs

import (
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

// HasDeferredCommit reports whether faults charge the file's pages.
func (rf *regularFile) HasDeferredCommit() bool {
	return rf.deferredCommit
}

// PrepareWrite maps a prefix of mr without publishing speculative translations.
// FinishWrite must be called for the returned prefix, even on a short read.
func (rf *regularFile) PrepareWrite(ctx context.Context, mr memmap.MappableRange) (safemem.BlockSeq, error) {
	end, ok := hostarch.Addr(mr.End).RoundUp()
	if !ok {
		return safemem.BlockSeq{}, linuxerr.EFAULT
	}
	required := memmap.MappableRange{Start: hostarch.PageRoundDown(mr.Start), End: uint64(end)}
	rf.dataMu.Lock()
	defer rf.dataMu.Unlock()
	var holes []memmap.MappableRange
	for gap := rf.data.LowerBoundGap(required.Start); gap.Ok() && gap.Start() < required.End; gap = gap.NextGap() {
		if gr := gap.Range().Intersect(required); gr.Length() != 0 {
			holes = append(holes, gr)
		}
	}
	ts, err := rf.translateLocked(ctx, required, required)
	if len(ts) == 0 {
		return safemem.BlockSeq{}, err
	}
	mr.End = min(mr.End, ts[len(ts)-1].Source.End)
	rf.reserveWritesLocked(mr, holes)
	var blocks []safemem.Block
	for _, tr := range ts {
		part := tr.Source.Intersect(mr)
		start := tr.Offset + (part.Start - tr.Source.Start)
		ims, mapErr := tr.File.MapInternal(memmap.FileRange{Start: start, End: start + part.Length()}, hostarch.Write)
		if mapErr != nil {
			rf.finishWriteLocked(memmap.MappableRange{Start: part.Start, End: mr.End}, 0)
			return safemem.BlockSeqFromSlice(blocks), mapErr
		}
		if len(ts) == 1 {
			return ims, err
		}
		for ; !ims.IsEmpty(); ims = ims.Tail() {
			blocks = append(blocks, ims.Head())
		}
	}
	return safemem.BlockSeqFromSlice(blocks), err
}

// reserveWritesLocked shares existing reservations across writers (including
// aliased iovecs) and adds reservations only for newly allocated pages.
//
// +checklocks:rf.dataMu
func (rf *regularFile) reserveWritesLocked(mr memmap.MappableRange, holes []memmap.MappableRange) {
	if len(rf.pendingWrites) != 0 {
		for off := hostarch.PageRoundDown(mr.Start); off < mr.End; off += uint64(hostarch.PageSize) {
			if rf.pendingWrites[off] != 0 {
				rf.pendingWrites[off]++
			}
		}
	}
	for _, hole := range holes {
		if hole.Start >= mr.End {
			break
		}
		if rf.pendingWrites == nil {
			rf.pendingWrites = make(map[uint64]uint64)
		}
		for off := hole.Start; off < min(hole.End, mr.End); off += uint64(hostarch.PageSize) {
			rf.pendingWrites[off] = 1
		}
	}
}

// +checklocks:rf.dataMu
func (rf *regularFile) retainPagesLocked(mr memmap.MappableRange) {
	for off := hostarch.PageRoundDown(mr.Start); off < mr.End && len(rf.pendingWrites) != 0; off += uint64(hostarch.PageSize) {
		delete(rf.pendingWrites, off)
	}
}

// FinishWrite retains pages reached by the first n bytes of this write or by
// another access. Only the last speculative writer may drop an unused page.
func (rf *regularFile) FinishWrite(mr memmap.MappableRange, n uint64) {
	rf.dataMu.Lock()
	defer rf.dataMu.Unlock()
	rf.finishWriteLocked(mr, n)
}

// +checklocks:rf.dataMu
func (rf *regularFile) finishWriteLocked(mr memmap.MappableRange, n uint64) {
	page := uint64(hostarch.PageSize)
	var released uint64
	for off := hostarch.PageRoundDown(mr.Start); off < mr.End && len(rf.pendingWrites) != 0; {
		switch refs := rf.pendingWrites[off]; {
		case refs == 0:
		case n != 0 && off < mr.Start+n:
			delete(rf.pendingWrites, off)
		case refs > 1:
			rf.pendingWrites[off]--
		default:
			start := off
			for off < mr.End && rf.pendingWrites[off] == 1 {
				delete(rf.pendingWrites, off)
				off += page
			}
			rf.data.Drop(memmap.MappableRange{Start: start, End: off}, rf.inode.fs.mf)
			released += (off - start) >> hostarch.PageShift
			continue
		}
		off += page
	}
	if len(rf.pendingWrites) == 0 {
		rf.pendingWrites = nil
	}
	if released != 0 {
		rf.subPagesLocked(released)
		rf.unaccountPages(released)
	}
}
