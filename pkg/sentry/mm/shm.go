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
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/kernel/shm"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

// DetachShm unmaps a sysv shared memory segment.
//
// +checklocksexclude:mm.mappingMu
// +checklocksexclude:mm.activeMu
func (mm *MemoryManager) DetachShm(ctx context.Context, addr hostarch.Addr) error {
	if addr != addr.RoundDown() {
		// "... shmaddr is not aligned on a page boundary." - man shmdt(2)
		return linuxerr.EINVAL
	}

	var detached *shm.Shm
	var vgap vmaGapIterator

	var droppedIDs []memmap.MappingIdentity
	// This must run after mm.mappingMu.Unlock().
	defer func() {
		for _, id := range droppedIDs {
			id.DecRef(ctx)
		}
	}()

	mm.mappingMu.Lock()
	defer mm.mappingMu.Unlock()

	// Find and remove the first vma containing an address >= addr that maps a
	// segment originally attached at addr.
	vseg := mm.vmas.LowerBoundSegment(addr)
	for vseg.Ok() {
		vma := vseg.ValuePtr()
		if shm, ok := vma.mappable.(*shm.Shm); ok && vseg.Start() >= addr && uint64(vseg.Start()-addr) == vma.off {
			detached = shm
			vgap, droppedIDs = mm.unmapLocked(ctx, vseg.Range(), droppedIDs)
			vseg = vgap.NextSegment()
			break
		} else {
			vseg = vseg.NextSegment()
		}
	}

	if detached == nil {
		// There is no shared memory segment attached at addr.
		return linuxerr.EINVAL
	}

	// Remove all vmas that could have been created by the same attach.
	end := addr + hostarch.Addr(detached.EffectiveSize())
	for vseg.Ok() && vseg.End() <= end {
		vma := vseg.ValuePtr()
		if vma.mappable == detached && uint64(vseg.Start()-addr) == vma.off {
			vgap, droppedIDs = mm.unmapLocked(ctx, vseg.Range(), droppedIDs)
			vseg = vgap.NextSegment()
		} else {
			vseg = vseg.NextSegment()
		}
	}

	return nil
}

// A deferredMappable charges pages on first use. PrepareWrite reserves a
// writable prefix without publishing translations. For every nonempty result,
// FinishWrite must be called with that prefix and the number of bytes written.
type deferredMappable interface {
	HasDeferredCommit() bool
	PrepareWrite(context.Context, memmap.MappableRange) (safemem.BlockSeq, error)
	FinishWrite(memmap.MappableRange, uint64)
}

func (v *vma) deferredShm() deferredMappable {
	if s, ok := v.mappable.(deferredMappable); ok && !v.private && s.HasDeferredCommit() {
		return s
	}
	return nil
}

// +checklocksread:mm.mappingMu
func (mm *MemoryManager) hasDeferredWritesLocked(ars hostarch.AddrRangeSeq) bool {
	for ; ars.NumBytes() != 0; ars = ars.Tail() {
		ar := ars.Head()
		for vseg := mm.vmas.FindSegment(ar.Start); vseg.Ok() && vseg.Start() < ar.End; vseg = vseg.NextSegment() {
			if v := vseg.ValuePtr(); v.needsAnonWriteFault() || v.deferredShm() != nil {
				return true
			}
		}
	}
	return false
}

type anonWrite struct {
	v      *vma
	offset uint64
}

// prepareAnonWriteLocked breaks COW but keeps the application's PMAs
// read-only. Only the sentry may write until the reader reports progress.
//
// +checklocksread:mm.mappingMu
// +checklocks:mm.activeMu
func (mm *MemoryManager) prepareAnonWriteLocked(ctx context.Context, vseg vmaIterator, ar hostarch.AddrRange, ims []safemem.Block) ([]safemem.Block, error) {
	pseg, pend, err := mm.getPMAsLocked(ctx, vseg, ar, hostarch.Read, false /* callerIndirectCommit */, true /* forPin */)
	ar.End = min(ar.End, pend.Start())
	for ar.Start < ar.End {
		part := pseg.Range().Intersect(ar)
		blocks, mapErr := mm.mf.MapInternal(pseg.fileRangeOf(part), hostarch.Write)
		if mapErr != nil {
			return ims, mapErr
		}
		for ; !blocks.IsEmpty(); blocks = blocks.Tail() {
			ims = append(ims, blocks.Head())
		}
		ar.Start = part.End
		pseg = pseg.NextSegment()
	}
	return ims, err
}

type shmWrite struct {
	mappable deferredMappable
	mr       memmap.MappableRange
	offset   uint64
}

// prepareDeferredWritesLocked prepares the writable prefix in iovec order. Deferred
// SHM reservations must not become cached pmas before the reader reports
// which bytes it wrote. activeMu keeps the mappings alive through flush.
//
// +checklocksread:mm.mappingMu
// +checklocks:mm.activeMu
func (mm *MemoryManager) prepareDeferredWritesLocked(ctx context.Context, ars hostarch.AddrRangeSeq) (safemem.BlockSeq, *ioBufTracker, error) {
	var ims []safemem.Block
	var unbufBytes uint64
	var err error
	t := getIOBufTracker(true)
	total := ars.NumBytes()
	for ars.NumBytes() != 0 {
		ar := ars.Head()
		if ar.Length() == 0 {
			ars = ars.Tail()
			continue
		}
		vseg := mm.vmas.FindSegment(ar.Start)
		ar.End = min(ar.End, vseg.End())
		if s := vseg.ValuePtr().deferredShm(); s != nil {
			var blocks safemem.BlockSeq
			mr := vseg.mappableRangeOf(ar)
			blocks, err = s.PrepareWrite(ctx, mr)
			if blocks.IsEmpty() {
				break
			}
			mr.End = mr.Start + blocks.NumBytes()
			t.shmWrites = append(t.shmWrites, shmWrite{s, mr, uint64(total - ars.NumBytes())})
			unbufBytes += blocks.NumBytes()
			for ; !blocks.IsEmpty(); blocks = blocks.Tail() {
				ims = append(ims, blocks.Head())
			}
		} else if v := vseg.ValuePtr(); v.needsAnonWriteFault() {
			t.anonWrites = append(t.anonWrites, anonWrite{v, uint64(total - ars.NumBytes())})
			ims, err = mm.prepareAnonWriteLocked(ctx, vseg, ar, ims)
			unbufBytes += uint64(ar.Length())
		} else {
			pseg, pend, perr := mm.getPMAsLocked(ctx, vseg, ar, hostarch.Write, true /* callerIndirectCommit */, false /* forPin */)
			if pend.Start() <= ar.Start {
				err = perr
				break
			}
			ar.End = min(ar.End, pend.Start())
			ims, t, unbufBytes, err = mm.getIOMappingsTrackedLocked(pseg, ar, hostarch.Write, ims, t, unbufBytes)
			if err == nil {
				err = perr
			}
		}
		if err != nil {
			break
		}
		ars = ars.DropFirst64(int64(ar.Length()))
	}
	return safemem.BlockSeqFromSlice(ims), t, err
}
