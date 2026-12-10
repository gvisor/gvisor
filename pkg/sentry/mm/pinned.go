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

package mm

import (
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
)

// WithPinnedMappings calls f with the internal mappings of the length bytes at
// addr. The mappings stay valid, and keep backing addr, until f returns: a
// call that unmaps or replaces the range, such as munmap(2), mmap(2) with
// MAP_FIXED, or mprotect(2), waits for f. A caller that needs several writes to
// reach one set of frames makes them all in f, because each CopyOut call looks
// up the frames again.
//
// f writes through the mappings and ignores the permissions of the range. The
// mappings are the internal mappings of the memmap.File that backs the range
// (memmap.File.MapInternal): if a part of the range cannot be mapped
// internally, such as a file that only supports buffered I/O,
// WithPinnedMappings returns EFAULT without calling f, so f never runs on a
// copy of the bytes. f must run synchronously, and it must not retain the
// mappings after it returns. It must not call into mm, because mm.activeMu is
// locked.
//
// WithPinnedMappings returns EFAULT, and does not call f, if a part of the
// range has no mapping.
//
// +checklocksexclude:mm.mappingMu
// +checklocksexclude:mm.activeMu
func (mm *MemoryManager) WithPinnedMappings(ctx context.Context, addr hostarch.Addr, length int, f func(safemem.BlockSeq) error) error {
	ar, ok := mm.CheckIORange(addr, int64(length))
	if !ok || length == 0 {
		return linuxerr.EFAULT
	}
	return mm.withDirectInternalMappings(ctx, ar, hostarch.Write, true /* ignorePermissions */, f)
}

// withDirectInternalMappings is like withInternalMappings, but it calls f only
// with internal mappings of memmap.File.MapInternal, and only if they cover
// all of ar. If a memmap.File in ar requires buffered I/O, or pmas or vmas
// exist for only a part of ar, it returns an error without calling f, so f
// never runs on a copy of the bytes or on a partial range.
//
// f has the same requirements as in withInternalMappings.
//
// Preconditions: 0 < ar.Length() <= math.MaxInt64.
//
// +checklocksexclude:mm.mappingMu
// +checklocksexclude:mm.activeMu
func (mm *MemoryManager) withDirectInternalMappings(ctx context.Context, ar hostarch.AddrRange, at hostarch.AccessType, ignorePermissions bool, f func(safemem.BlockSeq) error) error {
	// If pmas are already available, we can do IO without touching mm.vmas or
	// mm.mappingMu.
	mm.activeMu.RLock()
	if pseg := mm.existingPMAsLocked(ar, at, ignorePermissions, true /* needInternalMappings */); pseg.Ok() {
		// On failure, fall back to the slow path, which reports a partial
		// range as an error.
		if ims, err := mm.internalMappingsLocked(pseg, ar); err == nil {
			defer mm.activeMu.RUnlock()
			// Do not convert errors returned by f to EFAULT.
			return f(ims)
		}
	}
	mm.activeMu.RUnlock()

	// Ensure that we have usable vmas.
	mm.mappingMu.RLock()
	vseg, vend, verr := mm.getVMAsLocked(ctx, ar, at, ignorePermissions)
	if vend.Start() < ar.End {
		// vmas exist for only a part of ar.
		mm.mappingMu.RUnlock()
		return translateIOError(ctx, verr)
	}

	// Ensure that we have usable pmas.
	mm.activeMu.Lock()
	pseg, pend, perr := mm.getPMAsLocked(ctx, vseg, ar, at, true /* callerIndirectCommit */, false /* forPin */)
	mm.mappingMu.RUnlock()
	if pend.Start() < ar.End {
		// pmas exist for only a part of ar.
		mm.activeMu.Unlock()
		return translateIOError(ctx, perr)
	}
	ims, imerr := mm.getDirectIOMappingsLocked(pseg, ar)
	mm.activeMu.DowngradeLock()
	defer mm.activeMu.RUnlock()
	if imerr != nil {
		return translateIOError(ctx, imerr)
	}
	// Do not convert errors returned by f to EFAULT.
	return f(ims)
}

// getDirectIOMappingsLocked returns internal mappings for addresses in ar from
// memmap.File.MapInternal(). Unlike getIOMappingsLocked, it does not fall back
// to buffered I/O: if a memmap.File in ar cannot be mapped internally, the
// returned error is non-nil and no mappings are returned.
//
// Returned mappings are valid until mm.activeMu is unlocked.
//
// Preconditions:
//   - pseg.Range().Contains(ar.Start).
//   - pmas must exist for all addresses in ar.
//   - ar.Length() != 0.
//
// Postconditions: getDirectIOMappingsLocked does not invalidate iterators into
// mm.pmas.
//
// +checklocks:mm.activeMu
func (mm *MemoryManager) getDirectIOMappingsLocked(pseg pmaIterator, ar hostarch.AddrRange) (safemem.BlockSeq, error) {
	var ims []safemem.Block
	for {
		pmaAR := ar.Intersect(pseg.Range())
		pims, err := pseg.getInternalMappingsLocked(pmaAR)
		if err != nil {
			return safemem.BlockSeq{}, err
		}
		for ; !pims.IsEmpty(); pims = pims.Tail() {
			ims = append(ims, pims.Head())
		}
		if ar.End <= pseg.End() {
			return safemem.BlockSeqFromSlice(ims), nil
		}
		pseg, _ = pseg.NextNonEmpty()
	}
}
