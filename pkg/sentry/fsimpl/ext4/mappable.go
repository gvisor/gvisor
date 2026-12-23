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

package ext4

import (
	"io"
	"math"
	"time"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/ext4"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/fsutil"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

// fillCacheLocked populates missing pages in required (and optionally optional).
// Pages below i.diskSize's rounded-up end are loaded from ext4; pages at or
// above diskPGEnd are allocated zero-filled.
//
// +checklocks:i.dataMu
func (i *inode) fillCacheLocked(ctx context.Context, required, optional memmap.MappableRange) (uint64, error) {
	if i.cache.PagesToFill(required, required) == 0 {
		return 0, nil
	}
	allocOpts := pgalloc.AllocOpts{
		Kind:    usage.PageCache,
		MemCgID: pgalloc.MemoryCgroupIDFromContext(ctx),
	}
	diskSize := i.diskSize
	diskPGEnd, ok := hostarch.PageRoundUp(diskSize)
	if !ok {
		return 0, linuxerr.EINVAL
	}

	var totalPages uint64

	// Part 1: Pages backed by on-disk bytes (< diskPGEnd).
	if required.Start < diskPGEnd {
		subReq := required
		if subReq.End > diskPGEnd {
			subReq.End = diskPGEnd
		}
		subOpt := optional
		if subOpt.End > diskPGEnd {
			subOpt.End = diskPGEnd
		}
		n, err := i.cache.Fill(ctx, subReq, subOpt, diskSize, i.fs.mf, allocOpts, i.readFromImage)
		totalPages += n
		if err != nil && err != io.EOF {
			return totalPages, err
		}
	}

	// Part 2: Pages at or beyond on-disk EOF (>= diskPGEnd): pure zero-filled RAM.
	if required.End > diskPGEnd {
		subReq := required
		if subReq.Start < diskPGEnd {
			subReq.Start = diskPGEnd
		}
		subOpt := optional
		if subOpt.Start < diskPGEnd {
			subOpt.Start = diskPGEnd
		}
		n, err := i.cache.Fill(ctx, subReq, subOpt, 0, i.fs.mf, allocOpts, nil)
		totalPages += n
		if err != nil {
			return totalPages, err
		}
	}

	return totalPages, nil
}

func (i *inode) readFromImage(ctx context.Context, dsts safemem.BlockSeq, offset uint64) (uint64, error) {
	var total uint64
	for !dsts.IsEmpty() {
		blk := dsts.Head()
		n, rerr := i.fs.image.ReadData(i.ino, offset+total, blk.ToSlice())
		total += uint64(n)
		if rerr != nil {
			return total, rerr
		}
		dsts = dsts.Tail()
	}
	return total, nil
}

func computeDirtyBytesLocked(dirty *fsutil.DirtySet) uint64 {
	var total uint64
	for seg := dirty.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
		total += seg.Range().Length()
	}
	return total
}

// evictPageCacheIfNeeded keeps total MemoryFile pages across the ext4 mount
// bounded by fs.maxCachedPages by flushing and dropping unmapped inodes' pages,
// and if still over budget, dropping cold ranges outside activeRange on activeIno.
//
// Preconditions: caller holds NO filesystem or inode locks.
func (fs *filesystem) evictPageCacheIfNeeded(ctx context.Context, activeIno *inode, activeRange memmap.MappableRange) {
	if fs.cachedPages.Load() <= fs.maxCachedPages {
		return
	}
	target := fs.maxCachedPages / 2

	fs.mu.Lock()
	candidates := make([]*inode, 0, len(fs.inodes))
	for _, ino := range fs.inodes {
		if ino == activeIno || !ino.isRegular() {
			continue
		}
		if ino.TryIncRef() {
			candidates = append(candidates, ino)
		}
	}
	fs.mu.Unlock()

	for _, ino := range candidates {
		if fs.cachedPages.Load() > target {
			_ = ino.syncDirtyPages(ctx)
			ino.mapsMu.Lock()
			if ino.mappings.IsEmpty() {
				ino.dataMu.Lock()
				if ino.dirty.IsEmpty() {
					if freed := ino.cache.DropAll(fs.mf); freed > 0 {
						fs.cachedPages.Add(-freed)
					}
				}
				ino.dataMu.Unlock()
			}
			ino.mapsMu.Unlock()
		}
		ino.DecRef(ctx)
	}

	// If a single large file exceeds the cache budget on its own, flush and
	// drop its cold cached ranges outside activeRange.
	if activeIno != nil && activeIno.isRegular() && fs.cachedPages.Load() > target {
		_ = activeIno.syncDirtyPages(ctx)
		activeIno.mapsMu.Lock()
		if activeIno.mappings.IsEmpty() {
			activeIno.dataMu.Lock()
			if activeIno.dirty.IsEmpty() {
				dropper := pageRangeDropper{mf: fs.mf}
				if activeRange.Start > 0 {
					dropper.dropRange(&activeIno.cache, memmap.MappableRange{Start: 0, End: activeRange.Start})
				}
				if activeRange.End < math.MaxUint64 {
					dropper.dropRange(&activeIno.cache, memmap.MappableRange{Start: activeRange.End, End: math.MaxUint64})
				}
				if dropper.freed > 0 {
					fs.cachedPages.Add(-dropper.freed)
				}
			}
			activeIno.dataMu.Unlock()
		}
		activeIno.mapsMu.Unlock()
	}
}

// isLowSpace reports whether buffered dirty bytes plus writeBytes leave too
// little free-block headroom on the ext4 image to defer block allocation.
func (fs *filesystem) isLowSpace(writeBytes uint64) bool {
	sb := fs.image.SuperBlock()
	bs := uint64(sb.BlockSize)
	if bs == 0 {
		return true
	}
	if sb.FreeBlocksCount > math.MaxUint64/bs {
		return false
	}
	freeBytes := sb.FreeBlocksCount * bs
	dirty := fs.dirtyBytes.Load()
	if dirty < 0 {
		dirty = 0
	}
	const headroomBlocks = 64
	headroom := headroomBlocks * bs
	needed := uint64(dirty) + writeBytes
	if needed < writeBytes || needed+headroom < needed {
		return true
	}
	return freeBytes <= needed+headroom
}

// flushAllDirtyPages flushes dirty cached pages across all live regular inodes.
//
// Preconditions: caller holds no filesystem or inode locks.
func (fs *filesystem) flushAllDirtyPages(ctx context.Context) {
	fs.mu.Lock()
	var live []*inode
	for _, ino := range fs.inodes {
		if !ino.isRegular() {
			continue
		}
		if ino.TryIncRef() {
			live = append(live, ino)
		}
	}
	fs.mu.Unlock()

	for _, ino := range live {
		_ = ino.syncDirtyPages(ctx)
		ino.DecRef(ctx)
	}
}

// updateCachedRangeLocked overwrites any already-cached page ranges intersecting
// [off, off+len(data)) with data so PRead and MAP_SHARED mappings stay coherent
// after a synchronous on-disk write.
//
// +checklocks:i.dataMu
func (i *inode) updateCachedRangeLocked(off uint64, data []byte) {
	end := off + uint64(len(data))
	for seg := i.cache.LowerBoundSegment(off); seg.Ok() && seg.Start() < end; seg = seg.NextSegment() {
		mr := seg.Range().Intersect(memmap.MappableRange{Start: off, End: end})
		if mr.Length() == 0 {
			continue
		}
		fr := seg.FileRangeOf(mr)
		ims, err := i.fs.mf.MapInternal(fr, hostarch.Write)
		if err != nil {
			continue
		}
		srcOff := mr.Start - off
		src := safemem.BlockSeqOf(safemem.BlockFromSafeSlice(data[srcOff : srcOff+mr.Length()]))
		_, _ = safemem.CopySeq(ims, src)
	}
}

// syncDirtyPages writes all dirty cached pages and pending size/time metadata
// for inode i down to ext4 (and into the active/running JBD2 transaction).
func (i *inode) syncDirtyPages(ctx context.Context) error {
	i.writeMu.Lock()
	defer i.writeMu.Unlock()
	return i.syncDirtyPagesLocked(ctx)
}

// syncDirtyPagesLocked performs syncDirtyPages with i.writeMu held so
// writeback cannot race with concurrent truncates or writes and clobber
// i.size / i.diskSize with stale on-disk snapshots.
//
// +checklocks:i.writeMu
func (i *inode) syncDirtyPagesLocked(ctx context.Context) error {
	if i.fs.readOnly || !i.isRegular() {
		return nil
	}

	i.mu.Lock()
	metaDirty := i.dirtyMeta
	atimeDirty := i.dirtyAtime
	snapSeq := i.metaSeq
	atime := i.atime
	mtime := i.mtime
	ctime := i.ctime
	i.mu.Unlock()

	i.dataMu.Lock()
	fileSize := i.size
	diskSize := i.diskSize
	hasDirty := !i.dirty.IsEmpty()
	if !hasDirty && !metaDirty && fileSize <= diskSize {
		i.dataMu.Unlock()
		return nil
	}

	writeTS := mtime
	if writeTS.IsZero() {
		writeTS = i.fs.now()
	}
	var err error
	syncer := dirtyPageSyncer{ino: i, writeTS: writeTS}
	if hasDirty {
		err = fsutil.SyncDirtyAll(ctx, &i.cache, &i.dirty, fileSize, i.fs.mf, syncer.write)
		i.setDirtyBytesLocked(computeDirtyBytesLocked(&i.dirty))
	}
	i.dataMu.Unlock()
	if err != nil {
		return translateError(err)
	}

	wroteAnyData := syncer.wroteAnyData
	// Ensure on-disk i_size reflects sparse extensions even if no tail bytes were dirty.
	if fileSize > diskSize {
		di, rerr := i.fs.image.ReadInode(i.ino)
		if rerr != nil {
			return translateError(rerr)
		}
		if di.Size < fileSize {
			if terr := i.fs.image.Truncate(i.ino, fileSize, writeTS); terr != nil {
				return translateError(terr)
			}
			wroteAnyData = true
		}
	}

	// Skip redundant UpdateInode if WriteData/Truncate already persisted
	// writeTS as mtime/ctime and neither atime nor a newer ctime needs flushing.
	needMetaUpdate := metaDirty && (!wroteAnyData || atimeDirty || ctime.After(writeTS))
	var updatedDI *ext4.DiskInode
	if needMetaUpdate {
		updater := inodeTimesUpdater{atime: atime, mtime: mtime, ctime: ctime}
		updatedDI, err = i.fs.image.UpdateInode(i.ino, updater.apply)
		if err != nil {
			return translateError(err)
		}
	} else {
		updatedDI, err = i.fs.image.ReadInode(i.ino)
		if err != nil {
			return translateError(err)
		}
	}

	i.dataMu.Lock()
	i.diskSize = updatedDI.Size
	if i.size < updatedDI.Size {
		i.size = updatedDI.Size
	}
	i.dataMu.Unlock()

	i.mu.Lock()
	i.blocks = updatedDI.Sectors(i.fs.image.BlockSize())
	if i.metaSeq == snapSeq {
		i.dirtyMeta = false
		i.dirtyAtime = false
	}
	i.mu.Unlock()
	return nil
}

// AddMapping implements memmap.Mappable.AddMapping.
func (i *inode) AddMapping(ctx context.Context, ms memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, writable bool) error {
	i.mapsMu.Lock()
	i.mappings.AddMapping(ms, ar, offset, writable)
	i.mapsMu.Unlock()
	return nil
}

// RemoveMapping implements memmap.Mappable.RemoveMapping.
func (i *inode) RemoveMapping(ctx context.Context, ms memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, writable bool) {
	i.mapsMu.Lock()
	unmapped := i.mappings.RemoveMapping(ms, ar, offset, writable)
	if writable && len(unmapped) > 0 {
		i.dataMu.Lock()
		for _, r := range unmapped {
			i.dirty.AllowClean(r)
		}
		i.dataMu.Unlock()
	}
	i.mapsMu.Unlock()
}

// CopyMapping implements memmap.Mappable.CopyMapping.
func (i *inode) CopyMapping(ctx context.Context, ms memmap.MappingSpace, srcAR, dstAR hostarch.AddrRange, offset uint64, writable bool) error {
	return i.AddMapping(ctx, ms, dstAR, offset, writable)
}

// Translate implements memmap.Mappable.Translate.
func (i *inode) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	i.dataMu.Lock()
	defer i.dataMu.Unlock()

	pgend, ok := hostarch.PageRoundUp(i.size)
	if !ok {
		return nil, &memmap.BusError{linuxerr.EINVAL}
	}
	var beyondEOF bool
	if required.End > pgend {
		if required.Start >= pgend {
			return nil, &memmap.BusError{io.EOF}
		}
		beyondEOF = true
		required.End = pgend
	}
	if optional.End > pgend {
		optional.End = pgend
	}

	pagesAlloced, err := i.fillCacheLocked(ctx, required, optional)
	if pagesAlloced > 0 {
		i.fs.cachedPages.Add(pagesAlloced)
	}
	if err != nil && err != io.EOF {
		return nil, &memmap.BusError{err}
	}

	var ts []memmap.Translation
	var translatedEnd uint64
	for seg := i.cache.FindSegment(required.Start); seg.Ok() && seg.Start() < optional.End; seg = seg.NextSegment() {
		mr := seg.Range().Intersect(optional)
		perms := hostarch.AnyAccess
		if i.fs.readOnly {
			perms = hostarch.ReadExecute
		} else if !at.Write {
			perms = hostarch.ReadExecute
		}
		if at.Write && !i.fs.readOnly {
			i.dirty.KeepDirty(mr)
			i.setDirtyBytesLocked(computeDirtyBytesLocked(&i.dirty))
		}
		ts = append(ts, memmap.Translation{
			Source: mr,
			File:   i.fs.mf,
			Offset: seg.FileRangeOf(mr).Start,
			Perms:  perms,
		})
		translatedEnd = mr.End
	}

	if translatedEnd < required.End {
		return ts, &memmap.BusError{io.EOF}
	}
	if beyondEOF {
		return ts, &memmap.BusError{io.EOF}
	}
	return ts, nil
}

// MayUseHugepages implements memmap.Mappable.MayUseHugepages.
func (i *inode) MayUseHugepages() bool {
	return false
}

// InvalidateUnsavable implements memmap.Mappable.InvalidateUnsavable.
func (i *inode) InvalidateUnsavable(ctx context.Context) error {
	if err := i.syncDirtyPages(ctx); err != nil {
		return err
	}
	i.mapsMu.Lock()
	i.mappings.InvalidateAll(memmap.InvalidateOpts{})
	i.mapsMu.Unlock()
	return nil
}

type pageRangeDropper struct {
	mf    *pgalloc.MemoryFile
	freed uint64
}

func (d *pageRangeDropper) dropSegment(seg fsutil.FileRangeIterator) {
	d.mf.DecRef(seg.FileRange())
	d.freed += seg.Range().Length() >> hostarch.PageShift
}

func (d *pageRangeDropper) dropRange(cache *fsutil.FileRangeSet, mr memmap.MappableRange) {
	if mr.Length() == 0 {
		return
	}
	cache.RemoveRangeWith(mr, d.dropSegment)
}

type dirtyPageSyncer struct {
	ino          *inode
	writeTS      time.Time
	wroteAnyData bool
}

func (s *dirtyPageSyncer) write(ctx context.Context, srcs safemem.BlockSeq, offset uint64) (uint64, error) {
	var total uint64
	for !srcs.IsEmpty() {
		blk := srcs.Head()
		// Zero-copy slice directly from pgalloc.MemoryFile mapping.
		n, werr := s.ino.fs.image.WriteData(s.ino.ino, offset+total, blk.ToSlice(), s.writeTS)
		total += uint64(n)
		if n > 0 {
			s.wroteAnyData = true
		}
		if werr != nil {
			return total, werr
		}
		srcs = srcs.Tail()
	}
	return total, nil
}

type inodeTimesUpdater struct {
	atime time.Time
	mtime time.Time
	ctime time.Time
}

func (u inodeTimesUpdater) apply(di *ext4.DiskInode) error {
	if u.atime.After(di.Atime) {
		di.Atime = u.atime
	}
	if u.mtime.After(di.Mtime) {
		di.Mtime = u.mtime
	}
	if u.ctime.After(di.Ctime) {
		di.Ctime = u.ctime
	}
	return nil
}
