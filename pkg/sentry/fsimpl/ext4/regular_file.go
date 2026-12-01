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

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/ext4"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/fsutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
)

const (
	readaheadBytes  = 64 * 1024
	maxIOChunkBytes = 1 * 1024 * 1024
)

// +stateify savable
type regularFileFD struct {
	fileDescription

	offMu sync.Mutex `state:"nosave"`
	// +checklocks:offMu
	off int64
}

// Release implements vfs.FileDescriptionImpl.Release.
// Flushes dirty page-cache pages on close of a writable file description;
// commits immediately only in CommitModePerOp so CommitModeBatched preserves
// compound group-commit amortization.
func (fd *regularFileFD) Release(ctx context.Context) {
	fs := fd.filesystem()
	if fd.vfsfd.IsWritable() && fs.image != nil && !fs.savedFrozen.Load() {
		_ = fd.inode().syncDirtyPages(ctx)
		if ext4.CommitMode(fs.commitMode) == ext4.CommitModePerOp {
			_ = fs.image.Commit()
		}
	}
}

// PRead implements vfs.FileDescriptionImpl.PRead.
// Served directly out of the unified pgalloc.MemoryFile page cache (zero host
// syscalls on cache hits, fully coherent with PWrite and MAP_SHARED mmap).
func (fd *regularFileFD) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, opts vfs.ReadOptions) (int64, error) {
	if offset < 0 {
		return 0, linuxerr.EINVAL
	}
	if opts.Flags&^linux.RWF_HIPRI != 0 {
		return 0, linuxerr.EOPNOTSUPP
	}
	if dst.NumBytes() == 0 {
		return 0, nil
	}

	ino := fd.inode()
	ino.dataMu.RLock()
	fileSize := ino.size
	ino.dataMu.RUnlock()

	if uint64(offset) >= fileSize {
		return 0, io.EOF
	}
	toRead := uint64(dst.NumBytes())
	if avail := fileSize - uint64(offset); toRead > avail {
		toRead = avail
	}
	dst = dst.TakeFirst64(int64(toRead))
	filePGEnd, ok := hostarch.PageRoundUp(fileSize)
	if !ok {
		return 0, linuxerr.EINVAL
	}

	var total int64
	curOff := uint64(offset)
	endAll := curOff + toRead
	for curOff < endAll {
		chunkEnd := curOff + maxIOChunkBytes
		if chunkEnd > endAll || chunkEnd < curOff {
			chunkEnd = endAll
		}
		pgStart := hostarch.PageRoundDown(curOff)
		pgEnd, ok := hostarch.PageRoundUp(chunkEnd)
		if !ok {
			return total, linuxerr.EINVAL
		}
		req := memmap.MappableRange{Start: pgStart, End: pgEnd}

		// Pre-populate missing pages in bounded chunks before CopyOutFrom so
		// we never hold ino.dataMu across mm address translation (which may
		// invoke Translate on this inode, e.g. MMapFileTest.SelfRead).
		ino.dataMu.RLock()
		needFill := ino.cache.PagesToFill(req, req) > 0
		ino.dataMu.RUnlock()

		var pagesAlloced uint64
		if needFill {
			optEnd := pgEnd + readaheadBytes
			if optEnd > filePGEnd || optEnd < pgEnd {
				optEnd = filePGEnd
			}
			opt := memmap.MappableRange{Start: pgStart, End: optEnd}

			ino.dataMu.Lock()
			var fillErr error
			pagesAlloced, fillErr = ino.fillCacheLocked(ctx, req, opt)
			if pagesAlloced > 0 {
				ino.fs.cachedPages.Add(pagesAlloced)
			}
			ino.dataMu.Unlock()
			if fillErr != nil && fillErr != io.EOF {
				return total, fillErr
			}
		}

		chunkLen := int64(chunkEnd - curOff)
		n, err := dst.TakeFirst64(chunkLen).CopyOutFrom(ctx, &pageCacheReader{
			ctx:   ctx,
			inode: ino,
			off:   curOff,
			end:   chunkEnd,
		})
		total += n
		curOff += uint64(n)
		dst = dst.DropFirst64(n)
		if pagesAlloced > 0 {
			ino.fs.evictPageCacheIfNeeded(ctx, ino, req)
		}
		if err != nil {
			return total, err
		}
		if n < chunkLen {
			break
		}
	}
	if total > 0 {
		ino.touchAtime(fd.vfsfd.Mount())
	}
	return total, nil
}

type pageCacheReader struct {
	ctx   context.Context
	inode *inode
	off   uint64
	end   uint64
}

// ReadToBlocks implements safemem.Reader.ReadToBlocks.
// Acquires inode.dataMu internally (after mm has resolved user mappings) to
// preserve lock ordering: mm.activeMu -> inode.dataMu.
func (r *pageCacheReader) ReadToBlocks(dsts safemem.BlockSeq) (uint64, error) {
	var total uint64
	for !dsts.IsEmpty() && r.off < r.end {
		r.inode.dataMu.RLock()
		seg := r.inode.cache.FindSegment(r.off)
		if !seg.Ok() {
			r.inode.dataMu.RUnlock()
			// Page was concurrently evicted; refill this range.
			pgStart := hostarch.PageRoundDown(r.off)
			pgEnd, ok := hostarch.PageRoundUp(r.end)
			if !ok {
				return total, linuxerr.EINVAL
			}
			req := memmap.MappableRange{Start: pgStart, End: pgEnd}
			r.inode.dataMu.Lock()
			alloced, fillErr := r.inode.fillCacheLocked(r.ctx, req, req)
			if alloced > 0 {
				r.inode.fs.cachedPages.Add(alloced)
			}
			r.inode.dataMu.Unlock()
			if fillErr != nil && fillErr != io.EOF {
				return total, fillErr
			}
			r.inode.dataMu.RLock()
			seg = r.inode.cache.FindSegment(r.off)
			if !seg.Ok() {
				r.inode.dataMu.RUnlock()
				return total, io.EOF
			}
		}
		segEnd := seg.End()
		if segEnd > r.end {
			segEnd = r.end
		}
		avail := segEnd - r.off
		fr := seg.FileRangeOf(memmap.MappableRange{Start: r.off, End: r.off + avail})
		ims, err := r.inode.fs.mf.MapInternal(fr, hostarch.Read)
		if err != nil {
			r.inode.dataMu.RUnlock()
			return total, err
		}
		n, cpErr := safemem.CopySeq(dsts, ims)
		r.inode.dataMu.RUnlock()
		r.off += n
		total += n
		dsts = dsts.DropFirst64(n)
		if cpErr != nil {
			return total, cpErr
		}
		if n == 0 {
			break
		}
	}
	if !dsts.IsEmpty() && r.off >= r.end {
		return total, io.EOF
	}
	return total, nil
}

// Read implements vfs.FileDescriptionImpl.Read.
func (fd *regularFileFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	fd.offMu.Lock()
	n, err := fd.PRead(ctx, dst, fd.off, opts)
	fd.off += n
	fd.offMu.Unlock()
	return n, err
}

// PWrite implements vfs.FileDescriptionImpl.PWrite.
// Writes directly into the unified pgalloc.MemoryFile page cache (zero host
// syscalls on hot buffered writes in batched mode; write-through in per-op mode).
func (fd *regularFileFD) PWrite(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions) (int64, error) {
	n, _, err := fd.pwrite(ctx, src, offset, opts)
	return n, err
}

func (fd *regularFileFD) pwrite(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions) (written, finalOff int64, err error) {
	if offset < 0 {
		return 0, offset, linuxerr.EINVAL
	}
	if opts.Flags&^(linux.RWF_HIPRI|linux.RWF_DSYNC|linux.RWF_SYNC) != 0 {
		return 0, offset, linuxerr.EOPNOTSUPP
	}
	srclen := src.NumBytes()
	if srclen == 0 {
		return 0, offset, nil
	}
	mnt := fd.vfsfd.Mount()
	if err := mnt.CheckBeginWrite(); err != nil {
		return 0, offset, err
	}
	defer mnt.EndWrite()

	ino := fd.inode()
	if ino.fs.readOnly {
		return 0, offset, linuxerr.EROFS
	}

	ino.writeMu.Lock()
	if fd.vfsfd.StatusFlags()&linux.O_APPEND != 0 {
		ino.dataMu.RLock()
		sz := ino.size
		ino.dataMu.RUnlock()
		if sz > math.MaxInt64 {
			ino.writeMu.Unlock()
			return 0, offset, linuxerr.EFBIG
		}
		offset = int64(sz)
	}
	maxSize := ino.fs.image.MaxFileSize()
	if uint64(offset) >= maxSize {
		ino.writeMu.Unlock()
		return 0, offset, linuxerr.EFBIG
	}
	if avail := maxSize - uint64(offset); uint64(srclen) > avail {
		srclen = int64(avail)
	}
	endOff := offset + srclen
	if endOff < offset {
		ino.writeMu.Unlock()
		return 0, offset, linuxerr.EINVAL
	}
	srclen, err = vfs.CheckLimit(ctx, offset, srclen)
	if err != nil {
		ino.writeMu.Unlock()
		return 0, offset, err
	}
	src = src.TakeFirst64(srclen)

	start := uint64(offset)
	endAll := start + uint64(srclen)
	curOff := start
	var total int64
	var werr error
	var totalPagesAlloced uint64
	var lastRange memmap.MappableRange

	for curOff < endAll {
		chunkEnd := curOff + maxIOChunkBytes
		if chunkEnd > endAll || chunkEnd < curOff {
			chunkEnd = endAll
		}
		pgStart := hostarch.PageRoundDown(curOff)
		pgEnd, ok := hostarch.PageRoundUp(chunkEnd)
		if !ok {
			werr = linuxerr.EINVAL
			break
		}
		mr := memmap.MappableRange{Start: pgStart, End: pgEnd}
		lastRange = mr

		// Pre-populate pages (reading any existing on-disk bytes < diskSize so
		// EFAULT never zero-corrupts prior file contents), then unlock dataMu
		// before CopyInTo so mm address translation never deadlocks.
		ino.dataMu.Lock()
		pagesAlloced, fillErr := ino.fillCacheLocked(ctx, mr, mr)
		if pagesAlloced > 0 {
			ino.fs.cachedPages.Add(pagesAlloced)
			totalPagesAlloced += pagesAlloced
		}
		ino.dataMu.Unlock()
		if fillErr != nil && fillErr != io.EOF {
			werr = fillErr
			break
		}

		chunkLen := int64(chunkEnd - curOff)
		w := &pageCacheWriter{
			ctx:   ctx,
			inode: ino,
			off:   curOff,
			end:   chunkEnd,
		}
		n, cerr := src.TakeFirst64(chunkLen).CopyInTo(ctx, w)
		if n > 0 {
			writtenEnd := curOff + uint64(n)
			dirtyEnd, ok := hostarch.PageRoundUp(writtenEnd)
			if !ok {
				werr = linuxerr.EINVAL
				break
			}
			// Advance ino.size and mark dirty atomically under ino.dataMu so a
			// concurrent syncDirtyPages never sees dirty pages beyond ino.size.
			ino.dataMu.Lock()
			if writtenEnd > ino.size {
				ino.size = writtenEnd
			}
			ino.dirty.MarkDirty(memmap.MappableRange{Start: pgStart, End: dirtyEnd})
			ino.dirtyBytes = computeDirtyBytesLocked(&ino.dirty)
			ino.dataMu.Unlock()

			total += n
			curOff += uint64(n)
			src = src.DropFirst64(n)
		}
		if cerr != nil {
			werr = cerr
			break
		}
		if n < chunkLen {
			break
		}
	}

	if total > 0 {
		now := ino.fs.now()
		ino.mu.Lock()
		ino.mtime = now
		ino.ctime = now
		ino.dirtyMeta = true
		ino.metaSeq++
		ino.mu.Unlock()

		ino.killPriv(now)

		statusFlags := fd.vfsfd.StatusFlags()
		needSync := statusFlags&(linux.O_SYNC|linux.O_DSYNC) != 0 ||
			opts.Flags&(linux.RWF_SYNC|linux.RWF_DSYNC) != 0
		if needSync || ext4.CommitMode(ino.fs.commitMode) == ext4.CommitModePerOp {
			if serr := ino.syncDirtyPages(ctx); serr != nil && werr == nil {
				werr = serr
			}
			if needSync && werr == nil {
				if serr := ino.fs.image.Sync(); serr != nil {
					werr = serr
				}
			}
		}
	}
	ino.writeMu.Unlock()

	if totalPagesAlloced > 0 {
		ino.fs.evictPageCacheIfNeeded(ctx, ino, lastRange)
	}
	return total, offset + total, werr
}

type pageCacheWriter struct {
	ctx   context.Context
	inode *inode
	off   uint64
	end   uint64
}

// WriteFromBlocks implements safemem.Writer.WriteFromBlocks.
// Acquires inode.dataMu internally (after mm has resolved user mappings) to
// preserve lock ordering: mm.activeMu -> inode.dataMu.
func (w *pageCacheWriter) WriteFromBlocks(srcs safemem.BlockSeq) (uint64, error) {
	var total uint64
	for !srcs.IsEmpty() && w.off < w.end {
		w.inode.dataMu.Lock()
		seg := w.inode.cache.FindSegment(w.off)
		if !seg.Ok() {
			pgStart := hostarch.PageRoundDown(w.off)
			pgEnd, ok := hostarch.PageRoundUp(w.end)
			if !ok {
				w.inode.dataMu.Unlock()
				return total, linuxerr.EINVAL
			}
			mr := memmap.MappableRange{Start: pgStart, End: pgEnd}
			alloced, fillErr := w.inode.fillCacheLocked(w.ctx, mr, mr)
			if alloced > 0 {
				w.inode.fs.cachedPages.Add(alloced)
			}
			if fillErr != nil && fillErr != io.EOF {
				w.inode.dataMu.Unlock()
				return total, fillErr
			}
			seg = w.inode.cache.FindSegment(w.off)
			if !seg.Ok() {
				w.inode.dataMu.Unlock()
				return total, linuxerr.EIO
			}
		}
		segEnd := seg.End()
		if segEnd > w.end {
			segEnd = w.end
		}
		avail := segEnd - w.off
		fr := seg.FileRangeOf(memmap.MappableRange{Start: w.off, End: w.off + avail})
		ims, err := w.inode.fs.mf.MapInternal(fr, hostarch.Write)
		if err != nil {
			w.inode.dataMu.Unlock()
			return total, err
		}
		n, cpErr := safemem.CopySeq(ims, srcs)
		w.inode.dataMu.Unlock()
		w.off += n
		total += n
		srcs = srcs.DropFirst64(n)
		if cpErr != nil {
			return total, cpErr
		}
		if n == 0 {
			break
		}
	}
	return total, nil
}

// Write implements vfs.FileDescriptionImpl.Write.
func (fd *regularFileFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	fd.offMu.Lock()
	n, finalOff, err := fd.pwrite(ctx, src, fd.off, opts)
	fd.off = finalOff
	fd.offMu.Unlock()
	return n, err
}

// Seek implements vfs.FileDescriptionImpl.Seek.
func (fd *regularFileFD) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	fd.offMu.Lock()
	defer fd.offMu.Unlock()
	switch whence {
	case linux.SEEK_SET:
		// use offset as specified
	case linux.SEEK_CUR:
		offset += fd.off
	case linux.SEEK_END:
		ino := fd.inode()
		ino.dataMu.RLock()
		size := ino.size
		ino.dataMu.RUnlock()
		offset += int64(size)
	default:
		return 0, linuxerr.EINVAL
	}
	if offset < 0 {
		return 0, linuxerr.EINVAL
	}
	fd.off = offset
	return offset, nil
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap.
func (fd *regularFileFD) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	if fd.filesystem().readOnly && opts.MaxPerms.Write && !opts.Private {
		return linuxerr.EROFS
	}
	return vfs.GenericConfigureMMap(&fd.vfsfd, fd.inode(), opts)
}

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
				var freed uint64
				dropRange := func(mr memmap.MappableRange) {
					if mr.Length() == 0 {
						return
					}
					activeIno.cache.RemoveRangeWith(mr, func(seg fsutil.FileRangeIterator) {
						fs.mf.DecRef(seg.FileRange())
						freed += seg.Range().Length() >> hostarch.PageShift
					})
				}
				if activeRange.Start > 0 {
					dropRange(memmap.MappableRange{Start: 0, End: activeRange.Start})
				}
				if activeRange.End < math.MaxUint64 {
					dropRange(memmap.MappableRange{Start: activeRange.End, End: math.MaxUint64})
				}
				if freed > 0 {
					fs.cachedPages.Add(-freed)
				}
			}
			activeIno.dataMu.Unlock()
		}
		activeIno.mapsMu.Unlock()
	}
}

func (i *inode) setStat(ctx context.Context, d *dentry, creds *auth.Credentials, opts vfs.SetStatOptions) error {
	if i.fs.readOnly {
		return linuxerr.EROFS
	}
	i.mu.Lock()
	mode := linux.FileMode(i.mode)
	uid := auth.KUID(i.uid)
	gid := auth.KGID(i.gid)
	i.mu.Unlock()

	if err := vfs.CheckSetStat(ctx, creds, &opts, mode, nil, uid, gid); err != nil {
		return err
	}
	// Read opts.Stat AFTER CheckSetStat so any S_ISGID stripping is preserved.
	stat := opts.Stat

	now := i.fs.now()
	if stat.Mask&linux.STATX_SIZE != 0 {
		if i.isDir() {
			return linuxerr.EISDIR
		}
		if !i.isRegular() {
			return linuxerr.EINVAL
		}
		if err := i.truncate(ctx, stat.Size, now); err != nil {
			return err
		}
	}

	di, err := i.fs.image.UpdateInode(i.ino, func(di *ext4.DiskInode) error {
		clearSID := opts.ClearPrivs
		if stat.Mask&linux.STATX_MODE != 0 {
			di.Mode = (di.Mode & linux.S_IFMT) | (stat.Mode &^ linux.S_IFMT)
			if clearSID {
				di.Mode = uint16(vfs.ClearSUIDAndSGID(uint32(di.Mode)))
				clearSID = false
			}
		}
		if stat.Mask&linux.STATX_UID != 0 {
			di.UID = stat.UID
		}
		if stat.Mask&linux.STATX_GID != 0 {
			di.GID = stat.GID
		}
		if clearSID {
			di.Mode = uint16(vfs.ClearSUIDAndSGID(uint32(di.Mode)))
		}
		if stat.Mask&linux.STATX_ATIME != 0 {
			if stat.Atime.Nsec == linux.UTIME_NOW {
				di.Atime = now
			} else if stat.Atime.Nsec != linux.UTIME_OMIT {
				di.Atime = time.Unix(stat.Atime.Sec, int64(stat.Atime.Nsec))
			}
		}
		if stat.Mask&linux.STATX_MTIME != 0 {
			if stat.Mtime.Nsec == linux.UTIME_NOW {
				di.Mtime = now
			} else if stat.Mtime.Nsec != linux.UTIME_OMIT {
				di.Mtime = time.Unix(stat.Mtime.Sec, int64(stat.Mtime.Nsec))
			}
		}
		di.Ctime = now
		return nil
	})
	if err != nil {
		return err
	}
	if opts.ClearPrivs {
		i.mu.Lock()
		checkSecCap := i.hasSecCap
		i.hasSecCap = false
		i.mu.Unlock()
		if checkSecCap {
			_ = i.fs.image.RemoveXattr(i.ino, linux.XATTR_SECURITY_CAPABILITY, now)
		}
	}

	i.mu.Lock()
	i.mode = di.Mode
	i.uid = di.UID
	i.gid = di.GID
	i.blocks = di.Sectors(i.fs.image.BlockSize())
	if stat.Mask&linux.STATX_ATIME != 0 && stat.Atime.Nsec != linux.UTIME_OMIT {
		i.atime = di.Atime
	}
	if stat.Mask&linux.STATX_MTIME != 0 && stat.Mtime.Nsec != linux.UTIME_OMIT {
		i.mtime = di.Mtime
	}
	i.ctime = di.Ctime
	i.mu.Unlock()

	if d != nil {
		var events uint32
		if stat.Mask&(linux.STATX_MODE|linux.STATX_UID|linux.STATX_GID|linux.STATX_ATIME|linux.STATX_MTIME) != 0 {
			events |= linux.IN_ATTRIB
		}
		if stat.Mask&linux.STATX_SIZE != 0 {
			events |= linux.IN_MODIFY
		}
		if events != 0 {
			d.InotifyWithParent(ctx, events, 0, vfs.InodeEvent)
		}
	}
	return nil
}

func (i *inode) truncate(ctx context.Context, newSize uint64, now time.Time) error {
	i.writeMu.Lock()
	defer i.writeMu.Unlock()
	return i.truncateLocked(ctx, newSize, now)
}

// +checklocks:i.writeMu
func (i *inode) truncateLocked(ctx context.Context, newSize uint64, now time.Time) error {
	if newSize > i.fs.image.MaxFileSize() {
		return linuxerr.EFBIG
	}
	if err := i.syncDirtyPages(ctx); err != nil {
		return err
	}

	i.dataMu.Lock()
	oldSize := i.size
	i.size = newSize
	i.dataMu.Unlock()

	if newSize < oldSize {
		oldPGEnd, okOld := hostarch.PageRoundUp(oldSize)
		newPGEnd, okNew := hostarch.PageRoundUp(newSize)
		if !okOld || !okNew {
			return linuxerr.EINVAL
		}
		// Invalidate all live mappings AFTER updating i.size (which Translate
		// checks under i.dataMu) and BEFORE releasing MemoryFile pages in
		// cache.Truncate, preventing concurrent Translate from faulting freed pages.
		if newPGEnd < oldPGEnd {
			i.mapsMu.Lock()
			i.mappings.Invalidate(memmap.MappableRange{Start: newPGEnd, End: oldPGEnd}, memmap.InvalidateOpts{
				InvalidatePrivate: true,
			})
			i.mapsMu.Unlock()
		}
		i.dataMu.Lock()
		if freed := i.cache.Truncate(newSize, i.fs.mf); freed > 0 {
			i.fs.cachedPages.Add(-freed)
		}
		if newPGEnd < oldPGEnd {
			i.dirty.KeepClean(memmap.MappableRange{Start: newPGEnd, End: oldPGEnd})
		}
		i.dirtyBytes = computeDirtyBytesLocked(&i.dirty)
		i.dataMu.Unlock()
	}

	if err := i.fs.image.Truncate(i.ino, newSize, now); err != nil {
		// Restore in-memory size to match on-disk state if truncate failed.
		if di, rerr := i.fs.image.ReadInode(i.ino); rerr == nil {
			i.dataMu.Lock()
			i.size = di.Size
			i.diskSize = di.Size
			i.dataMu.Unlock()
		}
		return err
	}

	i.dataMu.Lock()
	i.diskSize = newSize
	i.dataMu.Unlock()

	if di, err := i.fs.image.ReadInode(i.ino); err == nil {
		i.mu.Lock()
		i.blocks = di.Sectors(i.fs.image.BlockSize())
		i.mtime = di.Mtime
		i.ctime = di.Ctime
		i.mu.Unlock()
	}
	return nil
}

// syncDirtyPages writes all dirty cached pages and pending size/time metadata
// for inode i down to ext4 (and into the active/running JBD2 transaction).
func (i *inode) syncDirtyPages(ctx context.Context) error {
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
	wroteAnyData := false
	if hasDirty {
		err = fsutil.SyncDirtyAll(ctx, &i.cache, &i.dirty, fileSize, i.fs.mf,
			func(ctx context.Context, srcs safemem.BlockSeq, offset uint64) (uint64, error) {
				var total uint64
				for !srcs.IsEmpty() {
					blk := srcs.Head()
					// Zero-copy slice directly from pgalloc.MemoryFile mapping.
					n, werr := i.fs.image.WriteData(i.ino, offset+total, blk.ToSlice(), writeTS)
					total += uint64(n)
					if n > 0 {
						wroteAnyData = true
					}
					if werr != nil {
						return total, werr
					}
					srcs = srcs.Tail()
				}
				return total, nil
			})
		i.dirtyBytes = computeDirtyBytesLocked(&i.dirty)
	}
	i.dataMu.Unlock()
	if err != nil {
		return err
	}

	// Ensure on-disk i_size reflects sparse extensions even if no tail bytes were dirty.
	if fileSize > diskSize {
		di, rerr := i.fs.image.ReadInode(i.ino)
		if rerr != nil {
			return rerr
		}
		if di.Size < fileSize {
			if terr := i.fs.image.Truncate(i.ino, fileSize, writeTS); terr != nil {
				return terr
			}
			wroteAnyData = true
		}
	}

	// Skip redundant UpdateInode if WriteData/Truncate already persisted
	// writeTS as mtime/ctime and neither atime nor a newer ctime needs flushing.
	needMetaUpdate := metaDirty && (!wroteAnyData || atimeDirty || ctime.After(writeTS))
	var updatedDI *ext4.DiskInode
	if needMetaUpdate {
		updatedDI, err = i.fs.image.UpdateInode(i.ino, func(di *ext4.DiskInode) error {
			if atime.After(di.Atime) {
				di.Atime = atime
			}
			if mtime.After(di.Mtime) {
				di.Mtime = mtime
			}
			if ctime.After(di.Ctime) {
				di.Ctime = ctime
			}
			return nil
		})
		if err != nil {
			return err
		}
	} else {
		updatedDI, err = i.fs.image.ReadInode(i.ino)
		if err != nil {
			return err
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
