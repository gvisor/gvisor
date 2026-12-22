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

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/ext4"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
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

	// Flush pending dirty pages across the mount before acquiring ino.writeMu
	// when free space is tight so delayed allocations are reflected in
	// FreeBlocksCount before checking whether this write fits.
	if ext4.CommitMode(ino.fs.commitMode) == ext4.CommitModeBatched &&
		ino.fs.dirtyBytes.Load() > 0 &&
		ino.fs.isLowSpace(uint64(srclen)) {
		ino.fs.flushAllDirtyPages(ctx)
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

	statusFlags := fd.vfsfd.StatusFlags()
	needSync := statusFlags&(linux.O_SYNC|linux.O_DSYNC) != 0 ||
		opts.Flags&(linux.RWF_SYNC|linux.RWF_DSYNC) != 0
	if needSync || ext4.CommitMode(ino.fs.commitMode) == ext4.CommitModePerOp || ino.fs.isLowSpace(uint64(srclen)) {
		n, finalOff, werr := fd.pwriteSyncLocked(ctx, ino, src, offset, srclen, needSync)
		ino.writeMu.Unlock()
		return n, finalOff, werr
	}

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
			ino.setDirtyBytesLocked(computeDirtyBytesLocked(&ino.dirty))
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
	}
	ino.writeMu.Unlock()

	if totalPagesAlloced > 0 {
		ino.fs.evictPageCacheIfNeeded(ctx, ino, lastRange)
	}
	return total, offset + total, werr
}

// pwriteSyncLocked persists writes directly to ext4 before updating cached
// size and pages so ENOSPC or I/O errors return the exact number of persisted
// bytes without leaving unflushable dirty pages behind.
//
// +checklocks:ino.writeMu
func (fd *regularFileFD) pwriteSyncLocked(ctx context.Context, ino *inode, src usermem.IOSequence, offset, srclen int64, needSync bool) (int64, int64, error) {
	if err := ino.syncDirtyPagesLocked(ctx); err != nil {
		return 0, offset, err
	}

	bufSize := srclen
	if bufSize > maxIOChunkBytes {
		bufSize = maxIOChunkBytes
	}
	buf := make([]byte, bufSize)

	start := uint64(offset)
	endAll := start + uint64(srclen)
	curOff := start
	now := ino.fs.now()
	var total int64
	var werr error

	for curOff < endAll {
		chunkEnd := curOff + maxIOChunkBytes
		if chunkEnd > endAll || chunkEnd < curOff {
			chunkEnd = endAll
		}
		chunkLen := int64(chunkEnd - curOff)
		chunk := buf[:chunkLen]
		n, cerr := src.TakeFirst64(chunkLen).CopyIn(ctx, chunk)
		if n > 0 {
			written, derr := ino.fs.image.WriteData(ino.ino, curOff, chunk[:n], now)
			if derr != nil {
				werr = translateError(derr)
				break
			}
			writtenEnd := curOff + uint64(written)
			ino.dataMu.Lock()
			if writtenEnd > ino.size {
				ino.size = writtenEnd
			}
			if writtenEnd > ino.diskSize {
				ino.diskSize = writtenEnd
			}
			ino.updateCachedRangeLocked(curOff, chunk[:written])
			ino.dataMu.Unlock()

			total += int64(written)
			curOff += uint64(written)
			src = src.DropFirst64(int64(written))
		}
		if cerr != nil {
			werr = cerr
			break
		}
		if int64(n) < chunkLen {
			break
		}
	}

	if total > 0 {
		var sectors uint64
		var haveSectors bool
		if di, rerr := ino.fs.image.ReadInode(ino.ino); rerr == nil {
			sectors = di.Sectors(ino.fs.image.BlockSize())
			haveSectors = true
		}
		ino.mu.Lock()
		ino.mtime = now
		ino.ctime = now
		if haveSectors {
			ino.blocks = sectors
		}
		ino.metaSeq++
		ino.mu.Unlock()

		ino.killPriv(now)
		if needSync && werr == nil {
			if serr := ino.fs.image.Commit(); serr != nil {
				werr = translateError(serr)
			}
		}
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
