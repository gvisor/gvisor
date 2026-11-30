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

const readaheadBytes = 64 * 1024

type regularFileFD struct {
	fileDescription

	offMu sync.Mutex
	off   int64
}

// Release implements vfs.FileDescriptionImpl.Release.
// Flushes dirty page-cache pages on close of a writable file description
// (close-time writeback into the compound JBD2 transaction).
func (fd *regularFileFD) Release(ctx context.Context) {
	if fd.vfsfd.IsWritable() {
		_ = fd.inode().syncDirtyPages(ctx)
		_ = fd.filesystem().image.Commit()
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
	if ino.fs.mf == nil {
		return dst.CopyOutFrom(ctx, &ext4DirectReader{inode: ino, off: uint64(offset)})
	}

	ino.mu.Lock()
	fileSize := ino.size
	diskSize := ino.diskSize
	ino.mu.Unlock()

	if uint64(offset) >= fileSize {
		return 0, io.EOF
	}
	toRead := uint64(dst.NumBytes())
	if avail := fileSize - uint64(offset); toRead > avail {
		toRead = avail
	}
	dst = dst.TakeFirst64(int64(toRead))
	end := uint64(offset) + toRead

	pgStart := hostarch.PageRoundDown(uint64(offset))
	pgEnd, ok := hostarch.PageRoundUp(end)
	if !ok {
		return 0, linuxerr.EINVAL
	}
	req := memmap.MappableRange{Start: pgStart, End: pgEnd}

	// Fast path: all requested pages are already in i.cache (RLock, zero syscalls).
	ino.dataMu.RLock()
	if ino.cache.PagesToFill(req, req) == 0 {
		n, err := dst.CopyOutFrom(ctx, &pageCacheReader{
			inode: ino,
			off:   uint64(offset),
			end:   end,
		})
		ino.dataMu.RUnlock()
		return n, err
	}
	ino.dataMu.RUnlock()

	// Slow path: populate missing pages from ext4 (with readahead up to fileSize).
	filePGEnd, _ := hostarch.PageRoundUp(fileSize)
	optEnd := pgEnd + readaheadBytes
	if optEnd > filePGEnd || optEnd < pgEnd {
		optEnd = filePGEnd
	}
	opt := memmap.MappableRange{Start: pgStart, End: optEnd}

	ino.dataMu.Lock()
	pagesAlloced, fillErr := ino.fillCacheLocked(ctx, req, opt, diskSize, true /* readFromDisk */)
	if pagesAlloced > 0 {
		ino.fs.cachedPages.Add(pagesAlloced)
	}
	if fillErr != nil && fillErr != io.EOF {
		ino.dataMu.Unlock()
		return 0, fillErr
	}
	n, err := dst.CopyOutFrom(ctx, &pageCacheReader{
		inode: ino,
		off:   uint64(offset),
		end:   end,
	})
	ino.dataMu.Unlock()

	if pagesAlloced > 0 {
		ino.fs.evictPageCacheIfNeeded(ctx, ino)
	}
	return n, err
}

type pageCacheReader struct {
	inode *inode
	off   uint64
	end   uint64
}

// ReadToBlocks implements safemem.Reader.ReadToBlocks.
// Preconditions: inode.dataMu is held (read or write); all pages in [off, end) are in cache.
func (r *pageCacheReader) ReadToBlocks(dsts safemem.BlockSeq) (uint64, error) {
	var total uint64
	for !dsts.IsEmpty() && r.off < r.end {
		seg := r.inode.cache.FindSegment(r.off)
		if !seg.Ok() {
			return total, io.EOF
		}
		segEnd := seg.End()
		if segEnd > r.end {
			segEnd = r.end
		}
		avail := segEnd - r.off
		fr := seg.FileRangeOf(memmap.MappableRange{Start: r.off, End: r.off + avail})
		ims, err := r.inode.fs.mf.MapInternal(fr, hostarch.Read)
		if err != nil {
			return total, err
		}
		n, cpErr := safemem.CopySeq(dsts, ims)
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

type ext4DirectReader struct {
	inode *inode
	off   uint64
}

func (r *ext4DirectReader) ReadToBlocks(dsts safemem.BlockSeq) (uint64, error) {
	var total uint64
	for !dsts.IsEmpty() {
		blk := dsts.Head()
		buf := make([]byte, blk.Len())
		n, err := r.inode.fs.image.ReadData(r.inode.ino, r.off, buf)
		if n > 0 {
			copied, cpErr := safemem.Copy(blk, safemem.BlockFromSafeSlice(buf[:n]))
			r.off += uint64(copied)
			total += uint64(copied)
			if cpErr != nil {
				return total, cpErr
			}
		}
		if err != nil {
			return total, err
		}
		if n < blk.Len() {
			return total, io.EOF
		}
		dsts = dsts.Tail()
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
	if offset < 0 {
		return 0, linuxerr.EINVAL
	}
	if opts.Flags&^linux.RWF_HIPRI != 0 {
		return 0, linuxerr.EOPNOTSUPP
	}
	if src.NumBytes() == 0 {
		return 0, nil
	}
	mnt := fd.vfsfd.Mount()
	if err := mnt.CheckBeginWrite(); err != nil {
		return 0, err
	}
	defer mnt.EndWrite()

	ino := fd.inode()
	if ino.fs.readOnly {
		return 0, linuxerr.EROFS
	}
	if ino.fs.mf == nil {
		return fd.pwriteDirect(ctx, ino, src, uint64(offset))
	}

	start := uint64(offset)
	end := start + uint64(src.NumBytes())
	pgStart := hostarch.PageRoundDown(start)
	pgEnd, ok := hostarch.PageRoundUp(end)
	if !ok {
		return 0, linuxerr.EINVAL
	}
	mr := memmap.MappableRange{Start: pgStart, End: pgEnd}

	ino.mu.Lock()
	diskSize := ino.diskSize
	ino.mu.Unlock()

	// Avoid reading from disk for full-page overwrites.
	needDiskRead := start != pgStart || end != pgEnd

	ino.dataMu.Lock()
	pagesAlloced, fillErr := ino.fillCacheLocked(ctx, mr, mr, diskSize, needDiskRead)
	if pagesAlloced > 0 {
		ino.fs.cachedPages.Add(pagesAlloced)
	}
	if fillErr != nil && fillErr != io.EOF {
		ino.dataMu.Unlock()
		return 0, fillErr
	}

	w := &pageCacheWriter{
		inode: ino,
		off:   start,
		end:   end,
	}
	n, err := src.CopyInTo(ctx, w)
	if n > 0 {
		writtenEnd := start + uint64(n)
		dirtyEnd, _ := hostarch.PageRoundUp(writtenEnd)
		ino.dirty.MarkDirty(memmap.MappableRange{Start: pgStart, End: dirtyEnd})
	}
	ino.dataMu.Unlock()

	if n > 0 {
		now := ino.fs.now()
		ino.mu.Lock()
		if writtenEnd := start + uint64(n); writtenEnd > ino.size {
			ino.size = writtenEnd
		}
		ino.mtime = now
		ino.ctime = now
		ino.dirtyMeta = true
		ino.mu.Unlock()

		// In PerOp eager durability mode, flush dirty pages immediately so every
		// completed write(2) is durable in the JBD2 log.
		if ino.fs.commitMode == ext4.CommitModePerOp {
			if serr := ino.syncDirtyPages(ctx); serr != nil && err == nil {
				err = serr
			}
		}
	}

	if pagesAlloced > 0 {
		ino.fs.evictPageCacheIfNeeded(ctx, ino)
	}
	return n, err
}

type pageCacheWriter struct {
	inode *inode
	off   uint64
	end   uint64
}

// WriteFromBlocks implements safemem.Writer.WriteFromBlocks.
// Preconditions: inode.dataMu is held for writing; all pages in [off, end) are in cache.
func (w *pageCacheWriter) WriteFromBlocks(srcs safemem.BlockSeq) (uint64, error) {
	var total uint64
	for !srcs.IsEmpty() && w.off < w.end {
		seg := w.inode.cache.FindSegment(w.off)
		if !seg.Ok() {
			return total, linuxerr.EIO
		}
		segEnd := seg.End()
		if segEnd > w.end {
			segEnd = w.end
		}
		avail := segEnd - w.off
		fr := seg.FileRangeOf(memmap.MappableRange{Start: w.off, End: w.off + avail})
		ims, err := w.inode.fs.mf.MapInternal(fr, hostarch.Write)
		if err != nil {
			return total, err
		}
		n, cpErr := safemem.CopySeq(ims, srcs)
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

func (fd *regularFileFD) pwriteDirect(ctx context.Context, ino *inode, src usermem.IOSequence, offset uint64) (int64, error) {
	w := &ext4DirectWriter{
		inode: ino,
		off:   offset,
		now:   ino.fs.now(),
	}
	n, err := src.CopyInTo(ctx, w)
	if n > 0 {
		ino.refreshMetadataFromDisk()
	}
	return n, err
}

type ext4DirectWriter struct {
	inode *inode
	off   uint64
	now   time.Time
}

func (w *ext4DirectWriter) WriteFromBlocks(srcs safemem.BlockSeq) (uint64, error) {
	var total uint64
	for !srcs.IsEmpty() {
		blk := srcs.Head()
		buf := make([]byte, blk.Len())
		copied, cpErr := safemem.Copy(safemem.BlockFromSafeSlice(buf), blk)
		if copied > 0 {
			n, err := w.inode.fs.image.WriteData(w.inode.ino, w.off, buf[:copied], w.now)
			w.off += uint64(n)
			total += uint64(n)
			if err != nil {
				return total, err
			}
		}
		if cpErr != nil {
			return total, cpErr
		}
		srcs = srcs.Tail()
	}
	return total, nil
}

// Write implements vfs.FileDescriptionImpl.Write.
func (fd *regularFileFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	fd.offMu.Lock()
	defer fd.offMu.Unlock()
	if fd.vfsfd.StatusFlags()&linux.O_APPEND != 0 {
		fd.inode().mu.Lock()
		fd.off = int64(fd.inode().size)
		fd.inode().mu.Unlock()
	}
	n, err := fd.PWrite(ctx, src, fd.off, opts)
	fd.off += n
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
		fd.inode().mu.Lock()
		size := fd.inode().size
		fd.inode().mu.Unlock()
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
// Pages below diskPGEnd are loaded from ext4 (unless readFromDisk is false for
// full-page overwrites); pages at or above diskPGEnd are allocated zero-filled.
//
// Preconditions: i.dataMu is held for writing.
func (i *inode) fillCacheLocked(ctx context.Context, required, optional memmap.MappableRange, diskSize uint64, readFromDisk bool) (uint64, error) {
	if i.cache.PagesToFill(required, required) == 0 {
		return 0, nil
	}
	allocOpts := pgalloc.AllocOpts{Kind: usage.PageCache}
	diskPGEnd, _ := hostarch.PageRoundUp(diskSize)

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
		var reader func(context.Context, safemem.BlockSeq, uint64) (uint64, error)
		if readFromDisk {
			reader = i.readFromImage
		}
		n, err := i.cache.Fill(ctx, subReq, subOpt, diskSize, i.fs.mf, allocOpts, reader)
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

// evictPageCacheIfNeeded keeps total MemoryFile pages across the ext4 mount
// bounded by fs.maxCachedPages by flushing and dropping unmapped inodes' pages.
//
// Preconditions: caller holds NO filesystem or inode locks.
func (fs *filesystem) evictPageCacheIfNeeded(ctx context.Context, exclude *inode) {
	if fs.mf == nil || fs.cachedPages.Load() <= fs.maxCachedPages {
		return
	}
	target := fs.maxCachedPages / 2

	fs.mu.Lock()
	candidates := make([]*inode, 0, len(fs.inodes))
	for _, ino := range fs.inodes {
		if ino == exclude || !ino.isRegular() {
			continue
		}
		ino.IncRef()
		candidates = append(candidates, ino)
	}
	fs.mu.Unlock()

	for _, ino := range candidates {
		if fs.cachedPages.Load() > target {
			_ = ino.syncDirtyPages(ctx)
			ino.mapsMu.Lock()
			hasMappings := !ino.mappings.IsEmpty()
			if !hasMappings {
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
}

func (i *inode) refreshMetadataFromDisk() {
	di, err := i.fs.image.ReadInode(i.ino)
	if err != nil {
		return
	}
	i.mu.Lock()
	i.refreshFromDiskLocked(di)
	i.mu.Unlock()
}

func (i *inode) setStat(ctx context.Context, creds *auth.Credentials, opts vfs.SetStatOptions) error {
	if i.fs.readOnly {
		return linuxerr.EROFS
	}
	stat := opts.Stat
	i.mu.Lock()
	mode := linux.FileMode(i.mode)
	uid := auth.KUID(i.uid)
	gid := auth.KGID(i.gid)
	oldSize := i.size
	i.mu.Unlock()

	if err := vfs.CheckSetStat(ctx, creds, &opts, mode, nil, uid, gid); err != nil {
		return err
	}

	now := i.fs.now()
	if stat.Mask&linux.STATX_SIZE != 0 {
		if !i.isRegular() {
			return linuxerr.EINVAL
		}
		if err := i.truncate(ctx, stat.Size, oldSize, now); err != nil {
			return err
		}
	} else if i.isRegular() {
		if err := i.syncDirtyPages(ctx); err != nil {
			return err
		}
	}

	di, err := i.fs.image.ReadInode(i.ino)
	if err != nil {
		return err
	}
	if stat.Mask&linux.STATX_MODE != 0 {
		di.Mode = (di.Mode & linux.S_IFMT) | (stat.Mode &^ linux.S_IFMT)
	}
	if stat.Mask&linux.STATX_UID != 0 {
		di.UID = stat.UID
	}
	if stat.Mask&linux.STATX_GID != 0 {
		di.GID = stat.GID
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
	if err := i.fs.image.WriteInode(di); err != nil {
		return err
	}
	i.mu.Lock()
	i.refreshFromDiskLocked(di)
	i.mu.Unlock()
	return nil
}

func (i *inode) truncate(ctx context.Context, newSize, oldSize uint64, now time.Time) error {
	if err := i.syncDirtyPages(ctx); err != nil {
		return err
	}
	if newSize < oldSize {
		oldPGEnd, _ := hostarch.PageRoundUp(oldSize)
		newPGEnd, _ := hostarch.PageRoundUp(newSize)
		if newPGEnd < oldPGEnd {
			i.mapsMu.Lock()
			i.mappings.Invalidate(memmap.MappableRange{Start: newPGEnd, End: oldPGEnd}, memmap.InvalidateOpts{
				InvalidatePrivate: true,
			})
			i.mapsMu.Unlock()
		}
		i.dataMu.Lock()
		if i.fs.mf != nil {
			if freed := i.cache.Truncate(newSize, i.fs.mf); freed > 0 {
				i.fs.cachedPages.Add(-freed)
			}
		}
		i.dirty.KeepClean(memmap.MappableRange{Start: newPGEnd, End: oldPGEnd})
		i.dataMu.Unlock()
	}
	if err := i.fs.image.Truncate(i.ino, newSize, now); err != nil {
		return err
	}
	i.refreshMetadataFromDisk()
	return nil
}

// syncDirtyPages writes all dirty cached pages and pending size/time metadata
// for inode i down to ext4 (and into the active/running JBD2 transaction).
func (i *inode) syncDirtyPages(ctx context.Context) error {
	if i.fs.mf == nil || i.fs.readOnly || !i.isRegular() {
		return nil
	}
	i.mu.Lock()
	fileSize := i.size
	diskSize := i.diskSize
	metaDirty := i.dirtyMeta
	i.mu.Unlock()

	i.dataMu.Lock()
	hasDirty := !i.dirty.IsEmpty()
	if !hasDirty && !metaDirty {
		i.dataMu.Unlock()
		return nil
	}

	now := i.fs.now()
	var err error
	if hasDirty {
		err = fsutil.SyncDirtyAll(ctx, &i.cache, &i.dirty, fileSize, i.fs.mf,
			func(ctx context.Context, srcs safemem.BlockSeq, offset uint64) (uint64, error) {
				var total uint64
				for !srcs.IsEmpty() {
					blk := srcs.Head()
					// Zero-copy slice directly from pgalloc.MemoryFile mapping!
					n, werr := i.fs.image.WriteData(i.ino, offset+total, blk.ToSlice(), now)
					total += uint64(n)
					if werr != nil {
						return total, werr
					}
					srcs = srcs.Tail()
				}
				return total, nil
			})
	}
	i.dataMu.Unlock()
	if err != nil {
		return err
	}

	// Ensure on-disk i_size reflects sparse extensions even if no tail bytes were dirty.
	if metaDirty && fileSize > diskSize {
		di, rerr := i.fs.image.ReadInode(i.ino)
		if rerr == nil && di.Size < fileSize {
			if terr := i.fs.image.Truncate(i.ino, fileSize, now); terr != nil {
				return terr
			}
		}
	}

	di, rerr := i.fs.image.ReadInode(i.ino)
	if rerr == nil {
		i.mu.Lock()
		i.diskSize = di.Size
		i.blocks = di.Sectors(i.fs.image.BlockSize())
		if i.size < di.Size {
			i.size = di.Size
		}
		i.dirtyMeta = false
		i.mu.Unlock()
	}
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
	i.mappings.RemoveMapping(ms, ar, offset, writable)
	i.mapsMu.Unlock()
	if writable {
		_ = i.syncDirtyPages(ctx)
	}
}

// CopyMapping implements memmap.Mappable.CopyMapping.
func (i *inode) CopyMapping(ctx context.Context, ms memmap.MappingSpace, srcAR, dstAR hostarch.AddrRange, offset uint64, writable bool) error {
	return i.AddMapping(ctx, ms, dstAR, offset, writable)
}

// Translate implements memmap.Mappable.Translate.
func (i *inode) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	if i.fs.mf == nil {
		return nil, &memmap.BusError{linuxerr.ENODEV}
	}
	i.mu.Lock()
	fileSize := i.size
	diskSize := i.diskSize
	i.mu.Unlock()

	pgend, _ := hostarch.PageRoundUp(fileSize)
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

	i.dataMu.Lock()
	pagesAlloced, err := i.fillCacheLocked(ctx, required, optional, diskSize, true /* readFromDisk */)
	if pagesAlloced > 0 {
		i.fs.cachedPages.Add(pagesAlloced)
	}
	if err != nil && err != io.EOF {
		i.dataMu.Unlock()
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
	i.dataMu.Unlock()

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
