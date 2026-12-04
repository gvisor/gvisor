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
	"strings"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/ext4"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/fsutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/kernel/pipe"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/socket/unix/transport"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// inode represents an in-memory ext4 inode.
//
// +stateify savable
type inode struct {
	inodeRefs

	fs    *filesystem
	ino   uint32
	ftype uint16 // immutable file type bits (mode & linux.S_IFMT)

	// Immutable special-file backing objects (non-nil only for S_IFIFO / S_IFSOCK).
	fifo     *pipe.VFSPipe
	endpoint transport.BoundEndpoint

	// writeMu serializes writes and truncates (including O_APPEND offset reads
	// and size updates) and is ordered above mm.activeMu (never acquired by Translate).
	writeMu sync.Mutex `state:"nosave"`

	// mu protects cached metadata fields (except size/diskSize/dirtyBytes which
	// are protected by dataMu). Never nested with dataMu.
	mu sync.Mutex `state:"nosave"`
	// +checklocks:mu
	mode uint16
	// +checklocks:mu
	uid uint32
	// +checklocks:mu
	gid uint32
	// +checklocks:mu
	rdevMajor uint32
	// +checklocks:mu
	rdevMinor uint32
	// +checklocks:mu
	blocks uint64 // in 512-byte sectors
	// +checklocks:mu
	nlink uint16
	// +checklocks:mu
	atime time.Time `state:".(savedTime)"`
	// +checklocks:mu
	mtime time.Time `state:".(savedTime)"`
	// +checklocks:mu
	ctime time.Time `state:".(savedTime)"`
	// +checklocks:mu
	dirtyMeta bool
	// +checklocks:mu
	dirtyAtime bool
	// +checklocks:mu
	metaSeq uint64
	// +checklocks:mu
	hasSecCap bool
	// +checklocks:mu
	unlinked bool

	// mapsMu protects mappings.
	mapsMu sync.Mutex `state:"nosave"`
	// +checklocks:mapsMu
	mappings memmap.MappingSet

	// dataMu protects size, diskSize, dirtyBytes, cache, and dirty page tracking
	// for memmap.Mappable. Never nested with mu.
	dataMu sync.RWMutex `state:"nosave"`
	// +checklocks:dataMu
	size uint64
	// +checklocks:dataMu
	diskSize uint64
	// +checklocks:dataMu
	dirtyBytes uint64 // bytes of dirty cached pages pending writeback
	// +checklocks:dataMu
	cache fsutil.FileRangeSet
	// +checklocks:dataMu
	dirty fsutil.DirtySet

	locks    vfs.FileLocks
	watches  vfs.Watches
	landlock vfs.LandlockFileSlot
}

// +checklocks:fs.mu
func (fs *filesystem) getOrLoadInodeLocked(ino uint32) (*inode, error) {
	for {
		if existing, ok := fs.inodes[ino]; ok {
			if existing.TryIncRef() {
				return existing, nil
			}
			// existing's refcount just reached 0; mark it dying and wait for its
			// destructor to finish flushing/freeing before reloading from disk.
			delete(fs.inodes, ino)
			fs.dying[ino] = struct{}{}
			fs.teardownCond.Wait()
			continue
		}
		if _, dying := fs.dying[ino]; dying {
			fs.teardownCond.Wait()
			continue
		}
		break
	}
	di, err := fs.image.ReadInode(ino)
	if err != nil {
		return nil, err
	}
	i := fs.registerInodeLocked(di)
	// Existing on-disk inode might carry security.capability xattr.
	i.mu.Lock()
	i.hasSecCap = true
	i.mu.Unlock()
	return i, nil
}

// +checklocks:fs.mu
func (fs *filesystem) registerInodeLocked(di *ext4.DiskInode) *inode {
	ft := di.FileType()
	var rdevMaj, rdevMin uint32
	if ft == linux.S_IFCHR || ft == linux.S_IFBLK {
		rdevMaj, rdevMin = ext4.DecodeDev(di)
	}
	var fifo *pipe.VFSPipe
	if ft == linux.S_IFIFO {
		fifo = pipe.NewVFSPipe(true /* isNamed */, pipe.DefaultPipeSize)
	}
	i := &inode{
		fs:        fs,
		ino:       di.Ino,
		ftype:     ft,
		fifo:      fifo,
		mode:      di.Mode,
		uid:       di.UID,
		gid:       di.GID,
		rdevMajor: rdevMaj,
		rdevMinor: rdevMin,
		size:      di.Size,
		diskSize:  di.Size,
		blocks:    di.Sectors(fs.image.BlockSize()),
		nlink:     di.LinksCount,
		atime:     di.Atime,
		mtime:     di.Mtime,
		ctime:     di.Ctime,
	}
	i.InitRefs()
	fs.inodes[di.Ino] = i
	return i
}

// refreshNonDataFromDisk refreshes non-size metadata from disk without
// clobbering unflushed regular-file size or dirty buffered timestamps.
func (i *inode) refreshNonDataFromDisk() {
	di, err := i.fs.image.ReadInode(i.ino)
	if err != nil {
		return
	}
	i.applyDiskMeta(di)
}

// applyDiskMeta applies authoritative on-disk inode metadata to i without
// clobbering unflushed regular-file size or dirty buffered timestamps.
func (i *inode) applyDiskMeta(di *ext4.DiskInode) {
	if !i.isRegular() {
		i.dataMu.Lock()
		i.size = di.Size
		i.diskSize = di.Size
		i.dataMu.Unlock()
	}
	i.mu.Lock()
	i.mode = di.Mode
	i.uid = di.UID
	i.gid = di.GID
	if i.ftype == linux.S_IFCHR || i.ftype == linux.S_IFBLK {
		i.rdevMajor, i.rdevMinor = ext4.DecodeDev(di)
	}
	i.blocks = di.Sectors(i.fs.image.BlockSize())
	i.nlink = di.LinksCount
	if !i.dirtyMeta {
		i.atime = di.Atime
		i.mtime = di.Mtime
		i.ctime = di.Ctime
	} else if di.Ctime.After(i.ctime) {
		i.ctime = di.Ctime
	}
	i.mu.Unlock()
}

type inodeDestroyer struct {
	ctx context.Context
	ino *inode
}

func (d inodeDestroyer) destroy() {
	i := d.ino
	i.fs.mu.Lock()
	if cur, ok := i.fs.inodes[i.ino]; ok && cur == i {
		delete(i.fs.inodes, i.ino)
	}
	i.fs.dying[i.ino] = struct{}{}
	i.fs.mu.Unlock()

	i.mu.Lock()
	unlinked := i.unlinked
	i.mu.Unlock()

	frozen := i.fs.savedFrozen.Load()
	if !unlinked && i.fs.image != nil && !frozen {
		_ = i.syncDirtyPages(d.ctx)
	}
	i.dataMu.Lock()
	freed := i.cache.DropAll(i.fs.mf)
	if freed > 0 {
		i.fs.cachedPages.Add(-freed)
	}
	i.dirty.RemoveAllAndAccount()
	i.dirtyBytes = 0
	i.dataMu.Unlock()

	if unlinked && i.fs.image != nil && !frozen {
		_ = i.fs.image.FreeInode(i.ino)
	}

	i.fs.mu.Lock()
	delete(i.fs.dying, i.ino)
	i.fs.teardownCond.Broadcast()
	i.fs.mu.Unlock()
}

// DecRef drops a reference on i, freeing cached pages and (if unlinked) the
// on-disk inode when the last reference is released.
func (i *inode) DecRef(ctx context.Context) {
	destroyer := inodeDestroyer{ctx: ctx, ino: i}
	i.inodeRefs.DecRef(destroyer.destroy)
}

func (i *inode) fileType() uint16 { return i.ftype }
func (i *inode) isDir() bool      { return i.ftype == linux.S_IFDIR }
func (i *inode) isRegular() bool  { return i.ftype == linux.S_IFREG }
func (i *inode) isSymlink() bool  { return i.ftype == linux.S_IFLNK }

func (i *inode) touchAtime(mnt *vfs.Mount) {
	if i.fs.readOnly || mnt == nil || mnt.Options().Flags.NoATime || mnt.ReadOnly() {
		return
	}
	now := i.fs.now()
	i.mu.Lock()
	i.atime = now
	i.dirtyMeta = true
	i.dirtyAtime = true
	i.metaSeq++
	i.mu.Unlock()
}

type clearPrivsUpdater struct {
	now time.Time
}

func (u clearPrivsUpdater) apply(di *ext4.DiskInode) error {
	di.Mode = uint16(vfs.ClearSUIDAndSGID(uint32(di.Mode)))
	di.Ctime = u.now
	return nil
}

func (i *inode) killPriv(now time.Time) {
	i.mu.Lock()
	oldMode := i.mode
	newMode := uint16(vfs.ClearSUIDAndSGID(uint32(oldMode)))
	modeChanged := newMode != oldMode
	if modeChanged {
		i.mode = newMode
		i.ctime = now
		i.dirtyMeta = true
		i.metaSeq++
	}
	checkSecCap := i.hasSecCap
	i.hasSecCap = false
	i.mu.Unlock()

	if modeChanged {
		updater := clearPrivsUpdater{now: now}
		_, _ = i.fs.image.UpdateInode(i.ino, updater.apply)
	}
	if checkSecCap {
		_ = i.fs.image.RemoveXattr(i.ino, linux.XATTR_SECURITY_CAPABILITY, now)
	}
}

func (i *inode) checkPermissions(creds *auth.Credentials, ats vfs.AccessTypes) error {
	i.mu.Lock()
	mode := linux.FileMode(i.mode)
	uid := auth.KUID(i.uid)
	gid := auth.KGID(i.gid)
	i.mu.Unlock()
	return vfs.GenericCheckPermissions(creds, ats, mode, nil, uid, gid)
}

func (i *inode) listXattr(creds *auth.Credentials, size uint64) ([]string, error) {
	all, err := i.fs.image.ListXattr(i.ino)
	if err != nil {
		return nil, err
	}
	haveCap := creds.HasRootCapability(linux.CAP_SYS_ADMIN)
	names := make([]string, 0, len(all))
	listSize := 0
	for _, n := range all {
		if !haveCap && strings.HasPrefix(n, linux.XATTR_TRUSTED_PREFIX) {
			continue
		}
		names = append(names, n)
		listSize += len(n) + 1
	}
	if size != 0 && uint64(listSize) > size {
		return nil, linuxerr.ERANGE
	}
	return names, nil
}

func (i *inode) getXattr(creds *auth.Credentials, opts *vfs.GetXattrOptions) (string, error) {
	i.mu.Lock()
	mode := linux.FileMode(i.mode)
	kuid := auth.KUID(i.uid)
	kgid := auth.KGID(i.gid)
	i.mu.Unlock()

	if vfs.XattrReadNeedsFilePermission(opts.Name) {
		if err := vfs.GenericCheckPermissions(creds, vfs.MayRead, mode, nil, kuid, kgid); err != nil {
			return "", err
		}
	}
	if err := vfs.CheckXattrPermissions(creds, vfs.MayRead, mode, kuid, opts.Name); err != nil {
		return "", err
	}
	val, err := i.fs.image.GetXattr(i.ino, opts.Name)
	if err != nil {
		return "", err
	}
	if opts.Size != 0 && uint64(len(val)) > opts.Size {
		return "", linuxerr.ERANGE
	}
	if opts.Name == linux.XATTR_SECURITY_CAPABILITY && !opts.RawCapability {
		return auth.FixupVfsCapDataOnGet(creds, val)
	}
	return val, nil
}

func (i *inode) setXattr(ctx context.Context, d *dentry, creds *auth.Credentials, opts *vfs.SetXattrOptions) error {
	if i.fs.readOnly {
		return linuxerr.EROFS
	}
	i.mu.Lock()
	mode := linux.FileMode(i.mode)
	kuid := auth.KUID(i.uid)
	kgid := auth.KGID(i.gid)
	i.mu.Unlock()

	if err := vfs.GenericCheckPermissions(creds, vfs.MayWrite, mode, nil, kuid, kgid); err != nil {
		return err
	}
	if err := vfs.CheckXattrPermissions(creds, vfs.MayWrite, mode, kuid, opts.Name); err != nil {
		return err
	}
	val := opts.Value
	if opts.Name == linux.XATTR_SECURITY_CAPABILITY {
		var err error
		val, err = auth.FixupVfsCapDataOnSet(creds, val, kuid, kgid)
		if err != nil {
			return err
		}
	}
	now := i.fs.now()
	if err := i.fs.image.SetXattr(i.ino, opts.Name, val, opts.Flags, now); err != nil {
		return err
	}
	i.mu.Lock()
	if opts.Name == linux.XATTR_SECURITY_CAPABILITY {
		i.hasSecCap = true
	}
	i.ctime = now
	i.mu.Unlock()
	i.refreshNonDataFromDisk()
	d.InotifyWithParent(ctx, linux.IN_ATTRIB, 0, vfs.InodeEvent)
	return nil
}

func (i *inode) removeXattr(ctx context.Context, d *dentry, creds *auth.Credentials, name string) error {
	if i.fs.readOnly {
		return linuxerr.EROFS
	}
	i.mu.Lock()
	mode := linux.FileMode(i.mode)
	kuid := auth.KUID(i.uid)
	kgid := auth.KGID(i.gid)
	i.mu.Unlock()

	if err := vfs.GenericCheckPermissions(creds, vfs.MayWrite, mode, nil, kuid, kgid); err != nil {
		return err
	}
	if err := vfs.CheckXattrPermissions(creds, vfs.MayWrite, mode, kuid, name); err != nil {
		return err
	}
	if name == linux.XATTR_SECURITY_CAPABILITY && !creds.HasCapabilityOnFile(linux.CAP_SETFCAP, kuid, kgid) {
		return linuxerr.EPERM
	}
	now := i.fs.now()
	if err := i.fs.image.RemoveXattr(i.ino, name, now); err != nil {
		return err
	}
	i.mu.Lock()
	if name == linux.XATTR_SECURITY_CAPABILITY {
		i.hasSecCap = false
	}
	i.ctime = now
	i.mu.Unlock()
	i.refreshNonDataFromDisk()
	d.InotifyWithParent(ctx, linux.IN_ATTRIB, 0, vfs.InodeEvent)
	return nil
}

func (i *inode) statTo(stat *linux.Statx) {
	i.dataMu.RLock()
	size := i.size
	dirtyBytes := i.dirtyBytes
	i.dataMu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	stat.Mask = linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_NLINK |
		linux.STATX_UID | linux.STATX_GID | linux.STATX_INO | linux.STATX_SIZE |
		linux.STATX_BLOCKS | linux.STATX_ATIME | linux.STATX_CTIME | linux.STATX_MTIME
	stat.Blksize = i.fs.image.BlockSize()
	stat.Nlink = uint32(i.nlink)
	stat.UID = i.uid
	stat.GID = i.gid
	stat.Mode = i.mode
	stat.Ino = uint64(i.ino)
	stat.Size = size
	blocks := i.blocks
	if dirtySectors := (dirtyBytes + 511) / 512; dirtySectors > blocks {
		blocks = dirtySectors
	}
	stat.Blocks = blocks
	stat.Atime = linux.StatxTimestamp{Sec: i.atime.Unix(), Nsec: uint32(i.atime.Nanosecond())}
	stat.Mtime = linux.StatxTimestamp{Sec: i.mtime.Unix(), Nsec: uint32(i.mtime.Nanosecond())}
	stat.Ctime = linux.StatxTimestamp{Sec: i.ctime.Unix(), Nsec: uint32(i.ctime.Nanosecond())}
	stat.DevMajor = linux.UNNAMED_MAJOR
	stat.DevMinor = i.fs.devMinor
	stat.RdevMajor = i.rdevMajor
	stat.RdevMinor = i.rdevMinor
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

	updater := setStatUpdater{
		stat:       stat,
		clearPrivs: opts.ClearPrivs,
		now:        now,
	}
	di, err := i.fs.image.UpdateInode(i.ino, updater.apply)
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

type setStatUpdater struct {
	stat       linux.Statx
	clearPrivs bool
	now        time.Time
}

func (u setStatUpdater) apply(di *ext4.DiskInode) error {
	clearSID := u.clearPrivs
	if u.stat.Mask&linux.STATX_MODE != 0 {
		di.Mode = (di.Mode & linux.S_IFMT) | (u.stat.Mode &^ linux.S_IFMT)
		if clearSID {
			di.Mode = uint16(vfs.ClearSUIDAndSGID(uint32(di.Mode)))
			clearSID = false
		}
	}
	if u.stat.Mask&linux.STATX_UID != 0 {
		di.UID = u.stat.UID
	}
	if u.stat.Mask&linux.STATX_GID != 0 {
		di.GID = u.stat.GID
	}
	if clearSID {
		di.Mode = uint16(vfs.ClearSUIDAndSGID(uint32(di.Mode)))
	}
	if u.stat.Mask&linux.STATX_ATIME != 0 {
		if u.stat.Atime.Nsec == linux.UTIME_NOW {
			di.Atime = u.now
		} else if u.stat.Atime.Nsec != linux.UTIME_OMIT {
			di.Atime = time.Unix(u.stat.Atime.Sec, int64(u.stat.Atime.Nsec))
		}
	}
	if u.stat.Mask&linux.STATX_MTIME != 0 {
		if u.stat.Mtime.Nsec == linux.UTIME_NOW {
			di.Mtime = u.now
		} else if u.stat.Mtime.Nsec != linux.UTIME_OMIT {
			di.Mtime = time.Unix(u.stat.Mtime.Sec, int64(u.stat.Mtime.Nsec))
		}
	}
	di.Ctime = u.now
	return nil
}
