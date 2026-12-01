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

// Package ext4 implements a VFS2 ext4 filesystem driver design spike for gVisor.
//
// Lock order:
//
//	filesystem.mu
//	  inode.mu
//	    regularFileFD.offMu
//	      inode.mapsMu
//	        inode.dataMu
//	    filesystem.ancestryMu
package ext4

import (
	"fmt"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/cleanup"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/ext4"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/sentry/fsutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// Name is the filesystem type name registered with VFS.
const Name = "ext4"

const (
	moptImageFD      = "ifd"
	moptRO           = "ro"
	moptCommit       = "commit"
	moptSync         = "sync"
	moptPageCachePgs = "page_cache_pages"

	defaultMaxCachedPages = 8192 // 32 MiB at 4 KiB page size
)

// FilesystemType implements vfs.FilesystemType.
//
// +stateify savable
type FilesystemType struct{}

// Name implements vfs.FilesystemType.Name.
func (FilesystemType) Name() string { return Name }

// Release implements vfs.FilesystemType.Release.
func (FilesystemType) Release(ctx context.Context) {}

// GetFilesystem implements vfs.FilesystemType.GetFilesystem.
func (fstype FilesystemType) GetFilesystem(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, source string, opts vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	mopts := vfs.GenericParseMountOptions(opts.Data)

	ifdStr, ok := mopts[moptImageFD]
	if !ok {
		ctx.Warningf("ext4.GetFilesystem: missing %s=<fd> mount option", moptImageFD)
		return nil, nil, linuxerr.EINVAL
	}
	delete(mopts, moptImageFD)
	ifd, err := strconv.Atoi(ifdStr)
	if err != nil || ifd < 0 {
		ctx.Warningf("ext4.GetFilesystem: invalid %s=%q", moptImageFD, ifdStr)
		return nil, nil, linuxerr.EINVAL
	}

	readOnly := false
	if _, ok := mopts[moptRO]; ok {
		readOnly = true
		delete(mopts, moptRO)
	}
	commitMode := ext4.CommitModePerOp
	if v, ok := mopts[moptCommit]; ok {
		delete(mopts, moptCommit)
		switch v {
		case "perop":
			commitMode = ext4.CommitModePerOp
		case "batched":
			commitMode = ext4.CommitModeBatched
		default:
			ctx.Warningf("ext4.GetFilesystem: invalid %s=%q", moptCommit, v)
			return nil, nil, linuxerr.EINVAL
		}
	}
	syncMode := ext4.SyncModeNoFsync
	if v, ok := mopts[moptSync]; ok {
		delete(mopts, moptSync)
		switch v {
		case "nofsync":
			syncMode = ext4.SyncModeNoFsync
		case "fsync":
			syncMode = ext4.SyncModeFsync
		default:
			ctx.Warningf("ext4.GetFilesystem: invalid %s=%q", moptSync, v)
			return nil, nil, linuxerr.EINVAL
		}
	}

	maxCachedPages := uint64(defaultMaxCachedPages)
	if v, ok := mopts[moptPageCachePgs]; ok {
		delete(mopts, moptPageCachePgs)
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil || n == 0 {
			ctx.Warningf("ext4.GetFilesystem: invalid %s=%q", moptPageCachePgs, v)
			return nil, nil, linuxerr.EINVAL
		}
		maxCachedPages = n
	}

	var cu cleanup.Cleanup
	defer cu.Clean()

	f := os.NewFile(uintptr(ifd), "ext4 image")
	dev, err := ext4.NewFileDevice(f)
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	var commitInterval time.Duration
	if commitMode == ext4.CommitModeBatched {
		commitInterval = 100 * time.Millisecond
	}
	image, err := ext4.OpenWithOptions(dev, ext4.OpenOptions{
		ReadOnly:       readOnly,
		CommitMode:     commitMode,
		SyncMode:       syncMode,
		CommitInterval: commitInterval,
	})
	if err != nil {
		dev.Close()
		return nil, nil, err
	}
	cu.Add(func() { _ = image.Close() })

	devMinor, err := vfsObj.GetAnonBlockDevMinor()
	if err != nil {
		return nil, nil, err
	}

	fs := &filesystem{
		mf:             pgalloc.MemoryFileFromContext(ctx),
		clock:          ktime.RealtimeClockFromContext(ctx),
		devMinor:       devMinor,
		mopts:          opts.Data,
		readOnly:       readOnly,
		commitMode:     commitMode,
		maxCachedPages: maxCachedPages,
		image:          image,
		inodes:         make(map[uint32]*inode),
	}
	fs.vfsfs.Init(vfsObj, &fstype, fs)
	cu.Add(func() { fs.vfsfs.DecRef(ctx) })

	rootInode, err := fs.getOrLoadInodeLocked(ext4.RootIno)
	if err != nil {
		return nil, nil, err
	}
	root := fs.newDentry(rootInode)
	// Hold one reference for fs itself and return one to the caller.
	root.IncRef()
	fs.root = root

	cu.Release()
	return &fs.vfsfs, &root.vfsd, nil
}

// filesystem implements vfs.FilesystemImpl.
type filesystem struct {
	vfsfs vfs.Filesystem

	mf             *pgalloc.MemoryFile
	clock          ktime.Clock
	devMinor       uint32
	mopts          string
	readOnly       bool
	commitMode     ext4.CommitMode
	maxCachedPages uint64
	cachedPages    atomicbitops.Uint64
	image          *ext4.Image

	// mu serializes dentry tree and inode table mutations.
	mu sync.Mutex

	// ancestryMu is required by genericfstree.
	ancestryMu sync.RWMutex

	// inodes maps ext4 inode numbers to live in-memory inodes.
	// Protected by mu.
	inodes map[uint32]*inode

	// root is the root dentry.
	root *dentry
}

func (fs *filesystem) now() time.Time {
	if fs.clock != nil {
		return time.Unix(0, fs.clock.Now().Nanoseconds())
	}
	return time.Now()
}

// Release implements vfs.FilesystemImpl.Release.
func (fs *filesystem) Release(ctx context.Context) {
	// Flush any dirty mapped pages across all live inodes before tearing down.
	fs.mu.Lock()
	liveInodes := make([]*inode, 0, len(fs.inodes))
	for _, ino := range fs.inodes {
		ino.IncRef()
		liveInodes = append(liveInodes, ino)
	}
	fs.mu.Unlock()

	for _, ino := range liveInodes {
		_ = ino.syncDirtyPages(ctx)
		ino.DecRef(ctx)
	}

	// Tear down all cached dentries bottom-up.
	if fs.root != nil {
		fs.mu.Lock()
		var toDecRef []*dentry
		fs.detachSubtreeLocked(fs.root, &toDecRef)
		fs.mu.Unlock()
		for _, d := range toDecRef {
			d.DecRef(ctx)
		}
		fs.root.DecRef(ctx)
		fs.root = nil
	}

	_ = fs.image.Close()
	fs.vfsfs.VirtualFilesystem().PutAnonBlockDevMinor(fs.devMinor)
}

func (fs *filesystem) detachSubtreeLocked(d *dentry, toDecRef *[]*dentry) {
	for name, child := range d.childMap {
		fs.detachSubtreeLocked(child, toDecRef)
		delete(d.childMap, name)
		*toDecRef = append(*toDecRef, child)
	}
}

func (fs *filesystem) statFS() linux.Statfs {
	sb := fs.image.SuperBlock()
	bs := int64(sb.BlockSize)
	avail := sb.FreeBlocksCount
	if avail > sb.ReservedBlocks {
		avail -= sb.ReservedBlocks
	} else {
		avail = 0
	}
	return linux.Statfs{
		Type:            linux.EXT_SUPER_MAGIC,
		BlockSize:       bs,
		Blocks:          sb.BlocksCount,
		BlocksFree:      sb.FreeBlocksCount,
		BlocksAvailable: avail,
		Files:           uint64(sb.InodesCount),
		FilesFree:       uint64(sb.FreeInodesCount),
		NameLength:      ext4.MaxNameLen,
		FragmentSize:    bs,
	}
}

// inode represents an in-memory ext4 inode.
type inode struct {
	inodeRefs

	fs  *filesystem
	ino uint32

	// writeMu serializes writes (including O_APPEND offset reads + size updates)
	// and is ordered above mm.activeMu (never acquired by Translate).
	writeMu sync.Mutex

	// mu protects cached metadata fields, diskSize, dirtyMeta, dirtyBytes,
	// hasSecCap, and unlinked.
	mu         sync.Mutex
	mode       uint16
	uid        uint32
	gid        uint32
	rdevMajor  uint32
	rdevMinor  uint32
	size       uint64
	diskSize   uint64
	blocks     uint64 // in 512-byte sectors
	dirtyBytes uint64 // bytes of dirty cached pages pending writeback
	nlink      uint16
	atime      time.Time
	mtime      time.Time
	ctime      time.Time
	dirtyMeta  bool
	hasSecCap  bool
	unlinked   bool

	// mapsMu protects mappings.
	mapsMu   sync.Mutex
	mappings memmap.MappingSet

	// dataMu protects cache and dirty page tracking for memmap.Mappable.
	dataMu sync.RWMutex
	cache  fsutil.FileRangeSet
	dirty  fsutil.DirtySet

	locks    vfs.FileLocks
	watches  vfs.Watches
	landlock vfs.LandlockFileSlot
}

func (fs *filesystem) getOrLoadInodeLocked(ino uint32) (*inode, error) {
	if existing, ok := fs.inodes[ino]; ok {
		existing.IncRef()
		return existing, nil
	}
	di, err := fs.image.ReadInode(ino)
	if err != nil {
		return nil, err
	}
	i := fs.registerInodeLocked(di)
	// Existing on-disk inode might carry security.capability xattr.
	i.hasSecCap = true
	return i, nil
}

func (fs *filesystem) registerInodeLocked(di *ext4.DiskInode) *inode {
	var rdevMaj, rdevMin uint32
	if ft := di.FileType(); ft == linux.S_IFCHR || ft == linux.S_IFBLK {
		rdevMaj, rdevMin = ext4.DecodeDev(di)
	}
	i := &inode{
		fs:        fs,
		ino:       di.Ino,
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

func (i *inode) refreshFromDiskLocked(di *ext4.DiskInode) {
	i.mode = di.Mode
	i.uid = di.UID
	i.gid = di.GID
	if ft := di.FileType(); ft == linux.S_IFCHR || ft == linux.S_IFBLK {
		i.rdevMajor, i.rdevMinor = ext4.DecodeDev(di)
	}
	i.size = di.Size
	i.diskSize = di.Size
	i.blocks = di.Sectors(i.fs.image.BlockSize())
	i.nlink = di.LinksCount
	i.atime = di.Atime
	i.mtime = di.Mtime
	i.ctime = di.Ctime
}

// DecRef drops a reference on i, freeing cached pages and (if unlinked) the
// on-disk inode when the last reference is released.
func (i *inode) DecRef(ctx context.Context) {
	i.inodeRefs.DecRef(func() {
		if !i.unlinked {
			_ = i.syncDirtyPages(ctx)
		}
		i.dataMu.Lock()
		if i.fs.mf != nil {
			freed := i.cache.DropAll(i.fs.mf)
			if freed > 0 {
				i.fs.cachedPages.Add(-freed)
			}
		}
		i.dirty.RemoveAllAndAccount()
		i.dataMu.Unlock()

		i.fs.mu.Lock()
		if cur, ok := i.fs.inodes[i.ino]; ok && cur == i {
			delete(i.fs.inodes, i.ino)
		}
		i.fs.mu.Unlock()

		if i.unlinked {
			_ = i.fs.image.FreeInode(i.ino)
		}
	})
}

func (i *inode) fileType() uint16 {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.mode & linux.S_IFMT
}

func (i *inode) isDir() bool     { return i.fileType() == linux.S_IFDIR }
func (i *inode) isRegular() bool { return i.fileType() == linux.S_IFREG }
func (i *inode) isSymlink() bool { return i.fileType() == linux.S_IFLNK }

func (i *inode) touchAtime(mnt *vfs.Mount) {
	if i.fs.readOnly || mnt == nil || mnt.Options().Flags.NoATime || mnt.ReadOnly() {
		return
	}
	now := i.fs.now()
	i.mu.Lock()
	i.atime = now
	i.dirtyMeta = true
	i.mu.Unlock()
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
	}
	checkSecCap := i.hasSecCap
	i.hasSecCap = false
	i.mu.Unlock()

	if modeChanged {
		if di, err := i.fs.image.ReadInode(i.ino); err == nil {
			di.Mode = newMode
			di.Ctime = now
			_ = i.fs.image.WriteInode(di)
		}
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

func (i *inode) statTo(stat *linux.Statx) {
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
	stat.Size = i.size
	blocks := i.blocks
	if dirtySectors := (i.dirtyBytes + 511) / 512; dirtySectors > blocks {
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

// dentry implements vfs.DentryImpl.
type dentry struct {
	vfsd vfs.Dentry

	refs atomicbitops.Int64

	parent atomic.Pointer[dentry]
	name   string

	inode *inode

	// childMap caches looked-up/created children. Protected by fs.mu.
	childMap map[string]*dentry
}

// newDentry creates a dentry taking ownership of the caller's reference on ino.
func (fs *filesystem) newDentry(ino *inode) *dentry {
	d := &dentry{
		inode: ino,
	}
	d.refs.Store(1)
	d.vfsd.Init(d)
	refs.Register(d)
	return d
}

// IncRef implements vfs.DentryImpl.IncRef.
func (d *dentry) IncRef() {
	r := d.refs.Add(1)
	if r <= 0 {
		panic("ext4.dentry.IncRef() on destroyed dentry")
	}
}

// TryIncRef implements vfs.DentryImpl.TryIncRef.
func (d *dentry) TryIncRef() bool {
	for {
		r := d.refs.Load()
		if r <= 0 {
			return false
		}
		if d.refs.CompareAndSwap(r, r+1) {
			return true
		}
	}
}

// DecRef implements vfs.DentryImpl.DecRef.
func (d *dentry) DecRef(ctx context.Context) {
	r := d.refs.Add(-1)
	if r < 0 {
		panic("ext4.dentry.DecRef() called without holding a reference")
	}
	if r == 0 {
		refs.Unregister(d)
		d.inode.DecRef(ctx)
		if parent := d.parent.Load(); parent != nil {
			parent.DecRef(ctx)
		}
	}
}

// RefType implements refs.CheckedObject.RefType.
func (d *dentry) RefType() string { return "ext4.dentry" }

// LeakMessage implements refs.CheckedObject.LeakMessage.
func (d *dentry) LeakMessage() string {
	return fmt.Sprintf("[ext4.dentry %p name=%q ino=%d] refs=%d", d, d.name, d.inode.ino, d.refs.Load())
}

// LogRefs implements refs.CheckedObject.LogRefs.
func (d *dentry) LogRefs() bool { return false }

// InotifyWithParent implements vfs.DentryImpl.InotifyWithParent.
func (d *dentry) InotifyWithParent(ctx context.Context, events, cookie uint32, et vfs.EventType) {
	if d.inode.isDir() {
		events |= linux.IN_ISDIR
	}
	if parent := d.parent.Load(); parent != nil {
		parent.inode.watches.Notify(ctx, d.name, events, cookie, et, false)
	}
	d.inode.watches.Notify(ctx, "", events, cookie, et, false)
}

// Watches implements vfs.DentryImpl.Watches.
func (d *dentry) Watches() *vfs.Watches { return &d.inode.watches }

// LandlockSlot implements vfs.DentryImpl.LandlockSlot.
func (d *dentry) LandlockSlot() vfs.LandlockSlot { return &d.inode.landlock }

// OnZeroWatches implements vfs.DentryImpl.OnZeroWatches.
func (d *dentry) OnZeroWatches(ctx context.Context) {}

func (d *dentry) insertChildLocked(name string, child *dentry) {
	if d.childMap == nil {
		d.childMap = make(map[string]*dentry)
	}
	d.IncRef() // child's ref on parent
	child.parent.Store(d)
	child.name = name
	d.childMap[name] = child
}

// fileDescription is embedded by regularFileFD and directoryFD.
type fileDescription struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.LockFD
}

func (fd *fileDescription) filesystem() *filesystem {
	return fd.vfsfd.Mount().Filesystem().Impl().(*filesystem)
}

func (fd *fileDescription) dentry() *dentry {
	return fd.vfsfd.Dentry().Impl().(*dentry)
}

func (fd *fileDescription) inode() *inode {
	return fd.dentry().inode
}

// Stat implements vfs.FileDescriptionImpl.Stat.
func (fd *fileDescription) Stat(ctx context.Context, opts vfs.StatOptions) (linux.Statx, error) {
	var stat linux.Statx
	fd.inode().statTo(&stat)
	return stat, nil
}

// SetStat implements vfs.FileDescriptionImpl.SetStat.
func (fd *fileDescription) SetStat(ctx context.Context, opts vfs.SetStatOptions) error {
	mnt := fd.vfsfd.Mount()
	if err := mnt.CheckBeginWrite(); err != nil {
		return err
	}
	defer mnt.EndWrite()
	return fd.inode().setStat(ctx, auth.CredentialsFromContext(ctx), opts)
}

// StatFS implements vfs.FileDescriptionImpl.StatFS.
func (fd *fileDescription) StatFS(ctx context.Context) (linux.Statfs, error) {
	return fd.filesystem().statFS(), nil
}

// ListXattr implements vfs.FileDescriptionImpl.ListXattr.
func (fd *fileDescription) ListXattr(ctx context.Context, size uint64) ([]string, error) {
	return fd.filesystem().image.ListXattr(fd.inode().ino)
}

// GetXattr implements vfs.FileDescriptionImpl.GetXattr.
func (fd *fileDescription) GetXattr(ctx context.Context, opts vfs.GetXattrOptions) (string, error) {
	return fd.filesystem().image.GetXattr(fd.inode().ino, opts.Name)
}

// SetXattr implements vfs.FileDescriptionImpl.SetXattr.
func (fd *fileDescription) SetXattr(ctx context.Context, opts vfs.SetXattrOptions) error {
	mnt := fd.vfsfd.Mount()
	if err := mnt.CheckBeginWrite(); err != nil {
		return err
	}
	defer mnt.EndWrite()
	if err := fd.filesystem().image.SetXattr(fd.inode().ino, opts.Name, opts.Value, opts.Flags, fd.filesystem().now()); err != nil {
		return err
	}
	fd.inode().refreshMetadataFromDisk()
	return nil
}

// RemoveXattr implements vfs.FileDescriptionImpl.RemoveXattr.
func (fd *fileDescription) RemoveXattr(ctx context.Context, name string) error {
	mnt := fd.vfsfd.Mount()
	if err := mnt.CheckBeginWrite(); err != nil {
		return err
	}
	defer mnt.EndWrite()
	if err := fd.filesystem().image.RemoveXattr(fd.inode().ino, name, fd.filesystem().now()); err != nil {
		return err
	}
	fd.inode().refreshMetadataFromDisk()
	return nil
}

// Sync implements vfs.FileDescriptionImpl.Sync.
func (fd *fileDescription) Sync(ctx context.Context, opts vfs.SyncOptions) error {
	if err := fd.inode().syncDirtyPages(ctx); err != nil {
		return err
	}
	return fd.filesystem().image.Sync()
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *fileDescription) Release(ctx context.Context) {}
