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

// Package ext4 implements a VFS2 ext4 filesystem driver backed by a host image
// file descriptor and a unified MemoryFile page cache.
//
// Lock order:
//
//	filesystem.mu
//	  filesystem.ancestryMu
//	  inode.mu
//	regularFileFD.offMu
//	  inode.writeMu
//	    mm.activeMu (CopyInTo / CopyOutFrom)
//	      inode.mapsMu
//	        inode.dataMu
//
// inode.mu and inode.dataMu are never nested with each other.
// Dentry and inode DecRef calls are always performed outside filesystem.mu.
package ext4

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/cleanup"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/ext4"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/fsutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/kernel/pipe"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/socket/unix/transport"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// Name is the filesystem type name registered with VFS.
const Name = "ext4"

const (
	moptImageFD          = "ifd"
	moptRO               = "ro"
	moptCommit           = "commit"
	moptSync             = "sync"
	moptPageCachePgs     = "page_cache_pages"
	moptDentryCacheSize  = "dentry_cache_size"

	defaultMaxCachedPages    = 16384 // 64 MiB at 4 KiB page size
	defaultMaxCachedDentries = 4096
)

// FilesystemOpts may be passed as vfs.GetFilesystemOptions.InternalData to
// FilesystemType.GetFilesystem.
//
// +stateify savable
type FilesystemOpts struct {
	// UniqueID uniquely identifies this ext4 mount across checkpoint save and
	// restore so CompleteRestore can retrieve the reopened image FD from
	// vfs.RestoreFilesystemFDMapFromContext.
	UniqueID checkpoint.ResourceID
}

// UpperResourceID returns the checkpoint.ResourceID used for an ext4 overlay
// upper layer mounted at dst in containerName. The "ext4-upper:" prefix keeps
// the key distinct from the lower gofer mount's FD entry in restoreMounts.fdmap.
func UpperResourceID(containerName, dst string) checkpoint.ResourceID {
	return checkpoint.ResourceID{
		ContainerName: containerName,
		Path:          "ext4-upper:" + dst,
	}
}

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
	if !opts.InternalMount {
		return nil, nil, linuxerr.EPERM
	}
	mf := pgalloc.MemoryFileFromContext(ctx)
	if mf == nil {
		ctx.Warningf("ext4.GetFilesystem: context has no MemoryFile")
		return nil, nil, linuxerr.EINVAL
	}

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

	var cu cleanup.Cleanup
	defer cu.Clean()
	fdOwned := true
	cu.Add(func() {
		if fdOwned {
			_ = unix.Close(ifd)
		}
	})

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

	maxCachedDentries := uint64(defaultMaxCachedDentries)
	if v, ok := mopts[moptDentryCacheSize]; ok {
		delete(mopts, moptDentryCacheSize)
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil || n == 0 {
			ctx.Warningf("ext4.GetFilesystem: invalid %s=%q", moptDentryCacheSize, v)
			return nil, nil, linuxerr.EINVAL
		}
		maxCachedDentries = n
	}

	var iopts FilesystemOpts
	if opts.InternalData != nil {
		if d, ok := opts.InternalData.(*FilesystemOpts); ok {
			iopts = *d
		} else {
			ctx.Warningf("ext4.GetFilesystem: invalid InternalData type %T", opts.InternalData)
			return nil, nil, linuxerr.EINVAL
		}
	}

	if len(mopts) != 0 {
		ctx.Warningf("ext4.GetFilesystem: unknown mount options: %v", mopts)
		return nil, nil, linuxerr.EINVAL
	}

	f := os.NewFile(uintptr(ifd), "ext4 image")
	fdOwned = false // os.File now owns ifd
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
		mf:                mf,
		clock:             ktime.RealtimeClockFromContext(ctx),
		devMinor:          devMinor,
		mopts:             opts.Data,
		iopts:             iopts,
		sbUUID:            image.SuperBlock().UUID,
		readOnly:          readOnly,
		commitMode:        int(commitMode),
		syncMode:          int(syncMode),
		commitIntervalNS:  int64(commitInterval),
		maxCachedPages:    maxCachedPages,
		maxCachedDentries: maxCachedDentries,
		image:             image,
		inodes:            make(map[uint32]*inode),
		dying:             make(map[uint32]struct{}),
	}
	fs.teardownCond.L = &fs.mu
	fs.vfsfs.Init(vfsObj, &fstype, fs)
	cu.Add(func() { fs.vfsfs.DecRef(ctx) })

	fs.mu.Lock()
	rootInode, err := fs.getOrLoadInodeLocked(ext4.RootIno)
	if err != nil {
		fs.mu.Unlock()
		return nil, nil, err
	}
	root := fs.newDentry(rootInode)
	// Hold one reference for fs itself and return one to the caller.
	root.IncRef()
	fs.root = root
	fs.mu.Unlock()

	cu.Release()
	return &fs.vfsfs, &root.vfsd, nil
}

// filesystem implements vfs.FilesystemImpl.
//
// +stateify savable
type filesystem struct {
	vfsfs vfs.Filesystem

	mf                *pgalloc.MemoryFile `state:"nosave"`
	clock             ktime.Clock         `state:"nosave"`
	devMinor          uint32
	mopts             string
	iopts             FilesystemOpts
	sbUUID            [16]byte
	readOnly          bool
	commitMode        int
	syncMode          int
	commitIntervalNS  int64
	maxCachedPages    uint64
	cachedPages       atomicbitops.Uint64
	maxCachedDentries uint64
	image             *ext4.Image `state:"nosave"`

	// mu serializes dentry tree, LRU dentry cache, and inode table mutations.
	mu sync.Mutex `state:"nosave"`

	// ancestryMu is required by genericfstree.
	ancestryMu sync.RWMutex `state:"nosave"`

	// inodes maps ext4 inode numbers to live in-memory inodes.
	// +checklocks:mu
	inodes map[uint32]*inode

	// dying tracks inode numbers currently running their zero-ref teardown
	// (flushing dirty pages / freeing on-disk inode) so concurrent lookups wait
	// on teardownCond before reloading from disk.
	// +checklocks:mu
	dying        map[uint32]struct{} `state:"nosave"`
	teardownCond sync.Cond           `state:"nosave"`

	// Bounded intrusive LRU of cached non-root dentries (head=MRU, tail=LRU).
	// +checklocks:mu
	lruHead *dentry `state:"nosave"`
	// +checklocks:mu
	lruTail *dentry `state:"nosave"`
	// +checklocks:mu
	lruCount uint64 `state:"nosave"`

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
		if ino.TryIncRef() {
			liveInodes = append(liveInodes, ino)
		}
	}
	fs.mu.Unlock()

	for _, ino := range liveInodes {
		if fs.image != nil {
			_ = ino.syncDirtyPages(ctx)
		}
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

	if fs.image != nil {
		_ = fs.image.Close()
	}
	fs.vfsfs.VirtualFilesystem().PutAnonBlockDevMinor(fs.devMinor)
}

// +checklocks:fs.mu
func (fs *filesystem) detachSubtreeLocked(d *dentry, toDecRef *[]*dentry) {
	for name, child := range d.childMap {
		fs.detachSubtreeLocked(child, toDecRef)
		fs.lruRemoveLocked(child)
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
	atime time.Time `state:".(int64)"`
	// +checklocks:mu
	mtime time.Time `state:".(int64)"`
	// +checklocks:mu
	ctime time.Time `state:".(int64)"`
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

// DecRef drops a reference on i, freeing cached pages and (if unlinked) the
// on-disk inode when the last reference is released.
func (i *inode) DecRef(ctx context.Context) {
	i.inodeRefs.DecRef(func() {
		i.fs.mu.Lock()
		if cur, ok := i.fs.inodes[i.ino]; ok && cur == i {
			delete(i.fs.inodes, i.ino)
		}
		i.fs.dying[i.ino] = struct{}{}
		i.fs.mu.Unlock()

		i.mu.Lock()
		unlinked := i.unlinked
		i.mu.Unlock()

		if !unlinked && i.fs.image != nil {
			_ = i.syncDirtyPages(ctx)
		}
		i.dataMu.Lock()
		freed := i.cache.DropAll(i.fs.mf)
		if freed > 0 {
			i.fs.cachedPages.Add(-freed)
		}
		i.dirty.RemoveAllAndAccount()
		i.dirtyBytes = 0
		i.dataMu.Unlock()

		if unlinked && i.fs.image != nil {
			_ = i.fs.image.FreeInode(i.ino)
		}

		i.fs.mu.Lock()
		delete(i.fs.dying, i.ino)
		i.fs.teardownCond.Broadcast()
		i.fs.mu.Unlock()
	})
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
		_, _ = i.fs.image.UpdateInode(i.ino, func(di *ext4.DiskInode) error {
			di.Mode = uint16(vfs.ClearSUIDAndSGID(uint32(di.Mode)))
			di.Ctime = now
			return nil
		})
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

// dentry implements vfs.DentryImpl.
//
// +stateify savable
type dentry struct {
	vfsd vfs.Dentry

	refs atomicbitops.Int64

	parent atomic.Pointer[dentry] `state:".(*dentry)"`
	// name is protected by inode.fs.ancestryMu.
	name string

	inode *inode

	// childMap caches looked-up/created children. Protected by fs.mu.
	childMap map[string]*dentry

	// Intrusive LRU list links for bounded dentry cache eviction. Protected by fs.mu.
	lruPrev *dentry `state:"nosave"`
	lruNext *dentry `state:"nosave"`
	inLRU   bool    `state:"nosave"`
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
	return fmt.Sprintf("[ext4.dentry %p ino=%d] refs=%d", d, d.inode.ino, d.refs.Load())
}

// LogRefs implements refs.CheckedObject.LogRefs.
func (d *dentry) LogRefs() bool { return false }

// InotifyWithParent implements vfs.DentryImpl.InotifyWithParent.
func (d *dentry) InotifyWithParent(ctx context.Context, events, cookie uint32, et vfs.EventType) {
	if d.inode.isDir() {
		events |= linux.IN_ISDIR
	}
	d.inode.fs.ancestryMu.RLock()
	if parent := d.parent.Load(); parent != nil {
		parent.inode.watches.Notify(ctx, d.name, events, cookie, et, false)
	}
	d.inode.fs.ancestryMu.RUnlock()
	d.inode.watches.Notify(ctx, "", events, cookie, et, false)
}

// Watches implements vfs.DentryImpl.Watches.
func (d *dentry) Watches() *vfs.Watches { return &d.inode.watches }

// LandlockSlot implements vfs.DentryImpl.LandlockSlot.
func (d *dentry) LandlockSlot() vfs.LandlockSlot { return &d.inode.landlock }

// OnZeroWatches implements vfs.DentryImpl.OnZeroWatches.
func (d *dentry) OnZeroWatches(ctx context.Context) {}

// +checklocks:fs.mu
func (fs *filesystem) lruPushFrontLocked(d *dentry) {
	if d.inLRU || d == fs.root {
		return
	}
	d.lruPrev = nil
	d.lruNext = fs.lruHead
	if fs.lruHead != nil {
		fs.lruHead.lruPrev = d
	} else {
		fs.lruTail = d
	}
	fs.lruHead = d
	d.inLRU = true
	fs.lruCount++
}

// +checklocks:fs.mu
func (fs *filesystem) lruRemoveLocked(d *dentry) {
	if !d.inLRU {
		return
	}
	if d.lruPrev != nil {
		d.lruPrev.lruNext = d.lruNext
	} else {
		fs.lruHead = d.lruNext
	}
	if d.lruNext != nil {
		d.lruNext.lruPrev = d.lruPrev
	} else {
		fs.lruTail = d.lruPrev
	}
	d.lruPrev = nil
	d.lruNext = nil
	d.inLRU = false
	fs.lruCount--
}

// +checklocks:fs.mu
func (fs *filesystem) lruTouchLocked(d *dentry) {
	if !d.inLRU || fs.lruHead == d {
		return
	}
	fs.lruRemoveLocked(d)
	fs.lruPushFrontLocked(d)
}

// isEvictableLocked reports whether cached dentry d can be evicted from its
// parent's childMap without losing mounts, active inotify watches, child
// dentries, or external references.
//
// +checklocks:fs.mu
func (fs *filesystem) isEvictableLocked(d *dentry) bool {
	if d == fs.root || d.parent.Load() == nil {
		return false
	}
	if len(d.childMap) != 0 {
		return false
	}
	if d.inode.watches.Size() != 0 {
		return false
	}
	// Under fs.mu, refs == 1 proves the sole reference is the tree ref in
	// parent.childMap[d.name]: no mount point, open FD, CWD, or other external
	// holder owns a ref, and no concurrent lookup can IncRef while fs.mu is held.
	return d.refs.Load() == 1
}

// evictDentriesLocked evicts oldest clean leaf dentries until lruCount is at or
// below maxCachedDentries (or a bounded scan sees only pinned dentries).
// Evicted dentries are appended to toDrop so callers release their refs outside
// fs.mu.
//
// +checklocks:fs.mu
func (fs *filesystem) evictDentriesLocked(keep *dentry, toDrop *[]*dentry) {
	if fs.maxCachedDentries == 0 || fs.lruCount <= fs.maxCachedDentries {
		return
	}
	maxScan := (fs.lruCount - fs.maxCachedDentries) + 32
	if maxScan > fs.lruCount {
		maxScan = fs.lruCount
	}
	var scanned uint64
	for fs.lruCount > fs.maxCachedDentries && scanned < maxScan && fs.lruTail != nil {
		d := fs.lruTail
		scanned++
		if d == keep || !fs.isEvictableLocked(d) {
			// Move pinned dentry to MRU so subsequent evictions don't stall on it.
			fs.lruTouchLocked(d)
			continue
		}
		parent := d.parent.Load()
		fs.lruRemoveLocked(d)
		delete(parent.childMap, d.name)
		*toDrop = append(*toDrop, d)
	}
}

// +checklocks:fs.mu
func (fs *filesystem) insertChildLocked(parent *dentry, name string, child *dentry) {
	if parent.childMap == nil {
		parent.childMap = make(map[string]*dentry)
	}
	parent.IncRef() // child's ref on parent
	fs.ancestryMu.Lock()
	child.parent.Store(parent)
	child.name = name
	fs.ancestryMu.Unlock()
	parent.childMap[name] = child
	fs.lruPushFrontLocked(child)
}

// fileDescription is embedded by regularFileFD and directoryFD.
//
// +stateify savable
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
	return fd.inode().setStat(ctx, fd.dentry(), auth.CredentialsFromContext(ctx), opts)
}

// StatFS implements vfs.FileDescriptionImpl.StatFS.
func (fd *fileDescription) StatFS(ctx context.Context) (linux.Statfs, error) {
	return fd.filesystem().statFS(), nil
}

// ListXattr implements vfs.FileDescriptionImpl.ListXattr.
func (fd *fileDescription) ListXattr(ctx context.Context, size uint64) ([]string, error) {
	return fd.inode().listXattr(auth.CredentialsFromContext(ctx), size)
}

// GetXattr implements vfs.FileDescriptionImpl.GetXattr.
func (fd *fileDescription) GetXattr(ctx context.Context, opts vfs.GetXattrOptions) (string, error) {
	return fd.inode().getXattr(auth.CredentialsFromContext(ctx), &opts)
}

// SetXattr implements vfs.FileDescriptionImpl.SetXattr.
func (fd *fileDescription) SetXattr(ctx context.Context, opts vfs.SetXattrOptions) error {
	mnt := fd.vfsfd.Mount()
	if err := mnt.CheckBeginWrite(); err != nil {
		return err
	}
	defer mnt.EndWrite()
	return fd.inode().setXattr(ctx, fd.dentry(), auth.CredentialsFromContext(ctx), &opts)
}

// RemoveXattr implements vfs.FileDescriptionImpl.RemoveXattr.
func (fd *fileDescription) RemoveXattr(ctx context.Context, name string) error {
	mnt := fd.vfsfd.Mount()
	if err := mnt.CheckBeginWrite(); err != nil {
		return err
	}
	defer mnt.EndWrite()
	return fd.inode().removeXattr(ctx, fd.dentry(), auth.CredentialsFromContext(ctx), name)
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
