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
	"errors"
	"io"
	"os"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/time/rate"
	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	gerrors "gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/ext4"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

var vfsErrLogLimiter = rate.NewLimiter(rate.Every(time.Minute), 1)

// translateError converts any error returned by pkg/ext4 or host I/O into a
// canonical *gerrors.Error (linuxerr.*) so kernel.ExtractErrno never panics
// and linuxerr.Equals works reliably at the VFS boundary.
func translateError(err error) error {
	if err == nil {
		return nil
	}
	var ge *gerrors.Error
	if errors.As(err, &ge) {
		return ge
	}
	var uerrno unix.Errno
	if errors.As(err, &uerrno) {
		return linuxerr.ErrorFromUnix(uerrno)
	}
	var serno syscall.Errno
	if errors.As(err, &serno) {
		return linuxerr.ErrorFromUnix(unix.Errno(serno))
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return linuxerr.EIO
	}
	if vfsErrLogLimiter.Allow() {
		log.Warningf("ext4 VFS boundary translated non-linuxerr error to EIO: %v", err)
	}
	return linuxerr.EIO
}

// Name is the filesystem type name registered with VFS.
const Name = "ext4"

const (
	moptImageFD         = "ifd"
	moptRO              = "ro"
	moptCommit          = "commit"
	moptSync            = "sync"
	moptPageCachePgs    = "page_cache_pages"
	moptDentryCacheSize = "dentry_cache_size"

	defaultMaxCachedPages    = 16384 // 64 MiB at 4 KiB page size
	defaultMaxCachedDentries = 4096
)

// FilesystemOpts may be passed by value as vfs.GetFilesystemOptions.InternalData
// to FilesystemType.GetFilesystem.
//
// +stateify savable
type FilesystemOpts struct {
	// UniqueID uniquely identifies this ext4 mount across checkpoint save and
	// restore so CompleteRestore can retrieve the reopened image FD from
	// vfs.RestoreFilesystemFDMapFromContext.
	UniqueID checkpoint.ResourceID
}

// FilesystemType implements vfs.FilesystemType.
//
// +stateify savable
type FilesystemType struct{}

// Name implements vfs.FilesystemType.Name.
func (FilesystemType) Name() string { return Name }

// Release implements vfs.FilesystemType.Release.
func (FilesystemType) Release(ctx context.Context) {}

type mountCleanup struct {
	ctx      context.Context
	ifd      int
	fdOwned  bool
	image    *ext4.Image
	vfsfs    *vfs.Filesystem
	released bool
}

func (c *mountCleanup) clean() {
	if c.released {
		return
	}
	if c.vfsfs != nil {
		c.vfsfs.DecRef(c.ctx)
		return
	}
	if c.image != nil {
		_ = c.image.Close()
		return
	}
	if c.fdOwned {
		_ = unix.Close(c.ifd)
	}
}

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

	mc := mountCleanup{ctx: ctx, ifd: ifd, fdOwned: true}
	defer mc.clean()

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
		if d, ok := opts.InternalData.(FilesystemOpts); ok {
			iopts = d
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
	mc.fdOwned = false // os.File now owns ifd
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
		return nil, nil, translateError(err)
	}
	mc.image = image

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
	mc.vfsfs = &fs.vfsfs
	mc.image = nil

	fs.mu.Lock()
	rootInode, err := fs.getOrLoadInodeLocked(ext4abi.RootIno)
	if err != nil {
		fs.mu.Unlock()
		return nil, nil, err
	}
	root := fs.newDentry(rootInode)
	// Hold one reference for fs itself and return one to the caller.
	root.IncRef()
	fs.root = root
	fs.mu.Unlock()

	mc.released = true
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
	dirtyBytes        atomicbitops.Int64 `state:"nosave"`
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

	// Bounded intrusive LRU of cached non-root dentries (Front=MRU, Back=LRU).
	// +checklocks:mu
	lru dentryList `state:"nosave"`
	// +checklocks:mu
	lruCount uint64 `state:"nosave"`

	// savedFrozen is set in PrepareSave and cleared in BeforeResume so a
	// non-resume checkpoint teardown does not free open-unlinked inodes on disk
	// before restore reopens the image.
	savedFrozen atomicbitops.Bool `state:"nosave"`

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
		if fs.image != nil && !fs.savedFrozen.Load() {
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
		NameLength:      ext4abi.MaxNameLen,
		FragmentSize:    bs,
	}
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
	return translateError(fd.filesystem().image.Commit())
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *fileDescription) Release(ctx context.Context) {}
