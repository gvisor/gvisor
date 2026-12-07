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

package overlay

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	fslock "gvisor.dev/gvisor/pkg/sentry/fsimpl/lock"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/kernel/pipe"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// fifo is the pipe of a FIFO on an overlay; see dentry.fifo.
//
// +stateify savable
type fifo struct {
	pipe *pipe.VFSPipe

	// locks are the advisory locks of the FIFO, shared by all its names.
	locks vfs.FileLocks

	// dentries is the number of dentries whose fifo this is, if it is in
	// filesystem.fifos. dentries is protected by filesystem.fifoMu.
	dentries int
}

func newFIFO() *fifo {
	return &fifo{
		pipe: pipe.NewVFSPipe(true /* isNamed */, pipe.DefaultPipeSize),
	}
}

// initFIFO sets the fifo of d, a new dentry for a FIFO that the overlay opens
// with its own pipe. If d is on the upper layer, or the overlay has no upper
// layer, d shares the fifo of the other names of its layer file. Otherwise,
// d has its own fifo, since a copy-up may later give its layer file's other
// names separate upper files.
//
// Preconditions: d has not been published.
func (fs *filesystem) initFIFO(d *dentry) {
	if !d.upperVD.Ok() && fs.opts.UpperRoot.Ok() {
		d.fifo = newFIFO()
		return
	}
	key := layerDevNoAndIno{
		layerDevNumber: layerDevNumber{d.devMajor.RacyLoad(), d.devMinor.RacyLoad()},
		ino:            d.ino.RacyLoad(),
	}
	fs.fifoMu.Lock()
	defer fs.fifoMu.Unlock()
	if fs.fifos == nil {
		fs.fifos = make(map[layerDevNoAndIno]*fifo)
	}
	f := fs.fifos[key]
	if f == nil {
		f = newFIFO()
		fs.fifos[key] = f
	}
	f.dentries++
	d.fifo = f
	d.fifoKey = key
	d.fifoKeyed = true
}

// releaseFIFO releases the reference that d, a dentry being destroyed, holds
// on its fifo in fs.fifos.
//
// Preconditions: d.fifoKeyed.
func (fs *filesystem) releaseFIFO(d *dentry) {
	fs.fifoMu.Lock()
	defer fs.fifoMu.Unlock()
	d.fifo.dentries--
	if d.fifo.dentries == 0 && fs.fifos[d.fifoKey] == d.fifo {
		delete(fs.fifos, d.fifoKey)
	}
}

// isSentrySpecialFile returns true if the overlay opens the FIFO or device
// file whose top layer file is layerVD with its own pipe or the device
// itself; see openSpecialFile.
func isSentrySpecialFile(layerVD vfs.VirtualDentry) bool {
	sfs, ok := layerVD.Mount().Filesystem().Impl().(vfs.SentrySpecialFileFilesystemImpl)
	return ok && sfs.IsSentrySpecialFile(layerVD.Dentry())
}

// openSpecialFile opens the FIFO or device file d, whose top layer file is
// layerVD. The file description names d, or the file that
// opts.SpecialFileVD names if d's filesystem is a layer of another overlay.
//
// If the layer filesystem reports that layerVD is a sentry pipe or device
// (see vfs.SentrySpecialFileFilesystemImpl), the overlay opens these files as
// Linux does: a FIFO has its own pipe, separate from that of its layer file,
// and a device file opens the device that VFS registers for its device
// number.
//
// Otherwise, so that the layer filesystem still makes its own permission
// checks and chooses what backs the file, openSpecialFile opens the layer
// file with opts.SpecialFileVD naming the overlay's file. Layer filesystems
// that back the file with a sentry pipe or device, such as gofer filesystems
// for synthetic FIFOs and emulated devices, then return a file description of
// the pipe or device's own type that names the overlay's file. Other file
// descriptions, such as those of host files, are wrapped; see
// newSpecialFileFD.
func (d *dentry) openSpecialFile(ctx context.Context, rp *vfs.ResolvingPath, layerVD vfs.VirtualDentry, opts *vfs.OpenOptions) (*vfs.FileDescription, error) {
	// Only regular files may be executed. Fail before a FIFO open can block.
	if opts.FileExec {
		return nil, linuxerr.EACCES
	}
	vfsObj := rp.VirtualFilesystem()
	mnt, vfsd := opts.SpecialFileMountAndDentry(rp.Mount(), &d.vfsd)
	ftype := d.mode.Load() & linux.S_IFMT
	// d.fifo is set if layerVD was a sentry FIFO when d was looked up.
	if isSentrySpecialFile(layerVD) && (ftype != linux.S_IFIFO || d.fifo != nil) {
		// As when it opens the layer file, the filesystem needs the access
		// to the layer file that the open asks for. d has the layer file's
		// mode, owner and ACL.
		if err := d.checkPermissions(d.fs.creds, vfs.AccessTypesForOpenFlags(opts)); err != nil {
			return nil, err
		}
		switch ftype {
		case linux.S_IFIFO:
			return d.fifo.pipe.Open(ctx, mnt, vfsd, opts.Flags, &d.fifo.locks)
		case linux.S_IFBLK:
			return vfsObj.OpenDeviceSpecialFile(ctx, mnt, vfsd, vfs.BlockDevice, d.rdevMajor, d.rdevMinor, opts)
		default:
			return vfsObj.OpenDeviceSpecialFile(ctx, mnt, vfsd, vfs.CharDevice, d.rdevMajor, d.rdevMinor, opts)
		}
	}
	layerOpts := *opts
	layerOpts.SpecialFileVD = vfs.MakeVirtualDentry(mnt, vfsd)
	layerFD, err := vfsObj.OpenAt(ctx, d.fs.creds, &vfs.PathOperation{
		Root:  layerVD,
		Start: layerVD,
	}, &layerOpts)
	if err != nil {
		return nil, err
	}
	if layerFD.VirtualDentry() == layerOpts.SpecialFileVD {
		return layerFD, nil
	}
	// The file description records its opener's credentials, as those of
	// sentry pipes and devices do. If d's filesystem is a layer of another
	// overlay, rp's credentials are that overlay's, but ctx's are still the
	// opener's.
	return d.newSpecialFileFD(ctx, layerOpts.SpecialFileVD, auth.CredentialsFromContext(ctx), layerFD)
}

// newSpecialFileFD returns a file description for the FIFO or device file d,
// given layerFD, an open file description of d's top layer file that names
// the layer file. The returned description's mount and dentry are vd's, so
// that it names vd rather than the layer file. newSpecialFileFD consumes the
// caller's reference on layerFD.
func (d *dentry) newSpecialFileFD(ctx context.Context, vd vfs.VirtualDentry, creds *auth.Credentials, layerFD *vfs.FileDescription) (*vfs.FileDescription, error) {
	fd := &specialFileFD{
		layerFD:    layerFD,
		layerCreds: d.fs.creds,
	}
	// Metadata operations go through vd's dentry, as they do for a path on
	// the overlay.
	opts := layerFD.Options()
	opts.UseDentryMetadata = true
	opts.SpecialFile = true
	if err := fd.vfsfd.Init(fd, layerFD.StatusFlags(), creds, vd.Mount(), vd.Dentry(), &opts); err != nil {
		layerFD.DecRef(ctx)
		return nil, err
	}
	return &fd.vfsfd, nil
}

// specialFileFD implements vfs.FileDescriptionImpl for FIFOs and device files
// on an overlay whose layer file has a file description of its own kind, such
// as a host file; see openSpecialFile. It forwards I/O, ioctls, readiness,
// and locks to the description of the layer file, and metadata operations to
// the overlay's dentry.
//
// +stateify savable
type specialFileFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl

	// mu serializes updates of layerFD's status flags.
	mu specialFileFDMutex `state:"nosave"`

	// layerFD is the description of the layer file. layerFD is immutable.
	layerFD *vfs.FileDescription

	// layerCreds are the credentials that opened layerFD. layerCreds is
	// immutable.
	layerCreds *auth.Credentials
}

// layerFlags are the status flags that specialFileFD forwards to layerFD.
// O_ASYNC is handled by fd.vfsfd, whose waiter registrations are forwarded
// to layerFD.
const layerFlags = linux.O_APPEND | linux.O_DIRECT | linux.O_NOATIME | linux.O_NONBLOCK

// syncStatusFlags updates fd.layerFD's status flags to match fd's.
func (fd *specialFileFD) syncStatusFlags(ctx context.Context) error {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	statusFlags := fd.vfsfd.StatusFlags()
	layerStatusFlags := fd.layerFD.StatusFlags()
	if (statusFlags^layerStatusFlags)&layerFlags == 0 {
		return nil
	}
	return fd.layerFD.SetStatusFlags(ctx, fd.layerCreds, (layerStatusFlags&^layerFlags)|(statusFlags&layerFlags))
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *specialFileFD) Release(ctx context.Context) {
	fd.layerFD.DecRef(ctx)
}

// OnClose implements vfs.FileDescriptionImpl.OnClose.
func (fd *specialFileFD) OnClose(ctx context.Context) error {
	return fd.layerFD.OnClose(ctx)
}

// Allocate implements vfs.FileDescriptionImpl.Allocate.
func (fd *specialFileFD) Allocate(ctx context.Context, mode, offset, length uint64) error {
	return fd.layerFD.Allocate(ctx, mode, offset, length)
}

// Readiness implements waiter.Waitable.Readiness.
func (fd *specialFileFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	return fd.layerFD.Readiness(mask)
}

// EventRegister implements waiter.Waitable.EventRegister.
func (fd *specialFileFD) EventRegister(e *waiter.Entry) error {
	return fd.layerFD.EventRegister(e)
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (fd *specialFileFD) EventUnregister(e *waiter.Entry) {
	fd.layerFD.EventUnregister(e)
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (fd *specialFileFD) Epollable() bool {
	return fd.layerFD.Epollable()
}

// PRead implements vfs.FileDescriptionImpl.PRead.
func (fd *specialFileFD) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, opts vfs.ReadOptions) (int64, error) {
	if err := fd.syncStatusFlags(ctx); err != nil {
		return 0, err
	}
	return fd.layerFD.PRead(ctx, dst, offset, opts)
}

// Read implements vfs.FileDescriptionImpl.Read.
func (fd *specialFileFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	if err := fd.syncStatusFlags(ctx); err != nil {
		return 0, err
	}
	return fd.layerFD.Read(ctx, dst, opts)
}

// PWrite implements vfs.FileDescriptionImpl.PWrite.
func (fd *specialFileFD) PWrite(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions) (int64, error) {
	if err := fd.syncStatusFlags(ctx); err != nil {
		return 0, err
	}
	return fd.layerFD.PWrite(ctx, src, offset, opts)
}

// Write implements vfs.FileDescriptionImpl.Write.
func (fd *specialFileFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	if err := fd.syncStatusFlags(ctx); err != nil {
		return 0, err
	}
	return fd.layerFD.Write(ctx, src, opts)
}

// Seek implements vfs.FileDescriptionImpl.Seek.
func (fd *specialFileFD) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	return fd.layerFD.Seek(ctx, offset, whence)
}

// Sync implements vfs.FileDescriptionImpl.Sync.
func (fd *specialFileFD) Sync(ctx context.Context, opts vfs.SyncOptions) error {
	if opts.DataOnly {
		return fd.layerFD.SyncData(ctx)
	}
	return fd.layerFD.Sync(ctx)
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap.
func (fd *specialFileFD) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	return fd.layerFD.ConfigureMMap(ctx, opts)
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl.
func (fd *specialFileFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	if err := fd.syncStatusFlags(ctx); err != nil {
		return 0, err
	}
	return fd.layerFD.Ioctl(ctx, uio, sysno, args)
}

// SupportsLocks implements vfs.FileDescriptionImpl.SupportsLocks.
func (fd *specialFileFD) SupportsLocks() bool {
	return fd.layerFD.SupportsLocks()
}

// LockBSD implements vfs.FileDescriptionImpl.LockBSD.
func (fd *specialFileFD) LockBSD(ctx context.Context, uid fslock.UniqueID, ownerPID int32, t fslock.LockType, block bool) error {
	return fd.layerFD.Impl().LockBSD(ctx, uid, ownerPID, t, block)
}

// UnlockBSD implements vfs.FileDescriptionImpl.UnlockBSD.
func (fd *specialFileFD) UnlockBSD(ctx context.Context, uid fslock.UniqueID) error {
	return fd.layerFD.Impl().UnlockBSD(ctx, uid)
}

// LockPOSIX implements vfs.FileDescriptionImpl.LockPOSIX.
func (fd *specialFileFD) LockPOSIX(ctx context.Context, uid fslock.UniqueID, ownerPID int32, t fslock.LockType, r fslock.LockRange, block bool) error {
	return fd.layerFD.LockPOSIX(ctx, uid, ownerPID, t, r, block)
}

// UnlockPOSIX implements vfs.FileDescriptionImpl.UnlockPOSIX.
func (fd *specialFileFD) UnlockPOSIX(ctx context.Context, uid fslock.UniqueID, r fslock.LockRange) error {
	return fd.layerFD.UnlockPOSIX(ctx, uid, r)
}

// TestPOSIX implements vfs.FileDescriptionImpl.TestPOSIX.
func (fd *specialFileFD) TestPOSIX(ctx context.Context, uid fslock.UniqueID, t fslock.LockType, r fslock.LockRange) (linux.Flock, error) {
	return fd.layerFD.TestPOSIX(ctx, uid, t, r)
}
