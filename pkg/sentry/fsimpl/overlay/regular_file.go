// Copyright 2020 The gVisor Authors.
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
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

func (d *dentry) isRegularFile() bool {
	return d.mode.Load()&linux.S_IFMT == linux.S_IFREG
}

func (d *dentry) isSymlink() bool {
	return d.mode.Load()&linux.S_IFMT == linux.S_IFLNK
}

func (d *dentry) readlink(ctx context.Context) (string, error) {
	layerVD := d.topLayer()
	return d.fs.vfsfs.VirtualFilesystem().ReadlinkAt(ctx, d.fs.creds, &vfs.PathOperation{
		Root:  layerVD,
		Start: layerVD,
	})
}

// +stateify savable
type regularFileFD struct {
	fileDescription

	mu regularFileFDMutex `state:"nosave"`

	// +checklocks:mu
	copiedUp bool

	// If copiedUp is false, cachedFD represents
	// fileDescription.dentry().lowerVDs[0]; otherwise, cachedFD represents
	// fileDescription.dentry().upperVD.
	//
	// +checklocks:mu
	cachedFD *vfs.FileDescription

	// cachedFlags is the last known value of cachedFD.StatusFlags().
	//
	// +checklocks:mu
	cachedFlags uint32
}

func (fd *regularFileFD) lockIndex() regularFileFDlockNameIndex {
	return regularFileFDlockNameIndex(fd.filesystem().depthIndex())
}

func (fd *regularFileFD) getCurrentFD(ctx context.Context) (*vfs.FileDescription, error) {
	fdIdx := fd.lockIndex()
	fd.mu.NestedLock(fdIdx)
	defer fd.mu.NestedUnlock(fdIdx)
	wrappedFD, err := fd.currentFDLocked(ctx)
	if err != nil {
		return nil, err
	}
	wrappedFD.IncRef()
	return wrappedFD, nil
}

// +checklocks:fd.mu
func (fd *regularFileFD) currentFDLocked(ctx context.Context) (*vfs.FileDescription, error) {
	d := fd.dentry()
	statusFlags := fd.vfsfd.StatusFlags()
	if !fd.copiedUp && d.isCopiedUp() {
		// Switch to the copied-up file. The switch opens the upper file with
		// fd's own flags, so it needs the rights that this open needs from
		// fs's creator's domain. A denied switch leaves fd on the lower
		// file, and fails each later operation that needs the switch.
		upperVD := d.topLayer()
		if err := d.fs.checkLayerOpen(ctx, upperVD, &vfs.OpenOptions{Flags: statusFlags}); err != nil {
			return nil, err
		}
		upperFD, err := fd.filesystem().vfsfs.VirtualFilesystem().OpenAt(ctx, d.fs.creds, &vfs.PathOperation{
			Root:  upperVD,
			Start: upperVD,
		}, &vfs.OpenOptions{
			Flags: statusFlags,
		})
		if err != nil {
			return nil, err
		}
		oldOff, oldOffErr := fd.cachedFD.Seek(ctx, 0, linux.SEEK_CUR)
		if oldOffErr == nil {
			if _, err := upperFD.Seek(ctx, oldOff, linux.SEEK_SET); err != nil {
				upperFD.DecRef(ctx)
				return nil, err
			}
		}
		fd.cachedFD.DecRef(ctx)
		fd.copiedUp = true
		fd.cachedFD = upperFD
		fd.cachedFlags = statusFlags
	} else if fd.cachedFlags != statusFlags {
		if err := fd.cachedFD.SetStatusFlags(ctx, d.fs.creds, statusFlags); err != nil {
			return nil, err
		}
		fd.cachedFlags = statusFlags
	}
	return fd.cachedFD, nil
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *regularFileFD) Release(ctx context.Context) {
	// Release owns the cache after the last reference to fd is dropped.
	fd.cachedFD.DecRef(ctx) // +checklocksignore
	fd.cachedFD = nil       // +checklocksignore
}

// OnClose implements vfs.FileDescriptionImpl.OnClose.
func (fd *regularFileFD) OnClose(ctx context.Context) error {
	// Linux v6.18 calls flush if the selected underlying file implements it:
	// https://github.com/torvalds/linux/blob/7d0a66e4b/fs/overlayfs/file.c#L595-L612
	//
	// Use cachedFD without switching to the upper layer after a copy-up.
	// If cachedFD still refers to the lower file, this descriptor hasn't
	// written to the upper file.
	fdIdx := fd.lockIndex()
	fd.mu.NestedLock(fdIdx)
	if statusFlags := fd.vfsfd.StatusFlags(); fd.cachedFlags != statusFlags {
		if err := fd.cachedFD.SetStatusFlags(ctx, fd.filesystem().creds, statusFlags); err != nil {
			fd.mu.NestedUnlock(fdIdx)
			return err
		}
		fd.cachedFlags = statusFlags
	}
	wrappedFD := fd.cachedFD
	// Once we drop fd.mu, another user of this open description can copy
	// the file up and release the cache's reference to the selected file.
	wrappedFD.IncRef()
	fd.mu.NestedUnlock(fdIdx)
	defer wrappedFD.DecRef(ctx)
	return wrappedFD.OnClose(ctx)
}

// Stat implements vfs.FileDescriptionImpl.Stat.
func (fd *regularFileFD) Stat(ctx context.Context, opts vfs.StatOptions) (linux.Statx, error) {
	var stat linux.Statx
	if layerMask := opts.Mask &^ statInternalMask; layerMask != 0 {
		wrappedFD, err := fd.getCurrentFD(ctx)
		if err != nil {
			return linux.Statx{}, err
		}
		stat, err = wrappedFD.Stat(ctx, vfs.StatOptions{
			Mask: layerMask,
			Sync: opts.Sync,
		})
		wrappedFD.DecRef(ctx)
		if err != nil {
			return linux.Statx{}, err
		}
		// The layer's STATX_ATTR_MOUNT_ROOT refers to the layer mount, not
		// the overlay mount; FileDescription.Stat sets it for fd.
		stat.Attributes &^= linux.STATX_ATTR_MOUNT_ROOT
		stat.AttributesMask &^= linux.STATX_ATTR_MOUNT_ROOT
	}
	fd.dentry().statInternalTo(ctx, &opts, &stat)
	return stat, nil
}

// Allocate implements vfs.FileDescriptionImpl.Allocate.
func (fd *regularFileFD) Allocate(ctx context.Context, mode, offset, length uint64) error {
	wrappedFD, err := fd.getCurrentFD(ctx)
	if err != nil {
		return err
	}
	defer wrappedFD.DecRef(ctx)
	return wrappedFD.Allocate(ctx, mode, offset, length)
}

// SetStat implements vfs.FileDescriptionImpl.SetStat.
func (fd *regularFileFD) SetStat(ctx context.Context, opts vfs.SetStatOptions) error {
	d := fd.dentry()
	mode := linux.FileMode(d.mode.Load())
	if err := vfs.CheckSetStat(ctx, auth.CredentialsFromContext(ctx), &opts, mode, d.accessACL.Load(), auth.KUID(d.uid.Load()), auth.KGID(d.gid.Load())); err != nil {
		return err
	}
	mnt := fd.vfsfd.Mount()
	if err := mnt.CheckBeginWrite(); err != nil {
		return err
	}
	defer mnt.EndWrite()
	// d.copiedUp is never cleared once set, so this check can be safely
	// performed without holding locks.
	if !d.isCopiedUp() {
		if d.isNoopChown(&opts) {
			return nil
		}
		renameIdx := d.fs.renameLockIndex()
		d.fs.renameMu.NestedRLock(renameIdx)
		err := d.copyUpForWriteLocked(ctx)
		d.fs.renameMu.NestedRUnlock(renameIdx)
		if err != nil {
			return err
		}
	}
	wrappedFD, err := fd.getCurrentFD(ctx)
	if err != nil {
		return err
	}
	defer wrappedFD.DecRef(ctx)
	// Changes to d's attributes are serialized by d.copyMu.
	d.copyMu.Lock()
	defer d.copyMu.Unlock()
	if err := wrappedFD.SetStat(ctx, opts); err != nil {
		return err
	}

	// Changing owners or truncating may clear one or both of the setuid and
	// setgid bits, so we may have to update opts before setting d.mode.
	if opts.Stat.Mask&(linux.STATX_UID|linux.STATX_GID|linux.STATX_SIZE) != 0 {
		stat, err := wrappedFD.Stat(ctx, vfs.StatOptions{
			Mask: linux.STATX_MODE,
		})
		if err != nil {
			return err
		}
		opts.Stat.Mode = stat.Mode
		opts.Stat.Mask |= linux.STATX_MODE
	}

	d.updateAfterSetStatLocked(&opts)
	return nil
}

// StatFS implements vfs.FileDescriptionImpl.StatFS.
func (fd *regularFileFD) StatFS(ctx context.Context) (linux.Statfs, error) {
	return fd.filesystem().statFS(ctx)
}

// Readiness implements waiter.Waitable.Readiness.
func (fd *regularFileFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	ctx := context.Background()
	wrappedFD, err := fd.getCurrentFD(ctx)
	if err != nil {
		// TODO(b/171089913): Just use fd.cachedFD since Readiness can't return
		// an error. This is obviously wrong, but at least consistent with
		// VFS1.
		log.Warningf("overlay.regularFileFD.Readiness: currentFDLocked failed: %v", err)
		fdIdx := fd.lockIndex()
		fd.mu.NestedLock(fdIdx)
		wrappedFD = fd.cachedFD
		wrappedFD.IncRef()
		fd.mu.NestedUnlock(fdIdx)
	}
	defer wrappedFD.DecRef(ctx)
	return wrappedFD.Readiness(mask)
}

// EventRegister implements waiter.Waitable.EventRegister.
func (fd *regularFileFD) EventRegister(e *waiter.Entry) error {
	fdIdx := fd.lockIndex()
	fd.mu.NestedLock(fdIdx)
	defer fd.mu.NestedUnlock(fdIdx)
	wrappedFD, err := fd.currentFDLocked(context.Background())
	if err != nil {
		// TODO(b/171089913): Just use fd.cachedFD for backward compatibility
		// with VFS1.
		log.Warningf("overlay.regularFileFD.EventRegister: currentFDLocked failed: %v", err)
		wrappedFD = fd.cachedFD
	}
	return wrappedFD.EventRegister(e)
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (fd *regularFileFD) EventUnregister(e *waiter.Entry) {
	fdIdx := fd.lockIndex()
	fd.mu.NestedLock(fdIdx)
	defer fd.mu.NestedUnlock(fdIdx)
	fd.cachedFD.EventUnregister(e)
}

// Epollable implements FileDescriptionImpl.Epollable.
func (fd *regularFileFD) Epollable() bool {
	fdIdx := fd.lockIndex()
	fd.mu.NestedLock(fdIdx)
	defer fd.mu.NestedUnlock(fdIdx)
	wrappedFD, err := fd.currentFDLocked(context.Background())
	if err != nil {
		// TODO(b/171089913): Just use fd.cachedFD since EventRegister can't
		// return an error. This is obviously wrong, but at least consistent
		// with VFS1.
		log.Warningf("overlay.regularFileFD.Epollable: currentFDLocked failed: %v", err)
		wrappedFD = fd.cachedFD
	}
	return wrappedFD.Epollable()
}

// PRead implements vfs.FileDescriptionImpl.PRead.
func (fd *regularFileFD) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, opts vfs.ReadOptions) (int64, error) {
	wrappedFD, err := fd.getCurrentFD(ctx)
	if err != nil {
		return 0, err
	}
	defer wrappedFD.DecRef(ctx)
	return wrappedFD.PRead(ctx, dst, offset, opts)
}

// Read implements vfs.FileDescriptionImpl.Read.
func (fd *regularFileFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	// Hold fd.mu during the read to serialize the file offset.
	fdIdx := fd.lockIndex()
	fd.mu.NestedLock(fdIdx)
	defer fd.mu.NestedUnlock(fdIdx)
	wrappedFD, err := fd.currentFDLocked(ctx)
	if err != nil {
		return 0, err
	}
	return wrappedFD.Read(ctx, dst, opts)
}

// PWrite implements vfs.FileDescriptionImpl.PWrite.
func (fd *regularFileFD) PWrite(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions) (int64, error) {
	wrappedFD, err := fd.getCurrentFD(ctx)
	if err != nil {
		return 0, err
	}
	defer wrappedFD.DecRef(ctx)
	n, err := wrappedFD.PWrite(ctx, src, offset, opts)
	if err != nil {
		return n, err
	}
	return fd.updateSetUserGroupIDs(ctx, wrappedFD, n)
}

// Write implements vfs.FileDescriptionImpl.Write.
func (fd *regularFileFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	// Hold fd.mu during the write to serialize the file offset.
	fdIdx := fd.lockIndex()
	fd.mu.NestedLock(fdIdx)
	defer fd.mu.NestedUnlock(fdIdx)
	wrappedFD, err := fd.currentFDLocked(ctx)
	if err != nil {
		return 0, err
	}
	n, err := wrappedFD.Write(ctx, src, opts)
	if err != nil {
		return n, err
	}
	return fd.updateSetUserGroupIDs(ctx, wrappedFD, n)
}

func (fd *regularFileFD) updateSetUserGroupIDs(ctx context.Context, wrappedFD *vfs.FileDescription, written int64) (int64, error) {
	// Writing can clear the setuid and/or setgid bits. We only have to
	// check this if something was written and one of those bits was set.
	dentry := fd.dentry()
	if written == 0 || dentry.mode.Load()&(linux.S_ISUID|linux.S_ISGID) == 0 {
		return written, nil
	}
	stat, err := wrappedFD.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_MODE})
	if err != nil {
		return written, err
	}
	dentry.copyMu.Lock()
	defer dentry.copyMu.Unlock()
	dentry.mode.Store(uint32(stat.Mode))
	return written, nil
}

// Seek implements vfs.FileDescriptionImpl.Seek.
func (fd *regularFileFD) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	// Hold fd.mu during the seek to serialize the file offset.
	fdIdx := fd.lockIndex()
	fd.mu.NestedLock(fdIdx)
	defer fd.mu.NestedUnlock(fdIdx)
	wrappedFD, err := fd.currentFDLocked(ctx)
	if err != nil {
		return 0, err
	}
	return wrappedFD.Seek(ctx, offset, whence)
}

// Sync implements vfs.FileDescriptionImpl.Sync.
func (fd *regularFileFD) Sync(ctx context.Context, opts vfs.SyncOptions) error {
	fdIdx := fd.lockIndex()
	fd.mu.NestedLock(fdIdx)
	if !fd.dentry().isCopiedUp() {
		fd.mu.NestedUnlock(fdIdx)
		return nil
	}
	wrappedFD, err := fd.currentFDLocked(ctx)
	if err != nil {
		fd.mu.NestedUnlock(fdIdx)
		return err
	}
	wrappedFD.IncRef()
	defer wrappedFD.DecRef(ctx)
	fd.mu.NestedUnlock(fdIdx)
	if opts.DataOnly {
		return wrappedFD.SyncData(ctx)
	}
	return wrappedFD.Sync(ctx)
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl.
func (fd *regularFileFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	wrappedFD, err := fd.getCurrentFD(ctx)
	if err != nil {
		return 0, err
	}
	defer wrappedFD.DecRef(ctx)
	return wrappedFD.Ioctl(ctx, uio, sysno, args)
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap.
func (fd *regularFileFD) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	mappable, err := fd.ensureMappable(ctx, opts)
	if err != nil {
		return err
	}
	return vfs.GenericConfigureMMap(&fd.vfsfd, mappable, opts)
}

// isPerFDMappable reports whether m's lifetime is tied to fd rather than
// outliving fd across the underlying dentry (including a per-FD Mappable
// returned directly by a nested overlay regularFileFD).
func isPerFDMappable(fd *vfs.FileDescription, m memmap.Mappable) bool {
	if m == any(fd.Impl()) {
		return true
	}
	if rfd, ok := fd.Impl().(*regularFileFD); ok {
		return m != any(rfd.dentry())
	}
	return false
}

// Values for dentry.isMappable. A non-zero value indicates that
// dentry.wrappedMappable is non-nil. The low bits record which classes of
// mappings may bypass calling the current top layer's ConfigureMMap;
// dentryMappableSentryOwnedBit is an independent bit recording whether
// fast-path mappings should set opts.SentryOwnedContent.
const (
	// dentryMappableNone indicates that wrappedMappable is nil (either never
	// mapped, or mapped directly through per-FD upper Mappables).
	dentryMappableNone uint32 = 0

	// dentryMappableValidate indicates that wrappedMappable is non-nil, but
	// ConfigureMMap must consult the current top layer to validate mapping
	// compatibility and options.
	dentryMappableValidate uint32 = 1

	// dentryMappableRead indicates that private and read-only shared mappings
	// have been validated and may use wrappedMappable directly, while
	// shared-writable mappings must still consult the top layer. (If a
	// gofer InteropModeShared inode loses its read host FD, or a
	// shared-writable mapping loses its combined read-write host FD, faulting
	// fails closed with SIGBUS via gofer.dentry.Translate returning
	// BusError{ENODEV}.)
	dentryMappableRead uint32 = 2

	// dentryMappableSharedWrite indicates that all mappings (including
	// shared-writable mappings) may use wrappedMappable directly.
	dentryMappableSharedWrite uint32 = 3

	// dentryMappableLevelMask masks the validation level bits above.
	dentryMappableLevelMask uint32 = 3

	// dentryMappableSentryOwnedBit indicates that fast-path mappings also set
	// opts.SentryOwnedContent = true.
	dentryMappableSentryOwnedBit uint32 = 1 << 2
)

func canUseCachedMappable(state uint32, opts *memmap.MMapOpts, sharedWrite bool) bool {
	level := state & dentryMappableLevelMask
	if level < dentryMappableRead || (sharedWrite && level < dentryMappableSharedWrite) {
		return false
	}
	if state&dentryMappableSentryOwnedBit != 0 {
		opts.SentryOwnedContent = true
	}
	return true
}

func mappableState(platformEffect memmap.MMapPlatformEffect, requirePlatformEffect, sharedWrite, sentryOwned bool) uint32 {
	if platformEffect != memmap.PlatformEffectDefault || requirePlatformEffect {
		return dentryMappableValidate
	}
	state := dentryMappableRead
	if sharedWrite {
		state = dentryMappableSharedWrite
	}
	if sentryOwned {
		state |= dentryMappableSentryOwnedBit
	}
	return state
}

func mergeMappableState(cur, next uint32) uint32 {
	level := max(cur&dentryMappableLevelMask, next&dentryMappableLevelMask)
	return level | ((cur | next) & dentryMappableSentryOwnedBit)
}

// ensureMappable validates opts against the current top layer and returns the
// memmap.Mappable to install for this mapping: fd.dentry() when sharing
// d.wrappedMappable across the dentry, or the open's own upper Mappable for
// already-copied-up files backed by a per-FD Mappable.
func (fd *regularFileFD) ensureMappable(ctx context.Context, opts *memmap.MMapOpts) (memmap.Mappable, error) {
	d := fd.dentry()
	sharedWrite := !opts.Private && opts.MaxPerms.Write

	// Fast path if the cached Mappable already covers opts. Shared-writable
	// mappings still consult the top layer until validated because a filesystem
	// may allow private and read-only mappings while rejecting shared-writable
	// ones without a host FD. Skip the unlocked fast path when creatorLandlock
	// is set so concurrent copy-up is serialized under copyMu.
	if d.fs.creatorLandlock == nil && canUseCachedMappable(d.isMappable.Load(), opts, sharedWrite) {
		return d, nil
	}

	// Only permit mmap of regular files, since other file types may have
	// unpredictable behavior when mmapped (e.g. /dev/zero).
	if d.mode.Load()&linux.S_IFMT != linux.S_IFREG {
		return nil, linuxerr.ENODEV
	}

	return fd.ensureMappableSlow(ctx, opts, sharedWrite)
}

// +checkescape
func (fd *regularFileFD) ensureMappableSlow(ctx context.Context, opts *memmap.MMapOpts, sharedWrite bool) (memmap.Mappable, error) {
	d := fd.dentry()

	// Get or validate a Mappable for the current top layer.
	fdIdx := fd.lockIndex()
	fd.mu.NestedLock(fdIdx)
	defer fd.mu.NestedUnlock(fdIdx)
	d.copyMu.RLock()
	defer d.copyMu.RUnlock()
	var wrappedFD *vfs.FileDescription
	if d.fs.creatorLandlock != nil {
		// A mapping reaches the top layer file's data even if the file was
		// mapped before, so it needs the rights of switching fd to the
		// copied-up file, like read(2) does. Checking under copyMu.RLock
		// prevents a concurrent copy-up from bypassing creatorLandlock.
		var err error
		wrappedFD, err = fd.currentFDLocked(ctx)
		if err != nil {
			return nil, err
		}
	}
	curState := d.isMappable.Load()
	if canUseCachedMappable(curState, opts, sharedWrite) {
		return d, nil
	}
	if wrappedFD == nil {
		var err error
		wrappedFD, err = fd.currentFDLocked(ctx)
		if err != nil {
			return nil, err
		}
	}
	copiedUp := d.isCopiedUp()
	dataIdx := d.dataLockIndex()
	var pinnedID *vfs.FileDescription
	if curState != dentryMappableNone && !copiedUp {
		// If d already pins a lower-layer per-FD MappingIdentity (e.g., when
		// re-validating after save/restore), validate that exact FD so its own
		// restored backing handle is checked.
		d.dataMu.NestedRLock(dataIdx)
		pinnedID = d.wrappedMappingIdentity
		d.dataMu.NestedRUnlock(dataIdx)
		if pinnedID != nil {
			wrappedFD = pinnedID
		}
	}

	// Reuse opts in place to avoid heap-allocating a memmap.MMapOpts copy on
	// the slow path; restore caller-owned fields before returning.
	origPlatformEffect := opts.PlatformEffect
	origRequirePlatformEffect := opts.RequirePlatformEffect
	origSentryOwned := opts.SentryOwnedContent
	origNameMut := opts.NameMut
	origOffset := opts.Offset
	opts.Mappable = nil
	opts.MappingIdentity = nil
	opts.SentryOwnedContent = false
	opts.PlatformEffect = memmap.PlatformEffectDefault
	opts.RequirePlatformEffect = false
	err := wrappedFD.ConfigureMMap(ctx, opts)
	mappable := opts.Mappable
	id := opts.MappingIdentity
	layerPlatformEffect := opts.PlatformEffect
	layerRequirePlatformEffect := opts.RequirePlatformEffect
	layerSentryOwned := opts.SentryOwnedContent
	opts.Mappable = nil
	opts.MappingIdentity = nil
	opts.PlatformEffect = origPlatformEffect
	opts.RequirePlatformEffect = origRequirePlatformEffect
	opts.SentryOwnedContent = origSentryOwned
	opts.NameMut = origNameMut
	opts.Offset = origOffset
	if err != nil {
		if id != nil {
			id.DecRef(ctx)
		}
		return nil, err
	}
	perFDMappable := isPerFDMappable(wrappedFD, mappable)
	// Reject nil Mappables, non-FD MappingIdentities (such as kcov's per-open
	// SpecialMappable), and per-FD upper Mappables when a lower-layer shared
	// Mappable is already installed on d awaiting a deferred switch.
	if mappable == nil || id != wrappedFD || (copiedUp && perFDMappable && curState != dentryMappableNone) {
		if id != nil {
			id.DecRef(ctx)
		}
		return nil, linuxerr.ENODEV
	}
	if copiedUp && perFDMappable {
		// Already-copied-up (including pure-upper) files with no existing
		// lower Mappable have no future copy-up to coordinate. Return this
		// open's Mappable directly without sharing it across the dentry;
		// fd.copiedUp is true, so fd.cachedFD keeps wrappedFD alive until
		// fd.Release, and ConfigureMMap pins &fd.vfsfd as the MappingIdentity.
		id.DecRef(ctx)
		if layerPlatformEffect > opts.PlatformEffect {
			opts.PlatformEffect = layerPlatformEffect
		}
		if layerRequirePlatformEffect {
			opts.RequirePlatformEffect = true
		}
		if layerSentryOwned {
			opts.SentryOwnedContent = true
		}
		return mappable, nil
	}
	// For a read-only lower-layer per-FD Mappable, retain its MappingIdentity
	// on d until copy-up or dentry destruction so closing the first FD does not
	// release the Mappable used by later FDs or save/restore.
	var pinFD *vfs.FileDescription
	if !copiedUp && perFDMappable && pinnedID == nil {
		pinFD = wrappedFD
	} else {
		id.DecRef(ctx)
	}
	// A lower-layer file in a writable overlay may later be copied up to a
	// non-sentry-owned upper layer, so only propagate SentryOwnedContent once
	// copied up or when there is no upper layer.
	sentryOwned := layerSentryOwned && (copiedUp || !d.fs.opts.UpperRoot.Ok())
	nextState := mappableState(layerPlatformEffect, layerRequirePlatformEffect, sharedWrite, sentryOwned)
	// Fast lock-free upgrade when wrappedMappable is already installed and
	// cannot still be pointing at a lower layer awaiting a deferred switch.
	if !(copiedUp && curState == dentryMappableValidate) {
		for cur := d.isMappable.Load(); cur != dentryMappableNone; cur = d.isMappable.Load() {
			merged := mergeMappableState(cur, nextState)
			if merged == cur || d.isMappable.CompareAndSwap(cur, merged) {
				if pinFD != nil {
					pinFD.DecRef(ctx)
				}
				if layerPlatformEffect > opts.PlatformEffect {
					opts.PlatformEffect = layerPlatformEffect
				}
				if layerRequirePlatformEffect {
					opts.RequirePlatformEffect = true
				}
				if sentryOwned {
					opts.SentryOwnedContent = true
				}
				return d, nil
			}
		}
	}
	// Use this Mappable for all mappings of this layer (unless we raced with
	// another call to ensureMappable) and advance d.isMappable.
	mapsIdx := d.mapsLockIndex()
	d.mapsMu.NestedLock(mapsIdx)
	var lowerMappingIdentity *vfs.FileDescription
	var switchErr error
	if d.wrappedMappable == nil {
		d.dataMu.NestedLock(dataIdx)
		d.wrappedMappable = mappable
		d.wrappedMappingIdentity = pinFD
		pinFD = nil
		d.lowerMappingsActive = !copiedUp && d.fs.opts.UpperRoot.Ok()
		d.isMappable.Store(nextState)
		d.dataMu.NestedUnlock(dataIdx)
	} else if copiedUp && d.lowerMappingsActive {
		lowerMappingIdentity, switchErr = d.switchToUpperMappableLocked(ctx, mappable, nextState, false /* skipData */)
	} else {
		for cur := d.isMappable.Load(); ; cur = d.isMappable.Load() {
			merged := mergeMappableState(cur, nextState)
			if merged == cur || d.isMappable.CompareAndSwap(cur, merged) {
				break
			}
		}
	}
	d.mapsMu.NestedUnlock(mapsIdx)
	if pinFD != nil {
		pinFD.DecRef(ctx)
	}
	if lowerMappingIdentity != nil {
		lowerMappingIdentity.DecRef(ctx)
	}
	if switchErr != nil {
		return nil, switchErr
	}
	if layerPlatformEffect > opts.PlatformEffect {
		opts.PlatformEffect = layerPlatformEffect
	}
	if layerRequirePlatformEffect {
		opts.RequirePlatformEffect = true
	}
	if sentryOwned {
		opts.SentryOwnedContent = true
	}
	return d, nil
}

// AddMapping implements memmap.Mappable.AddMapping.
func (d *dentry) AddMapping(ctx context.Context, ms memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, writable bool) error {
	mapsIdx := d.mapsLockIndex()
	d.mapsMu.NestedLock(mapsIdx)
	defer d.mapsMu.NestedUnlock(mapsIdx)
	if err := d.wrappedMappable.AddMapping(ctx, ms, ar, offset, writable); err != nil {
		return err
	}
	if d.lowerMappingsActive {
		d.lowerMappings.AddMapping(ms, ar, offset, writable)
	}
	return nil
}

// RemoveMapping implements memmap.Mappable.RemoveMapping.
func (d *dentry) RemoveMapping(ctx context.Context, ms memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, writable bool) {
	mapsIdx := d.mapsLockIndex()
	d.mapsMu.NestedLock(mapsIdx)
	defer d.mapsMu.NestedUnlock(mapsIdx)
	d.wrappedMappable.RemoveMapping(ctx, ms, ar, offset, writable)
	if d.lowerMappingsActive {
		d.lowerMappings.RemoveMapping(ms, ar, offset, writable)
	}
}

// CopyMapping implements memmap.Mappable.CopyMapping.
func (d *dentry) CopyMapping(ctx context.Context, ms memmap.MappingSpace, srcAR, dstAR hostarch.AddrRange, offset uint64, writable bool) error {
	mapsIdx := d.mapsLockIndex()
	d.mapsMu.NestedLock(mapsIdx)
	defer d.mapsMu.NestedUnlock(mapsIdx)
	if err := d.wrappedMappable.CopyMapping(ctx, ms, srcAR, dstAR, offset, writable); err != nil {
		return err
	}
	if d.lowerMappingsActive {
		d.lowerMappings.AddMapping(ms, dstAR, offset, writable)
	}
	return nil
}

// Translate implements memmap.Mappable.Translate.
func (d *dentry) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	dataIdx := d.dataLockIndex()
	d.dataMu.NestedRLock(dataIdx)
	defer d.dataMu.NestedRUnlock(dataIdx)
	return d.wrappedMappable.Translate(ctx, required, optional, at)
}

// InvalidateUnsavable implements memmap.Mappable.InvalidateUnsavable.
func (d *dentry) InvalidateUnsavable(ctx context.Context) error {
	mapsIdx := d.mapsLockIndex()
	d.mapsMu.NestedLock(mapsIdx)
	defer d.mapsMu.NestedUnlock(mapsIdx)
	return d.wrappedMappable.InvalidateUnsavable(ctx)
}
