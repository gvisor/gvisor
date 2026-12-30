// Copyright 2022 The gVisor Authors.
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

package gofer

import (
	"fmt"
	"strings"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/cleanup"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/socket/unix/transport"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

func (fs *filesystem) handleAnameLisafs(ctx context.Context, rootInode lisafs.Inode) (lisafs.Inode, error) {
	if fs.opts.aname == "/" {
		return rootInode, nil
	}

	// Walk to the attach point from root inode. aname is always absolute.
	rootFD := fs.client.NewFD(rootInode.ControlFD)
	status, inodes, err := rootFD.WalkMultiple(ctx, strings.Split(fs.opts.aname, "/")[1:])
	if err != nil {
		return lisafs.Inode{}, err
	}

	// Close all intermediate FDs to the attach point.
	rootFD.Close(ctx, false /* flush */)
	numInodes := len(inodes)
	for i := 0; i < numInodes-1; i++ {
		curFD := fs.client.NewFD(inodes[i].ControlFD)
		curFD.Close(ctx, false /* flush */)
	}

	switch status {
	case lisafs.WalkSuccess:
		return inodes[numInodes-1], nil
	default:
		if numInodes > 0 {
			last := fs.client.NewFD(inodes[numInodes-1].ControlFD)
			last.Close(ctx, false /* flush */)
		}
		log.Warningf("initClient failed because walk to attach point %q failed: lisafs.WalkStatus = %v", fs.opts.aname, status)
		return lisafs.Inode{}, linuxerr.ENOENT
	}
}

// lisafsInode is a gofer inode implementation. It represents a inode backed
// by a lisafs connection.
//
// +stateify savable
type lisafsInode struct {
	inode

	// controlFDsMu synchronizes fallback RPCs borrowing another dentry's
	// controlFD against dentry destruction closing that controlFD. Callers
	// operating on a non-deleted, non-invalidated dentry read d.controlFD
	// without controlFDsMu because they keep d alive via a reference or
	// fs.renameMu.
	//
	// Because LISAFS server ControlFDs are bound to path-specific
	// lisafs.Nodes, each dentry holds its own dentry.controlFD. firstDentry
	// avoids extra allocations in the common single-dentry case; extra tracks
	// additional hard-linked dentries; retainedControlFD preserves the last
	// controlFD if a sibling dentry (such as a deleted hard link restored
	// without its own controlFD) keeps this inode alive, and
	// retainedControlFDInvalidated records whether that retained FD came from a
	// revalidation-invalidated dentry. destroyed and flushOnDestroy coordinate
	// concurrent destroyDentry calls with inode teardown.
	controlFDsMu sync.RWMutex `state:"nosave"`
	// +checklocks:controlFDsMu
	firstDentry *dentry `state:"nosave"`
	// +checklocks:controlFDsMu
	extra map[*dentry]struct{} `state:"nosave"`
	// +checklocks:controlFDsMu
	retainedControlFD lisafs.FDID `state:"nosave"`
	// +checklocks:controlFDsMu
	retainedControlFDInvalidated bool `state:"nosave"`
	// +checklocks:controlFDsMu
	destroyed bool `state:"nosave"`
	// +checklocks:controlFDsMu
	flushOnDestroy bool `state:"nosave"`

	// If this dentry represents a regular file or directory, readFDLisa is a
	// LISAFS FD used for reads by all regularFileFDs/directoryFDs representing
	// this dentry. readFDLisa is protected by dentry.handleMu.
	readFDLisa lisafs.ClientFD `state:"nosave"`

	// If this dentry represents a regular file, writeFDLisa is the LISAFS FD
	// used for writes by all regularFileFDs representing this dentry.
	// readFDLisa and writeFDLisa may or may not represent the same LISAFS FD.
	// Once either transitions from closed (Ok() == false) to open
	// (Ok() == true), it may be mutated with dentry.handleMu locked, but cannot
	// be closed until the dentry is destroyei. writeFDLisa is protected by
	// dentry.handleMu.
	writeFDLisa lisafs.ClientFD `state:"nosave"`
}

func (d *dentry) hasUsableControlFD() bool {
	return d.deleted.Load() == 0 && d.controlFD.Ok()
}

func (d *dentry) lisafsControlFD() lisafs.ClientFD {
	return d.inode.fs.client.NewFD(d.controlFD)
}

func (i *lisafsInode) addDentry(ctx context.Context, d *dentry) {
	i.controlFDsMu.Lock()
	oldRetained := i.retainedControlFD
	i.retainedControlFD = lisafs.InvalidFDID
	i.retainedControlFDInvalidated = false
	switch i.firstDentry {
	case nil:
		i.firstDentry = d
	case d:
	default:
		if i.extra == nil {
			i.extra = make(map[*dentry]struct{})
		}
		// Promote a live dentry into firstDentry when firstDentry is unusable.
		if !i.firstDentry.hasUsableControlFD() && d.hasUsableControlFD() {
			delete(i.extra, d)
			i.extra[i.firstDentry] = struct{}{}
			i.firstDentry = d
		} else {
			i.extra[d] = struct{}{}
		}
	}
	i.controlFDsMu.Unlock()
	if oldRetained.Ok() {
		i.fs.client.CloseFD(ctx, oldRetained, i.fs.opts.interop == InteropModeShared)
	}
}

// +checklocks:i.controlFDsMu
func (i *lisafsInode) removeDentryLocked(d *dentry) {
	if i.firstDentry == d {
		i.firstDentry = nil
		for ed := range i.extra {
			i.firstDentry = ed
			delete(i.extra, ed)
			if len(i.extra) == 0 {
				i.extra = nil
			}
			break
		}
		return
	}
	if i.extra != nil {
		delete(i.extra, d)
		if len(i.extra) == 0 {
			i.extra = nil
		}
	}
}

func (i *lisafsInode) destroyDentry(ctx context.Context, d *dentry) {
	var fdToClose lisafs.FDID
	i.controlFDsMu.Lock()
	i.removeDentryLocked(d)
	flush := i.fs.opts.interop == InteropModeShared || (i.destroyed && i.flushOnDestroy)
	if !i.destroyed && i.firstDentry == nil && d.controlFD.Ok() {
		// Another dentry without its own controlFD (e.g. a deleted hard link
		// restored after a surviving link) still keeps this inode alive.
		// Retain d.controlFD on the inode until destroy or a new dentry
		// arrives.
		fdToClose = i.retainedControlFD
		i.retainedControlFD = d.controlFD
		i.retainedControlFDInvalidated = d.isInvalidated()
	} else {
		fdToClose = d.controlFD
	}
	d.controlFD = lisafs.InvalidFDID
	i.controlFDsMu.Unlock()
	if fdToClose.Ok() {
		i.fs.client.CloseFD(ctx, fdToClose, flush)
	}
}

type controlFDMode uint8

const (
	// controlFDInode selects a control FD for inode-based RPCs (OpenAt, Stat,
	// StatFS, regular-file SetStat/Xattr, ReadLinkAt, WalkStat).
	controlFDInode controlFDMode = iota
	// controlFDPath selects a control FD for path-based RPCs (symlink/socket
	// Xattr, socket Connect). Never returns a deleted or
	// invalidated FD, and never borrows siblings on InteropModeShared.
	controlFDPath
	// controlFDLink selects a control FD for path-based LinkAt (when the server
	// does not advertise FLinkAt) and symlink SetStat. Prefers d's own
	// non-invalidated controlFD (even when deleted, so servers with
	// LinkOnDeleted/SetAttrOnDeleted can handle it directly while path-based
	// servers reject deleted nodes with EINVAL), never borrows siblings or
	// retainedControlFD on InteropModeShared, and excludes invalidated dentries
	// and invalidated retainedControlFD on non-shared mounts.
	controlFDLink
)

// controlFDLocked selects a LISAFS control FD for this inode according to mode.
//
//   - controlFDInode: live d -> live sibling -> d's own controlFD ->
//     retainedControlFD -> non-invalidated deleted sibling -> destroying
//     sibling -> any sibling.
//   - controlFDPath: live d -> live sibling (non-shared mounts only).
//   - controlFDLink: on InteropModeShared, non-invalidated d's own controlFD
//     only (never borrowing siblings or retainedControlFD); on non-shared
//     mounts, live d -> live sibling -> non-invalidated d's own controlFD ->
//     non-invalidated deleted/destroying sibling -> non-invalidated
//     retainedControlFD.
//
// +checklocksread:i.controlFDsMu
func (i *lisafsInode) controlFDLocked(d *dentry, mode controlFDMode) (lisafs.ClientFD, bool) {
	if d != nil && d.hasUsableControlFD() {
		return i.fs.client.NewFD(d.controlFD), true
	}
	if mode == controlFDPath && i.fs.opts.interop == InteropModeShared {
		return lisafs.ClientFD{}, false
	}
	if mode == controlFDLink {
		if d != nil && d.isInvalidated() {
			return lisafs.ClientFD{}, false
		}
		if i.fs.opts.interop == InteropModeShared {
			if d != nil && d.controlFD.Ok() {
				return i.fs.client.NewFD(d.controlFD), true
			}
			return lisafs.ClientFD{}, false
		}
	}
	dHasFD := d != nil && d.controlFD.Ok()
	var deletedFD, destroyingDeletedFD, anyFD lisafs.FDID
	consider := func(ed *dentry) (lisafs.ClientFD, bool) {
		if ed == nil || ed == d || !ed.controlFD.Ok() {
			return lisafs.ClientFD{}, false
		}
		flags := ed.deleted.Load()
		if flags == 0 {
			return i.fs.client.NewFD(ed.controlFD), true
		}
		if !dHasFD && mode != controlFDPath {
			if !anyFD.Ok() {
				anyFD = ed.controlFD
			}
			if flags&dentryInvalidated == 0 {
				if flags&dentryDestroyed == 0 {
					if !deletedFD.Ok() {
						deletedFD = ed.controlFD
					}
				} else if !destroyingDeletedFD.Ok() {
					destroyingDeletedFD = ed.controlFD
				}
			}
		}
		return lisafs.ClientFD{}, false
	}
	if cfd, ok := consider(i.firstDentry); ok {
		return cfd, true
	}
	for ed := range i.extra {
		if cfd, ok := consider(ed); ok {
			return cfd, true
		}
	}
	if mode == controlFDPath {
		return lisafs.ClientFD{}, false
	}
	if mode == controlFDLink {
		if dHasFD {
			return i.fs.client.NewFD(d.controlFD), true
		}
		if deletedFD.Ok() {
			return i.fs.client.NewFD(deletedFD), true
		}
		if destroyingDeletedFD.Ok() {
			return i.fs.client.NewFD(destroyingDeletedFD), true
		}
		if i.retainedControlFD.Ok() && !i.retainedControlFDInvalidated {
			return i.fs.client.NewFD(i.retainedControlFD), true
		}
		return lisafs.ClientFD{}, false
	}
	if dHasFD {
		return i.fs.client.NewFD(d.controlFD), true
	}
	if i.retainedControlFD.Ok() {
		return i.fs.client.NewFD(i.retainedControlFD), true
	}
	if deletedFD.Ok() {
		return i.fs.client.NewFD(deletedFD), true
	}
	if destroyingDeletedFD.Ok() {
		return i.fs.client.NewFD(destroyingDeletedFD), true
	}
	if anyFD.Ok() {
		return i.fs.client.NewFD(anyFD), true
	}
	return lisafs.ClientFD{}, false
}

// maxControlFDRetries bounds EINVAL sibling retries so a genuine server EINVAL
// (e.g. invalid xattr name/flags) does not amplify into O(N) RPCs across every
// cached hard link while holding fs.renameMu.RLock().
const maxControlFDRetries = 2

// retryLiveSiblingsLocked retries fn against up to maxControlFDRetries
// distinct live sibling control FDs other than triedFD until fn returns a
// non-EINVAL result.
//
// +checklocksread:i.controlFDsMu
func (i *lisafsInode) retryLiveSiblingsLocked(triedFD lisafs.FDID, err error, fn func(lisafs.ClientFD) error) error {
	retries := 0
	if i.firstDentry != nil && i.firstDentry.controlFD != triedFD && i.firstDentry.hasUsableControlFD() {
		err = fn(i.fs.client.NewFD(i.firstDentry.controlFD))
		retries++
		if !linuxerr.Equals(linuxerr.EINVAL, err) || retries >= maxControlFDRetries {
			return err
		}
	}
	for ed := range i.extra {
		if ed.controlFD != triedFD && ed.hasUsableControlFD() {
			err = fn(i.fs.client.NewFD(ed.controlFD))
			retries++
			if !linuxerr.Equals(linuxerr.EINVAL, err) || retries >= maxControlFDRetries {
				return err
			}
		}
	}
	return err
}

// withControlFD invokes fn with a LISAFS control FD for this inode. When
// d's own controlFD is used, controlFDsMu is not held across fn because the
// caller keeps d alive. When retryOnEINVAL is true (and borrowing siblings is
// permitted for mode and interop) and fn returns EINVAL, it retries across
// distinct live sibling control FDs.
func (i *lisafsInode) withControlFD(d *dentry, mode controlFDMode, retryOnEINVAL bool, fn func(lisafs.ClientFD) error) error {
	var cfd lisafs.ClientFD
	allowRetry := retryOnEINVAL && (mode == controlFDInode || i.fs.opts.interop != InteropModeShared)
	// Fast path: use d's own controlFD directly without taking controlFDsMu.
	// For controlFDLink, try d.controlFD even when d is deleted (not
	// invalidated) so FD-based servers handle it in a single RPC while
	// preserving exact source inode identity.
	if d.hasUsableControlFD() || (mode == controlFDLink && d.controlFD.Ok() && d.deleted.Load()&(dentryInvalidated|dentryDestroyed) == 0) {
		cfd = i.fs.client.NewFD(d.controlFD)
	} else {
		i.controlFDsMu.RLock()
		var ok bool
		cfd, ok = i.controlFDLocked(d, mode)
		if !ok {
			i.controlFDsMu.RUnlock()
			if mode != controlFDInode {
				return linuxerr.ENOENT
			}
			return linuxerr.EBADF
		}
		if cfd.ID() != d.controlFD {
			err := fn(cfd)
			if allowRetry && linuxerr.Equals(linuxerr.EINVAL, err) {
				err = i.retryLiveSiblingsLocked(cfd.ID(), err, fn)
			}
			i.controlFDsMu.RUnlock()
			return err
		}
		// d's own controlFD was selected; drop controlFDsMu before the RPC.
		i.controlFDsMu.RUnlock()
	}
	err := fn(cfd)
	if !allowRetry || !linuxerr.Equals(linuxerr.EINVAL, err) {
		return err
	}
	i.controlFDsMu.RLock()
	err = i.retryLiveSiblingsLocked(cfd.ID(), err, fn)
	i.controlFDsMu.RUnlock()
	return err
}

func (i *lisafsInode) hasControlFD() bool {
	i.controlFDsMu.RLock()
	ok := i.firstDentry != nil || i.retainedControlFD.Ok()
	i.controlFDsMu.RUnlock()
	return ok
}

// newLisafsDentry serves two purposes:
//  1. newLisafsDentry creates a new dentry representing the given file. The dentry
//     initially has no references, but is not cached; it is the caller's
//     responsibility to set the dentry's reference count and/or call.
//     dentry.checkCachingLocked() as appropriate.
//  2. newLisafsDentry checks if there is a corresponding inode in the cache.
//     If not, it creates a new inode representing the given file. Each dentry
//     retains ownership of its own path-specific ino.ControlFD.
//
// newLisafsDentry takes ownership of ino.
func (fs *filesystem) newLisafsDentry(ctx context.Context, ino *lisafs.Inode) (*dentry, error) {
	return fs.newLisafsDentryImpl(ctx, ino, nil /* endpoint */)
}

// newLisafsDentryForBoundSocket creates a lisafs dentry for a newly bound socket.
func (fs *filesystem) newLisafsDentryForBoundSocket(ctx context.Context, ino *lisafs.Inode, endpoint transport.BoundEndpoint) (*dentry, error) {
	return fs.newLisafsDentryImpl(ctx, ino, endpoint)
}

// newLisafsDentryImpl creates a lisafs dentry and takes ownership of ino.
func (fs *filesystem) newLisafsDentryImpl(ctx context.Context, ino *lisafs.Inode, endpoint transport.BoundEndpoint) (*dentry, error) {
	if !ino.ControlFD.Ok() {
		ctx.Warningf("can't create gofer.dentry with invalid control FD")
		return nil, linuxerr.EIO
	}
	if ino.Stat.Mask&linux.STATX_TYPE == 0 {
		ctx.Warningf("can't create gofer.inode without file type")
		fs.client.CloseFD(ctx, ino.ControlFD, false /* flush */)
		return nil, linuxerr.EIO
	}
	fileType := uint32(ino.Stat.Mode) & linux.FileTypeMask
	if fileType == linux.ModeRegular && ino.Stat.Mask&linux.STATX_SIZE == 0 {
		ctx.Warningf("can't create regular file gofer.dentry without file size")
		fs.client.CloseFD(ctx, ino.ControlFD, false /* flush */)
		return nil, linuxerr.EIO
	}
	if endpoint != nil && fileType != linux.ModeSocket {
		fs.client.CloseFD(ctx, ino.ControlFD, false /* flush */)
		return nil, linuxerr.EIO
	}
	isDir := fileType == linux.ModeDirectory
	inoKey := inoKeyFromStatx(&ino.Stat)
	devMinor, err := fs.devMinorFromKey(inoKey)
	if err != nil {
		fs.client.CloseFD(ctx, ino.ControlFD, false /* flush */)
		return nil, err
	}
	// Common case. Performance hack which is used to allocate the dentry
	// and its inode together in the heap. This will help reduce allocations and memory
	// fragmentation. This is more cache friendly too.
	// Obviously in case of hard link and if the inode already exists,
	// we just reuse the inode and heap allocate just the dentry struct.
	temp := struct {
		d dentry
		i lisafsInode
	}{}
	temp.d.controlFD = ino.ControlFD
	// Force new inode creation for directory inodes to avoid hard-linking directories.
	// This also avoids a correctness issue when a directory is bind-mounted on the host:
	// different paths (e.g., /mnt/ and /mnt/a/b/c if /mnt/a/b/c is a bind mount of /mnt/)
	// can return the same device ID and inode number from a stat call.
	var (
		cacheHit    bool
		hasEndpoint bool
	)
	temp.d.inode, hasEndpoint = fs.getOrCreateInode(inoKey, fileType, isDir /* dontCache */, endpoint,
		func() {
			cacheHit = true
		},
		func() *inode {
			temp.i = lisafsInode{
				inode: inode{
					fs:        fs,
					inoKey:    inoKey,
					ino:       fs.inoFromKey(inoKey),
					devMinor:  devMinor,
					rdevMajor: ino.Stat.RdevMajor,
					rdevMinor: ino.Stat.RdevMinor,
					mode:      atomicbitops.FromUint32(uint32(ino.Stat.Mode)),
					uid:       atomicbitops.FromUint32(uint32(fs.opts.dfltuid)),
					gid:       atomicbitops.FromUint32(uint32(fs.opts.dfltgid)),
					blockSize: atomicbitops.FromUint32(uint32(hostarch.PageSize)),
					readFD:    atomicbitops.FromInt32(-1),
					writeFD:   atomicbitops.FromInt32(-1),
					mmapFD:    atomicbitops.FromInt32(-1),
					endpoint:  endpoint,
				},
				firstDentry: &temp.d,
			}
			temp.i.inode.init(&temp.i)
			inode := &temp.i.inode
			if ino.Stat.Mask&linux.STATX_UID != 0 {
				inode.uid = atomicbitops.FromUint32(dentryUID(lisafs.UID(ino.Stat.UID)))
			}
			if ino.Stat.Mask&linux.STATX_GID != 0 {
				inode.gid = atomicbitops.FromUint32(dentryGID(lisafs.GID(ino.Stat.GID)))
			}
			if ino.Stat.Mask&linux.STATX_SIZE != 0 {
				inode.size = atomicbitops.FromUint64(ino.Stat.Size)
			}
			if ino.Stat.Blksize != 0 {
				inode.blockSize = atomicbitops.FromUint32(ino.Stat.Blksize)
			}
			if ino.Stat.Mask&linux.STATX_ATIME != 0 {
				inode.atime = atomicbitops.FromInt64(dentryTimestamp(ino.Stat.Atime))
			} else {
				inode.atime = atomicbitops.FromInt64(fs.clock.Now().Nanoseconds())
			}
			if ino.Stat.Mask&linux.STATX_MTIME != 0 {
				inode.mtime = atomicbitops.FromInt64(dentryTimestamp(ino.Stat.Mtime))
			} else {
				inode.mtime = atomicbitops.FromInt64(fs.clock.Now().Nanoseconds())
			}
			if ino.Stat.Mask&linux.STATX_CTIME != 0 {
				inode.ctime = atomicbitops.FromInt64(dentryTimestamp(ino.Stat.Ctime))
			} else {
				// Approximate ctime with mtime if ctime isn't available.
				inode.ctime = atomicbitops.FromInt64(inode.mtime.Load())
			}
			if ino.Stat.Mask&linux.STATX_BTIME != 0 {
				inode.btime = atomicbitops.FromInt64(dentryTimestamp(ino.Stat.Btime))
				inode.btimeValid = atomicbitops.FromBool(true)
			}
			if ino.Stat.Mask&linux.STATX_NLINK != 0 {
				inode.nlink = atomicbitops.FromUint32(ino.Stat.Nlink)
			} else {
				if isDir {
					inode.nlink = atomicbitops.FromUint32(2)
				} else {
					inode.nlink = atomicbitops.FromUint32(1)
				}
			}
			return inode
		})
	if cacheHit {
		i := temp.d.inode.impl.(*lisafsInode)
		i.addDentry(ctx, &temp.d)
		if !temp.d.inode.cachedMetadataAuthoritative() {
			i.metadataMu.Lock()
			i.updateMetadataFromStatxLocked(&ino.Stat)
			i.metadataMu.Unlock()
		}
	}

	temp.d.init()
	// Pin bound socket dentries so cache eviction does not drop inode.endpoint.
	if hasEndpoint {
		temp.d.hasEndpointRef = true
		temp.d.IncRef()
	}
	fs.syncMu.Lock()
	fs.syncableDentries.PushBack(&temp.d.syncableListEntry)
	fs.syncMu.Unlock()
	return &temp.d, nil
}

func (i *lisafsInode) openHandle(ctx context.Context, flags uint32, d *dentry) (handle, error) {
	var (
		openFD lisafs.FDID
		hostFD int
	)
	err := i.withControlFD(d, controlFDInode, true /* retryOnEINVAL */, func(cfd lisafs.ClientFD) error {
		var rpcErr error
		openFD, hostFD, rpcErr = cfd.OpenAt(ctx, flags)
		return rpcErr
	})
	if err != nil {
		return noHandle, err
	}
	return handle{
		fdLisa: i.fs.client.NewFD(openFD),
		fd:     int32(hostFD),
	}, nil
}

func (i *lisafsInode) updateHandles(ctx context.Context, h handle, readable, writable bool) {
	// Switch to new LISAFS FDs. Note that the read, write and mmap host FDs are
	// updated separately.
	oldReadFD := lisafs.InvalidFDID
	if readable {
		oldReadFD = i.readFDLisa.ID()
		i.readFDLisa = h.fdLisa
	}
	oldWriteFD := lisafs.InvalidFDID
	if writable {
		oldWriteFD = i.writeFDLisa.ID()
		i.writeFDLisa = h.fdLisa
	}
	// NOTE(b/141991141): Close old FDs before making new fids visible (by
	// unlocking i.handleMu).
	if oldReadFD.Ok() {
		i.fs.client.CloseFD(ctx, oldReadFD, false /* flush */)
	}
	if oldWriteFD.Ok() && oldReadFD != oldWriteFD {
		i.fs.client.CloseFD(ctx, oldWriteFD, false /* flush */)
	}
}

// +checklocks:i.metadataMu
func (i *lisafsInode) updateMetadataLocked(ctx context.Context, h handle, d *dentry) error {
	var stat lisafs.Statx
	var err error
	if h.fdLisa.Ok() {
		err = h.fdLisa.StatTo(ctx, &stat)
	} else {
		// Use open FDs in preferenece to the control FD. This may be significantly
		// more efficient in some implementations. Prefer a writable FD over a
		// readable one since some filesystem implementations may update a writable
		// FD's metadata after writes, without making metadata updates immediately
		// visible to read-only FDs representing the same file.
		i.handleMu.RLock()
		switch {
		case i.writeFDLisa.Ok():
			err = i.writeFDLisa.StatTo(ctx, &stat)
			i.handleMu.RUnlock()
		case i.readFDLisa.Ok():
			err = i.readFDLisa.StatTo(ctx, &stat)
			i.handleMu.RUnlock()
		default:
			i.handleMu.RUnlock()
			err = i.withControlFD(d, controlFDInode, false /* retryOnEINVAL */, func(cfd lisafs.ClientFD) error {
				return cfd.StatTo(ctx, &stat)
			})
		}
	}
	if err != nil {
		return err
	}
	i.updateMetadataFromStatxLocked(&stat)
	return nil
}

// updateMetadataFromStatxLocked is called to update d's metadata after an update
// from the remote filesystem.
// +checklocks:i.inode.metadataMu
func (i *lisafsInode) updateMetadataFromStatxLocked(stat *lisafs.Statx) {
	if stat.Mask&linux.STATX_TYPE != 0 {
		if got, want := stat.Mode&linux.FileTypeMask, i.inode.fileType(); uint32(got) != want {
			panic(fmt.Sprintf("lisafsInode file type changed from %#o to %#o", want, got))
		}
	}
	if stat.Mask&linux.STATX_MODE != 0 {
		i.inode.mode.Store(uint32(stat.Mode))
	}
	if stat.Mask&linux.STATX_UID != 0 {
		i.inode.uid.Store(dentryUID(lisafs.UID(stat.UID)))
	}
	if stat.Mask&linux.STATX_GID != 0 {
		i.inode.gid.Store(dentryGID(lisafs.GID(stat.GID)))
	}
	if stat.Blksize != 0 {
		i.inode.blockSize.Store(stat.Blksize)
	}
	// Don't override newer client-defined timestamps with old server-defined
	// ones.
	if stat.Mask&linux.STATX_ATIME != 0 && i.inode.atimeDirty.Load() == 0 {
		i.inode.atime.Store(dentryTimestamp(stat.Atime))
	}
	if stat.Mask&linux.STATX_MTIME != 0 && i.inode.mtimeDirty.Load() == 0 {
		i.inode.mtime.Store(dentryTimestamp(stat.Mtime))
	}
	if stat.Mask&linux.STATX_CTIME != 0 {
		i.inode.ctime.Store(dentryTimestamp(stat.Ctime))
	}
	if stat.Mask&linux.STATX_BTIME != 0 {
		i.inode.btime.Store(dentryTimestamp(stat.Btime))
		i.inode.btimeValid.Store(true)
	} else {
		i.inode.btimeValid.Store(false)
	}
	if stat.Mask&linux.STATX_NLINK != 0 {
		i.inode.updateNlink(stat.Nlink)
	}
	if stat.Mask&linux.STATX_SIZE != 0 {
		i.updateSizeLocked(stat.Size)
	}
}

func chmod(ctx context.Context, controlFD lisafs.ClientFD, mode uint16) error {
	setStat := linux.Statx{
		Mask: linux.STATX_MODE,
		Mode: mode,
	}
	_, failureErr, err := controlFD.SetStat(ctx, &setStat)
	if err != nil {
		return err
	}
	return failureErr
}

func (i *lisafsInode) destroy(ctx context.Context, d *dentry) {
	// Flush close RPCs immediately on shared mounts (so host deletion/rename is
	// not delayed by open gofer FDs) and when destroying a deleted regular file
	// (so disk space is reclaimed promptly).
	flushClose := i.fs.opts.interop == InteropModeShared || (d.isDeleted() && i.isRegularFile())
	i.controlFDsMu.Lock()
	i.destroyed = true
	i.flushOnDestroy = flushClose
	i.firstDentry = nil
	i.extra = nil
	retained := i.retainedControlFD
	i.retainedControlFD = lisafs.InvalidFDID
	i.retainedControlFDInvalidated = false
	dControlFD := d.controlFD
	d.controlFD = lisafs.InvalidFDID
	i.controlFDsMu.Unlock()

	// Flush queued Close RPCs on the last valid FD closed.
	if i.readFDLisa.Ok() && i.readFDLisa.ID() != i.writeFDLisa.ID() {
		i.readFDLisa.Close(ctx, flushClose && !i.writeFDLisa.Ok() && !retained.Ok() && !dControlFD.Ok())
	}
	if i.writeFDLisa.Ok() {
		i.writeFDLisa.Close(ctx, flushClose && !retained.Ok() && !dControlFD.Ok())
	}
	if retained.Ok() {
		i.fs.client.CloseFD(ctx, retained, flushClose && !dControlFD.Ok())
	}
	if dControlFD.Ok() {
		i.fs.client.CloseFD(ctx, dControlFD, flushClose)
	}
}

func (i *lisafsInode) getRemoteChild(ctx context.Context, name string, d *dentry) (*dentry, error) {
	cfd := d.lisafsControlFD()
	childInode, err := cfd.Walk(ctx, name)
	if err != nil {
		return nil, err
	}
	return i.fs.newLisafsDentry(ctx, &childInode)
}

// Preconditions:
//   - fs.renameMu must be locked.
//   - i.opMu must be locked.
//   - i.isDir().
//   - !rp.done() && rp.Component() is not "." or "..".
//
// Postcondition: The returned dentry is already cached appropriately.
func (i *lisafsInode) getRemoteChildAndWalkPathLocked(ctx context.Context, rp resolvingPath, ds **[]*dentry, d *dentry) (*dentry, error) {
	// Collect as many path components as possible to walk.
	var namesArr [16]string // arbitrarily sized array to help avoid slice allocation.
	names := namesArr[:0]
	rp.getComponents(func(name string) bool {
		if name == "." {
			return true
		}
		if name == ".." {
			return false
		}
		names = append(names, name)
		return true
	})
	// Walk as much of the path as possible in 1 RPC.
	cfd := d.lisafsControlFD()
	_, inodes, err := cfd.WalkMultiple(ctx, names)
	if err != nil {
		return nil, err
	}
	if len(inodes) == 0 {
		// i.opMu is locked. So a new child could not have appeared concurrently.
		// It should be safe to mark this as a negative entry.
		d.childrenMu.Lock()
		defer d.childrenMu.Unlock()
		d.cacheNegativeLookupLocked(names[0])
		return nil, linuxerr.ENOENT
	}

	// Add the walked inodes into the dentry tree.
	startParent := d
	curParent := startParent
	curParentLock := func() {
		if curParent != startParent {
			curParent.opMu.RLock()
		}
		curParent.childrenMu.Lock()
	}
	curParentUnlock := func() {
		curParent.childrenMu.Unlock()
		if curParent != startParent {
			curParent.opMu.RUnlock() // +checklocksforce: locked via curParentLock().
		}
	}
	var ret *dentry
	var dentryCreationErr error
	for i := range inodes {
		if dentryCreationErr != nil {
			d.inode.fs.client.CloseFD(ctx, inodes[i].ControlFD, false /* flush */)
			continue
		}

		curParentLock()
		// Did we race with another walk + cache operation?
		child, ok := curParent.children[names[i]] // +checklocksforce: locked via curParentLock()
		if ok && child != nil {
			// We raced. Clean up the new inode and proceed with
			// the cached child.
			d.inode.fs.client.CloseFD(ctx, inodes[i].ControlFD, false /* flush */)
		} else {
			// Create and cache the new dentry.
			var err error
			child, err = d.inode.fs.newLisafsDentry(ctx, &inodes[i])
			if err != nil {
				dentryCreationErr = err
				curParentUnlock()
				continue
			}
			curParent.cacheNewChildLocked(child, names[i]) // +checklocksforce: locked via curParentLock().
		}
		curParentUnlock()

		// For now, child has 0 references, so our caller should call
		// child.checkCachingLocked(). curParent gained a ref so we should also
		// call curParent.checkCachingLocked() so it can be removed from the cache
		// if needed. We only do that for the first iteration because all
		// subsequent parents would have already been added to ds.
		if i == 0 {
			*ds = appendDentry(*ds, curParent)
		}
		*ds = appendDentry(*ds, child)
		curParent = child
		if i == 0 {
			ret = child
		}
	}
	return ret, dentryCreationErr
}

func (i *lisafsInode) newChildDentry(ctx context.Context, parent *dentry, childIno *lisafs.Inode, childName string) (*dentry, error) {
	child, err := i.fs.newLisafsDentry(ctx, childIno)
	if err != nil {
		cfd := parent.lisafsControlFD()
		if err := cfd.UnlinkAt(ctx, childName, 0 /* flags */); err != nil {
			log.Warningf("failed to clean up created child %q after newDentry() failed: %v", childName, err)
		}
	}
	return child, err
}

func (i *lisafsInode) mknod(ctx context.Context, name string, creds *auth.Credentials, opts *vfs.MknodOptions, d *dentry) (*dentry, error) {
	cfd := d.lisafsControlFD()
	if _, ok := opts.Endpoint.(transport.HostBoundEndpoint); !ok {
		childInode, err := cfd.MknodAt(ctx, name, opts.Mode, lisafs.UID(creds.FilesystemKUID), lisafs.GID(creds.FilesystemKGID), opts.DevMinor, opts.DevMajor)
		if err != nil {
			return nil, err
		}
		return i.newChildDentry(ctx, d, &childInode, name)
	}

	// This mknod(2) is coming from unix bind(2), as opts.Endpoint is set.
	sockType := opts.Endpoint.(transport.Endpoint).Type()
	childInode, boundSocketFD, err := cfd.BindAt(ctx, sockType, name, opts.Mode, lisafs.UID(creds.FilesystemKUID), lisafs.GID(creds.FilesystemKGID))
	if err != nil {
		return nil, err
	}
	// Do not unlink name if BindAt returned a non socket entry.
	if childInode.Stat.Mask&linux.STATX_TYPE == 0 || uint32(childInode.Stat.Mode)&linux.FileTypeMask != linux.ModeSocket {
		i.fs.client.CloseFD(ctx, childInode.ControlFD, false /* flush */)
		boundSocketFD.Close(ctx)
		return nil, linuxerr.EIO
	}
	cleanupSocket := func() {
		if err := cfd.UnlinkAt(ctx, name, 0 /* flags */); err != nil {
			log.Warningf("failed to clean up socket which was created by BindAt RPC: %v", err)
		}
	}
	hbep := opts.Endpoint.(transport.HostBoundEndpoint)
	if err := hbep.SetBoundSocketFD(ctx, boundSocketFD); err != nil {
		cleanupSocket()
		i.fs.client.CloseFD(ctx, childInode.ControlFD, false /* flush */)
		return nil, err
	}
	child, err := i.fs.newLisafsDentryForBoundSocket(ctx, &childInode, opts.Endpoint)
	if err != nil {
		cleanupSocket()
		hbep.ResetBoundSocketFD(ctx)
		return nil, err
	}
	return child, nil
}

func (i *lisafsInode) link(ctx context.Context, target *dentry, name string, d *dentry) (*dentry, error) {
	dirFD := d.lisafsControlFD()
	targetInode := target.inode.impl.(*lisafsInode)
	var linkInode lisafs.Inode
	// When the server advertises FLinkAt, every controlFD on targetInode links
	// directly by its underlying inode FD (even when deleted or revalidation-
	// invalidated), so controlFDInode without EINVAL retry preserves exact
	// source inode identity across host replacement, eviction, and restore.
	mode := controlFDLink
	retryOnEINVAL := true
	if i.fs.client.IsSupported(lisafs.FLinkAt) {
		mode = controlFDInode
		retryOnEINVAL = false
	}
	err := targetInode.withControlFD(target, mode, retryOnEINVAL, func(targetFD lisafs.ClientFD) error {
		var rpcErr error
		linkInode, rpcErr = dirFD.LinkAt(ctx, targetFD.ID(), name)
		return rpcErr
	})
	if err != nil {
		return nil, err
	}
	return i.newChildDentry(ctx, d, &linkInode, name)
}

func (i *lisafsInode) mkdir(ctx context.Context, name string, mode linux.FileMode, uid auth.KUID, gid auth.KGID, createDentry bool, d *dentry) (*dentry, error) {
	cfd := d.lisafsControlFD()
	childDirInode, err := cfd.MkdirAt(ctx, name, mode, lisafs.UID(uid), lisafs.GID(gid))
	if err != nil {
		return nil, err
	}
	if !createDentry {
		i.fs.client.CloseFD(ctx, childDirInode.ControlFD, false /* flush */)
		return nil, nil
	}
	return i.newChildDentry(ctx, d, &childDirInode, name)
}

func (i *lisafsInode) symlink(ctx context.Context, name, target string, creds *auth.Credentials, d *dentry) (*dentry, error) {
	cfd := d.lisafsControlFD()
	symlinkInode, err := cfd.SymlinkAt(ctx, name, target, lisafs.UID(creds.FilesystemKUID), lisafs.GID(creds.FilesystemKGID))
	if err != nil {
		return nil, err
	}
	return i.newChildDentry(ctx, d, &symlinkInode, name)
}

func (i *lisafsInode) openCreate(ctx context.Context, name string, flags uint32, mode linux.FileMode, uid auth.KUID, gid auth.KGID, createDentry bool, d *dentry) (*dentry, handle, error) {
	cfd := d.lisafsControlFD()
	ino, openFD, hostFD, err := cfd.OpenCreateAt(ctx, name, flags, mode, lisafs.UID(uid), lisafs.GID(gid))
	if err != nil {
		return nil, noHandle, err
	}

	h := handle{
		fdLisa: i.fs.client.NewFD(openFD),
		fd:     int32(hostFD),
	}
	if !createDentry {
		i.fs.client.CloseFD(ctx, ino.ControlFD, false /* flush */)
		return nil, h, nil
	}
	child, err := i.fs.newLisafsDentry(ctx, &ino)
	if err != nil {
		h.close(ctx)
		return nil, noHandle, err
	}
	return child, h, nil
}

// lisafsGetdentsCount is the number of bytes of dirents to read from the
// server in each Getdents RPC. This value is consistent with vfs1 client.
const lisafsGetdentsCount = int32(64 * 1024)

// Preconditions:
//   - getDirents may not be called concurrently with another getDirents call.
func (i *lisafsInode) getDirentsLocked(ctx context.Context, recordDirent func(name string, key inoKey, dType uint8)) error {
	// shouldSeek0 indicates whether the server should SEEK to 0 before reading
	// directory entries.
	shouldSeek0 := true
	for {
		count := lisafsGetdentsCount
		if shouldSeek0 {
			// See lisafs.Getdents64Req.Count.
			count = -count
			shouldSeek0 = false
		}
		dirents, err := i.readFDLisa.Getdents64(ctx, count)
		if err != nil {
			return err
		}
		if len(dirents) == 0 {
			return nil
		}
		for i := range dirents {
			name := string(dirents[i].Name)
			if name == "." || name == ".." {
				continue
			}
			recordDirent(name, inoKey{
				ino:      uint64(dirents[i].Ino),
				devMinor: uint32(dirents[i].DevMinor),
				devMajor: uint32(dirents[i].DevMajor),
			}, uint8(dirents[i].Type))
		}
	}
}

func flush(ctx context.Context, fd lisafs.ClientFD) error {
	if fd.Ok() {
		return fd.Flush(ctx)
	}
	return nil
}

func (i *lisafsInode) statfs(ctx context.Context, d *dentry) (linux.Statfs, error) {
	var statFS lisafs.StatFS
	err := i.withControlFD(d, controlFDInode, false /* retryOnEINVAL */, func(cfd lisafs.ClientFD) error {
		return cfd.StatFSTo(ctx, &statFS)
	})
	if err != nil {
		return linux.Statfs{}, err
	}
	return linux.Statfs{
		BlockSize:       statFS.BlockSize,
		FragmentSize:    statFS.BlockSize,
		Blocks:          statFS.Blocks,
		BlocksFree:      statFS.BlocksFree,
		BlocksAvailable: statFS.BlocksAvailable,
		Files:           statFS.Files,
		FilesFree:       statFS.FilesFree,
		NameLength:      statFS.NameLength,
	}, nil
}

func (i *lisafsInode) restoreInode(ctx context.Context, inode *lisafs.Inode, opts *vfs.CompleteRestoreOptions, d *dentry) error {
	if !inode.ControlFD.Ok() {
		return vfs.ErrCorruption{Err: fmt.Errorf("gofer.dentry(%q in mount %q).restoreFile: invalid control FD", genericDebugPathname(i.fs, d), i.fs.iopts.UniqueID)}
	}
	closeCU := cleanup.Make(func() {
		i.fs.client.CloseFD(ctx, inode.ControlFD, false /* flush */)
	})
	defer closeCU.Clean()
	if inode.Stat.Mask&linux.STATX_TYPE == 0 {
		return vfs.ErrCorruption{Err: fmt.Errorf("gofer.dentry(%q in mount %q).restoreFile: file type validation failed: file type not available", genericDebugPathname(i.fs, d), i.fs.iopts.UniqueID)}
	}
	if err := i.validateRestoredFileType(uint32(inode.Stat.Mode), inode.Stat.RdevMajor, inode.Stat.RdevMinor, d); err != nil {
		return err
	}
	if i.hasControlFD() {
		if inode.Stat.Mask&linux.STATX_INO == 0 {
			return vfs.ErrCorruption{Err: fmt.Errorf("gofer.dentry(%q in mount %q).restoreFile: inode validation failed: inode number not available", genericDebugPathname(i.fs, d), i.fs.iopts.UniqueID)}
		}
		if got := inoKeyFromStatx(&inode.Stat); got != i.inoKey {
			return vfs.ErrCorruption{Err: fmt.Errorf("gofer.dentry(%q in mount %q).restoreFile: hard link target changed from %+v to %+v", genericDebugPathname(i.fs, d), i.fs.iopts.UniqueID, i.inoKey, got)}
		}
	} else {
		// Check metadata stability before adopting inode.ControlFD or updating
		// inode state.
		i.metadataMu.Lock()
		if i.isRegularFile() {
			if opts.ValidateFileSizes {
				if inode.Stat.Mask&linux.STATX_SIZE == 0 {
					i.metadataMu.Unlock()
					return vfs.ErrCorruption{Err: fmt.Errorf("gofer.dentry(%q in mount %q).restoreFile: file size validation failed: file size not available", genericDebugPathname(i.fs, d), i.fs.iopts.UniqueID)}
				}
				if i.size.RacyLoad() != inode.Stat.Size {
					i.metadataMu.Unlock()
					return vfs.ErrCorruption{Err: fmt.Errorf("gofer.dentry(%q in mount %q).restoreFile: file size validation failed: size changed from %d to %d", genericDebugPathname(i.fs, d), i.fs.iopts.UniqueID, i.size.Load(), inode.Stat.Size)}
				}
			}
			if opts.ValidateFileModificationTimestamps {
				if inode.Stat.Mask&linux.STATX_MTIME == 0 {
					i.metadataMu.Unlock()
					return vfs.ErrCorruption{Err: fmt.Errorf("gofer.dentry(%q in mount %q).restoreFile: mtime validation failed: mtime not available", genericDebugPathname(i.fs, d), i.fs.iopts.UniqueID)}
				}
				if want := dentryTimestamp(inode.Stat.Mtime); i.mtime.RacyLoad() != want {
					i.metadataMu.Unlock()
					return vfs.ErrCorruption{Err: fmt.Errorf("gofer.dentry(%q in mount %q).restoreFile: mtime validation failed: mtime changed from %+v to %+v", genericDebugPathname(i.fs, d), i.fs.iopts.UniqueID, linux.NsecToStatxTimestamp(i.mtime.RacyLoad()), linux.NsecToStatxTimestamp(want))}
				}
			}
		}
		if err := i.restoreInoKey(inoKeyFromStatx(&inode.Stat)); err != nil {
			i.metadataMu.Unlock()
			return err
		}
		if !i.cachedMetadataAuthoritative() {
			i.updateMetadataFromStatxLocked(&inode.Stat)
		}
		i.metadataMu.Unlock()
	}

	closeCU.Release()
	d.controlFD = inode.ControlFD
	i.addDentry(ctx, d)
	return d.restoreSharedHandle(ctx)
}

// doRevalidationLisafs stats all dentries in `state`. It will update or
// invalidate dentries in the cache based on the result.
//
// Preconditions:
//   - fs.renameMu must be locked.
//   - InteropModeShared is in effect.
//
// +checklocksread:state.start.inode.fs.renameMu
func doRevalidationLisafs(ctx context.Context, vfsObj *vfs.VirtualFilesystem, state *revalidateState, ds **[]*dentry) error {
	start := state.start.inode.impl.(*lisafsInode)

	// Populate state.names.
	state.names = state.names[:0] // For sanity.
	if state.refreshStart {
		state.names = append(state.names, "")
	}
	for _, d := range state.dentries {
		state.names = append(state.names, d.name) // +checklocksforce: state.start.inode.fs.renameMu is locked; d shares fs.
	}

	// Lock metadata on all dentries *before* getting attributes for them.
	if state.refreshStart {
		start.inode.metadataMu.Lock()
		defer start.inode.metadataMu.Unlock()
	}
	for _, d := range state.dentries {
		d.inode.metadataMu.Lock()
	}
	// lastUnlockedDentry keeps track of the dentries in state.dentries that have
	// already had their metadataMu unlocked. Avoid defer unlock in the loop
	// above to avoid heap allocation.
	lastUnlockedDentry := -1
	defer func() {
		// Advance to the first unevaluated dentry and unlock the remaining
		// dentries.
		for lastUnlockedDentry++; lastUnlockedDentry < len(state.dentries); lastUnlockedDentry++ {
			state.dentries[lastUnlockedDentry].inode.metadataMu.Unlock()
		}
	}()

	// Make WalkStat RPC.
	var stats []lisafs.Statx
	err := start.withControlFD(state.start, controlFDInode, false /* retryOnEINVAL */, func(startFD lisafs.ClientFD) error {
		var rpcErr error
		stats, rpcErr = startFD.WalkStat(ctx, state.names)
		return rpcErr
	})
	if err != nil {
		return err
	}

	if state.refreshStart {
		if len(stats) > 0 {
			// First dentry is where the search is starting, just update attributes
			// since it cannot be replaced.
			start.updateMetadataFromStatxLocked(&stats[0]) // +checklocksforce: see above.
			stats = stats[1:]
		}
	}

	for i := 0; i < len(state.dentries); i++ {
		d := state.dentries[i]
		found := i < len(stats)

		// Note that synthetic dentries will always fail this comparison check.
		if !found ||
			d.inode.superseded.Load() ||
			d.inode.inoKey != inoKeyFromStatx(&stats[i]) ||
			(stats[i].Mask&linux.STATX_TYPE != 0 && uint32(stats[i].Mode&linux.FileTypeMask) != d.inode.fileType()) {
			d.inode.metadataMu.Unlock()
			lastUnlockedDentry = i
			if !found && d.inode.isSynthetic() {
				// We have a synthetic file, and no remote file has arisen to replace
				// it.
				return nil
			}
			// The file at this path has changed or no longer exists. Mark the
			// dentry invalidated.
			d.invalidate(ctx, vfsObj, ds) // +checklocksforce: state.start.inode.fs.renameMu is locked; d shares fs.
			return nil
		}

		// The file at this path hasn't changed. Just update cached metadata.
		d.inode.impl.(*lisafsInode).updateMetadataFromStatxLocked(&stats[i]) // +checklocksforce: see above.
		d.inode.metadataMu.Unlock()
		lastUnlockedDentry = i
	}
	return nil
}
