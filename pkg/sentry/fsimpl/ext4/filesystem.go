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
	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/socket/unix/transport"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

type deferredDrops struct {
	ctx      context.Context
	dentries []*dentry
	inodes   []*inode
	refs     []refs.RefCounter
}

func (d *deferredDrops) release() {
	dropDentries(d.ctx, d.dentries)
	dropInodes(d.ctx, d.inodes)
	for _, r := range d.refs {
		r.DecRef(d.ctx)
	}
}

// Linux's inode_init_owner() setgid inheritance rules.
func initOwnerAndMode(parent *inode, creds *auth.Credentials, mode uint16, isDir bool) (uid, gid uint32, outMode uint16) {
	uid = uint32(creds.EffectiveKUID)
	gid = uint32(creds.EffectiveKGID)
	outMode = mode

	parent.mu.Lock()
	parentMode := parent.mode
	parentGID := parent.gid
	parent.mu.Unlock()

	if parentMode&linux.S_ISGID != 0 {
		gid = parentGID
		if isDir {
			outMode |= linux.S_ISGID
		}
	}
	return uid, gid, outMode
}

func checkDeleteSticky(creds *auth.Credentials, parent, child *inode) error {
	parent.mu.Lock()
	parentMode := linux.FileMode(parent.mode)
	parentUID := auth.KUID(parent.uid)
	parent.mu.Unlock()

	child.mu.Lock()
	childUID := auth.KUID(child.uid)
	childGID := auth.KGID(child.gid)
	child.mu.Unlock()

	return vfs.CheckDeleteSticky(creds, parentMode, parentUID, childUID, childGID)
}

// lookupLocked returns a ref'd child dentry for name inside parent directory d.
// Any evicted dentries or intermediate inode references to drop outside fs.mu
// are appended to toDrop/toDropIno.
//
// +checklocks:fs.mu
func (fs *filesystem) lookupLocked(d *dentry, name string, toDrop *[]*dentry, toDropIno *[]*inode) (*dentry, error) {
	if child, ok := d.childMap[name]; ok {
		fs.lruTouchLocked(child)
		child.IncRef()
		return child, nil
	}
	ent, err := fs.image.Lookup(d.inode.ino, name)
	if err != nil {
		return nil, err
	}
	ino, err := fs.getOrLoadInodeLocked(ent.Ino)
	if err != nil {
		return nil, err
	}
	// getOrLoadInodeLocked may have dropped fs.mu while waiting for a dying inode.
	if child, ok := d.childMap[name]; ok {
		*toDropIno = append(*toDropIno, ino)
		fs.lruTouchLocked(child)
		child.IncRef()
		return child, nil
	}
	child := fs.newDentry(ino)
	fs.insertChildLocked(d, name, child)
	// Child starts with 1 tree ref in childMap; add 1 ref for caller.
	child.IncRef()
	fs.evictDentriesLocked(child, toDrop)
	return child, nil
}

// stepLocked resolves rp.Component() from directory d. Returns a ref'd dentry.
// Dentry/inode refs to release after releasing fs.mu are appended to toDrop/toDropIno.
//
// +checklocks:fs.mu
func (fs *filesystem) stepLocked(ctx context.Context, rp *vfs.ResolvingPath, d *dentry, toDrop *[]*dentry, toDropIno *[]*inode) (*dentry, bool, error) {
	if !d.inode.isDir() {
		return nil, false, linuxerr.ENOTDIR
	}
	if err := d.inode.checkPermissions(rp.Credentials(), vfs.MayExec); err != nil {
		return nil, false, err
	}
	name := rp.Component()
	if name == "." {
		rp.Advance()
		d.IncRef()
		return d, false, nil
	}
	if name == ".." {
		parent := d.parent.Load()
		if isRoot, err := rp.CheckRoot(ctx, &d.vfsd); err != nil {
			return nil, false, err
		} else if isRoot || parent == nil {
			rp.Advance()
			d.IncRef()
			return d, false, nil
		}
		if err := rp.CheckMount(ctx, &parent.vfsd); err != nil {
			return nil, false, err
		}
		rp.Advance()
		parent.IncRef()
		return parent, false, nil
	}
	if len(name) > ext4abi.MaxNameLen {
		return nil, false, linuxerr.ENAMETOOLONG
	}
	child, err := fs.lookupLocked(d, name, toDrop, toDropIno)
	if err != nil {
		return nil, false, err
	}
	if err := rp.CheckMount(ctx, &child.vfsd); err != nil {
		*toDrop = append(*toDrop, child)
		return nil, false, err
	}
	if child.inode.isSymlink() && rp.ShouldFollowSymlink() {
		target, err := fs.image.Readlink(child.inode.ino)
		if err == nil {
			child.inode.touchAtime(rp.Mount())
		}
		*toDrop = append(*toDrop, child)
		if err != nil {
			return nil, false, err
		}
		followedSymlink, err := rp.HandleSymlink(target)
		if err != nil {
			return nil, followedSymlink, err
		}
		d.IncRef()
		return d, followedSymlink, nil
	}
	rp.Advance()
	return child, false, nil
}

// walkParentDirLocked resolves all components except the final one.
//
// +checklocks:fs.mu
func (fs *filesystem) walkParentDirLocked(ctx context.Context, rp *vfs.ResolvingPath, d *dentry, toDrop *[]*dentry, toDropIno *[]*inode) (*dentry, error) {
	d.IncRef()
	for !rp.Final() {
		next, _, err := fs.stepLocked(ctx, rp, d, toDrop, toDropIno)
		*toDrop = append(*toDrop, d)
		if err != nil {
			return nil, err
		}
		d = next
	}
	if !d.inode.isDir() {
		*toDrop = append(*toDrop, d)
		return nil, linuxerr.ENOTDIR
	}
	return d, nil
}

// resolveLocked resolves rp to an existing dentry; returns a ref'd dentry.
//
// +checklocks:fs.mu
func (fs *filesystem) resolveLocked(ctx context.Context, rp *vfs.ResolvingPath, toDrop *[]*dentry, toDropIno *[]*inode) (*dentry, error) {
	d := rp.Start().Impl().(*dentry)
	d.IncRef()
	for !rp.Done() {
		next, _, err := fs.stepLocked(ctx, rp, d, toDrop, toDropIno)
		*toDrop = append(*toDrop, d)
		if err != nil {
			return nil, err
		}
		d = next
	}
	if rp.MustBeDir() && !d.inode.isDir() {
		*toDrop = append(*toDrop, d)
		return nil, linuxerr.ENOTDIR
	}
	return d, nil
}

func (fs *filesystem) resolve(ctx context.Context, rp *vfs.ResolvingPath) (*dentry, error) {
	var toDrop []*dentry
	var toDropIno []*inode
	fs.mu.Lock()
	d, err := fs.resolveLocked(ctx, rp, &toDrop, &toDropIno)
	fs.mu.Unlock()
	dropDentries(ctx, toDrop)
	dropInodes(ctx, toDropIno)
	return d, err
}

// Sync implements vfs.FilesystemImpl.Sync.
func (fs *filesystem) Sync(ctx context.Context) error {
	fs.mu.Lock()
	live := make([]*inode, 0, len(fs.inodes))
	for _, ino := range fs.inodes {
		if ino.TryIncRef() {
			live = append(live, ino)
		}
	}
	fs.mu.Unlock()

	var firstErr error
	for _, ino := range live {
		if fs.image != nil {
			if err := ino.syncDirtyPages(ctx); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		ino.DecRef(ctx)
	}
	if fs.image != nil {
		if err := fs.image.Sync(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// AccessAt implements vfs.FilesystemImpl.AccessAt.
func (fs *filesystem) AccessAt(ctx context.Context, rp *vfs.ResolvingPath, creds *auth.Credentials, ats vfs.AccessTypes) error {
	d, err := fs.resolve(ctx, rp)
	if err != nil {
		return err
	}
	defer d.DecRef(ctx)
	if err := vfs.CheckMountAccess(rp, ats, linux.FileMode(d.inode.fileType())); err != nil {
		return err
	}
	if ats.MayWrite() && fs.readOnly {
		return linuxerr.EROFS
	}
	return d.inode.checkPermissions(creds, ats)
}

// GetDentryAt implements vfs.FilesystemImpl.GetDentryAt.
func (fs *filesystem) GetDentryAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.GetDentryOptions) (*vfs.Dentry, error) {
	d, err := fs.resolve(ctx, rp)
	if err != nil {
		return nil, err
	}
	if opts.CheckSearchable {
		if !d.inode.isDir() {
			d.DecRef(ctx)
			return nil, linuxerr.ENOTDIR
		}
		if err := d.inode.checkPermissions(rp.Credentials(), vfs.MayExec); err != nil {
			d.DecRef(ctx)
			return nil, err
		}
	}
	return &d.vfsd, nil
}

// GetParentDentryAt implements vfs.FilesystemImpl.GetParentDentryAt.
func (fs *filesystem) GetParentDentryAt(ctx context.Context, rp *vfs.ResolvingPath) (*vfs.Dentry, error) {
	var toDrop []*dentry
	var toDropIno []*inode
	fs.mu.Lock()
	dir, err := fs.walkParentDirLocked(ctx, rp, rp.Start().Impl().(*dentry), &toDrop, &toDropIno)
	fs.mu.Unlock()
	dropDentries(ctx, toDrop)
	dropInodes(ctx, toDropIno)
	if err != nil {
		return nil, err
	}
	return &dir.vfsd, nil
}

func (fs *filesystem) openDentry(ctx context.Context, d *dentry, rp *vfs.ResolvingPath, opts *vfs.OpenOptions) (*vfs.FileDescription, error) {
	ats := vfs.AccessTypesForOpenFlags(opts)
	if err := d.inode.checkPermissions(rp.Credentials(), ats); err != nil {
		return nil, err
	}
	ft := d.inode.fileType()
	if opts.FileExec && ft != linux.S_IFREG && ft != linux.S_IFLNK {
		return nil, linuxerr.EACCES
	}
	switch ft {
	case linux.S_IFREG:
		if ats&vfs.MayWrite != 0 && fs.readOnly {
			return nil, linuxerr.EROFS
		}
		if opts.Flags&linux.O_TRUNC != 0 {
			if err := rp.Mount().CheckBeginWrite(); err != nil {
				return nil, err
			}
			now := fs.now()
			d.inode.writeMu.Lock()
			err := d.inode.truncateLocked(ctx, 0, now)
			if err == nil {
				d.inode.killPriv(now)
			}
			d.inode.writeMu.Unlock()
			rp.Mount().EndWrite()
			if err != nil {
				return nil, err
			}
			d.InotifyWithParent(ctx, linux.IN_MODIFY, 0, vfs.InodeEvent)
		}
		var fd regularFileFD
		fd.LockFD.Init(&d.inode.locks)
		if err := fd.vfsfd.Init(&fd, opts.Flags, rp.Credentials(), rp.Mount(), &d.vfsd, &vfs.FileDescriptionOptions{}); err != nil {
			return nil, err
		}
		return &fd.vfsfd, nil

	case linux.S_IFDIR:
		if opts.Flags&linux.O_CREAT != 0 || ats&vfs.MayWrite != 0 {
			return nil, linuxerr.EISDIR
		}
		var fd directoryFD
		fd.LockFD.Init(&d.inode.locks)
		if err := fd.vfsfd.Init(&fd, opts.Flags, rp.Credentials(), rp.Mount(), &d.vfsd, &vfs.FileDescriptionOptions{}); err != nil {
			return nil, err
		}
		return &fd.vfsfd, nil

	case linux.S_IFIFO:
		if d.inode.fifo == nil {
			return nil, linuxerr.ENXIO
		}
		return d.inode.fifo.Open(ctx, rp.Mount(), &d.vfsd, opts.Flags, &d.inode.locks)

	case linux.S_IFLNK:
		return nil, linuxerr.ELOOP

	default:
		return nil, linuxerr.ENXIO
	}
}

// OpenAt implements vfs.FilesystemImpl.OpenAt.
func (fs *filesystem) OpenAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	if opts.Flags&linux.O_TMPFILE != 0 {
		return nil, linuxerr.EOPNOTSUPP
	}
	if opts.Flags&linux.O_CREAT != 0 {
		return nil, linuxerr.EROFS
	}
	d, err := fs.resolve(ctx, rp)
	if err != nil {
		return nil, err
	}
	defer d.DecRef(ctx)
	return fs.openDentry(ctx, d, rp, &opts)
}

// MkdirAt implements vfs.FilesystemImpl.MkdirAt.
func (fs *filesystem) MkdirAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.MkdirOptions) error {
	return linuxerr.EROFS
}

// MknodAt implements vfs.FilesystemImpl.MknodAt.
func (fs *filesystem) MknodAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.MknodOptions) error {
	return linuxerr.EROFS
}

// SymlinkAt implements vfs.FilesystemImpl.SymlinkAt.
func (fs *filesystem) SymlinkAt(ctx context.Context, rp *vfs.ResolvingPath, target string) error {
	return linuxerr.EROFS
}

// LinkAt implements vfs.FilesystemImpl.LinkAt.
func (fs *filesystem) LinkAt(ctx context.Context, rp *vfs.ResolvingPath, vd vfs.VirtualDentry) error {
	return linuxerr.EROFS
}

// UnlinkAt implements vfs.FilesystemImpl.UnlinkAt.
func (fs *filesystem) UnlinkAt(ctx context.Context, rp *vfs.ResolvingPath) error {
	return linuxerr.EROFS
}

// RmdirAt implements vfs.FilesystemImpl.RmdirAt.
func (fs *filesystem) RmdirAt(ctx context.Context, rp *vfs.ResolvingPath) error {
	return linuxerr.EROFS
}

// RenameAt implements vfs.FilesystemImpl.RenameAt.
func (fs *filesystem) RenameAt(ctx context.Context, rp *vfs.ResolvingPath, oldParentVD vfs.VirtualDentry, oldName string, opts vfs.RenameOptions) error {
	return linuxerr.EROFS
}

// ReadlinkAt implements vfs.FilesystemImpl.ReadlinkAt.
func (fs *filesystem) ReadlinkAt(ctx context.Context, rp *vfs.ResolvingPath) (string, error) {
	d, err := fs.resolve(ctx, rp)
	if err != nil {
		return "", err
	}
	defer d.DecRef(ctx)
	target, err := fs.image.Readlink(d.inode.ino)
	if err != nil {
		return "", err
	}
	d.inode.touchAtime(rp.Mount())
	return target, nil
}

// SetStatAt implements vfs.FilesystemImpl.SetStatAt.
func (fs *filesystem) SetStatAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.SetStatOptions) error {
	d, err := fs.resolve(ctx, rp)
	if err != nil {
		return err
	}
	defer d.DecRef(ctx)
	if err := rp.Mount().CheckBeginWrite(); err != nil {
		return err
	}
	defer rp.Mount().EndWrite()
	return d.inode.setStat(ctx, d, rp.Credentials(), opts)
}

// StatAt implements vfs.FilesystemImpl.StatAt.
func (fs *filesystem) StatAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.StatOptions) (linux.Statx, error) {
	d, err := fs.resolve(ctx, rp)
	if err != nil {
		return linux.Statx{}, err
	}
	defer d.DecRef(ctx)
	var stat linux.Statx
	d.inode.statTo(&stat)
	rp.AddMountRootAttr(&d.vfsd, &stat)
	return stat, nil
}

// StatFSAt implements vfs.FilesystemImpl.StatFSAt.
func (fs *filesystem) StatFSAt(ctx context.Context, rp *vfs.ResolvingPath) (linux.Statfs, error) {
	d, err := fs.resolve(ctx, rp)
	if err != nil {
		return linux.Statfs{}, err
	}
	d.DecRef(ctx)
	return fs.statFS(), nil
}

// BoundEndpointAt implements vfs.FilesystemImpl.BoundEndpointAt.
func (fs *filesystem) BoundEndpointAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.BoundEndpointOptions) (transport.BoundEndpoint, error) {
	d, err := fs.resolve(ctx, rp)
	if err != nil {
		return nil, err
	}
	defer d.DecRef(ctx)
	if err := d.inode.checkPermissions(rp.Credentials(), vfs.MayWrite); err != nil {
		return nil, err
	}
	if d.inode.fileType() != linux.S_IFSOCK || d.inode.endpoint == nil {
		return nil, linuxerr.ECONNREFUSED
	}
	return d.inode.endpoint, nil
}

// ListXattrAt implements vfs.FilesystemImpl.ListXattrAt.
func (fs *filesystem) ListXattrAt(ctx context.Context, rp *vfs.ResolvingPath, size uint64) ([]string, error) {
	d, err := fs.resolve(ctx, rp)
	if err != nil {
		return nil, err
	}
	defer d.DecRef(ctx)
	return d.inode.listXattr(rp.Credentials(), size)
}

// GetXattrAt implements vfs.FilesystemImpl.GetXattrAt.
func (fs *filesystem) GetXattrAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.GetXattrOptions) (string, error) {
	d, err := fs.resolve(ctx, rp)
	if err != nil {
		return "", err
	}
	defer d.DecRef(ctx)
	return d.inode.getXattr(rp.Credentials(), &opts)
}

// SetXattrAt implements vfs.FilesystemImpl.SetXattrAt.
func (fs *filesystem) SetXattrAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.SetXattrOptions) error {
	if fs.readOnly {
		return linuxerr.EROFS
	}
	d, err := fs.resolve(ctx, rp)
	if err != nil {
		return err
	}
	defer d.DecRef(ctx)
	if err := rp.Mount().CheckBeginWrite(); err != nil {
		return err
	}
	defer rp.Mount().EndWrite()
	return d.inode.setXattr(ctx, d, rp.Credentials(), &opts)
}

// RemoveXattrAt implements vfs.FilesystemImpl.RemoveXattrAt.
func (fs *filesystem) RemoveXattrAt(ctx context.Context, rp *vfs.ResolvingPath, name string) error {
	if fs.readOnly {
		return linuxerr.EROFS
	}
	d, err := fs.resolve(ctx, rp)
	if err != nil {
		return err
	}
	defer d.DecRef(ctx)
	if err := rp.Mount().CheckBeginWrite(); err != nil {
		return err
	}
	defer rp.Mount().EndWrite()
	return d.inode.removeXattr(ctx, d, rp.Credentials(), name)
}

// GetPosixACLAt implements vfs.FilesystemImpl.GetPosixACLAt.
func (fs *filesystem) GetPosixACLAt(ctx context.Context, rp *vfs.ResolvingPath, t vfs.ACLType) (*vfs.PosixACL, error) {
	d, err := fs.resolve(ctx, rp)
	if err != nil {
		return nil, err
	}
	d.DecRef(ctx)
	return nil, nil
}

// SetPosixACLAt implements vfs.FilesystemImpl.SetPosixACLAt.
func (fs *filesystem) SetPosixACLAt(ctx context.Context, rp *vfs.ResolvingPath, t vfs.ACLType, acl *vfs.PosixACL, clearSGID bool) (*vfs.PosixACL, linux.FileMode, error) {
	d, err := fs.resolve(ctx, rp)
	if err != nil {
		return nil, 0, err
	}
	d.DecRef(ctx)
	return nil, 0, linuxerr.EOPNOTSUPP
}

// PrependPath implements vfs.FilesystemImpl.PrependPath.
func (fs *filesystem) PrependPath(ctx context.Context, vfsroot, vd vfs.VirtualDentry, b *fspath.Builder) error {
	return genericPrependPath(fs, vfsroot, vd.Mount(), vd.Dentry().Impl().(*dentry), b)
}

// IsDescendant implements vfs.FilesystemImpl.IsDescendant.
func (fs *filesystem) IsDescendant(vfsroot, vd vfs.VirtualDentry) bool {
	return genericIsDescendant(fs, vfsroot.Dentry(), vd.Dentry().Impl().(*dentry))
}

// WalkAncestors implements vfs.FilesystemImpl.WalkAncestors.
func (fs *filesystem) WalkAncestors(d *vfs.Dentry, visit func(*vfs.Dentry) bool) {
	genericWalkAncestors(fs, d.Impl().(*dentry), visit)
}

// CachedChild implements vfs.FilesystemImpl.CachedChild.
func (fs *filesystem) CachedChild(d *vfs.Dentry, name string) *vfs.Dentry {
	parent := d.Impl().(*dentry)
	fs.mu.Lock()
	defer fs.mu.Unlock()
	child := parent.childMap[name]
	if child == nil || !child.TryIncRef() {
		return nil
	}
	return &child.vfsd
}

// MountOptions implements vfs.FilesystemImpl.MountOptions.
func (fs *filesystem) MountOptions() string {
	return fs.mopts
}
