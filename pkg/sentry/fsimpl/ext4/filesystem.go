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
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/ext4"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/socket/unix/transport"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

func dropDentries(ctx context.Context, ds []*dentry) {
	for _, d := range ds {
		d.DecRef(ctx)
	}
}

func dropInodes(ctx context.Context, inos []*inode) {
	for _, ino := range inos {
		ino.DecRef(ctx)
	}
}

// initOwnerAndMode computes the created inode's (uid, gid, mode) following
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
	if len(name) > ext4.MaxNameLen {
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

// DrainDentryCache implements vfs.FilesystemImpl.DrainDentryCache.
// It evicts all clean, unreferenced, unwatched, non-socket cached dentries
// bottom-up in O(N) time using a parent-frontier walk bounded by tree depth
// (dropping references outside fs.mu between levels so it cannot livelock under
// concurrent lookups).
func (fs *filesystem) DrainDentryCache(ctx context.Context) error {
	var toDrop []*dentry
	var candidates []*dentry
	seen := make(map[*dentry]struct{})

	fs.mu.Lock()
	for cur := fs.lru.Back(); cur != nil; {
		prev := cur.Prev()
		if fs.isEvictableLocked(cur) {
			parent := cur.parent.Load()
			fs.lruRemoveLocked(cur)
			delete(parent.childMap, cur.name)
			toDrop = append(toDrop, cur)
			if parent != fs.root {
				if _, ok := seen[parent]; !ok {
					seen[parent] = struct{}{}
					candidates = append(candidates, parent)
				}
			}
		}
		cur = prev
	}
	fs.mu.Unlock()
	dropDentries(ctx, toDrop)

	for len(candidates) > 0 {
		toDrop = toDrop[:0]
		var nextCandidates []*dentry
		clear(seen)

		fs.mu.Lock()
		for _, p := range candidates {
			if !p.inLRU || !fs.isEvictableLocked(p) {
				continue
			}
			parent := p.parent.Load()
			fs.lruRemoveLocked(p)
			delete(parent.childMap, p.name)
			toDrop = append(toDrop, p)
			if parent != fs.root {
				if _, ok := seen[parent]; !ok {
					seen[parent] = struct{}{}
					nextCandidates = append(nextCandidates, parent)
				}
			}
		}
		fs.mu.Unlock()
		if len(toDrop) == 0 {
			return nil
		}
		dropDentries(ctx, toDrop)
		candidates = nextCandidates
	}
	return nil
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

	if opts.Flags&linux.O_CREAT == 0 {
		d, err := fs.resolve(ctx, rp)
		if err != nil {
			return nil, err
		}
		defer d.DecRef(ctx)
		return fs.openDentry(ctx, d, rp, &opts)
	}

	mustCreate := opts.Flags&linux.O_EXCL != 0
	var toDrop []*dentry
	var toDropIno []*inode
	defer func() {
		dropDentries(ctx, toDrop)
		dropInodes(ctx, toDropIno)
	}()

	fs.mu.Lock()
	start := rp.Start().Impl().(*dentry)
	if rp.Done() {
		fs.mu.Unlock()
		if rp.MustBeDir() {
			return nil, linuxerr.EISDIR
		}
		if mustCreate {
			return nil, linuxerr.EEXIST
		}
		return fs.openDentry(ctx, start, rp, &opts)
	}

afterTrailingSymlink:
	parentDir, err := fs.walkParentDirLocked(ctx, rp, start, &toDrop, &toDropIno)
	if err != nil {
		fs.mu.Unlock()
		return nil, err
	}
	if err := parentDir.inode.checkPermissions(rp.Credentials(), vfs.MayExec); err != nil {
		toDrop = append(toDrop, parentDir)
		fs.mu.Unlock()
		return nil, err
	}
	if rp.MustBeDir() {
		toDrop = append(toDrop, parentDir)
		fs.mu.Unlock()
		return nil, linuxerr.EISDIR
	}
	name := rp.Component()
	child, followedSymlink, err := fs.stepLocked(ctx, rp, parentDir, &toDrop, &toDropIno)
	if followedSymlink {
		if child != nil {
			toDrop = append(toDrop, child)
		}
		if mustCreate {
			toDrop = append(toDrop, parentDir)
			fs.mu.Unlock()
			return nil, linuxerr.EEXIST
		}
		if err != nil {
			toDrop = append(toDrop, parentDir)
			fs.mu.Unlock()
			return nil, err
		}
		start = parentDir
		toDrop = append(toDrop, parentDir)
		goto afterTrailingSymlink
	}

	if err == nil {
		toDrop = append(toDrop, parentDir)
		fs.mu.Unlock()
		defer child.DecRef(ctx)
		if mustCreate {
			return nil, linuxerr.EEXIST
		}
		if rp.MustBeDir() && !child.inode.isDir() {
			return nil, linuxerr.ENOTDIR
		}
		return fs.openDentry(ctx, child, rp, &opts)
	}

	if !linuxerr.Equals(linuxerr.ENOENT, err) {
		toDrop = append(toDrop, parentDir)
		fs.mu.Unlock()
		return nil, err
	}

	// Create new regular file.
	if fs.readOnly {
		toDrop = append(toDrop, parentDir)
		fs.mu.Unlock()
		return nil, linuxerr.EROFS
	}
	if err := parentDir.inode.checkPermissions(rp.Credentials(), vfs.MayWrite|vfs.MayExec); err != nil {
		toDrop = append(toDrop, parentDir)
		fs.mu.Unlock()
		return nil, err
	}
	if err := rp.Mount().CheckBeginWrite(); err != nil {
		toDrop = append(toDrop, parentDir)
		fs.mu.Unlock()
		return nil, err
	}
	defer rp.Mount().EndWrite()

	creds := rp.Credentials()
	now := fs.now()
	uid, gid, mode := initOwnerAndMode(parentDir.inode, creds, uint16(opts.Mode&^linux.S_IFMT), false /* isDir */)
	di, parentDI, err := fs.image.CreateRegularFile(parentDir.inode.ino, name, mode, uid, gid, now)
	if err != nil {
		toDrop = append(toDrop, parentDir)
		fs.mu.Unlock()
		return nil, err
	}
	ino := fs.registerInodeLocked(di)
	newChild := fs.newDentry(ino)
	fs.insertChildLocked(parentDir, name, newChild)
	newChild.IncRef()
	fs.evictDentriesLocked(newChild, &toDrop)
	parentDir.inode.applyDiskMeta(parentDI)
	fs.mu.Unlock()

	parentDir.inode.watches.Notify(ctx, name, linux.IN_CREATE, 0, vfs.InodeEvent, false)
	toDrop = append(toDrop, parentDir)
	defer newChild.DecRef(ctx)

	var fd regularFileFD
	fd.LockFD.Init(&newChild.inode.locks)
	if err := fd.vfsfd.Init(&fd, opts.Flags, creds, rp.Mount(), &newChild.vfsd, &vfs.FileDescriptionOptions{}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// MkdirAt implements vfs.FilesystemImpl.MkdirAt.
func (fs *filesystem) MkdirAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.MkdirOptions) error {
	if fs.readOnly {
		return linuxerr.EROFS
	}
	var toDrop []*dentry
	var toDropIno []*inode
	defer func() {
		dropDentries(ctx, toDrop)
		dropInodes(ctx, toDropIno)
	}()

	fs.mu.Lock()
	parentDir, err := fs.walkParentDirLocked(ctx, rp, rp.Start().Impl().(*dentry), &toDrop, &toDropIno)
	if err != nil {
		fs.mu.Unlock()
		return err
	}
	toDrop = append(toDrop, parentDir)

	if err := parentDir.inode.checkPermissions(rp.Credentials(), vfs.MayWrite|vfs.MayExec); err != nil {
		fs.mu.Unlock()
		return err
	}
	name := rp.Component()
	if name == "." || name == ".." {
		fs.mu.Unlock()
		return linuxerr.EEXIST
	}
	if len(name) > ext4.MaxNameLen {
		fs.mu.Unlock()
		return linuxerr.ENAMETOOLONG
	}
	if err := rp.Mount().CheckBeginWrite(); err != nil {
		fs.mu.Unlock()
		return err
	}
	defer rp.Mount().EndWrite()

	creds := rp.Credentials()
	now := fs.now()
	uid, gid, mode := initOwnerAndMode(parentDir.inode, creds, uint16(opts.Mode&^linux.S_IFMT), true /* isDir */)
	di, parentDI, err := fs.image.CreateDir(parentDir.inode.ino, name, mode, uid, gid, now)
	if err != nil {
		fs.mu.Unlock()
		return err
	}
	ino := fs.registerInodeLocked(di)
	child := fs.newDentry(ino)
	fs.insertChildLocked(parentDir, name, child)
	fs.evictDentriesLocked(child, &toDrop)
	parentDir.inode.applyDiskMeta(parentDI)
	fs.mu.Unlock()

	parentDir.inode.watches.Notify(ctx, name, linux.IN_CREATE|linux.IN_ISDIR, 0, vfs.InodeEvent, false)
	return nil
}

// MknodAt implements vfs.FilesystemImpl.MknodAt.
func (fs *filesystem) MknodAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.MknodOptions) error {
	if fs.readOnly {
		return linuxerr.EROFS
	}
	ft := opts.Mode & linux.S_IFMT
	if ft == linux.S_IFREG || ft == 0 {
		fd, err := fs.OpenAt(ctx, rp, vfs.OpenOptions{
			Flags: linux.O_CREAT | linux.O_EXCL | linux.O_RDONLY,
			Mode:  opts.Mode &^ linux.S_IFMT,
		})
		if err != nil {
			return err
		}
		fd.DecRef(ctx)
		return nil
	}
	if ft != linux.S_IFCHR && ft != linux.S_IFBLK && ft != linux.S_IFIFO && ft != linux.S_IFSOCK {
		return linuxerr.EINVAL
	}

	var toDrop []*dentry
	var toDropIno []*inode
	defer func() {
		dropDentries(ctx, toDrop)
		dropInodes(ctx, toDropIno)
	}()

	fs.mu.Lock()
	parentDir, err := fs.walkParentDirLocked(ctx, rp, rp.Start().Impl().(*dentry), &toDrop, &toDropIno)
	if err != nil {
		fs.mu.Unlock()
		return err
	}
	toDrop = append(toDrop, parentDir)

	if err := parentDir.inode.checkPermissions(rp.Credentials(), vfs.MayWrite|vfs.MayExec); err != nil {
		fs.mu.Unlock()
		return err
	}
	name := rp.Component()
	if name == "." || name == ".." {
		fs.mu.Unlock()
		return linuxerr.EEXIST
	}
	if len(name) > ext4.MaxNameLen {
		fs.mu.Unlock()
		return linuxerr.ENAMETOOLONG
	}
	if err := rp.Mount().CheckBeginWrite(); err != nil {
		fs.mu.Unlock()
		return err
	}
	defer rp.Mount().EndWrite()

	creds := rp.Credentials()
	now := fs.now()
	uid, gid, mode := initOwnerAndMode(parentDir.inode, creds, uint16(opts.Mode), false /* isDir */)
	di, parentDI, err := fs.image.CreateNode(parentDir.inode.ino, name, mode, uid, gid, opts.DevMajor, opts.DevMinor, now)
	if err != nil {
		fs.mu.Unlock()
		return err
	}
	ino := fs.registerInodeLocked(di)
	if ft == linux.S_IFSOCK {
		ino.endpoint = opts.Endpoint
	}
	child := fs.newDentry(ino)
	fs.insertChildLocked(parentDir, name, child)
	fs.evictDentriesLocked(child, &toDrop)
	parentDir.inode.applyDiskMeta(parentDI)
	fs.mu.Unlock()

	parentDir.inode.watches.Notify(ctx, name, linux.IN_CREATE, 0, vfs.InodeEvent, false)
	return nil
}

// SymlinkAt implements vfs.FilesystemImpl.SymlinkAt.
func (fs *filesystem) SymlinkAt(ctx context.Context, rp *vfs.ResolvingPath, target string) error {
	if fs.readOnly {
		return linuxerr.EROFS
	}
	var toDrop []*dentry
	var toDropIno []*inode
	defer func() {
		dropDentries(ctx, toDrop)
		dropInodes(ctx, toDropIno)
	}()

	fs.mu.Lock()
	parentDir, err := fs.walkParentDirLocked(ctx, rp, rp.Start().Impl().(*dentry), &toDrop, &toDropIno)
	if err != nil {
		fs.mu.Unlock()
		return err
	}
	toDrop = append(toDrop, parentDir)

	if err := parentDir.inode.checkPermissions(rp.Credentials(), vfs.MayWrite|vfs.MayExec); err != nil {
		fs.mu.Unlock()
		return err
	}
	name := rp.Component()
	if name == "." || name == ".." {
		fs.mu.Unlock()
		return linuxerr.EEXIST
	}
	if len(name) > ext4.MaxNameLen {
		fs.mu.Unlock()
		return linuxerr.ENAMETOOLONG
	}
	if err := rp.Mount().CheckBeginWrite(); err != nil {
		fs.mu.Unlock()
		return err
	}
	defer rp.Mount().EndWrite()

	creds := rp.Credentials()
	now := fs.now()
	uid, gid, _ := initOwnerAndMode(parentDir.inode, creds, 0777, false /* isDir */)
	di, parentDI, err := fs.image.CreateSymlink(parentDir.inode.ino, name, target, uid, gid, now)
	if err != nil {
		fs.mu.Unlock()
		return err
	}
	ino := fs.registerInodeLocked(di)
	child := fs.newDentry(ino)
	fs.insertChildLocked(parentDir, name, child)
	fs.evictDentriesLocked(child, &toDrop)
	parentDir.inode.applyDiskMeta(parentDI)
	fs.mu.Unlock()

	parentDir.inode.watches.Notify(ctx, name, linux.IN_CREATE, 0, vfs.InodeEvent, false)
	return nil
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

// LinkAt implements vfs.FilesystemImpl.LinkAt.
func (fs *filesystem) LinkAt(ctx context.Context, rp *vfs.ResolvingPath, vd vfs.VirtualDentry) error {
	if fs.readOnly {
		return linuxerr.EROFS
	}
	if rp.Mount() != vd.Mount() {
		return linuxerr.EXDEV
	}
	targetD := vd.Dentry().Impl().(*dentry)
	if targetD.inode.isDir() {
		return linuxerr.EPERM
	}
	targetD.inode.mu.Lock()
	targetMode := linux.FileMode(targetD.inode.mode)
	targetUID := auth.KUID(targetD.inode.uid)
	targetGID := auth.KGID(targetD.inode.gid)
	targetD.inode.mu.Unlock()
	linkCreds := auth.CredentialsFromContext(ctx)
	if linkCreds == nil {
		linkCreds = rp.Credentials()
	}
	if err := vfs.MayLink(linkCreds, targetMode, nil, targetUID, targetGID); err != nil {
		return err
	}

	var toDrop []*dentry
	var toDropIno []*inode
	defer func() {
		dropDentries(ctx, toDrop)
		dropInodes(ctx, toDropIno)
	}()

	fs.mu.Lock()
	parentDir, err := fs.walkParentDirLocked(ctx, rp, rp.Start().Impl().(*dentry), &toDrop, &toDropIno)
	if err != nil {
		fs.mu.Unlock()
		return err
	}
	toDrop = append(toDrop, parentDir)

	if err := parentDir.inode.checkPermissions(rp.Credentials(), vfs.MayWrite|vfs.MayExec); err != nil {
		fs.mu.Unlock()
		return err
	}
	targetD.inode.mu.Lock()
	unlinked := targetD.inode.unlinked || targetD.inode.nlink == 0
	targetD.inode.mu.Unlock()
	if unlinked {
		fs.mu.Unlock()
		return linuxerr.ENOENT
	}

	name := rp.Component()
	if name == "." || name == ".." {
		fs.mu.Unlock()
		return linuxerr.EEXIST
	}
	if err := rp.Mount().CheckBeginWrite(); err != nil {
		fs.mu.Unlock()
		return err
	}
	defer rp.Mount().EndWrite()

	parentDI, targetDI, err := fs.image.Link(parentDir.inode.ino, name, targetD.inode.ino, fs.now())
	if err != nil {
		fs.mu.Unlock()
		return err
	}
	targetD.inode.IncRef()
	newChild := fs.newDentry(targetD.inode)
	fs.insertChildLocked(parentDir, name, newChild)
	fs.evictDentriesLocked(newChild, &toDrop)
	targetD.inode.applyDiskMeta(targetDI)
	parentDir.inode.applyDiskMeta(parentDI)
	fs.mu.Unlock()

	targetD.inode.watches.Notify(ctx, "", linux.IN_ATTRIB, 0, vfs.InodeEvent, false)
	parentDir.inode.watches.Notify(ctx, name, linux.IN_CREATE, 0, vfs.InodeEvent, false)
	return nil
}

// UnlinkAt implements vfs.FilesystemImpl.UnlinkAt.
func (fs *filesystem) UnlinkAt(ctx context.Context, rp *vfs.ResolvingPath) error {
	if fs.readOnly {
		return linuxerr.EROFS
	}
	var toDecRef []refs.RefCounter
	var toDrop []*dentry
	var toDropIno []*inode
	defer func() {
		dropDentries(ctx, toDrop)
		dropInodes(ctx, toDropIno)
		for _, r := range toDecRef {
			r.DecRef(ctx)
		}
	}()

	fs.mu.Lock()
	parentDir, err := fs.walkParentDirLocked(ctx, rp, rp.Start().Impl().(*dentry), &toDrop, &toDropIno)
	if err != nil {
		fs.mu.Unlock()
		return err
	}
	toDrop = append(toDrop, parentDir)

	if err := parentDir.inode.checkPermissions(rp.Credentials(), vfs.MayWrite|vfs.MayExec); err != nil {
		fs.mu.Unlock()
		return err
	}
	name := rp.Component()
	if name == "." || name == ".." {
		fs.mu.Unlock()
		return linuxerr.EISDIR
	}
	child, err := fs.lookupLocked(parentDir, name, &toDrop, &toDropIno)
	if err != nil {
		fs.mu.Unlock()
		return err
	}
	toDrop = append(toDrop, child)

	if err := checkDeleteSticky(rp.Credentials(), parentDir.inode, child.inode); err != nil {
		fs.mu.Unlock()
		return err
	}
	if child.inode.isDir() {
		fs.mu.Unlock()
		return linuxerr.EISDIR
	}
	if rp.MustBeDir() {
		fs.mu.Unlock()
		return linuxerr.ENOTDIR
	}
	if err := rp.Mount().CheckBeginWrite(); err != nil {
		fs.mu.Unlock()
		return err
	}
	defer rp.Mount().EndWrite()

	vfsObj := rp.VirtualFilesystem()
	mntns := vfs.MountNamespaceFromContext(ctx)
	defer mntns.DecRef(ctx)
	if err := vfsObj.PrepareDeleteDentry(mntns, &child.vfsd); err != nil {
		fs.mu.Unlock()
		return err
	}

	// Defer on-disk inode free to child.inode.DecRef when last reference closes.
	now := fs.now()
	_, remLinks, parentDI, err := fs.image.Unlink(parentDir.inode.ino, name, false /* freeIfZero */, now)
	if err != nil {
		vfsObj.AbortDeleteDentry(&child.vfsd)
		fs.mu.Unlock()
		return err
	}

	delete(parentDir.childMap, name)
	fs.lruRemoveLocked(child)
	toDrop = append(toDrop, child) // drop tree ref outside fs.mu
	child.inode.mu.Lock()
	child.inode.nlink = remLinks
	child.inode.ctime = now
	if remLinks == 0 {
		child.inode.unlinked = true
	}
	child.inode.mu.Unlock()
	parentDir.inode.applyDiskMeta(parentDI)
	toDecRef = vfsObj.CommitDeleteDentry(ctx, &child.vfsd)
	fs.mu.Unlock()

	vfs.InotifyRemoveChild(ctx, &child.inode.watches, &parentDir.inode.watches, name)
	return nil
}

// RmdirAt implements vfs.FilesystemImpl.RmdirAt.
func (fs *filesystem) RmdirAt(ctx context.Context, rp *vfs.ResolvingPath) error {
	if fs.readOnly {
		return linuxerr.EROFS
	}
	var toDecRef []refs.RefCounter
	var toDrop []*dentry
	var toDropIno []*inode
	defer func() {
		dropDentries(ctx, toDrop)
		dropInodes(ctx, toDropIno)
		for _, r := range toDecRef {
			r.DecRef(ctx)
		}
	}()

	fs.mu.Lock()
	parentDir, err := fs.walkParentDirLocked(ctx, rp, rp.Start().Impl().(*dentry), &toDrop, &toDropIno)
	if err != nil {
		fs.mu.Unlock()
		return err
	}
	toDrop = append(toDrop, parentDir)

	if err := parentDir.inode.checkPermissions(rp.Credentials(), vfs.MayWrite|vfs.MayExec); err != nil {
		fs.mu.Unlock()
		return err
	}
	name := rp.Component()
	if name == "." {
		fs.mu.Unlock()
		return linuxerr.EINVAL
	}
	if name == ".." {
		fs.mu.Unlock()
		return linuxerr.ENOTEMPTY
	}
	child, err := fs.lookupLocked(parentDir, name, &toDrop, &toDropIno)
	if err != nil {
		fs.mu.Unlock()
		return err
	}
	toDrop = append(toDrop, child)

	if err := checkDeleteSticky(rp.Credentials(), parentDir.inode, child.inode); err != nil {
		fs.mu.Unlock()
		return err
	}
	if !child.inode.isDir() {
		fs.mu.Unlock()
		return linuxerr.ENOTDIR
	}
	if err := rp.Mount().CheckBeginWrite(); err != nil {
		fs.mu.Unlock()
		return err
	}
	defer rp.Mount().EndWrite()

	vfsObj := rp.VirtualFilesystem()
	mntns := vfs.MountNamespaceFromContext(ctx)
	defer mntns.DecRef(ctx)
	if err := vfsObj.PrepareDeleteDentry(mntns, &child.vfsd); err != nil {
		fs.mu.Unlock()
		return err
	}

	now := fs.now()
	_, parentDI, err := fs.image.RemoveDir(parentDir.inode.ino, name, false /* freeIfZero */, now)
	if err != nil {
		vfsObj.AbortDeleteDentry(&child.vfsd)
		fs.mu.Unlock()
		return err
	}

	delete(parentDir.childMap, name)
	fs.lruRemoveLocked(child)
	toDrop = append(toDrop, child) // drop tree ref outside fs.mu
	child.inode.mu.Lock()
	child.inode.nlink = 0
	child.inode.ctime = now
	child.inode.unlinked = true
	child.inode.mu.Unlock()
	parentDir.inode.applyDiskMeta(parentDI)
	toDecRef = vfsObj.CommitDeleteDentry(ctx, &child.vfsd)
	fs.mu.Unlock()

	parentDir.inode.watches.Notify(ctx, name, linux.IN_DELETE|linux.IN_ISDIR, 0, vfs.InodeEvent, true)
	return nil
}

// RenameAt implements vfs.FilesystemImpl.RenameAt.
func (fs *filesystem) RenameAt(ctx context.Context, rp *vfs.ResolvingPath, oldParentVD vfs.VirtualDentry, oldName string, opts vfs.RenameOptions) error {
	if fs.readOnly {
		return linuxerr.EROFS
	}
	if opts.Flags&^(linux.RENAME_NOREPLACE|linux.RENAME_EXCHANGE) != 0 {
		return linuxerr.EINVAL
	}
	if opts.Flags&(linux.RENAME_NOREPLACE|linux.RENAME_EXCHANGE) == linux.RENAME_NOREPLACE|linux.RENAME_EXCHANGE {
		return linuxerr.EINVAL
	}
	exchange := opts.Flags&linux.RENAME_EXCHANGE != 0
	if rp.Mount() != oldParentVD.Mount() {
		return linuxerr.EXDEV
	}

	var toDecRef []refs.RefCounter
	var toDrop []*dentry
	var toDropIno []*inode
	defer func() {
		dropDentries(ctx, toDrop)
		dropInodes(ctx, toDropIno)
		for _, r := range toDecRef {
			r.DecRef(ctx)
		}
	}()

	fs.mu.Lock()
	newParentDir, err := fs.walkParentDirLocked(ctx, rp, rp.Start().Impl().(*dentry), &toDrop, &toDropIno)
	if err != nil {
		fs.mu.Unlock()
		return err
	}
	toDrop = append(toDrop, newParentDir)

	newName := rp.Component()
	if len(newName) > ext4.MaxNameLen {
		fs.mu.Unlock()
		return linuxerr.ENAMETOOLONG
	}
	if oldName == "." || oldName == ".." || newName == "." || newName == ".." {
		fs.mu.Unlock()
		if opts.Flags&linux.RENAME_NOREPLACE != 0 {
			return linuxerr.EEXIST
		}
		return linuxerr.EBUSY
	}
	oldParentDir := oldParentVD.Dentry().Impl().(*dentry)
	if err := oldParentDir.inode.checkPermissions(rp.Credentials(), vfs.MayWrite|vfs.MayExec); err != nil {
		fs.mu.Unlock()
		return err
	}
	if err := newParentDir.inode.checkPermissions(rp.Credentials(), vfs.MayWrite|vfs.MayExec); err != nil {
		fs.mu.Unlock()
		return err
	}

	src, err := fs.lookupLocked(oldParentDir, oldName, &toDrop, &toDropIno)
	if err != nil {
		fs.mu.Unlock()
		return err
	}
	toDrop = append(toDrop, src)

	if err := checkDeleteSticky(rp.Credentials(), oldParentDir.inode, src.inode); err != nil {
		fs.mu.Unlock()
		return err
	}
	if opts.MustBeDir && !src.inode.isDir() {
		fs.mu.Unlock()
		return linuxerr.ENOTDIR
	}
	if src.inode.isDir() && genericIsAncestorDentry(fs, src, newParentDir) {
		fs.mu.Unlock()
		return linuxerr.EINVAL
	}

	var dst *dentry
	if existing, err := fs.lookupLocked(newParentDir, newName, &toDrop, &toDropIno); err == nil {
		dst = existing
		toDrop = append(toDrop, dst)
		if opts.Flags&linux.RENAME_NOREPLACE != 0 {
			fs.mu.Unlock()
			return linuxerr.EEXIST
		}
		if err := checkDeleteSticky(rp.Credentials(), newParentDir.inode, dst.inode); err != nil {
			fs.mu.Unlock()
			return err
		}
		if exchange {
			if dst.inode.isDir() && genericIsAncestorDentry(fs, dst, oldParentDir) {
				fs.mu.Unlock()
				return linuxerr.EINVAL
			}
			if rp.MustBeDir() && !dst.inode.isDir() {
				fs.mu.Unlock()
				return linuxerr.ENOTDIR
			}
		} else if rp.MustBeDir() && !dst.inode.isDir() {
			fs.mu.Unlock()
			return linuxerr.ENOTDIR
		}
		if dst.inode == src.inode {
			fs.mu.Unlock()
			return nil
		}
	} else if !linuxerr.Equals(linuxerr.ENOENT, err) {
		fs.mu.Unlock()
		return err
	} else if exchange {
		fs.mu.Unlock()
		return linuxerr.ENOENT
	} else if rp.MustBeDir() && !src.inode.isDir() {
		fs.mu.Unlock()
		return linuxerr.ENOTDIR
	}

	if err := rp.Mount().CheckBeginWrite(); err != nil {
		fs.mu.Unlock()
		return err
	}
	defer rp.Mount().EndWrite()

	vfsObj := rp.VirtualFilesystem()
	mntns := vfs.MountNamespaceFromContext(ctx)
	defer mntns.DecRef(ctx)
	var dstVFSD *vfs.Dentry
	if dst != nil {
		dstVFSD = &dst.vfsd
	}
	handle, err := vfsObj.PrepareRenameDentry(mntns, &src.vfsd, dstVFSD)
	if err != nil {
		fs.mu.Unlock()
		return err
	}

	if exchange {
		if err := fs.image.Exchange(oldParentDir.inode.ino, oldName, newParentDir.inode.ino, newName, fs.now()); err != nil {
			vfsObj.AbortRenameDentry(&handle, &src.vfsd, dstVFSD)
			fs.mu.Unlock()
			return err
		}
		vfsObj.RenameBegin(&handle)
		if oldParentDir.childMap == nil {
			oldParentDir.childMap = make(map[string]*dentry)
		}
		if newParentDir.childMap == nil {
			newParentDir.childMap = make(map[string]*dentry)
		}
		genericSetParentAndName(fs, src, newParentDir, newName)
		genericSetParentAndName(fs, dst, oldParentDir, oldName)
		newParentDir.childMap[newName] = src
		oldParentDir.childMap[oldName] = dst
		fs.lruTouchLocked(src)
		fs.lruTouchLocked(dst)
		oldParentDir.inode.refreshNonDataFromDisk()
		if newParentDir != oldParentDir {
			newParentDir.inode.refreshNonDataFromDisk()
		}
		src.inode.refreshNonDataFromDisk()
		dst.inode.refreshNonDataFromDisk()
		vfsObj.CommitRenameExchangeDentry(&handle, &src.vfsd, dstVFSD)
		fs.mu.Unlock()

		vfs.InotifyRename(ctx, &src.inode.watches, &oldParentDir.inode.watches, &newParentDir.inode.watches, oldName, newName, src.inode.isDir())
		vfs.InotifyRename(ctx, &dst.inode.watches, &newParentDir.inode.watches, &oldParentDir.inode.watches, newName, oldName, dst.inode.isDir())
		return nil
	}

	_, replacedZero, err := fs.image.Rename(oldParentDir.inode.ino, oldName, newParentDir.inode.ino, newName, false /* freeReplacedIfZero */, fs.now())
	if err != nil {
		vfsObj.AbortRenameDentry(&handle, &src.vfsd, dstVFSD)
		fs.mu.Unlock()
		return err
	}

	vfsObj.RenameBegin(&handle)
	delete(oldParentDir.childMap, oldName)
	if dst != nil {
		delete(newParentDir.childMap, newName)
		fs.lruRemoveLocked(dst)
		toDrop = append(toDrop, dst)
		dst.inode.mu.Lock()
		if replacedZero {
			dst.inode.nlink = 0
			dst.inode.unlinked = true
		} else if dst.inode.nlink > 0 {
			dst.inode.nlink--
		}
		dst.inode.mu.Unlock()
	}
	if newParentDir.childMap == nil {
		newParentDir.childMap = make(map[string]*dentry)
	}
	if newParentDir != oldParentDir {
		newParentDir.IncRef()
		toDrop = append(toDrop, oldParentDir)
	}
	genericSetParentAndName(fs, src, newParentDir, newName)
	newParentDir.childMap[newName] = src
	fs.lruTouchLocked(src)
	oldParentDir.inode.refreshNonDataFromDisk()
	if newParentDir != oldParentDir {
		newParentDir.inode.refreshNonDataFromDisk()
	}
	src.inode.refreshNonDataFromDisk()
	toDecRef = vfsObj.CommitRenameReplaceDentry(ctx, &handle, &src.vfsd, dstVFSD)
	fs.mu.Unlock()

	vfs.InotifyRename(ctx, &src.inode.watches, &oldParentDir.inode.watches, &newParentDir.inode.watches, oldName, newName, src.inode.isDir())
	return nil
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

// MountOptions implements vfs.FilesystemImpl.MountOptions.
func (fs *filesystem) MountOptions() string {
	return fs.mopts
}
