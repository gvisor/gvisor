// Copyright 2021 The gVisor Authors.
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

package mqfs

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// rootInode represents inode for filesystem's root directory (/dev/mqueue).
//
// +stateify savable
type rootInode struct {
	rootInodeRefs
	kernfs.InodeAlwaysValid
	kernfs.InodeAnonymous
	kernfs.InodeAttrs
	kernfs.InodeDirectoryNoNewChildren
	kernfs.InodeNotSymlink
	kernfs.InodeTemporary
	kernfs.InodeWatches
	kernfs.OrderedChildren
	kernfs.InodeFSOwned

	// attrsMu serializes attribute changes with permission checks. kernfs
	// calls into the inode with its filesystem lock held, so do not acquire
	// filesystem locks while holding attrsMu.
	attrsMu sync.Mutex `state:"nosave"`

	locks vfs.FileLocks
}

var _ kernfs.Inode = (*rootInode)(nil)

// newRootInode returns a new, initialized rootInode.
func (fs *filesystem) newRootInode(ctx context.Context, creds *auth.Credentials) kernfs.Inode {
	inode := &rootInode{}
	inode.InodeAttrs.TimestampsInSeconds = true
	inode.InodeAttrs.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), linux.ModeDirectory|linux.ModeSticky|linux.FileMode(0777))
	inode.OrderedChildren.Init(kernfs.OrderedChildrenOptions{Writable: true})
	inode.InitRefs()
	return inode
}

// Open implements kernfs.Inode.Open.
func (i *rootInode) Open(ctx context.Context, rp *vfs.ResolvingPath, d *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd, err := kernfs.NewGenericDirectoryFD(rp.Mount(), d, rp.Credentials(), &i.OrderedChildren, &i.locks, &opts, kernfs.GenericDirectoryFDOptions{
		SeekEnd: kernfs.SeekEndZero,
	})
	if err != nil {
		return nil, err
	}
	return fd.VFSFileDescription(), nil
}

// DecRef implements kernfs.Inode.DecRef.
func (i *rootInode) DecRef(ctx context.Context) {
	i.rootInodeRefs.DecRef(func() { i.Destroy(ctx) })
}

// Rename implements Inode.Rename and overrides OrderedChildren.Rename. mqueue
// filesystem allows files to be unlinked, but not renamed.
func (i *rootInode) Rename(ctx context.Context, oldname, newname string, child, dstDir kernfs.Inode) error {
	return linuxerr.EPERM
}

// CheckPermissions implements kernfs.Inode.CheckPermissions.
func (i *rootInode) CheckPermissions(ctx context.Context, creds *auth.Credentials, ats vfs.AccessTypes) error {
	i.attrsMu.Lock()
	defer i.attrsMu.Unlock()
	return i.InodeAttrs.CheckPermissions(ctx, creds, ats)
}

// checkUnlink checks directory access and the sticky bit against the same
// directory mode and owner. The caller holds a reference to child.
func (i *rootInode) checkUnlink(ctx context.Context, creds *auth.Credentials, child kernfs.Inode) error {
	i.attrsMu.Lock()
	defer i.attrsMu.Unlock()
	if err := i.InodeAttrs.CheckPermissions(ctx, creds, vfs.MayWrite|vfs.MayExec); err != nil {
		return err
	}
	return vfs.CheckDeleteSticky(creds, i.Mode(), i.UID(), child.UID(), child.GID())
}

// SetStat implements kernfs.Inode.SetStat.
func (i *rootInode) SetStat(ctx context.Context, fs *vfs.Filesystem, creds *auth.Credentials, opts vfs.SetStatOptions) error {
	i.attrsMu.Lock()
	defer i.attrsMu.Unlock()
	return i.InodeAttrs.SetStat(ctx, fs, creds, opts)
}

// StatFS implements kernfs.Inode.StatFS.
func (*rootInode) StatFS(context.Context, *vfs.Filesystem) (linux.Statfs, error) {
	return vfs.GenericStatFS(linux.MQUEUE_MAGIC), nil
}
