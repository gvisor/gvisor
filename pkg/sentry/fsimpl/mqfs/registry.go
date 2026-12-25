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
	"gvisor.dev/gvisor/pkg/sentry/kernel/mq"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

const (
	maxCachedDentries = 1000
)

// RegistryImpl implements mq.RegistryImpl. It implements the interface using
// the message queue filesystem, and is provided to mq.Registry at
// initialization.
//
// RegistryImpl is not thread-safe, so it is the responsibility of the user
// (the containing mq.Registry) to protect using a lock.
//
// Lock ordering: mq.Registry.mu -> kernfs.Filesystem.mu.
//
// +stateify savable
type RegistryImpl struct {
	// root is the root dentry of the mq filesystem. Queue dentries are
	// looked up, inserted, and unlinked as children of root.
	//
	// We hold a reference on root and release when the registry is destroyed.
	root *kernfs.Dentry

	// fs is the filesystem backing this registry, used mainly to initialize
	// new inodes.
	fs *filesystem

	// mount is the mount point used for this filesystem.
	mount *vfs.Mount
}

// NewRegistryImpl returns a new, initialized RegistryImpl, and takes a
// reference on root.
func NewRegistryImpl(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials) (*RegistryImpl, error) {
	devMinor, err := vfsObj.GetAnonBlockDevMinor()
	if err != nil {
		return nil, err
	}

	fs := &filesystem{
		devMinor:   devMinor,
		Filesystem: kernfs.Filesystem{MaxCachedDentries: maxCachedDentries},
	}
	fs.VFSFilesystem().Init(vfsObj, &FilesystemType{}, fs)
	vfsfs := fs.VFSFilesystem()
	// NewDisconnectedMount will obtain a ref on dentry and vfsfs which is
	// transferred to mount. vfsfs was initiated with 1 ref already. So get rid
	// of the extra ref.
	defer vfsfs.DecRef(ctx)

	// dentry is initialized with 1 ref which is transferred to fs.
	var dentry kernfs.Dentry
	dentry.InitRoot(&fs.Filesystem, fs.newRootInode(ctx, creds))

	mount := vfsObj.NewDisconnectedMount(vfsfs, dentry.VFSDentry(), &vfs.MountOptions{LandlockUnnameable: true})

	return &RegistryImpl{
		root:  &dentry,
		fs:    fs,
		mount: mount,
	}, nil
}

// Get implements mq.RegistryImpl.Get.
func (r *RegistryImpl) Get(ctx context.Context, name string, access mq.AccessType, block bool, flags uint32, action mq.ExistingQueueAction) (*vfs.FileDescription, bool, error) {
	d, err := r.root.LookupChild(ctx, name)
	if err != nil {
		return nil, false, nil
	}
	defer d.DecRef(ctx)

	// A child of root may be a synthetic mountpoint directory, which
	// Filesystem.MkdirAt creates without adding it to the root inode.
	qInode, ok := d.Inode().(*queueInode)
	if !ok {
		if d.Inode().Mode().IsDir() {
			return nil, false, linuxerr.EISDIR
		}
		return nil, false, linuxerr.EACCES
	}
	creds := auth.CredentialsFromContext(ctx)
	if err := qInode.CheckPermissions(ctx, creds, perm(access)); err != nil {
		return nil, false, err
	}
	if action == mq.CheckExistingQueue {
		return nil, true, nil
	}

	truncateDenied, err := r.checkLandlockOpen(ctx, creds, d, access)
	if err != nil {
		return nil, false, err
	}
	view, err := mq.NewView(qInode.queue, access, block)
	if err != nil {
		return nil, false, err
	}
	fd, err := r.newFD(ctx, d, qInode, view, flags, truncateDenied)
	if err != nil {
		return nil, false, err
	}
	return fd, true, nil
}

// New implements mq.RegistryImpl.New.
func (r *RegistryImpl) New(ctx context.Context, name string, q *mq.Queue, access mq.AccessType, block bool, perm linux.FileMode, flags uint32) (*vfs.FileDescription, error) {
	creds := auth.CredentialsFromContext(ctx)
	view, err := mq.NewView(q, access, block)
	if err != nil {
		return nil, err
	}

	root := r.root.Inode().(*rootInode)
	qInode := r.fs.newQueueInode(ctx, creds, q, perm).(*queueInode)
	d, err := r.root.InsertChild(ctx, name, qInode, func() error {
		return root.Insert(name, qInode)
	})
	if err != nil {
		qInode.DecRef(ctx)
		return nil, err
	}
	defer d.DecRef(ctx)

	// As on Linux, the queue is created before the open is checked, so the
	// queue remains if Landlock denies the open.
	truncateDenied, err := r.checkLandlockOpen(ctx, creds, d, access)
	if err != nil {
		return nil, err
	}
	fd, err := r.newFD(ctx, d, qInode, view, flags, truncateDenied)
	if err != nil {
		if uerr := r.root.UnlinkChild(ctx, name, qInode); uerr != nil {
			ctx.Warningf("mqfs: failed to remove queue %q after a failed open: %v", name, uerr)
		}
		return nil, err
	}
	return fd, nil
}

// Unlink implements mq.RegistryImpl.Unlink.
func (r *RegistryImpl) Unlink(ctx context.Context, name string) error {
	creds := auth.CredentialsFromContext(ctx)
	if err := r.root.Inode().CheckPermissions(ctx, creds, vfs.MayWrite|vfs.MayExec); err != nil {
		return err
	}

	root := r.root.Inode().(*rootInode)
	inode, err := root.Lookup(ctx, name)
	if err != nil {
		return err
	}
	defer inode.DecRef(ctx)
	if err := vfs.CheckDeleteSticky(creds, root.Mode(), root.UID(), inode.UID(), inode.GID()); err != nil {
		return err
	}
	// UnlinkChild returns EBUSY if a mount uses the child dentry as a mount
	// point in the mount namespace of the caller. Otherwise, it removes the
	// queue inode and the child dentry so that path lookups do not find the
	// removed queue.
	return r.root.UnlinkChild(ctx, name, inode)
}

// Destroy implements mq.RegistryImpl.Destroy.
func (r *RegistryImpl) Destroy(ctx context.Context) {
	r.root.DecRef(ctx)
	r.mount.DecRef(ctx)
}

// checkLandlockOpen checks that the Landlock domain of creds allows opening
// the queue at d with access. If the open is writable, it returns whether the
// domain denies LANDLOCK_ACCESS_FS_TRUNCATE on the queue. The check applies
// the rules on d and on the root of the filesystem, and stops there, since
// r.mount has no parent. Rules can name these files only through a mount of
// the filesystem at a path.
//
// Preconditions: d is a dentry of r's filesystem. The caller holds a
// reference on d.
func (r *RegistryImpl) checkLandlockOpen(ctx context.Context, creds *auth.Credentials, d *kernfs.Dentry, access mq.AccessType) (bool, error) {
	vd := vfs.MakeVirtualDentry(r.mount, d.VFSDentry())
	return vfs.LandlockDomainOf(creds).CheckFileOpen(ctx, vd, landlockAccessFS(access), access != mq.ReadOnly, nil /* deferred */)
}

// newFD returns a new file description backed by the given dentry, inode, and
// queue view. If truncateDenied, the file description must not truncate the
// queue (see checkLandlockOpen).
func (r *RegistryImpl) newFD(ctx context.Context, d *kernfs.Dentry, inode *queueInode, view mq.View, flags uint32, truncateDenied bool) (*vfs.FileDescription, error) {
	fd := &queueFD{queue: view}
	if err := fd.Init(r.mount, d, inode.queue, inode.Locks(), flags, auth.CredentialsFromContext(ctx)); err != nil {
		return nil, err
	}
	if truncateDenied {
		fd.vfsfd.SetLandlockDeniedAccess(linux.LANDLOCK_ACCESS_FS_TRUNCATE)
	}
	return &fd.vfsfd, nil
}

// landlockAccessFS returns the Landlock filesystem rights that opening a queue
// with access needs.
func landlockAccessFS(access mq.AccessType) uint64 {
	switch access {
	case mq.ReadWrite:
		return linux.LANDLOCK_ACCESS_FS_READ_FILE | linux.LANDLOCK_ACCESS_FS_WRITE_FILE
	case mq.WriteOnly:
		return linux.LANDLOCK_ACCESS_FS_WRITE_FILE
	default:
		return linux.LANDLOCK_ACCESS_FS_READ_FILE
	}
}

// perm returns a permission mask created using given flags.
func perm(access mq.AccessType) vfs.AccessTypes {
	switch access {
	case mq.ReadWrite:
		return vfs.MayRead | vfs.MayWrite
	case mq.WriteOnly:
		return vfs.MayWrite
	case mq.ReadOnly:
		return vfs.MayRead
	default:
		return 0 // Can't happen, see NewView.
	}
}
