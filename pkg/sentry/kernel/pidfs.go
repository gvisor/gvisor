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

package kernel

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// pidfsFilesystemType implements vfs.FilesystemType for pidfs, the filesystem
// of pidfds.
//
// +stateify savable
type pidfsFilesystemType struct{}

// Name implements vfs.FilesystemType.Name.
func (pidfsFilesystemType) Name() string {
	return "pidfs"
}

// Release implements vfs.FilesystemType.Release.
func (pidfsFilesystemType) Release(ctx context.Context) {}

// GetFilesystem implements vfs.FilesystemType.GetFilesystem.
func (pidfsFilesystemType) GetFilesystem(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, source string, opts vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	panic("pidfsFilesystemType.GetFilesystem should never be called")
}

// pidfsFilesystem implements vfs.FilesystemImpl for pidfs. Each pid struct has
// one pidfs inode, which all pidfds for the pid share. Inode numbers come from
// a counter that is never reset, so they are never reused.
//
// +stateify savable
type pidfsFilesystem struct {
	kernfs.Filesystem

	devMinor uint32
}

// newPidfsMount returns a new pidfs mount.
func newPidfsMount(ctx context.Context, vfsObj *vfs.VirtualFilesystem) (*vfs.Mount, error) {
	devMinor, err := vfsObj.GetAnonBlockDevMinor()
	if err != nil {
		return nil, err
	}
	fs := &pidfsFilesystem{
		devMinor: devMinor,
	}
	fs.Filesystem.VFSFilesystem().Init(vfsObj, pidfsFilesystemType{}, fs)
	defer fs.Filesystem.VFSFilesystem().DecRef(ctx)
	// pidfds cannot be executed.
	return vfsObj.NewDisconnectedMount(fs.Filesystem.VFSFilesystem(), nil, &vfs.MountOptions{
		Flags:    vfs.MountFlags{NoExec: true},
		Internal: true,
	}), nil
}

// Release implements vfs.FilesystemImpl.Release.
func (fs *pidfsFilesystem) Release(ctx context.Context) {
	fs.Filesystem.VFSFilesystem().VirtualFilesystem().PutAnonBlockDevMinor(fs.devMinor)
	fs.Filesystem.Release(ctx)
}

// MountOptions implements vfs.FilesystemImpl.MountOptions.
func (fs *pidfsFilesystem) MountOptions() string {
	return ""
}

// PrependPath implements vfs.FilesystemImpl.PrependPath. pidfds are named
// anon_inode:[pidfd], which lsof expects.
func (fs *pidfsFilesystem) PrependPath(ctx context.Context, vfsroot, vd vfs.VirtualDentry, b *fspath.Builder) error {
	b.PrependComponent("anon_inode:[pidfd]")
	return vfs.PrependPathSyntheticError{}
}

// pidfsInode implements kernfs.Inode for pidfs.
//
// +stateify savable
type pidfsInode struct {
	kernfs.InodeAttrs
	kernfs.InodeAnonymous
	kernfs.InodeFSOwned
	kernfs.InodeNoopRefCount
	kernfs.InodeNotDirectory
	kernfs.InodeNotSymlink
	kernfs.InodeWatches

	// locks are the file locks of all pidfds for the pid struct.
	locks vfs.FileLocks

	// pid is the pid struct that the inode represents. It is immutable.
	pid *pid
}

// pidfsMode is the mode of pidfs inodes. S_IFREG lets kernfs and VFS open them
// as regular files. Stat reports the mode without the file type.
const pidfsMode = linux.S_IFREG | linux.ModeUserAll

// init initializes i as the inode for pid on the pidfs mount mnt.
func (i *pidfsInode) init(ctx context.Context, mnt *vfs.Mount, pid *pid) {
	fs := mnt.Filesystem().Impl().(*pidfsFilesystem)
	i.pid = pid
	i.InodeAttrs.InitWithIDs(ctx, auth.RootKUID, auth.RootKGID, linux.UNNAMED_MAJOR, fs.devMinor, fs.Filesystem.NextIno(), pidfsMode)
}

// Stat implements kernfs.Inode.Stat. Like for other anonymous files, it reports
// no file type, which lsof expects, and a size and block count of 0.
func (i *pidfsInode) Stat(ctx context.Context, fs *vfs.Filesystem, opts vfs.StatOptions) (linux.Statx, error) {
	stat, err := i.InodeAttrs.Stat(ctx, fs, opts)
	stat.Mode &^= linux.S_IFMT
	stat.Mask |= linux.STATX_SIZE | linux.STATX_BLOCKS
	return stat, err
}

// SetStat implements kernfs.Inode.SetStat.
func (i *pidfsInode) SetStat(ctx context.Context, fs *vfs.Filesystem, creds *auth.Credentials, opts vfs.SetStatOptions) error {
	return linuxerr.EOPNOTSUPP
}

// StatFS implements kernfs.Inode.StatFS.
func (i *pidfsInode) StatFS(ctx context.Context, fs *vfs.Filesystem) (linux.Statfs, error) {
	return vfs.GenericStatFS(linux.PIDFS_MAGIC), nil
}

// Open implements kernfs.Inode.Open. It returns a new non-thread pidfd for
// i.pid.
func (i *pidfsInode) Open(ctx context.Context, rp *vfs.ResolvingPath, d *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	// VFS also rejects this exec, because the pidfs mount is noexec, but only
	// after it opens the file. Reject exec here, before a pidfd is created, so
	// that no inotify events are generated, as in Linux.
	if opts.FileExec {
		return nil, linuxerr.EACCES
	}
	// Truncation changes the inode's attributes, which SetStat rejects.
	if opts.Flags&linux.O_TRUNC != 0 {
		return nil, linuxerr.EOPNOTSUPP
	}
	return newPIDFD(i.pid, false /* isThread */, opts.Flags, rp.Credentials(), rp.Mount(), d.VFSDentry())
}

// virtualDentry returns a new VirtualDentry for i on the pidfs mount mnt. The
// caller must call DecRef on it.
func (i *pidfsInode) virtualDentry(mnt *vfs.Mount) vfs.VirtualDentry {
	fs := mnt.Filesystem().Impl().(*pidfsFilesystem)
	d := &kernfs.Dentry{}
	d.Init(&fs.Filesystem, i)
	mnt.IncRef()
	return vfs.MakeVirtualDentry(mnt, d.VFSDentry())
}
