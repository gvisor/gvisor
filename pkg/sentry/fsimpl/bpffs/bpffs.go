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

// Package bpffs implements the BPF filesystem (bpffs), which stores pinned
// eBPF objects. It is analogous to Linux's kernel/bpf/inode.c.
//
// bpffs is not mounted automatically; userspace mounts it explicitly (usually
// at /sys/fs/bpf, which sysfs exposes as an empty mountpoint directory).
// Directories may be created with mkdir(2), and objects are inserted only by
// the bpf(2) BPF_OBJ_PIN command. Ordinary file creation is rejected, as is
// mknod(2).
package bpffs

import (
	"strconv"
	"strings"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// Name is the default filesystem name.
const Name = "bpf"

// bpffsMagic is the filesystem magic reported by statfs(2), from
// include/uapi/linux/magic.h:BPF_FS_MAGIC.
const bpffsMagic = 0xCAFE4A11

// sIALLUGO mirrors Linux's S_IALLUGO: any of the set[ug]id, sticky or
// world-accessible mode bits.
const sIALLUGO = linux.S_ISUID | linux.S_ISGID | linux.S_ISVTX | 0777

// FilesystemType implements vfs.FilesystemType.
//
// +stateify savable
type FilesystemType struct{}

// Name implements vfs.FilesystemType.Name.
func (FilesystemType) Name() string {
	return Name
}

// Release implements vfs.FilesystemType.Release.
func (FilesystemType) Release(ctx context.Context) {}

// parseMountUint accepts decimal, octal and hexadecimal IDs, but not Go's
// binary literals, 0o prefix or digit separators. Modes are always octal.
func parseMountUint(s string, base int) (uint64, error) {
	s = strings.TrimPrefix(s, "+")
	s = strings.TrimSuffix(s, "\n")
	if base == 0 {
		switch {
		case strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X"):
			s, base = s[2:], 16
		case strings.HasPrefix(s, "0"):
			base = 8
		default:
			base = 10
		}
	}
	return strconv.ParseUint(s, base, 32)
}

// +stateify savable
type mountOptions struct {
	userns *auth.UserNamespace
	uid    auth.KUID
	gid    auth.KGID
	mode   linux.FileMode
}

// NewFilesystemConfig implements vfs.FilesystemConfigurer.NewFilesystemConfig.
func (FilesystemType) NewFilesystemConfig(creds *auth.Credentials) vfs.FilesystemConfig {
	return &mountOptions{
		userns: creds.UserNamespace,
		uid:    creds.FilesystemKUID,
		gid:    creds.FilesystemKGID,
		mode:   0777,
	}
}

// SetParam implements vfs.FilesystemConfig.SetParam.
func (o *mountOptions) SetParam(caller *auth.UserNamespace, key, value string) error {
	switch key {
	case "uid":
		n, err := parseMountUint(value, 0)
		if err != nil {
			return linuxerr.EINVAL
		}
		uid := caller.MapToKUID(auth.UID(n))
		if !uid.Ok() || (caller != o.userns && !uid.In(o.userns).Ok()) {
			return linuxerr.EINVAL
		}
		o.uid = uid
	case "gid":
		n, err := parseMountUint(value, 0)
		if err != nil {
			return linuxerr.EINVAL
		}
		gid := caller.MapToKGID(auth.GID(n))
		if !gid.Ok() || (caller != o.userns && !gid.In(o.userns).Ok()) {
			return linuxerr.EINVAL
		}
		o.gid = gid
	case "mode":
		n, err := parseMountUint(value, 8)
		if err != nil {
			return linuxerr.EINVAL
		}
		o.mode = linux.FileMode(n) & sIALLUGO
	}
	// bpffs ignores unrecognized mount options.
	return nil
}

// GetFilesystem implements vfs.FilesystemType.GetFilesystem.
func (ft FilesystemType) GetFilesystem(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, source string, opts vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	// fsopen fixes the default owner and user namespace, but the task that
	// creates the filesystem must have CAP_SYS_ADMIN in the initial namespace.
	if !opts.InternalMount && !auth.CredentialsFromContext(ctx).HasCapabilityIn(linux.CAP_SYS_ADMIN, creds.UserNamespace.Root()) {
		return nil, nil, linuxerr.EPERM
	}
	config := opts.Config
	if config == nil {
		config = ft.NewFilesystemConfig(creds)
		for key, value := range vfs.GenericParseMountOptions(opts.Data) {
			if err := config.SetParam(creds.UserNamespace, key, value); err != nil {
				return nil, nil, err
			}
		}
	}
	options := config.(*mountOptions)

	devMinor, err := vfsObj.GetAnonBlockDevMinor()
	if err != nil {
		return nil, nil, err
	}

	fs := &filesystem{
		devMinor: devMinor,
	}
	// LookupBeforeCreate ensures reserved names are checked on uncached
	// creation, not just on lookup of existing dentries.
	fs.LookupBeforeCreate = true
	fs.VFSFilesystem().InitWithSuperblock(vfsObj, &ft, fs, vfs.SuperblockOptions{Owner: creds.UserNamespace, ReadOnly: opts.ReadOnly})

	// The root directory is sticky and its permission bits come from the
	// mode= mount option (default 0777), matching Linux's bpf_fill_super().
	rootInode := fs.newDir(ctx, linux.ModeDirectory|linux.S_ISVTX|options.mode, options.uid, options.gid)
	rootD := &kernfs.Dentry{}
	rootD.InitRoot(&fs.Filesystem, rootInode)

	return fs.VFSFilesystem(), rootD.VFSDentry(), nil
}

// filesystem implements vfs.FilesystemImpl for bpffs.
//
// +stateify savable
type filesystem struct {
	kernfs.Filesystem
	devMinor uint32
}

// Release implements vfs.FilesystemImpl.Release.
func (fs *filesystem) Release(ctx context.Context) {
	fs.Filesystem.VFSFilesystem().VirtualFilesystem().PutAnonBlockDevMinor(fs.devMinor)
	fs.Filesystem.Release(ctx)
	if root := fs.RootDentry(); root != nil {
		if d, ok := root.Inode().(*dir); ok {
			d.destroyTree(ctx)
		}
	}
}

// MountOptions implements vfs.FilesystemImpl.MountOptions.
func (fs *filesystem) MountOptions() string {
	return fs.MountOptionsAt(fs.RootDentry().VFSDentry())
}

// MountOptionsAt reports ownership and permissions at this mount's root.
func (fs *filesystem) MountOptionsAt(d *vfs.Dentry) string {
	root := d.Impl().(*kernfs.Dentry).Inode()
	var opts []string
	if uid := root.UID(); uid != auth.RootKUID {
		opts = append(opts, "uid="+strconv.FormatUint(uint64(uid), 10))
	}
	if gid := root.GID(); gid != auth.RootKGID {
		opts = append(opts, "gid="+strconv.FormatUint(uint64(gid), 10))
	}
	if mode := root.Mode() & sIALLUGO &^ linux.S_ISVTX; mode != 0777 {
		opts = append(opts, "mode="+strconv.FormatUint(uint64(mode), 8))
	}
	return strings.Join(opts, ",")
}

// SetStatAt implements vfs.FilesystemImpl.SetStatAt.
func (fs *filesystem) SetStatAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.SetStatOptions) error {
	return fs.Filesystem.SetStatAtWithMountWrite(ctx, rp, opts)
}

// newDir creates a new bpffs directory inode.
func (fs *filesystem) newDir(ctx context.Context, mode linux.FileMode, uid auth.KUID, gid auth.KGID) kernfs.Inode {
	d := &dir{
		fs: fs,
	}
	d.InodeAttrs.InitWithIDs(ctx, uid, gid, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), mode)
	d.OrderedChildren.Init(kernfs.OrderedChildrenOptions{Writable: true})
	return d
}

// ProgramOf checks the requested access and returns the program pinned at vd.
func ProgramOf(ctx context.Context, creds *auth.Credentials, vd vfs.VirtualDentry, access vfs.AccessTypes) (*ebpf.Program, error) {
	kd, ok := vd.Dentry().Impl().(*kernfs.Dentry)
	if !ok {
		if err := vfs.CheckResolvedInodePermissions(ctx, creds, vd, access); err != nil {
			return nil, err
		}
		return nil, linuxerr.EACCES
	}
	inode := kd.Inode()
	if err := vd.Mount().Filesystem().CheckSuperblockAccess(access, inode.Mode()); err != nil {
		return nil, err
	}
	if err := inode.CheckPermissions(ctx, creds, access); err != nil {
		return nil, err
	}
	p, ok := inode.(*progInode)
	if !ok {
		return nil, linuxerr.EACCES
	}
	p.InodeAttrs.TouchAtime(ctx, vd.Mount())
	return p.program, nil
}

// PinProgram creates a pin at leaf, a single name in parentVD that may have a trailing slash.
func PinProgram(ctx context.Context, creds *auth.Credentials, parentVD vfs.VirtualDentry, leaf fspath.Path, prog *ebpf.Program, mode linux.FileMode) error {
	if kd, ok := parentVD.Dentry().Impl().(*kernfs.Dentry); ok {
		if d, ok := kd.Inode().(*dir); ok {
			return d.pinProgram(ctx, creds, parentVD, leaf, prog, mode)
		}
	}
	// Linux checks the final name and mount writability before requiring bpffs.
	mustBeDir := leaf.Dir
	leaf.Dir = false
	mnt := parentVD.Mount()
	child, err := mnt.Filesystem().VirtualFilesystem().GetDentryAt(ctx, creds, &vfs.PathOperation{
		Root: parentVD, Start: parentVD, Path: leaf,
	}, &vfs.GetDentryOptions{})
	if err == nil {
		child.DecRef(ctx)
		return linuxerr.EEXIST
	}
	if !linuxerr.Equals(linuxerr.ENOENT, err) || mustBeDir {
		return err
	}
	if err := mnt.CheckBeginWrite(); err != nil {
		return err
	}
	mnt.EndWrite()
	return linuxerr.EPERM
}

func (d *dir) pinProgram(ctx context.Context, creds *auth.Credentials, parentVD vfs.VirtualDentry, leaf fspath.Path, prog *ebpf.Program, mode linux.FileMode) error {
	return d.fs.CreateRegularFileInDirectory(ctx, creds, parentVD, leaf, func() (kernfs.Inode, error) {
		gid, mode := d.childGroupAndMode(creds, linux.ModeRegular|mode)
		child, err := d.OrderedChildren.Inserter(leaf.Begin.String(), func() kernfs.Inode {
			p := &progInode{program: prog}
			p.InodeAttrs.InitWithIDs(ctx, creds.FilesystemKUID, gid, linux.UNNAMED_MAJOR, d.fs.devMinor, d.fs.NextIno(), mode)
			return p
		})
		if err != nil {
			return nil, err
		}
		d.InodeAttrs.TouchCMtime(ctx)
		return child, nil
	})
}

// +stateify savable
type implStatFS struct{}

// StatFS implements kernfs.Inode.StatFS.
func (*implStatFS) StatFS(context.Context, *vfs.Filesystem) (linux.Statfs, error) {
	return vfs.GenericStatFS(bpffsMagic), nil
}

// dir is a bpffs directory inode.
//
// +stateify savable
type dir struct {
	kernfs.InodeAttrs
	kernfs.InodeNoopRefCount
	kernfs.InodeAlwaysValid
	kernfs.InodeNotAnonymous
	kernfs.InodeNotSymlink
	kernfs.InodeWatches
	inodeDentries
	implStatFS
	kernfs.OrderedChildren

	locks vfs.FileLocks

	// fs is the filesystem containing this directory. Immutable.
	fs *filesystem
}

var _ kernfs.Inode = (*dir)(nil)

// Keep implements kernfs.Inode.Keep.
func (*dir) Keep() bool {
	return true
}

// destroyTree destroys d's children and recursively destroys all descendant
// directories.
func (d *dir) destroyTree(ctx context.Context) {
	var children []*dir
	d.OrderedChildren.ForEachChild(func(_ string, child kernfs.Inode) {
		if childDir, ok := child.(*dir); ok {
			children = append(children, childDir)
		}
	})
	d.OrderedChildren.Destroy(ctx)
	for _, child := range children {
		child.destroyTree(ctx)
	}
}

// Open implements kernfs.Inode.Open.
func (d *dir) Open(ctx context.Context, rp *vfs.ResolvingPath, kd *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	opts.Flags &= linux.O_ACCMODE | linux.O_CREAT | linux.O_EXCL | linux.O_TRUNC |
		linux.O_DIRECTORY | linux.O_NOFOLLOW | linux.O_NONBLOCK | linux.O_NOCTTY
	fd := &kernfs.GenericDirectoryFD{}
	if err := fd.Init(&d.OrderedChildren, &d.locks, &opts, kernfs.GenericDirectoryFDOptions{SeekEnd: kernfs.SeekEndStaticEntries}); err != nil {
		return nil, err
	}
	vfsfd := fd.VFSFileDescription()
	if err := vfsfd.Init(fd, opts.Flags, rp.Credentials(), rp.Mount(), kd.VFSDentry(), &vfs.FileDescriptionOptions{UseDentryMetadata: true}); err != nil {
		return nil, err
	}
	return vfsfd, nil
}

// NewFile implements kernfs.Inode.NewFile. bpffs does not support creating
// regular files; objects are only created by BPF_OBJ_PIN.
func (*dir) NewFile(context.Context, string, vfs.OpenOptions) (kernfs.Inode, error) {
	return nil, linuxerr.EACCES
}

// childGroupAndMode returns the group ID and mode to use for a child of d.
// If d is setgid, the child inherits d's group ID, and directory children
// also inherit the setgid bit.
func (d *dir) childGroupAndMode(creds *auth.Credentials, mode linux.FileMode) (auth.KGID, linux.FileMode) {
	if d.InodeAttrs.Mode()&linux.S_ISGID == 0 {
		return creds.FilesystemKGID, mode
	}
	if mode.IsDir() {
		mode |= linux.S_ISGID
	}
	return d.GID(), mode
}

// NewDir implements kernfs.Inode.NewDir.
func (d *dir) NewDir(ctx context.Context, name string, opts vfs.MkdirOptions) (kernfs.Inode, error) {
	creds := auth.CredentialsFromContext(ctx)
	gid, mode := d.childGroupAndMode(creds, (opts.Mode&sIALLUGO)|linux.ModeDirectory)
	child, err := d.OrderedChildren.Inserter(name, func() kernfs.Inode {
		return d.fs.newDir(ctx, mode, creds.FilesystemKUID, gid)
	})
	if err != nil {
		return nil, err
	}
	d.InodeAttrs.IncLinks(1)
	d.InodeAttrs.TouchCMtime(ctx)
	return child, nil
}

// NewLink implements kernfs.Inode.NewLink, creating a hard link to a pinned
// object, consistent with simple_link in Linux's bpf_dir_iops.
func (d *dir) NewLink(ctx context.Context, name string, target kernfs.Inode) (kernfs.Inode, error) {
	links, ok := target.(linkCounter)
	if !ok || target.Mode().IsDir() {
		return nil, linuxerr.EPERM
	}
	if links.Links() == 0 {
		return nil, linuxerr.ENOENT
	}
	if err := d.OrderedChildren.Insert(name, target); err != nil {
		return nil, err
	}
	links.IncLinks(1)
	now := d.InodeAttrs.TouchCMtime(ctx)
	links.SetCtime(now)
	return target, nil
}

// NewSymlink implements kernfs.Inode.NewSymlink.
func (d *dir) NewSymlink(ctx context.Context, name, target string) (kernfs.Inode, error) {
	creds := auth.CredentialsFromContext(ctx)
	gid, _ := d.childGroupAndMode(creds, linux.ModeSymlink|0777)
	inode, err := d.OrderedChildren.Inserter(name, func() kernfs.Inode {
		symlink := &symlinkInode{}
		symlink.Init(ctx, &auth.Credentials{FilesystemKUID: creds.FilesystemKUID, FilesystemKGID: gid}, linux.UNNAMED_MAJOR, d.fs.devMinor, d.fs.NextIno(), target)
		return symlink
	})
	if err != nil {
		return nil, err
	}
	d.InodeAttrs.TouchCMtime(ctx)
	return inode, nil
}

// +stateify savable
type symlinkInode struct {
	kernfs.StaticSymlink
	inodeDentries
	kernfs.InodeLinkCountedWatches
}

var _ kernfs.Inode = (*symlinkInode)(nil)

// Keep implements kernfs.Inode.Keep.
func (*symlinkInode) Keep() bool {
	return true
}

// SetStat implements kernfs.Inode.SetStat.
func (s *symlinkInode) SetStat(ctx context.Context, fs *vfs.Filesystem, creds *auth.Credentials, opts vfs.SetStatOptions) error {
	return s.InodeAttrs.SetStat(ctx, fs, creds, opts)
}

// StatFS implements kernfs.Inode.StatFS.
func (*symlinkInode) StatFS(context.Context, *vfs.Filesystem) (linux.Statfs, error) {
	return vfs.GenericStatFS(bpffsMagic), nil
}

// NewNode implements kernfs.Inode.NewNode. bpffs does not support mknod(2).
func (*dir) NewNode(context.Context, string, vfs.MknodOptions) (kernfs.Inode, error) {
	return nil, linuxerr.EPERM
}

// Unlink implements kernfs.Inode.Unlink.
func (d *dir) Unlink(ctx context.Context, name string, child kernfs.Inode) error {
	if err := d.OrderedChildren.Unlink(ctx, name, child); err != nil {
		return err
	}
	now := d.InodeAttrs.TouchCMtime(ctx)
	d.dropLinks(child, now)
	return nil
}

// RmDir implements kernfs.Inode.RmDir.
func (d *dir) RmDir(ctx context.Context, name string, child kernfs.Inode) error {
	if err := d.OrderedChildren.RmDir(ctx, name, child); err != nil {
		return err
	}
	d.InodeAttrs.DecLinks()
	now := d.InodeAttrs.TouchCMtime(ctx)
	d.dropLinks(child, now)
	return nil
}

// Rename implements kernfs.Inode.Rename.
func (d *dir) Rename(ctx context.Context, oldName, newName string, child, dstDir kernfs.Inode) error {
	return d.RenameReplace(ctx, oldName, newName, child, dstDir, nil)
}

// RenameReplace moves child and accounts for the existing destination, if any.
func (d *dir) RenameReplace(ctx context.Context, oldName, newName string, child, dstDir, replaced kernfs.Inode) error {
	dst, ok := dstDir.(*dir)
	if !ok {
		return linuxerr.EXDEV
	}
	if err := d.OrderedChildren.RenameReplacing(oldName, newName, child, dst, replaced); err != nil {
		return err
	}
	if child.Mode().IsDir() {
		switch {
		case replaced != nil:
			d.InodeAttrs.DecLinks()
		case d != dst:
			d.InodeAttrs.DecLinks()
			dst.InodeAttrs.IncLinks(1)
		}
	}
	now := d.InodeAttrs.TouchCMtime(ctx)
	if d != dst {
		now = dst.InodeAttrs.TouchCMtime(ctx)
	}
	if moved, ok := child.(linkCounter); ok {
		moved.SetCtime(now)
	}
	if replaced != nil {
		d.dropLinks(replaced, now)
	}
	return nil
}

// Lookup implements kernfs.Inode.Lookup.
func (d *dir) Lookup(ctx context.Context, name string) (kernfs.Inode, error) {
	// Linux's bpf_lookup() reserves names containing dots when any
	// permission or special mode bit is set on the directory.
	if d.InodeAttrs.Mode()&sIALLUGO != 0 && strings.Contains(name, ".") {
		return nil, linuxerr.EPERM
	}
	return d.OrderedChildren.Lookup(ctx, name)
}

// progInode is a bpffs object inode: a regular file inode representing
// a pinned eBPF program.
//
// +stateify savable
type progInode struct {
	kernfs.InodeAttrs
	kernfs.InodeNoopRefCount
	kernfs.InodeNotAnonymous
	kernfs.InodeNotDirectory
	kernfs.InodeNotSymlink
	kernfs.InodeWatches
	inodeDentries
	kernfs.InodeLinkCountedWatches
	implStatFS

	// program is the pinned eBPF program. It is kept alive by the inode's
	// own lifetime: kernfs dentries hold the inode, and open file
	// descriptions hold their dentries.
	//
	// Immutable.
	program *ebpf.Program
}

var _ kernfs.Inode = (*progInode)(nil)

// Keep implements kernfs.Inode.Keep.
func (*progInode) Keep() bool {
	return true
}

// Open implements kernfs.Inode.Open. Linux's bpffs_obj_fops.open
// fails with EIO: pinned objects are not opened as files; BPF_OBJ_GET
// retrieves the object from the inode directly.
func (*progInode) Open(context.Context, *vfs.ResolvingPath, *kernfs.Dentry, vfs.OpenOptions) (*vfs.FileDescription, error) {
	return nil, linuxerr.EIO
}

// +stateify savable
type inodeDentries struct {
	count        atomicbitops.Int64
	unlinkedFrom *vfs.Filesystem
}

func (i *inodeDentries) RegisterDentry(*kernfs.Dentry) {
	i.count.Add(1)
}

func (i *inodeDentries) UnregisterDentry(*kernfs.Dentry) {
	if i.count.Add(-1) == 0 && i.unlinkedFrom != nil {
		i.unlinkedFrom.DecUnlinkedInodes()
	}
}

func (i *inodeDentries) markUnlinked(fs *vfs.Filesystem) {
	i.unlinkedFrom = fs
	fs.IncUnlinkedInodes()
}

type linkCounter interface {
	IncLinks(uint32)
	DecLinks()
	Links() uint32
	SetCtime(int64)
	markUnlinked(*vfs.Filesystem)
}

func (d *dir) dropLinks(inode kernfs.Inode, now int64) {
	links, ok := inode.(linkCounter)
	if !ok {
		return
	}
	links.SetCtime(now)
	links.DecLinks()
	if inode.Mode().IsDir() {
		links.DecLinks()
	}
	if links.Links() == 0 {
		links.markUnlinked(d.fs.VFSFilesystem())
	}
}
