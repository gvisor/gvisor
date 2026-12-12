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

package proc

import (
	"bytes"
	"io"
	"strconv"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/kernel/shm"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

const shmRmidForcedName = "shm_rmid_forced"

// ScopedChild selects the IPC namespace before kernfs checks for a mount.
func (d *lazySysDir) ScopedChild(ctx context.Context, name string) kernfs.ScopedInode {
	if d.path == "kernel" && name == shmRmidForcedName {
		return d.lookupShmRmidForced(ctx)
	}
	return nil
}

func (d *lazySysDir) lookupShmRmidForced(ctx context.Context) *shmRmidForcedInode {
	ns := currentIPCNamespace(ctx, d.k)
	defer ns.DecRef(ctx)
	r := ns.ShmRegistry()
	fs := d.fs
	fs.shmSysctlMu.Lock()
	defer fs.shmSysctlMu.Unlock()
	if i := fs.shmSysctls[r]; i != nil {
		return i
	}
	if fs.shmSysctls == nil {
		fs.shmSysctls = make(map[*shm.Registry]*shmRmidForcedInode)
	}
	userNS := ns.UserNamespace()
	i := &shmRmidForcedInode{userNS: userNS, registry: r}
	uid, gid := ipcSysctlOwner(userNS)
	i.InitWithIDs(ctx, uid, gid, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), nil, 0644)
	i.cacheKey = shmRmidForcedName + "\x00" + strconv.FormatUint(i.Ino(), 10)
	fs.shmSysctls[r] = i
	r.RegisterSysctlCache(fs)
	return i
}

// ShmRegistryReleased implements shm.SysctlCache.ShmRegistryReleased.
func (fs *filesystem) ShmRegistryReleased(ctx context.Context, r *shm.Registry) {
	fs.shmSysctlMu.Lock()
	i := fs.shmSysctls[r]
	delete(fs.shmSysctls, r)
	fs.shmSysctlMu.Unlock()
	if i == nil {
		return
	}
	i.dentryMu.Lock()
	d := i.dentry
	i.dentryMu.Unlock()
	if d != nil {
		d.Invalidate(ctx)
	}
}

// IterDirents lists the dynamic IPC sysctl after the static entries.
func (d *lazySysDir) IterDirents(ctx context.Context, _ *vfs.Mount, cb vfs.IterDirentsCallback, offset, relOffset int64) (int64, error) {
	if d.path != "kernel" || relOffset != 0 {
		return offset, nil
	}
	i := d.lookupShmRmidForced(ctx)
	if err := cb.Handle(vfs.Dirent{Name: shmRmidForcedName, Type: linux.DT_REG, Ino: i.Ino(), NextOff: offset + 1}); err != nil {
		return offset, err
	}
	return offset + 1, nil
}

// +stateify savable
type shmRmidForcedInode struct {
	kernfs.DynamicBytesFile
	cacheKey string
	userNS   *auth.UserNamespace
	// registry identifies the entry without keeping the IPC namespace alive.
	registry *shm.Registry

	dentryMu sync.Mutex `state:"nosave"`
	// +checklocks:dentryMu
	dentry *kernfs.Dentry
}

// currentIPCNamespace takes a reference for the syscall caller's IPC
// namespace. VFS supervisor operations use the sandbox's root namespace.
func currentIPCNamespace(ctx context.Context, k *kernel.Kernel) *kernel.IPCNamespace {
	if ns := kernel.IPCNamespaceFromContext(ctx); ns != nil {
		return ns
	}
	ns := k.RootIPCNamespace()
	ns.IncRef()
	return ns
}

func ipcSysctlOwner(userNS *auth.UserNamespace) (auth.KUID, auth.KGID) {
	uid, gid := userNS.MapToKUID(auth.RootUID), userNS.MapToKGID(auth.RootGID)
	if !uid.Ok() {
		uid = auth.RootKUID
	}
	if !gid.Ok() {
		gid = auth.RootKGID
	}
	return uid, gid
}

// DentryCacheKey implements kernfs.ScopedInode.DentryCacheKey.
func (i *shmRmidForcedInode) DentryCacheKey() string {
	return i.cacheKey
}

// RegisterDentry implements kernfs.Inode.RegisterDentry.
func (i *shmRmidForcedInode) RegisterDentry(d *kernfs.Dentry) {
	i.dentryMu.Lock()
	i.dentry = d
	i.dentryMu.Unlock()
}

// UnregisterDentry implements kernfs.Inode.UnregisterDentry.
func (i *shmRmidForcedInode) UnregisterDentry(d *kernfs.Dentry) {
	i.dentryMu.Lock()
	if i.dentry == d {
		i.dentry = nil
	}
	i.dentryMu.Unlock()
}

// Valid implements kernfs.Inode.Valid.
func (i *shmRmidForcedInode) Valid(context.Context, *kernfs.Dentry, string) bool {
	return i.registry.RmidForcedRegistered()
}

// Stat implements kernfs.Inode.Stat.
func (i *shmRmidForcedInode) Stat(ctx context.Context, fs *vfs.Filesystem, opts vfs.StatOptions) (linux.Statx, error) {
	if !i.registry.RmidForcedRegistered() {
		return linux.Statx{}, linuxerr.ENOENT
	}
	stat, err := i.InodeAttrs.Stat(ctx, fs, opts)
	if err != nil {
		return linux.Statx{}, err
	}
	stat.Mask |= linux.STATX_SIZE | linux.STATX_BLOCKS
	stat.Blksize = 1024
	return stat, nil
}

func (i *shmRmidForcedInode) SetStat(ctx context.Context, fs *vfs.Filesystem, creds *auth.Credentials, opts vfs.SetStatOptions) error {
	if opts.Stat.Mask&(linux.STATX_MODE|linux.STATX_UID|linux.STATX_GID) != 0 {
		return linuxerr.EPERM
	}
	if opts.NeedWritePerm {
		if err := i.CheckPermissions(ctx, creds, vfs.MayWrite); err != nil {
			return err
		}
		opts.NeedWritePerm = false
	}
	return i.InodeAttrs.SetStat(ctx, fs, creds, opts)
}

// CheckPermissions implements kernfs.Inode.CheckPermissions. IPC sysctls use
// namespace root's effective UID, without a capability-based DAC override.
func (i *shmRmidForcedInode) CheckPermissions(_ context.Context, creds *auth.Credentials, ats vfs.AccessTypes) error {
	if ats.MayExec() {
		return linuxerr.EACCES
	}
	if !i.registry.RmidForcedRegistered() {
		return linuxerr.ENOENT
	}
	if ats.MayWrite() {
		uid, _ := ipcSysctlOwner(i.userNS)
		if creds.EffectiveKUID != uid {
			return linuxerr.EACCES
		}
	}
	return nil
}

// Open implements kernfs.Inode.Open.
func (i *shmRmidForcedInode) Open(_ context.Context, rp *vfs.ResolvingPath, d *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	if !i.registry.RmidForcedRegistered() {
		return nil, linuxerr.ENOENT
	}
	fd := &shmRmidForcedFD{inode: i}
	fd.LockFD.Init(i.Locks())
	if err := fd.vfsfd.Init(fd, opts.Flags, rp.Credentials(), rp.Mount(), d.VFSDentry(), &vfs.FileDescriptionOptions{}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// +stateify savable
type shmRmidForcedFD struct {
	vfs.FileDescriptionDefaultImpl
	vfs.LockFD
	vfsfd vfs.FileDescription
	inode *shmRmidForcedInode

	mu  sync.Mutex `state:"nosave"`
	off int64
}

var _ vfs.FileDescriptionImpl = (*shmRmidForcedFD)(nil)

func (*shmRmidForcedFD) Release(context.Context) {}

func (*shmRmidForcedFD) Epollable() bool {
	return true
}

func (f *shmRmidForcedFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	if !f.inode.registry.RmidForcedRegistered() {
		return waiter.EventErr | waiter.EventHUp
	}
	return f.FileDescriptionDefaultImpl.Readiness(mask)
}

func (f *shmRmidForcedFD) Stat(ctx context.Context, opts vfs.StatOptions) (linux.Statx, error) {
	return f.inode.Stat(ctx, f.vfsfd.Mount().Filesystem(), opts)
}

func (f *shmRmidForcedFD) SetStat(ctx context.Context, opts vfs.SetStatOptions) error {
	return f.inode.SetStat(ctx, f.vfsfd.Mount().Filesystem(), auth.CredentialsFromContext(ctx), opts)
}

func (f *shmRmidForcedFD) Seek(_ context.Context, offset int64, whence int32) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch whence {
	case linux.SEEK_SET, linux.SEEK_END:
	case linux.SEEK_CUR:
		offset += f.off
	case linux.SEEK_DATA, linux.SEEK_HOLE:
		if offset >= 0 {
			return 0, linuxerr.ENXIO
		}
		if whence == linux.SEEK_HOLE {
			offset = 0
		}
	default:
		return 0, linuxerr.EINVAL
	}
	if offset < 0 {
		return 0, linuxerr.EINVAL
	}
	f.off = offset
	return offset, nil
}

func (f *shmRmidForcedFD) beginIO(ctx context.Context, ats vfs.AccessTypes, count int64) error {
	if err := f.inode.CheckPermissions(ctx, auth.CredentialsFromContext(ctx), ats); err != nil {
		if err == linuxerr.EACCES {
			return linuxerr.EPERM
		}
		return err
	}
	maxPageOrder := max(10, hostarch.HugePageShift-hostarch.PageShift)
	kmallocMaxSize := int64(hostarch.PageSize) << maxPageOrder
	if count >= kmallocMaxSize {
		return linuxerr.ENOMEM
	}
	return f.inode.registry.BeginRmidForced()
}

func (f *shmRmidForcedFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.PRead(ctx, dst, f.off, opts)
	f.off += n
	return n, err
}

func (f *shmRmidForcedFD) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, _ vfs.ReadOptions) (int64, error) {
	if err := f.beginIO(ctx, vfs.MayRead, dst.NumBytes()); err != nil {
		return 0, err
	}
	defer f.inode.registry.EndRmidForced(ctx)
	enabled, err := f.inode.registry.RmidForced(ctx)
	if err != nil {
		return 0, err
	}
	if offset != 0 {
		return 0, io.EOF
	}
	value := [2]byte{'0', '\n'}
	if enabled {
		value[0] = '1'
	}
	n, err := dst.CopyOut(ctx, value[:])
	if err != nil {
		return 0, err
	}
	return int64(n), nil
}

func (f *shmRmidForcedFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.PWrite(ctx, src, f.off, opts)
	f.off += n
	return n, err
}

func (f *shmRmidForcedFD) PWrite(ctx context.Context, src usermem.IOSequence, offset int64, _ vfs.WriteOptions) (int64, error) {
	count := src.NumBytes()
	if err := f.beginIO(ctx, vfs.MayWrite, count); err != nil {
		return 0, err
	}
	r := f.inode.registry
	defer r.EndRmidForced(ctx)
	buf := make([]byte, min(count, int64(hostarch.PageSize-1)))
	n, err := src.CopyIn(ctx, buf)
	if err != nil {
		return 0, err
	}
	if rest := src.DropFirst(n); rest.NumBytes() != 0 {
		scratch := make([]byte, min(rest.NumBytes(), int64(hostarch.PageSize)))
		// Linux copies the whole write before the handler can ignore
		// its offset or limit the parse length.
		for rest.NumBytes() != 0 {
			n, err := rest.CopyIn(ctx, scratch)
			if err != nil {
				return 0, err
			}
			rest = rest.DropFirst(n)
		}
	}
	if offset != 0 || count == 0 {
		if _, err := r.RmidForced(ctx); err != nil {
			return 0, err
		}
		return count, nil
	}
	const whitespace = " \t\n\r\v\f"
	field := bytes.TrimLeft(buf, whitespace)
	end := bytes.IndexAny(field, whitespace)
	if end < 0 {
		end = len(field)
	} else if field[end] != ' ' && field[end] != '\t' && field[end] != '\n' {
		return 0, linuxerr.EINVAL
	}
	if end == 0 || end >= 21 || field[0] == '+' || bytes.ContainsAny(field[:end], "_oObB") {
		return 0, linuxerr.EINVAL
	}
	value, err := strconv.ParseInt(string(field[:end]), 0, 32)
	if err != nil || value < 0 || value > 1 {
		return 0, linuxerr.EINVAL
	}
	if err := r.SetRmidForced(ctx, value == 1); err != nil {
		return 0, err
	}
	return count - int64(len(bytes.TrimLeft(field[end:], whitespace))), nil
}
