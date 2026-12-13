// Copyright 2019 The gVisor Authors.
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
	"fmt"
	"io"
	"math"
	"strconv"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/rand"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/nsfs"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/kernel/pipe"
	"gvisor.dev/gvisor/pkg/sentry/kernel/version"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// +stateify savable
type tcpMemDir int

const (
	tcpRMem tcpMemDir = iota
	tcpWMem
)

// lazySysDir is a /proc/sys directory whose children are created on first
// use.
//
// Each procfs instance can have many /proc/sys inodes, and most workloads only
// access a few of them. Creating them lazily keeps unused ones out of memory
// and out of checkpoints: directories that were never populated are saved
// empty, and are populated after restore if needed.
//
// It is only used for directories that have children, so that
// HasChildren doesn't need to populate it.
//
// +stateify savable
type lazySysDir struct {
	kernfs.StaticDirectory

	fs    *filesystem
	k     *kernel.Kernel
	creds *auth.Credentials

	// path is the path of the directory relative to /proc/sys.
	// It identifies the children to create.
	// See filesystem.sysDirChildren. Immutable.
	path string

	// populateMu serializes populate calls.
	populateMu sync.Mutex `state:"nosave"`

	// populated is true once the children of the directory have been
	// created.
	populated atomicbitops.Bool
}

var _ kernfs.Inode = (*lazySysDir)(nil)

func (fs *filesystem) newLazySysDir(ctx context.Context, creds *auth.Credentials, k *kernel.Kernel, path string) kernfs.Inode {
	d := &lazySysDir{
		fs:    fs,
		k:     k,
		creds: creds,
		path:  path,
	}
	d.StaticDirectory.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), 0555, kernfs.GenericDirectoryFDOptions{
		SeekEnd: kernfs.SeekEndZero,
	})
	d.InitRefs()
	d.OrderedChildren.Init(kernfs.OrderedChildrenOptions{})
	// Set the link count of the populated directory now, so that Stat does
	// not need to populate d.
	d.IncLinks(uint32(len(sysSubdirs(path))))
	return d
}

// populate creates the children of d if it is not already populated.
func (d *lazySysDir) populate(ctx context.Context) {
	if d.populated.Load() {
		return
	}
	d.populateMu.Lock()
	defer d.populateMu.Unlock()
	if d.populated.Load() {
		return
	}
	// sysDirChildren creates subdirectories only from sysSubdirs, so the
	// link count set by newLazySysDir is correct unless sysDirFiles returns
	// a directory.
	if links, want := d.OrderedChildren.Populate(d.fs.sysDirChildren(ctx, d.creds, d.k, d.path)), uint32(len(sysSubdirs(d.path))); links != want {
		panic(fmt.Sprintf("/proc/sys/%s populated %d subdirectories, want %d", d.path, links, want))
	}
	d.populated.Store(true)
}

// ChildScope returns a referenced IPC namespace inode for shared memory limits.
func (d *lazySysDir) ChildScope(ctx context.Context, name string) (kernfs.ChildScope, error) {
	if d.path != "kernel" || (name != "shmall" && name != "shmmax" && name != "shmmni") {
		return nil, nil
	}
	ns := kernel.IPCNamespaceFromContext(ctx)
	if ns == nil {
		return nil, linuxerr.ENOENT
	}
	return ns.GetInode(), nil
}

// LookupScoped looks up a shared memory limit in the namespace used for the dentry key.
func (d *lazySysDir) LookupScoped(ctx context.Context, name string, scope kernfs.ChildScope) (kernfs.Inode, error) {
	d.populate(ctx)
	inode, err := d.StaticDirectory.Lookup(ctx, name)
	if err != nil {
		return nil, err
	}
	defer inode.DecRef(ctx)
	ns := scope.(*nsfs.Inode).Namespace().(*kernel.IPCNamespace)
	return inode.(*shmLimitEntry).lookup(ctx, ns), nil
}

// Lookup implements kernfs.Inode.Lookup.
func (d *lazySysDir) Lookup(ctx context.Context, name string) (kernfs.Inode, error) {
	d.populate(ctx)
	inode, err := d.StaticDirectory.Lookup(ctx, name)
	if err != nil {
		return nil, err
	}
	if e, ok := inode.(*shmLimitEntry); ok {
		defer e.DecRef(ctx)
		ns := kernel.IPCNamespaceFromContext(ctx)
		if ns == nil {
			return nil, linuxerr.ENOENT
		}
		defer ns.DecRef(ctx)
		return e.lookup(ctx, ns), nil
	}
	return inode, nil
}

// Open implements kernfs.Inode.Open.
func (d *lazySysDir) Open(ctx context.Context, rp *vfs.ResolvingPath, kd *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	// Populate before GenericDirectoryFD reads d.OrderedChildren.
	d.populate(ctx)
	return d.StaticDirectory.Open(ctx, rp, kd, opts)
}

// HasChildren implements kernfs.Inode.HasChildren.
func (d *lazySysDir) HasChildren() bool {
	// Every lazySysDir has children once populated.
	return !d.populated.Load() || d.StaticDirectory.HasChildren()
}

// newSysDir returns the inode for the /proc/sys directory.
func (fs *filesystem) newSysDir(ctx context.Context, root *auth.Credentials, k *kernel.Kernel) kernfs.Inode {
	return fs.newLazySysDir(ctx, root, k, "")
}

// sysSubdirs returns the names of the subdirectories of the /proc/sys
// directory at path, which is relative to /proc/sys. All of these
// subdirectories are lazySysDirs.
//
// The returned slice must not be modified.
func sysSubdirs(path string) []string {
	switch path {
	case "":
		return []string{"kernel", "fs", "vm", "user", "net"}
	case "kernel":
		return []string{"random", "yama", "keys"}
	case "net":
		return []string{"ipv4", "core", "ipv6"}
	case "net/ipv4", "net/ipv6":
		return []string{"conf"}
	case "net/ipv4/conf", "net/ipv6/conf":
		return []string{"all", "default"}
	default:
		return nil
	}
}

// sysDirChildren returns the children of the /proc/sys directory at path,
// which is relative to /proc/sys.
func (fs *filesystem) sysDirChildren(ctx context.Context, root *auth.Credentials, k *kernel.Kernel, path string) map[string]kernfs.Inode {
	// TODO(gvisor.dev/issue/1833): Support for using the network stack in the
	// network namespace of the calling process.
	//
	// The stack of the root network namespace is set when the kernel is
	// initialized, before tasks run. It is saved and restored with
	// inet.Namespace, and it does not change after that. So it is safe to
	// retrieve it here instead of when procfs is mounted.
	stack := k.RootNetworkNamespace().Stack()

	children := fs.sysDirFiles(ctx, root, k, stack, path)
	subdirs := sysSubdirs(path)
	if children == nil {
		children = make(map[string]kernfs.Inode, len(subdirs))
	}
	for _, name := range subdirs {
		if path == "" && name == "net" && stack == nil {
			// Without a network stack, /proc/sys/net is empty.
			children[name] = fs.newStaticDir(ctx, root, nil)
			continue
		}
		subdir := name
		if path != "" {
			subdir = path + "/" + name
		}
		children[name] = fs.newLazySysDir(ctx, root, k, subdir)
	}
	return children
}

// sysDirFiles returns the non-directory children of the /proc/sys directory at
// path, which is relative to /proc/sys. stack is the network stack of the
// root network namespace.
func (fs *filesystem) sysDirFiles(ctx context.Context, root *auth.Credentials, k *kernel.Kernel, stack inet.Stack, path string) map[string]kernfs.Inode {
	switch path {
	case "", "net", "net/ipv4/conf", "net/ipv6/conf":
		// These directories only contain subdirectories.
		return nil
	case "kernel":
		return map[string]kernfs.Inode{
			"cap_last_cap":       fs.newInode(ctx, root, 0444, newStaticFile(fmt.Sprintf("%d\n", linux.CAP_LAST_CAP))),
			"hostname":           fs.newInode(ctx, root, 0444, &hostnameData{}),
			"domainname":         fs.newInode(ctx, root, 0444, &domainnameData{}),
			"overflowgid":        fs.newInode(ctx, root, 0444, newStaticFile(fmt.Sprintf("%d\n", auth.OverflowGID))),
			"overflowuid":        fs.newInode(ctx, root, 0444, newStaticFile(fmt.Sprintf("%d\n", auth.OverflowUID))),
			"pid_max":            fs.newInode(ctx, root, 0644, newStaticFile(fmt.Sprintf("%d\n", kernel.TasksLimit))),
			"randomize_va_space": fs.newInode(ctx, root, 0644, newStaticFile("2\n")),
			"sem":                fs.newInode(ctx, root, 0444, newStaticFile(fmt.Sprintf("%d\t%d\t%d\t%d\n", linux.SEMMSL, linux.SEMMNS, linux.SEMOPM, linux.SEMMNI))),
			"shmall":             fs.newShmLimitEntry(ctx, root, shmAll),
			"shmmax":             fs.newShmLimitEntry(ctx, root, shmMax),
			"shmmni":             fs.newShmLimitEntry(ctx, root, shmMni),
			"msgmni":             fs.newInode(ctx, root, 0444, ipcData(linux.MSGMNI)),
			"msgmax":             fs.newInode(ctx, root, 0444, ipcData(linux.MSGMAX)),
			"msgmnb":             fs.newInode(ctx, root, 0444, ipcData(linux.MSGMNB)),
			"osrelease":          fs.newInode(ctx, root, 0444, newStaticFile(version.LinuxRelease())),
			"ostype":             fs.newInode(ctx, root, 0444, newStaticFile(version.LinuxSysname)),
			"version":            fs.newInode(ctx, root, 0444, newStaticFile(version.LinuxVersion)),
		}
	case "kernel/random":
		return map[string]kernfs.Inode{
			"boot_id": fs.newInode(ctx, root, 0444, newStaticFile(k.BootID()+"\n")),
			"uuid":    fs.newInode(ctx, root, 0444, &uuidData{}),
		}
	case "kernel/yama":
		return map[string]kernfs.Inode{
			"ptrace_scope": fs.newYAMAPtraceScopeFile(ctx, k, root),
		}
	case "kernel/keys":
		return map[string]kernfs.Inode{
			"maxkeys": fs.newMaxKeySizeFile(ctx, k, root),
		}
	case "fs":
		return map[string]kernfs.Inode{
			// AIO contexts are not limited or counted system-wide, so report
			// Linux's default limit and no contexts in use.
			"aio-max-nr":    fs.newInode(ctx, root, 0444, newStaticFile("65536\n")),
			"aio-nr":        fs.newInode(ctx, root, 0444, newStaticFile("0\n")),
			"file-max":      fs.newInode(ctx, root, 0444, newStaticFile(fmt.Sprintf("%d\n", int64(math.MaxInt64)))),
			"file-nr":       fs.newInode(ctx, root, 0444, &fileNrData{vfs: k.VFS()}),
			"mount-max":     fs.newInode(ctx, root, 0644, &atomicInt32File{val: &k.VFS().MountMax, min: 1, max: math.MaxInt32}),
			"nr_open":       fs.newInode(ctx, root, 0644, &atomicInt32File{val: &k.MaxFDLimit, min: 8, max: kernel.MaxFdLimit}),
			"pipe-max-size": fs.newInode(ctx, root, 0644, newStaticFile(fmt.Sprintf("%d\n", pipe.MaximumPipeSize))),
		}
	case "vm":
		return map[string]kernfs.Inode{
			"max_map_count":     fs.newInode(ctx, root, 0444, newStaticFile("2147483647\n")),
			"mmap_min_addr":     fs.newInode(ctx, root, 0444, &mmapMinAddrData{k: k}),
			"overcommit_memory": fs.newInode(ctx, root, 0444, newStaticFile("0\n")),
		}
	case "user":
		return map[string]kernfs.Inode{
			"max_user_namespaces": fs.newInode(ctx, root, 0644, &maxUserNamespacesData{}),
		}
	case "net/ipv4":
		return map[string]kernfs.Inode{
			"ip_forward":          fs.newInode(ctx, root, 0644, &ipForwarding{stack: stack, protocol: ipv4.ProtocolNumber}),
			"ip_local_port_range": fs.newInode(ctx, root, 0644, &portRange{stack: stack}),
			"tcp_recovery":        fs.newInode(ctx, root, 0644, &tcpRecoveryData{stack: stack}),
			"tcp_rmem":            fs.newInode(ctx, root, 0644, &tcpMemData{stack: stack, dir: tcpRMem}),
			"tcp_sack":            fs.newInode(ctx, root, 0644, &tcpSackData{stack: stack}),
			"tcp_wmem":            fs.newInode(ctx, root, 0644, &tcpMemData{stack: stack, dir: tcpWMem}),

			// The following files are simple stubs until they are implemented in
			// netstack, most of these files are configuration related. We use the
			// value closest to the actual netstack behavior or any empty file, all
			// of these files will have mode 0444 (read-only for all users).
			"ip_local_reserved_ports": fs.newInode(ctx, root, 0444, newStaticFile("")),
			"ipfrag_time":             fs.newInode(ctx, root, 0444, newStaticFile("30")),
			"ip_nonlocal_bind":        fs.newInode(ctx, root, 0444, newStaticFile("0")),
			"ip_no_pmtu_disc":         fs.newInode(ctx, root, 0444, newStaticFile("1")),

			// tcp_allowed_congestion_control tell the user what they are able to
			// do as an unprivledged process so we leave it empty.
			"tcp_allowed_congestion_control":   fs.newInode(ctx, root, 0444, newStaticFile("")),
			"tcp_available_congestion_control": fs.newInode(ctx, root, 0444, newStaticFile("reno")),
			"tcp_congestion_control":           fs.newInode(ctx, root, 0444, newStaticFile("reno")),

			// Many of the following stub files are features netstack doesn't
			// support. The unsupported features return "0" to indicate they are
			// disabled.
			"tcp_base_mss":              fs.newInode(ctx, root, 0444, newStaticFile("1280")),
			"tcp_dsack":                 fs.newInode(ctx, root, 0444, newStaticFile("0")),
			"tcp_early_retrans":         fs.newInode(ctx, root, 0444, newStaticFile("0")),
			"tcp_fack":                  fs.newInode(ctx, root, 0444, newStaticFile("0")),
			"tcp_fastopen":              fs.newInode(ctx, root, 0444, newStaticFile("0")),
			"tcp_fastopen_key":          fs.newInode(ctx, root, 0444, newStaticFile("")),
			"tcp_invalid_ratelimit":     fs.newInode(ctx, root, 0444, newStaticFile("0")),
			"tcp_keepalive_intvl":       fs.newInode(ctx, root, 0444, newStaticFile("0")),
			"tcp_keepalive_probes":      fs.newInode(ctx, root, 0444, newStaticFile("0")),
			"tcp_keepalive_time":        fs.newInode(ctx, root, 0444, newStaticFile("7200")),
			"tcp_mtu_probing":           fs.newInode(ctx, root, 0444, newStaticFile("0")),
			"tcp_no_metrics_save":       fs.newInode(ctx, root, 0444, newStaticFile("1")),
			"tcp_probe_interval":        fs.newInode(ctx, root, 0444, newStaticFile("0")),
			"tcp_probe_threshold":       fs.newInode(ctx, root, 0444, newStaticFile("0")),
			"tcp_retries1":              fs.newInode(ctx, root, 0444, newStaticFile("3")),
			"tcp_retries2":              fs.newInode(ctx, root, 0444, newStaticFile("15")),
			"tcp_rfc1337":               fs.newInode(ctx, root, 0444, newStaticFile("1")),
			"tcp_slow_start_after_idle": fs.newInode(ctx, root, 0444, newStaticFile("1")),
			"tcp_synack_retries":        fs.newInode(ctx, root, 0444, newStaticFile("5")),
			"tcp_syn_retries":           fs.newInode(ctx, root, 0444, newStaticFile("3")),
			"tcp_timestamps":            fs.newInode(ctx, root, 0444, newStaticFile("1")),
		}
	case "net/ipv4/conf/all", "net/ipv4/conf/default":
		// route_localnet toggles acceptance of martian loopback packets on
		// non-loopback NICs (kube-proxy enables this). It is backed by the
		// IPv4 protocol's AllowExternalLoopbackTraffic option.
		return map[string]kernfs.Inode{
			"route_localnet": fs.newInode(ctx, root, 0644, &routeLocalnetData{stack: stack}),
		}
	case "net/core":
		return map[string]kernfs.Inode{
			"default_qdisc": fs.newInode(ctx, root, 0444, newStaticFile("pfifo_fast")),
			"message_burst": fs.newInode(ctx, root, 0444, newStaticFile("10")),
			"message_cost":  fs.newInode(ctx, root, 0444, newStaticFile("5")),
			"optmem_max":    fs.newInode(ctx, root, 0444, newStaticFile("0")),
			"rmem_default":  fs.newInode(ctx, root, 0444, newStaticFile("212992")),
			"rmem_max":      fs.newInode(ctx, root, 0444, newStaticFile("212992")),
			"somaxconn":     fs.newInode(ctx, root, 0444, newStaticFile("1024")),
			"wmem_default":  fs.newInode(ctx, root, 0444, newStaticFile("212992")),
			"wmem_max":      fs.newInode(ctx, root, 0444, newStaticFile("212992")),
		}
	case "net/ipv6":
		return map[string]kernfs.Inode{
			"bindv6only":       fs.newInode(ctx, root, 0444, newStaticFile("0")),
			"ip6frag_time":     fs.newInode(ctx, root, 0444, newStaticFile("60")),
			"ip_nonlocal_bind": fs.newInode(ctx, root, 0444, newStaticFile("0")),
			"auto_flowlabels":  fs.newInode(ctx, root, 0444, newStaticFile("1")),
		}
	case "net/ipv6/conf/all":
		return map[string]kernfs.Inode{
			"forwarding":        fs.newInode(ctx, root, 0644, &ipForwarding{stack: stack, protocol: ipv6.ProtocolNumber}),
			"keep_addr_on_down": fs.newInode(ctx, root, 0644, &ipv6KeepAddrOnDown{stack: stack}),
		}
	case "net/ipv6/conf/default":
		// Stub for conf/default/forwarding.
		return map[string]kernfs.Inode{
			"forwarding": fs.newInode(ctx, root, 0644, &atomicInt32File{val: new(atomicbitops.Int32), min: 0, max: 1}),
		}
	}
	panic(fmt.Sprintf("unknown /proc/sys directory %q", path))
}

// +stateify savable
type shmLimit uint64

const (
	shmAll shmLimit = iota
	shmMax
	shmMni
)

func (fs *filesystem) newShmLimitEntry(ctx context.Context, root *auth.Credentials, limit shmLimit) kernfs.Inode {
	e := &shmLimitEntry{limit: limit}
	e.Init(ctx, root, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), nil, 0644)
	return e
}

// +stateify savable
type shmLimitEntry struct {
	kernfs.DynamicBytesFile
	limit shmLimit

	mu sync.Mutex `state:"nosave"`

	// files holds one reference per inode until its last lookup reference
	// and its last inotify watch are both gone.
	//
	// +checklocks:mu
	files map[*kernel.IPCSysctls]*shmLimitFile
}

// inodeNumber uses the upper half of the inode number space, separate from
// the sequential numbers allocated by kernfs. The two low bits identify
// the limit, so directory iteration needs no per-namespace cache.
func (e *shmLimitEntry) inodeNumber(ns *kernel.IPCNamespace) uint64 {
	return 1<<63 | ns.GetInode().Ino()<<2 | uint64(e.limit)
}

// +checklocksexclude:e.mu
func (e *shmLimitEntry) lookup(ctx context.Context, ns *kernel.IPCNamespace) *shmLimitFile {
	sysctls := ns.Sysctls()
	e.mu.Lock()
	defer e.mu.Unlock()
	if f, ok := e.files[sysctls]; ok {
		f.IncRef()
		return f
	}
	uid, gid := sysctls.Owner()
	f := &shmLimitFile{entry: e, sysctls: sysctls}
	f.InitWithIDs(ctx, uid, gid, e.DevMajor(), e.DevMinor(), e.inodeNumber(ns), nil, 0644)
	f.InitRefs()
	if e.files == nil {
		e.files = make(map[*kernel.IPCSysctls]*shmLimitFile)
	}
	e.files[sysctls] = f
	f.IncRef()
	return f
}

// Stat implements kernfs.Inode.Stat. Directory iteration needs only the
// type and inode number of the calling IPC namespace's file.
func (e *shmLimitEntry) Stat(ctx context.Context, fs *vfs.Filesystem, opts vfs.StatOptions) (linux.Statx, error) {
	ns := kernel.IPCNamespaceFromContext(ctx)
	if ns == nil {
		return linux.Statx{}, linuxerr.ENOENT
	}
	defer ns.DecRef(ctx)
	if opts.Mask&^(linux.STATX_TYPE|linux.STATX_INO) == 0 {
		return linux.Statx{
			Mask: linux.STATX_TYPE | linux.STATX_INO,
			Mode: uint16(e.Mode()),
			Ino:  e.inodeNumber(ns),
		}, nil
	}
	f := e.lookup(ctx, ns)
	defer f.DecRef(ctx)
	return f.Stat(ctx, fs, opts)
}

// +stateify savable
type shmLimitFile struct {
	kernfs.DynamicBytesFile
	shmLimitFileRefs
	entry   *shmLimitEntry
	sysctls *kernel.IPCSysctls
}

// TryIncRef implements kernfs.Inode.TryIncRef.
//
// +checklocksexclude:f.entry.mu
func (f *shmLimitFile) TryIncRef() bool {
	f.entry.mu.Lock()
	defer f.entry.mu.Unlock()
	return f.shmLimitFileRefs.TryIncRef()
}

// DecRef implements kernfs.Inode.DecRef.
//
// +checklocksexclude:f.entry.mu
func (f *shmLimitFile) DecRef(context.Context) {
	f.entry.mu.Lock()
	defer f.entry.mu.Unlock()
	f.shmLimitFileRefs.DecRef(nil)
	f.dropIfUnusedLocked()
}

// OnZeroWatches releases an inode retained only by an inotify watch.
//
// +checklocksexclude:f.entry.mu
func (f *shmLimitFile) OnZeroWatches(context.Context) {
	f.entry.mu.Lock()
	defer f.entry.mu.Unlock()
	f.dropIfUnusedLocked()
}

// +checklocks:f.entry.mu
func (f *shmLimitFile) dropIfUnusedLocked() {
	if f.ReadRefs() == 1 && f.Watches().Size() == 0 {
		delete(f.entry.files, f.sysctls)
		if len(f.entry.files) == 0 {
			f.entry.files = nil
		}
		f.shmLimitFileRefs.DecRef(nil)
	}
}

// RegisterDentry implements kernfs.Inode.RegisterDentry.
func (f *shmLimitFile) RegisterDentry(d *kernfs.Dentry) {
	f.sysctls.Register(d)
}

// UnregisterDentry implements kernfs.Inode.UnregisterDentry.
func (f *shmLimitFile) UnregisterDentry(d *kernfs.Dentry) {
	f.sysctls.Unregister(d)
}

// CheckPermissions implements kernfs.Inode.CheckPermissions.
func (f *shmLimitFile) CheckPermissions(_ context.Context, creds *auth.Credentials, ats vfs.AccessTypes) error {
	if ats.MayExec() {
		return linuxerr.EACCES
	}
	uid, _ := f.sysctls.Owner()
	if !uid.Ok() {
		return linuxerr.ENOENT
	}
	if ats.MayWrite() && creds.EffectiveKUID != uid {
		return linuxerr.EACCES
	}
	return nil
}

// StatInode provides internal inode metadata independently of proc_sys_getattr.
func (fs *filesystem) StatInode(ctx context.Context, d *vfs.Dentry, opts vfs.StatOptions) (linux.Statx, bool) {
	f, ok := d.Impl().(*kernfs.Dentry).Inode().(*shmLimitFile)
	if !ok {
		return linux.Statx{}, false
	}
	stat, err := f.inodeStat(ctx, fs.VFSFilesystem(), opts)
	return stat, err == nil
}

func (f *shmLimitFile) inodeStat(ctx context.Context, fs *vfs.Filesystem, opts vfs.StatOptions) (linux.Statx, error) {
	stat, err := f.InodeAttrs.Stat(ctx, fs, opts)
	stat.Mask |= linux.STATX_SIZE
	return stat, err
}

// Stat implements kernfs.Inode.Stat.
func (f *shmLimitFile) Stat(ctx context.Context, fs *vfs.Filesystem, opts vfs.StatOptions) (linux.Statx, error) {
	if f.sysctls.ShmRegistry() == nil {
		return linux.Statx{}, linuxerr.ENOENT
	}
	return f.inodeStat(ctx, fs, opts)
}

// Open implements kernfs.Inode.Open.
func (f *shmLimitFile) Open(ctx context.Context, rp *vfs.ResolvingPath, d *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	if f.sysctls.ShmRegistry() == nil {
		return nil, linuxerr.ENOENT
	}
	fd := &shmLimitFD{file: f}
	fd.LockFD.Init(f.Locks())
	if err := fd.vfsfd.Init(fd, opts.Flags, rp.Credentials(), rp.Mount(), d.VFSDentry(), &vfs.FileDescriptionOptions{DenySpliceIn: true}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

func (f *shmLimitFile) limit() (*atomicbitops.Uint64, uint64, error) {
	r := f.sysctls.ShmRegistry()
	if r == nil {
		return nil, 0, linuxerr.ENOENT
	}
	switch f.entry.limit {
	case shmMax:
		return &r.MaxSegmentBytes, math.MaxUint64, nil
	case shmAll:
		return &r.MaxPages, math.MaxUint64, nil
	case shmMni:
		return &r.MaxSegments, 32768, nil
	}
	panic(fmt.Sprintf("unexpected shared memory control %d", f.entry.limit))
}

// +stateify savable
type shmLimitFD struct {
	vfs.FileDescriptionDefaultImpl
	vfs.LockFD
	vfsfd vfs.FileDescription
	file  *shmLimitFile
	mu    sync.Mutex `state:"nosave"`

	// +checklocks:mu
	offset int64
}

// Release implements vfs.FileDescriptionImpl.Release.
func (*shmLimitFD) Release(context.Context) {}

// Stat implements vfs.FileDescriptionImpl.Stat.
func (fd *shmLimitFD) Stat(ctx context.Context, opts vfs.StatOptions) (linux.Statx, error) {
	return fd.file.Stat(ctx, fd.vfsfd.Mount().Filesystem(), opts)
}

// SetStat implements vfs.FileDescriptionImpl.SetStat.
func (*shmLimitFD) SetStat(context.Context, vfs.SetStatOptions) error {
	return linuxerr.EPERM
}

// Seek implements vfs.FileDescriptionImpl.Seek.
//
// +checklocksexclude:fd.mu
func (fd *shmLimitFD) Seek(_ context.Context, offset int64, whence int32) (int64, error) {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	switch whence {
	case linux.SEEK_SET, linux.SEEK_END:
	case linux.SEEK_CUR:
		offset += fd.offset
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
	fd.offset = offset
	return offset, nil
}

// Read implements vfs.FileDescriptionImpl.Read.
//
// +checklocksexclude:fd.mu
func (fd *shmLimitFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	n, err := fd.PRead(ctx, dst, fd.offset, opts)
	fd.offset += n
	return n, err
}

func checkShmLimitIO(flags uint32, offset, count int64) error {
	const appendFlags = linux.RWF_APPEND | linux.RWF_NOAPPEND
	const unsupported = linux.RWF_NOWAIT | linux.RWF_ATOMIC
	if offset < 0 || count > math.MaxInt64-offset {
		return linuxerr.EINVAL
	}
	if flags&^(linux.RWF_VALID|appendFlags|unsupported) != 0 {
		return linuxerr.EOPNOTSUPP
	}
	if flags&appendFlags == appendFlags {
		return linuxerr.EINVAL
	}
	if flags&unsupported != 0 {
		return linuxerr.EOPNOTSUPP
	}
	return nil
}

// PRead implements vfs.FileDescriptionImpl.PRead.
func (fd *shmLimitFD) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, opts vfs.ReadOptions) (int64, error) {
	count := dst.NumBytes()
	if count == 0 && opts.Vectored {
		return 0, nil
	}
	if err := checkShmLimitIO(opts.Flags, offset, count); err != nil {
		return 0, err
	}
	limit, _, err := fd.file.limit()
	if err != nil {
		return 0, err
	}
	if offset != 0 {
		return 0, io.EOF
	}
	var buf [21]byte
	value := strconv.AppendUint(buf[:0], limit.Load(), 10)
	n, err := dst.CopyOut(ctx, append(value, '\n'))
	if err != nil {
		return 0, err
	}
	return int64(n), nil
}

// Write implements vfs.FileDescriptionImpl.Write.
//
// +checklocksexclude:fd.mu
func (fd *shmLimitFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	n, err := fd.PWrite(ctx, src, fd.offset, opts)
	fd.offset += n
	return n, err
}

// PWrite implements vfs.FileDescriptionImpl.PWrite.
func (fd *shmLimitFD) PWrite(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions) (int64, error) {
	count := src.NumBytes()
	if count == 0 && opts.Vectored {
		return 0, nil
	}
	if err := checkShmLimitIO(opts.Flags, offset, count); err != nil {
		return 0, err
	}
	if err := fd.file.CheckPermissions(ctx, auth.CredentialsFromContext(ctx), vfs.MayWrite); err != nil {
		if err == linuxerr.EACCES {
			return 0, linuxerr.EPERM
		}
		return 0, err
	}
	limit, maxValue, err := fd.file.limit()
	if err != nil {
		return 0, err
	}
	if count == 0 {
		return 0, nil
	}
	buf := make([]byte, min(count, int64(hostarch.PageSize-1)))
	if _, err := src.CopyIn(ctx, buf); err != nil {
		return 0, err
	}
	if tail := src.DropFirst(len(buf)); tail.NumBytes() != 0 {
		if _, err := io.Copy(io.Discard, tail.Reader(ctx)); err != nil {
			return 0, err
		}
	}
	if offset != 0 {
		return count, nil
	}

	const spaces = " \t\n\v\f\r"
	buf = bytes.TrimLeft(buf, spaces)
	if i := bytes.IndexAny(buf, " \t\n"); i >= 0 {
		count -= int64(len(bytes.TrimLeft(buf[i:], spaces)))
		buf = buf[:i]
	}
	if len(buf) > 20 {
		return 0, linuxerr.EINVAL
	}
	base := 10
	if len(buf) > 1 && buf[0] == '0' {
		base = 8
		if buf[1] == 'x' || buf[1] == 'X' {
			base = 16
			buf = buf[2:]
		}
	}
	value, err := strconv.ParseUint(string(buf), base, 64)
	if err != nil || value > maxValue {
		return 0, linuxerr.EINVAL
	}
	limit.Store(value)
	return count, nil
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (*shmLimitFD) Epollable() bool {
	return true
}

// Readiness implements waiter.Waitable.Readiness.
func (fd *shmLimitFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	if fd.file.sysctls.ShmRegistry() == nil {
		return waiter.EventErr | waiter.EventHUp
	}
	return fd.FileDescriptionDefaultImpl.Readiness(mask)
}

// mmapMinAddrData implements vfs.DynamicBytesSource for
// /proc/sys/vm/mmap_min_addr.
//
// +stateify savable
type mmapMinAddrData struct {
	kernfs.DynamicBytesFile

	k *kernel.Kernel
}

var _ dynamicInode = (*mmapMinAddrData)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (d *mmapMinAddrData) Generate(ctx context.Context, buf *bytes.Buffer) error {
	fmt.Fprintf(buf, "%d\n", d.k.Platform.MinUserAddress())
	return nil
}

// hostnameData implements vfs.DynamicBytesSource for /proc/sys/kernel/hostname.
//
// +stateify savable
type hostnameData struct {
	kernfs.DynamicBytesFile
}

var _ dynamicInode = (*hostnameData)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (*hostnameData) Generate(ctx context.Context, buf *bytes.Buffer) error {
	utsns := kernel.UTSNamespaceFromContext(ctx)
	defer utsns.DecRef(ctx)
	buf.WriteString(utsns.HostName())
	buf.WriteString("\n")
	return nil
}

// GetDynamicBytesPoller implements vfs.PollableDynamicBytesSource.GetDynamicBytesPoller.
func (*hostnameData) GetDynamicBytesPoller(ctx context.Context) *vfs.DynamicBytesPoller {
	return &kernel.KernelFromContext(ctx).HostNamePoller
}

// domainnameData implements vfs.DynamicBytesSource for /proc/sys/kernel/domainname.
//
// +stateify savable
type domainnameData struct {
	kernfs.DynamicBytesFile
}

var _ dynamicInode = (*domainnameData)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (*domainnameData) Generate(ctx context.Context, buf *bytes.Buffer) error {
	utsns := kernel.UTSNamespaceFromContext(ctx)
	defer utsns.DecRef(ctx)
	buf.WriteString(utsns.DomainName())
	buf.WriteString("\n")
	return nil
}

// uuidData implements vfs.DynamicBytesSource for /proc/sys/kernel/random/uuid.
//
// +stateify savable
type uuidData struct {
	kernfs.DynamicBytesFile
}

var _ dynamicInode = (*uuidData)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (*uuidData) Generate(ctx context.Context, buf *bytes.Buffer) error {
	buf.WriteString(rand.UUID())
	buf.WriteByte('\n')
	return nil
}

// GetDynamicBytesPoller implements vfs.PollableDynamicBytesSource.GetDynamicBytesPoller.
func (*domainnameData) GetDynamicBytesPoller(ctx context.Context) *vfs.DynamicBytesPoller {
	return &kernel.KernelFromContext(ctx).DomainNamePoller
}

// maxUserNamespacesData implements vfs.WritableDynamicBytesSource for
// /proc/sys/user/max_user_namespaces.
//
// +stateify savable
type maxUserNamespacesData struct {
	kernfs.DynamicBytesFile
}

var _ vfs.WritableDynamicBytesSource = (*maxUserNamespacesData)(nil)

// CheckPermissions implements kernfs.Inode.CheckPermissions.
//
// In Linux, this file's access can be granted via CAP_SYS_RESOURCE
// in the caller's user namespace, and read-only access otherwise.
func (*maxUserNamespacesData) CheckPermissions(ctx context.Context, creds *auth.Credentials, ats vfs.AccessTypes) error {
	if (ats.MayWrite() && !creds.HasSelfCapability(linux.CAP_SYS_RESOURCE)) || ats.MayExec() {
		return linuxerr.EACCES
	}
	return nil
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (*maxUserNamespacesData) Generate(ctx context.Context, buf *bytes.Buffer) error {
	userns := auth.CredentialsFromContext(ctx).UserNamespace
	_, err := fmt.Fprintf(buf, "%d\n", userns.MaxUserNamespaces())
	return err
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (*maxUserNamespacesData) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		// Ignore partial writes.
		return 0, linuxerr.EINVAL
	}
	var buf [1]int32
	n, err := ParseInt32Vec(ctx, src, buf[:])
	if err != nil || n == 0 {
		return 0, err
	}
	// The limit is a non-negative count.
	if buf[0] < 0 {
		return 0, linuxerr.EINVAL
	}
	auth.CredentialsFromContext(ctx).UserNamespace.SetMaxUserNamespaces(buf[0])
	return n, nil
}

// ipv6KeepAddrOnDown implements vfs.WritableDynamicBytesSource for
// /proc/sys/net/ipv6/conf/all/keep_addr_on_down.
//
// +stateify savable
type ipv6KeepAddrOnDown struct {
	kernfs.DynamicBytesFile

	stack inet.Stack `state:"wait"`
}

var _ vfs.WritableDynamicBytesSource = (*ipv6KeepAddrOnDown)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (d *ipv6KeepAddrOnDown) Generate(ctx context.Context, buf *bytes.Buffer) error {
	val := "0\n"
	if d.stack.IPv6KeepAddrOnDown() {
		val = "1\n"
	}
	_, err := buf.WriteString(val)
	return err
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (d *ipv6KeepAddrOnDown) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		// No need to handle partial writes thus far.
		return 0, linuxerr.EINVAL
	}
	buf := make([]int32, 1)
	n, err := ParseInt32Vec(ctx, src, buf)
	if err != nil || n == 0 {
		return 0, err
	}
	if err := d.stack.SetIPv6KeepAddrOnDown(buf[0] > 0); err != nil {
		return 0, err
	}
	return n, nil
}

// tcpSackData implements vfs.WritableDynamicBytesSource for
// /proc/sys/net/ipv4/tcp_sack.
//
// +stateify savable
type tcpSackData struct {
	kernfs.DynamicBytesFile

	stack inet.Stack `state:"wait"`
}

var _ vfs.WritableDynamicBytesSource = (*tcpSackData)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (d *tcpSackData) Generate(ctx context.Context, buf *bytes.Buffer) error {
	enabled, err := d.stack.TCPSACKEnabled()
	if err != nil {
		return err
	}

	val := "0\n"
	if enabled {
		// Technically, this is not quite compatible with Linux. Linux stores these
		// as an integer, so if you write "2" into tcp_sack, you should get 2 back.
		// Tough luck.
		val = "1\n"
	}
	_, err = buf.WriteString(val)
	return err
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (d *tcpSackData) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		// No need to handle partial writes thus far.
		return 0, linuxerr.EINVAL
	}
	buf := make([]int32, 1)
	n, err := ParseInt32Vec(ctx, src, buf)
	if err != nil || n == 0 {
		return 0, err
	}
	return n, d.stack.SetTCPSACKEnabled(buf[0] != 0)
}

// tcpRecoveryData implements vfs.WritableDynamicBytesSource for
// /proc/sys/net/ipv4/tcp_recovery.
//
// +stateify savable
type tcpRecoveryData struct {
	kernfs.DynamicBytesFile

	stack inet.Stack `state:"wait"`
}

var _ vfs.WritableDynamicBytesSource = (*tcpRecoveryData)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (d *tcpRecoveryData) Generate(ctx context.Context, buf *bytes.Buffer) error {
	recovery, err := d.stack.TCPRecovery()
	if err != nil {
		return err
	}

	_, err = fmt.Fprintf(buf, "%d\n", recovery)
	return err
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (d *tcpRecoveryData) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		// No need to handle partial writes thus far.
		return 0, linuxerr.EINVAL
	}
	buf := make([]int32, 1)
	n, err := ParseInt32Vec(ctx, src, buf)
	if err != nil || n == 0 {
		return 0, err
	}
	if err := d.stack.SetTCPRecovery(inet.TCPLossRecovery(buf[0])); err != nil {
		return 0, err
	}
	return n, nil
}

// tcpMemData implements vfs.WritableDynamicBytesSource for
// /proc/sys/net/ipv4/tcp_rmem and /proc/sys/net/ipv4/tcp_wmem.
//
// +stateify savable
type tcpMemData struct {
	kernfs.DynamicBytesFile

	dir   tcpMemDir
	stack inet.Stack `state:"wait"`

	// mu serializes reads and read-modify-write updates through this byte source.
	mu sync.Mutex `state:"nosave"`
}

var _ vfs.WritableDynamicBytesSource = (*tcpMemData)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
//
// +checklocksexclude:d.mu
func (d *tcpMemData) Generate(ctx context.Context, buf *bytes.Buffer) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	size, err := d.readSizeLocked()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(buf, "%d\t%d\t%d\n", size.Min, size.Default, size.Max)
	return err
}

// Write implements vfs.WritableDynamicBytesSource.Write.
//
// +checklocksexclude:d.mu
func (d *tcpMemData) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		// No need to handle partial writes thus far.
		return 0, linuxerr.EINVAL
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	size, err := d.readSizeLocked()
	if err != nil {
		return 0, err
	}
	buf := []int32{int32(size.Min), int32(size.Default), int32(size.Max)}
	n, err := ParseInt32Vec(ctx, src, buf)
	if err != nil || n == 0 {
		return 0, err
	}
	newSize := inet.TCPBufferSize{
		Min:     int(buf[0]),
		Default: int(buf[1]),
		Max:     int(buf[2]),
	}
	if err := d.writeSizeLocked(newSize); err != nil {
		return 0, err
	}
	return n, nil
}

// readSizeLocked returns the stack's configured TCP buffer sizes.
//
// +checklocks:d.mu
func (d *tcpMemData) readSizeLocked() (inet.TCPBufferSize, error) {
	switch d.dir {
	case tcpRMem:
		return d.stack.TCPReceiveBufferSize()
	case tcpWMem:
		return d.stack.TCPSendBufferSize()
	default:
		panic(fmt.Sprintf("unknown tcpMemFile type: %v", d.dir))
	}
}

// writeSizeLocked updates the stack's configured TCP buffer sizes.
//
// +checklocks:d.mu
func (d *tcpMemData) writeSizeLocked(size inet.TCPBufferSize) error {
	switch d.dir {
	case tcpRMem:
		return d.stack.SetTCPReceiveBufferSize(size)
	case tcpWMem:
		return d.stack.SetTCPSendBufferSize(size)
	default:
		panic(fmt.Sprintf("unknown tcpMemFile type: %v", d.dir))
	}
}

// ipForwarding implements vfs.WritableDynamicBytesSource for
// /proc/sys/net/ipv4/ip_forward and /proc/sys/net/ipv6/conf/all/forwarding.
//
// +stateify savable
type ipForwarding struct {
	kernfs.DynamicBytesFile

	stack    inet.Stack `state:"wait"`
	mu       sync.Mutex `state:"nosave"`
	protocol tcpip.NetworkProtocolNumber

	// enabled is the last value successfully written here, which may differ
	// from the forwarding state of individual interfaces.
	//
	// +checklocks:mu
	enabled bool
}

var _ vfs.WritableDynamicBytesSource = (*ipForwarding)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
//
// +checklocksexclude:ipf.mu
func (ipf *ipForwarding) Generate(ctx context.Context, buf *bytes.Buffer) error {
	ipf.mu.Lock()
	enabled := ipf.enabled
	ipf.mu.Unlock()

	val := "0\n"
	if enabled {
		// Linux preserves the written integer; this file reports a boolean,
		// so a nonzero value such as "2" is read back as "1".
		val = "1\n"
	}
	_, err := buf.WriteString(val)
	return err
}

// Write implements vfs.WritableDynamicBytesSource.Write.
//
// +checklocksexclude:ipf.mu
func (ipf *ipForwarding) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		// No need to handle partial writes thus far.
		return 0, linuxerr.EINVAL
	}
	buf := make([]int32, 1)
	n, err := ParseInt32Vec(ctx, src, buf)
	if err != nil || n == 0 {
		return 0, err
	}
	enabled := buf[0] != 0
	ipf.mu.Lock()
	defer ipf.mu.Unlock()
	if err := ipf.stack.SetForwarding(ipf.protocol, enabled); err != nil {
		return 0, err
	}
	ipf.enabled = enabled
	return n, nil
}

// routeLocalnetData implements vfs.WritableDynamicBytesSource for
// /proc/sys/net/ipv4/conf/{all,default}/route_localnet. Enabling it accepts
// martian loopback packets (IPv4 AllowExternalLoopbackTraffic), matching
// Linux's net.ipv4.conf.*.route_localnet.
//
// +stateify savable
type routeLocalnetData struct {
	kernfs.DynamicBytesFile

	stack inet.Stack `state:"wait"`
}

var _ vfs.WritableDynamicBytesSource = (*routeLocalnetData)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (rl *routeLocalnetData) Generate(ctx context.Context, buf *bytes.Buffer) error {
	enabled, err := rl.stack.GetAllowExternalLoopbackTraffic(ipv4.ProtocolNumber)
	if err != nil {
		return err
	}
	val := "0\n"
	if enabled {
		val = "1\n"
	}
	buf.WriteString(val)
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (rl *routeLocalnetData) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		// No need to handle partial writes thus far.
		return 0, linuxerr.EINVAL
	}
	buf := make([]int32, 1)
	n, err := ParseInt32Vec(ctx, src, buf)
	if err != nil || n == 0 {
		return 0, err
	}
	if err := rl.stack.SetAllowExternalLoopbackTraffic(ipv4.ProtocolNumber, buf[0] != 0); err != nil {
		return 0, err
	}
	return n, nil
}

// portRange implements vfs.WritableDynamicBytesSource for
// /proc/sys/net/ipv4/ip_local_port_range.
//
// +stateify savable
type portRange struct {
	kernfs.DynamicBytesFile

	stack inet.Stack `state:"wait"`
}

var _ vfs.WritableDynamicBytesSource = (*portRange)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (pr *portRange) Generate(ctx context.Context, buf *bytes.Buffer) error {
	start, end := pr.stack.PortRange()
	_, err := fmt.Fprintf(buf, "%d %d\n", start, end)
	return err
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (pr *portRange) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		// No need to handle partial writes thus far.
		return 0, linuxerr.EINVAL
	}

	ports := make([]int32, 2)
	n, err := ParseInt32Vec(ctx, src, ports)
	if err != nil || n == 0 {
		return 0, err
	}

	// Port numbers must be uint16s.
	if ports[0] < 0 || ports[1] < 0 || ports[0] > math.MaxUint16 || ports[1] > math.MaxUint16 {
		return 0, linuxerr.EINVAL
	}

	if err := pr.stack.SetPortRange(uint16(ports[0]), uint16(ports[1])); err != nil {
		return 0, err
	}
	return n, nil
}

// atomicInt32File implements vfs.WritableDynamicBytesSource sysctls
// represented by int32 atomic objects.
//
// +stateify savable
type atomicInt32File struct {
	kernfs.DynamicBytesFile

	val      *atomicbitops.Int32
	min, max int32
}

var _ vfs.WritableDynamicBytesSource = (*atomicInt32File)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (f *atomicInt32File) Generate(ctx context.Context, buf *bytes.Buffer) error {
	_, err := fmt.Fprintf(buf, "%d\n", f.val.Load())
	return err
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (f *atomicInt32File) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		// Ignore partial writes.
		return 0, linuxerr.EINVAL
	}
	buf := make([]int32, 1)
	n, err := ParseInt32Vec(ctx, src, buf)
	if err != nil || n == 0 {
		return 0, err
	}

	if buf[0] < f.min || buf[0] > f.max {
		return 0, linuxerr.EINVAL
	}

	f.val.Store(buf[0])
	return n, nil
}

// fileNrData implements /proc/sys/fs/file-nr.
//
// +stateify savable
type fileNrData struct {
	kernfs.DynamicBytesFile

	vfs *vfs.VirtualFilesystem
}

var _ dynamicInode = (*fileNrData)(nil)

// Generate implements vfs.DynamicBytesSource.Generate. Like Linux's
// proc_nr_files, the fields are the allocated file count, the unused file
// count (always 0), and the maximum number of files.
func (f *fileNrData) Generate(ctx context.Context, buf *bytes.Buffer) error {
	_, err := fmt.Fprintf(buf, "%d\t0\t%d\n", f.vfs.NumFiles(), int64(math.MaxInt64))
	return err
}

// ParseInt32Vec interprets src as string encoding slice of int32, and
// returns the parsed value and the number of bytes read.
//
// The numbers of int32 will be populated even if an error is returned eventually.
func ParseInt32Vec(ctx context.Context, src usermem.IOSequence, buf []int32) (int64, error) {
	if src.NumBytes() == 0 {
		return 0, nil
	}
	// Limit input size so as not to impact performance if input size is large.
	src = src.TakeFirst(int(hostarch.PageSize) - 1)

	return usermem.CopyInt32StringsInVec(ctx, src.IO, src.Addrs, buf, src.Opts)
}
