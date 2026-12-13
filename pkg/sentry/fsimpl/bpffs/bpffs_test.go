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

package bpffs_test

import (
	"bytes"
	"runtime"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/bpffs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/ebpffd"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/nsfs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/state"
)

type namespaceInodeFactory struct {
	mount *vfs.Mount
}

func (f namespaceInodeFactory) GetNamespaceInode(ctx context.Context, ns vfs.Namespace) refs.TryRefCounter {
	return nsfs.NewInode(ctx, f.mount, ns)
}

func newTestVFS(t *testing.T) (context.Context, *auth.Credentials, *vfs.VirtualFilesystem) {
	t.Helper()
	ctx := contexttest.Context(t)
	t.Cleanup(pgalloc.MemoryFileFromContext(ctx).Destroy)
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	ctx = auth.ContextWithCredentials(ctx, creds)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	vfsObj.MustRegisterFilesystemType(bpffs.Name, &bpffs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, &tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	return ctx, creds, vfsObj
}

func newTestEnv(t *testing.T, opts *vfs.MountOptions) (context.Context, *auth.Credentials, *vfs.VirtualFilesystem, *vfs.MountNamespace, vfs.VirtualDentry) {
	t.Helper()
	ctx, creds, vfsObj := newTestVFS(t)
	if opts == nil {
		opts = &vfs.MountOptions{}
	}
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", bpffs.Name, opts, nil)
	if err != nil {
		t.Fatalf("mounting bpffs: %v", err)
	}
	ctx = vfs.WithMountNamespace(ctx, mntns)
	root := mntns.Root(ctx)
	return ctx, creds, vfsObj, mntns, root
}

func makeProgram(t *testing.T) *ebpf.Program {
	t.Helper()
	unverified := ebpf.NewUnverifiedProgram([]linux.EBPFInstruction{
		{Code: 0xb7, Immediate: 1},
		{Code: 0x95},
	})
	prog, err := unverified.Validate(0, linux.BPF_PROG_TYPE_CGROUP_DEVICE)
	if err != nil {
		t.Fatalf("validating program: %v", err)
	}
	return &prog
}

func pinTrackedProgram(t *testing.T, ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, parent vfs.VirtualDentry, name string) <-chan struct{} {
	t.Helper()
	released := make(chan struct{})
	prog := makeProgram(t)
	runtime.AddCleanup(prog, func(ch chan struct{}) {
		close(ch)
	}, released)
	fd, err := ebpffd.New(ctx, vfsObj, linux.O_RDWR, prog)
	if err != nil {
		t.Fatalf("creating program FD: %v", err)
	}
	if err := bpffs.PinProgram(ctx, creds, parent, fspath.Parse(name), fd.Impl().(*ebpffd.ProgramFD).Program(), 0600); err != nil {
		fd.DecRef(ctx)
		t.Fatalf("PinProgram(%q): %v", name, err)
	}
	fd.DecRef(ctx)
	return released
}

func assertAlive(t *testing.T, name string, released <-chan struct{}) {
	t.Helper()
	for range 3 {
		runtime.GC()
		runtime.Gosched()
	}
	select {
	case <-released:
		t.Fatalf("%s was released while still pinned", name)
	default:
	}
}

func assertReleased(t *testing.T, name string, released <-chan struct{}) {
	t.Helper()
	timer := time.NewTimer(10 * time.Millisecond)
	defer timer.Stop()
	for range 200 {
		runtime.GC()
		select {
		case <-released:
			return
		case <-timer.C:
			timer.Reset(10 * time.Millisecond)
		}
	}
	t.Fatalf("%s was not released after its last pin and reference were dropped", name)
}

func lookupProgram(t *testing.T, ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, root vfs.VirtualDentry, path string) *ebpf.Program {
	t.Helper()
	vd, err := vfsObj.GetDentryAt(ctx, creds, &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse(path),
	}, &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(%q): %v", path, err)
	}
	defer vd.DecRef(ctx)
	prog, err := bpffs.ProgramOf(ctx, creds, vd, vfs.MayRead|vfs.MayWrite)
	if err != nil {
		t.Fatalf("ProgramOf(%q): %v", path, err)
	}
	return prog
}

func assertSamePinnedProgram(t *testing.T, ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, root vfs.VirtualDentry, pathA, pathB string) {
	t.Helper()
	if lookupProgram(t, ctx, creds, vfsObj, root, pathA) != lookupProgram(t, ctx, creds, vfsObj, root, pathB) {
		t.Fatalf("hard link %q resolved to a different program instance than %q", pathA, pathB)
	}
}

func pinnedProgType(t *testing.T, ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, root vfs.VirtualDentry, path string) linux.BPFProgramType {
	t.Helper()
	return lookupProgram(t, ctx, creds, vfsObj, root, path).ProgType()
}

func TestPinnedProgramLifetime(t *testing.T) {
	ctx, creds, vfsObj, mntns, root := newTestEnv(t, nil)
	defer mntns.DecRef(ctx)
	defer root.DecRef(ctx)

	released := pinTrackedProgram(t, ctx, creds, vfsObj, root, "first")
	if err := vfsObj.LinkAt(ctx, creds,
		&vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("first")},
		&vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("second")},
	); err != nil {
		t.Fatalf("LinkAt: %v", err)
	}

	assertAlive(t, "pinned program after closing program FD", released)
	assertSamePinnedProgram(t, ctx, creds, vfsObj, root, "first", "second")

	if err := vfsObj.UnlinkAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("first")}); err != nil {
		t.Fatalf("UnlinkAt(first): %v", err)
	}
	assertAlive(t, "pinned program with remaining hard link", released)
	if progType := pinnedProgType(t, ctx, creds, vfsObj, root, "second"); progType != linux.BPF_PROG_TYPE_CGROUP_DEVICE {
		t.Fatalf("ProgType = %v, want BPF_PROG_TYPE_CGROUP_DEVICE", progType)
	}

	held, err := vfsObj.GetDentryAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("second")}, &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(second): %v", err)
	}
	if err := vfsObj.UnlinkAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("second")}); err != nil {
		held.DecRef(ctx)
		t.Fatalf("UnlinkAt(second): %v", err)
	}
	assertAlive(t, "unlinked pin with live dentry reference", released)

	held.DecRef(ctx)
	assertReleased(t, "program after last pin and dentry reference dropped", released)
}

func TestRenameReplacementReleasesReplacedProgram(t *testing.T) {
	ctx, creds, vfsObj, mntns, root := newTestEnv(t, nil)
	defer mntns.DecRef(ctx)
	defer root.DecRef(ctx)

	victimReleased := pinTrackedProgram(t, ctx, creds, vfsObj, root, "victim")
	keeperReleased := pinTrackedProgram(t, ctx, creds, vfsObj, root, "keeper")

	if err := vfsObj.RenameAt(ctx, creds,
		&vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("keeper")},
		&vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("victim")},
		&vfs.RenameOptions{},
	); err != nil {
		t.Fatalf("RenameAt: %v", err)
	}
	assertReleased(t, "replaced program", victimReleased)
	assertAlive(t, "replacement program", keeperReleased)

	if err := vfsObj.UnlinkAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("victim")}); err != nil {
		t.Fatalf("UnlinkAt(victim): %v", err)
	}
	assertReleased(t, "replacement program after unlink", keeperReleased)
}

func TestUnmountReleasesPinnedProgram(t *testing.T) {
	ctx, creds, vfsObj := newTestVFS(t)
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{}, nil)
	if err != nil {
		t.Fatalf("mounting tmpfs root: %v", err)
	}
	defer mntns.DecRef(ctx)
	ctx = vfs.WithMountNamespace(ctx, mntns)
	root := mntns.Root(ctx)
	defer root.DecRef(ctx)

	bpfPop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("bpf")}
	if err := vfsObj.MkdirAt(ctx, creds, bpfPop, &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("MkdirAt(bpf): %v", err)
	}
	if _, err := vfsObj.MountAt(ctx, creds, "none", bpfPop, bpffs.Name, &vfs.MountOptions{}); err != nil {
		t.Fatalf("MountAt(bpf): %v", err)
	}
	subPop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("bpf/sub")}
	if err := vfsObj.MkdirAt(ctx, creds, subPop, &vfs.MkdirOptions{Mode: 0700}); err != nil {
		t.Fatalf("MkdirAt(bpf/sub): %v", err)
	}
	subVD, err := vfsObj.GetDentryAt(ctx, creds, subPop, &vfs.GetDentryOptions{CheckSearchable: true})
	if err != nil {
		t.Fatalf("GetDentryAt(bpf/sub): %v", err)
	}
	released := pinTrackedProgram(t, ctx, creds, vfsObj, subVD, "pinned")
	subVD.DecRef(ctx)

	assertAlive(t, "pinned program before unmount", released)
	if err := vfsObj.UmountAt(ctx, creds, bpfPop, &vfs.UmountOptions{}); err != nil {
		t.Fatalf("UmountAt(bpf): %v", err)
	}
	assertReleased(t, "pinned program after unmount", released)
}

func TestSaveRestorePinnedObjects(t *testing.T) {
	ctx, creds, vfsObj := newTestVFS(t)
	nsFS, err := nsfs.NewFilesystem(vfsObj)
	if err != nil {
		t.Fatalf("creating nsfs: %v", err)
	}
	nsMount := vfsObj.NewDisconnectedMount(nsFS, nil, &vfs.MountOptions{Internal: true})
	nsFS.DecRef(ctx)
	defer nsMount.DecRef(ctx)

	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", bpffs.Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{Data: "mode=0750"},
	}, namespaceInodeFactory{mount: nsMount})
	if err != nil {
		t.Fatalf("mounting bpffs: %v", err)
	}
	defer mntns.DecRef(ctx)
	ctx = vfs.WithMountNamespace(ctx, mntns)
	root := mntns.Root(ctx)
	defer root.DecRef(ctx)

	if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("sub")}, &vfs.MkdirOptions{Mode: 0700}); err != nil {
		t.Fatalf("MkdirAt(sub): %v", err)
	}
	origProg := makeProgram(t)
	if err := bpffs.PinProgram(ctx, creds, root, fspath.Parse("prog"), origProg, 0600); err != nil {
		t.Fatalf("PinProgram: %v", err)
	}
	if err := vfsObj.LinkAt(ctx, creds,
		&vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("prog")},
		&vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("sub/link")},
	); err != nil {
		t.Fatalf("LinkAt: %v", err)
	}
	if err := vfsObj.SymlinkAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("sym")}, "prog"); err != nil {
		t.Fatalf("SymlinkAt: %v", err)
	}

	if err := vfsObj.PrepareSave(ctx, vfs.PrepareSaveOptions{}); err != nil {
		t.Fatalf("PrepareSave: %v", err)
	}
	roots := []any{mntns, nsMount}
	var buf bytes.Buffer
	_, err = state.Save(ctx, &buf, &roots)
	vfsObj.BeforeResume(ctx)
	if err != nil {
		t.Fatalf("state.Save: %v", err)
	}

	var restored []any
	if _, err := state.Load(ctx, &buf, &restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	loadedNS := restored[0].(*vfs.MountNamespace)
	loadedNSMount := restored[1].(*vfs.Mount)
	loadedVFS := loadedNSMount.Filesystem().VirtualFilesystem()
	defer loadedVFS.Release(ctx)
	defer loadedNSMount.DecRef(ctx)
	defer loadedNS.DecRef(ctx)
	if err := loadedVFS.CompleteRestore(ctx, &vfs.CompleteRestoreOptions{}); err != nil {
		t.Fatalf("CompleteRestore: %v", err)
	}
	loadedRoot := loadedNS.Root(ctx)
	defer loadedRoot.DecRef(ctx)
	loadedCtx := vfs.WithMountNamespace(ctx, loadedNS)
	loadedCreds := auth.NewRootCredentials(loadedNS.Owner)

	p1 := lookupProgram(t, loadedCtx, loadedCreds, loadedVFS, loadedRoot, "prog")
	p2 := lookupProgram(t, loadedCtx, loadedCreds, loadedVFS, loadedRoot, "sub/link")
	if p1 == origProg {
		t.Fatal("restore reused pre-save program pointer")
	}
	if p1 != p2 {
		t.Fatal("hard links diverged across save/restore")
	}
	if p1.ProgType() != linux.BPF_PROG_TYPE_CGROUP_DEVICE {
		t.Fatalf("restored ProgType = %v, want BPF_PROG_TYPE_CGROUP_DEVICE", p1.ProgType())
	}

	target, err := loadedVFS.ReadlinkAt(loadedCtx, loadedCreds, &vfs.PathOperation{Root: loadedRoot, Start: loadedRoot, Path: fspath.Parse("sym")})
	if err != nil || target != "prog" {
		t.Fatalf("ReadlinkAt(sym) = (%q, %v), want (\"prog\", nil)", target, err)
	}
	stfs, err := loadedVFS.StatFSAt(loadedCtx, loadedCreds, &vfs.PathOperation{Root: loadedRoot, Start: loadedRoot})
	if err != nil || stfs.Type != 0xCAFE4A11 {
		t.Fatalf("StatFSAt = (%#x, %v), want (0xCAFE4A11, nil)", stfs.Type, err)
	}

	if err := loadedVFS.UnlinkAt(loadedCtx, loadedCreds, &vfs.PathOperation{Root: loadedRoot, Start: loadedRoot, Path: fspath.Parse("prog")}); err != nil {
		t.Fatalf("UnlinkAt(prog): %v", err)
	}
	if lookupProgram(t, loadedCtx, loadedCreds, loadedVFS, loadedRoot, "sub/link") != p1 {
		t.Fatal("remaining hard link lost program after unlinking first pin")
	}
	if err := loadedVFS.UnlinkAt(loadedCtx, loadedCreds, &vfs.PathOperation{Root: loadedRoot, Start: loadedRoot, Path: fspath.Parse("sub/link")}); err != nil {
		t.Fatalf("UnlinkAt(sub/link): %v", err)
	}
	if vd, err := loadedVFS.GetDentryAt(loadedCtx, loadedCreds, &vfs.PathOperation{Root: loadedRoot, Start: loadedRoot, Path: fspath.Parse("sub/link")}, &vfs.GetDentryOptions{}); err == nil {
		vd.DecRef(loadedCtx)
		t.Fatal("sub/link still resolved after final unlink")
	} else if err != linuxerr.ENOENT {
		t.Fatalf("GetDentryAt(sub/link) after final unlink = %v, want ENOENT", err)
	}
}

func TestMountOptionsAndRestrictions(t *testing.T) {
	ctx, creds, vfsObj, mntns, root := newTestEnv(t, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{Data: "uid=100,gid=200,mode=0750,ignored=yes"},
	})
	defer mntns.DecRef(ctx)
	defer root.DecRef(ctx)

	stat, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root}, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil {
		t.Fatalf("StatAt(root): %v", err)
	}
	if stat.UID != 100 || stat.GID != 200 || stat.Mode != linux.S_IFDIR|linux.S_ISVTX|0750 {
		t.Fatalf("root stat = uid:%d gid:%d mode:%#o, want uid:100 gid:200 mode:%#o", stat.UID, stat.GID, stat.Mode, linux.S_IFDIR|linux.S_ISVTX|0750)
	}
	stfs, err := vfsObj.StatFSAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root})
	if err != nil || stfs.Type != 0xCAFE4A11 {
		t.Fatalf("StatFSAt = (%#x, %v), want (0xCAFE4A11, nil)", stfs.Type, err)
	}

	childNS, err := creds.NewChildUserNamespace()
	if err != nil {
		t.Fatalf("NewChildUserNamespace: %v", err)
	}
	defer childNS.Destroy(ctx)
	childCreds := creds.ForkIntoUserNamespace(childNS)
	childCtx := auth.ContextWithCredentials(ctx, childCreds)
	if fs, d, err := vfsObj.NewFilesystem(childCtx, childCreds, "", bpffs.Name, &vfs.MountOptions{}); err != linuxerr.EPERM {
		if err == nil {
			d.DecRef(ctx)
			fs.DecRef(ctx)
		}
		t.Fatalf("non-root userns mount = %v, want EPERM", err)
	}
	fs, d, err := vfsObj.NewFilesystem(ctx, childCreds, "", bpffs.Name, &vfs.MountOptions{})
	if err != nil {
		t.Fatalf("privileged creation of child userns filesystem: %v", err)
	}
	d.DecRef(ctx)
	fs.DecRef(ctx)

	for _, bad := range []string{"uid=bad", "uid=4294967295", "gid=bad", "gid=4294967295", "mode=0788"} {
		if fs, d, err := vfsObj.NewFilesystem(ctx, creds, "", bpffs.Name, &vfs.MountOptions{
			GetFilesystemOptions: vfs.GetFilesystemOptions{Data: bad},
		}); err != linuxerr.EINVAL {
			if err == nil {
				d.DecRef(ctx)
				fs.DecRef(ctx)
			}
			t.Fatalf("mount(%q) = %v, want EINVAL", bad, err)
		}
	}

	if fd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("plain")}, &vfs.OpenOptions{
		Flags: linux.O_CREAT | linux.O_RDWR,
		Mode:  0600,
	}); err != linuxerr.EACCES {
		if err == nil {
			fd.DecRef(ctx)
		}
		t.Fatalf("OpenAt(O_CREAT) = %v, want EACCES", err)
	}
	if err := vfsObj.MknodAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("node")}, &vfs.MknodOptions{Mode: linux.ModeNamedPipe | 0600}); err != linuxerr.EPERM {
		t.Fatalf("MknodAt = %v, want EPERM", err)
	}

	prog := makeProgram(t)
	if err := bpffs.PinProgram(ctx, creds, root, fspath.Parse("pin"), prog, 0600); err != nil {
		t.Fatalf("PinProgram(pin): %v", err)
	}
	if fd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("pin")}, &vfs.OpenOptions{Flags: linux.O_RDONLY}); err != linuxerr.EIO {
		if err == nil {
			fd.DecRef(ctx)
		}
		t.Fatalf("OpenAt(pin) = %v, want EIO", err)
	}

	tmpNS, err := vfsObj.NewMountNamespace(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{}, nil)
	if err != nil {
		t.Fatalf("mounting tmpfs: %v", err)
	}
	defer tmpNS.DecRef(ctx)
	tmpRoot := tmpNS.Root(ctx)
	defer tmpRoot.DecRef(ctx)
	tmpCtx := vfs.WithMountNamespace(ctx, tmpNS)
	if err := bpffs.PinProgram(tmpCtx, creds, tmpRoot, fspath.Parse("missing/"), prog, 0600); err != linuxerr.ENOENT {
		t.Fatalf("PinProgram(tmpfs, trailing slash) = %v, want ENOENT", err)
	}
	if err := bpffs.PinProgram(tmpCtx, creds, tmpRoot, fspath.Parse("outside"), prog, 0600); err != linuxerr.EPERM {
		t.Fatalf("PinProgram(tmpfs, writable) = %v, want EPERM", err)
	}
	if err := vfsObj.MkdirAt(tmpCtx, creds, &vfs.PathOperation{Root: tmpRoot, Start: tmpRoot, Path: fspath.Parse("exists")}, &vfs.MkdirOptions{Mode: 0700}); err != nil {
		t.Fatalf("MkdirAt(tmpfs/exists): %v", err)
	}
	if err := bpffs.PinProgram(tmpCtx, creds, tmpRoot, fspath.Parse("exists/"), prog, 0600); err != linuxerr.EEXIST {
		t.Fatalf("PinProgram(tmpfs, existing trailing slash) = %v, want EEXIST", err)
	}
	if err := vfsObj.SetMountReadOnly(tmpRoot.Mount(), true); err != nil {
		t.Fatalf("SetMountReadOnly: %v", err)
	}
	if err := bpffs.PinProgram(tmpCtx, creds, tmpRoot, fspath.Parse("ro_outside"), prog, 0600); err != linuxerr.EROFS {
		t.Fatalf("PinProgram(tmpfs, readonly) = %v, want EROFS", err)
	}
}
