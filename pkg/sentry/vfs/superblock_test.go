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

package vfs

import (
	"bytes"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/waiter"
)

func newSuperblockTestFS(t *testing.T, ctx context.Context, opts SuperblockOptions) (*Filesystem, *Dentry) {
	t.Helper()
	vfsObj := &VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	devMinor, err := vfsObj.GetAnonBlockDevMinor()
	if err != nil {
		t.Fatalf("GetAnonBlockDevMinor: %v", err)
	}
	fs := &anonFilesystem{devMinor: devMinor}
	fs.vfsfs.InitWithSuperblock(vfsObj, &anonFilesystemType{}, fs, opts)
	root := &anonDentry{name: "superblock-test"}
	root.vfsd.Init(root)
	return &fs.vfsfs, &root.vfsd
}

func mountSuperblockTestRoot(t *testing.T, ctx context.Context, creds *auth.Credentials, fs *Filesystem, root *Dentry) (context.Context, *PathOperation) {
	t.Helper()
	fs.IncRef()
	root.IncRef()
	ns := fs.vfs.NewMountNamespaceFrom(ctx, creds, fs, root, &MountOptions{}, nil, false)
	t.Cleanup(func() { ns.DecRef(ctx) })
	vd := ns.Root(ctx)
	t.Cleanup(func() { vd.DecRef(ctx) })
	return WithMountNamespace(ctx, ns), &PathOperation{Root: vd, Start: vd}
}

func checkSuperblockTestWrite(t *testing.T, mnt *Mount, want error) {
	t.Helper()
	err := mnt.CheckBeginWrite()
	if err == nil {
		mnt.EndWrite()
	}
	if err != want {
		t.Fatalf("CheckBeginWrite on mount %d = %v, want %v", mnt.ID, err, want)
	}
}

func TestSuperblockRemountAliases(t *testing.T) {
	ctx := context.Background()
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	fs, root := newSuperblockTestFS(t, ctx, SuperblockOptions{Owner: creds.UserNamespace})
	t.Cleanup(func() { fs.DecRef(ctx) })
	targetCtx, target := mountSuperblockTestRoot(t, ctx, creds, fs, root)
	aliasCtx, alias := mountSuperblockTestRoot(t, ctx, creds, fs, root)
	mnt, aliasMnt := target.Root.Mount(), alias.Root.Mount()
	localRO := MountOptions{ReadOnly: true, Flags: MountFlags{NoExec: true}}
	sharedRO := MountOptions{ReadOnly: true, Flags: MountFlags{NoDev: true}}

	func() {
		if err := aliasMnt.CheckBeginWrite(); err != nil {
			t.Fatalf("acquiring alias writer: %v", err)
		}
		defer aliasMnt.EndWrite()
		if err := fs.vfs.RemountAt(targetCtx, creds, target, &localRO, MountOnly); err != nil {
			t.Fatalf("mount-only remount with an alias writer: %v", err)
		}
		if err := fs.vfs.RemountAt(targetCtx, creds, target, &sharedRO, FilesystemAndMount); err != linuxerr.EBUSY {
			t.Fatalf("shared remount with an alias writer = %v, want EBUSY", err)
		}
		if got := mnt.Options(); got.ReadOnly != localRO.ReadOnly || got.Flags != localRO.Flags {
			t.Errorf("busy shared remount changed target options: %+v", got)
		}
		if got := superBlockOpts("/", mnt); got != "rw" {
			t.Errorf("superblock options after mount-only remount = %q, want rw", got)
		}
		checkSuperblockTestWrite(t, aliasMnt, nil)
	}()

	checkSuperblockTestWrite(t, mnt, linuxerr.EROFS)
	if err := fs.vfs.RemountAt(targetCtx, creds, target, &sharedRO, FilesystemAndMount); err != nil {
		t.Fatalf("shared remount after closing alias writer and rejecting a local writer: %v", err)
	}
	checkSuperblockTestWrite(t, mnt, linuxerr.EROFS)
	checkSuperblockTestWrite(t, aliasMnt, linuxerr.EROFS)
	if aliasMnt.Options().ReadOnly || aliasMnt.MountFlags()&linux.ST_RDONLY == 0 {
		t.Error("shared readonly did not preserve the alias's local RW flag and expose effective ST_RDONLY")
	}
	if got := superBlockOpts("/", aliasMnt); got != "ro" {
		t.Errorf("superblock options on locally RW alias = %q, want ro", got)
	}

	if err := fs.vfs.RemountAt(aliasCtx, creds, alias, &MountOptions{}, FilesystemAndMount); err != nil {
		t.Fatalf("reopening filesystem through alias: %v", err)
	}
	checkSuperblockTestWrite(t, aliasMnt, nil)
	checkSuperblockTestWrite(t, mnt, linuxerr.EROFS)
	if err := fs.vfs.RemountAt(targetCtx, creds, target, &sharedRO, FilesystemAndMount); err != nil {
		t.Fatalf("resealing filesystem after reopening and balancing writes: %v", err)
	}
}

func TestSuperblockRemountPollNotifications(t *testing.T) {
	ctx := context.Background()
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	fs, root := newSuperblockTestFS(t, ctx, SuperblockOptions{Owner: creds.UserNamespace})
	t.Cleanup(func() { fs.DecRef(ctx) })
	vfsObj := fs.vfs
	targetCtx, target := mountSuperblockTestRoot(t, ctx, creds, fs, root)
	baseRoot := &anonDentry{name: "namespace-root"}
	baseRoot.vfsd.Init(baseRoot)
	aliasCtx, alias := mountSuperblockTestRoot(t, ctx, creds, vfsObj.anonMount.fs, &baseRoot.vfsd)
	_, unrelated := mountSuperblockTestRoot(t, ctx, creds, vfsObj.anonMount.fs, &baseRoot.vfsd)
	for range 2 {
		point := &anonDentry{name: "alias"}
		point.vfsd.Init(point)
		aliasMount := vfsObj.NewDisconnectedMount(fs, root, &MountOptions{})
		t.Cleanup(func() { aliasMount.DecRef(ctx) })
		if err := vfsObj.ConnectMountAt(aliasCtx, creds, aliasMount, &PathOperation{
			Root:  alias.Root,
			Start: MakeVirtualDentry(alias.Root.Mount(), &point.vfsd),
		}); err != nil {
			t.Fatalf("connecting mount alias: %v", err)
		}
	}
	newRootAlias := func(anon bool) *MountNamespace {
		fs.IncRef()
		root.IncRef()
		return vfsObj.NewMountNamespaceFrom(ctx, creds, fs, root, &MountOptions{}, nil, anon)
	}
	rootOnly := newRootAlias(false)
	rootOnlyOpen := true
	t.Cleanup(func() {
		if rootOnlyOpen {
			rootOnly.DecRef(ctx)
		}
	})
	anonymous := newRootAlias(true)
	t.Cleanup(func() { anonymous.DecRef(ctx) })

	observe := func(ns *MountNamespace) *int {
		poller := &ns.Poller
		count := 0
		entry := waiter.NewFunctionEntry(DynamicBytesPollEvents, func(waiter.EventMask) { count++ })
		poller.EventRegister(&entry)
		t.Cleanup(func() { poller.EventUnregister(&entry) })
		return &count
	}
	targetEvents := observe(target.Root.Mount().ns)
	aliasEvents := observe(alias.Root.Mount().ns)
	unrelatedEvents := observe(unrelated.Root.Mount().ns)
	rootEvents := observe(rootOnly)
	anonymousEvents := observe(anonymous)
	events := func() [5]int {
		return [5]int{*targetEvents, *aliasEvents, *rootEvents, *anonymousEvents, *unrelatedEvents}
	}
	remount := func(name string, scope RemountScope, opts MountOptions) {
		t.Helper()
		before := events()
		if err := vfsObj.RemountAt(targetCtx, creds, target, &opts, scope); err != nil {
			t.Fatalf("%s: remount: %v", name, err)
		}
		got := events()
		for i, count := range before {
			got[i] -= count
		}
		if want := [5]int{1, 0, 0, 0, 0}; got != want {
			t.Fatalf("%s: target, attached aliases, root-only, anonymous, unrelated notifications = %v, want %v", name, got, want)
		}
	}
	ro := MountOptions{ReadOnly: true}
	remount("bind readonly", MountOnly, ro)
	remount("shared readonly", FilesystemAndMount, ro)
	if rootOnly.root.MountFlags()&linux.ST_RDONLY == 0 {
		t.Error("silent alias did not report ST_RDONLY")
	}
	remount("unchanged shared readonly", FilesystemAndMount, ro)

	rootOnly.DecRef(ctx)
	rootOnlyOpen = false

	anonRoot := anonymous.Root(ctx)
	t.Cleanup(func() { anonRoot.DecRef(ctx) })
	point := &anonDentry{name: "moved-alias"}
	point.vfsd.Init(point)
	source := &PathOperation{Root: anonRoot, Start: anonRoot}
	destination := &PathOperation{Root: alias.Root, Start: MakeVirtualDentry(alias.Root.Mount(), &point.vfsd)}
	if err := vfsObj.MoveMountAt(aliasCtx, creds, alias.Root.Mount().ns, source, destination); err != nil {
		t.Fatalf("moving anonymous namespace's root into the alias namespace: %v", err)
	}
	remount("shared writable after unmount and move", FilesystemAndMount, MountOptions{})
}

func TestSuperblockRemountOwner(t *testing.T) {
	ctx := context.Background()
	rootCreds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	child, err := rootCreds.NewChildUserNamespace()
	if err != nil {
		t.Fatalf("NewChildUserNamespace: %v", err)
	}
	t.Cleanup(func() { child.Destroy(ctx) })
	childCreds := rootCreds.ForkIntoUserNamespace(child)
	fs, root := newSuperblockTestFS(t, ctx, SuperblockOptions{Owner: rootCreds.UserNamespace, ReadOnly: true})
	t.Cleanup(func() { fs.DecRef(ctx) })
	mountCtx, target := mountSuperblockTestRoot(t, ctx, childCreds, fs, root)
	mnt := target.Root.Mount()
	checkSuperblockTestWrite(t, mnt, linuxerr.EROFS)
	if err := fs.vfs.RemountAt(mountCtx, childCreds, target, &MountOptions{}, FilesystemAndMount); err != linuxerr.EPERM {
		t.Fatalf("reopening parent's superblock as child mount namespace owner = %v, want EPERM", err)
	}
	if err := fs.vfs.RemountAt(mountCtx, childCreds, target, &MountOptions{ReadOnly: true}, MountOnly); err != nil {
		t.Fatalf("changing local flags as child mount namespace owner: %v", err)
	}
	if err := fs.vfs.RemountAt(mountCtx, rootCreds, target, &MountOptions{}, FilesystemAndMount); err != nil {
		t.Fatalf("reopening superblock as its owner: %v", err)
	}
	checkSuperblockTestWrite(t, mnt, nil)
}

func roundTripSuperblock(t *testing.T, ctx context.Context, vfsObj *VirtualFilesystem, roots ...any) []any {
	t.Helper()
	if err := vfsObj.PrepareSave(ctx, PrepareSaveOptions{}); err != nil {
		t.Fatalf("PrepareSave: %v", err)
	}
	var buf bytes.Buffer
	_, err := state.Save(ctx, &buf, &roots)
	vfsObj.BeforeResume(ctx)
	if err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	var restored []any
	if _, err := state.Load(ctx, &buf, &restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	restoredVFS := restored[0].(*Mount).vfs
	t.Cleanup(func() { restoredVFS.Release(ctx) })
	if err := restoredVFS.CompleteRestore(ctx, &CompleteRestoreOptions{}); err != nil {
		t.Fatalf("CompleteRestore: %v", err)
	}
	return restored
}

func TestSuperblockWriteStateCheckpoint(t *testing.T) {
	ctx := context.Background()
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	fs, root := newSuperblockTestFS(t, ctx, SuperblockOptions{Owner: creds.UserNamespace})
	vfsObj := fs.vfs
	mnt := vfsObj.NewDisconnectedMount(fs, root, &MountOptions{})
	t.Cleanup(func() { mnt.DecRef(ctx) })
	alias := vfsObj.NewDisconnectedMount(fs, root, &MountOptions{ReadOnly: true})
	t.Cleanup(func() { alias.DecRef(ctx) })
	fs.DecRef(ctx)
	ep := &EpollInstance{}
	if err := ep.vfsfd.Init(ep, linux.O_RDWR, creds, mnt, root, &FileDescriptionOptions{}); err != nil {
		t.Fatalf("opening writer on mount: %v", err)
	}
	t.Cleanup(func() { ep.vfsfd.DecRef(ctx) })

	remount := func(mnt *Mount, creds *auth.Credentials, opts *MountOptions) error {
		mnt.vfs.lockMounts()
		defer mnt.vfs.unlockMounts(ctx)
		return mnt.remountLocked(creds, opts, FilesystemAndMount)
	}

	restored := roundTripSuperblock(t, ctx, vfsObj, mnt, alias, &ep.vfsfd)
	loaded, loadedAlias, loadedFD := restored[0].(*Mount), restored[1].(*Mount), restored[2].(*FileDescription)
	t.Cleanup(func() { loaded.DecRef(ctx) })
	t.Cleanup(func() { loadedAlias.DecRef(ctx) })
	writerOpen := true
	t.Cleanup(func() {
		if writerOpen {
			loadedFD.DecRef(ctx)
		}
	})
	owner := loadedFD.creds
	if owner.UserNamespace == creds.UserNamespace || owner.UserNamespace != loaded.fs.superblockOwner {
		t.Fatal("restored superblock did not retain the restored creator's user namespace identity")
	}
	ro := MountOptions{ReadOnly: true}
	if err := remount(loadedAlias, owner, &ro); err != linuxerr.EBUSY {
		t.Fatalf("remount with restored writable FD = %v, want EBUSY", err)
	}
	if err := loaded.vfs.SetMountReadOnly(loaded, true); err != linuxerr.EBUSY {
		t.Fatalf("mount-only readonly transition with restored writable FD = %v, want EBUSY", err)
	}
	loadedFD.DecRef(ctx)
	writerOpen = false
	if err := remount(loadedAlias, owner, &ro); err != nil {
		t.Fatalf("remount after closing restored writer: %v", err)
	}

	restoredRO := roundTripSuperblock(t, ctx, loaded.vfs, loaded, loadedAlias)
	sealed, sealedAlias := restoredRO[0].(*Mount), restoredRO[1].(*Mount)
	t.Cleanup(func() { sealed.DecRef(ctx) })
	t.Cleanup(func() { sealedAlias.DecRef(ctx) })
	if sealed.ReadOnly() || !sealedAlias.ReadOnly() {
		t.Fatal("checkpoint changed the two aliases' distinct mount-local flags")
	}
	checkSuperblockTestWrite(t, sealed, linuxerr.EROFS)
	checkSuperblockTestWrite(t, sealedAlias, linuxerr.EROFS)
	sealedOwner := auth.NewRootCredentials(sealed.fs.superblockOwner)
	if err := remount(sealed, sealedOwner, &MountOptions{}); err != nil {
		t.Fatalf("reopening restored readonly filesystem: %v", err)
	}
	checkSuperblockTestWrite(t, sealed, nil)
	checkSuperblockTestWrite(t, sealedAlias, linuxerr.EROFS)
}

func TestSuperblockPermanentSealCheckpoint(t *testing.T) {
	ctx := context.Background()
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	vfsObj := &VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	fs := &anonFilesystem{}
	fs.vfsfs.InitWithReadOnlySuperblock(vfsObj, &anonFilesystemType{}, fs)
	root := &anonDentry{name: "permanently-readonly"}
	root.vfsd.Init(root)
	mnt := vfsObj.NewDisconnectedMount(&fs.vfsfs, &root.vfsd, &MountOptions{})
	t.Cleanup(func() { mnt.DecRef(ctx) })
	fs.vfsfs.DecRef(ctx)
	checkSuperblockTestWrite(t, mnt, linuxerr.EROFS)

	loaded := roundTripSuperblock(t, ctx, vfsObj, mnt)[0].(*Mount)
	t.Cleanup(func() { loaded.DecRef(ctx) })
	if loaded.ReadOnly() {
		t.Fatal("checkpoint turned locally writable mount into a locally readonly mount")
	}
	checkSuperblockTestWrite(t, loaded, linuxerr.EROFS)
	mountCtx, target := mountSuperblockTestRoot(t, ctx, creds, loaded.fs, loaded.root)
	if err := loaded.vfs.SetMountReadOnly(target.Root.Mount(), true); err != nil {
		t.Fatalf("setting local readonly before remount: %v", err)
	}
	if err := loaded.vfs.RemountAt(mountCtx, creds, target, &MountOptions{}, FilesystemAndMount); err != nil {
		t.Fatalf("remounting permanently readonly filesystem: %v", err)
	}
	if target.Root.Mount().ReadOnly() {
		t.Fatal("plain remount left local readonly set")
	}
	checkSuperblockTestWrite(t, loaded, linuxerr.EROFS)
	checkSuperblockTestWrite(t, target.Root.Mount(), linuxerr.EROFS)
}
