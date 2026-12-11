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

package vfs_test

import (
	"bytes"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/bpffs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/nsfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/state"
)

type namespaceInodeFactory struct {
	mount *vfs.Mount
}

func (f namespaceInodeFactory) GetNamespaceInode(ctx context.Context, ns vfs.Namespace) refs.TryRefCounter {
	return nsfs.NewInode(ctx, f.mount, ns)
}

func TestSuperblockOwnerInodeCheckpoint(t *testing.T) {
	owner := auth.NewRootUserNamespace()
	creds := auth.NewRootCredentials(owner)
	ctx := auth.ContextWithCredentials(context.WithValue(context.Background(), ktime.CtxRealtimeClock, &ktime.SyntheticClock{}), creds)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}
	defer vfsObj.Release(ctx)
	nsFS, err := nsfs.NewFilesystem(vfsObj)
	if err != nil {
		t.Fatalf("creating nsfs: %v", err)
	}
	nsMount := vfsObj.NewDisconnectedMount(nsFS, nil, &vfs.MountOptions{Internal: true})
	nsFS.DecRef(ctx)
	defer nsMount.DecRef(ctx)
	vfsObj.MustRegisterFilesystemType(bpffs.Name, &bpffs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	ownerInode := nsfs.NewInode(ctx, nsMount, owner)
	owner.SetInode(ownerInode)
	target, alias := func() (*vfs.MountNamespace, *vfs.MountNamespace) {
		defer owner.DecRef(ctx)
		fs, root, err := vfsObj.NewFilesystem(ctx, creds, "", bpffs.Name, &vfs.MountOptions{})
		if err != nil {
			t.Fatalf("creating bpffs: %v", err)
		}
		fs.IncRef()
		root.IncRef()
		inodes := namespaceInodeFactory{mount: nsMount}
		return vfsObj.NewMountNamespaceFrom(ctx, creds, fs, root, &vfs.MountOptions{}, inodes, false),
			vfsObj.NewMountNamespaceFrom(ctx, creds, fs, root, &vfs.MountOptions{}, inodes, false)
	}()
	defer target.DecRef(ctx)
	defer alias.DecRef(ctx)

	liveInode := func(ns *auth.UserNamespace) *nsfs.Inode {
		t.Helper()
		ref := ns.TryGetInode()
		if ref == nil {
			t.Fatal("superblock owner has no live namespace inode")
		}
		defer ref.DecRef(ctx)
		inode, ok := ref.(*nsfs.Inode)
		if !ok || inode.Namespace() != ns {
			t.Fatalf("owner reference identifies %T, want an nsfs inode for its user namespace", ref)
		}
		return inode
	}
	if got := liveInode(owner); got != ownerInode {
		t.Fatal("bpffs did not retain the original owner's inode after its initial reference was dropped")
	}

	if err := vfsObj.PrepareSave(ctx, vfs.PrepareSaveOptions{}); err != nil {
		t.Fatalf("PrepareSave: %v", err)
	}
	roots := []any{target, alias, nsMount, owner}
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
	loadedTarget := restored[0].(*vfs.MountNamespace)
	loadedAlias := restored[1].(*vfs.MountNamespace)
	loadedNSMount := restored[2].(*vfs.Mount)
	loadedOwner := restored[3].(*auth.UserNamespace)
	loadedVFS := loadedNSMount.Filesystem().VirtualFilesystem()
	defer loadedVFS.Release(ctx)
	defer loadedNSMount.DecRef(ctx)
	func() {
		defer loadedTarget.DecRef(ctx)
		defer loadedAlias.DecRef(ctx)
		if err := loadedVFS.CompleteRestore(ctx, &vfs.CompleteRestoreOptions{}); err != nil {
			t.Fatalf("CompleteRestore: %v", err)
		}
		if loadedOwner == owner || liveInode(loadedOwner) == ownerInode {
			t.Fatal("checkpoint reused the original user namespace or inode")
		}
		loadedCtx := vfs.WithMountNamespace(ctx, loadedTarget)
		root := loadedTarget.Root(loadedCtx)
		defer root.DecRef(loadedCtx)
		opts := vfs.MountOptions{ReadOnly: true}
		before := loadedAlias.Poller.Seq()
		if err := loadedVFS.RemountAt(loadedCtx, auth.NewRootCredentials(loadedOwner), &vfs.PathOperation{Root: root, Start: root}, &opts, vfs.FilesystemAndMount); err != nil {
			t.Fatalf("remounting restored bpffs: %v", err)
		}
		if delta := loadedAlias.Poller.Seq() - before; delta != 1 {
			t.Fatalf("restored root-only alias notifications = %d, want 1", delta)
		}
	}()
	if ref := loadedOwner.TryGetInode(); ref != nil {
		ref.DecRef(ctx)
		t.Fatal("owner inode survived final restored filesystem teardown")
	}
}
