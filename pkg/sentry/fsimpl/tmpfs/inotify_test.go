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

package tmpfs

import (
	"sync/atomic"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// A read reports an event to a watch that was added before the read, on the
// file or on the directory that the file was moved to, while other goroutines
// write to the same open file.
func TestInotifyWatchAddedToOpenFile(t *testing.T) {
	ctx := contexttest.Context(t)
	creds := auth.CredentialsFromContext(ctx)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType("tmpfs", FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{
		AllowUserMount: true,
	})
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "" /* source */, "tmpfs", &vfs.MountOptions{}, nil /* nsfs */)
	if err != nil {
		t.Fatalf("NewMountNamespace() failed: %v", err)
	}
	defer mntns.DecRef(ctx)
	root := mntns.Root(ctx)
	defer root.DecRef(ctx)
	// RenameAt gets the mount namespace from the context.
	mntnsCtx := vfs.WithMountNamespace(ctx, mntns)
	pop := func(path string) *vfs.PathOperation {
		return &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	}

	dirs := [2]string{"a", "b"}
	var dirVDs [2]vfs.VirtualDentry
	for i, dir := range dirs {
		if err := vfsObj.MkdirAt(ctx, creds, pop(dir), &vfs.MkdirOptions{Mode: 0755}); err != nil {
			t.Fatalf("MkdirAt(%q) failed: %v", dir, err)
		}
		vd, err := vfsObj.GetDentryAt(ctx, creds, pop(dir), &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt(%q) failed: %v", dir, err)
		}
		defer vd.DecRef(ctx)
		dirVDs[i] = vd
	}
	fd, err := vfsObj.OpenAt(ctx, creds, pop("a/file"), &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
		Mode:  0644,
	})
	if err != nil {
		t.Fatalf("OpenAt() failed: %v", err)
	}
	defer fd.DecRef(ctx)
	if _, err := fd.Write(ctx, usermem.BytesIOSequence([]byte("x")), vfs.WriteOptions{}); err != nil {
		t.Fatalf("Write() failed: %v", err)
	}

	var done atomic.Bool
	var wg sync.WaitGroup
	defer wg.Wait()
	defer done.Store(true)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !done.Load() {
				// Writes do not cause the IN_ACCESS events that the watches
				// report, so only the read below can cause one.
				if _, err := fd.PWrite(ctx, usermem.BytesIOSequence([]byte("x")), 0, vfs.WriteOptions{}); err != nil {
					t.Errorf("PWrite() failed: %v", err)
				}
			}
		}()
	}

	for i := range 500 {
		from, to := i%2, (i+1)%2
		if err := vfsObj.RenameAt(mntnsCtx, creds, pop(dirs[from]+"/file"), pop(dirs[to]+"/file"), &vfs.RenameOptions{}); err != nil {
			t.Fatalf("RenameAt() failed: %v", err)
		}
		for _, target := range []*vfs.Dentry{fd.Dentry(), dirVDs[to].Dentry()} {
			// A new instance for each watch has no events from earlier watches.
			inotifyFD, err := vfs.NewInotifyFD(ctx, vfsObj, linux.O_NONBLOCK)
			if err != nil {
				t.Fatalf("NewInotifyFD() failed: %v", err)
			}
			if _, err := inotifyFD.Impl().(*vfs.Inotify).AddWatch(target, linux.IN_ACCESS); err != nil {
				t.Fatalf("AddWatch() failed: %v", err)
			}
			var buf [1]byte
			if _, err := fd.PRead(ctx, usermem.BytesIOSequence(buf[:]), 0, vfs.ReadOptions{}); err != nil {
				t.Fatalf("PRead() failed: %v", err)
			}
			if inotifyFD.Readiness(waiter.ReadableEvents) == 0 {
				t.Errorf("iteration %d: no event for a read after AddWatch()", i)
			}
			inotifyFD.DecRef(ctx)
			if got := target.Watches().Size(); got != 0 {
				t.Errorf("iteration %d: %d watches after the inotify instance was released, want 0", i, got)
			}
		}
	}
}
