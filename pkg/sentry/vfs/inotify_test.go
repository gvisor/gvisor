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
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/state"
)

func TestWatchesSize(t *testing.T) {
	for _, tc := range []struct {
		name string
		mask uint32
		// remove removes the watch wd of the instance fd on target.
		remove func(t *testing.T, ctx context.Context, fd *FileDescription, wd int32, target *mountTestDentry)
	}{
		{
			name: "RmWatch",
			mask: linux.IN_ACCESS,
			remove: func(t *testing.T, ctx context.Context, fd *FileDescription, wd int32, target *mountTestDentry) {
				if err := fd.Impl().(*Inotify).RmWatch(ctx, wd); err != nil {
					t.Errorf("RmWatch(%d) failed: %v", wd, err)
				}
				fd.DecRef(ctx)
			},
		},
		{
			name: "Release",
			mask: linux.IN_ACCESS,
			remove: func(t *testing.T, ctx context.Context, fd *FileDescription, wd int32, target *mountTestDentry) {
				fd.DecRef(ctx)
			},
		},
		{
			name: "OneShot",
			mask: linux.IN_ACCESS | linux.IN_ONESHOT,
			remove: func(t *testing.T, ctx context.Context, fd *FileDescription, wd int32, target *mountTestDentry) {
				target.watches.Notify(ctx, "", linux.IN_ACCESS, 0 /* cookie */, PathEvent, false /* unlinked */)
				fd.DecRef(ctx)
			},
		},
		{
			name: "HandleDeletion",
			mask: linux.IN_ACCESS,
			remove: func(t *testing.T, ctx context.Context, fd *FileDescription, wd int32, target *mountTestDentry) {
				target.watches.HandleDeletion(ctx)
				fd.DecRef(ctx)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := contexttest.Context(t)
			vfsObj := &VirtualFilesystem{}
			if err := vfsObj.Init(ctx); err != nil {
				t.Fatalf("VFS init: %v", err)
			}
			defer vfsObj.Release(ctx)
			target := newMountTestDentry()
			checkSize := func(want int) {
				t.Helper()
				if got := target.watches.Size(); got != want {
					t.Errorf("Size() = %d, want %d", got, want)
				}
			}
			checkSize(0)

			// Repeat to check that a set that became empty can be reused.
			for range 2 {
				fd, err := NewInotifyFD(ctx, vfsObj, linux.O_NONBLOCK)
				if err != nil {
					t.Fatalf("NewInotifyFD() failed: %v", err)
				}
				i := fd.Impl().(*Inotify)
				wd, err := i.AddWatch(target.dentry(), tc.mask)
				if err != nil {
					t.Fatalf("AddWatch() failed: %v", err)
				}
				checkSize(1)
				// A second call for the same target updates the watch.
				if _, err := i.AddWatch(target.dentry(), tc.mask); err != nil {
					t.Fatalf("second AddWatch() failed: %v", err)
				}
				checkSize(1)
				tc.remove(t, ctx, fd, wd, target)
				checkSize(0)
			}
		})
	}
}

func TestWatchesSizeMultipleInstances(t *testing.T) {
	ctx := contexttest.Context(t)
	vfsObj := &VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}
	defer vfsObj.Release(ctx)
	target := newMountTestDentry()

	const n = 3
	var fds []*FileDescription
	for i := range n {
		fd, err := NewInotifyFD(ctx, vfsObj, linux.O_NONBLOCK)
		if err != nil {
			t.Fatalf("NewInotifyFD() failed: %v", err)
		}
		fds = append(fds, fd)
		if _, err := fd.Impl().(*Inotify).AddWatch(target.dentry(), linux.IN_ACCESS); err != nil {
			t.Fatalf("AddWatch() failed: %v", err)
		}
		if got, want := target.watches.Size(), i+1; got != want {
			t.Errorf("Size() = %d after adding a watch, want %d", got, want)
		}
	}
	for i, fd := range fds {
		fd.DecRef(ctx)
		if got, want := target.watches.Size(), n-i-1; got != want {
			t.Errorf("Size() = %d after releasing an instance, want %d", got, want)
		}
	}
}

func TestWatchesSizeAfterRestore(t *testing.T) {
	defer state.EnableGraphEngine(state.GraphEngineEnabled())
	for _, tc := range []struct {
		name  string
		graph bool
	}{
		{name: "wire", graph: false},
		{name: "graph", graph: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state.EnableGraphEngine(tc.graph)
			for _, size := range []int{0, 2} {
				before := Watches{ws: make(map[uint64]*Watch)}
				for id := range size {
					before.ws[uint64(id)] = &Watch{wd: int32(id)}
				}
				before.size.Store(int32(size))

				var buf bytes.Buffer
				if _, err := state.Save(context.Background(), &buf, &before); err != nil {
					t.Fatalf("Save() failed: %v", err)
				}
				var after Watches
				if _, err := state.Load(context.Background(), &buf, &after); err != nil {
					t.Fatalf("Load() failed: %v", err)
				}
				if got := after.Size(); got != size {
					t.Errorf("Size() = %d after restore, want %d", got, size)
				}
			}
		})
	}
}
