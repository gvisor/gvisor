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

package cgroupfs

import (
	"bytes"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/host"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/state"
)

func TestCgroupCreatorOwnerSaveRestore(t *testing.T) {
	owner := &kernel.ContainerCPUOwner{}
	roots := []any{owner, &cgroupInode{creator: owner}}
	var buf bytes.Buffer
	if _, err := state.Save(context.Background(), &buf, &roots); err != nil {
		t.Fatal(err)
	}
	var restored []any
	if _, err := state.Load(context.Background(), &buf, &restored); err != nil {
		t.Fatal(err)
	}
	restoredOwner := restored[0].(*kernel.ContainerCPUOwner)
	cg := restored[1].(*cgroupInode)
	if restoredOwner == owner || cg.creator != restoredOwner {
		t.Fatal("cgroup creator lost shared logical owner identity across restore")
	}
	if !cg.HasContainerCPUOwner(restoredOwner) {
		t.Fatal("empty restored cgroup rejected its logical creator")
	}
}

func TestCgroupAllocationFailureLeavesNoPartialState(t *testing.T) {
	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("creating test kernel: %v", err)
	}
	ctx := k.SupervisorContext()
	hostFS, err := host.NewFilesystem(k.VFS())
	if err != nil {
		t.Fatalf("creating host filesystem: %v", err)
	}
	k.SetHostMount(k.VFS().NewDisconnectedMount(hostFS, nil, &vfs.MountOptions{Internal: true}))
	hostFS.DecRef(ctx)
	defer func() {
		k.GlobalInit().Release(ctx)
		k.Release()
	}()
	fs := &filesystem{}
	parent := &cgroupInode{dir: dir{fs: fs}}
	parent.cgi = parent
	parent.InodeAttrs.InitWithIDs(ctx, 0, 0, 0, 0, 1, linux.ModeDirectory|0755)
	parent.OrderedChildren.Init(kernfs.OrderedChildrenOptions{Writable: true})
	links, count := parent.Links(), fs.numCgroups.Load()
	nextID := func() (uint32, error) { return kernel.InvalidCgroupID, linuxerr.ENOSPC }
	for range 2 {
		child, err := parent.insertCgroup("unallocated", func() (kernfs.Inode, error) {
			return fs.newCgroupInodeWithAllocator(ctx, nil, parent, linux.ModeDirectory|0755, nextID)
		})
		if child != nil || err != linuxerr.ENOSPC {
			t.Fatalf("mkdir after ID exhaustion = %v, %v", child, err)
		}
		if parent.Links() != links || fs.numCgroups.Load() != count || parent.HasChildren() {
			t.Fatalf("failed mkdir changed parent/fs: links=%d cgroups=%d children=%t", parent.Links(), fs.numCgroups.Load(), parent.HasChildren())
		}
		if _, err := parent.Lookup(ctx, "unallocated"); err != linuxerr.ENOENT {
			t.Fatalf("failed mkdir retained its name: %v", err)
		}
		if _, err := k.CgroupRegistry().GetCgroup(kernel.InvalidCgroupID); err == nil {
			t.Fatal("failed mkdir registered cgroup ID 0")
		}
	}
	root, err := fs.newCgroupInodeWithAllocator(ctx, nil, nil, linux.ModeDirectory|0755, nextID)
	if root != nil || err != linuxerr.ENOSPC || fs.numCgroups.Load() != count {
		t.Fatalf("root after ID exhaustion = %v, %v, cgroups=%d", root, err, fs.numCgroups.Load())
	}
	if _, err := k.CgroupRegistry().GetCgroup(kernel.InvalidCgroupID); err == nil {
		t.Fatal("failed root creation registered cgroup ID 0")
	}
}
