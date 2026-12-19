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
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

func TestComputeInitialGroupsNamedHierarchy(t *testing.T) {
	tests := []struct {
		name               string
		inheritNamedChild  bool
		inheritOtherChild  bool
		customNamedEffRoot bool
		releaseNamed       bool
	}{
		{
			name:              "inherit controller-less named hierarchy",
			inheritNamedChild: true,
		},
		{
			name:               "empty inherit includes named hierarchy effective root",
			customNamedEffRoot: true,
		},
		{
			name:              "partial inherit fills missing named hierarchy",
			inheritOtherChild: true,
		},
		{
			name:         "dying named hierarchy skipped after release",
			releaseNamed: true,
		},
		{
			name:              "dying named hierarchy skipped even if inherited",
			inheritNamedChild: true,
			releaseNamed:      true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			vfsObj := &vfs.VirtualFilesystem{}
			err := vfsObj.Init(ctx)
			if err != nil {
				t.Fatalf("vfs.Init: %v", err)
			}
			defer vfsObj.Release(ctx)

			r := newCgroupRegistry()
			namedFS := seedStubHierarchy(vfsObj, r, 1, "h1", tc.customNamedEffRoot)
			defer namedFS.vfsfs.DecRef(ctx)

			otherFS := seedStubHierarchy(vfsObj, r, 2, "", false)
			defer otherFS.vfsfs.DecRef(ctx)

			if tc.releaseNamed {
				ts := newTaskSet(NewRootPIDNamespace(nil))
				task := &Task{
					cgroups: map[Cgroup]struct{}{namedFS.child: {}},
				}
				namedFS.child.IncRef()
				ts.mu.Lock()
				ts.Root.tids[task] = 1
				ts.mu.Unlock()

				k := &Kernel{
					tasks:          ts,
					cgroupRegistry: r,
				}
				k.ReleaseCgroupHierarchy(namedFS.hid)
				if len(task.cgroups) != 0 {
					t.Errorf("task.cgroups after ReleaseCgroupHierarchy = %d, want 0", len(task.cgroups))
				}
			}

			var inherit map[Cgroup]struct{}
			expected := make(map[Cgroup]struct{}, 2)

			if tc.inheritNamedChild {
				inherit = map[Cgroup]struct{}{namedFS.child: {}}
				if !tc.releaseNamed {
					expected[namedFS.child] = struct{}{}
				}
			} else if !tc.releaseNamed {
				expected[namedFS.effectiveRoot] = struct{}{}
			}

			if tc.inheritOtherChild {
				if inherit == nil {
					inherit = make(map[Cgroup]struct{})
				}
				inherit[otherFS.child] = struct{}{}
				expected[otherFS.child] = struct{}{}
			} else {
				expected[otherFS.effectiveRoot] = struct{}{}
			}

			got := r.computeInitialGroups(inherit)

			if len(got) != len(expected) {
				t.Errorf("len(computeInitialGroups) = %d, want %d", len(got), len(expected))
			}

			for cg := range expected {
				if _, ok := got[cg]; !ok {
					t.Errorf("computeInitialGroups missing expected cgroup for hierarchy %d", cg.HierarchyID())
				}
			}

			for cg := range got {
				cg.DecRef(ctx)
			}

			for _, fs := range []*stubV1CgroupFS{namedFS, otherFS} {
				fs.dropInitialRefs(ctx)
				for _, inode := range fs.inodes {
					if inode.decRefs != 1 {
						t.Errorf("hierarchy %d inode decRefs = %d, want 1", fs.hid, inode.decRefs)
					}
				}
			}
		})
	}
}

func TestPopulateNewCgroupHierarchySkipsSubgroupTask(t *testing.T) {
	tests := []struct {
		name             string
		alreadyInChild   bool
		expectedRootHits int
	}{
		{
			name:             "task not in hierarchy enters root",
			alreadyInChild:   false,
			expectedRootHits: 1,
		},
		{
			name:             "task already in subgroup skips root",
			alreadyInChild:   true,
			expectedRootHits: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			vfsObj := &vfs.VirtualFilesystem{}
			err := vfsObj.Init(ctx)
			if err != nil {
				t.Fatalf("vfs.Init: %v", err)
			}
			defer vfsObj.Release(ctx)

			r := newCgroupRegistry()
			fs := seedStubHierarchy(vfsObj, r, 1, "h1", false)
			defer fs.vfsfs.DecRef(ctx)

			ts := newTaskSet(NewRootPIDNamespace(nil))
			task := &Task{cgroups: make(map[Cgroup]struct{})}
			if tc.alreadyInChild {
				fs.child.IncRef()
				task.cgroups[fs.child] = struct{}{}
			}

			ts.mu.Lock()
			ts.Root.tids[task] = 1
			ts.mu.Unlock()

			k := &Kernel{
				tasks:          ts,
				cgroupRegistry: r,
			}
			k.PopulateNewCgroupHierarchy(fs.effectiveRoot)

			if len(task.cgroups) != 1 {
				t.Errorf("len(task.cgroups) = %d, want 1", len(task.cgroups))
			}

			expectedCG := fs.effectiveRoot
			if tc.alreadyInChild {
				expectedCG = fs.child
			}
			if _, ok := task.cgroups[expectedCG]; !ok {
				t.Errorf("task.cgroups missing expected cgroup")
			}

			rootInode := fs.effectiveRoot.CgroupImpl.(*stubCgroupInode)
			if rootInode.entered != tc.expectedRootHits {
				t.Errorf("root Enter count = %d, want %d", rootInode.entered, tc.expectedRootHits)
			}

			for cg := range task.cgroups {
				cg.DecRef(ctx)
			}
			fs.dropInitialRefs(ctx)
			for _, inode := range fs.inodes {
				if inode.decRefs != 1 {
					t.Errorf("hierarchy %d inode decRefs = %d, want 1", fs.hid, inode.decRefs)
				}
			}
		})
	}
}

func seedStubHierarchy(
	vfsObj *vfs.VirtualFilesystem,
	r *CgroupRegistry,
	hid uint32,
	name string,
	customEffRoot bool,
) *stubV1CgroupFS {
	fs := &stubV1CgroupFS{hid: hid}
	fs.vfsfs.Init(vfsObj, nil, fs)
	fs.root = fs.newStubCgroup()
	fs.effectiveRoot = fs.root
	if customEffRoot {
		fs.effectiveRoot = fs.newStubCgroup()
	}
	fs.child = fs.newStubCgroup()

	h := hierarchy{
		id:   hid,
		name: name,
		fs:   fs.VFSFilesystem(),
	}
	r.mu.Lock()
	r.hierarchies[hid] = h
	if name != "" {
		r.hierarchiesByName[name] = h
	}
	r.mu.Unlock()

	return fs
}

type stubV1CgroupFS struct {
	vfs.FilesystemImpl
	vfsfs         vfs.Filesystem
	hid           uint32
	root          Cgroup
	effectiveRoot Cgroup
	child         Cgroup
	cgroups       []Cgroup
	inodes        []*stubCgroupInode
}

var _ cgroupFS = (*stubV1CgroupFS)(nil)

func (*stubV1CgroupFS) Release(context.Context)          {}
func (f *stubV1CgroupFS) VFSFilesystem() *vfs.Filesystem { return &f.vfsfs }
func (f *stubV1CgroupFS) InitializeHierarchyID(hid uint32) {
	f.hid = hid
}
func (f *stubV1CgroupFS) RootCgroup() Cgroup          { return f.root }
func (f *stubV1CgroupFS) EffectiveRootCgroup() Cgroup { return f.effectiveRoot }

func (f *stubV1CgroupFS) newStubCgroup() Cgroup {
	inode := &stubCgroupInode{fs: f}
	var d kernfs.Dentry
	d.Init(nil, inode)
	cg := Cgroup{
		Dentry:     &d,
		CgroupImpl: inode,
	}
	f.cgroups = append(f.cgroups, cg)
	f.inodes = append(f.inodes, inode)
	return cg
}

func (f *stubV1CgroupFS) dropInitialRefs(ctx context.Context) {
	for _, cg := range f.cgroups {
		cg.DecRef(ctx)
	}
}

type stubCgroupInode struct {
	kernfs.Inode
	CgroupImpl
	fs      *stubV1CgroupFS
	decRefs int
	entered int
}

func (*stubCgroupInode) Mode() linux.FileMode            { return linux.ModeDirectory | 0o755 }
func (*stubCgroupInode) RegisterDentry(*kernfs.Dentry)   {}
func (*stubCgroupInode) UnregisterDentry(*kernfs.Dentry) {}
func (c *stubCgroupInode) DecRef(context.Context)        { c.decRefs++ }
func (*stubCgroupInode) Anonymous() bool                 { return true }
func (*stubCgroupInode) Controllers() []CgroupController { return nil }
func (c *stubCgroupInode) HierarchyID() uint32           { return c.fs.hid }
func (c *stubCgroupInode) Enter(*Task)                   { c.entered++ }
func (*stubCgroupInode) Leave(*Task)                     {}
