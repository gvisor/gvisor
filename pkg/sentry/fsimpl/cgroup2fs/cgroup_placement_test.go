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

package cgroup2fs_test

import (
	"fmt"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/cgroup2fs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/kernel/sched"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

type placementEnv struct {
	k       *kernel.Kernel
	ctx     context.Context
	creds   *auth.Credentials
	cg2Root vfs.VirtualDentry
	mntns   *vfs.MountNamespace
	root    vfs.VirtualDentry
}

func newPlacementEnv(t *testing.T, initCgroup2 bool) *placementEnv {
	t.Helper()

	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("testutil.Boot() failed: %v", err)
	}
	t.Cleanup(func() {
		k.Timekeeper().Destroy()
	})

	ctx := k.SupervisorContext()
	creds := auth.CredentialsFromContext(ctx)

	var cg2Root vfs.VirtualDentry
	if initCgroup2 {
		cg2Mount, err := cgroup2fs.InitHierarchy(ctx, k)
		if err != nil {
			t.Fatalf("cgroup2fs.InitHierarchy() failed: %v", err)
		}
		t.Cleanup(func() {
			cg2Mount.DecRef(ctx)
		})
		cg2Root = vfs.MakeVirtualDentry(cg2Mount, cg2Mount.Root())
	}

	mntns, err := k.VFS().NewMountNamespace(ctx, creds, "", "tmpfs", &vfs.MountOptions{}, k)
	if err != nil {
		t.Fatalf("NewMountNamespace() failed: %v", err)
	}
	t.Cleanup(func() {
		mntns.DecRef(ctx)
	})
	root := mntns.Root(ctx)
	t.Cleanup(func() {
		root.DecRef(ctx)
	})

	return &placementEnv{
		k:       k,
		ctx:     ctx,
		creds:   creds,
		cg2Root: cg2Root,
		mntns:   mntns,
		root:    root,
	}
}

func (e *placementEnv) mkdirCgroup(t *testing.T, relPath string) kernel.Cgroup2 {
	t.Helper()
	pop := &vfs.PathOperation{
		Root:  e.cg2Root,
		Start: e.cg2Root,
		Path:  fspath.Parse(relPath),
	}
	if err := e.k.VFS().MkdirAt(e.ctx, e.creds, pop, &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("MkdirAt(%q) failed: %v", relPath, err)
	}
	vd, err := e.k.VFS().GetDentryAt(e.ctx, e.creds, pop, &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(%q) failed: %v", relPath, err)
	}
	defer vd.DecRef(e.ctx)
	cg, ok := cgroup2fs.CgroupFromDentry(vd.Dentry())
	if !ok {
		t.Fatalf("dentry %q is not a cgroup2 node", relPath)
	}
	return cg
}

func (e *placementEnv) rmdirCgroup(relPath string) error {
	pop := &vfs.PathOperation{
		Root:  e.cg2Root,
		Start: e.cg2Root,
		Path:  fspath.Parse(relPath),
	}
	return e.k.VFS().RmdirAt(vfs.WithMountNamespace(e.ctx, e.mntns), e.creds, pop)
}

func (e *placementEnv) prepareTaskConfig(name string, initialCG kernel.Cgroup2, cgns *kernel.CgroupNamespace) (*kernel.ThreadGroup, *kernel.TaskConfig, error) {
	m, err := mm.NewMemoryManager(e.k, e.k.MemoryFile())
	if err != nil {
		return nil, nil, fmt.Errorf("NewMemoryManager() failed: %w", err)
	}
	if cgns == nil {
		cgns = e.k.RootCgroupNamespace()
	}

	tg := e.k.NewThreadGroup(e.k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, e.k.GlobalInit().Limits())
	cfg := &kernel.TaskConfig{
		Kernel:           e.k,
		ThreadGroup:      tg,
		TaskImage:        &kernel.TaskImage{Name: name, MemoryManager: m},
		Credentials:      e.creds,
		NetworkNamespace: e.k.RootNetworkNamespace(),
		AllowedCPUMask:   sched.NewFullCPUSet(e.k.ApplicationCores()),
		UTSNamespace:     e.k.RootUTSNamespace(),
		IPCNamespace:     e.k.RootIPCNamespace(),
		CgroupNamespace:  cgns,
		MountNamespace:   e.mntns,
		FSContext:        kernel.NewFSContext(e.root, e.root, 0022),
		FDTable:          e.k.NewFDTable(),
		UserCounters:     e.k.GetUserCounters(e.creds.RealKUID),
		InitialCgroupV2:  initialCG,
	}
	cfg.UTSNamespace.IncRef()
	cfg.IPCNamespace.IncRef()
	cfg.CgroupNamespace.IncRef()
	cfg.NetworkNamespace.IncRef()
	cfg.Credentials.UserNamespace.IncRef()
	cfg.MountNamespace.IncRef()
	return tg, cfg, nil
}

func (e *placementEnv) newTaskWithContext(ctx context.Context, name string, initialCG kernel.Cgroup2, cgns *kernel.CgroupNamespace) (*kernel.Task, error) {
	tg, cfg, err := e.prepareTaskConfig(name, initialCG, cgns)
	if err != nil {
		return nil, err
	}
	task, err := e.k.TaskSet().NewTask(ctx, cfg)
	if err != nil {
		tg.Release(e.ctx)
		return nil, err
	}
	return task, nil
}

func (e *placementEnv) newTask(name string, initialCG kernel.Cgroup2, cgns *kernel.CgroupNamespace) (*kernel.Task, error) {
	return e.newTaskWithContext(e.ctx, name, initialCG, cgns)
}

func TestNewTaskInitialCgroupV2(t *testing.T) {
	t.Run("valid_child", func(t *testing.T) {
		env := newPlacementEnv(t, true)
		target := env.mkdirCgroup(t, "live")

		task, err := env.newTask("init", target, nil)
		if err != nil {
			t.Fatalf("newTask(live) failed: %v", err)
		}
		if got := task.Cgroup2(); got != target {
			t.Errorf("task.Cgroup2() = %v, want %v", got, target)
		}
		if got := task.GetCgroup2Entry(nil).Path; got != "/live" {
			t.Errorf("task cgroup path = %q, want %q", got, "/live")
		}
		if got, err := target.ReadControl(env.ctx, "pids.current"); err != nil || got != "1\n" {
			t.Errorf("pids.current = (%q, %v), want (%q, nil)", got, err, "1\n")
		}
		if err := env.rmdirCgroup("live"); !linuxerr.Equals(linuxerr.EBUSY, err) {
			t.Errorf("RmdirAt(live) = %v, want EBUSY", err)
		}
		if err := target.WriteControl(env.ctx, "cgroup.subtree_control", "+memory"); !linuxerr.Equals(linuxerr.EBUSY, err) {
			t.Errorf("WriteControl(subtree_control, +memory) = %v, want EBUSY", err)
		}
	})

	t.Run("deleted_and_recreated_with_pids_max_zero", func(t *testing.T) {
		env := newPlacementEnv(t, true)
		parent := env.mkdirCgroup(t, "parent")
		if err := parent.WriteControl(env.ctx, "cgroup.subtree_control", "+pids"); err != nil {
			t.Fatalf("WriteControl(parent subtree_control, +pids) failed: %v", err)
		}
		stale := env.mkdirCgroup(t, "parent/target")
		if err := env.rmdirCgroup("parent/target"); err != nil {
			t.Fatalf("RmdirAt(parent/target) failed: %v", err)
		}

		replacement := env.mkdirCgroup(t, "parent/target")
		if err := replacement.WriteControl(env.ctx, "pids.max", "0"); err != nil {
			t.Fatalf("WriteControl(pids.max, 0) failed: %v", err)
		}

		if _, err := env.newTask("replacement", replacement, nil); !linuxerr.Equals(linuxerr.EAGAIN, err) {
			t.Errorf("newTask(replacement with pids.max=0) = %v, want EAGAIN", err)
		}
		if _, err := env.newTask("stale", stale, nil); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Errorf("newTask(deleted cgroup) = %v, want ENOENT", err)
		}
		if got, err := replacement.ReadControl(env.ctx, "pids.current"); err != nil || got != "0\n" {
			t.Errorf("replacement pids.current = (%q, %v), want (%q, nil)", got, err, "0\n")
		}
		if got, err := parent.ReadControl(env.ctx, "pids.current"); err != nil || got != "0\n" {
			t.Errorf("parent pids.current = (%q, %v), want (%q, nil)", got, err, "0\n")
		}
		// Verify the rejected placement did not corrupt parent population counts.
		if err := env.rmdirCgroup("parent/target"); err != nil {
			t.Fatalf("RmdirAt(parent/target) failed: %v", err)
		}
		if err := env.rmdirCgroup("parent"); err != nil {
			t.Errorf("RmdirAt(parent) after rejected deleted-child placement failed: %v", err)
		}
	})

	t.Run("deleted_error_precedence", func(t *testing.T) {
		env := newPlacementEnv(t, true)

		withSubtree := env.mkdirCgroup(t, "del-subtree")
		if err := withSubtree.WriteControl(env.ctx, "cgroup.subtree_control", "+memory"); err != nil {
			t.Fatalf("WriteControl(subtree_control, +memory) failed: %v", err)
		}
		if err := env.rmdirCgroup("del-subtree"); err != nil {
			t.Fatalf("RmdirAt(del-subtree) failed: %v", err)
		}
		if _, err := env.newTask("del-subtree", withSubtree, nil); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Errorf("newTask(deleted + subtree_control) = %v, want ENOENT", err)
		}

		withPidsZero := env.mkdirCgroup(t, "del-pids")
		if err := withPidsZero.WriteControl(env.ctx, "pids.max", "0"); err != nil {
			t.Fatalf("WriteControl(pids.max, 0) failed: %v", err)
		}
		if err := env.rmdirCgroup("del-pids"); err != nil {
			t.Fatalf("RmdirAt(del-pids) failed: %v", err)
		}
		if _, err := env.newTask("del-pids", withPidsZero, nil); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Errorf("newTask(deleted + pids.max=0) = %v, want ENOENT", err)
		}
	})

	t.Run("non_root_with_subtree_control", func(t *testing.T) {
		env := newPlacementEnv(t, true)
		target := env.mkdirCgroup(t, "internal")
		if err := target.WriteControl(env.ctx, "cgroup.subtree_control", "+memory"); err != nil {
			t.Fatalf("WriteControl(subtree_control, +memory) failed: %v", err)
		}
		if _, err := env.newTask("init", target, nil); !linuxerr.Equals(linuxerr.EBUSY, err) {
			t.Errorf("newTask(non-root with subtree_control) = %v, want EBUSY", err)
		}
		if got, err := target.ReadControl(env.ctx, "pids.current"); err != nil || got != "0\n" {
			t.Errorf("pids.current = (%q, %v), want (%q, nil)", got, err, "0\n")
		}
		if got, err := target.ReadControl(env.ctx, "cgroup.events"); err != nil || !strings.Contains(got, "populated 0\n") {
			t.Errorf("cgroup.events = (%q, %v), want populated 0", got, err)
		}
		// Disabling subtree_control re-enables placement into the same cgroup,
		// even if an empty child directory exists.
		if err := target.WriteControl(env.ctx, "cgroup.subtree_control", "-memory"); err != nil {
			t.Fatalf("WriteControl(subtree_control, -memory) failed: %v", err)
		}
		_ = env.mkdirCgroup(t, "internal/empty-child")
		task, err := env.newTask("init-after-disable", target, nil)
		if err != nil {
			t.Fatalf("newTask after disabling subtree_control failed: %v", err)
		}
		if got := task.Cgroup2(); got != target {
			t.Errorf("task.Cgroup2() = %v, want %v", got, target)
		}
	})

	t.Run("ancestor_pids_max_rollback", func(t *testing.T) {
		env := newPlacementEnv(t, true)
		parent := env.mkdirCgroup(t, "pids-parent")
		if err := parent.WriteControl(env.ctx, "cgroup.subtree_control", "+pids"); err != nil {
			t.Fatalf("WriteControl(subtree_control, +pids) failed: %v", err)
		}
		child := env.mkdirCgroup(t, "pids-parent/child")
		if err := parent.WriteControl(env.ctx, "pids.max", "0"); err != nil {
			t.Fatalf("WriteControl(parent pids.max, 0) failed: %v", err)
		}
		if _, err := env.newTask("child-init", child, nil); !linuxerr.Equals(linuxerr.EAGAIN, err) {
			t.Errorf("newTask(ancestor pids.max=0) = %v, want EAGAIN", err)
		}
		if got, err := child.ReadControl(env.ctx, "pids.current"); err != nil || got != "0\n" {
			t.Errorf("child pids.current = (%q, %v), want (%q, nil)", got, err, "0\n")
		}
		if got, err := parent.ReadControl(env.ctx, "pids.current"); err != nil || got != "0\n" {
			t.Errorf("parent pids.current = (%q, %v), want (%q, nil)", got, err, "0\n")
		}
		if err := env.rmdirCgroup("pids-parent/child"); err != nil {
			t.Errorf("RmdirAt(pids-parent/child) failed: %v", err)
		}
	})

	t.Run("post_can_enter_failure_unwind", func(t *testing.T) {
		env := newPlacementEnv(t, true)
		parent := env.mkdirCgroup(t, "unwind-parent")
		if err := parent.WriteControl(env.ctx, "cgroup.subtree_control", "+pids"); err != nil {
			t.Fatalf("WriteControl(subtree_control, +pids) failed: %v", err)
		}
		target := env.mkdirCgroup(t, "unwind-parent/target")

		// With 0 live tasks, WaitExited returns immediately and disables further
		// task creation after CanEnter has already charged pids.committed.
		env.k.WaitExited()
		if _, err := env.newTask("after-wait", target, nil); err == nil || !strings.Contains(err.Error(), "task creation disabled") {
			t.Fatalf("newTask after WaitExited = %v, want task creation disabled error", err)
		}
		if got, err := target.ReadControl(env.ctx, "pids.current"); err != nil || got != "0\n" {
			t.Errorf("target pids.current = (%q, %v), want (%q, nil)", got, err, "0\n")
		}
		if got, err := parent.ReadControl(env.ctx, "pids.current"); err != nil || got != "0\n" {
			t.Errorf("parent pids.current = (%q, %v), want (%q, nil)", got, err, "0\n")
		}
		// Confirms treeMu was released and target remained unpopulated.
		if err := env.rmdirCgroup("unwind-parent/target"); err != nil {
			t.Fatalf("RmdirAt(unwind-parent/target) failed: %v", err)
		}
		if err := env.rmdirCgroup("unwind-parent"); err != nil {
			t.Fatalf("RmdirAt(unwind-parent) failed: %v", err)
		}
	})

	t.Run("root_and_default_placement", func(t *testing.T) {
		env := newPlacementEnv(t, true)
		rootCG := env.k.Cgroup2FS().RootCgroup()
		if got, err := rootCG.ReadControl(env.ctx, "cgroup.subtree_control"); err != nil || strings.TrimSpace(got) == "" {
			t.Fatalf("root cgroup.subtree_control = (%q, %v), want non-empty", got, err)
		}
		// Explicit root placement succeeds even with root subtree_control enabled.
		task, err := env.newTask("root-init", rootCG, nil)
		if err != nil {
			t.Fatalf("newTask(root with subtree_control) failed: %v", err)
		}
		if got := task.Cgroup2(); got != rootCG {
			t.Errorf("task.Cgroup2() = %v, want root %v", got, rootCG)
		}
		if got := task.GetCgroup2Entry(nil).Path; got != "/" {
			t.Errorf("task cgroup path = %q, want %q", got, "/")
		}

		// Default nil InitialCgroupV2 with RootCgroupNamespace succeeds.
		defaultTask, err := env.newTask("default-root", nil, nil)
		if err != nil {
			t.Fatalf("newTask(nil, root cgroupns) failed: %v", err)
		}
		if got := defaultTask.Cgroup2(); got != rootCG {
			t.Errorf("defaultTask.Cgroup2() = %v, want root %v", got, rootCG)
		}
	})

	t.Run("unmounted_cgroup2_default", func(t *testing.T) {
		env := newPlacementEnv(t, false)
		if env.k.Cgroup2FS().EverMounted() {
			t.Fatalf("EverMounted() = true, want false")
		}
		task, err := env.newTask("unmounted-init", nil, nil)
		if err != nil {
			t.Fatalf("newTask with unmounted cgroup2 failed: %v", err)
		}
		if got, want := task.Cgroup2(), env.k.Cgroup2FS().RootCgroup(); got != want {
			t.Errorf("task.Cgroup2() = %v, want %v", got, want)
		}
	})

	t.Run("cgroup_namespace_root", func(t *testing.T) {
		env := newPlacementEnv(t, true)

		liveCG := env.mkdirCgroup(t, "ns-live")
		liveNS := env.k.NewCgroupNamespace(env.ctx, liveCG, env.k.RootUserNamespace())
		defer liveNS.DecRef(env.ctx)
		task, err := env.newTask("ns-live", nil, liveNS)
		if err != nil {
			t.Fatalf("newTask(live cgroupns) failed: %v", err)
		}
		if got := task.Cgroup2(); got != liveCG {
			t.Errorf("task.Cgroup2() = %v, want %v", got, liveCG)
		}
		if got := task.CgroupNamespace(); got != liveNS {
			t.Errorf("task.CgroupNamespace() = %v, want %v", got, liveNS)
		}
		if got := task.GetCgroup2Entry(liveNS).Path; got != "/" {
			t.Errorf("GetCgroup2Entry(liveNS).Path = %q, want %q", got, "/")
		}
		if got, err := liveCG.ReadControl(env.ctx, "pids.current"); err != nil || got != "1\n" {
			t.Errorf("liveCG pids.current = (%q, %v), want (%q, nil)", got, err, "1\n")
		}

		deletedCG := env.mkdirCgroup(t, "ns-deleted")
		deletedNS := env.k.NewCgroupNamespace(env.ctx, deletedCG, env.k.RootUserNamespace())
		defer deletedNS.DecRef(env.ctx)
		if err := env.rmdirCgroup("ns-deleted"); err != nil {
			t.Fatalf("RmdirAt(ns-deleted) failed: %v", err)
		}
		if _, err := env.newTask("ns-deleted", nil, deletedNS); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Errorf("newTask(deleted cgroupns) = %v, want ENOENT", err)
		}

		subtreeCG := env.mkdirCgroup(t, "ns-subtree")
		subtreeNS := env.k.NewCgroupNamespace(env.ctx, subtreeCG, env.k.RootUserNamespace())
		defer subtreeNS.DecRef(env.ctx)
		if err := subtreeCG.WriteControl(env.ctx, "cgroup.subtree_control", "+memory"); err != nil {
			t.Fatalf("WriteControl(subtree_control, +memory) failed: %v", err)
		}
		if _, err := env.newTask("ns-subtree", nil, subtreeNS); !linuxerr.Equals(linuxerr.EBUSY, err) {
			t.Errorf("newTask(subtree_control cgroupns) = %v, want EBUSY", err)
		}
		if err := env.rmdirCgroup("ns-subtree"); err != nil {
			t.Errorf("RmdirAt(ns-subtree) after rejected placement failed: %v", err)
		}
	})

	t.Run("initial_cgroup_precedence_over_cgroupns", func(t *testing.T) {
		env := newPlacementEnv(t, true)

		// Valid InitialCgroupV2 (/cid/leaf) paired with a CgroupNamespace rooted
		// at /cid which has subtree_control enabled must succeed and place into
		// /cid/leaf.
		nsRoot := env.mkdirCgroup(t, "cid")
		if err := nsRoot.WriteControl(env.ctx, "cgroup.subtree_control", "+memory +pids"); err != nil {
			t.Fatalf("WriteControl(cid subtree_control) failed: %v", err)
		}
		leaf := env.mkdirCgroup(t, "cid/leaf")
		cgns := env.k.NewCgroupNamespace(env.ctx, nsRoot, env.k.RootUserNamespace())
		defer cgns.DecRef(env.ctx)

		task, err := env.newTask("exec-leaf", leaf, cgns)
		if err != nil {
			t.Fatalf("newTask(leaf, cgns with subtree_control) failed: %v", err)
		}
		if got := task.Cgroup2(); got != leaf {
			t.Errorf("task.Cgroup2() = %v, want %v", got, leaf)
		}
		if got := task.GetCgroup2Entry(cgns).Path; got != "/leaf" {
			t.Errorf("GetCgroup2Entry(cgns).Path = %q, want %q", got, "/leaf")
		}

		// Invalid InitialCgroupV2 paired with a valid CgroupNamespace must fail
		// rather than falling back to CgroupNamespace.Root().
		validNSRoot := env.mkdirCgroup(t, "valid-ns")
		validNS := env.k.NewCgroupNamespace(env.ctx, validNSRoot, env.k.RootUserNamespace())
		defer validNS.DecRef(env.ctx)
		deletedTarget := env.mkdirCgroup(t, "bad-initial")
		if err := env.rmdirCgroup("bad-initial"); err != nil {
			t.Fatalf("RmdirAt(bad-initial) failed: %v", err)
		}
		if _, err := env.newTask("bad-initial", deletedTarget, validNS); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Errorf("newTask(deleted initial, valid cgns) = %v, want ENOENT", err)
		}
		if got, err := validNSRoot.ReadControl(env.ctx, "pids.current"); err != nil || got != "0\n" {
			t.Errorf("validNSRoot pids.current = (%q, %v), want (%q, nil)", got, err, "0\n")
		}
	})

	t.Run("invalid_inputs_fail_closed", func(t *testing.T) {
		env := newPlacementEnv(t, true)
		otherEnv := newPlacementEnv(t, true)

		// Foreign-kernel InitialCgroupV2 must be rejected with EINVAL.
		foreignCG := otherEnv.mkdirCgroup(t, "foreign")
		if _, err := env.newTask("foreign", foreignCG, nil); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("newTask(foreign cgroup) = %v, want EINVAL", err)
		}

		// CgroupNamespace with nil Root() must be rejected with EINVAL.
		nilRootNS := env.k.NewCgroupNamespace(env.ctx, nil, env.k.RootUserNamespace())
		defer nilRootNS.DecRef(env.ctx)
		if _, err := env.newTask("nil-root-ns", nil, nilRootNS); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("newTask(nil cgroupns root) = %v, want EINVAL", err)
		}

		// Task-context NewTask with non-nil InitialCgroupV2 must fail closed,
		// while task-context NewTask with nil InitialCgroupV2 inherits srcT's cgroup.
		parentCG := env.mkdirCgroup(t, "fork-parent")
		otherCG := env.mkdirCgroup(t, "fork-other")
		parentTask, err := env.newTask("parent", parentCG, nil)
		if err != nil {
			t.Fatalf("newTask(parent) failed: %v", err)
		}
		if _, err := env.newTaskWithContext(parentTask.AsyncContext(), "bad-fork", otherCG, nil); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("newTask(task ctx, non-nil InitialCgroupV2) = %v, want EINVAL", err)
		}
		childTask, err := env.newTaskWithContext(parentTask.AsyncContext(), "good-fork", nil, nil)
		if err != nil {
			t.Fatalf("newTask(task ctx, nil InitialCgroupV2) failed: %v", err)
		}
		if got := childTask.Cgroup2(); got != parentCG {
			t.Errorf("childTask.Cgroup2() = %v, want parent %v", got, parentCG)
		}
	})

	t.Run("frozen_target", func(t *testing.T) {
		env := newPlacementEnv(t, true)
		target := env.mkdirCgroup(t, "frozen")
		if err := target.WriteControl(env.ctx, "cgroup.freeze", "1"); err != nil {
			t.Fatalf("WriteControl(cgroup.freeze, 1) failed: %v", err)
		}
		task, err := env.newTask("frozen-init", target, nil)
		if err != nil {
			t.Fatalf("newTask(frozen) failed: %v", err)
		}
		if got := task.Cgroup2(); got != target {
			t.Errorf("task.Cgroup2() = %v, want %v", got, target)
		}
		if got, err := target.ReadControl(env.ctx, "cgroup.events"); err != nil || got != "populated 1\nfrozen 0\n" {
			t.Errorf("cgroup.events = (%q, %v), want %q", got, err, "populated 1\nfrozen 0\n")
		}
	})
}

func TestNewTaskInitialCgroupV2Races(t *testing.T) {
	const iterations = 32

	t.Run("race_with_rmdir", func(t *testing.T) {
		env := newPlacementEnv(t, true)
		for i := range iterations {
			parentName := fmt.Sprintf("race-rmdir-parent-%d", i)
			childName := parentName + "/child"
			parent := env.mkdirCgroup(t, parentName)
			if err := parent.WriteControl(env.ctx, "cgroup.subtree_control", "+pids"); err != nil {
				t.Fatalf("iter %d: WriteControl(parent subtree_control, +pids) failed: %v", i, err)
			}
			target := env.mkdirCgroup(t, childName)

			tg, cfg, err := env.prepareTaskConfig(childName, target, nil)
			if err != nil {
				t.Fatalf("iter %d: prepareTaskConfig failed: %v", i, err)
			}

			start := make(chan struct{})
			var (
				task     *kernel.Task
				taskErr  error
				rmdirErr error
			)
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				task, taskErr = env.k.TaskSet().NewTask(env.ctx, cfg)
			}()
			go func() {
				defer wg.Done()
				<-start
				rmdirErr = env.rmdirCgroup(childName)
			}()
			close(start)
			wg.Wait()
			if taskErr != nil {
				tg.Release(env.ctx)
			}

			switch {
			case taskErr == nil && linuxerr.Equals(linuxerr.EBUSY, rmdirErr):
				if target.Deleted() {
					t.Fatalf("iter %d: task entered deleted cgroup", i)
				}
				if got := task.Cgroup2(); got != target {
					t.Fatalf("iter %d: task.Cgroup2() = %v, want %v", i, got, target)
				}
				if got, err := target.ReadControl(env.ctx, "pids.current"); err != nil || got != "1\n" {
					t.Fatalf("iter %d: target pids.current = (%q, %v), want 1", i, got, err)
				}
			case rmdirErr == nil && linuxerr.Equals(linuxerr.ENOENT, taskErr):
				if !target.Deleted() {
					t.Fatalf("iter %d: rmdir succeeded but target not marked deleted", i)
				}
				if got, err := parent.ReadControl(env.ctx, "pids.current"); err != nil || got != "0\n" {
					t.Fatalf("iter %d: parent pids.current = (%q, %v), want 0", i, got, err)
				}
				if err := env.rmdirCgroup(parentName); err != nil {
					t.Fatalf("iter %d: RmdirAt(%q) after child deletion failed: %v", i, parentName, err)
				}
			default:
				t.Fatalf("iter %d: unexpected race result: newTask=%v, rmdir=%v", i, taskErr, rmdirErr)
			}
		}
	})

	t.Run("race_with_subtree_control", func(t *testing.T) {
		env := newPlacementEnv(t, true)
		for i := range iterations {
			name := fmt.Sprintf("race-subtree-%d", i)
			target := env.mkdirCgroup(t, name)

			tg, cfg, err := env.prepareTaskConfig(name, target, nil)
			if err != nil {
				t.Fatalf("iter %d: prepareTaskConfig failed: %v", i, err)
			}

			start := make(chan struct{})
			var (
				task     *kernel.Task
				taskErr  error
				writeErr error
			)
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				task, taskErr = env.k.TaskSet().NewTask(env.ctx, cfg)
			}()
			go func() {
				defer wg.Done()
				<-start
				writeErr = target.WriteControl(env.ctx, "cgroup.subtree_control", "+memory")
			}()
			close(start)
			wg.Wait()
			if taskErr != nil {
				tg.Release(env.ctx)
			}

			switch {
			case taskErr == nil && linuxerr.Equals(linuxerr.EBUSY, writeErr):
				if got := task.Cgroup2(); got != target {
					t.Fatalf("iter %d: task.Cgroup2() = %v, want %v", i, got, target)
				}
				if got, err := target.ReadControl(env.ctx, "pids.current"); err != nil || got != "1\n" {
					t.Fatalf("iter %d: pids.current = (%q, %v), want 1", i, got, err)
				}
				if got, err := target.ReadControl(env.ctx, "cgroup.subtree_control"); err != nil || got != "" {
					t.Fatalf("iter %d: cgroup.subtree_control = (%q, %v), want empty", i, got, err)
				}
			case writeErr == nil && linuxerr.Equals(linuxerr.EBUSY, taskErr):
				if got, err := target.ReadControl(env.ctx, "cgroup.subtree_control"); err != nil || got != "memory\n" {
					t.Fatalf("iter %d: cgroup.subtree_control = (%q, %v), want memory", i, got, err)
				}
				if got, err := target.ReadControl(env.ctx, "pids.current"); err != nil || got != "0\n" {
					t.Fatalf("iter %d: pids.current = (%q, %v), want 0", i, got, err)
				}
				if got, err := target.ReadControl(env.ctx, "cgroup.events"); err != nil || !strings.Contains(got, "populated 0\n") {
					t.Fatalf("iter %d: cgroup.events = (%q, %v), want populated 0", i, got, err)
				}
			default:
				t.Fatalf("iter %d: unexpected race result: newTask=%v, subtree_control=%v", i, taskErr, writeErr)
			}
		}
	})

	t.Run("race_with_kill_and_freeze", func(t *testing.T) {
		env := newPlacementEnv(t, true)
		for i := range iterations {
			name := fmt.Sprintf("race-kill-freeze-%d", i)
			target := env.mkdirCgroup(t, name)

			tg, cfg, err := env.prepareTaskConfig(name, target, nil)
			if err != nil {
				t.Fatalf("iter %d: prepareTaskConfig failed: %v", i, err)
			}

			start := make(chan struct{})
			var (
				task      *kernel.Task
				taskErr   error
				killErr   error
				freezeErr error
			)
			var wg sync.WaitGroup
			wg.Add(3)
			go func() {
				defer wg.Done()
				<-start
				task, taskErr = env.k.TaskSet().NewTask(env.ctx, cfg)
			}()
			go func() {
				defer wg.Done()
				<-start
				killErr = target.WriteControl(env.ctx, "cgroup.kill", "1")
			}()
			go func() {
				defer wg.Done()
				<-start
				freezeErr = target.WriteControl(env.ctx, "cgroup.freeze", "1")
			}()
			close(start)
			wg.Wait()
			if taskErr != nil {
				tg.Release(env.ctx)
				t.Fatalf("iter %d: NewTask failed: %v", i, taskErr)
			}
			if killErr != nil {
				t.Fatalf("iter %d: cgroup.kill failed: %v", i, killErr)
			}
			if freezeErr != nil {
				t.Fatalf("iter %d: cgroup.freeze failed: %v", i, freezeErr)
			}
			if got := task.Cgroup2(); got != target {
				t.Fatalf("iter %d: task.Cgroup2() = %v, want %v", i, got, target)
			}
			if got, err := target.ReadControl(env.ctx, "pids.current"); err != nil || got != "1\n" {
				t.Fatalf("iter %d: pids.current = (%q, %v), want 1", i, got, err)
			}
			if got, err := target.ReadControl(env.ctx, "cgroup.events"); err != nil || got != "populated 1\nfrozen 0\n" {
				t.Fatalf("iter %d: cgroup.events = (%q, %v), want %q", i, got, err, "populated 1\nfrozen 0\n")
			}
		}
	})
}
