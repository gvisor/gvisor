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
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"strconv"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

var (
	// Next offset 256 by convention. Adds 1 for the next offset.
	selfLink       = vfs.Dirent{Type: linux.DT_LNK, NextOff: 256 + 0 + 1}
	threadSelfLink = vfs.Dirent{Type: linux.DT_LNK, NextOff: 256 + 1 + 1}

	// /proc/[pid] next offset starts at 256+2 (files above), then adds the
	// PID, and adds 1 for the next offset.
	proc1 = vfs.Dirent{Type: linux.DT_DIR, NextOff: 258 + 1 + 1}
	proc2 = vfs.Dirent{Type: linux.DT_DIR, NextOff: 258 + 2 + 1}
	proc3 = vfs.Dirent{Type: linux.DT_DIR, NextOff: 258 + 3 + 1}
)

var (
	tasksStaticFiles = map[string]testutil.DirentType{
		"bus":            linux.DT_DIR,
		"cmdline":        linux.DT_REG,
		"cpuinfo":        linux.DT_REG,
		"devices":        linux.DT_REG,
		"filesystems":    linux.DT_REG,
		"fs":             linux.DT_DIR,
		"gvisor":         linux.DT_DIR,
		"irq":            linux.DT_DIR,
		"loadavg":        linux.DT_REG,
		"meminfo":        linux.DT_REG,
		"modules":        linux.DT_REG,
		"mounts":         linux.DT_LNK,
		"net":            linux.DT_LNK,
		"self":           linux.DT_LNK,
		"sentry-meminfo": linux.DT_REG,
		"stat":           linux.DT_REG,
		"sys":            linux.DT_DIR,
		"sysrq-trigger":  linux.DT_REG,
		"thread-self":    linux.DT_LNK,
		"uptime":         linux.DT_REG,
		"version":        linux.DT_REG,
	}
	tasksStaticFilesNextOffs = map[string]int64{
		"self":        selfLink.NextOff,
		"thread-self": threadSelfLink.NextOff,
	}
	taskStaticFiles = map[string]testutil.DirentType{
		"auxv":            linux.DT_REG,
		"cgroup":          linux.DT_REG,
		"cwd":             linux.DT_LNK,
		"cmdline":         linux.DT_REG,
		"comm":            linux.DT_REG,
		"coredump_filter": linux.DT_REG,
		"environ":         linux.DT_REG,
		"exe":             linux.DT_LNK,
		"fd":              linux.DT_DIR,
		"fdinfo":          linux.DT_DIR,
		"gid_map":         linux.DT_REG,
		"io":              linux.DT_REG,
		"limits":          linux.DT_REG,
		"maps":            linux.DT_REG,
		"mem":             linux.DT_REG,
		"mountinfo":       linux.DT_REG,
		"mounts":          linux.DT_REG,
		"net":             linux.DT_DIR,
		"ns":              linux.DT_DIR,
		"oom_score":       linux.DT_REG,
		"oom_score_adj":   linux.DT_REG,
		"root":            linux.DT_LNK,
		"setgroups":       linux.DT_REG,
		"smaps":           linux.DT_REG,
		"stat":            linux.DT_REG,
		"statm":           linux.DT_REG,
		"status":          linux.DT_REG,
		"task":            linux.DT_DIR,
		"uid_map":         linux.DT_REG,
	}
)

func setup(t *testing.T) *testutil.System {
	return setupWithData(t, &InternalData{
		Cgroups: map[string]string{
			"cpuset": "/foo/cpuset",
			"memory": "/foo/memory",
		},
	})
}

func setupWithData(t *testing.T, data *InternalData) *testutil.System {
	return setupWithDataAndStack(t, data, nil)
}

func setupWithDataAndStack(t *testing.T, data *InternalData, netStack inet.Stack) *testutil.System {
	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("Error creating kernel: %v", err)
	}

	ctx := k.SupervisorContext()
	creds := auth.CredentialsFromContext(ctx)

	// The root network namespace of a freshly booted test kernel has no stack, so
	// /proc/sys/net is empty. Inject one so /proc/sys/net/ipv4/* is populated.
	if netStack != nil {
		k.RootNetworkNamespace().RestoreRootStack(netStack)
	}

	k.VFS().MustRegisterFilesystemType(Name, &FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{
		AllowUserMount: true,
	})

	mntns, err := k.VFS().NewMountNamespace(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{}, k)
	if err != nil {
		t.Fatalf("NewMountNamespace(): %v", err)
	}
	root := mntns.Root(ctx)
	defer root.DecRef(ctx)
	pop := &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse("/proc"),
	}
	if err := k.VFS().MkdirAt(ctx, creds, pop, &vfs.MkdirOptions{Mode: 0777}); err != nil {
		t.Fatalf("MkDir(/proc): %v", err)
	}

	pop = &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse("/proc"),
	}
	mntOpts := &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: data,
		},
	}
	if _, err := k.VFS().MountAt(ctx, creds, "", pop, Name, mntOpts); err != nil {
		t.Fatalf("MountAt(/proc): %v", err)
	}
	return testutil.NewSystem(ctx, t, k.VFS(), mntns)
}

func TestTasksEmpty(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	collector := s.ListDirents(s.PathOpAtRoot("/proc"))
	s.AssertAllDirentTypes(collector, tasksStaticFiles)
	s.AssertDirentOffsets(collector, tasksStaticFilesNextOffs)
}

func TestSyntheticMountpointCreation(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	for _, name := range []string{"/proc/mountpoint", "/proc/mountpoint/nested"} {
		pop := s.PathOpAtRoot(name)
		if err := s.VFS.MkdirAt(s.Ctx, s.Creds, pop, &vfs.MkdirOptions{Mode: 0755, ForSyntheticMountpoint: true}); err != nil {
			t.Fatalf("MkdirAt(%q, ForSyntheticMountpoint): %v", name, err)
		}
		d := s.GetDentryOrDie(pop)
		d.DecRef(s.Ctx)
	}
	if err := s.VFS.MkdirAt(s.Ctx, s.Creds, s.PathOpAtRoot("/proc/ordinary"), &vfs.MkdirOptions{Mode: 0755}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Errorf("MkdirAt(/proc/ordinary): got %v, want ENOENT", err)
	}
}

func TestSyntheticTaskMountpointCreation(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	k := kernel.KernelFromContext(s.Ctx)
	tg := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
	task, err := testutil.CreateTask(s.Ctx, "mountpoint", tg, s.MntNs, s.Root, s.Root)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	pid := k.RootPIDNamespace().IDOfTask(task)
	withoutOverride := s.Creds.Fork()
	withoutOverride.EffectiveCaps &^= auth.CapabilitySetOf(linux.CAP_DAC_OVERRIDE)
	for _, parent := range []string{fmt.Sprintf("/proc/%d", pid), fmt.Sprintf("/proc/%d/task/%d", pid, pid)} {
		name := parent + "/mountpoint"
		if err := s.VFS.MakeSyntheticMountpoint(s.Ctx, name, s.Root, withoutOverride); !errors.Is(err, linuxerr.EACCES) {
			t.Errorf("MakeSyntheticMountpoint(%q) without CAP_DAC_OVERRIDE: got %v, want EACCES", name, err)
		}
		if err := s.VFS.MakeSyntheticMountpoint(s.Ctx, name, s.Root, s.Creds); err != nil {
			t.Fatalf("MakeSyntheticMountpoint(%q): %v", name, err)
		}
		d := s.GetDentryOrDie(s.PathOpAtRoot(name))
		d.DecRef(s.Ctx)
	}
}

// TestManyProcMounts tests that many procfs instances can exist concurrently.
// Regression test for the case where each instance permanently consumed one of
// the ~149 available dynamic character device major numbers for
// /proc/gvisor/checkpoint, so that the 150th mount failed.
func TestManyProcMounts(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	statOpts := &vfs.StatOptions{Mask: linux.STATX_ALL}
	stat, err := s.VFS.StatAt(s.Ctx, s.Creds, s.PathOpAtRoot("/proc/gvisor/checkpoint"), statOpts)
	if err != nil {
		t.Fatalf("Stat(/proc/gvisor/checkpoint): %v", err)
	}

	// Stack additional procfs mounts on /proc. Each is a distinct procfs
	// instance, and all of them are alive simultaneously.
	const numMounts = 2000
	pop := s.PathOpAtRoot("/proc")
	mntOpts := &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: &InternalData{},
		},
	}
	for i := 0; i < numMounts; i++ {
		if _, err := s.VFS.MountAt(s.Ctx, s.Creds, "", pop, Name, mntOpts); err != nil {
			t.Fatalf("MountAt(/proc) failed after %d additional mounts: %v", i, err)
		}
	}

	// All procfs instances should report the same device number for
	// /proc/gvisor/checkpoint, as Linux character device major numbers are
	// global rather than per-superblock.
	newStat, err := s.VFS.StatAt(s.Ctx, s.Creds, s.PathOpAtRoot("/proc/gvisor/checkpoint"), statOpts)
	if err != nil {
		t.Fatalf("Stat(/proc/gvisor/checkpoint): %v", err)
	}
	if newStat.RdevMajor != stat.RdevMajor {
		t.Errorf("/proc/gvisor/checkpoint rdev major = %d, want %d", newStat.RdevMajor, stat.RdevMajor)
	}
}

func TestSpecEnvironPermissions(t *testing.T) {
	s := setupWithData(t, &InternalData{ContainerUID: 343, ContainerGID: 2401})
	defer s.Destroy()

	const path = "/proc/gvisor/spec_environ"
	opts := &vfs.OpenOptions{Flags: linux.O_RDONLY}
	owner := auth.NewUserCredentials(343, 2401, nil, nil, s.Creds.UserNamespace)
	for _, creds := range []*auth.Credentials{s.Creds, owner} {
		fd, err := s.VFS.OpenAt(s.Ctx, creds, s.PathOpAtRoot(path), opts)
		if err != nil {
			t.Fatalf("OpenAt(%q) as UID %d: %v", path, creds.EffectiveKUID, err)
		}
		fd.DecRef(s.Ctx)
	}

	other := auth.NewUserCredentials(344, 2401, nil, nil, s.Creds.UserNamespace)
	if _, err := s.VFS.OpenAt(s.Ctx, other, s.PathOpAtRoot(path), opts); !linuxerr.Equals(linuxerr.EACCES, err) {
		t.Errorf("OpenAt(%q) as UID 344 got error %v, want EACCES", path, err)
	}
}

func TestTasksWithOverrideProc(t *testing.T) {
	s := setupWithData(t, &InternalData{
		Cgroups: map[string]string{
			"cpuset": "/foo/cpuset",
			"memory": "/foo/memory",
		},
		OverrideProcs: []string{"kallsyms", "arbitrary_file"},
	})
	defer s.Destroy()

	expected := make(map[string]testutil.DirentType)
	for k, v := range tasksStaticFiles {
		expected[k] = v
	}
	expected["kallsyms"] = linux.DT_REG
	expected["arbitrary_file"] = linux.DT_REG

	collector := s.ListDirents(s.PathOpAtRoot("/proc"))
	s.AssertAllDirentTypes(collector, expected)

	// Verify file contents are empty.
	for _, name := range []string{"kallsyms", "arbitrary_file"} {
		filePath := path.Join("/proc", name)
		fd, err := s.VFS.OpenAt(
			s.Ctx,
			s.Creds,
			s.PathOpAtRoot(filePath),
			&vfs.OpenOptions{},
		)
		if err != nil {
			t.Fatalf("vfs.OpenAt(%q) failed: %v", filePath, err)
		}
		defer fd.DecRef(s.Ctx)

		buf := make([]byte, 1024)
		bufIOSeq := usermem.BytesIOSequence(buf)
		n, err := fd.Read(s.Ctx, bufIOSeq, vfs.ReadOptions{})
		if err != nil && err != io.EOF {
			t.Errorf("read %q failed: %v", filePath, err)
		}
		if n != 0 {
			t.Errorf("expected empty file %q, got %d bytes: %q", filePath, n, buf[:n])
		}
	}
}

func TestTasks(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	expectedDirents := make(map[string]testutil.DirentType)
	for n, d := range tasksStaticFiles {
		expectedDirents[n] = d
	}

	k := kernel.KernelFromContext(s.Ctx)
	var tasks []*kernel.Task
	for i := 0; i < 5; i++ {
		tc := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
		task, err := testutil.CreateTask(s.Ctx, fmt.Sprintf("name-%d", i), tc, s.MntNs, s.Root, s.Root)
		if err != nil {
			t.Fatalf("CreateTask(): %v", err)
		}
		tasks = append(tasks, task)
		expectedDirents[fmt.Sprintf("%d", i+1)] = linux.DT_DIR
	}

	collector := s.ListDirents(s.PathOpAtRoot("/proc"))
	s.AssertAllDirentTypes(collector, expectedDirents)
	s.AssertDirentOffsets(collector, tasksStaticFilesNextOffs)

	lastPid := 0
	dirents := collector.OrderedDirents()
	doneSkippingNonTaskDirs := false
	for _, d := range dirents {
		pid, err := strconv.Atoi(d.Name)
		if err != nil {
			if !doneSkippingNonTaskDirs {
				// We haven't gotten to the task dirs yet.
				continue
			}
			t.Fatalf("Invalid process directory %q", d.Name)
		}
		doneSkippingNonTaskDirs = true
		if lastPid > pid {
			t.Errorf("pids not in order: %v", dirents)
		}
		found := false
		for _, t := range tasks {
			if k.TaskSet().Root.IDOfTask(t) == kernel.ThreadID(pid) {
				found = true
			}
		}
		if !found {
			t.Errorf("Additional task ID %d listed: %v", pid, tasks)
		}
		// Next offset starts at 256+2 ('self' and 'thread-self'), then adds the
		// PID, and adds 1 for the next offset.
		if want := int64(256 + 2 + pid + 1); d.NextOff != want {
			t.Errorf("Wrong dirent offset want: %d got: %d: %+v", want, d.NextOff, d)
		}
	}
	if !doneSkippingNonTaskDirs {
		t.Fatalf("Never found any process directories.")
	}

	// Test lookup.
	for _, path := range []string{"/proc/1", "/proc/2"} {
		fd, err := s.VFS.OpenAt(
			s.Ctx,
			s.Creds,
			s.PathOpAtRoot(path),
			&vfs.OpenOptions{},
		)
		if err != nil {
			t.Fatalf("vfsfs.OpenAt(%q) failed: %v", path, err)
		}
		defer fd.DecRef(s.Ctx)
		buf := make([]byte, 1)
		bufIOSeq := usermem.BytesIOSequence(buf)
		if _, err := fd.Read(s.Ctx, bufIOSeq, vfs.ReadOptions{}); !linuxerr.Equals(linuxerr.EISDIR, err) {
			t.Errorf("wrong error reading directory: %v", err)
		}
	}

	if _, err := s.VFS.OpenAt(
		s.Ctx,
		s.Creds,
		s.PathOpAtRoot("/proc/9999"),
		&vfs.OpenOptions{},
	); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("wrong error from vfsfs.OpenAt(/proc/9999): %v", err)
	}
}

func TestTasksOffset(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	k := kernel.KernelFromContext(s.Ctx)
	for i := 0; i < 3; i++ {
		tc := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
		if _, err := testutil.CreateTask(s.Ctx, fmt.Sprintf("name-%d", i), tc, s.MntNs, s.Root, s.Root); err != nil {
			t.Fatalf("CreateTask(): %v", err)
		}
	}

	for _, tc := range []struct {
		name   string
		offset int64
		wants  map[string]vfs.Dirent
	}{
		{
			name:   "small offset",
			offset: 100,
			wants: map[string]vfs.Dirent{
				"self":        selfLink,
				"thread-self": threadSelfLink,
				"1":           proc1,
				"2":           proc2,
				"3":           proc3,
			},
		},
		{
			name:   "offset at start",
			offset: 256,
			wants: map[string]vfs.Dirent{
				"self":        selfLink,
				"thread-self": threadSelfLink,
				"1":           proc1,
				"2":           proc2,
				"3":           proc3,
			},
		},
		{
			name:   "skip /proc/self",
			offset: 257,
			wants: map[string]vfs.Dirent{
				"thread-self": threadSelfLink,
				"1":           proc1,
				"2":           proc2,
				"3":           proc3,
			},
		},
		{
			name:   "skip symlinks",
			offset: 258,
			wants: map[string]vfs.Dirent{
				"1": proc1,
				"2": proc2,
				"3": proc3,
			},
		},
		{
			name:   "skip first process",
			offset: 260,
			wants: map[string]vfs.Dirent{
				"2": proc2,
				"3": proc3,
			},
		},
		{
			name:   "last process",
			offset: 261,
			wants: map[string]vfs.Dirent{
				"3": proc3,
			},
		},
		{
			name:   "after last",
			offset: 262,
			wants:  nil,
		},
		{
			// 65537 is 258+65279, a valid continuation for a high PID. It is empty
			// here only because this fixture has no such PID.
			name:   "high PID continuation",
			offset: kernel.TasksLimit + 1,
			wants:  nil,
		},
		{
			name:   "past every representable PID",
			offset: 256 + 2 + kernel.TasksLimit + 1,
			wants:  nil,
		},
		{
			name:   "max",
			offset: math.MaxInt64,
			wants:  nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := s.WithSubtest(t)
			fd, err := s.VFS.OpenAt(
				s.Ctx,
				s.Creds,
				s.PathOpAtRoot("/proc"),
				&vfs.OpenOptions{},
			)
			if err != nil {
				t.Fatalf("vfsfs.OpenAt(/) failed: %v", err)
			}
			defer fd.DecRef(s.Ctx)
			if _, err := fd.Seek(s.Ctx, tc.offset, linux.SEEK_SET); err != nil {
				t.Fatalf("Seek(%d, SEEK_SET): %v", tc.offset, err)
			}

			var collector testutil.DirentCollector
			if err := fd.IterDirents(s.Ctx, &collector); err != nil {
				t.Fatalf("IterDirent(): %v", err)
			}

			expectedTypes := make(map[string]testutil.DirentType)
			expectedOffsets := make(map[string]int64)
			for name, want := range tc.wants {
				expectedTypes[name] = want.Type
				if want.NextOff != 0 {
					expectedOffsets[name] = want.NextOff
				}
			}

			collector.SkipDotsChecks(true) // We seek()ed past the dots.
			s.AssertAllDirentTypes(&collector, expectedTypes)
			s.AssertDirentOffsets(&collector, expectedOffsets)
		})
	}
}

func TestTask(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	k := kernel.KernelFromContext(s.Ctx)
	tc := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
	_, err := testutil.CreateTask(s.Ctx, "name", tc, s.MntNs, s.Root, s.Root)
	if err != nil {
		t.Fatalf("CreateTask(): %v", err)
	}

	collector := s.ListDirents(s.PathOpAtRoot("/proc/1"))
	s.AssertAllDirentTypes(collector, taskStaticFiles)
}

func TestProcSelf(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	k := kernel.KernelFromContext(s.Ctx)
	tc := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
	task, err := testutil.CreateTask(s.Ctx, "name", tc, s.MntNs, s.Root, s.Root)
	if err != nil {
		t.Fatalf("CreateTask(): %v", err)
	}

	collector := s.WithTemporaryContext(task.AsyncContext()).ListDirents(&vfs.PathOperation{
		Root:               s.Root,
		Start:              s.Root,
		Path:               fspath.Parse("/proc/self/"),
		FollowFinalSymlink: true,
	})
	s.AssertAllDirentTypes(collector, taskStaticFiles)
}

func iterateDir(ctx context.Context, t *testing.T, s *testutil.System, fd *vfs.FileDescription) {
	var collector testutil.DirentCollector
	if err := fd.IterDirents(ctx, &collector); err != nil {
		t.Fatalf("IterDirents(): %v", err)
	}
	if err := collector.Contains(".", linux.DT_DIR); err != nil {
		t.Error(err.Error())
	}
	if err := collector.Contains("..", linux.DT_DIR); err != nil {
		t.Error(err.Error())
	}

	for _, d := range collector.Dirents() {
		if d.Name == "." || d.Name == ".." {
			continue
		}
		absPath := path.Join(fd.MappedName(ctx), d.Name)
		if d.Type == linux.DT_LNK {
			_, err := s.VFS.ReadlinkAt(
				ctx,
				auth.CredentialsFromContext(ctx),
				&vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse(absPath)},
			)
			if err != nil {
				t.Errorf("vfsfs.ReadlinkAt(%v) failed: %v", absPath, err)
			}
			continue
		}
		child, err := s.VFS.OpenAt(
			ctx,
			auth.CredentialsFromContext(ctx),
			&vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse(absPath)},
			&vfs.OpenOptions{},
		)
		if err != nil {
			t.Errorf("vfsfs.OpenAt(%v) failed: %v", absPath, err)
			continue
		}
		defer child.DecRef(ctx)
		stat, err := child.Stat(ctx, vfs.StatOptions{})
		if err != nil {
			t.Errorf("Stat(%v) failed: %v", absPath, err)
		}
		if got := linux.FileMode(stat.Mode).DirentType(); got != d.Type {
			t.Errorf("wrong file mode, stat: %v, dirent: %v", got, d.Type)
		}
		if d.Type == linux.DT_DIR {
			// Found another dir, let's do it again!
			iterateDir(ctx, t, s, child)
		}
	}
}

// TestTree iterates all directories and stats every file.
func TestTree(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	k := kernel.KernelFromContext(s.Ctx)

	pop := &vfs.PathOperation{
		Root:  s.Root,
		Start: s.Root,
		Path:  fspath.Parse("test-file"),
	}
	opts := &vfs.OpenOptions{
		Flags: linux.O_RDONLY | linux.O_CREAT,
		Mode:  0777,
	}
	file, err := s.VFS.OpenAt(s.Ctx, s.Creds, pop, opts)
	if err != nil {
		t.Fatalf("failed to create test file: %v", err)
	}
	defer file.DecRef(s.Ctx)

	var tasks []*kernel.Task
	for i := 0; i < 5; i++ {
		tc := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
		task, err := testutil.CreateTask(s.Ctx, fmt.Sprintf("name-%d", i), tc, s.MntNs, s.Root, s.Root)
		if err != nil {
			t.Fatalf("CreateTask(): %v", err)
		}
		// Add file to populate /proc/[pid]/fd and fdinfo directories.
		task.FDTable().NewFD(task.AsyncContext(), 0, file, kernel.FDFlags{})
		tasks = append(tasks, task)
	}

	ctx := tasks[0].AsyncContext()
	fd, err := s.VFS.OpenAt(
		ctx,
		auth.CredentialsFromContext(s.Ctx),
		&vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/proc")},
		&vfs.OpenOptions{},
	)
	if err != nil {
		t.Fatalf("vfsfs.OpenAt(/proc) failed: %v", err)
	}
	iterateDir(ctx, t, s, fd)
	fd.DecRef(ctx)
}

func TestFdInfoContent(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	k := kernel.KernelFromContext(s.Ctx)
	tc := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
	task, err := testutil.CreateTask(s.Ctx, "name", tc, s.MntNs, s.Root, s.Root)
	if err != nil {
		t.Fatalf("CreateTask(): %v", err)
	}

	// Create a test file and add it to the task's FD table.
	pop := &vfs.PathOperation{
		Root:  s.Root,
		Start: s.Root,
		Path:  fspath.Parse("test-file"),
	}
	opts := &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT,
		Mode:  0644,
	}
	file, err := s.VFS.OpenAt(s.Ctx, s.Creds, pop, opts)
	if err != nil {
		t.Fatalf("failed to create test file: %v", err)
	}
	defer file.DecRef(s.Ctx)

	fdno, err := task.FDTable().NewFD(task.AsyncContext(), 0, file, kernel.FDFlags{})
	if err != nil {
		t.Fatalf("NewFD(): %v", err)
	}

	// Read /proc/1/fdinfo/<fd>.
	ctx := task.AsyncContext()
	fdInfoPath := fmt.Sprintf("/proc/1/fdinfo/%d", fdno)
	fdInfoFD, err := s.VFS.OpenAt(
		ctx,
		auth.CredentialsFromContext(s.Ctx),
		&vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse(fdInfoPath)},
		&vfs.OpenOptions{},
	)
	if err != nil {
		t.Fatalf("OpenAt(%q) failed: %v", fdInfoPath, err)
	}
	defer fdInfoFD.DecRef(ctx)

	buf := make([]byte, 256)
	n, err := fdInfoFD.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
	if err != nil {
		t.Fatalf("Read(%q) failed: %v", fdInfoPath, err)
	}
	content := string(buf[:n])

	// Verify that pos, flags, and mnt_id fields are present.
	if !strings.HasPrefix(content, "pos:\t") {
		t.Errorf("fdinfo content should start with 'pos:', got: %q", content)
	}
	if !strings.Contains(content, "flags:\t") {
		t.Errorf("fdinfo content should contain 'flags:', got: %q", content)
	}
	if !strings.Contains(content, "mnt_id:\t") {
		t.Errorf("fdinfo content should contain 'mnt_id:', got: %q", content)
	}

	// Verify the order: pos, flags, mnt_id (matching Linux's seq_show).
	lines := strings.Split(strings.TrimSpace(content), "\n")
	if len(lines) < 3 {
		t.Fatalf("expected at least 3 lines in fdinfo, got %d: %q", len(lines), content)
	}
	if !strings.HasPrefix(lines[0], "pos:\t") {
		t.Errorf("first line should be 'pos:', got: %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "flags:\t") {
		t.Errorf("second line should be 'flags:', got: %q", lines[1])
	}
	if !strings.HasPrefix(lines[2], "mnt_id:\t") {
		t.Errorf("third line should be 'mnt_id:', got: %q", lines[2])
	}

	// Verify pos is 0 for a freshly opened file.
	if !strings.HasPrefix(lines[0], "pos:\t0") {
		t.Errorf("pos should be 0 for freshly opened file, got: %q", lines[0])
	}

	// Seek to a different offset.
	offset := int64(10)
	if _, err := file.Seek(s.Ctx, offset, linux.SEEK_SET); err != nil {
		t.Fatalf("Seek failed: %v", err)
	}

	// Re-open fdinfo.
	fdInfoFD2, err := s.VFS.OpenAt(
		s.Ctx,
		s.Creds,
		&vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse(fdInfoPath)},
		&vfs.OpenOptions{},
	)
	if err != nil {
		t.Fatalf("OpenAt(%q) failed: %v", fdInfoPath, err)
	}
	defer fdInfoFD2.DecRef(s.Ctx)

	n, err = fdInfoFD2.Read(s.Ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
	if err != nil {
		t.Fatalf("Read(%q) failed: %v", fdInfoPath, err)
	}
	content = string(buf[:n])
	if !strings.Contains(content, fmt.Sprintf("pos:\t%d", offset)) {
		t.Errorf("pos should be %d, got: %q", offset, content)
	}
}

// TestFdInfoRecursion verifies that accessing fdinfo for a dynamic proc file
// (e.g., /proc/self/comm) does not lead to a deadlock.
func TestFdInfoRecursion(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	k := kernel.KernelFromContext(s.Ctx)
	tc := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
	task, err := testutil.CreateTask(s.Ctx, "name", tc, s.MntNs, s.Root, s.Root)
	if err != nil {
		t.Fatalf("CreateTask(): %v", err)
	}

	ctx := task.AsyncContext()

	// Open /proc/self/comm (dynamic byte source).
	pop := &vfs.PathOperation{
		Root:  s.Root,
		Start: s.Root,
		Path:  fspath.Parse("/proc/self/comm"),
	}
	opts := &vfs.OpenOptions{Flags: linux.O_RDONLY}
	commFD, err := s.VFS.OpenAt(ctx, s.Creds, pop, opts)
	if err != nil {
		t.Fatalf("failed to open /proc/self/comm: %v", err)
	}
	defer commFD.DecRef(ctx)

	fdno, err := task.FDTable().NewFD(ctx, 0, commFD, kernel.FDFlags{})
	if err != nil {
		t.Fatalf("NewFD(): %v", err)
	}

	// Read its fdinfo.
	fdInfoPath := fmt.Sprintf("/proc/1/fdinfo/%d", fdno)
	fdInfoFD, err := s.VFS.OpenAt(ctx, s.Creds, &vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse(fdInfoPath)}, &vfs.OpenOptions{})
	if err != nil {
		t.Fatalf("OpenAt(%q) failed: %v", fdInfoPath, err)
	}
	defer fdInfoFD.DecRef(ctx)

	buf := make([]byte, 256)
	n, err := fdInfoFD.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
	if err != nil {
		t.Fatalf("Read(%q) failed: %v", fdInfoPath, err)
	}
	content := string(buf[:n])
	if !strings.Contains(content, "pos:\t0") {
		t.Errorf("pos should be 0, got: %q", content)
	}
}

// TestSysNetIPv4FileModes verifies the permission bits of files under
// /proc/sys/net/ipv4. In particular ip_forward must be writable (0644), matching
// Linux's /proc/sys/net/ipv4/ip_forward; a read-only stub is checked as a
// contrast so the test fails if all files were made writable by mistake.
func TestSysNetIPv4FileModes(t *testing.T) {
	s := setupWithDataAndStack(t, &InternalData{}, inet.NewTestStack())
	defer s.Destroy()

	for _, tc := range []struct {
		path string
		perm uint16
	}{
		// The file this test guards: Linux registers ip_forward as 0644 so an
		// unprivileged workload (e.g. kube-proxy) can enable forwarding by writing
		// to it. Registering it 0444 makes the existing Write path unreachable.
		{path: "/proc/sys/net/ipv4/ip_forward", perm: 0644},
		// A writable sibling, to confirm the harness reports write bits at all.
		{path: "/proc/sys/net/ipv4/ip_local_port_range", perm: 0644},
		// A read-only stub, to confirm the harness does not report write bits for
		// everything (guards against a blanket mode change).
		{path: "/proc/sys/net/ipv4/tcp_dsack", perm: 0444},
	} {
		stat, err := s.VFS.StatAt(s.Ctx, s.Creds, s.PathOpAtRoot(tc.path), &vfs.StatOptions{Mask: linux.STATX_MODE})
		if err != nil {
			t.Errorf("StatAt(%q) failed: %v", tc.path, err)
			continue
		}
		if got := stat.Mode & 0777; got != tc.perm {
			t.Errorf("%s mode = %#o, want %#o", tc.path, got, tc.perm)
		}
	}
}

func TestSysFsAIO(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	for _, tc := range []struct {
		path string
		want string
	}{
		{path: "/proc/sys/fs/aio-max-nr", want: "65536\n"},
		{path: "/proc/sys/fs/aio-nr", want: "0\n"},
	} {
		fd, err := s.VFS.OpenAt(s.Ctx, s.Creds, s.PathOpAtRoot(tc.path), &vfs.OpenOptions{})
		if err != nil {
			t.Errorf("OpenAt(%q) failed: %v", tc.path, err)
			continue
		}
		buf := make([]byte, 64)
		n, err := fd.Read(s.Ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		fd.DecRef(s.Ctx)
		if err != nil && err != io.EOF {
			t.Errorf("Read(%q) failed: %v", tc.path, err)
			continue
		}
		if got := string(buf[:n]); got != tc.want {
			t.Errorf("%s = %q, want %q", tc.path, got, tc.want)
		}
	}
}

func openVMSysctl(t *testing.T, s *testutil.System, name string) *vfs.FileDescription {
	t.Helper()
	fd, err := s.VFS.OpenAt(s.Ctx, s.Creds, s.PathOpAtRoot("/proc/sys/vm/"+name), &vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		t.Fatalf("OpenAt(%q): %v", name, err)
	}
	return fd
}

// TestSysVMEmptyWrite checks that empty writes at any offset preserve the policy.
func TestSysVMEmptyWrite(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	for _, name := range []string{"max_map_count", "overcommit_memory", "overcommit_ratio"} {
		t.Run(name, func(t *testing.T) {
			fd := openVMSysctl(t, s, name)
			defer fd.DecRef(s.Ctx)
			if n, err := fd.PWrite(s.Ctx, usermem.BytesIOSequence([]byte("2")), 0, vfs.WriteOptions{}); n != 1 || err != nil {
				t.Fatalf("PWrite(2) = (%d, %v), want (1, nil)", n, err)
			}
			for _, offset := range []int64{0, 1} {
				if n, err := fd.PWrite(s.Ctx, usermem.IOSequence{}, offset, vfs.WriteOptions{}); n != 0 || err != nil {
					t.Errorf("empty PWrite at %d = (%d, %v), want (0, nil)", offset, n, err)
				}
			}
			if got, err := s.ReadToEnd(fd); err != nil || got != "2\n" {
				t.Errorf("read after empty writes = (%q, %v), want (2\\n, nil)", got, err)
			}
		})
	}
}

// TestSysVMWriteFault checks that unreadable bytes prevent the entire write at any offset.
func TestSysVMWriteFault(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	fd := openVMSysctl(t, s, "overcommit_memory")
	defer fd.DecRef(s.Ctx)

	pageSize := os.Getpagesize()
	buf := bytes.Repeat([]byte(" "), 2*pageSize)
	buf[0], buf[pageSize-1] = '1', '2'
	src := usermem.BytesIOSequence(buf)
	if n, err := fd.PWrite(s.Ctx, src, 0, vfs.WriteOptions{}); n != int64(len(buf)) || err != nil {
		t.Fatalf("two-page PWrite = (%d, %v), want (%d, nil)", n, err, len(buf))
	}

	buf[0] = '2'
	src.IO = &usermem.BytesIO{Bytes: buf[:pageSize]}
	if n, err := fd.PWrite(s.Ctx, src, 0, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Errorf("PWrite with unreadable second page = (%d, %v), want (0, EFAULT)", n, err)
	}
	if n, err := fd.PWrite(s.Ctx, src.DropFirst(pageSize), 1, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Errorf("unreadable PWrite at offset 1 = (%d, %v), want (0, EFAULT)", n, err)
	}
	if got, err := s.ReadToEnd(fd); err != nil || got != "1\n" {
		t.Errorf("read after write faults = (%q, %v), want (1\\n, nil)", got, err)
	}
}

// TestSysVMNumericWrites checks the first value and subsequent writes on the same descriptor.
func TestSysVMNumericWrites(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	for _, tc := range []struct {
		name  string
		input string
		count int64
		want  string
	}{
		{"overcommit_ratio", "010", 3, "8\n"},
		{"overcommit_ratio", "-1", 2, "-1\n"},
		{"overcommit_ratio", "-2147483648", 11, "-2147483648\n"},
		{"overcommit_memory", "0x2", 3, "2\n"},
		{"overcommit_memory", "\xa01 \xa0", 4, "1\n"},
		{"max_map_count", " \t0X10\n 9", 8, "16\n"},
		{"max_map_count", "17", 2, "17\n"},
	} {
		t.Run(fmt.Sprintf("%s/%q", tc.name, tc.input), func(t *testing.T) {
			fd := openVMSysctl(t, s, tc.name)
			defer fd.DecRef(s.Ctx)
			if n, err := fd.Write(s.Ctx, usermem.BytesIOSequence([]byte(tc.input)), vfs.WriteOptions{}); n != tc.count || err != nil {
				t.Fatalf("Write(%q) = (%d, %v), want (%d, nil)", tc.input, n, err, tc.count)
			}
			if n, err := fd.Write(s.Ctx, usermem.BytesIOSequence([]byte("0\n")), vfs.WriteOptions{}); n != 2 || err != nil {
				t.Errorf("second Write = (%d, %v), want (2, nil)", n, err)
			}
			if off, err := fd.Seek(s.Ctx, 0, linux.SEEK_CUR); err != nil || off != tc.count+2 {
				t.Errorf("offset after second Write = (%d, %v), want (%d, nil)", off, err, tc.count+2)
			}
			if _, err := fd.Seek(s.Ctx, 0, linux.SEEK_SET); err != nil {
				t.Fatalf("Seek: %v", err)
			}
			if got, err := s.ReadToEnd(fd); err != nil || got != tc.want {
				t.Errorf("read after writes = (%q, %v), want (%q, nil)", got, err, tc.want)
			}
		})
	}
}

// TestSysVMInvalidWrites checks that malformed or out-of-range values leave the policy unchanged.
func TestSysVMInvalidWrites(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	for _, tc := range []struct {
		name   string
		inputs []string
	}{
		{"overcommit_memory", []string{"-1", "0x3"}},
		{"max_map_count", []string{"-1", "0x80000000"}},
		{"overcommit_ratio", []string{" \t", "+2", "08", "0x", "0b10", "0o10", "1_0", "\xa12", "2\xa0", "2\r\n", "2147483648", "-2147483649", "000000000000000000002"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fd := openVMSysctl(t, s, tc.name)
			defer fd.DecRef(s.Ctx)
			if n, err := fd.PWrite(s.Ctx, usermem.BytesIOSequence([]byte("1")), 0, vfs.WriteOptions{}); n != 1 || err != nil {
				t.Fatalf("PWrite(1) = (%d, %v), want (1, nil)", n, err)
			}
			for _, input := range tc.inputs {
				n, err := fd.PWrite(s.Ctx, usermem.BytesIOSequence([]byte(input)), 0, vfs.WriteOptions{})
				if n != 0 || !linuxerr.Equals(linuxerr.EINVAL, err) {
					t.Errorf("PWrite(%q) = (%d, %v), want (0, EINVAL)", input, n, err)
				}
			}
			if got, err := s.ReadToEnd(fd); err != nil || got != "1\n" {
				t.Errorf("read after invalid writes = (%q, %v), want (1\\n, nil)", got, err)
			}
		})
	}
}

// TestSysVMPermissions checks open-time and write-time credential enforcement on VM sysctls.
func TestSysVMPermissions(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	unpriv := auth.NewUserCredentials(1000, 1000, nil, nil, s.Creds.UserNamespace)
	withOverride := auth.NewUserCredentials(1000, 1000, nil, &auth.TaskCapabilities{
		PermittedCaps: auth.AllCapabilities,
		EffectiveCaps: auth.AllCapabilities,
		BoundingCaps:  auth.AllCapabilities,
	}, s.Creds.UserNamespace)
	fsuidRoot := unpriv.Fork()
	fsuidRoot.FilesystemKUID = auth.RootKUID
	rootNoCaps := s.Creds.Fork()
	rootNoCaps.PermittedCaps = 0
	rootNoCaps.EffectiveCaps = 0
	rootNoCaps.FilesystemKUID = 1000

	for _, name := range []string{"max_map_count", "overcommit_memory", "overcommit_ratio"} {
		t.Run(name, func(t *testing.T) {
			sysctlPath := "/proc/sys/vm/" + name
			stat, err := s.VFS.StatAt(s.Ctx, s.Creds, s.PathOpAtRoot(sysctlPath), &vfs.StatOptions{Mask: linux.STATX_MODE})
			if err != nil {
				t.Fatalf("StatAt(%q): %v", sysctlPath, err)
			}
			if got := stat.Mode & 0777; got != 0644 {
				t.Errorf("%s mode = %#o, want 0644", sysctlPath, got)
			}

			fd := openVMSysctl(t, s, name)
			defer fd.DecRef(s.Ctx)
			if n, err := fd.PWrite(s.Ctx, usermem.BytesIOSequence([]byte("1")), 0, vfs.WriteOptions{}); n != 1 || err != nil {
				t.Fatalf("PWrite(1) = (%d, %v), want (1, nil)", n, err)
			}

			for _, tc := range []struct {
				label string
				creds *auth.Credentials
			}{
				{"unpriv", unpriv},
				{"cap_dac_override", withOverride},
				{"fsuid_root", fsuidRoot},
			} {
				if openFD, err := s.VFS.OpenAt(s.Ctx, tc.creds, s.PathOpAtRoot(sysctlPath), &vfs.OpenOptions{Flags: linux.O_RDWR}); !linuxerr.Equals(linuxerr.EACCES, err) {
					if openFD != nil {
						openFD.DecRef(s.Ctx)
					}
					t.Errorf("%s OpenAt(O_RDWR) = %v, want EACCES", tc.label, err)
				}
				roFD, err := s.VFS.OpenAt(s.Ctx, tc.creds, s.PathOpAtRoot(sysctlPath), &vfs.OpenOptions{Flags: linux.O_RDONLY})
				if err != nil {
					t.Errorf("%s OpenAt(O_RDONLY) = %v, want nil", tc.label, err)
				} else {
					roFD.DecRef(s.Ctx)
				}

				writerCtx := auth.ContextWithCredentials(s.Ctx, tc.creds)
				if n, err := fd.PWrite(writerCtx, usermem.BytesIOSequence([]byte("2")), 0, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EPERM, err) {
					t.Errorf("%s PWrite(2) = (%d, %v), want (0, EPERM)", tc.label, n, err)
				}
				if n, err := fd.Write(writerCtx, usermem.BytesIOSequence([]byte("2")), vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EPERM, err) {
					t.Errorf("%s Write(2) = (%d, %v), want (0, EPERM)", tc.label, n, err)
				}
				if n, err := fd.PWrite(writerCtx, usermem.IOSequence{}, 0, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EPERM, err) {
					t.Errorf("%s empty PWrite = (%d, %v), want (0, EPERM)", tc.label, n, err)
				}
				if n, err := fd.PWrite(writerCtx, usermem.BytesIOSequence([]byte("2")), 1, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EPERM, err) {
					t.Errorf("%s offset PWrite = (%d, %v), want (0, EPERM)", tc.label, n, err)
				}
			}

			if openFD, err := s.VFS.OpenAt(s.Ctx, s.Creds, s.PathOpAtRoot(sysctlPath), &vfs.OpenOptions{Flags: linux.O_RDONLY, FileExec: true}); !linuxerr.Equals(linuxerr.EACCES, err) {
				if openFD != nil {
					openFD.DecRef(s.Ctx)
				}
				t.Errorf("root OpenAt(FileExec) = %v, want EACCES", err)
			}
			if off, err := fd.Seek(s.Ctx, 0, linux.SEEK_CUR); err != nil || off != 0 {
				t.Errorf("offset after rejected writes = (%d, %v), want (0, nil)", off, err)
			}
			if got, err := s.ReadToEnd(fd); err != nil || got != "1\n" {
				t.Errorf("read after rejected writes = (%q, %v), want (1\\n, nil)", got, err)
			}

			rootFD, err := s.VFS.OpenAt(s.Ctx, rootNoCaps, s.PathOpAtRoot(sysctlPath), &vfs.OpenOptions{Flags: linux.O_RDWR})
			if err != nil {
				t.Fatalf("rootNoCaps OpenAt(O_RDWR) = %v, want nil", err)
			}
			defer rootFD.DecRef(s.Ctx)
			rootCtx := auth.ContextWithCredentials(s.Ctx, rootNoCaps)
			if n, err := rootFD.PWrite(rootCtx, usermem.BytesIOSequence([]byte("2")), 0, vfs.WriteOptions{}); n != 1 || err != nil {
				t.Fatalf("rootNoCaps PWrite(2) = (%d, %v), want (1, nil)", n, err)
			}
			if got, err := s.ReadToEnd(rootFD); err != nil || got != "2\n" {
				t.Errorf("read after rootNoCaps write = (%q, %v), want (2\\n, nil)", got, err)
			}
		})
	}
}

// TestCPUInfo checks that /proc/cpuinfo is generated from the kernel state and
// reports the CPU frequency recorded at mount.
func TestCPUInfo(t *testing.T) {
	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("Error creating kernel: %v", err)
	}
	ctx := k.SupervisorContext()

	d := newCPUInfoData(k)
	if got, want := d.freqMHz, k.FeatureSet().CPUFreqMHz(); got != want {
		t.Errorf("freqMHz: got %v, want %v", got, want)
	}

	// Generate must report the recorded frequency, not the current host's.
	d.freqMHz = 1234.5
	var buf bytes.Buffer
	if err := d.Generate(ctx, &buf); err != nil {
		t.Fatalf("Generate: %v", err)
	}
	out := buf.String()
	if got, want := uint(strings.Count(out, "processor\t: ")), k.ApplicationCores(); got != want {
		t.Errorf("got %d processor entries, want %d", got, want)
	}
	if !strings.Contains(strings.ToLower(out), "bogomips\t: 1234.50\n") {
		t.Errorf("/proc/cpuinfo does not report the recorded frequency:\n%s", out)
	}
}
