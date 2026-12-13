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
	"path"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"weak"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	linuxerrors "gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/lock"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/nsfs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/kernel/ipc"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	slinux "gvisor.dev/gvisor/pkg/sentry/syscalls/linux"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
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

type switchingIPCContext struct {
	context.Context
	first *kernel.IPCNamespace
}

// Value switches IPC namespaces after returning the first reference.
func (ctx *switchingIPCContext) Value(key any) any {
	if key == ipc.CtxIPCNamespace && ctx.first != nil {
		ns := ctx.first
		ctx.first = nil
		ns.IncRef()
		return ns
	}
	return ctx.Context.Value(key)
}

func TestShmLimitLookupNamespaceSnapshot(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	k := kernel.KernelFromContext(s.Ctx)
	ns := kernel.NewIPCNamespace(s.Creds.UserNamespace)
	ns.SetInode(k.GetNamespaceInode(s.Ctx, ns).(*nsfs.Inode))
	defer ns.DecRef(s.Ctx)
	ns.ShmRegistry().MaxPages.Store(123)
	pop := s.PathOpAtRoot("/proc/sys/kernel/shmall")
	ctx := &switchingIPCContext{Context: s.Ctx, first: ns}
	vd, err := s.VFS.GetDentryAt(ctx, s.Creds, pop, &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer vd.DecRef(s.Ctx)

	args := kernel.CreateProcessArgs{Credentials: s.Creds, IPCNamespace: ns, MountNamespace: s.MntNs, Limits: k.GlobalInit().Limits()}
	fd, err := s.VFS.OpenAt(args.NewContext(k), s.Creds, pop, &vfs.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(s.Ctx)
	var buf [32]byte
	n, err := fd.Read(s.Ctx, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
	if err != nil || string(buf[:n]) != "123\n" {
		t.Errorf("read after namespace switch = (%q, %v), want (123\\n, nil)", buf[:n], err)
	}
}

func TestShmLimitPermissions(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	user := auth.NewUserCredentials(1000, 1000, nil, nil, s.Creds.UserNamespace)
	override := user.Fork()
	override.EffectiveCaps = auth.CapabilitySetOf(linux.CAP_DAC_OVERRIDE)
	override.PermittedCaps = override.EffectiveCaps
	for _, name := range []string{"shmmax", "shmall", "shmmni"} {
		t.Run(name, func(t *testing.T) {
			pop := s.PathOpAtRoot("/proc/sys/kernel/" + name)
			opts := &vfs.OpenOptions{Flags: linux.O_WRONLY}
			fd, err := s.VFS.OpenAt(auth.ContextWithCredentials(s.Ctx, override), override, pop, opts)
			if fd != nil {
				fd.DecRef(s.Ctx)
			}
			if !linuxerr.Equals(linuxerr.EACCES, err) {
				t.Errorf("OpenAt with CAP_DAC_OVERRIDE: got %v, want EACCES", err)
			}

			fd, err = s.VFS.OpenAt(s.Ctx, s.Creds, pop, opts)
			if err != nil {
				t.Fatalf("OpenAt as root: %v", err)
			}
			defer fd.DecRef(s.Ctx)
			ctx := auth.ContextWithCredentials(s.Ctx, user)
			if n, err := fd.Write(ctx, usermem.BytesIOSequence([]byte("512")), vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EPERM, err) {
				t.Errorf("Write after dropping privileges: got (%d, %v), want (0, EPERM)", n, err)
			}
		})
	}
}

func TestShmLimitNamespaceOwner(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	k := kernel.KernelFromContext(s.Ctx)
	userNS, err := s.Creds.NewChildUserNamespace()
	if err != nil {
		t.Fatal(err)
	}
	userNS.SetInode(k.GetNamespaceInode(s.Ctx, userNS))
	defer userNS.DecRef(s.Ctx)
	mapping := []auth.IDMapEntry{{FirstParentID: 1000, Length: 1}}
	if err := userNS.SetUIDMap(s.Ctx, mapping); err != nil {
		t.Fatal(err)
	}
	if err := userNS.SetGIDMap(s.Ctx, mapping); err != nil {
		t.Fatal(err)
	}
	ipcNS := kernel.NewIPCNamespace(userNS)
	ipcNS.SetInode(k.GetNamespaceInode(s.Ctx, ipcNS).(*nsfs.Inode))
	defer ipcNS.DecRef(s.Ctx)
	creds := auth.NewUserCredentials(1000, 1000, nil, nil, userNS)
	args := kernel.CreateProcessArgs{Credentials: creds, IPCNamespace: ipcNS, Limits: k.GlobalInit().Limits()}
	ctx := args.NewContext(k)

	pop := s.PathOpAtRoot("/proc/sys/kernel/shmall")
	opts := vfs.StatOptions{Mask: linux.STATX_UID | linux.STATX_GID}
	stat, err := s.VFS.StatAt(ctx, creds, pop, &opts)
	if err != nil {
		t.Fatal(err)
	}
	if stat.UID != 1000 || stat.GID != 1000 {
		t.Errorf("StatAt owner = %d:%d, want 1000:1000", stat.UID, stat.GID)
	}
	fd, err := s.VFS.OpenAt(ctx, creds, pop, &vfs.OpenOptions{Flags: linux.O_WRONLY})
	if err != nil {
		t.Fatalf("OpenAt as mapped root: %v", err)
	}
	defer fd.DecRef(ctx)
	stat, err = fd.Stat(s.Ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	if stat.UID != 1000 || stat.GID != 1000 {
		t.Errorf("Stat from parent namespace: owner = %d:%d, want 1000:1000", stat.UID, stat.GID)
	}
	src := usermem.BytesIOSequence([]byte("512"))
	if n, err := fd.Write(s.Ctx, src, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Errorf("Write as parent root: got (%d, %v), want (0, EPERM)", n, err)
	}
	if n, err := fd.Write(ctx, src, vfs.WriteOptions{}); n != src.NumBytes() || err != nil {
		t.Fatalf("Write as mapped root: got (%d, %v), want (%d, nil)", n, err, src.NumBytes())
	}
	if got := ipcNS.ShmRegistry().IPCInfo().ShmAll; got != 512 {
		t.Errorf("shmall = %d, want 512", got)
	}
}

func TestShmLimitOwnerMappedAfterOpen(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	k := kernel.KernelFromContext(s.Ctx)
	userNS, err := s.Creds.NewChildUserNamespace()
	if err != nil {
		t.Fatal(err)
	}
	userNS.SetInode(k.GetNamespaceInode(s.Ctx, userNS))
	defer userNS.DecRef(s.Ctx)
	ns := kernel.NewIPCNamespace(userNS)
	ns.SetInode(k.GetNamespaceInode(s.Ctx, ns).(*nsfs.Inode))
	defer ns.DecRef(s.Ctx)
	args := kernel.CreateProcessArgs{Credentials: s.Creds, IPCNamespace: ns, MountNamespace: s.MntNs, Limits: k.GlobalInit().Limits()}
	ctx := args.NewContext(k)
	pop := s.PathOpAtRoot("/proc/sys/kernel/shmall")
	fd, err := s.VFS.OpenAt(ctx, s.Creds, pop, &vfs.OpenOptions{Flags: linux.O_WRONLY})
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(s.Ctx)

	mapping := []auth.IDMapEntry{{FirstParentID: 1000, Length: 1}}
	if err := userNS.SetUIDMap(s.Ctx, mapping); err != nil {
		t.Fatal(err)
	}
	if err := userNS.SetGIDMap(s.Ctx, mapping); err != nil {
		t.Fatal(err)
	}
	owner := auth.NewUserCredentials(1000, 1000, nil, nil, userNS)
	if err := s.VFS.AccessAt(ctx, owner, vfs.MayWrite, pop); err != nil {
		t.Errorf("mapped root lost write access: %v", err)
	}
	if err := s.VFS.AccessAt(ctx, s.Creds, vfs.MayWrite, pop); !linuxerr.Equals(linuxerr.EACCES, err) {
		t.Errorf("fallback root access = %v, want EACCES", err)
	}
	src := usermem.BytesIOSequence([]byte("512"))
	if n, err := fd.PWrite(s.Ctx, src, 0, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Errorf("old owner write = (%d, %v), want (0, EPERM)", n, err)
	}
	if n, err := fd.PWrite(auth.ContextWithCredentials(s.Ctx, owner), src, 0, vfs.WriteOptions{}); n != src.NumBytes() || err != nil {
		t.Errorf("mapped owner write = (%d, %v), want (%d, nil)", n, err, src.NumBytes())
	}
}

func TestShmLimitAfterNamespaceDestroyed(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	k := kernel.KernelFromContext(s.Ctx)
	userNS, err := s.Creds.NewChildUserNamespace()
	if err != nil {
		t.Fatal(err)
	}
	userNS.SetInode(k.GetNamespaceInode(s.Ctx, userNS))
	defer userNS.DecRef(s.Ctx)
	mapping := []auth.IDMapEntry{{FirstParentID: 1000, Length: 1}}
	if err := userNS.SetUIDMap(s.Ctx, mapping); err != nil {
		t.Fatal(err)
	}
	if err := userNS.SetGIDMap(s.Ctx, mapping); err != nil {
		t.Fatal(err)
	}
	ipcNS := kernel.NewIPCNamespace(userNS)
	ipcNS.SetInode(k.GetNamespaceInode(s.Ctx, ipcNS).(*nsfs.Inode))
	owner := auth.NewUserCredentials(1000, 1000, nil, nil, userNS)
	args := kernel.CreateProcessArgs{Credentials: owner, IPCNamespace: ipcNS, MountNamespace: s.MntNs, Limits: k.GlobalInit().Limits()}
	pop := s.PathOpAtRoot("/pinned")
	if err := s.VFS.MknodAt(s.Ctx, s.Creds, pop, &vfs.MknodOptions{Mode: linux.ModeRegular | 0644}); err != nil {
		t.Fatal(err)
	}
	if err := s.VFS.BindAt(args.NewContext(k), s.Creds, s.PathOpAtRoot("/proc/sys/kernel/shmall"), pop, false); err != nil {
		t.Fatal(err)
	}
	if err := s.VFS.AccessAt(s.Ctx, owner, vfs.MayRead|vfs.MayWrite, pop); err != nil {
		t.Fatalf("AccessAt(R_OK|W_OK) as owner before the namespace is destroyed: %v", err)
	}
	ipcNS.DecRef(s.Ctx)

	for _, tc := range []struct {
		ats  vfs.AccessTypes
		want *linuxerrors.Error
	}{
		{vfs.MayRead, linuxerr.ENOENT},
		{vfs.MayWrite, linuxerr.ENOENT},
		{vfs.MayExec, linuxerr.EACCES},
	} {
		if err := s.VFS.AccessAt(s.Ctx, owner, tc.ats, pop); !linuxerr.Equals(tc.want, err) {
			t.Errorf("AccessAt(%v) as owner: got %v, want %v", tc.ats, err, tc.want)
		}
	}
	if _, err := s.VFS.OpenAt(s.Ctx, s.Creds, pop, &vfs.OpenOptions{Flags: linux.O_WRONLY}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Errorf("OpenAt(O_WRONLY) as nonowner: got %v, want ENOENT", err)
	}
	if _, err := s.VFS.StatAt(s.Ctx, s.Creds, pop, &vfs.StatOptions{}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Errorf("StatAt: got %v, want ENOENT", err)
	}
	dir, err := s.VFS.OpenAt(s.Ctx, s.Creds, pop, &vfs.OpenOptions{Flags: linux.O_PATH | linux.O_DIRECTORY})
	if dir != nil {
		dir.DecRef(s.Ctx)
	}
	if !linuxerr.Equals(linuxerr.ENOTDIR, err) {
		t.Errorf("OpenAt(O_PATH|O_DIRECTORY) = %v, want ENOTDIR", err)
	}
	fd, err := s.VFS.OpenAt(s.Ctx, s.Creds, pop, &vfs.OpenOptions{Flags: linux.O_PATH})
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(s.Ctx)
	if _, err := fd.Stat(s.Ctx, vfs.StatOptions{}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Errorf("Stat of O_PATH file: got %v, want ENOENT", err)
	}
}

func TestShmLimitIgnoresFileSizeLimit(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	k := kernel.KernelFromContext(s.Ctx)
	ns := kernel.NewIPCNamespace(s.Creds.UserNamespace)
	ns.SetInode(k.GetNamespaceInode(s.Ctx, ns).(*nsfs.Inode))
	ls := limits.NewLimitSet()
	args := kernel.CreateProcessArgs{Credentials: s.Creds, IPCNamespace: ns, MountNamespace: s.MntNs, Limits: ls}
	fd, err := s.VFS.OpenAt(args.NewContext(k), s.Creds, s.PathOpAtRoot("/proc/sys/kernel/shmall"), &vfs.OpenOptions{Flags: linux.O_WRONLY})
	if err != nil {
		ns.DecRef(s.Ctx)
		t.Fatal(err)
	}
	defer fd.DecRef(s.Ctx)

	ctx := context.WithValue(s.Ctx, limits.CtxLimits, ls)
	user := auth.NewUserCredentials(1000, 1000, nil, nil, s.Creds.UserNamespace)
	unprivileged := auth.ContextWithCredentials(ctx, user)
	src := usermem.BytesIOSequence([]byte("512\n"))
	for _, size := range []uint64{1, 0} {
		ls.SetUnchecked(limits.FileSize, limits.Limit{Cur: size, Max: size})
		ns.ShmRegistry().MaxPages.Store(123)
		if n, err := fd.PWrite(ctx, src, 0, vfs.WriteOptions{}); n != src.NumBytes() || err != nil {
			t.Errorf("RLIMIT_FSIZE=%d: write = (%d, %v), want (4, nil)", size, n, err)
		}
		if got := ns.ShmRegistry().MaxPages.Load(); got != 512 {
			t.Errorf("RLIMIT_FSIZE=%d: shmall = %d, want 512", size, got)
		}
		if n, err := fd.PWrite(unprivileged, src, 0, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EPERM, err) {
			t.Errorf("RLIMIT_FSIZE=%d: unprivileged write = (%d, %v), want (0, EPERM)", size, n, err)
		}
	}
	ns.DecRef(s.Ctx)
	if n, err := fd.PWrite(ctx, src, 0, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Errorf("write after retirement with RLIMIT_FSIZE=0 = (%d, %v), want (0, ENOENT)", n, err)
	}
}

func openShmall(t *testing.T, s *testutil.System, value uint64) *vfs.FileDescription {
	t.Helper()
	ns := kernel.IPCNamespaceFromContext(s.Ctx)
	defer ns.DecRef(s.Ctx)
	ns.ShmRegistry().MaxPages.Store(value)
	fd, err := s.VFS.OpenAt(s.Ctx, s.Creds, s.PathOpAtRoot("/proc/sys/kernel/shmall"), &vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		t.Fatal(err)
	}
	return fd
}

func TestShmLimitReadFaultPreservesPosition(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	fd := openShmall(t, s, 123)
	defer fd.DecRef(s.Ctx)

	var buf [4]byte
	dst := usermem.BytesIOSequence(buf[:1])
	dst.Addrs = hostarch.AddrRangeSeqFromSlice([]hostarch.AddrRange{
		{End: 1},
		{Start: 1, End: 4},
	})
	if n, err := fd.Read(s.Ctx, dst, vfs.ReadOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Errorf("read across invalid iovec = (%d, %v), want (0, EFAULT)", n, err)
	}
	if buf[0] != '1' {
		t.Errorf("first iovec = %q, want 1", buf[:1])
	}
	if n, err := fd.Read(s.Ctx, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{}); err != nil || string(buf[:n]) != "123\n" {
		t.Errorf("read after fault = (%q, %v), want (123\\n, nil)", buf[:n], err)
	}
}

func TestShmLimitPositionOverflow(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	fd := openShmall(t, s, 123)
	defer fd.DecRef(s.Ctx)

	if pos, err := fd.Seek(s.Ctx, math.MaxInt64-1, linux.SEEK_SET); err != nil || pos != math.MaxInt64-1 {
		t.Fatalf("seek near maximum = (%d, %v)", pos, err)
	}
	buf := usermem.BytesIOSequence([]byte("1"))
	if n, err := fd.Write(s.Ctx, buf, vfs.WriteOptions{}); n != 1 || err != nil {
		t.Fatalf("write ending at maximum = (%d, %v), want (1, nil)", n, err)
	}
	if n, err := fd.Read(s.Ctx, buf, vfs.ReadOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("read at maximum = (%d, %v), want (0, EINVAL)", n, err)
	}
	if n, err := fd.Write(s.Ctx, buf, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("write at maximum = (%d, %v), want (0, EINVAL)", n, err)
	}
	if pos, err := fd.Seek(s.Ctx, 0, linux.SEEK_CUR); err != nil || pos != math.MaxInt64 {
		t.Errorf("position after overflow = (%d, %v), want (%d, nil)", pos, err, int64(math.MaxInt64))
	}
}

func TestShmLimitPageWrite(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	fd := openShmall(t, s, 123)
	defer fd.DecRef(s.Ctx)
	ns := kernel.IPCNamespaceFromContext(s.Ctx)
	defer ns.DecRef(s.Ctx)

	buf := bytes.Repeat([]byte{' '}, int(hostarch.PageSize))
	copy(buf, "512\n")
	buf[len(buf)-1] = 'x'
	src := usermem.BytesIOSequence(buf)
	if _, err := fd.Seek(s.Ctx, 1, linux.SEEK_SET); err != nil {
		t.Fatal(err)
	}
	if n, err := fd.Write(s.Ctx, src, vfs.WriteOptions{}); n != src.NumBytes() || err != nil {
		t.Errorf("write at offset 1 = (%d, %v), want (%d, nil)", n, err, src.NumBytes())
	}
	if pos, err := fd.Seek(s.Ctx, 0, linux.SEEK_CUR); pos != 1+src.NumBytes() || err != nil {
		t.Errorf("position after ignored write = (%d, %v), want (%d, nil)", pos, err, 1+src.NumBytes())
	}
	fault := usermem.BytesIOSequence(buf[:len(buf)-1])
	fault.Addrs = src.Addrs
	for _, offset := range []int64{0, 1} {
		if n, err := fd.PWrite(s.Ctx, fault, offset, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EFAULT, err) {
			t.Errorf("fault beyond parsing window at offset %d = (%d, %v), want (0, EFAULT)", offset, n, err)
		}
	}
	if got := ns.ShmRegistry().MaxPages.Load(); got != 123 {
		t.Errorf("shmall after ignored and faulting writes = %d, want 123", got)
	}
	if n, err := fd.PWrite(s.Ctx, src, 0, vfs.WriteOptions{}); n != src.NumBytes() || err != nil {
		t.Errorf("write at offset 0 = (%d, %v), want (%d, nil)", n, err, src.NumBytes())
	}
	if got := ns.ShmRegistry().MaxPages.Load(); got != 512 {
		t.Errorf("shmall after page write = %d, want 512", got)
	}
	buf[4] = '7'
	if n, err := fd.PWrite(s.Ctx, src, 0, vfs.WriteOptions{}); n != 5 || err != nil {
		t.Errorf("page with second number = (%d, %v), want (5, nil)", n, err)
	}
}

func TestShmLimitVectoredIOFlags(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	fd := openShmall(t, s, 123)
	defer fd.DecRef(s.Ctx)

	buf := []byte("456\n")
	vec := usermem.BytesIOSequence(buf)
	vec.Addrs = hostarch.AddrRangeSeqFromSlice([]hostarch.AddrRange{
		{End: 2},
		{Start: 2, End: 4},
	})
	for _, tc := range []struct {
		flags uint32
		want  *linuxerrors.Error
	}{
		{linux.RWF_NOWAIT, linuxerr.EOPNOTSUPP},
		{linux.RWF_ATOMIC, linuxerr.EOPNOTSUPP},
		{1 << 31, linuxerr.EOPNOTSUPP},
		{linux.RWF_APPEND | linux.RWF_NOAPPEND, linuxerr.EINVAL},
		{linux.RWF_APPEND | linux.RWF_NOAPPEND | linux.RWF_NOWAIT, linuxerr.EINVAL},
	} {
		ro := vfs.ReadOptions{Flags: tc.flags}
		wo := vfs.WriteOptions{Flags: tc.flags}
		if n, err := fd.PRead(s.Ctx, vec, 0, ro); n != 0 || !linuxerr.Equals(tc.want, err) {
			t.Errorf("preadv2(0, %#x) = (%d, %v), want (0, %v)", tc.flags, n, err, tc.want)
		}
		if n, err := fd.Read(s.Ctx, vec, ro); n != 0 || !linuxerr.Equals(tc.want, err) {
			t.Errorf("preadv2(-1, %#x) = (%d, %v), want (0, %v)", tc.flags, n, err, tc.want)
		}
		if n, err := fd.PWrite(s.Ctx, vec, 0, wo); n != 0 || !linuxerr.Equals(tc.want, err) {
			t.Errorf("pwritev2(0, %#x) = (%d, %v), want (0, %v)", tc.flags, n, err, tc.want)
		}
		if n, err := fd.Write(s.Ctx, vec, wo); n != 0 || !linuxerr.Equals(tc.want, err) {
			t.Errorf("pwritev2(-1, %#x) = (%d, %v), want (0, %v)", tc.flags, n, err, tc.want)
		}
	}
	if pos, err := fd.Seek(s.Ctx, 0, linux.SEEK_CUR); pos != 0 || err != nil {
		t.Errorf("position after rejected I/O = (%d, %v), want (0, nil)", pos, err)
	}
	for _, flags := range []uint32{linux.RWF_APPEND, linux.RWF_NOAPPEND, linux.RWF_SYNC | linux.RWF_HIPRI} {
		copy(buf, "456\n")
		if n, err := fd.PWrite(s.Ctx, vec, 0, vfs.WriteOptions{Flags: flags}); n != 4 || err != nil {
			t.Errorf("pwritev2(0, %#x) = (%d, %v), want (4, nil)", flags, n, err)
		}
		clear(buf)
		if n, err := fd.PRead(s.Ctx, vec, 0, vfs.ReadOptions{Flags: flags}); n != 4 || err != nil || string(buf) != "456\n" {
			t.Errorf("preadv2(0, %#x) = (%d, %q, %v), want (4, 456\\n, nil)", flags, n, buf, err)
		}
	}
}

func TestShmLimitNumericOffsets(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	k := kernel.KernelFromContext(s.Ctx)
	ns := kernel.NewIPCNamespace(s.Creds.UserNamespace)
	ns.SetInode(k.GetNamespaceInode(s.Ctx, ns).(*nsfs.Inode))
	defer ns.DecRef(s.Ctx)
	ns.ShmRegistry().MaxPages.Store(123)
	args := kernel.CreateProcessArgs{Credentials: s.Creds, IPCNamespace: ns, MountNamespace: s.MntNs, Limits: k.GlobalInit().Limits()}
	fd, err := s.VFS.OpenAt(args.NewContext(k), s.Creds, s.PathOpAtRoot("/proc/sys/kernel/shmall"), &vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(s.Ctx)

	var buf [16]byte
	dst := usermem.BytesIOSequence(buf[:])
	if n, err := fd.Read(s.Ctx, dst.TakeFirst64(1), vfs.ReadOptions{}); n != 1 || err != nil || buf[0] != '1' {
		t.Fatalf("first byte = (%q, %v), want (1, nil)", buf[:n], err)
	}
	if n, err := fd.Read(s.Ctx, dst, vfs.ReadOptions{}); n != 0 || err != io.EOF {
		t.Errorf("read remainder = (%d, %v), want (0, EOF)", n, err)
	}
	if n, err := fd.PRead(s.Ctx, dst, 1, vfs.ReadOptions{}); n != 0 || err != io.EOF {
		t.Errorf("pread at 1 = (%d, %v), want (0, EOF)", n, err)
	}
	for _, whence := range []int32{linux.SEEK_DATA, linux.SEEK_HOLE} {
		if _, err := fd.Seek(s.Ctx, 0, whence); !linuxerr.Equals(linuxerr.ENXIO, err) {
			t.Errorf("seek(0, %d) = %v, want ENXIO", whence, err)
		}
	}
	if off, err := fd.Seek(s.Ctx, 0, linux.SEEK_CUR); err != nil || off != 1 {
		t.Errorf("position after failed seek = (%d, %v), want (1, nil)", off, err)
	}
	if n, err := fd.Write(s.Ctx, usermem.BytesIOSequence([]byte("456")), vfs.WriteOptions{}); n != 3 || err != nil {
		t.Errorf("write at positive offset = (%d, %v), want (3, nil)", n, err)
	}
	if off, err := fd.Seek(s.Ctx, 0, linux.SEEK_END); err != nil || off != 0 {
		t.Errorf("SEEK_END = (%d, %v), want (0, nil)", off, err)
	}
	if n, err := fd.Read(s.Ctx, dst, vfs.ReadOptions{}); err != nil || string(buf[:n]) != "123\n" {
		t.Errorf("read after SEEK_END = (%q, %v), want (123\\n, nil)", buf[:n], err)
	}
}

func TestShmLimitFDAfterNamespaceDestroyed(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	k := kernel.KernelFromContext(s.Ctx)
	ipcNS := kernel.NewIPCNamespace(s.Creds.UserNamespace)
	ipcNS.SetInode(k.GetNamespaceInode(s.Ctx, ipcNS).(*nsfs.Inode))
	args := kernel.CreateProcessArgs{Credentials: s.Creds, IPCNamespace: ipcNS, MountNamespace: s.MntNs, Limits: k.GlobalInit().Limits()}
	pop := s.PathOpAtRoot("/pinned")
	if err := s.VFS.MknodAt(s.Ctx, s.Creds, pop, &vfs.MknodOptions{Mode: linux.ModeRegular | 0644}); err != nil {
		t.Fatal(err)
	}
	if err := s.VFS.BindAt(args.NewContext(k), s.Creds, s.PathOpAtRoot("/proc/sys/kernel/shmall"), pop, false); err != nil {
		t.Fatal(err)
	}
	fd, err := s.VFS.OpenAt(s.Ctx, s.Creds, pop, &vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(s.Ctx)
	buf := make([]byte, 1)
	if n, err := fd.Read(s.Ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{}); n != 1 || err != nil {
		t.Fatalf("Read before the namespace is destroyed: got (%d, %v), want (1, nil)", n, err)
	}
	ipcNS.DecRef(s.Ctx)
	if n, err := fd.Read(s.Ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{Flags: linux.RWF_NOWAIT}); n != 0 || !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
		t.Errorf("NOWAIT read after retirement = (%d, %v), want (0, EOPNOTSUPP)", n, err)
	}

	if _, err := fd.Read(s.Ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Errorf("Read of the buffered remainder: got %v, want ENOENT", err)
	}
	if off, err := fd.Seek(s.Ctx, 0, linux.SEEK_SET); err != nil || off != 0 {
		t.Errorf("rewind retired file = (%d, %v), want (0, nil)", off, err)
	}
	if _, err := fd.PRead(s.Ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Errorf("PRead: got %v, want ENOENT", err)
	}
	if _, err := fd.Write(s.Ctx, usermem.BytesIOSequence([]byte("1")), vfs.WriteOptions{}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Errorf("Write: got %v, want ENOENT", err)
	}
	if _, err := fd.Stat(s.Ctx, vfs.StatOptions{}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Errorf("Stat: got %v, want ENOENT", err)
	}
	reopened, err := s.VFS.OpenAt(s.Ctx, s.Creds, pop, &vfs.OpenOptions{})
	if err == nil {
		reopened.DecRef(s.Ctx)
	}
	if !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Errorf("OpenAt: got %v, want ENOENT", err)
	}
	if got, want := fd.Readiness(waiter.ReadableEvents), waiter.EventErr|waiter.EventHUp; got != want {
		t.Errorf("Readiness: got %#x, want %#x", got, want)
	}
}

func TestShmLimitRetirementDetachesOnlyOvermounts(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	k := kernel.KernelFromContext(s.Ctx)
	ns := kernel.NewIPCNamespace(s.Creds.UserNamespace)
	ns.SetInode(k.GetNamespaceInode(s.Ctx, ns).(*nsfs.Inode))
	args := kernel.CreateProcessArgs{Credentials: s.Creds, IPCNamespace: ns, MountNamespace: s.MntNs, Limits: k.GlobalInit().Limits()}
	ctx := args.NewContext(k)
	limit := s.PathOpAtRoot("/proc/sys/kernel/shmall")
	pinned := s.PathOpAtRoot("/pinned")
	overlay := s.PathOpAtRoot("/overlay")
	for _, pop := range []*vfs.PathOperation{pinned, overlay} {
		if err := s.VFS.MknodAt(s.Ctx, s.Creds, pop, &vfs.MknodOptions{Mode: linux.ModeRegular | 0644}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.VFS.BindAt(ctx, s.Creds, limit, pinned, false); err != nil {
		t.Fatal(err)
	}
	fd, err := s.VFS.OpenAt(ctx, s.Creds, pinned, &vfs.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(s.Ctx)
	sibling := s.GetDentryOrDie(limit)
	defer sibling.DecRef(s.Ctx)
	if err := s.VFS.BindAt(ctx, s.Creds, overlay, limit, false); err != nil {
		t.Fatal(err)
	}
	mounted := s.WithTemporaryContext(ctx).GetDentryOrDie(limit)
	overmountID := mounted.Mount().ID
	mounted.DecRef(ctx)
	ns.DecRef(s.Ctx)

	for _, mnt := range s.VFS.GetAllMounts(s.Ctx) {
		if mnt.ID == overmountID {
			t.Errorf("mount %d remains attached above a retired sysctl", overmountID)
		}
		mnt.DecRef(s.Ctx)
	}
	if sibling.Dentry().IsDead() {
		t.Error("retirement invalidated a live namespace's shmall")
	}
	survivor := s.GetDentryOrDie(pinned)
	defer survivor.DecRef(s.Ctx)
	if survivor.Mount() != fd.Mount() || survivor.Dentry() != fd.Dentry() {
		t.Error("retirement detached the bind mount using shmall as its source")
	}
	if got, err := s.VFS.PathnameWithDeleted(s.Ctx, s.Root, fd.VirtualDentry()); err != nil || got != "/pinned (deleted)" {
		t.Errorf("descriptor path = (%q, %v), want (/pinned (deleted), nil)", got, err)
	}
}

func TestShmLimitRetiredEpoll(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	fd, _ := openShmLimitOfDestroyedNamespace(t, s)
	defer fd.DecRef(s.Ctx)
	if !fd.Epollable() {
		t.Fatal("epoll_ctl would reject the sysctl with EPERM")
	}
	epfd, err := s.VFS.NewEpollInstanceFD(s.Ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer epfd.DecRef(s.Ctx)
	ep := epfd.Impl().(*vfs.EpollInstance)
	if err := ep.AddInterest(fd, 1, linux.EpollEvent{Events: linux.EPOLLIN}); err != nil {
		t.Fatal(err)
	}
	if got := ep.ReadEvents(nil, 1); len(got) != 1 || got[0].Events != linux.EPOLLERR|linux.EPOLLHUP {
		t.Errorf("epoll events = %v, want EPOLLERR | EPOLLHUP", got)
	}
}

func shmLimitSyscallTask(t *testing.T, s *testutil.System, files ...*vfs.FileDescription) (*kernel.Task, []int32) {
	t.Helper()
	k := kernel.KernelFromContext(s.Ctx)
	tg := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
	task, err := testutil.CreateTask(s.Ctx, "sysctl", tg, s.MntNs, s.Root, s.Root)
	if err != nil {
		t.Fatal(err)
	}
	ctx := task.AsyncContext()
	fds, err := task.FDTable().NewFDs(ctx, 0, files, kernel.FDFlags{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, fd := range fds {
			task.FDTable().Remove(ctx, fd).DecRef(ctx)
		}
	})
	return task, fds
}

func TestShmLimitRetiredLandlockParent(t *testing.T) {
	s := setup(t)
	t.Cleanup(s.Destroy)
	k := kernel.KernelFromContext(s.Ctx)
	k.LandlockEnabled = true
	pinned, _ := openShmLimitOfDestroyedNamespace(t, s)
	pinned.DecRef(s.Ctx)
	parent, err := s.VFS.OpenAt(s.Ctx, s.Creds, s.PathOpAtRoot("/pinned"), &vfs.OpenOptions{Flags: linux.O_PATH})
	if err != nil {
		t.Fatal(err)
	}
	defer parent.DecRef(s.Ctx)
	ruleset := s.VFS.NewLandlockRuleset(linux.LANDLOCK_ACCESS_FS_READ_DIR | linux.LANDLOCK_ACCESS_FS_READ_FILE)
	rules, err := s.VFS.NewLandlockRulesetFD(s.Ctx, s.Creds, ruleset)
	if err != nil {
		ruleset.Release(s.Ctx)
		t.Fatal(err)
	}
	defer rules.DecRef(s.Ctx)
	task, fds := shmLimitSyscallTask(t, s, rules, parent)
	mm := task.MemoryManager()
	if _, err := mm.SetMmapLayout(&arch.Context64{}, k.GlobalInit().Limits()); err != nil {
		t.Fatal(err)
	}
	addr, err := mm.MMap(s.Ctx, memmap.MMapOpts{
		Length:   uint64(hostarch.PageSize),
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := mm.MUnmap(s.Ctx, addr, uint64(hostarch.PageSize)); err != nil {
			t.Error(err)
		}
	}()
	args := arch.SyscallArguments{
		{Value: uintptr(fds[0])},
		{Value: linux.LANDLOCK_RULE_PATH_BENEATH},
		{Value: uintptr(addr)},
	}
	for _, tc := range []struct {
		access uint64
		want   *linuxerrors.Error
	}{
		{linux.LANDLOCK_ACCESS_FS_READ_DIR, linuxerr.EINVAL},
		{linux.LANDLOCK_ACCESS_FS_READ_FILE, nil},
	} {
		attr := linux.LandlockPathBeneathAttr{AllowedAccess: tc.access, ParentFD: fds[1]}
		if _, err := attr.CopyOut(task.CopyContext(s.Ctx, usermem.IOOpts{}), addr); err != nil {
			t.Fatal(err)
		}
		if _, _, err := slinux.LandlockAddRule(task, 0, args); !linuxerr.Equals(tc.want, err) {
			t.Errorf("landlock_add_rule(%#x) on retired sysctl = %v, want %v", tc.access, err, tc.want)
		}
	}
}

func TestShmLimitCopyFileRange(t *testing.T) {
	s := setup(t)
	t.Cleanup(s.Destroy)
	ns := kernel.IPCNamespaceFromContext(s.Ctx)
	defer ns.DecRef(s.Ctx)
	ns.ShmRegistry().MaxSegmentBytes.Store(789)
	live := openShmall(t, s, 123)
	defer live.DecRef(s.Ctx)
	retired, _ := openShmLimitOfDestroyedNamespace(t, s)
	defer retired.DecRef(s.Ctx)
	out, err := s.VFS.OpenAt(s.Ctx, s.Creds, s.PathOpAtRoot("/proc/sys/kernel/shmmax"), &vfs.OpenOptions{Flags: linux.O_WRONLY})
	if err != nil {
		t.Fatal(err)
	}
	defer out.DecRef(s.Ctx)

	stat, err := live.Stat(s.Ctx, vfs.StatOptions{Mask: linux.STATX_SIZE})
	if err != nil || stat.Mask&linux.STATX_SIZE == 0 || stat.Size != 0 {
		t.Errorf("live shmall stat = (mask %#x, size %d, %v), want size 0", stat.Mask, stat.Size, err)
	}
	task, fds := shmLimitSyscallTask(t, s, live, retired, out)
	for i, name := range []string{"live", "retired"} {
		args := arch.SyscallArguments{
			0: {Value: uintptr(fds[i])},
			2: {Value: uintptr(fds[2])},
			4: {Value: 4},
		}
		if n, _, err := slinux.CopyFileRange(task, 0, args); n != 0 || err != nil {
			t.Errorf("copy_file_range from %s shmall = (%d, %v), want (0, nil)", name, n, err)
		}
		if got := ns.ShmRegistry().MaxSegmentBytes.Load(); got != 789 {
			t.Errorf("shmmax after copy from %s shmall = %d, want 789", name, got)
		}
	}
}

func TestShmLimitRetiredInodeMetadata(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	fd, _ := openShmLimitOfDestroyedNamespace(t, s)
	defer fd.DecRef(s.Ctx)
	for _, opts := range []vfs.StatOptions{
		{Sync: linux.AT_STATX_DONT_SYNC},
		{Mask: linux.STATX_UID, Sync: linux.AT_STATX_DONT_SYNC},
		{Mask: linux.STATX_SIZE},
	} {
		if _, err := fd.Stat(s.Ctx, opts); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Errorf("Stat(%+v) = %v, want ENOENT", opts, err)
		}
	}
	const flags = linux.O_APPEND | linux.O_NOATIME
	if err := fd.SetStatusFlags(s.Ctx, s.Creds, flags); err != nil || fd.StatusFlags()&flags != flags {
		t.Errorf("SetStatusFlags = %v, flags = %#x, want %#x", err, fd.StatusFlags(), flags)
	}
	if r, err := fd.ComputeLockRange(s.Ctx, 2, 5, linux.SEEK_END); err != nil || r.Start != 2 || r.End != 7 {
		t.Errorf("SEEK_END lock = (%v, %v), want ([2,7), nil)", r, err)
	}

	var info bytes.Buffer
	if err := s.VFS.GenerateProcMountInfo(s.Ctx, s.Root, &info); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(info.String(), " /sys/kernel/shmall//deleted /pinned ") {
		t.Errorf("missing deleted bind root in mountinfo:\n%s", info.String())
	}

	k := kernel.KernelFromContext(s.Ctx)
	ns := kernel.IPCNamespaceFromContext(s.Ctx)
	defer ns.DecRef(s.Ctx)
	args := kernel.CreateProcessArgs{Credentials: s.Creds, IPCNamespace: ns, MountNamespace: s.MntNs, Limits: k.GlobalInit().Limits()}
	ctx := args.NewContext(k)
	pinned := s.PathOpAtRoot("/pinned")
	clone := s.PathOpAtRoot("/clone")
	moved := s.PathOpAtRoot("/moved")
	for _, pop := range []*vfs.PathOperation{clone, moved} {
		if err := s.VFS.MknodAt(ctx, s.Creds, pop, &vfs.MknodOptions{Mode: linux.ModeRegular | 0644}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.VFS.BindAt(ctx, s.Creds, pinned, clone, false); err != nil {
		t.Errorf("bind retired sysctl: %v", err)
	}
	if err := s.VFS.MoveMountAt(ctx, s.Creds, s.MntNs, pinned, moved); err != nil {
		t.Errorf("move retired sysctl: %v", err)
	}
	for _, pop := range []*vfs.PathOperation{clone, moved} {
		vd := s.GetDentryOrDie(pop)
		if vd.Dentry() != fd.Dentry() {
			t.Errorf("%v no longer refers to the retired sysctl", pop.Path)
		}
		vd.DecRef(s.Ctx)
	}
}

func TestShmLimitListingDoesNotCacheInodes(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	const dirPath = "/proc/sys/kernel"
	dir := sysDirAt(t, s, dirPath)
	dirents := s.ListDirents(s.PathOpAtRoot(dirPath)).Dirents()

	for _, name := range []string{"shmall", "shmmax", "shmmni"} {
		inode, err := dir.StaticDirectory.Lookup(s.Ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		defer inode.DecRef(s.Ctx)
		entry := inode.(*shmLimitEntry)

		entry.mu.Lock()
		cached := len(entry.files)
		entry.mu.Unlock()
		if cached != 0 {
			t.Errorf("listing %s cached %d %s inodes", dirPath, cached, name)
		}

		file, err := dir.Lookup(s.Ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := file.(*shmLimitFile).Ino(), dirents[name].Ino; got != want {
			t.Errorf("%s lookup inode = %d, directory inode = %d", name, got, want)
		}
		file.DecRef(s.Ctx)

		entry.mu.Lock()
		cached = len(entry.files)
		entry.mu.Unlock()
		if cached != 0 {
			t.Errorf("last DecRef left %d %s inodes cached", cached, name)
		}
	}
}

func TestShmLimitWatchOutlivesDentry(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	dir := sysDirAt(t, s, "/proc/sys/kernel")
	dir.fs.MaxCachedDentries = 0
	dir.fs.EvictCachedDentries(s.Ctx)
	ctx := vfs.WithMountNamespace(s.Ctx, s.MntNs)
	inotifyFD, err := vfs.NewInotifyFD(ctx, s.VFS, linux.O_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	defer inotifyFD.DecRef(ctx)
	ino := inotifyFD.Impl().(*vfs.Inotify)
	pop := s.PathOpAtRoot("/proc/sys/kernel/shmall")

	watched := s.GetDentryOrDie(pop)
	wd := ino.AddWatch(watched.Dentry(), linux.IN_OPEN)
	watched.DecRef(s.Ctx)
	if !watched.Dentry().IsDead() {
		t.Fatal("watched dentry was not evicted")
	}

	again := s.GetDentryOrDie(pop)
	got := ino.AddWatch(again.Dentry(), linux.IN_OPEN)
	again.DecRef(s.Ctx)
	if got != wd {
		t.Fatalf("watch after dentry eviction = %d, want %d", got, wd)
	}

	inode, err := dir.Lookup(s.Ctx, "shmall")
	if err != nil {
		t.Fatal(err)
	}
	inode.DecRef(s.Ctx)

	if err := ino.RmWatch(ctx, wd); err != nil {
		t.Fatal(err)
	}
	if inode.TryIncRef() {
		inode.DecRef(s.Ctx)
		t.Error("last watch removal kept the idle shmall inode alive")
	}
}

func TestShmLimitReleasesRetiredInode(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	const dirPath = "/proc/sys/kernel"
	dir := sysDirAt(t, s, dirPath)
	retired := func() weak.Pointer[shmLimitFile] {
		k := kernel.KernelFromContext(s.Ctx)
		ns := kernel.NewIPCNamespace(s.Creds.UserNamespace)
		ns.SetInode(k.GetNamespaceInode(s.Ctx, ns).(*nsfs.Inode))
		defer ns.DecRef(s.Ctx)
		args := kernel.CreateProcessArgs{Credentials: s.Creds, IPCNamespace: ns, MountNamespace: s.MntNs, Limits: k.GlobalInit().Limits()}
		ctx := args.NewContext(k)
		dirents := s.WithTemporaryContext(ctx).ListDirents(s.PathOpAtRoot(dirPath)).Dirents()
		inode, err := dir.Lookup(ctx, "shmall")
		if err != nil {
			t.Fatal(err)
		}
		defer inode.DecRef(ctx)
		f := inode.(*shmLimitFile)
		if got := dirents["shmall"].Ino; got != f.Ino() {
			t.Fatalf("getdents inode = %d, lookup inode = %d", got, f.Ino())
		}
		return weak.Make(f)
	}()
	runtime.GC()
	if retired.Value() != nil {
		t.Error("getdents kept the retired shmall inode alive until another namespace lookup")
	}
}

func TestShmLimitDoesNotRetainNamespace(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	fd, registryReachable := openShmLimitOfDestroyedNamespace(t, s)
	defer fd.DecRef(s.Ctx)
	runtime.GC()
	if registryReachable() {
		t.Error("a bind mount and an open file of /proc/sys/kernel/shmall keep the registries of their destroyed IPC namespace reachable")
	}
}

func openShmLimitOfDestroyedNamespace(t *testing.T, s *testutil.System) (*vfs.FileDescription, func() bool) {
	t.Helper()
	k := kernel.KernelFromContext(s.Ctx)
	ipcNS := kernel.NewIPCNamespace(s.Creds.UserNamespace)
	ipcNS.SetInode(k.GetNamespaceInode(s.Ctx, ipcNS).(*nsfs.Inode))
	args := kernel.CreateProcessArgs{Credentials: s.Creds, IPCNamespace: ipcNS, MountNamespace: s.MntNs, Limits: k.GlobalInit().Limits()}
	pop := s.PathOpAtRoot("/pinned")
	if err := s.VFS.MknodAt(s.Ctx, s.Creds, pop, &vfs.MknodOptions{Mode: linux.ModeRegular | 0644}); err != nil {
		t.Fatal(err)
	}
	if err := s.VFS.BindAt(args.NewContext(k), s.Creds, s.PathOpAtRoot("/proc/sys/kernel/shmall"), pop, false); err != nil {
		t.Fatal(err)
	}
	fd, err := s.VFS.OpenAt(s.Ctx, s.Creds, pop, &vfs.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	queues := weak.Make(ipcNS.MsgqueueRegistry())
	ipcNS.DecRef(s.Ctx)
	return fd, func() bool { return queues.Value() != nil }
}

func TestShmLimitInodePerNamespace(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	k := kernel.KernelFromContext(s.Ctx)
	ipcNS := kernel.NewIPCNamespace(s.Creds.UserNamespace)
	ipcNS.SetInode(k.GetNamespaceInode(s.Ctx, ipcNS).(*nsfs.Inode))
	defer ipcNS.DecRef(s.Ctx)
	args := kernel.CreateProcessArgs{Credentials: s.Creds, IPCNamespace: ipcNS, MountNamespace: s.MntNs, Limits: k.GlobalInit().Limits()}
	other := s.WithTemporaryContext(args.NewContext(k))
	const limit = "/proc/sys/kernel/shmall"
	ino := func(sys *testutil.System, p string) uint64 {
		t.Helper()
		stat, err := sys.VFS.StatAt(sys.Ctx, sys.Creds, sys.PathOpAtRoot(p), &vfs.StatOptions{Mask: linux.STATX_INO})
		if err != nil {
			t.Fatalf("StatAt(%s): %v", p, err)
		}
		return stat.Ino
	}
	rootIno, otherIno := ino(s, limit), ino(other, limit)
	if rootIno == otherIno {
		t.Errorf("%s has inode number %d in both IPC namespaces", limit, rootIno)
	}
	for _, tc := range []struct {
		sys  *testutil.System
		want uint64
	}{{s, rootIno}, {other, otherIno}} {
		dirent, ok := tc.sys.ListDirents(tc.sys.PathOpAtRoot("/proc/sys/kernel")).Dirents()["shmall"]
		if !ok {
			t.Fatal("getdents of /proc/sys/kernel did not report shmall")
		}
		if dirent.Ino != tc.want {
			t.Errorf("getdents reported inode number %d for shmall, want %d", dirent.Ino, tc.want)
		}
	}
	pinned := s.PathOpAtRoot("/pinned")
	if err := s.VFS.MknodAt(s.Ctx, s.Creds, pinned, &vfs.MknodOptions{Mode: linux.ModeRegular | 0644}); err != nil {
		t.Fatal(err)
	}
	if err := s.VFS.BindAt(other.Ctx, s.Creds, s.PathOpAtRoot(limit), pinned, false); err != nil {
		t.Fatal(err)
	}
	if got := ino(s, "/pinned"); got != otherIno {
		t.Errorf("/pinned has inode number %d, want %d of the bound IPC namespace", got, otherIno)
	}
}

func TestShmLimitNumericPrefixes(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	ns := kernel.IPCNamespaceFromContext(s.Ctx)
	defer ns.DecRef(s.Ctx)
	pop := s.PathOpAtRoot("/proc/sys/kernel/shmall")
	fd, err := s.VFS.OpenAt(s.Ctx, s.Creds, pop, &vfs.OpenOptions{Flags: linux.O_WRONLY})
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(s.Ctx)

	for _, tc := range []struct {
		input string
		want  uint64
	}{
		{"01000", 512},
		{"1000", 1000},
		{"0x200", 512},
		{"0Xff\n", 255},
	} {
		src := usermem.BytesIOSequence([]byte(tc.input))
		if n, err := fd.PWrite(s.Ctx, src, 0, vfs.WriteOptions{}); n != src.NumBytes() || err != nil {
			t.Errorf("PWrite(%q) = (%d, %v), want (%d, nil)", tc.input, n, err, src.NumBytes())
			continue
		}
		if got := ns.ShmRegistry().IPCInfo().ShmAll; got != tc.want {
			t.Errorf("shmall after writing %q = %d, want %d", tc.input, got, tc.want)
		}
	}
	for _, input := range []string{"08", "0x", "0b10", "0o10", "1_000"} {
		src := usermem.BytesIOSequence([]byte(input))
		if n, err := fd.PWrite(s.Ctx, src, 0, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("PWrite(%q) = (%d, %v), want (0, EINVAL)", input, n, err)
		}
	}
}

func TestShmLimitLookupPreservesMountAndLocks(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	k := kernel.KernelFromContext(s.Ctx)
	ns := kernel.NewIPCNamespace(s.Creds.UserNamespace)
	ns.SetInode(k.GetNamespaceInode(s.Ctx, ns).(*nsfs.Inode))
	defer ns.DecRef(s.Ctx)
	args := kernel.CreateProcessArgs{Credentials: s.Creds, IPCNamespace: ns, MountNamespace: s.MntNs, Limits: k.GlobalInit().Limits()}
	other := args.NewContext(k)
	const limit = "/proc/sys/kernel/shmall"
	const pinned = "/pinned"
	if err := s.VFS.MknodAt(s.Ctx, s.Creds, s.PathOpAtRoot(pinned), &vfs.MknodOptions{Mode: linux.ModeRegular | 0644}); err != nil {
		t.Fatal(err)
	}
	bindArgs := args
	bindArgs.IPCNamespace = kernel.IPCNamespaceFromContext(s.Ctx)
	defer bindArgs.IPCNamespace.DecRef(s.Ctx)
	if err := s.VFS.BindAt(bindArgs.NewContext(k), s.Creds, s.PathOpAtRoot(limit), s.PathOpAtRoot(pinned), false); err != nil {
		t.Fatal(err)
	}
	fd, err := s.VFS.OpenAt(s.Ctx, s.Creds, s.PathOpAtRoot(pinned), &vfs.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(s.Ctx)
	if err := fd.LockBSD(s.Ctx, 0, lock.WriteLock, false); err != nil {
		t.Fatal(err)
	}
	b, err := s.VFS.OpenAt(other, s.Creds, s.PathOpAtRoot(limit), &vfs.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer b.DecRef(other)
	if err := b.LockBSD(other, 0, lock.WriteLock, false); err != nil {
		t.Fatalf("lock in independent IPC namespace: %v", err)
	}
	if fd.Dentry().IsDead() {
		t.Error("lookup in another IPC namespace invalidated the bind source")
	}
	a, err := s.VFS.OpenAt(s.Ctx, s.Creds, s.PathOpAtRoot(limit), &vfs.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer a.DecRef(s.Ctx)
	if err := a.LockBSD(s.Ctx, 0, lock.WriteLock, false); err != linuxerr.ErrWouldBlock {
		t.Errorf("lock through original path: got %v, want EWOULDBLOCK", err)
	}
}

func TestShmLimitBindMountKeepsNamespace(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	k := kernel.KernelFromContext(s.Ctx)
	ipcA := kernel.IPCNamespaceFromContext(s.Ctx)
	defer ipcA.DecRef(s.Ctx)
	ipcB := kernel.NewIPCNamespace(s.Creds.UserNamespace)
	ipcB.SetInode(k.GetNamespaceInode(s.Ctx, ipcB).(*nsfs.Inode))
	defer ipcB.DecRef(s.Ctx)
	argsA := kernel.CreateProcessArgs{Credentials: s.Creds, IPCNamespace: ipcA, MountNamespace: s.MntNs, Limits: k.GlobalInit().Limits()}
	argsB := argsA
	argsB.IPCNamespace = ipcB
	ctxA, ctxB := argsA.NewContext(k), argsB.NewContext(k)

	const pinned = "/pinned"
	if err := s.VFS.MknodAt(s.Ctx, s.Creds, s.PathOpAtRoot(pinned), &vfs.MknodOptions{Mode: linux.ModeRegular | 0644}); err != nil {
		t.Fatalf("MknodAt(%s): %v", pinned, err)
	}
	if err := s.VFS.BindAt(ctxA, s.Creds, s.PathOpAtRoot("/proc/sys/kernel/shmall"), s.PathOpAtRoot(pinned), false); err != nil {
		t.Fatalf("BindAt(%s): %v", pinned, err)
	}
	for _, tc := range []struct {
		path  string
		value string
	}{
		{"/proc/sys/kernel/shmall", "1"},
		{pinned, "1000"},
	} {
		fd, err := s.VFS.OpenAt(ctxB, s.Creds, s.PathOpAtRoot(tc.path), &vfs.OpenOptions{Flags: linux.O_WRONLY})
		if err != nil {
			t.Fatalf("OpenAt(%s) in namespace B: %v", tc.path, err)
		}
		src := usermem.BytesIOSequence([]byte(tc.value))
		n, err := fd.Write(ctxB, src, vfs.WriteOptions{})
		fd.DecRef(ctxB)
		if n != src.NumBytes() || err != nil {
			t.Fatalf("Write(%s, %q) in namespace B: got (%d, %v), want (%d, nil)", tc.path, tc.value, n, err, src.NumBytes())
		}
	}
	if got := ipcA.ShmRegistry().IPCInfo().ShmAll; got != 1000 {
		t.Fatalf("namespace A shmall = %d, want 1000", got)
	}
	if got := ipcB.ShmRegistry().IPCInfo().ShmAll; got != 1 {
		t.Fatalf("namespace B shmall = %d, want 1", got)
	}
	if _, err := ipcB.ShmRegistry().FindOrCreate(ctxB, 1, 0, uint64(2*hostarch.PageSize), 0600, true, true, false); !linuxerr.Equals(linuxerr.ENOSPC, err) {
		t.Errorf("allocating 2 pages in namespace B: got %v, want ENOSPC", err)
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
