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
	"strconv"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/devices/memdev"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/mm"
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
		"kmsg":           linux.DT_REG,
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

func openLogSysctl(t *testing.T, s *testutil.System, name string) *vfs.FileDescription {
	t.Helper()
	fd, err := s.VFS.OpenAt(s.Ctx, s.Creds, s.PathOpAtRoot("/proc/sys/kernel/"+name), &vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		t.Fatalf("open %s: %v", name, err)
	}
	return fd
}

func TestLogSysctlPermissionsUseEffectiveUID(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	withOverride := auth.NewUserCredentials(1000, 1000, nil, nil, s.Creds.UserNamespace)
	withOverride.EffectiveCaps = auth.CapabilitySetOf(linux.CAP_DAC_OVERRIDE)
	fsRoot := withOverride.Fork()
	fsRoot.FilesystemKUID = auth.RootKUID
	fsRoot.EffectiveCaps = 0
	effectiveRoot := s.Creds.Fork()
	effectiveRoot.FilesystemKUID = 1000
	effectiveRoot.EffectiveCaps = 0
	for _, name := range []string{"printk", "printk_devkmsg", "dmesg_restrict"} {
		t.Run(name, func(t *testing.T) {
			path := s.PathOpAtRoot("/proc/sys/kernel/" + name)
			for _, creds := range []*auth.Credentials{withOverride, fsRoot} {
				fd, err := s.VFS.OpenAt(s.Ctx, creds, path, &vfs.OpenOptions{Flags: linux.O_WRONLY})
				if err == nil {
					fd.DecRef(s.Ctx)
				}
				if !linuxerr.Equals(linuxerr.EACCES, err) {
					t.Errorf("open for write with fsuid %d: got %v, want EACCES", creds.FilesystemKUID, err)
				}
			}
			fd, err := s.VFS.OpenAt(s.Ctx, effectiveRoot, path, &vfs.OpenOptions{Flags: linux.O_WRONLY})
			if err != nil {
				t.Fatalf("open as effective root: %v", err)
			}
			defer fd.DecRef(s.Ctx)
			ctx := auth.ContextWithCredentials(s.Ctx, withOverride)
			if _, err := fd.Write(ctx, usermem.BytesIOSequence([]byte("1\n")), vfs.WriteOptions{}); !linuxerr.Equals(linuxerr.EPERM, err) {
				t.Errorf("write as non-root through root's fd: got %v, want EPERM", err)
			}
		})
	}
}

func TestPrintkDevkmsgRequiresTrailingByte(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	fd := openLogSysctl(t, s, "printk_devkmsg")
	defer fd.DecRef(s.Ctx)
	log := kernel.KernelFromContext(s.Ctx).KernelLog()
	log.SetDevkmsgMode(kernel.DevkmsgOn)
	for _, input := range []string{"off", "ratelimit", "off\n\n"} {
		n, err := fd.Write(s.Ctx, usermem.BytesIOSequence([]byte(input)), vfs.WriteOptions{})
		if n != 0 || !linuxerr.Equals(linuxerr.EINVAL, err) || log.DevkmsgMode() != kernel.DevkmsgOn {
			t.Fatalf("write %q = %d, %v, mode = %v, want EINVAL and on", input, n, err, log.DevkmsgMode())
		}
	}
	n, err := fd.Write(s.Ctx, usermem.BytesIOSequence([]byte("off\n")), vfs.WriteOptions{})
	if n != 4 || err != nil || log.DevkmsgMode() != kernel.DevkmsgOff {
		t.Errorf("terminated write = %d, %v, mode = %v, want 4, nil, off", n, err, log.DevkmsgMode())
	}
}

func TestPrintkDevkmsgStringWrites(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	fd := openLogSysctl(t, s, "printk_devkmsg")
	defer fd.DecRef(s.Ctx)
	log := kernel.KernelFromContext(s.Ctx).KernelLog()
	check := func(want string, mode kernel.DevkmsgMode) {
		t.Helper()
		reader := openLogSysctl(t, s, "printk_devkmsg")
		defer reader.DecRef(s.Ctx)
		got, err := s.ReadToEnd(reader)
		if err != nil || got != want+"\n" || log.DevkmsgMode() != mode {
			t.Fatalf("readback = %q, %v, mode %v, want %q and %v", got, err, log.DevkmsgMode(), want+"\n", mode)
		}
		if pos, err := fd.Seek(s.Ctx, 0, linux.SEEK_CUR); pos != 4 || err != nil {
			t.Fatalf("position = %d, %v, want 4", pos, err)
		}
	}
	if n, err := fd.Write(s.Ctx, usermem.BytesIOSequence([]byte("offX")), vfs.WriteOptions{}); n != 4 || err != nil {
		t.Fatalf("write offX = %d, %v, want 4, nil", n, err)
	}
	check("offX", kernel.DevkmsgOff)
	for _, input := range []string{"", "on\nx", "bogus"} {
		if n, err := fd.PWrite(s.Ctx, usermem.BytesIOSequence([]byte(input)), 0, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("pwrite %q = %d, %v, want EINVAL", input, n, err)
		}
		check("offX", kernel.DevkmsgOff)
	}
	for _, tc := range []struct {
		input  string
		offset int64
		want   string
		mode   kernel.DevkmsgMode
	}{
		{"off\n", 0, "off", kernel.DevkmsgOff},
		{"n\nx", 1, "on", kernel.DevkmsgOn},
		{"Y\x00x", 2, "onY", kernel.DevkmsgOn},
		{"ratelimitX", 0, "ratelimit", kernel.DevkmsgRatelimit},
		{"on\n", 0, "on", kernel.DevkmsgOn},
	} {
		n, err := fd.PWrite(s.Ctx, usermem.BytesIOSequence([]byte(tc.input)), tc.offset, vfs.WriteOptions{})
		if n != int64(len(tc.input)) || err != nil {
			t.Fatalf("pwrite %q at %d = %d, %v", tc.input, tc.offset, n, err)
		}
		check(tc.want, tc.mode)
	}
	if n, err := fd.Write(s.Ctx, usermem.BytesIOSequence([]byte("off")), vfs.WriteOptions{}); n != 3 || err != nil {
		t.Fatalf("write past end = %d, %v, want 3, nil", n, err)
	}
	check("on", kernel.DevkmsgOn)
}

func TestNumericLogSysctlPosition(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	for _, name := range []string{"printk", "dmesg_restrict"} {
		t.Run(name, func(t *testing.T) {
			fd := openLogSysctl(t, s, name)
			defer fd.DecRef(s.Ctx)
			for _, input := range []string{"1\n", "0\n"} {
				n, err := fd.Write(s.Ctx, usermem.BytesIOSequence([]byte(input)), vfs.WriteOptions{})
				if err != nil || n != int64(len(input)) {
					t.Fatalf("write %q = %d, %v", input, n, err)
				}
			}
			if pos, err := fd.Seek(s.Ctx, 0, linux.SEEK_CUR); err != nil || pos != 4 {
				t.Errorf("position after writes = %d, %v, want 4", pos, err)
			}
			if _, err := fd.Seek(s.Ctx, 0, linux.SEEK_SET); err != nil {
				t.Fatal(err)
			}
			var b [1]byte
			buf := usermem.BytesIOSequence(b[:])
			if n, err := fd.Read(s.Ctx, buf, vfs.ReadOptions{}); err != nil || n != 1 || b[0] != '1' {
				t.Fatalf("first read = %d, %v, data: %q, want 1", n, err, b)
			}
			if n, err := fd.Read(s.Ctx, buf, vfs.ReadOptions{}); n != 0 || err != io.EOF {
				t.Errorf("second read = %d, %v, want EOF", n, err)
			}
			if n, err := fd.PRead(s.Ctx, buf, 1, vfs.ReadOptions{}); n != 0 || err != io.EOF {
				t.Errorf("pread at 1 = %d, %v, want EOF", n, err)
			}
		})
	}
}

func TestLogSysctlPositionOverflow(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	unprivileged := auth.ContextWithCredentials(s.Ctx, auth.NewUserCredentials(1000, 1000, nil, nil, s.Creds.UserNamespace))
	for _, name := range []string{"printk", "dmesg_restrict", "printk_devkmsg"} {
		t.Run(name, func(t *testing.T) {
			fd := openLogSysctl(t, s, name)
			defer fd.DecRef(s.Ctx)
			before, err := s.ReadToEnd(fd)
			if err != nil {
				t.Fatal(err)
			}
			if pos, err := fd.Seek(s.Ctx, math.MaxInt64, linux.SEEK_SET); err != nil || pos != math.MaxInt64 {
				t.Fatalf("seek to INT64_MAX = %d, %v", pos, err)
			}
			buf := usermem.BytesIOSequence([]byte("1"))
			if n, err := fd.Read(s.Ctx, buf, vfs.ReadOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Errorf("overflowing read = %d, %v, want EINVAL", n, err)
			}
			if n, err := fd.Write(s.Ctx, buf, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Errorf("overflowing write = %d, %v, want EINVAL", n, err)
			}
			if n, err := fd.Write(unprivileged, buf, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Errorf("unprivileged overflowing write = %d, %v, want EINVAL before EPERM", n, err)
			}
			if pos, err := fd.Seek(s.Ctx, 0, linux.SEEK_CUR); err != nil || pos != math.MaxInt64 {
				t.Fatalf("position after overflow = %d, %v, want INT64_MAX", pos, err)
			}
			if n, err := fd.Read(s.Ctx, buf.TakeFirst(0), vfs.ReadOptions{}); n != 0 || err != nil {
				t.Errorf("zero-length read = %d, %v, want 0, nil", n, err)
			}
			faulting := usermem.IOSequence{
				IO:    &usermem.BytesIO{},
				Addrs: hostarch.AddrRangeSeqOf(hostarch.AddrRange{End: 2}),
			}
			if n, err := fd.PWrite(s.Ctx, faulting, math.MaxInt64-1, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Errorf("overflowing pwrite = %d, %v, want EINVAL before EFAULT", n, err)
			}
			if name != "printk_devkmsg" {
				if n, err := fd.PWrite(s.Ctx, buf, math.MaxInt64-1, vfs.WriteOptions{}); n != 1 || err != nil {
					t.Errorf("write ending at INT64_MAX = %d, %v, want 1, nil", n, err)
				}
			}
			if _, err := fd.Seek(s.Ctx, 0, linux.SEEK_SET); err != nil {
				t.Fatal(err)
			}
			if got, err := s.ReadToEnd(fd); err != nil || got != before {
				t.Errorf("setting after overflow = %q, %v, want %q", got, err, before)
			}
		})
	}
}

func TestPrintkIgnoresFileSizeLimit(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	log := kernel.KernelFromContext(s.Ctx).KernelLog()
	ls := limits.NewLimitSet()
	ctx := context.WithValue(s.Ctx, limits.CtxLimits, ls)
	for _, limit := range []uint64{1, 0} {
		ls.SetUnchecked(limits.FileSize, limits.Limit{Cur: limit, Max: limit})
		fd := openLogSysctl(t, s, "printk")
		log.SetPrintkLevel(0, 7)
		n, err := fd.Write(ctx, usermem.BytesIOSequence([]byte("12\n")), vfs.WriteOptions{})
		pos, seekErr := fd.Seek(ctx, 0, linux.SEEK_CUR)
		fd.DecRef(s.Ctx)
		if n != 3 || err != nil || log.PrintkLevels()[0] != 12 {
			t.Errorf("write with RLIMIT_FSIZE=%d = %d, %v, level %d, want 3, nil, level 12", limit, n, err, log.PrintkLevels()[0])
		}
		if seekErr != nil || pos != 3 {
			t.Errorf("position with RLIMIT_FSIZE=%d = %d, %v, want 3", limit, pos, seekErr)
		}
	}
}

func TestLogSysctlTransferLimit(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	log := kernel.KernelFromContext(s.Ctx).KernelLog()
	before := log.PrintkLevels()
	size := 4 << 20
	switch hostarch.PageShift {
	case 14:
		size = 32 << 20
	case 16:
		size = 512 << 20
	}
	faulting := usermem.IOSequence{
		IO:    &usermem.BytesIO{},
		Addrs: hostarch.AddrRangeSeqOf(hostarch.AddrRange{End: hostarch.Addr(size)}),
	}
	unprivileged := auth.ContextWithCredentials(s.Ctx, auth.NewUserCredentials(1000, 1000, nil, nil, s.Creds.UserNamespace))
	for _, name := range []string{"printk", "dmesg_restrict", "printk_devkmsg"} {
		t.Run(name, func(t *testing.T) {
			fd := openLogSysctl(t, s, name)
			defer fd.DecRef(s.Ctx)
			readOpts := vfs.ReadOptions{Flags: linux.RWF_NOWAIT}
			writeOpts := vfs.WriteOptions{Flags: linux.RWF_NOWAIT}
			if n, err := fd.Read(s.Ctx, faulting, readOpts); n != 0 || !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
				t.Errorf("oversized NOWAIT read = %d, %v, want EOPNOTSUPP before ENOMEM", n, err)
			}
			if n, err := fd.Write(unprivileged, faulting, writeOpts); n != 0 || !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
				t.Errorf("unprivileged NOWAIT write = %d, %v, want EOPNOTSUPP before EPERM", n, err)
			}
			if n, err := fd.Write(unprivileged, faulting, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EPERM, err) {
				t.Errorf("unprivileged oversized write = %d, %v, want EPERM", n, err)
			}
			if n, err := fd.Write(s.Ctx, faulting, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.ENOMEM, err) {
				t.Errorf("oversized write = %d, %v, want ENOMEM", n, err)
			}
			for _, offset := range []int64{0, 100, math.MaxInt64 - int64(size)} {
				if n, err := fd.PRead(s.Ctx, faulting, offset, vfs.ReadOptions{}); n != 0 || !linuxerr.Equals(linuxerr.ENOMEM, err) {
					t.Errorf("oversized pread at %d = %d, %v, want ENOMEM", offset, n, err)
				}
			}
			if n, err := fd.PRead(s.Ctx, faulting, math.MaxInt64, vfs.ReadOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Errorf("oversized pread at INT64_MAX = %d, %v, want EINVAL before ENOMEM", n, err)
			}
			if n, err := fd.Read(s.Ctx, faulting.TakeFirst(size-1), vfs.ReadOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EFAULT, err) {
				t.Errorf("read below limit = %d, %v, want EFAULT", n, err)
			}
			if pos, err := fd.Seek(s.Ctx, 0, linux.SEEK_CUR); err != nil || pos != 0 {
				t.Errorf("position after rejected requests = %d, %v, want 0", pos, err)
			}
			if _, err := fd.Seek(s.Ctx, math.MaxInt64, linux.SEEK_SET); err != nil {
				t.Fatal(err)
			}
			if n, err := fd.Read(s.Ctx, faulting, readOpts); n != 0 || !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Errorf("overflowing NOWAIT read = %d, %v, want EINVAL before EOPNOTSUPP", n, err)
			}
			if n, err := fd.Write(unprivileged, faulting, writeOpts); n != 0 || !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Errorf("overflowing NOWAIT write = %d, %v, want EINVAL before EOPNOTSUPP", n, err)
			}
			if n, err := fd.Read(s.Ctx, faulting, vfs.ReadOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Errorf("oversized read at INT64_MAX = %d, %v, want EINVAL", n, err)
			}
			if n, err := fd.Write(s.Ctx, faulting, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Errorf("oversized write at INT64_MAX = %d, %v, want EINVAL", n, err)
			}
			if pos, err := fd.Seek(s.Ctx, 0, linux.SEEK_CUR); err != nil || pos != math.MaxInt64 {
				t.Errorf("position after rejected requests = %d, %v, want INT64_MAX", pos, err)
			}
		})
	}
	if hostarch.PageShift == 12 {
		fd := openLogSysctl(t, s, "printk")
		defer fd.DecRef(s.Ctx)
		data := bytes.Repeat([]byte{' '}, size)
		copy(data, "5\n")
		n, err := fd.Write(s.Ctx, usermem.BytesIOSequence(data), vfs.WriteOptions{})
		if n != 0 || !linuxerr.Equals(linuxerr.ENOMEM, err) || log.PrintkLevels() != before {
			t.Errorf("oversized printk write = %d, %v, levels = %v, want ENOMEM and %v", n, err, log.PrintkLevels(), before)
		}
	}
}

func TestLogSysctlVectorFlags(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	log := kernel.KernelFromContext(s.Ctx).KernelLog()
	log.SetDevkmsgMode(kernel.DevkmsgOn)
	fd := openLogSysctl(t, s, "printk_devkmsg")
	defer fd.DecRef(s.Ctx)
	src := usermem.BytesIOSequence([]byte("off\n"))
	var buf [4]byte
	dst := usermem.BytesIOSequence(buf[:])
	for _, tc := range []struct {
		flags uint32
		want  error
	}{
		{linux.RWF_NOWAIT, linuxerr.EOPNOTSUPP},
		{linux.RWF_ATOMIC, linuxerr.EOPNOTSUPP},
		{linux.RWF_APPEND | linux.RWF_NOAPPEND, linuxerr.EINVAL},
		{linux.RWF_APPEND | linux.RWF_NOAPPEND | 1<<31, linuxerr.EOPNOTSUPP},
	} {
		if n, err := fd.Read(s.Ctx, dst, vfs.ReadOptions{Flags: tc.flags}); n != 0 || !errors.Is(err, tc.want) {
			t.Errorf("read flags %#x = %d, %v, want 0, %v", tc.flags, n, err, tc.want)
		}
		if n, err := fd.Write(s.Ctx, src, vfs.WriteOptions{Flags: tc.flags}); n != 0 || !errors.Is(err, tc.want) {
			t.Errorf("write flags %#x = %d, %v, want 0, %v", tc.flags, n, err, tc.want)
		}
	}
	if pos, err := fd.Seek(s.Ctx, 0, linux.SEEK_CUR); err != nil || pos != 0 {
		t.Errorf("position after rejected flags = %d, %v, want 0", pos, err)
	}
	if log.DevkmsgMode() != kernel.DevkmsgOn || log.DevkmsgSetting() != "on" {
		t.Errorf("rejected flags changed mode to %v, setting to %q", log.DevkmsgMode(), log.DevkmsgSetting())
	}
	n, err := fd.PRead(s.Ctx, dst, 0, vfs.ReadOptions{Flags: linux.RWF_SYNC | linux.RWF_NOAPPEND})
	if err != nil || n != 3 || string(buf[:n]) != "on\n" {
		t.Errorf("supported pread = %d, %v, data %q, want on", n, err, buf)
	}
	n, err = fd.PWrite(s.Ctx, src, 0, vfs.WriteOptions{Flags: linux.RWF_DSYNC | linux.RWF_APPEND})
	if err != nil || n != 4 || log.DevkmsgMode() != kernel.DevkmsgOff {
		t.Errorf("supported pwrite = %d, %v, mode %v, want off", n, err, log.DevkmsgMode())
	}
}

func TestLogSysctlLargeWrites(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	fd := openLogSysctl(t, s, "printk")
	defer fd.DecRef(s.Ctx)
	log := kernel.KernelFromContext(s.Ctx).KernelLog()
	page := int(hostarch.PageSize)
	data := bytes.Repeat([]byte{' '}, page+1)
	copy(data, "5\n")
	if n, err := fd.PWrite(s.Ctx, usermem.BytesIOSequence(data[:page]), 0, vfs.WriteOptions{}); err != nil || n != int64(page) || log.PrintkLevels()[0] != 5 {
		t.Fatalf("page write = %d, %v, levels = %v, want %d bytes and level 5", n, err, log.PrintkLevels(), page)
	}
	copy(data, "6\n")
	data[page-1] = 'x'
	if n, err := fd.PWrite(s.Ctx, usermem.BytesIOSequence(data), 0, vfs.WriteOptions{}); err != nil || n != int64(len(data)) || log.PrintkLevels()[0] != 6 {
		t.Fatalf("write beyond parse window = %d, %v, levels = %v, want %d bytes and level 6", n, err, log.PrintkLevels(), len(data))
	}
	copy(data, "3\n")
	faulting := usermem.BytesIOSequence(data)
	faulting.IO = &usermem.BytesIO{Bytes: data[:page]}
	n, err := fd.PWrite(s.Ctx, faulting, 0, vfs.WriteOptions{})
	if n != 0 || !linuxerr.Equals(linuxerr.EFAULT, err) || log.PrintkLevels()[0] != 6 {
		t.Errorf("fault beyond parse window = %d, %v, levels = %v, want EFAULT and level 6", n, err, log.PrintkLevels())
	}
}

func TestPrintkIntegerVector(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	fd := openLogSysctl(t, s, "printk")
	defer fd.DecRef(s.Ctx)
	log := kernel.KernelFromContext(s.Ctx).KernelLog()
	for _, tc := range []struct {
		input string
		n     int64
		want  [4]int32
	}{
		{"0x1 010 -0X2\n", 13, [4]int32{1, 8, -2, 7}},
		{"5 bad\n", 0, [4]int32{5, 4, 1, 7}},
		{"2 3 4 5 \t6\n", 9, [4]int32{2, 3, 4, 5}},
		{"1 -2147483648 2147483648", 0, [4]int32{1, math.MinInt32, 1, 7}},
		{"+1\n", 0, [4]int32{7, 4, 1, 7}},
		{"0b1\n", 0, [4]int32{7, 4, 1, 7}},
		{"0o1\n", 0, [4]int32{7, 4, 1, 7}},
		{"1_0\n", 0, [4]int32{7, 4, 1, 7}},
		{"1\r\n", 0, [4]int32{7, 4, 1, 7}},
		{"000000000000000000001", 0, [4]int32{7, 4, 1, 7}},
	} {
		log.SetPrintkLevels([]int32{7, 4, 1, 7})
		n, err := fd.PWrite(s.Ctx, usermem.BytesIOSequence([]byte(tc.input)), 0, vfs.WriteOptions{})
		var wantErr error
		if tc.n == 0 {
			wantErr = linuxerr.EINVAL
		}
		if n != tc.n || !errors.Is(err, wantErr) {
			t.Errorf("write %q = %d, %v, want %d, %v", tc.input, n, err, tc.n, wantErr)
		}
		if got := log.PrintkLevels(); got != tc.want {
			t.Errorf("levels after %q = %v, want %v", tc.input, got, tc.want)
		}
	}
}

func TestDmesgRestrictIntegerVector(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	fd := openLogSysctl(t, s, "dmesg_restrict")
	defer fd.DecRef(s.Ctx)
	log := kernel.KernelFromContext(s.Ctx).KernelLog()
	for _, input := range []string{"+1\n", "2\n", "-1\n"} {
		n, err := fd.PWrite(s.Ctx, usermem.BytesIOSequence([]byte(input)), 0, vfs.WriteOptions{})
		if n != 0 || !linuxerr.Equals(linuxerr.EINVAL, err) || log.DmesgRestrict() {
			t.Errorf("write %q = %d, %v, restricted = %t, want EINVAL and false", input, n, err, log.DmesgRestrict())
		}
	}
	n, err := fd.PWrite(s.Ctx, usermem.BytesIOSequence([]byte("0x1\n0")), 0, vfs.WriteOptions{})
	if n != 4 || err != nil || !log.DmesgRestrict() {
		t.Errorf("write past one field = %d, %v, restricted = %t, want 4, nil, true", n, err, log.DmesgRestrict())
	}
}

func TestProcKmsgWritableOpen(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	path := s.PathOpAtRoot("/proc/kmsg")
	opts := &vfs.OpenOptions{Flags: linux.O_RDWR}
	withoutOverride := s.Creds.Fork()
	withoutOverride.EffectiveCaps &^= auth.CapabilitySetOf(linux.CAP_DAC_OVERRIDE)
	if fd, err := s.VFS.OpenAt(s.Ctx, withoutOverride, path, opts); err == nil {
		fd.DecRef(s.Ctx)
		t.Fatal("opened mode 0400 for write without DAC override")
	} else if !linuxerr.Equals(linuxerr.EACCES, err) {
		t.Fatalf("open without DAC override: got %v, want EACCES", err)
	}
	fd, err := s.VFS.OpenAt(s.Ctx, s.Creds, path, opts)
	if err != nil {
		t.Fatalf("open with DAC override: %v", err)
	}
	defer fd.DecRef(s.Ctx)
	buf := usermem.BytesIOSequence([]byte("message"))
	if n, err := fd.Write(s.Ctx, buf, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EIO, err) {
		t.Errorf("write = %d, %v, want EIO", n, err)
	}
	if n, err := fd.PWrite(s.Ctx, buf, 37, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EIO, err) {
		t.Errorf("pwrite = %d, %v, want EIO", n, err)
	}
}

func TestProcKmsgConsumesSyslog(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	fd, err := s.VFS.OpenAt(s.Ctx, s.Creds, s.PathOpAtRoot("/proc/kmsg"), &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_NONBLOCK})
	if err != nil {
		t.Fatalf("OpenAt(/proc/kmsg): %v", err)
	}
	defer fd.DecRef(s.Ctx)
	k := kernel.KernelFromContext(s.Ctx)
	m, err := mm.NewMemoryManager(k, k.MemoryFile())
	if err != nil {
		t.Fatal(err)
	}
	defer m.DecUsers(s.Ctx)
	null := usermem.IOSequence{IO: m, Addrs: hostarch.AddrRangeSeqOf(hostarch.AddrRange{End: 1})}
	log := k.KernelLog()
	log.Printk(kernel.LogInfo, "proc log marker")
	unread := log.SyslogUnreadSize()
	for _, size := range []int{1, 0} {
		n, err := fd.PRead(s.Ctx, null.TakeFirst(size), 37, vfs.ReadOptions{})
		if n != 0 || !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("pread(NULL, %d, 37) = %d, %v, want EINVAL", size, n, err)
		}
		if got := log.SyslogUnreadSize(); got != unread {
			t.Fatalf("unread after null pread = %d, want %d", got, unread)
		}
	}
	empty := usermem.BytesIOSequence(nil)
	if n, err := fd.Read(s.Ctx, empty, vfs.ReadOptions{}); err != nil || n != 0 {
		t.Fatalf("zero-length read with data = %d, %v, want 0, nil", n, err)
	}
	buf := make([]byte, log.SyslogUnreadSize())
	n, err := fd.Read(s.Ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
	if err != nil || n != int64(len(buf)) || !strings.HasSuffix(string(buf), "proc log marker\n") {
		t.Fatalf("read(/proc/kmsg) = %d, %v, data: %q", n, err, buf)
	}
	if n := log.SyslogUnreadSize(); n != 0 {
		t.Errorf("syslog still has %d bytes after draining /proc/kmsg", n)
	}
	if _, err := fd.Read(s.Ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{}); !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
		t.Errorf("read after draining /proc/kmsg: got %v, want EAGAIN", err)
	}
	if n, err := fd.Read(s.Ctx, empty, vfs.ReadOptions{}); n != 0 || !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
		t.Errorf("nonblocking zero-length read after drain = %d, %v, want EAGAIN", n, err)
	}
	if n, err := fd.Read(s.Ctx, null, vfs.ReadOptions{}); n != 0 || !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
		t.Errorf("nonblocking read(NULL) after drain = %d, %v, want EAGAIN", n, err)
	}
	if err := fd.SetStatusFlags(s.Ctx, s.Creds, 0); err != nil {
		t.Fatal(err)
	}
	if n, err := fd.Read(s.Ctx, null, vfs.ReadOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("blocking read(NULL) after drain = %d, %v, want EINVAL", n, err)
	}
	if n, err := fd.Read(s.Ctx, empty, vfs.ReadOptions{}); n != 0 || err != nil {
		t.Errorf("blocking zero-length read after drain = %d, %v, want 0, nil", n, err)
	}
}

func TestProcKmsgPositionDoesNotControlSyslog(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	fd, err := s.VFS.OpenAt(s.Ctx, s.Creds, s.PathOpAtRoot("/proc/kmsg"), &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_NONBLOCK})
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(s.Ctx)
	log := kernel.KernelFromContext(s.Ctx).KernelLog()
	log.Printk(kernel.LogInfo, "positioned marker")
	buf := make([]byte, log.SyslogUnreadSize())
	if pos, err := fd.Seek(s.Ctx, 0, linux.SEEK_SET); err != nil || pos != 0 {
		t.Fatalf("seek to start = %d, %v", pos, err)
	}
	if pos, err := fd.Seek(s.Ctx, 9, linux.SEEK_CUR); err != nil || pos != 9 {
		t.Fatalf("relative seek = %d, %v", pos, err)
	}
	n, err := fd.PRead(s.Ctx, usermem.BytesIOSequence(buf), 37, vfs.ReadOptions{})
	if err != nil || n != int64(len(buf)) || !bytes.HasSuffix(buf, []byte("positioned marker\n")) {
		t.Fatalf("pread = %d, %v, data: %q", n, err, buf)
	}
	if log.SyslogUnreadSize() != 0 {
		t.Fatal("pread did not consume the shared stream")
	}
	log.Printk(kernel.LogInfo, "ordinary marker")
	n, err = fd.Read(s.Ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
	if err != nil || !bytes.HasSuffix(buf[:n], []byte("ordinary marker\n")) {
		t.Fatalf("read = %d, %v, data: %q", n, err, buf[:n])
	}
	if pos, err := fd.Seek(s.Ctx, 0, linux.SEEK_CUR); err != nil || pos != 9 {
		t.Errorf("position after reads = %d, %v, want 9", pos, err)
	}
	if pos, err := fd.Seek(s.Ctx, 0, linux.SEEK_END); err != nil || pos != 0 {
		t.Errorf("seek to end = %d, %v, want 0", pos, err)
	}
	for _, whence := range []int32{linux.SEEK_DATA, linux.SEEK_HOLE} {
		if _, err := fd.Seek(s.Ctx, 0, whence); !linuxerr.Equals(linuxerr.ENXIO, err) {
			t.Errorf("seek whence %d: got %v, want ENXIO", whence, err)
		}
	}
}

func TestProcKmsgSeekLimit(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	fd, err := s.VFS.OpenAt(s.Ctx, s.Creds, s.PathOpAtRoot("/proc/kmsg"), &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(s.Ctx)
	if pos, err := fd.Seek(s.Ctx, math.MaxInt32, linux.SEEK_SET); err != nil || pos != math.MaxInt32 {
		t.Fatalf("seek to MAX_NON_LFS = %d, %v", pos, err)
	}
	for _, tc := range []struct {
		offset int64
		whence int32
	}{
		{1 << 31, linux.SEEK_SET},
		{1, linux.SEEK_CUR},
		{1 << 31, linux.SEEK_END},
	} {
		if _, err := fd.Seek(s.Ctx, tc.offset, tc.whence); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("seek(%d, %d) = %v, want EINVAL", tc.offset, tc.whence, err)
		}
		if pos, err := fd.Seek(s.Ctx, 0, linux.SEEK_CUR); err != nil || pos != math.MaxInt32 {
			t.Fatalf("position after rejected seek = %d, %v, want MAX_NON_LFS", pos, err)
		}
	}
	sysctl := openLogSysctl(t, s, "printk")
	defer sysctl.DecRef(s.Ctx)
	if pos, err := sysctl.Seek(s.Ctx, 1<<31, linux.SEEK_SET); err != nil || pos != 1<<31 {
		t.Errorf("sysctl seek past MAX_NON_LFS = %d, %v, want 2147483648", pos, err)
	}
}

func openKmsgWriter(t *testing.T, s *testutil.System) *vfs.FileDescription {
	t.Helper()
	if err := memdev.Register(s.VFS); err != nil {
		t.Fatalf("register mem devices: %v", err)
	}
	if err := s.VFS.MknodAt(s.Ctx, s.Creds, s.PathOpAtRoot("/kmsg"), &vfs.MknodOptions{
		Mode: linux.ModeCharacterDevice | 0600, DevMajor: linux.MEM_MAJOR, DevMinor: 11,
	}); err != nil {
		t.Fatalf("mknod kmsg: %v", err)
	}
	writer, err := s.VFS.OpenAt(s.Ctx, s.Creds, s.PathOpAtRoot("/kmsg"), &vfs.OpenOptions{Flags: linux.O_WRONLY})
	if err != nil {
		t.Fatalf("open writer: %v", err)
	}
	return writer
}

func TestWriteOnlyKmsgReadiness(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	fd := openKmsgWriter(t, s)
	defer fd.DecRef(s.Ctx)
	if _, err := fd.Seek(s.Ctx, 0, linux.SEEK_END); err != nil {
		t.Fatal(err)
	}
	if got := fd.Readiness(waiter.EventIn); got != 0 {
		t.Fatalf("readiness at end = %v, want 0", got)
	}
	unterminated := usermem.BytesIOSequence([]byte("poll marker"))
	if n, err := fd.Write(s.Ctx, unterminated, vfs.WriteOptions{}); err != nil || n != unterminated.NumBytes() {
		t.Fatalf("write unterminated = %d, %v", n, err)
	}
	if got := fd.Readiness(waiter.EventIn); got != 0 {
		t.Fatalf("readiness after unterminated write = %v, want 0", got)
	}
	buf := usermem.BytesIOSequence([]byte("\n"))
	if n, err := fd.Write(s.Ctx, buf, vfs.WriteOptions{}); err != nil || n != buf.NumBytes() {
		t.Fatalf("write newline = %d, %v", n, err)
	}
	if got := fd.Readiness(waiter.EventIn); got != waiter.EventIn {
		t.Errorf("readiness after newline = %v, want POLLIN", got)
	}
	if _, err := fd.Read(s.Ctx, buf, vfs.ReadOptions{}); !linuxerr.Equals(linuxerr.EBADF, err) {
		t.Errorf("read on O_WRONLY = %v, want EBADF", err)
	}
}

func TestKmsgReadSurvivesLastDescriptorClose(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	writer := openKmsgWriter(t, s)
	defer writer.DecRef(s.Ctx)
	for _, path := range []string{"/kmsg", "/proc/kmsg"} {
		t.Run(path, func(t *testing.T) {
			fd, err := s.VFS.OpenAt(s.Ctx, s.Creds, s.PathOpAtRoot(path), &vfs.OpenOptions{Flags: linux.O_RDONLY})
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer fd.DecRef(s.Ctx)
			table := kernel.KernelFromContext(s.Ctx).NewFDTable()
			defer table.DecRef(s.Ctx)
			fds, err := table.NewFDs(s.Ctx, 0, []*vfs.FileDescription{fd, fd}, kernel.FDFlags{})
			if err != nil {
				t.Fatalf("install descriptors: %v", err)
			}
			data := make([]byte, 4096)
			buf := usermem.BytesIOSequence(data)
			for {
				n, err := fd.Read(s.Ctx, buf, vfs.ReadOptions{})
				if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
					break
				}
				if err != nil || n == 0 {
					t.Fatalf("draining log: got %d, %v", n, err)
				}
			}
			entry, ch := waiter.NewChannelEntry(waiter.ReadableEvents | waiter.EventHUp)
			if err := fd.EventRegister(&entry); err != nil {
				t.Fatal(err)
			}
			defer fd.EventUnregister(&entry)
			closeFD := func(num int32) {
				t.Helper()
				removed := table.Remove(s.Ctx, num)
				defer removed.DecRef(s.Ctx)
				if err := removed.OnClose(s.Ctx); err != nil {
					t.Fatalf("close(%d): %v", num, err)
				}
			}
			closeFD(fds[0])
			if _, err := fd.Read(s.Ctx, buf, vfs.ReadOptions{}); !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
				t.Fatalf("remaining descriptor read: got %v, want EAGAIN", err)
			}
			select {
			case <-ch:
				t.Fatal("closing a duplicate woke the reader")
			default:
			}
			closeFD(fds[1])
			select {
			case <-ch:
				t.Fatal("last close woke the reader")
			default:
			}
			if _, err := fd.Read(s.Ctx, buf, vfs.ReadOptions{}); !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
				t.Fatalf("retry after last close: got %v, want EAGAIN", err)
			}
			const marker = "message after close\n"
			if n, err := writer.Write(s.Ctx, usermem.BytesIOSequence([]byte(marker)), vfs.WriteOptions{}); err != nil || n != int64(len(marker)) {
				t.Fatalf("write: got %d, %v", n, err)
			}
			select {
			case <-ch:
			default:
				t.Fatal("new record did not wake the reader")
			}
			n, err := fd.Read(s.Ctx, buf, vfs.ReadOptions{})
			if err != nil || !bytes.HasSuffix(data[:n], []byte(marker)) {
				t.Errorf("retry after write: got %q, %v, want suffix %q", data[:n], err, marker)
			}
		})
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
