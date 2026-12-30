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

package cgroupfs_test

import (
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/cgroupfs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

func TestUpdateCPUDefaults(t *testing.T) {
	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("testutil.Boot: %v", err)
	}
	ctx := k.SupervisorContext()
	creds := auth.CredentialsFromContext(ctx)
	k.VFS().MustRegisterFilesystemType(cgroupfs.Name, &cgroupfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	cpuDefaults := func(quota int64) map[string]int64 {
		return map[string]int64{"cpu.cfs_quota_us": quota, "cpu.cfs_period_us": 100000}
	}
	mns, err := k.VFS().NewMountNamespace(ctx, creds, "", cgroupfs.Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data:         "cpu",
			InternalData: &cgroupfs.InternalData{DefaultControlValues: cpuDefaults(200000)},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	s := testutil.NewSystem(ctx, t, k.VFS(), mns)
	defer s.Destroy()

	mkdir := func(dir string) {
		t.Helper()
		if err := s.VFS.MkdirAt(s.Ctx, s.Creds, s.PathOpAtRoot(dir), &vfs.MkdirOptions{Mode: 0755}); err != nil {
			t.Fatalf("MkdirAt(%q): %v", dir, err)
		}
	}
	mkdir("inherited")
	mkdir("custom")
	mkdir("period")
	mkdir("same")
	writeFile(t, s, "custom/cpu.cfs_quota_us", "50000")
	writeFile(t, s, "period/cpu.cfs_period_us", "50000")
	// Equal to a later default, so only a record of the write tells them apart.
	writeFile(t, s, "same/cpu.cfs_quota_us", "400000")
	// Children copy their parent's values, explicit ones included.
	mkdir("inherited/child")
	mkdir("custom/child")

	root := mns.Root(ctx)
	defer root.DecRef(ctx)
	for _, quota := range []int64{400000, 800000} {
		cgroupfs.UpdateCPUDefaults(root.Mount().Filesystem(), cpuDefaults(quota))
	}
	mkdir("later")

	for path, want := range map[string]string{
		"cpu.cfs_quota_us":                 "800000",
		"cpu.cfs_period_us":                "100000",
		"inherited/cpu.cfs_quota_us":       "800000",
		"inherited/child/cpu.cfs_quota_us": "800000",
		"custom/cpu.cfs_quota_us":          "50000",
		"custom/child/cpu.cfs_quota_us":    "50000",
		"period/cpu.cfs_quota_us":          "200000",
		"period/cpu.cfs_period_us":         "50000",
		"same/cpu.cfs_quota_us":            "400000",
		"later/cpu.cfs_quota_us":           "800000",
	} {
		if got := readFile(t, s, path); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
}

func writeFile(t *testing.T, s *testutil.System, path, value string) {
	t.Helper()
	fd, err := s.VFS.OpenAt(s.Ctx, s.Creds, s.PathOpAtRoot(path), &vfs.OpenOptions{Flags: linux.O_WRONLY})
	if err != nil {
		t.Fatalf("OpenAt(%q): %v", path, err)
	}
	defer fd.DecRef(s.Ctx)
	if _, err := fd.Write(s.Ctx, usermem.BytesIOSequence([]byte(value)), vfs.WriteOptions{}); err != nil {
		t.Fatalf("Write(%q): %v", path, err)
	}
}

func readFile(t *testing.T, s *testutil.System, path string) string {
	t.Helper()
	fd, err := s.VFS.OpenAt(s.Ctx, s.Creds, s.PathOpAtRoot(path), &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt(%q): %v", path, err)
	}
	defer fd.DecRef(s.Ctx)
	content, err := s.ReadToEnd(fd)
	if err != nil {
		t.Fatalf("ReadToEnd(%q): %v", path, err)
	}
	return strings.TrimSpace(content)
}
