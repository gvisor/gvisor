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

package fsutil

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/seccomp"
)

func TestSeccompDisabled(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status string
		want   bool
	}{
		{name: "disabled", status: "Name:\ttest\nSeccomp:\t0\n", want: true},
		{name: "strict", status: "Seccomp:\t1\n"},
		{name: "filter", status: "Seccomp:\t2\n"},
		{name: "missing", status: "Seccomp_filters:\t0\n"},
		{name: "malformed", status: "Seccomp:\t00\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := seccompDisabled([]byte(tc.status)); got != tc.want {
				t.Errorf("seccompDisabled(%q) = %t, want %t", tc.status, got, tc.want)
			}
		})
	}
}

func TestProcXattrProbeWithInheritedSeccomp(t *testing.T) {
	const childEnv = "GVISOR_TEST_PROC_XATTR_PROBE_CHILD"
	procFD, err := unix.Open("/proc/self/fd", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(procFD) }()
	if os.Getenv(childEnv) == "1" {
		program := seccomp.Program{
			RuleSets: []seccomp.RuleSet{{
				Rules: seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
					unix.SYS_GETXATTRAT: seccomp.MatchAll{},
				}),
				Action: seccomp.KillProcess,
			}},
			Options: seccomp.ProgramOptions{DefaultAction: seccomp.Allow},
		}
		instructions, _, err := program.Build()
		if err != nil {
			t.Fatal(err)
		}
		if err := seccomp.SetFilter(instructions); err != nil {
			t.Fatal(err)
		}
		if SupportsProcXattrs(procFD) {
			t.Error("SupportsProcXattrs enabled the feature under an inherited filter")
		}
		return
	}
	if !SupportsProcXattrs(procFD) {
		t.Skip("requires xattrat support without an inherited filter")
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestProcXattrProbeWithInheritedSeccomp$")
	cmd.Env = append(os.Environ(), childEnv+"=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("probe did not fall back under the inherited filter: %v\n%s", err, out)
	}
}

func TestOpenControlFDReclassifiesAutomountSymlink(t *testing.T) {
	for _, tc := range []struct {
		name             string
		canFstatfs       bool
		requireDirectory bool
		makeSymlink      bool
	}{
		{name: "generic", canFstatfs: true, makeSymlink: true},
		{name: "generic_without_fstatfs", makeSymlink: true},
		{name: "directory_required", canFstatfs: true, requireDirectory: true, makeSymlink: true},
		{name: "directory_required_without_fstatfs", requireDirectory: true, makeSymlink: true},
		{name: "special_file", canFstatfs: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "child")
			if err := os.Mkdir(path, 0755); err != nil {
				t.Fatal(err)
			}
			hint := ControlFDHint{
				UsePath:          true,
				RequireDirectory: tc.requireDirectory,
				HasParent:        true,
				ParentIsAutofs:   true,
				CanFstatfs:       tc.canFstatfs,
			}
			var stat unix.Statx_t
			fd, isAutofs, err := OpenControlFD(-1, hint, func(flags int) (int, error) {
				if flags&unix.O_DIRECTORY != 0 {
					// Simulate the daemon replacing the directory on the triggering lookup.
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
					if tc.makeSymlink {
						if err := os.Symlink("target", path); err != nil {
							t.Fatal(err)
						}
					} else if err := unix.Mkfifo(path, 0600); err != nil {
						t.Fatal(err)
					}
				}
				return unix.Open(path, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			}, &stat)
			if fd >= 0 {
				defer func() { _ = unix.Close(fd) }()
			}
			if tc.requireDirectory || !tc.makeSymlink {
				if !errors.Is(err, unix.ENOTDIR) {
					t.Errorf("OpenControlFD: got %v, want ENOTDIR", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := stat.Mode & unix.S_IFMT; got != unix.S_IFLNK || isAutofs {
				t.Errorf("OpenControlFD: mode=%#o autofs=%t, want a symlink", got, isAutofs)
			}
		})
	}
}
