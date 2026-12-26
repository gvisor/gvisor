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

package cgroup_test

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/specutils"
)

// useMemoryEnv makes the test binary use this number of bytes of memory and
// then exit.
const useMemoryEnv = "TEST_USE_MEMORY_BYTES"

func TestMain(m *testing.M) {
	if value, ok := os.LookupEnv(useMemoryEnv); ok {
		size, err := strconv.Atoi(value)
		if err != nil {
			panic(err)
		}
		mem, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
		if err != nil {
			panic(err)
		}
		for i := 0; i < len(mem); i += os.Getpagesize() {
			mem[i] = 1
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// LINT.IfChange

// dedicatedKernelEnv is "1" if the test runs on a kernel of its own.
const dedicatedKernelEnv = "GVISOR_TEST_DEDICATED_KERNEL"

// LINT.ThenChange(../../tools/bazeldefs/exec.bzl)

// installCgroup creates a cgroup with the given memory limit, or without a
// limit if limit is nil.
func installCgroup(t *testing.T, path string, limit *int64) cgroup.Cgroup {
	t.Helper()
	cg, err := cgroup.NewFromPath(path, false /* useSystemd */)
	if err != nil {
		t.Fatalf("NewFromPath(%q): %v", path, err)
	}
	// Swap is the limit for memory and swap together. With the same value, a
	// process cannot use swap instead of memory.
	if err := cg.Install(&specs.LinuxResources{Memory: &specs.LinuxMemory{Limit: limit, Swap: limit}}); err != nil {
		t.Fatalf("Install(%q): %v", path, err)
	}
	t.Cleanup(func() {
		if err := cg.Uninstall(); err != nil {
			t.Errorf("Uninstall(%q): %v", path, err)
		}
	})
	return cg
}

// sandboxMemTotal returns MemTotal from /proc/meminfo, in bytes, in a sandbox
// that runs in the given cgroup.
func sandboxMemTotal(t *testing.T, cgroupPath string) uint64 {
	t.Helper()
	spec := testutil.NewSpecWithArgs("/bin/cat", "/proc/meminfo")
	spec.Linux = &specs.Linux{CgroupsPath: cgroupPath}
	bundleDir, cleanup, err := testutil.SetupBundleDir(spec)
	if err != nil {
		t.Fatalf("SetupBundleDir: %v", err)
	}
	defer cleanup()
	rootDir, cleanup, err := testutil.SetupRootDir()
	if err != nil {
		t.Fatalf("SetupRootDir: %v", err)
	}
	defer cleanup()

	cmd := exec.CommandContext(t.Context(), specutils.ExePath, "--root="+rootDir, "--network=none", "run", "--bundle="+bundleDir, testutil.RandomContainerID())
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v: %v", cmd, err)
	}
	var kib uint64
	if _, err := fmt.Sscanf(string(out), "MemTotal: %d kB", &kib); err != nil {
		t.Fatalf("cannot parse MemTotal: %v\n%s", err, out)
	}
	return kib << 10
}

// oomKilled returns whether Linux kills a process in cg that uses size bytes
// of memory.
func oomKilled(t *testing.T, cg cgroup.Cgroup, size uint64) bool {
	t.Helper()
	dir, err := cg.CloneIntoCgroup()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := dir.Close(); err != nil {
			t.Errorf("closing the cgroup directory: %v", err)
		}
	}()
	cmd := exec.CommandContext(t.Context(), "/proc/self/exe")
	cmd.Env = append(os.Environ(), fmt.Sprintf("%s=%d", useMemoryEnv, size))
	cmd.SysProcAttr = &unix.SysProcAttr{UseCgroupFD: true, CgroupFD: int(dir.Fd())}
	out, err := cmd.CombinedOutput()
	if err == nil {
		return false
	}
	if exitErr, ok := errors.AsType[*exec.ExitError](err); !ok || exitErr.Sys().(syscall.WaitStatus).Signal() != unix.SIGKILL {
		t.Fatalf("using %d bytes of memory: %v\n%s", size, err, out)
	}
	return true
}

// TestSandboxMemTotal checks that a sandbox reports the memory limit that Linux
// enforces on its cgroup.
func TestSandboxMemTotal(t *testing.T) {
	if value, _ := os.LookupEnv(dedicatedKernelEnv); value != "1" {
		t.Skip("the test changes the cgroups of the host")
	}
	if err := testutil.ConfigureExePath(); err != nil {
		t.Fatal(err)
	}

	// The limits differ by a factor of 2, so that 3/4 of a wrong, higher limit
	// is still more than Linux allows.
	const (
		smaller     = 96 << 20
		grandparent = 2 * smaller
		larger      = 2 * grandparent
	)
	for _, tc := range []struct {
		name  string
		limit *int64
	}{
		{
			name: "unlimited",
		},
		{
			name:  "larger than grandparent",
			limit: new(int64(larger)),
		},
		{
			name:  "smaller than grandparent",
			limit: new(int64(smaller)),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := "/" + testutil.RandomID("memory-limit")
			installCgroup(t, path, new(int64(grandparent)))
			// This also creates the parent, which has no limit.
			path = filepath.Join(path, "parent", "sandbox")
			cg := installCgroup(t, path, tc.limit)

			memTotal := sandboxMemTotal(t, path)
			if size := memTotal / 4 * 3; oomKilled(t, cg, size) {
				t.Errorf("MemTotal is %d, but Linux does not allow %d bytes", memTotal, size)
			}
			// The process needs some memory in addition to this.
			if !oomKilled(t, cg, memTotal) {
				t.Errorf("MemTotal is %d, but Linux allows more", memTotal)
			}
		})
	}
}
