// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cgroup

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"golang.org/x/sys/unix"
)

func TestDeviceFilter(t *testing.T) {
	got, err := deviceFilter([]DeviceRule{
		{Type: "c", Major: 1, Minor: 3, Access: "rw"},
		{Type: "b", Major: 8, Minor: DeviceAny, Access: "rwm"},
	})
	if err != nil {
		t.Fatalf("deviceFilter(): %v", err)
	}
	jump := func(i insn, off int16) insn {
		i.Off = off
		return i
	}
	want := []insn{
		ldxw(r2, r1, 0),
		alu32(unix.BPF_AND, r2, 0xffff),
		ldxw(r3, r1, 0),
		alu32(unix.BPF_RSH, r3, 16),
		ldxw(r4, r1, 4),
		ldxw(r5, r1, 8),
		// c 1:3 rw
		jump(jneImm(r2, unix.BPF_DEVCG_DEV_CHAR), 7),
		mov32(r1, r3),
		alu32(unix.BPF_AND, r1, unix.BPF_DEVCG_ACC_READ|unix.BPF_DEVCG_ACC_WRITE),
		jump(jneReg(r1, r3), 4),
		jump(jneImm(r4, 1), 3),
		jump(jneImm(r5, 3), 2),
		alu32(unix.BPF_MOV, r0, 1),
		exit,
		// b 8:* rwm
		jump(jneImm(r2, unix.BPF_DEVCG_DEV_BLOCK), 3),
		jump(jneImm(r4, 8), 2),
		alu32(unix.BPF_MOV, r0, 1),
		exit,
		// Deny everything else.
		alu32(unix.BPF_MOV, r0, 0),
		exit,
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("deviceFilter() diff (-want +got):\n%s", diff)
	}
}

// useTestCgroupRoot points the package at an empty cgroup root for the test.
func useTestCgroupRoot(t *testing.T) string {
	t.Helper()
	oldRoot := cgroupRoot()
	root := t.TempDir()
	cgroupRootInternal.path = root
	t.Cleanup(func() { cgroupRootInternal.path = oldRoot })
	return root
}

// useTestMountinfo overrides devicesControllerMounted to parse content.
func useTestMountinfo(t *testing.T, content string) {
	t.Helper()
	old := devicesControllerMounted
	devicesControllerMounted = func() (bool, error) {
		return hasDevicesControllerMount(strings.NewReader(content))
	}
	t.Cleanup(func() { devicesControllerMounted = old })
}

func TestAllowDevicesV1ControllerNotMounted(t *testing.T) {
	root := useTestCgroupRoot(t)
	useTestMountinfo(t, strings.Join([]string{
		"34424 34423 0:42 / " + root + "/cpu rw master:1 - cgroup cgroup rw,cpu,cpuacct",
		"34428 34423 0:39 / " + root + "/memory rw master:2 - cgroup cgroup rw,memory,hugetlb",
		"34430 34423 0:45 / " + root + "/named rw master:3 - cgroup cgroup rw,name=devices",
		"34461 34459 0:23 / /sys/fs/cgroup rw,nosuid,nodev,noexec master:4 - cgroup2 cgroup2 rw,nsdelegate",
	}, "\n"))
	// Mount only the memory controller, as on a host that hides the devices
	// hierarchy.
	if err := os.MkdirAll(filepath.Join(root, "memory", "test-cgroup"), 0755); err != nil {
		t.Fatalf("os.MkdirAll(): %v", err)
	}
	c := &cgroupV1{Name: "test-cgroup", Own: make(map[string]bool)}
	rules := []DeviceRule{{Type: "c", Major: 1, Minor: 3, Access: "rw"}}
	if err := c.AllowDevices(rules); !errors.Is(err, ErrDevicesNotMounted) {
		t.Errorf("AllowDevices() without a devices controller got err = %v, want ErrDevicesNotMounted", err)
	}
	if _, err := os.Stat(filepath.Join(root, "devices")); !os.IsNotExist(err) {
		t.Errorf("os.Stat(devices) got err = %v, want ErrNotExist", err)
	}
}

func TestAllowDevicesV1ControllerComounted(t *testing.T) {
	root := useTestCgroupRoot(t)
	useTestMountinfo(t, "34428 34423 0:39 / "+root+"/memory rw master:2 - cgroup cgroup rw,memory,devices\n")
	if err := os.MkdirAll(filepath.Join(root, "memory", "test-cgroup"), 0755); err != nil {
		t.Fatalf("os.MkdirAll(): %v", err)
	}
	c := &cgroupV1{Name: "test-cgroup", Own: make(map[string]bool)}
	rules := []DeviceRule{{Type: "c", Major: 1, Minor: 3, Access: "rw"}}
	if err := c.AllowDevices(rules); !errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrDevicesNotMounted) {
		t.Errorf("AllowDevices() with co-mounted devices controller got err = %v, want ErrNotExist and not ErrDevicesNotMounted", err)
	}
}

func TestAllowDevicesV1MountinfoError(t *testing.T) {
	useTestCgroupRoot(t)
	old := devicesControllerMounted
	wantErr := errors.New("mountinfo unreadable")
	devicesControllerMounted = func() (bool, error) {
		return false, wantErr
	}
	t.Cleanup(func() { devicesControllerMounted = old })
	c := &cgroupV1{Name: "test-cgroup", Own: make(map[string]bool)}
	rules := []DeviceRule{{Type: "c", Major: 1, Minor: 3, Access: "rw"}}
	if err := c.AllowDevices(rules); !errors.Is(err, wantErr) || errors.Is(err, ErrDevicesNotMounted) {
		t.Errorf("AllowDevices() with mountinfo error got err = %v, want %v and not ErrDevicesNotMounted", err, wantErr)
	}
}

func TestAllowDevicesV1CgroupMissing(t *testing.T) {
	root := useTestCgroupRoot(t)
	// The controller is mounted, but the sandbox has no cgroup in it.
	if err := os.Mkdir(filepath.Join(root, "devices"), 0755); err != nil {
		t.Fatalf("os.Mkdir(): %v", err)
	}
	c := &cgroupV1{Name: "test-cgroup", Own: make(map[string]bool)}
	rules := []DeviceRule{{Type: "c", Major: 1, Minor: 3, Access: "rw"}}
	if err := c.AllowDevices(rules); !errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrDevicesNotMounted) {
		t.Errorf("AllowDevices() without a devices cgroup got err = %v, want ErrNotExist and not ErrDevicesNotMounted", err)
	}
}

func TestDeviceFilterInvalid(t *testing.T) {
	for _, r := range []DeviceRule{
		{Type: "a", Major: 1, Minor: 3, Access: "rw"},
		{Type: "c", Major: 1, Minor: 3, Access: "rx"},
		{Type: "c", Major: 1, Minor: 3, Access: ""},
		{Type: "c", Major: 1 << 40, Minor: 3, Access: "rw"},
	} {
		if _, err := deviceFilter([]DeviceRule{r}); err == nil {
			t.Errorf("deviceFilter(%q) succeeded, want error", r)
		}
	}
}
