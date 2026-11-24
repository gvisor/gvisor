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

package container

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/config"
)

func TestSandboxDeviceRulesForSpecDevices(t *testing.T) {
	// /dev/zero is on every host, and /dev/nvidiactl is on one that has
	// the driver. The other devices are not, as when only a driver
	// container has them, so their paths are in a directory that is
	// empty. A fifo has no device numbers, so it gets no rule from the
	// spec.
	dir := t.TempDir()
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/zero", Type: "c", Major: 1, Minor: 5},
		{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255},
		{Path: filepath.Join(dir, "nvidia-uvm"), Type: "u", Major: 511, Minor: 0},
		{Path: filepath.Join(dir, "uverbs-test"), Type: "c", Major: 231, Minor: 0},
		{Path: filepath.Join(dir, "test-fifo"), Type: "p"},
	}}}
	conf := &config.Config{Platform: "systrap", RDMAProxy: true}
	devices, err := devicesToCreate(spec, conf)
	if err != nil {
		t.Fatalf("devicesToCreate(): %v", err)
	}
	rules, err := sandboxDeviceRules(conf, spec, devices)
	if err != nil {
		t.Fatalf("sandboxDeviceRules(): %v", err)
	}
	rule := func(major, minor int64, access string) cgroup.DeviceRule {
		return cgroup.DeviceRule{Type: "c", Major: major, Minor: minor, Access: access}
	}
	// The rule of a device that is not created is its host device's, even
	// where the others are created.
	if want := rule(1, 5, "rw"); !slices.Contains(rules, want) {
		t.Errorf("sandboxDeviceRules() = %v, want it to include %v", rules, want)
	}
	if shouldCreateDeviceNodes(spec, conf) {
		// The rule of a device that is created comes from the spec's
		// numbers, and includes the access to create it.
		if want := rule(195, 255, "rwm"); !slices.Contains(rules, want) {
			t.Errorf("sandboxDeviceRules() = %v, want it to include %v", rules, want)
		}
	}
	// A host with the driver has /dev/nvidiactl, so there is no major 195
	// to check for. The devices in the empty directory are not exposed, so
	// they are not on the host, and have no rule.
	for _, major := range []int64{511, 231} {
		for _, r := range rules {
			if r.Major == major {
				t.Errorf("sandboxDeviceRules() = %v, want no rule for the device %d that is not on the host", rules, major)
			}
		}
	}
}

func TestDevicesToCreateWithoutChroot(t *testing.T) {
	// Without a chroot, the gofer does not make the directory that devices
	// are created in, so none are, even for a spec that has them.
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255}}}}
	conf := &config.Config{Platform: "systrap", NVProxy: true, TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
	if devs, err := devicesToCreate(spec, conf); err != nil || len(devs) != 0 {
		t.Errorf("devicesToCreate() = %v, %v, want nothing", devs, err)
	}
}

func TestDevicesToCreateRefusesInvalidDevices(t *testing.T) {
	nvidiactl := specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255}
	conf := &config.Config{Platform: "systrap", NVProxy: true}
	if !shouldCreateDeviceNodes(&specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{nvidiactl}}}, conf) {
		t.Skip("device nodes are not created in this environment")
	}
	// The major number 1 is that of no Nvidia driver, so the spec is refused
	// before the gofer is started, and before any rule gets into the cgroup
	// that the sandbox shares.
	for _, dev := range []specs.LinuxDevice{
		{Path: "/dev/nvidia-uvm", Type: "c", Major: 1, Minor: 0},
		{Path: "/dev/nvidia0", Type: "x", Major: 195, Minor: 0},
		{Path: "/dev/nvidia1", Major: 195, Minor: 1},
		{Path: "/dev/nvidia2", Type: "c", Major: -1, Minor: 2},
	} {
		spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{nvidiactl, dev}}}
		devs, err := devicesToCreate(spec, conf)
		if err == nil || !strings.Contains(err.Error(), dev.Path) {
			t.Errorf("devicesToCreate() with the device %+v = %v, %v, want an error about it", dev, devs, err)
		}
	}
}

const (
	inUserNSEnv = "RUNSC_TEST_IN_USERNS"
	// inUserNSAllIDs is the value of inUserNSEnv in a user namespace that
	// maps all IDs to themselves.
	inUserNSAllIDs = "all-ids"
)

func TestSandboxDeviceRulesInUserNS(t *testing.T) {
	if os.Getenv(inUserNSEnv) != "" {
		testSandboxDeviceRulesInUserNS(t)
		return
	}
	// The size of an ID map that has all IDs.
	const allIDs = 4294967295
	for _, tc := range []struct {
		name string
		// allIDs is whether the namespace maps all IDs to themselves, as
		// the initial user namespace does. Only root can set that up.
		allIDs bool
		uids   []syscall.SysProcIDMap
		gids   []syscall.SysProcIDMap
	}{
		{
			name: "root mapped to this user, as a rootless runsc has",
			uids: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			gids: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		},
		{
			name:   "all IDs mapped to themselves",
			allIDs: true,
			uids:   []syscall.SysProcIDMap{{ContainerID: 0, HostID: 0, Size: allIDs}},
			gids:   []syscall.SysProcIDMap{{ContainerID: 0, HostID: 0, Size: allIDs}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.allIDs && os.Getuid() != 0 {
				t.Skip("only root can map all IDs")
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestSandboxDeviceRulesInUserNS$")
			env := "1"
			if tc.allIDs {
				env = inUserNSAllIDs
			}
			cmd.Env = append(os.Environ(), inUserNSEnv+"="+env)
			cmd.SysProcAttr = &syscall.SysProcAttr{
				Cloneflags:  syscall.CLONE_NEWUSER,
				UidMappings: tc.uids,
				GidMappings: tc.gids,
			}
			if out, err := cmd.CombinedOutput(); err != nil {
				// The test binary may be in a directory that only
				// an ID without a mapping can search.
				if strings.Contains(err.Error(), "operation not permitted") || strings.Contains(err.Error(), "permission denied") {
					t.Skipf("can't run the test in a user namespace here: %v", err)
				}
				t.Fatalf("test in a user namespace failed: %v\n%s", err, out)
			}
		})
	}
}

func testSandboxDeviceRulesInUserNS(t *testing.T) {
	// The numbers in the spec, as a CDI spec generated for another driver
	// has them, are not those of the host's devices. As runsc can't create
	// them, it neither refuses them nor makes rules from them. The
	// rules are those of the devices that it mounts, as they always were.
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/nvidiactl", Type: "c", Major: 1, Minor: 1},
		{Path: "/dev/zero", Type: "c", Major: 9, Minor: 9},
	}}}
	conf := &config.Config{Platform: "systrap", NVProxy: true}
	if os.Getenv(inUserNSEnv) == inUserNSAllIDs {
		// The ID maps are those of the initial user namespace, so they
		// do not tell this namespace from it.
		for _, name := range []string{"uid_map", "gid_map"} {
			m, err := os.ReadFile("/proc/self/" + name)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := strings.Fields(string(m)), []string{"0", "0", "4294967295"}; !slices.Equal(got, want) {
				t.Fatalf("%s = %q, want all IDs mapped to themselves", name, m)
			}
		}
	}
	if initial, err := inInitialUserNS(); err != nil || initial {
		t.Fatalf("inInitialUserNS() = %t, %v in a user namespace", initial, err)
	}
	if shouldCreateDeviceNodes(spec, conf) {
		t.Fatalf("shouldCreateDeviceNodes() = true in a user namespace")
	}
	rules, err := sandboxDeviceRules(conf, spec, nil)
	if err != nil {
		t.Fatalf("sandboxDeviceRules() failed: %v", err)
	}
	if want := (cgroup.DeviceRule{Type: "c", Major: 1, Minor: 5, Access: "rw"}); !slices.Contains(rules, want) {
		t.Errorf("sandboxDeviceRules() = %v, want it to include %v", rules, want)
	}
	for _, r := range rules {
		if (r.Major == 9 && r.Minor == 9) || (r.Major == 1 && r.Minor == 1) {
			t.Errorf("sandboxDeviceRules() = %v, want no rule made from the spec's numbers", rules)
		}
	}
}
