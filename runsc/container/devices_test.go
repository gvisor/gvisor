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
	// The RDMA proxy makes the gofer expose devices, and none of these is
	// an RDMA device.
	conf := &config.Config{Platform: "systrap", RDMAProxy: true}
	rules, err := sandboxDeviceRules(conf, spec)
	if err != nil {
		t.Fatalf("sandboxDeviceRules(): %v", err)
	}
	rule := func(major, minor int64, access string) cgroup.DeviceRule {
		return cgroup.DeviceRule{Type: "c", Major: major, Minor: minor, Access: access}
	}
	if shouldCreateDeviceNodes(spec, conf) {
		// The rules come from the spec's numbers, and include the access
		// to create.
		for _, want := range []cgroup.DeviceRule{rule(1, 5, "rwm"), rule(195, 255, "rwm"), rule(511, 0, "rwm"), rule(231, 0, "rwm")} {
			if !slices.Contains(rules, want) {
				t.Errorf("sandboxDeviceRules() = %v, want it to include %v", rules, want)
			}
		}
		return
	}
	// The rules come from the host's devices at the paths, and skip the ones
	// that are not there.
	if want := rule(1, 5, "rw"); !slices.Contains(rules, want) {
		t.Errorf("sandboxDeviceRules() = %v, want it to include %v", rules, want)
	}
	// A host with the driver has /dev/nvidiactl, so there is no major 195.
	for _, major := range []int64{511, 231} {
		for _, r := range rules {
			if r.Major == major {
				t.Errorf("sandboxDeviceRules() = %v, want no rule for the device %d that is not on the host", rules, major)
			}
		}
	}
}

func TestAllowDevicesRefusesInvalidSpecDevices(t *testing.T) {
	// The major number 1 is that of no Nvidia driver, so the spec is refused
	// before the gofer is started, and before any rule gets into the cgroup
	// that the sandbox shares.
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255},
		{Path: "/dev/nvidia-uvm", Type: "c", Major: 1, Minor: 0},
	}}}
	conf := &config.Config{Platform: "systrap", NVProxy: true}
	if !shouldCreateDeviceNodes(spec, conf) {
		t.Skip("device nodes are not created in this environment")
	}
	// Without a cgroup, so that it is the check of the devices that fails.
	if err := allowDevices(conf, nil, spec); err == nil {
		t.Errorf("allowDevices() = nil, want an error")
	}
}

func TestSandboxDeviceRulesUnsupportedDevice(t *testing.T) {
	conf := &config.Config{Platform: "systrap", RDMAProxy: true}
	nvidiactl := specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255}
	if !shouldCreateDeviceNodes(&specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{nvidiactl}}}, conf) {
		t.Skip("the devices' numbers are only taken from the spec when nodes are created")
	}
	for _, dev := range []specs.LinuxDevice{
		{Path: "/dev/test0", Type: "x", Major: 1, Minor: 0},
		{Path: "/dev/test1", Major: 1, Minor: 1},
		{Path: "/dev/test2", Type: "c", Major: -1, Minor: 2},
	} {
		spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{nvidiactl, dev}}}
		rules, err := sandboxDeviceRules(conf, spec)
		if err == nil || !strings.Contains(err.Error(), dev.Path) {
			t.Errorf("sandboxDeviceRules() with the device %+v = %v, %v, want an error about it", dev, rules, err)
		}
	}
}

const inUserNSEnv = "RUNSC_TEST_IN_USERNS"

func TestSandboxDeviceRulesInUserNS(t *testing.T) {
	if os.Getenv(inUserNSEnv) != "" {
		testSandboxDeviceRulesInUserNS(t)
		return
	}
	// Run the test in a user namespace that maps root to this user, as a
	// rootless runsc does.
	cmd := exec.Command(os.Args[0], "-test.run=^TestSandboxDeviceRulesInUserNS$")
	cmd.Env = append(os.Environ(), inUserNSEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		if strings.Contains(err.Error(), "operation not permitted") {
			t.Skipf("can't create a user namespace here: %v", err)
		}
		t.Fatalf("test in a user namespace failed: %v\n%s", err, out)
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
	if shouldCreateDeviceNodes(spec, conf) {
		t.Fatalf("shouldCreateDeviceNodes() = true in a user namespace")
	}
	rules, err := sandboxDeviceRules(conf, spec)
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
