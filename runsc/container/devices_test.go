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
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

func TestSandboxDeviceRules(t *testing.T) {
	// The cases below build rules from the host /dev/zero (1:5).
	if _, err := os.Stat("/dev/zero"); err != nil {
		t.Fatalf("stat(/dev/zero): %v", err)
	}
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatalf("Mkfifo(%q): %v", fifo, err)
	}
	zeroRule := cgroup.DeviceRule{Type: "c", Major: 1, Minor: 5, Access: "rw"}
	zero := specs.LinuxDevice{Path: "/dev/zero", Type: "c", Major: 1, Minor: 5}
	for _, tc := range []struct {
		name    string
		policy  config.CharacterDevicePolicy
		devices []specs.LinuxDevice
		// wantZero is true if the rules must allow the host /dev/zero.
		wantZero bool
	}{
		{name: "EmulatedOnly", policy: config.CharDevEmulatedOnly, devices: []specs.LinuxDevice{zero}},
		{name: "Passthrough", policy: config.CharDevPassthrough, devices: []specs.LinuxDevice{zero}, wantZero: true},
		// The host path is not a device, so it is skipped.
		{name: "NotADevice", policy: config.CharDevPassthrough, devices: []specs.LinuxDevice{{Path: fifo, Type: "c", Major: 1, Minor: 5}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := testutil.TestConfig(t)
			conf.CharacterDevicePolicy = tc.policy
			spec := &specs.Spec{Linux: &specs.Linux{Devices: tc.devices}}
			rules, err := sandboxDeviceRules(conf, spec, nil)
			if err != nil {
				t.Fatalf("sandboxDeviceRules(): %v", err)
			}
			base, err := sandboxDeviceRules(conf, &specs.Spec{}, nil)
			if err != nil {
				t.Fatalf("sandboxDeviceRules() for an empty spec: %v", err)
			}
			want := base
			if tc.wantZero {
				want = append(slices.Clone(base), zeroRule)
			}
			if !slices.Equal(rules, want) {
				t.Errorf("sandboxDeviceRules() = %+v, want %+v", rules, want)
			}
		})
	}
}

func TestSpecDeviceFilter(t *testing.T) {
	char := func(path string) specs.LinuxDevice {
		return specs.LinuxDevice{Path: path, Type: "c"}
	}
	nvidiactl := char("/dev/nvidiactl")
	for _, tc := range []struct {
		name   string
		policy config.CharacterDevicePolicy
		rdma   bool
		// hooks is true if the spec has a CreateContainer hook.
		hooks bool
		// otherHooks is true if the spec has hooks other than
		// CreateContainer hooks.
		otherHooks bool
		// listed are the other devices in the spec, which may enable a proxy.
		listed []specs.LinuxDevice
		dev    specs.LinuxDevice
		want   bool
	}{
		{name: "EmulatedOnly", dev: char("/dev/kvm")},
		{name: "PreferEmulated", policy: config.CharDevPreferEmulated, dev: char("/dev/kvm"), want: true},
		{name: "Passthrough", policy: config.CharDevPassthrough, dev: char("/dev/kvm"), want: true},
		{name: "PassthroughUnbuffered", policy: config.CharDevPassthrough, dev: specs.LinuxDevice{Path: "/dev/kvm", Type: "u"}, want: true},
		{name: "Block", policy: config.CharDevPassthrough, dev: specs.LinuxDevice{Path: "/dev/sda", Type: "b"}},
		{name: "BlockPreferEmulated", policy: config.CharDevPreferEmulated, dev: specs.LinuxDevice{Path: "/dev/sda", Type: "b"}},
		{name: "CreateContainerHook", hooks: true, dev: specs.LinuxDevice{Path: "/dev/sda", Type: "b"}, want: true},
		// Only CreateContainer hooks run in the gofer.
		{name: "OtherHooks", otherHooks: true, dev: specs.LinuxDevice{Path: "/dev/sda", Type: "b"}},
		{name: "NVProxyGPU", listed: []specs.LinuxDevice{nvidiactl}, dev: char("/dev/nvidia0"), want: true},
		// The gofer does not mount capability and IMEX channel devices for
		// the dev gofer, so nvproxy cannot open them.
		{name: "NVProxyCaps", listed: []specs.LinuxDevice{nvidiactl}, dev: char("/dev/nvidia-caps/nvidia-cap1")},
		{name: "NVProxyIMEX", listed: []specs.LinuxDevice{nvidiactl}, dev: char("/dev/nvidia-caps-imex-channels/channel0")},
		{name: "NVProxyOtherDevice", listed: []specs.LinuxDevice{nvidiactl}, dev: char("/dev/nvidia-modeset")},
		{name: "NVProxyDisabled", dev: char("/dev/nvidia0")},
		{name: "TPUProxyVFIO", dev: char("/dev/vfio/0"), want: true},
		// A DRM accelerator that is not a TPU.
		{name: "TPUProxyOtherAccelerator", dev: char("/dev/accel/accel0")},
		{name: "RDMAProxy", rdma: true, dev: char("/dev/infiniband/uverbs0"), want: true},
		{name: "RDMAProxyDisabled", dev: char("/dev/infiniband/uverbs0")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := testutil.TestConfig(t)
			conf.CharacterDevicePolicy = tc.policy
			conf.RDMAProxy = tc.rdma
			spec := &specs.Spec{Root: &specs.Root{Path: "/"}, Linux: &specs.Linux{Devices: append(slices.Clone(tc.listed), tc.dev)}}
			if tc.hooks {
				spec.Hooks = &specs.Hooks{CreateContainer: []specs.Hook{{Path: "/bin/true"}}}
			}
			if tc.otherHooks {
				hook := []specs.Hook{{Path: "/bin/true"}}
				spec.Hooks = &specs.Hooks{Prestart: hook, CreateRuntime: hook, StartContainer: hook, Poststart: hook, Poststop: hook}
			}
			filter := newSpecDeviceFilter(conf, spec)
			if got := filter.needsHostAccess(&tc.dev); got != tc.want {
				t.Errorf("needsHostAccess(%+v) = %t, want %t", tc.dev, got, tc.want)
			}
		})
	}
}

// fakeHostDevices replaces the devices that the package thinks are needed.
func fakeHostDevices(t *testing.T, capEnabled bool, paths ...string) {
	t.Helper()
	oldCap, oldRule := cpuIdleStateCapEnabled, hostDeviceRule
	t.Cleanup(func() { cpuIdleStateCapEnabled, hostDeviceRule = oldCap, oldRule })
	cpuIdleStateCapEnabled = func(*specs.Spec, *config.Config) bool { return capEnabled }
	hostDeviceRule = func(path, access string) (cgroup.DeviceRule, error) {
		if i := slices.Index(paths, path); i >= 0 {
			return cgroup.DeviceRule{Type: "c", Major: 1000, Minor: int64(i), Access: access}, nil
		}
		return cgroup.DeviceRule{}, os.ErrNotExist
	}
}

func TestSandboxDeviceRulesHostDevices(t *testing.T) {
	paths := []string{"/dev/cpu_dma_latency", "/dev/kvm", "/dev/nvidia0", "/dev/nvidia-modeset", "/dev/sda", "/dev/nvidiactl", "/dev/vfio/0", "/dev/vfio/../sda"}
	// A privileged container's spec lists every host device.
	// Listing /dev/nvidiactl requests GPU functionality.
	privileged := &specs.Linux{}
	for _, path := range paths[:5] /* Excludes "/dev/nvidiactl" onwards */ {
		privileged.Devices = append(privileged.Devices, specs.LinuxDevice{Path: path, Type: "c"})
	}
	privilegedGPU := &specs.Linux{Devices: append(slices.Clone(privileged.Devices), specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "c"})}
	root := &specs.Root{Path: "/"}
	sub := map[string]string{
		specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeContainer,
	}
	passthrough := config.CharDevPassthrough
	for _, tc := range []struct {
		name       string
		capEnabled bool
		conf       *config.Config
		spec       *specs.Spec
		// want maps device paths to their access in the rules.
		want map[string]string
	}{
		{
			name: "default",
			conf: &config.Config{Platform: "systrap"},
			spec: &specs.Spec{},
			want: map[string]string{},
		},
		{
			name:       "cap",
			capEnabled: true,
			conf:       &config.Config{Platform: "systrap"},
			spec:       &specs.Spec{},
			want:       map[string]string{"/dev/cpu_dma_latency": "w"},
		},
		{
			name:       "cap pod sandbox",
			capEnabled: true,
			conf:       &config.Config{Platform: "systrap"},
			spec: &specs.Spec{Annotations: map[string]string{
				specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeSandbox,
			}},
			want: map[string]string{"/dev/cpu_dma_latency": "w"},
		},
		{
			name:       "cap subcontainer",
			capEnabled: true,
			conf:       &config.Config{Platform: "systrap"},
			spec:       &specs.Spec{Annotations: sub},
			want:       map[string]string{},
		},
		{
			name: "privileged",
			conf: &config.Config{Platform: "systrap"},
			spec: &specs.Spec{Linux: privileged},
			want: map[string]string{},
		},
		{
			name:       "privileged cap",
			capEnabled: true,
			conf:       &config.Config{Platform: "systrap"},
			spec:       &specs.Spec{Linux: privileged},
			want:       map[string]string{"/dev/cpu_dma_latency": "w"},
		},
		{
			name: "privileged nvproxy",
			conf: &config.Config{Platform: "systrap", NVProxy: true},
			spec: &specs.Spec{Root: root, Linux: privileged},
			want: map[string]string{},
		},
		{
			name: "privileged gpu",
			conf: &config.Config{Platform: "systrap"},
			spec: &specs.Spec{Root: root, Linux: privilegedGPU},
			want: map[string]string{"/dev/nvidia0": "rw", "/dev/nvidiactl": "rw"},
		},
		{
			name: "no root container gpu",
			conf: &config.Config{Platform: "systrap"},
			spec: &specs.Spec{Linux: privilegedGPU},
			want: map[string]string{},
		},
		{
			name: "tpu",
			conf: &config.Config{Platform: "systrap"},
			spec: &specs.Spec{Root: root, Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: "/dev/vfio/0", Type: "c"},
				{Path: "/dev/vfio/../sda", Type: "c"}, // Unclean
			}}},
			want: map[string]string{"/dev/vfio/0": "rw"},
		},
		{
			name: "privileged passthrough",
			conf: &config.Config{Platform: "systrap", CharacterDevicePolicy: passthrough},
			spec: &specs.Spec{Linux: privileged},
			want: map[string]string{"/dev/cpu_dma_latency": "rw", "/dev/kvm": "rw", "/dev/nvidia0": "rw", "/dev/nvidia-modeset": "rw", "/dev/sda": "rw"},
		},
		{
			name: "passthrough without devices",
			conf: &config.Config{Platform: "systrap", CharacterDevicePolicy: passthrough},
			spec: &specs.Spec{},
			want: map[string]string{},
		},
		{
			name: "privileged prefer emulated",
			conf: &config.Config{Platform: "systrap", CharacterDevicePolicy: config.CharDevPreferEmulated},
			spec: &specs.Spec{Linux: privileged},
			want: map[string]string{"/dev/cpu_dma_latency": "rw", "/dev/kvm": "rw", "/dev/nvidia0": "rw", "/dev/nvidia-modeset": "rw", "/dev/sda": "rw"},
		},
		{
			name: "kvm platform",
			conf: &config.Config{Platform: "kvm"},
			spec: &specs.Spec{},
			want: map[string]string{"/dev/kvm": "rw"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeHostDevices(t, tc.capEnabled, paths...)
			rules, err := sandboxDeviceRules(tc.conf, tc.spec, nil)
			if err != nil {
				t.Fatalf("sandboxDeviceRules(): %v", err)
			}
			got := map[string]string{}
			for _, r := range rules {
				if r.Major == 1000 { // Added by `fakeHostDevices`.
					got[paths[r.Minor]] += r.Access
				}
			}
			if !maps.Equal(got, tc.want) {
				t.Errorf("sandboxDeviceRules() allows %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSandboxDeviceRulesForSpecDevices(t *testing.T) {
	// /dev/zero is on every host, and /dev/nvidiactl is on one that has
	// the driver. The other devices are not, as when only a driver
	// container has them, so their paths are in a directory that is
	// empty. A fifo has no device numbers, so it gets no rule from the
	// spec.
	dir := t.TempDir()
	spec := &specs.Spec{Root: &specs.Root{Path: "/"}, Linux: &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/zero", Type: "c", Major: 1, Minor: 5},
		{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255},
		{Path: filepath.Join(dir, "nvidia-uvm"), Type: "u", Major: 511, Minor: 0},
		{Path: filepath.Join(dir, "uverbs-test"), Type: "c", Major: 231, Minor: 0},
		{Path: filepath.Join(dir, "test-fifo"), Type: "p"},
	}}}
	rule := func(major, minor int64, access string) cgroup.DeviceRule {
		return cgroup.DeviceRule{Type: "c", Major: major, Minor: minor, Access: access}
	}
	for _, tc := range []struct {
		name   string
		policy config.CharacterDevicePolicy
		// wantZero is true if the rules must allow the host /dev/zero.
		wantZero bool
	}{
		{name: "EmulatedOnly", policy: config.CharDevEmulatedOnly},
		{name: "Passthrough", policy: config.CharDevPassthrough, wantZero: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := &config.Config{Platform: "systrap", RDMAProxy: true, CharacterDevicePolicy: tc.policy}
			devices, err := devicesToCreate(spec, conf)
			if err != nil {
				t.Fatalf("devicesToCreate(): %v", err)
			}
			rules, err := sandboxDeviceRules(conf, spec, devices)
			if err != nil {
				t.Fatalf("sandboxDeviceRules(): %v", err)
			}
			// A device that is not created has its host device's rule
			// only if the sandbox may open it on the host, even where
			// the others are created.
			if zero := rule(1, 5, "rw"); slices.Contains(rules, zero) != tc.wantZero {
				t.Errorf("sandboxDeviceRules() = %v, includes %v: %t, want %t", rules, zero, !tc.wantZero, tc.wantZero)
			}
			if shouldCreateDeviceNodes(spec, conf) {
				// The rule of a device that is created comes from the
				// spec's numbers, and includes the access to create it.
				if want := rule(195, 255, "rwm"); !slices.Contains(rules, want) {
					t.Errorf("sandboxDeviceRules() = %v, want it to include %v", rules, want)
				}
			}
			// A host with the driver has /dev/nvidiactl, so there is no
			// major 195 to check for. The devices in the empty directory
			// are not exposed, so they are not on the host, and have no
			// rule.
			for _, major := range []int64{511, 231} {
				for _, r := range rules {
					if r.Major == major {
						t.Errorf("sandboxDeviceRules() = %v, want no rule for the device %d that is not on the host", rules, major)
					}
				}
			}
		})
	}
}

func TestDevicesToCreateWithoutChroot(t *testing.T) {
	// Without a chroot, the gofer does not make the directory that devices
	// are created in, so none are, even for a spec that has them.
	spec := &specs.Spec{Root: &specs.Root{Path: "/"}, Linux: &specs.Linux{Devices: []specs.LinuxDevice{{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255}}}}
	conf := &config.Config{Platform: "systrap", NVProxy: true, TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
	if devs, err := devicesToCreate(spec, conf); err != nil || len(devs) != 0 {
		t.Errorf("devicesToCreate() = %v, %v, want nothing", devs, err)
	}
}

func TestDevicesToCreateWithoutRoot(t *testing.T) {
	// A sandbox with no root container has no root filesystem, and starts
	// no gofer to create devices for. Its rules are those of a spec whose
	// devices are not created.
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255}}}}
	conf := &config.Config{Platform: "systrap", NVProxy: true}
	devs, err := devicesToCreate(spec, conf)
	if err != nil || len(devs) != 0 {
		t.Fatalf("devicesToCreate() = %v, %v, want nothing", devs, err)
	}
	rules, err := sandboxDeviceRules(conf, spec, devs)
	if err != nil {
		t.Fatalf("sandboxDeviceRules(): %v", err)
	}
	for _, r := range rules {
		if r.Major == 195 {
			t.Errorf("sandboxDeviceRules() = %v, want no rule for /dev/nvidiactl", rules)
		}
	}
}

func TestDevicesToCreateRefusesInvalidDevices(t *testing.T) {
	nvidiactl := specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255}
	conf := &config.Config{Platform: "systrap", NVProxy: true}
	root := &specs.Root{Path: "/"}
	if !shouldCreateDeviceNodes(&specs.Spec{Root: root, Linux: &specs.Linux{Devices: []specs.LinuxDevice{nvidiactl}}}, conf) {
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
		spec := &specs.Spec{Root: root, Linux: &specs.Linux{Devices: []specs.LinuxDevice{nvidiactl, dev}}}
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
	// them, it neither refuses them nor makes rules from them. The rules
	// are those of the host's devices, which the passthrough policy lets
	// the sandbox open.
	spec := &specs.Spec{Root: &specs.Root{Path: "/"}, Linux: &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/nvidiactl", Type: "c", Major: 1, Minor: 1},
		{Path: "/dev/zero", Type: "c", Major: 9, Minor: 9},
	}}}
	conf := &config.Config{Platform: "systrap", NVProxy: true, CharacterDevicePolicy: config.CharDevPassthrough}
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

func TestDeviceRuleForSpec(t *testing.T) {
	for _, tc := range []struct {
		name    string
		dev     specs.LinuxDevice
		want    cgroup.DeviceRule
		wantErr bool
	}{
		{name: "character", dev: specs.LinuxDevice{Type: "c", Major: 195, Minor: 255}, want: cgroup.DeviceRule{Type: "c", Major: 195, Minor: 255, Access: "rwm"}},
		{name: "unbuffered", dev: specs.LinuxDevice{Type: "u", Major: 195, Minor: 0}, want: cgroup.DeviceRule{Type: "c", Major: 195, Minor: 0, Access: "rwm"}},
		{name: "block", dev: specs.LinuxDevice{Type: "b", Major: 8, Minor: 0}, wantErr: true},
		{name: "fifo", dev: specs.LinuxDevice{Type: "p"}, wantErr: true},
		{name: "no type", dev: specs.LinuxDevice{Major: 195, Minor: 0}, wantErr: true},
		// A negative number would be a rule for every device.
		{name: "negative major", dev: specs.LinuxDevice{Type: "c", Major: -1, Minor: 0}, wantErr: true},
		{name: "negative minor", dev: specs.LinuxDevice{Type: "c", Major: 195, Minor: -1}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := deviceRuleForSpec(tc.dev, "rwm")
			if (err != nil) != tc.wantErr || (err == nil && got != tc.want) {
				t.Errorf("deviceRuleForSpec(%+v) = %+v, %v, want %+v, error: %t", tc.dev, got, err, tc.want, tc.wantErr)
			}
		})
	}
}

func TestInInitialUserNS(t *testing.T) {
	// Only the initial user namespace, and a child that root sets up to
	// look like it, map all IDs to themselves. The tests don't run in
	// such a child.
	m, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		t.Fatal(err)
	}
	want := slices.Equal(strings.Fields(string(m)), []string{"0", "0", "4294967295"})
	if got, err := inInitialUserNS(); err != nil || got != want {
		t.Errorf("inInitialUserNS() = %t, %v, want %t with the uid_map %q", got, err, want, m)
	}
}
