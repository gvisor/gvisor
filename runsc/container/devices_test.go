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
	"path/filepath"
	"slices"
	"strings"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/config"
)

func TestParseDeviceMajors(t *testing.T) {
	const procDevices = `Character devices:
  1 mem
195 nvidia
235 nvidia-caps
510 nvidia-uvm

Block devices:
  8 sd
`
	got, err := parseDeviceMajors(strings.NewReader(procDevices), []string{"nvidia-uvm", "nvidia-caps"})
	if err != nil {
		t.Fatalf("parseDeviceMajors(): %v", err)
	}
	if want := []int64{235, 510}; !slices.Equal(got, want) {
		t.Errorf("parseDeviceMajors() = %v, want %v", got, want)
	}
}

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
			rules, err := sandboxDeviceRules(conf, spec)
			if err != nil {
				t.Fatalf("sandboxDeviceRules(): %v", err)
			}
			base, err := sandboxDeviceRules(conf, &specs.Spec{})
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

// TestRenderNodeCgroupRulesFollowTheSpecNumber checks that with display the
// sandbox cgroup allows the DRM character devices in the spec whose numbers
// can be render nodes by the spec's device numbers, which name the host
// devices whatever their paths in the container, and not the host device at
// the container path. Other DRM devices get the rule of the host device at
// their container path, as devices that nvproxy does not serve do. The host
// has /dev/zero, character device 1 5.
func TestRenderNodeCgroupRulesFollowTheSpecNumber(t *testing.T) {
	renderNode := cgroup.DeviceRule{Type: "c", Major: 226, Minor: 128, Access: "rw"}
	zero := cgroup.DeviceRule{Type: "c", Major: 1, Minor: 5, Access: "rw"}
	for _, c := range []struct {
		name    string
		caps    string
		path    string
		typ     string
		minor   int64
		want    []cgroup.DeviceRule
		notWant []cgroup.DeviceRule
	}{
		{name: "host renderD128 at renderD129 in the container", caps: "all,display", path: "/dev/dri/renderD129", typ: "c", minor: 128, want: []cgroup.DeviceRule{renderNode}},
		{name: "host renderD128 at /dev/zero in the container", caps: "all,display", path: "/dev/zero", typ: "c", minor: 128, want: []cgroup.DeviceRule{renderNode}, notWant: []cgroup.DeviceRule{zero}},
		{name: "unbuffered character device", caps: "all,display", path: "/dev/zero", typ: "u", minor: 128, want: []cgroup.DeviceRule{renderNode}, notWant: []cgroup.DeviceRule{zero}},
		{name: "primary node", caps: "all,display", path: "/dev/zero", typ: "c", minor: 0, want: []cgroup.DeviceRule{zero}, notWant: []cgroup.DeviceRule{{Type: "c", Major: 226, Minor: 0, Access: "rw"}}},
		{name: "minor number beyond the DRM character device", caps: "all,display", path: "/dev/zero", typ: "c", minor: 300, want: []cgroup.DeviceRule{zero}, notWant: []cgroup.DeviceRule{{Type: "c", Major: 226, Minor: 300, Access: "rw"}}},
		{name: "without display", caps: "all", path: "/dev/zero", typ: "c", minor: 128, want: []cgroup.DeviceRule{zero}, notWant: []cgroup.DeviceRule{renderNode}},
	} {
		t.Run(c.name, func(t *testing.T) {
			conf := testutil.TestConfig(t)
			conf.CharacterDevicePolicy = config.CharDevPassthrough
			conf.NVProxy = true
			conf.NVProxyAllowedDriverCapabilities = c.caps
			spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: c.path, Type: c.typ, Major: 226, Minor: c.minor},
			}}}
			rules, err := sandboxDeviceRulesWithRenderNodeCheck(conf, spec, func(major, minor int64) bool { return true })
			if err != nil {
				t.Fatalf("sandboxDeviceRulesWithRenderNodeCheck() failed: %v", err)
			}
			for _, r := range c.want {
				if !slices.Contains(rules, r) {
					t.Errorf("sandboxDeviceRules() = %v, want it to contain %v", rules, r)
				}
			}
			for _, r := range c.notWant {
				if slices.Contains(rules, r) {
					t.Errorf("sandboxDeviceRules() = %v, want it not to contain %v", rules, r)
				}
			}
		})
	}
}

// TestRenderNodeCgroupRulesWithCreateContainerHook checks that a
// CreateContainer hook retains host-path access when a verified render node
// also needs its canonical rule.
func TestRenderNodeCgroupRulesWithCreateContainerHook(t *testing.T) {
	conf := testutil.TestConfig(t)
	conf.CharacterDevicePolicy = config.CharDevEmulatedOnly
	conf.NVProxy = true
	conf.NVProxyAllowedDriverCapabilities = "display"
	spec := &specs.Spec{
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{
			{Path: "/dev/zero", Type: "c", Major: 226, Minor: 128},
		}},
		Hooks: &specs.Hooks{CreateContainer: []specs.Hook{{Path: "/bin/true"}}},
	}
	rules, err := sandboxDeviceRulesWithRenderNodeCheck(conf, spec, func(major, minor int64) bool {
		return major == 226 && minor == 128
	})
	if err != nil {
		t.Fatalf("sandboxDeviceRulesWithRenderNodeCheck() failed: %v", err)
	}
	for _, want := range []cgroup.DeviceRule{
		{Type: "c", Major: 226, Minor: 128, Access: "rw"},
		{Type: "c", Major: 1, Minor: 5, Access: "rw"},
	} {
		if !slices.Contains(rules, want) {
			t.Errorf("sandboxDeviceRulesWithRenderNodeCheck() = %v, want it to contain %v", rules, want)
		}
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
			spec := &specs.Spec{Linux: &specs.Linux{Devices: append(slices.Clone(tc.listed), tc.dev)}}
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

// TestDeviceGoferForRenderNode checks that a container whose spec maps a DRM
// character device with a render node's minor number with display gets a dev
// gofer connection, through which the sentry opens the host render node, even
// without any other GPU request. Other DRM devices get none, since the dev
// gofer serves no node for them.
func TestDeviceGoferForRenderNode(t *testing.T) {
	renderNode := specs.LinuxDevice{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128}
	movedRenderNode := specs.LinuxDevice{Path: "/dev/gpu/render", Type: "c", Major: 226, Minor: 128}
	unbufferedRenderNode := specs.LinuxDevice{Path: "/dev/dri/renderD128", Type: "u", Major: 226, Minor: 128}
	lastRenderNode := specs.LinuxDevice{Path: "/dev/dri/renderD255", Type: "c", Major: 226, Minor: 255}
	primaryNode := specs.LinuxDevice{Path: "/dev/dri/card0", Type: "c", Major: 226, Minor: 0}
	controlNodeMinor := specs.LinuxDevice{Path: "/dev/dri/renderD127", Type: "c", Major: 226, Minor: 127}
	beyondDRM := specs.LinuxDevice{Path: "/dev/dri/renderD300", Type: "c", Major: 226, Minor: 300}
	blockDevice := specs.LinuxDevice{Path: "/dev/dri/renderD128", Type: "b", Major: 226, Minor: 128}
	zero := specs.LinuxDevice{Path: "/dev/zero", Type: "c", Major: 1, Minor: 5}
	for _, c := range []struct {
		name    string
		nvproxy bool
		caps    string
		devs    []specs.LinuxDevice
		want    bool
	}{
		{name: "render node with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{renderNode}, want: true},
		{name: "render node at another path with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{movedRenderNode}, want: true},
		{name: "render node without display", nvproxy: true, caps: "graphics", devs: []specs.LinuxDevice{renderNode}, want: false},
		{name: "render node without nvproxy", nvproxy: false, caps: "graphics,display", devs: []specs.LinuxDevice{renderNode}, want: false},
		{name: "no DRM device with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{zero}, want: false},
		{name: "unbuffered render node with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{unbufferedRenderNode}, want: true},
		{name: "largest render node minor with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{lastRenderNode}, want: true},
		{name: "primary node with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{primaryNode}, want: false},
		{name: "minor below the render nodes with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{controlNodeMinor}, want: false},
		{name: "minor beyond the DRM character device with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{beyondDRM}, want: false},
		{name: "block device with a DRM number with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{blockDevice}, want: false},
	} {
		t.Run(c.name, func(t *testing.T) {
			conf := testutil.TestConfig(t)
			conf.NVProxy = c.nvproxy
			conf.NVProxyAllowedDriverCapabilities = c.caps
			spec := &specs.Spec{Linux: &specs.Linux{Devices: c.devs}}
			if got := shouldCreateDeviceGoferWithRenderNodeCheck(spec, conf, func(major, minor int64) bool { return true }); got != c.want {
				t.Errorf("shouldCreateDeviceGoferWithRenderNodeCheck() = %t, want %t", got, c.want)
			}
		})
	}
}

// TestRenderNodeParentDecisionsRequireNvidiaDriver checks that the sandbox
// cgroup and dev gofer use verified NVIDIA render nodes. Other drivers follow
// the configured character device policy, including the default emulated-only
// policy.
func TestRenderNodeParentDecisionsRequireNvidiaDriver(t *testing.T) {
	renderNode := func(path string, minor int64) specs.LinuxDevice {
		return specs.LinuxDevice{Path: path, Type: "c", Major: 226, Minor: minor}
	}
	renderRule := func(minor int64) cgroup.DeviceRule {
		return cgroup.DeviceRule{Type: "c", Major: 226, Minor: minor, Access: "rw"}
	}
	zeroRule := cgroup.DeviceRule{Type: "c", Major: 1, Minor: 5, Access: "rw"}
	for _, c := range []struct {
		name         string
		policy       config.CharacterDevicePolicy
		caps         string
		devs         []specs.LinuxDevice
		nvidiaMinors []int64
		want         []cgroup.DeviceRule
		wantGofer    bool
	}{
		{
			name:         "mixed drivers with the default policy",
			policy:       config.CharDevEmulatedOnly,
			caps:         "graphics,display",
			devs:         []specs.LinuxDevice{renderNode("/dev/gpu0", 128), renderNode("/dev/gpu1", 129)},
			nvidiaMinors: []int64{128},
			want:         []cgroup.DeviceRule{renderRule(128)},
			wantGofer:    true,
		},
		{
			name:      "Intel with the default policy",
			policy:    config.CharDevEmulatedOnly,
			caps:      "graphics,display",
			devs:      []specs.LinuxDevice{renderNode("/dev/dri/renderD128", 128)},
			wantGofer: false,
		},
		{
			name:         "NVIDIA with the default policy",
			policy:       config.CharDevEmulatedOnly,
			caps:         "graphics,display",
			devs:         []specs.LinuxDevice{renderNode("/dev/gpu0", 128)},
			nvidiaMinors: []int64{128},
			want:         []cgroup.DeviceRule{renderRule(128)},
			wantGofer:    true,
		},
		{
			name:      "Intel follows passthrough policy",
			policy:    config.CharDevPassthrough,
			caps:      "graphics,display",
			devs:      []specs.LinuxDevice{renderNode("/dev/zero", 128)},
			want:      []cgroup.DeviceRule{zeroRule},
			wantGofer: false,
		},
		{
			name:         "mixed drivers without display",
			policy:       config.CharDevEmulatedOnly,
			caps:         "graphics",
			devs:         []specs.LinuxDevice{renderNode("/dev/gpu0", 128), renderNode("/dev/gpu1", 129)},
			nvidiaMinors: []int64{128},
			wantGofer:    false,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			conf := testutil.TestConfig(t)
			conf.CharacterDevicePolicy = c.policy
			conf.NVProxy = true
			conf.NVProxyAllowedDriverCapabilities = c.caps
			spec := &specs.Spec{Linux: &specs.Linux{Devices: c.devs}}
			isNvidia := func(major, minor int64) bool {
				return major == 226 && slices.Contains(c.nvidiaMinors, minor)
			}
			rules, err := sandboxDeviceRulesWithRenderNodeCheck(conf, spec, isNvidia)
			if err != nil {
				t.Fatalf("sandboxDeviceRulesWithRenderNodeCheck() failed: %v", err)
			}
			base, err := sandboxDeviceRulesWithRenderNodeCheck(conf, &specs.Spec{}, isNvidia)
			if err != nil {
				t.Fatalf("sandboxDeviceRulesWithRenderNodeCheck() for an empty spec failed: %v", err)
			}
			want := append(slices.Clone(base), c.want...)
			if !slices.Equal(rules, want) {
				t.Errorf("sandboxDeviceRulesWithRenderNodeCheck() = %v, want %v", rules, want)
			}
			if got := shouldCreateDeviceGoferWithRenderNodeCheck(spec, conf, isNvidia); got != c.wantGofer {
				t.Errorf("shouldCreateDeviceGoferWithRenderNodeCheck() = %t, want %t", got, c.wantGofer)
			}
		})
	}
}
