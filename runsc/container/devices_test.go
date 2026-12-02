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
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/cmd/sandboxsetup"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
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
			spec := &specs.Spec{Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}}, Linux: &specs.Linux{Devices: tc.devices}}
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

// TestAllowDevicesNilCgroupSkipsHostDiscovery checks that nil cgroups bypass
// host discovery for no-render CreateContainer hooks.
func TestAllowDevicesNilCgroupSkipsHostDiscovery(t *testing.T) {
	const helperEnv = "GO_TEST_NIL_CGROUP_NO_RENDER"
	if os.Getenv(helperEnv) == "1" {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
		data := [2]unix.CapUserData{}
		if err := unix.Capset(&header, &data[0]); err != nil {
			t.Fatalf("clearing helper capabilities failed: %v", err)
		}
		conf := testutil.TestConfig(t)
		conf.NVProxy = true
		device := os.Getenv("GO_TEST_NIL_CGROUP_DEVICE")
		spec := &specs.Spec{
			Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
			Hooks:   &specs.Hooks{CreateContainer: []specs.Hook{{Path: "/bin/true"}}},
			Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
				Path: device, Type: "c", Major: 1, Minor: 3,
			}}},
		}
		status, err := os.ReadFile("/proc/thread-self/status")
		if err != nil {
			t.Fatalf("ReadFile(/proc/thread-self/status) failed: %v", err)
		}
		var capEff uint64
		for _, line := range strings.Split(string(status), "\n") {
			if strings.HasPrefix(line, "CapEff:") {
				if _, err := fmt.Sscanf(line, "CapEff: %x", &capEff); err != nil {
					t.Fatalf("parsing CapEff failed: %v", err)
				}
			}
		}
		if capEff&(1<<unix.CAP_DAC_OVERRIDE) != 0 {
			t.Fatal("helper has CAP_DAC_OVERRIDE, want it absent")
		}
		var st unix.Stat_t
		if err := unix.Stat(device, &st); !errors.Is(err, unix.EACCES) {
			t.Fatalf("stat(%q) error = %v, want EACCES", device, err)
		}
		if err := allowDevices(conf, nil, spec); err != nil {
			t.Fatalf("allowDevices() with nil cgroup and inaccessible no-render device failed: %v", err)
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("unprivileged helper requires a root parent")
	}
	parent := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatalf("Mkdir(private) failed: %v", err)
	}
	device := filepath.Join(parent, "nvidiactl")
	if err := os.WriteFile(device, nil, 0600); err != nil {
		t.Fatalf("WriteFile(nvidiactl) failed: %v", err)
	}
	if err := os.Chmod(parent, 0000); err != nil {
		t.Fatalf("Chmod(private) failed: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(parent, 0700); err != nil {
			t.Errorf("restoring private directory permissions failed: %v", err)
		}
	})
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("Executable() failed: %v", err)
	}
	runscPath := exe + ".runfiles/_main/release/runsc"
	helperExe := filepath.Join(os.TempDir(), fmt.Sprintf("nil-cgroup-container-test-%d", os.Getpid()))
	helperRunfiles := filepath.Join(os.TempDir(), fmt.Sprintf("nil-cgroup-runfiles-%d", os.Getpid()))
	mainRunfiles := filepath.Join(helperRunfiles, "_main")
	if err := os.MkdirAll(filepath.Join(mainRunfiles, "release", "gvisor-bin"), 0755); err != nil {
		t.Fatalf("MkdirAll(helper runfiles) failed: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(helperRunfiles); err != nil {
			t.Errorf("removing helper runfiles %q failed: %v", helperRunfiles, err)
		}
	})
	runscExe := filepath.Join(mainRunfiles, "release", "runsc")
	copyExecutable := func(source, destination string) {
		data, err := os.ReadFile(source)
		if err != nil {
			t.Fatalf("ReadFile(%q) failed: %v", source, err)
		}
		if err := os.WriteFile(destination, data, 0755); err != nil {
			t.Fatalf("WriteFile(%q) failed: %v", destination, err)
		}
		t.Cleanup(func() {
			if err := os.Remove(destination); err != nil && !os.IsNotExist(err) {
				t.Errorf("removing helper binary %q failed: %v", destination, err)
			}
		})
	}
	copyExecutable(exe, helperExe)
	copyExecutable(runscPath, runscExe)
	if _, err := os.Stat(runscExe); err != nil {
		t.Fatalf("stat explicit -runsc path %q failed: %v", runscExe, err)
	}
	sidecarDir := filepath.Join(mainRunfiles, "release", "gvisor-bin")
	if sidecarDir == "" {
		t.Fatal("GVISOR_SIDECAR_BINARIES_DIR is empty")
	}
	cmd := exec.Command(helperExe, "-runsc="+runscExe, "-test.run=^TestAllowDevicesNilCgroupSkipsHostDiscovery$", "-test.v")
	cmd.Dir = mainRunfiles
	cmd.Env = append(os.Environ(), helperEnv+"=1", "GO_TEST_NIL_CGROUP_DEVICE="+device, "GVISOR_SIDECAR_BINARIES_DIR="+sidecarDir)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("unprivileged helper failed: %v\n%s", err, output)
	}
	if !strings.Contains(string(output), "--- PASS: TestAllowDevicesNilCgroupSkipsHostDiscovery") {
		t.Fatalf("unprivileged helper did not run the intended test:\n%s", output)
	}
}

// makeTestCharDeviceAt creates a character device and its parent directory.
func makeTestCharDeviceAt(t *testing.T, path string, major, minor uint32) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("MkdirAll(%q) failed: %v", filepath.Dir(path), err)
	}
	if err := unix.Mknod(path, unix.S_IFCHR|0600, int(unix.Mkdev(major, minor))); err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skip("creating device nodes requires host root")
		}
		t.Fatalf("Mknod(%q) failed: %v", path, err)
	}
}

// mountTestDevDirectory binds dir over the host dev directory.
func mountTestDevDirectory(t *testing.T, dir string) {
	t.Helper()
	if err := unix.Mount(dir, "/dev", "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the fake host dev directory: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount("/dev", unix.MNT_DETACH); err != nil {
			t.Errorf("unmounting fake host dev failed: %v", err)
		}
	})
}

// mountTestNvidiaRenderSysfs binds a verified NVIDIA render-node sysfs tree.
func mountTestNvidiaRenderSysfs(t *testing.T) {
	t.Helper()
	sysfs := t.TempDir()
	gpu := filepath.Join(sysfs, "devices", "pci0000:00", "0000:00:1e.0")
	node := filepath.Join(gpu, "drm", "renderD128")
	if err := os.MkdirAll(node, 0755); err != nil {
		t.Fatalf("MkdirAll(%q) failed: %v", node, err)
	}
	if err := os.Symlink("../../../0000:00:1e.0", filepath.Join(node, "device")); err != nil {
		t.Fatalf("Symlink(render device) failed: %v", err)
	}
	if err := os.Symlink("../../../bus/pci/drivers/nvidia", filepath.Join(gpu, "driver")); err != nil {
		t.Fatalf("Symlink(nvidia driver) failed: %v", err)
	}
	devChar := filepath.Join(sysfs, "dev", "char")
	if err := os.MkdirAll(devChar, 0755); err != nil {
		t.Fatalf("MkdirAll(%q) failed: %v", devChar, err)
	}
	if err := os.Symlink("../../devices/pci0000:00/0000:00:1e.0/drm/renderD128", filepath.Join(devChar, "226:128")); err != nil {
		t.Fatalf("Symlink(render device number) failed: %v", err)
	}
	if err := unix.Mount(sysfs, "/sys", "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the fake sysfs directory: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount("/sys", unix.MNT_DETACH); err != nil {
			t.Errorf("unmounting the fake sysfs directory failed: %v", err)
		}
	})
}

// enableTestRenderBacking selects a render node accepted by testRenderNodeCheck.
func enableTestRenderBacking(conf *config.Config, spec *specs.Spec) {
	conf.NVProxy = true
	conf.NVProxyAllowedDriverCapabilities = "display"
	if spec.Process == nil {
		spec.Process = &specs.Process{}
	}
	spec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=all"}
	spec.Linux.Devices = append(spec.Linux.Devices, specs.LinuxDevice{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128})
}

func testRenderNodeCheck(major, minor int64) bool {
	return major == 226 && minor == 128
}

// TestPreparedDeviceHandshakeSkipsFIFO checks that only verified render backing
// synchronizes discovery and that neither path derives a rule from a FIFO.
func TestPreparedDeviceHandshakeSkipsFIFO(t *testing.T) {
	for _, tc := range []struct {
		name         string
		renderBacked bool
	}{
		{name: "no render backing"},
		{name: "verified render backing", renderBacked: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testPreparedDeviceHandshakeSkipsFIFO(t, tc.renderBacked)
		})
	}
}

func testPreparedDeviceHandshakeSkipsFIFO(t *testing.T, renderBacked bool) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	hostDev := t.TempDir()
	makeTestCharDeviceAt(t, filepath.Join(hostDev, "nvidiactl"), 1, 3)
	devices := []specs.LinuxDevice{{Path: "/dev/nvidiactl", Type: "p", Major: 1, Minor: 3}}
	if renderBacked {
		makeTestCharDeviceAt(t, filepath.Join(hostDev, "dri/renderD128"), 226, 128)
		devices = append(devices, specs.LinuxDevice{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128})
	}
	mountTestDevDirectory(t, hostDev)
	if renderBacked {
		mountTestNvidiaRenderSysfs(t)
	}
	spec := &specs.Spec{
		Root:    &specs.Root{Path: root},
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
		Hooks:   &specs.Hooks{CreateContainer: []specs.Hook{{Path: "/bin/true"}}},
		Linux:   &specs.Linux{Devices: devices},
	}
	conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "display", TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
	rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
	devRoot := sandboxsetup.DevGoferRoot{FD: -1}
	devRootPath := ""
	bundleDir := t.TempDir()
	t.Cleanup(func() {
		privateRoots, _ := filepath.Glob(filepath.Join(bundleDir, "dev-gofer-*"))
		for _, path := range privateRoots {
			unmountPreparedDeviceTestLayers(t, path)
		}
		unmountPreparedDeviceTestLayers(t, devRootPath)
		unmountPreparedDeviceTestLayers(t, devRoot.RootPath)
		if devRoot.FD >= 0 {
			if err := unix.Close(devRoot.FD); err != nil {
				t.Errorf("closing dev gofer root FD failed: %v", err)
			}
		}
		unmountPreparedDeviceTestLayers(t, root)
	})
	syncCalled := false
	syncPrepared := func(prepared []sandboxsetup.PreparedDevice) error {
		syncCalled = true
		devRootPath = devRoot.RootPath
		rules, err := preparedDeviceRules(conf, spec, prepared)
		if err != nil {
			return err
		}
		if len(rules) != 0 {
			t.Errorf("preparedDeviceRules() = %v, want no FIFO-derived rules", rules)
		}
		return nil
	}
	if err := sandboxsetup.SetupRootFS(spec, conf, []specutils.GoferMountConf{rootfsConf}, 0, &devRoot, nil, nil, syncPrepared, "test", bundleDir); err != nil {
		t.Fatalf("SetupRootFS() with no-op hook and FIFO failed: %v", err)
	}
	if syncCalled != renderBacked {
		t.Errorf("prepared device synchronization called = %t, want %t", syncCalled, renderBacked)
	}
}

// unmountPreparedDeviceTestLayers detaches every mount layer at path.
func unmountPreparedDeviceTestLayers(t *testing.T, path string) {
	t.Helper()
	for i := 0; i < 8; i++ {
		err := unix.Unmount(path, unix.MNT_DETACH)
		if errors.Is(err, unix.EINVAL) || os.IsNotExist(err) {
			return
		}
		if err != nil {
			t.Errorf("unmounting %q layer %d failed: %v", path, i, err)
			return
		}
	}
	t.Errorf("%q is still mounted after 8 unmounts", path)
}

// TestCreateContainerHookDeviceReplacementProvenance checks ordinary root
// behavior without render backing and exact private access with render backing.
func TestCreateContainerHookDeviceReplacementProvenance(t *testing.T) {
	for _, tc := range []struct {
		name               string
		hook               string
		wantMinor          int64
		renderBacked       bool
		trustedReplacement bool
		renamePeer         bool
	}{
		{
			name: "no render peer-selected alias follows the ordinary root",
			hook: `#!/bin/sh
set -eu
ln -sfn /shared/b/node "$TEST_ROOT/dev/selector"
`,
		},
		{
			name: "render peer-selected alias retains the original device",
			hook: `#!/bin/sh
set -eu
ln -sfn /shared/b/node "$TEST_ROOT/dev/selector"
`,
			wantMinor:    3,
			renderBacked: true,
		},
		{
			name: "no render peer directory rename follows the ordinary root",
			hook: `#!/bin/sh
set -eu
mv "$TEST_ROOT/shared/a" "$TEST_ROOT/shared/saved"
mv "$TEST_ROOT/shared/b" "$TEST_ROOT/shared/a"
`,
			renamePeer: true,
		},
		{
			name: "render peer directory rename retains the original device",
			hook: `#!/bin/sh
set -eu
mv "$TEST_ROOT/shared/a" "$TEST_ROOT/shared/saved"
mv "$TEST_ROOT/shared/b" "$TEST_ROOT/shared/a"
`,
			wantMinor:    3,
			renderBacked: true,
			renamePeer:   true,
		},
		{
			name: "no render replacement changes only the ordinary root",
			hook: `#!/bin/sh
set -eu
umount "$TEST_ROOT/shared/a/node"
mount --bind /dev/zero "$TEST_ROOT/shared/a/node"
`,
			trustedReplacement: true,
		},
		{
			name: "render trusted replacement at the original destination",
			hook: `#!/bin/sh
set -eu
umount "$TEST_ROOT/shared/a/node"
mount --bind /dev/zero "$TEST_ROOT/shared/a/node"
`,
			wantMinor:          5,
			renderBacked:       true,
			trustedReplacement: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if os.Geteuid() != 0 {
				t.Skip("mount test requires root")
			}
			runtime.LockOSThread()
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				runtime.UnlockOSThread()
				t.Skipf("cannot create a mount namespace: %v", err)
			}
			if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
				t.Skipf("cannot make the mount namespace private: %v", err)
			}
			hostDev := t.TempDir()
			makeTestCharDeviceAt(t, filepath.Join(hostDev, "null"), 1, 3)
			makeTestCharDeviceAt(t, filepath.Join(hostDev, "zero"), 1, 5)
			makeTestCharDeviceAt(t, filepath.Join(hostDev, "nvidiactl"), 1, 3)
			if tc.renderBacked {
				makeTestCharDeviceAt(t, filepath.Join(hostDev, "dri/renderD128"), 226, 128)
			}
			mountTestDevDirectory(t, hostDev)
			if tc.renderBacked {
				mountTestNvidiaRenderSysfs(t)
			}
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "shared"), 0755); err != nil {
				t.Fatalf("MkdirAll(shared) failed: %v", err)
			}
			if err := os.MkdirAll(filepath.Join(root, "dev"), 0755); err != nil {
				t.Fatalf("MkdirAll(dev) failed: %v", err)
			}
			a := filepath.Join(root, "shared/a")
			b := filepath.Join(root, "shared/b")
			for _, dir := range []string{a, b} {
				if err := os.MkdirAll(dir, 0755); err != nil {
					t.Fatalf("MkdirAll(%q) failed: %v", dir, err)
				}
			}
			aNode := filepath.Join(a, "node")
			bNode := filepath.Join(b, "node")
			savedNode := filepath.Join(root, "shared/saved/node")
			for _, path := range []string{aNode, bNode} {
				if err := os.WriteFile(path, nil, 0644); err != nil {
					t.Fatalf("WriteFile(%q) failed: %v", path, err)
				}
			}
			t.Cleanup(func() {
				unmountPreparedDeviceTestLayers(t, root)
				unmountPreparedDeviceTestLayers(t, aNode)
				unmountPreparedDeviceTestLayers(t, bNode)
				unmountPreparedDeviceTestLayers(t, savedNode)
				unmountPreparedDeviceTestLayers(t, filepath.Join(root, "dev/dri/renderD128"))
			})
			for _, mount := range []struct {
				source string
				target string
			}{
				{source: "/dev/null", target: aNode},
				{source: "/dev/zero", target: bNode},
			} {
				if err := unix.Mount(mount.source, mount.target, "", unix.MS_BIND, ""); err != nil {
					t.Skipf("cannot bind %q: %v", mount.source, err)
				}
				t.Cleanup(func() { unmountPreparedDeviceTestLayers(t, mount.target) })
				fd, err := unix.Open(mount.target, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				if err != nil {
					t.Fatalf("opening bind mount %q failed: %v", mount.target, err)
				}
				attr := unix.MountAttr{Attr_set: unix.MOUNT_ATTR_NODEV}
				err = unix.MountSetattr(fd, "", unix.AT_EMPTY_PATH, &attr)
				if closeErr := unix.Close(fd); err == nil {
					err = closeErr
				}
				if err != nil {
					t.Fatalf("setting NODEV on %q failed: %v", mount.target, err)
				}
			}
			if err := os.Symlink("selector", filepath.Join(root, "dev/nvidiactl")); err != nil {
				t.Fatalf("Symlink(nvidiactl) failed: %v", err)
			}
			if err := os.Symlink("/shared/a/node", filepath.Join(root, "dev/selector")); err != nil {
				t.Fatalf("Symlink(selector) failed: %v", err)
			}
			hookPath := filepath.Join(t.TempDir(), "device-provenance-hook.sh")
			if err := os.WriteFile(hookPath, []byte(tc.hook), 0755); err != nil {
				t.Fatalf("WriteFile(hook) failed: %v", err)
			}
			timeout := 10
			devices := []specs.LinuxDevice{{Path: "/dev/nvidiactl", Type: "c", Major: 1, Minor: 3}}
			if tc.renderBacked {
				devices = append(devices, specs.LinuxDevice{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128})
			}
			spec := &specs.Spec{
				Root:    &specs.Root{Path: root},
				Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
				Hooks: &specs.Hooks{CreateContainer: []specs.Hook{{
					Path:    hookPath,
					Args:    []string{hookPath},
					Env:     []string{"TEST_ROOT=" + root, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
					Timeout: &timeout,
				}}},
				Linux: &specs.Linux{Devices: devices},
			}
			conf := testutil.TestConfig(t)
			conf.NVProxy = true
			conf.NVProxyAllowedDriverCapabilities = "display"
			conf.TestOnlyAllowRunAsCurrentUserWithoutChroot = true
			initialRules, err := sandboxDeviceRulesWithRenderNodeCheck(conf, spec, func(major, minor int64) bool {
				return tc.renderBacked && major == 226 && minor == 128
			})
			if err != nil {
				t.Fatalf("sandboxDeviceRulesWithRenderNodeCheck() failed: %v", err)
			}
			nullRule := cgroup.DeviceRule{Type: "c", Major: 1, Minor: 3, Access: "rw"}
			if !slices.Contains(initialRules, nullRule) {
				t.Errorf("initial rules = %v, want canonical host rule %v", initialRules, nullRule)
			}
			zeroRule := cgroup.DeviceRule{Type: "c", Major: 1, Minor: 5, Access: "rw"}
			if slices.Contains(initialRules, zeroRule) {
				t.Fatalf("initial rules = %v, want no 1:5 access", initialRules)
			}
			if slices.ContainsFunc(initialRules, func(rule cgroup.DeviceRule) bool {
				return rule.Type == "c" && rule.Major == 1 && rule.Minor == cgroup.DeviceAny
			}) {
				t.Fatalf("initial rules = %v, want no major-1 wildcard", initialRules)
			}
			rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
			devRoot := sandboxsetup.DevGoferRoot{FD: -1}
			bundleDir := t.TempDir()
			t.Cleanup(func() {
				privateRoots, _ := filepath.Glob(filepath.Join(bundleDir, "dev-gofer-*"))
				for _, path := range privateRoots {
					unmountPreparedDeviceTestLayers(t, path)
				}
				unmountPreparedDeviceTestLayers(t, devRoot.RootPath)
				if devRoot.FD >= 0 {
					if err := unix.Close(devRoot.FD); err != nil {
						t.Errorf("closing dev gofer root FD failed: %v", err)
					}
				}
			})
			syncCalled := false
			var reported []sandboxsetup.PreparedDevice
			var rules []cgroup.DeviceRule
			syncPrepared := func(prepared []sandboxsetup.PreparedDevice) error {
				syncCalled = true
				reported = append(reported, prepared...)
				var err error
				rules, err = preparedDeviceRules(conf, spec, reported)
				return err
			}
			if err := sandboxsetup.SetupRootFS(spec, conf, []specutils.GoferMountConf{rootfsConf}, 0, &devRoot, nil, nil, syncPrepared, "test", bundleDir); err != nil {
				t.Fatalf("SetupRootFS() failed: %v", err)
			}
			if syncCalled != tc.renderBacked {
				t.Errorf("prepared device synchronization called = %t, want %t", syncCalled, tc.renderBacked)
			}
			if !tc.renderBacked {
				if len(reported) != 0 || len(rules) != 0 {
					t.Errorf("no-render synchronization reported %+v and rules %v, want none", reported, rules)
				}
				if devRoot.FD != -1 {
					t.Error("no-render hook created private render backing")
				}
			} else {
				if devRoot.FD < 0 {
					t.Error("render hook has no private render backing")
				}
				wantReported := []sandboxsetup.PreparedDevice{{Path: "/dev/nvidiactl", Major: 1, Minor: tc.wantMinor}}
				if !slices.Equal(reported, wantReported) {
					t.Errorf("reported devices = %+v, want %+v", reported, wantReported)
				}
				wantRules := []cgroup.DeviceRule{{Type: "c", Major: 1, Minor: tc.wantMinor, Access: "rw"}}
				if !slices.Equal(rules, wantRules) {
					t.Errorf("preparedDeviceRules() = %v, want %v", rules, wantRules)
				}
			}
			majorWide := slices.ContainsFunc(rules, func(rule cgroup.DeviceRule) bool {
				return rule.Type == "c" && rule.Major == 1 && rule.Minor == cgroup.DeviceAny
			})
			if majorWide {
				t.Errorf("preparedDeviceRules() = %v, want no major-1 wildcard", rules)
			}
			ordinaryPath, err := sandboxsetup.ResolveSymlinks(root, "/dev/nvidiactl")
			if err != nil {
				t.Fatalf("ResolveSymlinks(ordinary hook-selected device) failed: %v", err)
			}
			var ordinaryStat unix.Stat_t
			if err := unix.Stat(ordinaryPath, &ordinaryStat); err != nil {
				t.Fatalf("Stat(ordinary hook-selected device) failed: %v", err)
			}
			if ordinaryStat.Mode&unix.S_IFMT != unix.S_IFCHR || unix.Major(ordinaryStat.Rdev) != 1 || unix.Minor(ordinaryStat.Rdev) != 5 {
				t.Errorf("ordinary hook-selected device is mode %#o device %d:%d, want character device 1:5", ordinaryStat.Mode, unix.Major(ordinaryStat.Rdev), unix.Minor(ordinaryStat.Rdev))
			}
			peerPath := bNode
			if tc.renamePeer {
				peerPath = aNode
			}
			var peerStatfs unix.Statfs_t
			if err := unix.Statfs(peerPath, &peerStatfs); err != nil {
				t.Fatalf("Statfs(peer device) failed: %v", err)
			}
			peerNodev := peerStatfs.Flags&unix.ST_NODEV != 0
			if !peerNodev {
				t.Errorf("peer-selected device b lost NODEV")
			}
			reportedMinor := int64(-1)
			if len(reported) != 0 {
				reportedMinor = reported[0].Minor
			}
			if tc.trustedReplacement {
				t.Logf("TRUSTED HOOK REPLACEMENT reported=1:%d rules=%v exact=true majorWide=%t", reportedMinor, rules, majorWide)
			} else if tc.renamePeer {
				t.Logf("HOOK RENAME PROVENANCE reported=1:%d rules=%v peerNodev=%t", reportedMinor, rules, peerNodev)
			} else {
				t.Logf("HOOK ALIAS PROVENANCE reported=1:%d rules=%v peerNodev=%t", reportedMinor, rules, peerNodev)
			}
		})
	}
}

// TestSandboxDeviceRulesIgnoresUnusedDriverCapabilities checks that an image
// environment variable does not reject a container with no NVIDIA request.
func TestSandboxDeviceRulesIgnoresUnusedDriverCapabilities(t *testing.T) {
	conf := testutil.TestConfig(t)
	conf.NVProxy = true
	conf.NVProxyDocker = false
	conf.NVProxyAllowedDriverCapabilities = "compute,utility"
	spec := &specs.Spec{
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=display"}},
		Linux:   &specs.Linux{},
	}
	if _, err := sandboxDeviceRules(conf, spec); err != nil {
		t.Errorf("sandboxDeviceRules() failed without NVIDIA devices or hook: %v", err)
	}
	spec.Linux.Devices = []specs.LinuxDevice{{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128}}
	rules, err := sandboxDeviceRulesWithRenderNodeCheck(conf, spec, func(int64, int64) bool { return false })
	if err != nil {
		t.Fatalf("sandboxDeviceRulesWithRenderNodeCheck() failed for a non-NVIDIA render entry: %v", err)
	}
	renderRule := cgroup.DeviceRule{Type: "c", Major: 226, Minor: 128, Access: "rw"}
	if slices.Contains(rules, renderRule) {
		t.Errorf("non-NVIDIA render entry produced rule %v", renderRule)
	}
}

// TestSandboxDeviceRulesValidatesRenderCapabilities checks that display remains
// required for an actual render-node request.
func TestSandboxDeviceRulesValidatesRenderCapabilities(t *testing.T) {
	conf := testutil.TestConfig(t)
	conf.NVProxy = true
	conf.NVProxyDocker = false
	conf.NVProxyAllowedDriverCapabilities = "compute,utility"
	spec := &specs.Spec{
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=display"}},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
			Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128,
		}}},
	}
	if _, err := sandboxDeviceRulesWithRenderNodeCheck(conf, spec, func(int64, int64) bool { return true }); err == nil {
		t.Error("sandboxDeviceRulesWithRenderNodeCheck() accepted display without the required capability")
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
	render192 := cgroup.DeviceRule{Type: "c", Major: 226, Minor: 192, Access: "rw"}
	render255 := cgroup.DeviceRule{Type: "c", Major: 226, Minor: 255, Access: "rw"}
	render256 := cgroup.DeviceRule{Type: "c", Major: 226, Minor: 256, Access: "rw"}
	renderUpper := cgroup.DeviceRule{Type: "c", Major: 226, Minor: 1<<20 - 1, Access: "rw"}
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
		{name: "host renderD128 at /dev/zero in the container", caps: "all,display", path: "/dev/zero", typ: "c", minor: 128, want: []cgroup.DeviceRule{renderNode, zero}},
		{name: "unbuffered character device", caps: "all,display", path: "/dev/zero", typ: "u", minor: 128, want: []cgroup.DeviceRule{renderNode, zero}},
		{name: "primary node", caps: "all,display", path: "/dev/zero", typ: "c", minor: 0, want: []cgroup.DeviceRule{zero}, notWant: []cgroup.DeviceRule{{Type: "c", Major: 226, Minor: 0, Access: "rw"}}},
		{name: "first extended render minor", caps: "all,display", path: "/dev/dri/renderD192", typ: "c", minor: 192, want: []cgroup.DeviceRule{render192}},
		{name: "8-bit render node boundary", caps: "all,display", path: "/dev/dri/renderD255", typ: "c", minor: 255, want: []cgroup.DeviceRule{render255}},
		{name: "render node above the 8-bit minor range", caps: "all,display", path: "/dev/zero", typ: "c", minor: 256, want: []cgroup.DeviceRule{zero}, notWant: []cgroup.DeviceRule{render256}},
		{name: "largest 20-bit render minor", caps: "all,display", path: "/dev/zero", typ: "c", minor: 1<<20 - 1, want: []cgroup.DeviceRule{zero}, notWant: []cgroup.DeviceRule{renderUpper}},
		{name: "minor number beyond the 20-bit range", caps: "all,display", path: "/dev/zero", typ: "c", minor: 1 << 20, want: []cgroup.DeviceRule{zero}, notWant: []cgroup.DeviceRule{{Type: "c", Major: 226, Minor: 1 << 20, Access: "rw"}}},
		{name: "without display", caps: "all", path: "/dev/zero", typ: "c", minor: 128, want: []cgroup.DeviceRule{zero}, notWant: []cgroup.DeviceRule{renderNode}},
	} {
		t.Run(c.name, func(t *testing.T) {
			conf := testutil.TestConfig(t)
			conf.CharacterDevicePolicy = config.CharDevPassthrough
			conf.NVProxy = true
			conf.NVProxyAllowedDriverCapabilities = c.caps
			spec := &specs.Spec{Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}}, Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: c.path, Type: c.typ, Major: 226, Minor: c.minor},
			}}}
			rules, err := sandboxDeviceRulesWithRenderNodeCheck(conf, spec, func(major, minor int64) bool { return true })
			if err != nil {
				t.Fatalf("sandboxDeviceRulesWithRenderNodeCheck() failed: %v", err)
			}
			renderRule := cgroup.DeviceRule{Type: "c", Major: 226, Minor: c.minor, Access: "rw"}
			t.Logf("CGROUP DRM MINOR name=%q minor=%d renderRule=%t", c.name, c.minor, slices.Contains(rules, renderRule))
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

// TestRenderNodeCgroupFabricIMEXRequested checks that capability-device rules
// follow the requested capability set rather than the allowed bounding set.
func TestRenderNodeCgroupFabricIMEXRequested(t *testing.T) {
	capabilityRule := cgroup.DeviceRule{Type: "c", Major: 195, Minor: 1, Access: "rw"}
	renderRule := cgroup.DeviceRule{Type: "c", Major: 226, Minor: 128, Access: "rw"}
	for _, tc := range []struct {
		name      string
		requested string
		want      bool
		wantErr   bool
	}{
		{name: "allowed but not requested", requested: "display"},
		{name: "explicitly requested", requested: "display,fabric-imex-mgmt", want: true},
		{name: "invalid requested capability", requested: "display,bogus", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := testutil.TestConfig(t)
			conf.CharacterDevicePolicy = config.CharDevEmulatedOnly
			conf.NVProxy = true
			conf.NVProxyAllowedDriverCapabilities = "display,fabric-imex-mgmt"
			spec := &specs.Spec{
				Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=" + tc.requested}},
				Linux: &specs.Linux{Devices: []specs.LinuxDevice{
					{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128},
					{Path: "/dev/nvidia-caps/nvidia-cap1", Type: "c", Major: 195, Minor: 1},
				}},
			}
			rules, err := sandboxDeviceRulesWithRenderNodeCheck(conf, spec, func(int64, int64) bool { return true })
			if gotErr := err != nil; gotErr != tc.wantErr {
				t.Fatalf("sandboxDeviceRulesWithRenderNodeCheck() error = %v, want error %t", err, tc.wantErr)
			}
			if tc.wantErr {
				if len(rules) != 0 {
					t.Errorf("parse failure granted device rules %v", rules)
				}
				t.Log("FABRIC IMEX CGROUP parse failure granted no rules")
				return
			}
			if got := slices.Contains(rules, capabilityRule); got != tc.want {
				t.Errorf("capability rule present = %t, want %t, rules = %v", got, tc.want, rules)
			}
			if !slices.Contains(rules, renderRule) {
				t.Errorf("render rule missing from %v", rules)
			}
			t.Logf("FABRIC IMEX CGROUP requested=%q present=%t", tc.requested, slices.Contains(rules, capabilityRule))
		})
	}
}

// TestSandboxDeviceRulesSkipsUnusedDisplay checks that rule construction
// without a render root does not parse unused NVIDIA display capabilities.
func TestSandboxDeviceRulesSkipsUnusedDisplay(t *testing.T) {
	conf := testutil.TestConfig(t)
	conf.NVProxy = true
	conf.NVProxyAllowedDriverCapabilities = "compute,utility"
	spec := &specs.Spec{
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=display"}},
		Linux:   &specs.Linux{},
	}
	if _, err := sandboxDeviceRulesWithRenderNodeCheck(conf, spec, func(int64, int64) bool { return false }); err != nil {
		t.Fatalf("sandboxDeviceRulesWithRenderNodeCheck() without a render root failed: %v", err)
	}
	t.Log("SANDBOX DEVICE RULES UNUSED DISPLAY nil")
}

// TestSandboxDeviceRulesRDMAExactUverbs checks the exact render-backed RDMA rule.
func TestSandboxDeviceRulesRDMAExactUverbs(t *testing.T) {
	conf := testutil.TestConfig(t)
	conf.RDMAProxy = true
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
		Path: "/dev/infiniband/uverbs0", Type: "c", Major: 1, Minor: 3,
	}}}}
	enableTestRenderBacking(conf, spec)
	rules, err := sandboxDeviceRulesWithRenderNodeCheck(conf, spec, testRenderNodeCheck)
	if err != nil {
		t.Fatalf("sandboxDeviceRulesWithRenderNodeCheck() failed: %v", err)
	}
	want := cgroup.DeviceRule{Type: "c", Major: 1, Minor: 3, Access: "rw"}
	if !slices.Contains(rules, want) {
		t.Errorf("RDMA rules = %v, want exact rule %v", rules, want)
	}
	t.Logf("RDMA EXACT CGROUP rule=%v", want)
}

// TestSandboxDeviceRulesUsesSpecDeviceNumbers checks that a render-backed bind
// uses the device number in the spec rather than a stat of the container path.
func TestSandboxDeviceRulesUsesSpecDeviceNumbers(t *testing.T) {
	conf := testutil.TestConfig(t)
	conf.TPUProxy = true
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/vfio/0", Type: "c", Major: 1, Minor: 5},
	}}}
	enableTestRenderBacking(conf, spec)
	rules, err := sandboxDeviceRulesWithRenderNodeCheck(conf, spec, testRenderNodeCheck)
	if err != nil {
		t.Fatalf("sandboxDeviceRules() failed: %v", err)
	}
	want := cgroup.DeviceRule{Type: "c", Major: 1, Minor: 5, Access: "rw"}
	if !slices.Contains(rules, want) {
		t.Errorf("sandboxDeviceRules() = %v, want it to contain %v", rules, want)
	}
}

// TestNoRenderSandboxDeviceRulesUseCanonicalHost checks that proxy hooks use
// the host path rule without render backing.
func TestNoRenderSandboxDeviceRulesUseCanonicalHost(t *testing.T) {
	for _, tc := range []struct {
		name      string
		path      string
		major     int64
		minor     int64
		configure func(*config.Config)
	}{
		{name: "NVIDIA", path: "/dev/nvidia1", major: 195, minor: 1, configure: func(conf *config.Config) { conf.NVProxy = true }},
		{name: "TPU", path: "/dev/vfio/0", major: 10, minor: 3, configure: func(conf *config.Config) { conf.TPUProxy = true }},
		{name: "RDMA", path: "/dev/infiniband/uverbs0", major: 231, minor: 0, configure: func(conf *config.Config) { conf.RDMAProxy = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if os.Geteuid() != 0 {
				t.Skip("mount test requires root")
			}
			runtime.LockOSThread()
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				runtime.UnlockOSThread()
				t.Skipf("cannot create a mount namespace: %v", err)
			}
			if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
				t.Skipf("cannot make the mount namespace private: %v", err)
			}
			hostDev := t.TempDir()
			makeTestCharDeviceAt(t, filepath.Join(hostDev, strings.TrimPrefix(tc.path, "/dev/")), 1, 5)
			mountTestDevDirectory(t, hostDev)
			conf := testutil.TestConfig(t)
			tc.configure(conf)
			spec := &specs.Spec{
				Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
					Path: tc.path, Type: "c", Major: tc.major, Minor: tc.minor,
				}}},
				Hooks: &specs.Hooks{CreateContainer: []specs.Hook{{Path: "/bin/true"}}},
			}
			rules, err := sandboxDeviceRulesWithRenderNodeCheck(conf, spec, func(int64, int64) bool { return false })
			if err != nil {
				t.Fatalf("sandboxDeviceRulesWithRenderNodeCheck() failed: %v", err)
			}
			hostRule, err := deviceRuleForPath(tc.path, "rw")
			if err != nil {
				t.Fatalf("deviceRuleForPath() failed: %v", err)
			}
			base, err := sandboxDeviceRulesWithRenderNodeCheck(conf, &specs.Spec{Hooks: spec.Hooks}, func(int64, int64) bool { return false })
			if err != nil {
				t.Fatalf("sandboxDeviceRulesWithRenderNodeCheck() for an empty spec failed: %v", err)
			}
			want := append(slices.Clone(base), hostRule)
			if !slices.Equal(rules, want) {
				t.Errorf("sandboxDeviceRules() = %v, want base-compatible rules %v", rules, want)
			}
			specRule := cgroup.DeviceRule{Type: "c", Major: tc.major, Minor: tc.minor, Access: "rw"}
			if slices.Contains(rules, specRule) {
				t.Errorf("sandboxDeviceRules() = %v, want no independently authorized spec rule %v", rules, specRule)
			}
		})
	}
}

// TestCreateContainerHookKeepsOrdinaryDeviceMinor checks that hook replacement
// rules do not widen devices that no enabled proxy prepares.
func TestCreateContainerHookKeepsOrdinaryDeviceMinor(t *testing.T) {
	conf := testutil.TestConfig(t)
	conf.CharacterDevicePolicy = config.CharDevEmulatedOnly
	spec := &specs.Spec{
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{
			{Path: "/dev/zero", Type: "c", Major: 1, Minor: 5},
		}},
		Hooks: &specs.Hooks{CreateContainer: []specs.Hook{{Path: "/bin/true"}}},
	}
	rules, err := sandboxDeviceRules(conf, spec)
	if err != nil {
		t.Fatalf("sandboxDeviceRules() failed: %v", err)
	}
	exact := cgroup.DeviceRule{Type: "c", Major: 1, Minor: 5, Access: "rw"}
	widened := cgroup.DeviceRule{Type: "c", Major: 1, Minor: cgroup.DeviceAny, Access: "rw"}
	if !slices.Contains(rules, exact) || slices.Contains(rules, widened) {
		t.Errorf("sandboxDeviceRules() = %v, want %v without %v", rules, exact, widened)
	}
}

// TestCreateContainerHookKeepsProxyDeviceMinors checks exact path-selected
// proxy rules with render-backed hooks.
func TestCreateContainerHookKeepsProxyDeviceMinors(t *testing.T) {
	for _, tc := range []struct {
		name      string
		path      string
		major     int64
		minor     int64
		configure func(*config.Config)
	}{
		{name: "NVIDIA", path: "/dev/nvidia1", major: 195, minor: 1, configure: func(conf *config.Config) { conf.NVProxy = true }},
		{name: "TPU", path: "/dev/vfio/0", major: 10, minor: 3, configure: func(conf *config.Config) { conf.TPUProxy = true }},
		{name: "RDMA", path: "/dev/infiniband/uverbs0", major: 231, minor: 0, configure: func(conf *config.Config) { conf.RDMAProxy = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := testutil.TestConfig(t)
			tc.configure(conf)
			spec := &specs.Spec{
				Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
					Path: tc.path, Type: "c", Major: tc.major, Minor: tc.minor,
				}}},
				Hooks: &specs.Hooks{CreateContainer: []specs.Hook{{Path: "/bin/true"}}},
			}
			enableTestRenderBacking(conf, spec)
			rules, err := sandboxDeviceRulesWithRenderNodeCheck(conf, spec, testRenderNodeCheck)
			if err != nil {
				t.Fatalf("sandboxDeviceRulesWithRenderNodeCheck() failed: %v", err)
			}
			exact := cgroup.DeviceRule{Type: "c", Major: tc.major, Minor: tc.minor, Access: "rw"}
			widened := cgroup.DeviceRule{Type: "c", Major: tc.major, Minor: cgroup.DeviceAny, Access: "rw"}
			if !slices.Contains(rules, exact) || slices.Contains(rules, widened) {
				t.Errorf("sandboxDeviceRules() = %v, want %v without %v", rules, exact, widened)
			}
		})
	}
}

// TestSandboxDeviceRulesRejectsNegativeProxyNumbers checks that invalid
// render-backed proxy numbers fail without installing wildcard rules.
func TestSandboxDeviceRulesRejectsNegativeProxyNumbers(t *testing.T) {
	for _, dev := range []specs.LinuxDevice{
		{Path: "/dev/nvidiactl", Type: "c", Major: -1, Minor: 0},
		{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: -1},
	} {
		conf := testutil.TestConfig(t)
		spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{dev}}}
		enableTestRenderBacking(conf, spec)
		rules, err := sandboxDeviceRulesWithRenderNodeCheck(conf, spec, testRenderNodeCheck)
		if err == nil {
			t.Errorf("sandboxDeviceRules() = %v, want negative-number error for %+v", rules, dev)
		}
	}
}

// TestSandboxDeviceRulesRejectsInvalidDeviceTypes checks that malformed spec
// types fail before initial or prepared rules are generated.
func TestSandboxDeviceRulesRejectsInvalidDeviceTypes(t *testing.T) {
	for _, typ := range []string{"a", "", "C", "c ", "block", "uu"} {
		name := typ
		if name == "" {
			name = "empty"
		}
		t.Run(name, func(t *testing.T) {
			conf := testutil.TestConfig(t)
			conf.NVProxy = true
			spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
				Path: "/dev/nvidiactl", Type: typ, Major: 195, Minor: 255,
			}}}}
			if rules, err := sandboxDeviceRules(conf, spec); err == nil {
				t.Errorf("sandboxDeviceRules() = %v, want invalid-type error", rules)
			}
			if rules, err := preparedDeviceRules(conf, spec, nil); err == nil {
				t.Errorf("preparedDeviceRules() = %v, want invalid-type error", rules)
			}
		})
	}
}

// TestSandboxDeviceRulesAcceptsBlockDeviceType checks that render-backed block
// entries create no proxy grants while character entries retain exact rules.
// No-render dev-gofer connections retain ordinary directory access.
func TestSandboxDeviceRulesAcceptsBlockDeviceType(t *testing.T) {
	for _, tc := range []struct {
		name      string
		dev       specs.LinuxDevice
		nvproxy   bool
		tpuproxy  bool
		wantProxy bool
	}{
		{name: "NVIDIA block", dev: specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "b", Major: 8, Minor: 0}, nvproxy: true},
		{name: "TPU block", dev: specs.LinuxDevice{Path: "/dev/vfio/0", Type: "b", Major: 8, Minor: 0}, tpuproxy: true},
		{name: "NVIDIA character", dev: specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255}, nvproxy: true, wantProxy: true},
		{name: "TPU unbuffered", dev: specs.LinuxDevice{Path: "/dev/vfio/0", Type: "u", Major: 10, Minor: 3}, tpuproxy: true, wantProxy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := testutil.TestConfig(t)
			conf.NVProxy = tc.nvproxy
			conf.TPUProxy = tc.tpuproxy
			ordinarySpec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{tc.dev}}}
			spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{tc.dev}}}
			enableTestRenderBacking(conf, spec)
			rules, err := sandboxDeviceRulesWithRenderNodeCheck(conf, spec, testRenderNodeCheck)
			if err != nil {
				t.Fatalf("sandboxDeviceRulesWithRenderNodeCheck() failed: %v", err)
			}
			wantRule := cgroup.DeviceRule{Type: "c", Major: tc.dev.Major, Minor: tc.dev.Minor, Access: "rw"}
			if tc.wantProxy {
				if !slices.Contains(rules, wantRule) {
					t.Errorf("sandboxDeviceRules() = %v, want it to contain %v", rules, wantRule)
				}
			} else {
				baseSpec := &specs.Spec{Linux: &specs.Linux{}}
				enableTestRenderBacking(conf, baseSpec)
				base, err := sandboxDeviceRulesWithRenderNodeCheck(conf, baseSpec, testRenderNodeCheck)
				if err != nil {
					t.Fatalf("sandboxDeviceRulesWithRenderNodeCheck() for a render-only spec failed: %v", err)
				}
				if !slices.Equal(rules, base) {
					t.Errorf("sandboxDeviceRules() = %v, want base rules %v without proxy block access", rules, base)
				}
			}

			prepared := []sandboxsetup.PreparedDevice{{Path: tc.dev.Path, Major: tc.dev.Major, Minor: tc.dev.Minor}}
			preparedRules, err := preparedDeviceRules(conf, ordinarySpec, prepared)
			if tc.wantProxy {
				if err != nil {
					t.Fatalf("preparedDeviceRules() failed: %v", err)
				}
				if !slices.Contains(preparedRules, wantRule) {
					t.Errorf("preparedDeviceRules() = %v, want it to contain %v", preparedRules, wantRule)
				}
			} else {
				if err == nil {
					t.Errorf("preparedDeviceRules() = %v, want unsolicited block report error", preparedRules)
				}
				if len(preparedRules) != 0 {
					t.Errorf("preparedDeviceRules() = %v, want no block rules", preparedRules)
				}
			}

			ordinary, err := sandboxsetup.DevGoferNeedsOrdinaryDirectFS(ordinarySpec, conf)
			if err != nil {
				t.Fatalf("DevGoferNeedsOrdinaryDirectFS() failed: %v", err)
			}
			if !ordinary {
				t.Error("DevGoferNeedsOrdinaryDirectFS() = false, want ordinary directory donation")
			}
		})
	}
}

// TestSandboxDeviceRulesSkipsFIFODevice checks that FIFO specs remain valid
// without creating character, block or allow-all cgroup rules.
func TestSandboxDeviceRulesSkipsFIFODevice(t *testing.T) {
	conf := testutil.TestConfig(t)
	conf.NVProxy = true
	spec := &specs.Spec{
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
			Path: "/dev/nvidiactl", Type: "p", Major: 195, Minor: 255,
		}}},
		Hooks: &specs.Hooks{CreateContainer: []specs.Hook{{Path: "/bin/true"}}},
	}
	rules, err := sandboxDeviceRules(conf, spec)
	if err != nil {
		t.Fatalf("sandboxDeviceRules() failed: %v", err)
	}
	for _, rule := range rules {
		if rule.Type == "p" || rule.Type == "a" || (rule.Major == 195 && rule.Minor == 255) {
			t.Errorf("sandboxDeviceRules() contains FIFO-derived rule %v", rule)
		}
	}
	prepared := []sandboxsetup.PreparedDevice{{Path: "/dev/nvidiactl", Major: 195, Minor: 255}}
	if rules, err := preparedDeviceRules(conf, spec, prepared); err == nil {
		t.Errorf("preparedDeviceRules() accepted FIFO report and returned %v", rules)
	}
}

// TestRenderNodeCgroupRulesWithCreateContainerHook checks that a
// CreateContainer hook retains exact canonical and host-path rules for a
// verified render node without widening its minor.
func TestRenderNodeCgroupRulesWithCreateContainerHook(t *testing.T) {
	conf := testutil.TestConfig(t)
	conf.CharacterDevicePolicy = config.CharDevEmulatedOnly
	conf.NVProxy = true
	conf.NVProxyAllowedDriverCapabilities = "display"
	spec := &specs.Spec{
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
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
	widened := cgroup.DeviceRule{Type: "c", Major: 226, Minor: cgroup.DeviceAny, Access: "rw"}
	if slices.Contains(rules, widened) {
		t.Errorf("sandboxDeviceRulesWithRenderNodeCheck() = %v, want it not to contain %v", rules, widened)
	}
}

// TestPreparedDeviceRulesExactAndDeduplicated checks that final replacements
// produce exact rules and that aliases of one device share one rule.
func TestPreparedDeviceRulesExactAndDeduplicated(t *testing.T) {
	conf := testutil.TestConfig(t)
	conf.NVProxy = true
	conf.TPUProxy = true
	conf.RDMAProxy = true
	spec := &specs.Spec{
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{
			{Path: "/dev/nvidia1", Type: "c", Major: 195, Minor: 1},
			{Path: "/dev/nvidia2", Type: "c", Major: 195, Minor: 2},
			{Path: "/dev/vfio/0", Type: "c", Major: 10, Minor: 3},
			{Path: "/dev/infiniband/uverbs0", Type: "c", Major: 231, Minor: 0},
		}},
	}
	prepared := []sandboxsetup.PreparedDevice{
		{Path: "/dev/nvidia1", Major: 195, Minor: 9},
		{Path: "/dev/nvidia2", Major: 195, Minor: 9},
		{Path: "/dev/vfio/0", Major: 10, Minor: 4},
		{Path: "/dev/infiniband/uverbs0", Major: 231, Minor: 8},
	}
	got, err := preparedDeviceRules(conf, spec, prepared)
	if err != nil {
		t.Fatalf("preparedDeviceRules() failed: %v", err)
	}
	want := []cgroup.DeviceRule{
		{Type: "c", Major: 195, Minor: 9, Access: "rw"},
		{Type: "c", Major: 10, Minor: 4, Access: "rw"},
		{Type: "c", Major: 231, Minor: 8, Access: "rw"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("preparedDeviceRules() = %v, want %v", got, want)
	}
}

// TestPreparedDeviceRulesRejectsInvalidReports checks validation of gofer
// reports before any cgroup update or acknowledgment.
func TestPreparedDeviceRulesRejectsInvalidReports(t *testing.T) {
	conf := testutil.TestConfig(t)
	conf.NVProxy = true
	spec := &specs.Spec{
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{
			{Path: "/dev/nvidia1", Type: "c", Major: 195, Minor: 1},
		}},
	}
	for _, tc := range []struct {
		name     string
		prepared sandboxsetup.PreparedDevice
	}{
		{name: "changed major", prepared: sandboxsetup.PreparedDevice{Path: "/dev/nvidia1", Major: 194, Minor: 9}},
		{name: "negative major", prepared: sandboxsetup.PreparedDevice{Path: "/dev/nvidia1", Major: -1, Minor: 9}},
		{name: "negative minor", prepared: sandboxsetup.PreparedDevice{Path: "/dev/nvidia1", Major: 195, Minor: -1}},
		{name: "unsolicited path", prepared: sandboxsetup.PreparedDevice{Path: "/dev/other", Major: 195, Minor: 9}},
		{name: "canonical render node", prepared: sandboxsetup.PreparedDevice{Path: "/dev/dri/renderD128", Major: 226, Minor: 128}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := preparedDeviceRules(conf, spec, []sandboxsetup.PreparedDevice{tc.prepared}); err == nil {
				t.Errorf("preparedDeviceRules(%+v) succeeded, want error", tc.prepared)
			}
		})
	}
	conflicting := []sandboxsetup.PreparedDevice{
		{Path: "/dev/nvidia1", Major: 195, Minor: 8},
		{Path: "/dev/nvidia1", Major: 195, Minor: 9},
	}
	if _, err := preparedDeviceRules(conf, spec, conflicting); err == nil {
		t.Error("preparedDeviceRules() accepted conflicting reports for one path")
	}
}

type preparedDeviceCgroupRecorder struct {
	cgroup.Cgroup
	calls [][]cgroup.DeviceRule
}

func (r *preparedDeviceCgroupRecorder) AllowDevices(rules []cgroup.DeviceRule) error {
	r.calls = append(r.calls, slices.Clone(rules))
	return nil
}

// TestPreparedDeviceSingleFinalList checks that one final list installs exact
// rules without an acknowledgment or completion message.
func TestPreparedDeviceSingleFinalList(t *testing.T) {
	prepared := make([]sandboxsetup.PreparedDevice, 0, 11)
	for range 10 {
		prepared = append(prepared, sandboxsetup.PreparedDevice{Path: "/dev/nvidia1", Major: 195, Minor: 1})
	}
	prepared = append(prepared, sandboxsetup.PreparedDevice{Path: "/dev/nvidia000001", Major: 195, Minor: 1})
	encoded, err := json.Marshal(prepared)
	if err != nil {
		t.Fatalf("Marshal(prepared) failed: %v", err)
	}
	if len(encoded) != 512 {
		t.Fatalf("prepared JSON is %d bytes, want 512 so its newline is byte 513", len(encoded))
	}
	conf := testutil.TestConfig(t)
	conf.NVProxy = true
	spec := &specs.Spec{
		Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{
			{Path: "/dev/nvidia1", Type: "c", Major: 195, Minor: 0},
			{Path: "/dev/nvidia000001", Type: "c", Major: 195, Minor: 0},
		}},
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socketpair() failed: %v", err)
	}
	parent := os.NewFile(uintptr(fds[0]), "prepared protocol parent")
	defer parent.Close()
	peer := os.NewFile(uintptr(fds[1]), "prepared protocol gofer")
	goferResult := make(chan error, 1)
	go func() {
		if err := json.NewEncoder(peer).Encode(prepared); err != nil {
			goferResult <- err
			return
		}
		goferResult <- peer.Close()
	}()
	cgroupRecorder := &preparedDeviceCgroupRecorder{}
	if err := synchronizePreparedDevices(conf, cgroupRecorder, spec, parent); err != nil {
		t.Fatalf("synchronizePreparedDevices() failed: %v", err)
	}
	wantRules := []cgroup.DeviceRule{{Type: "c", Major: 195, Minor: 1, Access: "rw"}}
	if len(cgroupRecorder.calls) != 1 || !slices.Equal(cgroupRecorder.calls[0], wantRules) {
		t.Errorf("device rules = %v, want %v", cgroupRecorder.calls, wantRules)
	}
	select {
	case err := <-goferResult:
		if err != nil {
			t.Errorf("closing gofer protocol failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("gofer protocol did not finish after one list")
	}
}

// TestPreparedDeviceFailureDoesNotGrant checks that setup failure before a
// final list installs no device rules.
func TestPreparedDeviceFailureDoesNotGrant(t *testing.T) {
	conf := testutil.TestConfig(t)
	conf.NVProxy = true
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{{
		Path: "/dev/nvidia1", Type: "c", Major: 195, Minor: 0,
	}}}}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socketpair() failed: %v", err)
	}
	parent := os.NewFile(uintptr(fds[0]), "prepared protocol parent")
	defer parent.Close()
	if err := unix.Close(fds[1]); err != nil {
		t.Fatalf("closing protocol peer failed: %v", err)
	}
	cgroupRecorder := &preparedDeviceCgroupRecorder{}
	if err := synchronizePreparedDevices(conf, cgroupRecorder, spec, parent); err == nil {
		t.Error("synchronizePreparedDevices() succeeded without a final list")
	}
	if len(cgroupRecorder.calls) != 0 {
		t.Errorf("setup failure installed device rules %v", cgroupRecorder.calls)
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
		// allowFabricIMEXManagement enables capability backing devices.
		allowFabricIMEXManagement bool
		// privateRenderRoot selects preservation inside a private render root.
		privateRenderRoot bool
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
		// Only capability devices need the privileged capability.
		{name: "NVProxyCaps", listed: []specs.LinuxDevice{nvidiactl}, dev: char("/dev/nvidia-caps/nvidia-cap1")},
		{name: "NVProxyIMEX", listed: []specs.LinuxDevice{nvidiactl}, dev: char("/dev/nvidia-caps-imex-channels/channel0")},
		{name: "NVProxyIMEXSelectedRenderRoot", privateRenderRoot: true, listed: []specs.LinuxDevice{nvidiactl}, dev: char("/dev/nvidia-caps-imex-channels/channel0"), want: true},
		{name: "NVProxyCapsAllowed", allowFabricIMEXManagement: true, listed: []specs.LinuxDevice{nvidiactl}, dev: char("/dev/nvidia-caps/nvidia-cap1")},
		{name: "NVProxyCapsAllowedSelectedRenderRoot", allowFabricIMEXManagement: true, privateRenderRoot: true, listed: []specs.LinuxDevice{nvidiactl}, dev: char("/dev/nvidia-caps/nvidia-cap1"), want: true},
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
			conf.NVProxyAllowedDriverCapabilities = "utility,compute"
			if tc.allowFabricIMEXManagement {
				conf.NVProxyAllowedDriverCapabilities = "all,fabric-imex-mgmt"
			}
			spec := &specs.Spec{Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}}, Linux: &specs.Linux{Devices: append(slices.Clone(tc.listed), tc.dev)}}
			if tc.hooks {
				spec.Hooks = &specs.Hooks{CreateContainer: []specs.Hook{{Path: "/bin/true"}}}
			}
			if tc.otherHooks {
				hook := []specs.Hook{{Path: "/bin/true"}}
				spec.Hooks = &specs.Hooks{Prestart: hook, CreateRuntime: hook, StartContainer: hook, Poststart: hook, Poststop: hook}
			}
			filter, err := newSpecDeviceFilter(conf, spec, tc.privateRenderRoot)
			if err != nil {
				t.Fatalf("newSpecDeviceFilter() failed: %v", err)
			}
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
	firstExtendedRenderNode := specs.LinuxDevice{Path: "/dev/dri/renderD192", Type: "c", Major: 226, Minor: 192}
	lastRenderNode := specs.LinuxDevice{Path: "/dev/dri/renderD255", Type: "c", Major: 226, Minor: 255}
	extendedRenderNode := specs.LinuxDevice{Path: "/dev/dri/renderD256", Type: "c", Major: 226, Minor: 256}
	upperRenderNode := specs.LinuxDevice{Path: "/dev/dri/renderD1048575", Type: "c", Major: 226, Minor: 1<<20 - 1}
	primaryNode := specs.LinuxDevice{Path: "/dev/dri/card0", Type: "c", Major: 226, Minor: 0}
	controlNodeMinor := specs.LinuxDevice{Path: "/dev/dri/renderD127", Type: "c", Major: 226, Minor: 127}
	beyondDRM := specs.LinuxDevice{Path: "/dev/dri/renderD1048576", Type: "c", Major: 226, Minor: 1 << 20}
	blockDevice := specs.LinuxDevice{Path: "/dev/dri/renderD128", Type: "b", Major: 226, Minor: 128}
	zero := specs.LinuxDevice{Path: "/dev/zero", Type: "c", Major: 1, Minor: 5}
	for _, c := range []struct {
		name      string
		nvproxy   bool
		caps      string
		requested string
		devs      []specs.LinuxDevice
		want      bool
	}{
		{name: "render node with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{renderNode}, want: true},
		{name: "display allowed but compute requested", nvproxy: true, caps: "compute,display", requested: "compute", devs: []specs.LinuxDevice{renderNode}, want: false},
		{name: "render node at another path with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{movedRenderNode}, want: true},
		{name: "render node without display", nvproxy: true, caps: "graphics", devs: []specs.LinuxDevice{renderNode}, want: false},
		{name: "render node without nvproxy", nvproxy: false, caps: "graphics,display", devs: []specs.LinuxDevice{renderNode}, want: false},
		{name: "no DRM device with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{zero}, want: false},
		{name: "unbuffered render node with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{unbufferedRenderNode}, want: true},
		{name: "first extended render minor with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{firstExtendedRenderNode}, want: true},
		{name: "8-bit render node boundary with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{lastRenderNode}, want: true},
		{name: "renderD256 with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{extendedRenderNode}},
		{name: "largest 20-bit render minor with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{upperRenderNode}},
		{name: "primary node with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{primaryNode}, want: false},
		{name: "minor below the render nodes with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{controlNodeMinor}, want: false},
		{name: "minor beyond the 20-bit range with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{beyondDRM}, want: false},
		{name: "block device with a DRM number with display", nvproxy: true, caps: "graphics,display", devs: []specs.LinuxDevice{blockDevice}, want: false},
	} {
		t.Run(c.name, func(t *testing.T) {
			conf := testutil.TestConfig(t)
			conf.NVProxy = c.nvproxy
			conf.NVProxyAllowedDriverCapabilities = c.caps
			requested := c.requested
			if requested == "" {
				requested = "all"
			}
			spec := &specs.Spec{Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=" + requested}}, Linux: &specs.Linux{Devices: c.devs}}
			got := shouldCreateDeviceGoferWithRenderNodeCheck(spec, conf, func(major, minor int64) bool { return true })
			minor := int64(-1)
			if len(c.devs) == 1 {
				minor = c.devs[0].Minor
			}
			t.Logf("DEV GOFER DRM MINOR name=%q minor=%d selected=%t", c.name, minor, got)
			if got != c.want {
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
		requested    string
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
			name:         "display allowed but compute requested",
			policy:       config.CharDevEmulatedOnly,
			caps:         "compute,display",
			requested:    "compute",
			devs:         []specs.LinuxDevice{renderNode("/dev/gpu0", 128)},
			nvidiaMinors: []int64{128},
			wantGofer:    false,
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
			requested := c.requested
			if requested == "" {
				requested = "all"
			}
			spec := &specs.Spec{Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=" + requested}}, Linux: &specs.Linux{Devices: c.devs}}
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

// TestSandboxDeviceRulesProcessless checks that a process-less pod sandbox
// spec gets no render-node capability and needs no render-only dev gofer.
func TestSandboxDeviceRulesProcessless(t *testing.T) {
	conf := testutil.TestConfig(t)
	conf.NVProxy = true
	conf.NVProxyAllowedDriverCapabilities = "display"
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128},
	}}}
	if _, err := sandboxDeviceRules(conf, spec); err != nil {
		t.Fatalf("sandboxDeviceRules() failed for a process-less spec: %v", err)
	}
	if got := shouldCreateDeviceGofer(spec, conf); got {
		t.Error("shouldCreateDeviceGofer() = true for a process-less spec, want false")
	}
}
