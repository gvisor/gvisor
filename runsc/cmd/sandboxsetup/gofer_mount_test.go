// Copyright 2024 The gVisor Authors.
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

package sandboxsetup

import (
	"errors"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

func TestShouldExposeNvidiaDevice(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{name: "nvidiactl", path: "/dev/nvidiactl", want: true},
		{name: "nvidia-uvm", path: "/dev/nvidia-uvm", want: true},
		{name: "nvidia0", path: "/dev/nvidia0", want: true},
		{name: "nvidia1", path: "/dev/nvidia1", want: true},
		{name: "nvidia42", path: "/dev/nvidia42", want: true},
		{name: "nvidia-uvm-tools", path: "/dev/nvidia-uvm-tools", want: true},
		{name: "nvidia-modeset", path: "/dev/nvidia-modeset", want: false},
		{name: "render node", path: "/dev/dri/renderD128", want: false},
		{name: "not nvidia", path: "/dev/sda", want: false},
		{name: "nvidia prefix but not device", path: "/dev/nvidia-cap1", want: false},
		{name: "empty", path: "", want: false},
	}
	for _, tst := range tests {
		t.Run(tst.name, func(t *testing.T) {
			got := ShouldExposeNvidiaDevice(tst.path)
			if got != tst.want {
				t.Errorf("ShouldExposeNvidiaDevice(%q) = %v, want %v", tst.path, got, tst.want)
			}
		})
	}
}

// TestNvidiaRenderNodePathsFollowTheSpecDeviceNumber checks that the gofer
// binds the host render node that has a spec device's number, at the path
// where nvproxy opens it, whatever the device's path in the container, and
// only for DRM character devices with a render node's minor number that the
// host check accepts. The host check accepts minor numbers 1 and 300 too, so
// only the device's number keeps those from being bound.
func TestNvidiaRenderNodePathsFollowTheSpecDeviceNumber(t *testing.T) {
	renderNode := func(path string, minor int64) specs.LinuxDevice {
		return specs.LinuxDevice{Path: path, Type: "c", Major: 226, Minor: minor}
	}
	nvidiaHostMinors := []int64{1, 128, 129, 130, 200, 300}
	for _, c := range []struct {
		name string
		devs []specs.LinuxDevice
		want []string
	}{
		{
			name: "same path in the container",
			devs: []specs.LinuxDevice{renderNode("/dev/dri/renderD128", 128)},
			want: []string{"/dev/dri/renderD128"},
		},
		{
			name: "host renderD129 at renderD128 in the container",
			devs: []specs.LinuxDevice{renderNode("/dev/dri/renderD128", 129)},
			want: []string{"/dev/dri/renderD129"},
		},
		{
			name: "host render nodes swapped in the container",
			devs: []specs.LinuxDevice{
				renderNode("/dev/dri/renderD128", 129),
				renderNode("/dev/dri/renderD129", 128),
			},
			want: []string{"/dev/dri/renderD129", "/dev/dri/renderD128"},
		},
		{
			name: "render node outside /dev/dri in the container",
			devs: []specs.LinuxDevice{renderNode("/dev/gpu-render", 130)},
			want: []string{"/dev/dri/renderD130"},
		},
		{
			name: "render node with an extended minor",
			devs: []specs.LinuxDevice{renderNode("/dev/dri/renderD128", 200)},
			want: []string{"/dev/dri/renderD200"},
		},
		{
			name: "one host render node at two container paths",
			devs: []specs.LinuxDevice{
				renderNode("/dev/dri/renderD128", 128),
				renderNode("/dev/dri/renderD200", 128),
			},
			want: []string{"/dev/dri/renderD128"},
		},
		{
			name: "render node the host check refuses",
			devs: []specs.LinuxDevice{renderNode("/dev/dri/renderD131", 131)},
		},
		{
			name: "primary node number at a render node path",
			devs: []specs.LinuxDevice{renderNode("/dev/dri/renderD128", 1)},
		},
		{
			name: "minor number beyond the DRM character device",
			devs: []specs.LinuxDevice{renderNode("/dev/dri/renderD128", 300)},
		},
		{
			name: "unbuffered character device",
			devs: []specs.LinuxDevice{{Path: "/dev/dri/renderD128", Type: "u", Major: 226, Minor: 128}},
			want: []string{"/dev/dri/renderD128"},
		},
		{
			name: "block device with a DRM number",
			devs: []specs.LinuxDevice{{Path: "/dev/dri/renderD128", Type: "b", Major: 226, Minor: 128}},
		},
		{
			name: "not a DRM device",
			devs: []specs.LinuxDevice{{Path: "/dev/dri/renderD128", Type: "c", Major: 195, Minor: 128}},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			isNvidiaRenderNode := func(major, minor int64) bool {
				return major == 226 && slices.Contains(nvidiaHostMinors, minor)
			}
			if got := nvidiaRenderNodePaths(c.devs, isNvidiaRenderNode); !reflect.DeepEqual(got, c.want) {
				t.Errorf("nvidiaRenderNodePaths(%+v) = %q, want %q", c.devs, got, c.want)
			}
		})
	}
}

// TestNvidiaRenderNodePathsMixedDrivers checks that a mixed GPU spec binds
// only the NVIDIA render node.
func TestNvidiaRenderNodePathsMixedDrivers(t *testing.T) {
	devs := []specs.LinuxDevice{
		{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128},
		{Path: "/dev/dri/renderD129", Type: "c", Major: 226, Minor: 129},
		{Path: "/dev/dri/renderD130", Type: "c", Major: 226, Minor: 130},
	}
	isNvidia := func(major, minor int64) bool {
		return major == 226 && minor == 128
	}
	want := []string{"/dev/dri/renderD128"}
	if got := nvidiaRenderNodePaths(devs, isNvidia); !slices.Equal(got, want) {
		t.Errorf("nvidiaRenderNodePaths(mixed NVIDIA, AMD and Intel) = %v, want %v", got, want)
	}
}

// TestNvidiaRenderNodePathsToBindNeedDisplay checks that the gofer binds the
// host render nodes of the spec's DRM devices only when nvproxy is enabled
// with the display capability, and fails if the allowed driver capabilities
// do not parse. The host check accepts every render node.
func TestNvidiaRenderNodePathsToBindNeedDisplay(t *testing.T) {
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128},
	}}}
	for _, c := range []struct {
		name    string
		nvproxy bool
		caps    string
		want    []string
		wantErr bool
	}{
		{name: "display", nvproxy: true, caps: "graphics,display", want: []string{"/dev/dri/renderD128"}},
		{name: "all and display", nvproxy: true, caps: "all,display", want: []string{"/dev/dri/renderD128"}},
		{name: "without display", nvproxy: true, caps: "all"},
		{name: "without nvproxy", nvproxy: false, caps: "graphics,display"},
		{name: "capabilities that do not parse", nvproxy: true, caps: "display,bogus", wantErr: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			conf := &config.Config{NVProxy: c.nvproxy, NVProxyAllowedDriverCapabilities: c.caps}
			got, err := nvidiaRenderNodePathsToBind(spec, conf, func(major, minor int64) bool { return true })
			if gotErr := err != nil; gotErr != c.wantErr {
				t.Fatalf("nvidiaRenderNodePathsToBind() = %v, want error %t", err, c.wantErr)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("nvidiaRenderNodePathsToBind() = %q, want %q", got, c.want)
			}
		})
	}
}

// TestSetupDevRenderNodeSkipsLegacyAlias checks that a verified render node
// whose guest path matches an NVIDIA frontend device uses only its canonical
// host render node. The legacy path must not be required or mounted.
func TestSetupDevRenderNodeSkipsLegacyAlias(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	for _, c := range []struct {
		name            string
		frontendPresent bool
		skipBeforeSetup bool
	}{
		{name: "legacy path missing"},
		{name: "unrelated frontend present", frontendPresent: true},
		{name: "skip before device setup", skipBeforeSetup: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			runtime.LockOSThread()
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				runtime.UnlockOSThread()
				t.Skipf("cannot create a mount namespace: %v", err)
			}
			// Exiting with the thread locked lets the runtime retire it instead
			// of returning this mount namespace to the scheduler.
			if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
				t.Skipf("cannot make the mount namespace private: %v", err)
			}
			root := t.TempDir()
			hostDev := t.TempDir()
			if err := os.Mkdir(filepath.Join(hostDev, "dri"), 0755); err != nil {
				t.Fatalf("Mkdir(host dri) failed: %v", err)
			}
			if err := unix.Mknod(filepath.Join(hostDev, "dri", "renderD128"), unix.S_IFCHR|0600, int(unix.Mkdev(226, 128))); err != nil {
				if errors.Is(err, unix.EPERM) {
					t.Skip("creating device nodes requires host root")
				}
				t.Fatalf("Mknod(renderD128) failed: %v", err)
			}
			if c.frontendPresent {
				if err := unix.Mknod(filepath.Join(hostDev, "nvidia1"), unix.S_IFCHR|0600, int(unix.Mkdev(195, 1))); err != nil {
					if errors.Is(err, unix.EPERM) {
						t.Skip("creating device nodes requires host root")
					}
					t.Fatalf("Mknod(nvidia1) failed: %v", err)
				}
			}
			devChar := writeSysfsDevChar(t, "226:128", "renderD128", "nvidia")
			t.Cleanup(func() {
				unix.Unmount(filepath.Join(root, "dev", "dri"), unix.MNT_DETACH)
				unix.Unmount(filepath.Join(root, "dev", "nvidia1"), unix.MNT_DETACH)
				unix.Unmount("/dev", unix.MNT_DETACH)
				unix.Unmount("/sys", unix.MNT_DETACH)
			})
			sysfs := filepath.Dir(filepath.Dir(devChar))
			if err := unix.Mount(sysfs, "/sys", "", unix.MS_BIND, ""); err != nil {
				t.Skipf("cannot bind the fake sysfs directory: %v", err)
			}
			if err := unix.Mount(hostDev, "/dev", "", unix.MS_BIND, ""); err != nil {
				t.Skipf("cannot bind the fake host dev directory: %v", err)
			}
			if c.skipBeforeSetup {
				t.Skip("checking cleanup before device setup")
			}
			conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "display"}
			spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: "/dev/nvidia1", Type: "c", Major: 226, Minor: 128},
			}}}
			if err := SetupDev(spec, conf, root, "/proc"); err != nil {
				t.Fatalf("SetupDev() with a render node at an NVIDIA alias failed: %v", err)
			}
			canonical := filepath.Join(root, "dev", "dri", "renderD128")
			t.Cleanup(func() {
				if err := unix.Unmount(canonical, unix.MNT_DETACH); err != nil {
					t.Errorf("unmounting canonical render node failed: %v", err)
				}
			})
			var st unix.Stat_t
			if err := unix.Stat(canonical, &st); err != nil {
				t.Fatalf("stat(%q) failed: %v", canonical, err)
			}
			if st.Mode&unix.S_IFMT != unix.S_IFCHR || unix.Major(st.Rdev) != 226 || unix.Minor(st.Rdev) != 128 {
				t.Errorf("canonical node is mode %#o device %d:%d, want character device 226:128", st.Mode, unix.Major(st.Rdev), unix.Minor(st.Rdev))
			}
			if _, err := os.Lstat(filepath.Join(root, "dev", "nvidia1")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("Lstat(legacy alias) err = %v, want %v", err, os.ErrNotExist)
			}
		})
	}
}

// TestSetupDevRenderNodePreservesDriContents checks that canonical render-node
// mounts preserve the OCI directory, aliases and nested mounts. Writable
// binds retain create, rename and unlink persistence to their source.
func TestSetupDevRenderNodePreservesDriContents(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	for _, c := range []struct {
		name            string
		readOnly        bool
		canonicalExists bool
	}{
		{name: "writable bind", canonicalExists: false},
		{name: "read-only bind", readOnly: true, canonicalExists: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			runtime.LockOSThread()
			if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
				runtime.UnlockOSThread()
				t.Skipf("cannot create a mount namespace: %v", err)
			}
			// Exiting with the thread locked lets the runtime retire it instead
			// of returning this mount namespace to the scheduler.
			if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
				t.Skipf("cannot make the mount namespace private: %v", err)
			}
			root := t.TempDir()
			sourceDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(sourceDir, "card0"), []byte("card0"), 0644); err != nil {
				t.Fatalf("WriteFile(card0) failed: %v", err)
			}
			if err := os.Symlink("card0", filepath.Join(sourceDir, "alias")); err != nil {
				t.Fatalf("Symlink(alias) failed: %v", err)
			}
			if err := os.WriteFile(filepath.Join(sourceDir, "nested"), nil, 0644); err != nil {
				t.Fatalf("WriteFile(nested) failed: %v", err)
			}
			if err := unix.Mount("/dev/null", filepath.Join(sourceDir, "nested"), "", unix.MS_BIND, ""); err != nil {
				t.Skipf("cannot bind the nested device: %v", err)
			}
			t.Cleanup(func() {
				unix.Unmount(filepath.Join(sourceDir, "nested"), unix.MNT_DETACH)
			})
			if c.canonicalExists {
				if err := os.WriteFile(filepath.Join(sourceDir, "renderD128"), []byte("original"), 0644); err != nil {
					t.Fatalf("WriteFile(renderD128) failed: %v", err)
				}
			}
			dst := filepath.Join(root, "dev", "dri")
			if err := os.MkdirAll(dst, 0755); err != nil {
				t.Fatalf("MkdirAll(%q) failed: %v", dst, err)
			}
			if err := unix.Mount(sourceDir, dst, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
				t.Skipf("cannot bind the OCI directory: %v", err)
			}
			if c.readOnly {
				if err := unix.Mount("", dst, "", unix.MS_SHARED, ""); err != nil {
					t.Fatalf("making the OCI directory shared failed: %v", err)
				}
				if err := unix.Mount("", dst, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY, ""); err != nil {
					t.Fatalf("remounting the OCI directory read-only failed: %v", err)
				}
			}
			t.Cleanup(func() {
				unix.Unmount(filepath.Join(dst, "renderD128"), unix.MNT_DETACH)
				unix.Unmount(dst, unix.MNT_DETACH)
				unix.Unmount(dst, unix.MNT_DETACH)
				unix.Unmount("/dev", unix.MNT_DETACH)
				unix.Unmount("/sys", unix.MNT_DETACH)
			})
			hostDev := t.TempDir()
			if err := os.Mkdir(filepath.Join(hostDev, "dri"), 0755); err != nil {
				t.Fatalf("Mkdir(host dri) failed: %v", err)
			}
			if err := unix.Mknod(filepath.Join(hostDev, "dri", "renderD128"), unix.S_IFCHR|0600, int(unix.Mkdev(226, 128))); err != nil {
				if errors.Is(err, unix.EPERM) {
					t.Skip("creating device nodes requires host root")
				}
				t.Fatalf("Mknod(renderD128) failed: %v", err)
			}
			devChar := writeSysfsDevChar(t, "226:128", "renderD128", "nvidia")
			sysfs := filepath.Dir(filepath.Dir(devChar))
			if err := unix.Mount(sysfs, "/sys", "", unix.MS_BIND, ""); err != nil {
				t.Skipf("cannot bind the fake sysfs directory: %v", err)
			}
			if err := unix.Mount(hostDev, "/dev", "", unix.MS_BIND, ""); err != nil {
				t.Skipf("cannot bind the fake host dev directory: %v", err)
			}
			conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "display"}
			spec := &specs.Spec{
				Root:   &specs.Root{Path: root, Readonly: true},
				Mounts: []specs.Mount{{Type: "bind", Source: sourceDir, Destination: "/dev/dri"}},
				Linux: &specs.Linux{Devices: []specs.LinuxDevice{
					{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128},
				}},
			}
			if err := SetupDev(spec, conf, root, "/proc"); err != nil {
				t.Fatalf("SetupDev() failed: %v", err)
			}
			var st unix.Stat_t
			if err := unix.Stat(filepath.Join(dst, "renderD128"), &st); err != nil {
				t.Fatalf("stat(canonical node) failed: %v", err)
			}
			if st.Mode&unix.S_IFMT != unix.S_IFCHR || unix.Major(st.Rdev) != 226 || unix.Minor(st.Rdev) != 128 {
				t.Errorf("canonical node is mode %#o device %d:%d, want character device 226:128", st.Mode, unix.Major(st.Rdev), unix.Minor(st.Rdev))
			}
			if target, err := os.Readlink(filepath.Join(dst, "alias")); err != nil || target != "card0" {
				t.Errorf("Readlink(alias) = %q, %v, want card0", target, err)
			}
			if err := unix.Stat(filepath.Join(dst, "nested"), &st); err != nil {
				t.Fatalf("stat(nested mount) failed: %v", err)
			}
			if st.Mode&unix.S_IFMT != unix.S_IFCHR || unix.Major(st.Rdev) != 1 || unix.Minor(st.Rdev) != 3 {
				t.Errorf("nested mount is mode %#o device %d:%d, want character device 1:3", st.Mode, unix.Major(st.Rdev), unix.Minor(st.Rdev))
			}
			if c.readOnly {
				data, err := os.ReadFile("/proc/thread-self/mountinfo")
				if err != nil {
					t.Fatalf("reading thread-self mountinfo failed: %v", err)
				}
				var fields []string
				for _, line := range strings.Split(string(data), "\n") {
					candidate := strings.Fields(line)
					if len(candidate) >= 7 && candidate[4] == dst {
						fields = candidate
					}
				}
				if fields == nil {
					t.Fatalf("mount %q is absent from thread-self mountinfo", dst)
				}
				options := strings.Split(fields[5], ",")
				if !slices.Contains(options, "ro") {
					t.Errorf("OCI directory lost read-only policy: %v", fields)
				}
				shared := false
				for _, field := range fields[6:] {
					if field == "-" {
						break
					}
					if strings.HasPrefix(field, "shared:") {
						shared = true
					}
				}
				if !shared {
					t.Errorf("OCI directory lost shared propagation: %v", fields)
				}
				if data, err := os.ReadFile(filepath.Join(sourceDir, "renderD128")); err != nil || string(data) != "original" {
					t.Errorf("ReadFile(original canonical placeholder) = %q, %v, want original", data, err)
				}
				return
			}
			if _, err := os.Stat(filepath.Join(sourceDir, "renderD128")); err != nil {
				t.Errorf("canonical placeholder was not created in the bind source: %v", err)
			}
			renamed := filepath.Join(dst, "renamed")
			if err := os.Rename(filepath.Join(dst, "card0"), renamed); err != nil {
				t.Fatalf("renaming existing file failed: %v", err)
			}
			if data, err := os.ReadFile(filepath.Join(sourceDir, "renamed")); err != nil || string(data) != "card0" {
				t.Errorf("ReadFile(bind source renamed) = %q, %v, want card0", data, err)
			}
			created := filepath.Join(dst, "created")
			if err := os.WriteFile(created, []byte("created"), 0644); err != nil {
				t.Fatalf("creating a new file failed: %v", err)
			}
			if data, err := os.ReadFile(filepath.Join(sourceDir, "created")); err != nil || string(data) != "created" {
				t.Errorf("ReadFile(bind source created) = %q, %v, want created", data, err)
			}
			if err := os.Remove(renamed); err != nil {
				t.Fatalf("unlinking renamed file failed: %v", err)
			}
			if _, err := os.Stat(filepath.Join(sourceDir, "renamed")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("Stat(bind source renamed) err = %v, want %v", err, os.ErrNotExist)
			}
		})
	}
}

// TestSetupRootFSPlainRoMissingCanonical checks that a plain read-only OCI
// /dev/dri bind permits canonical creation before its deferred remount.
func TestSetupRootFSPlainRoMissingCanonical(t *testing.T) {
	testSetupRootFSMissingCanonical(t, []string{"ro", "rbind"}, nil, nil)
}

// TestSetupRootFSIDMappedRbindMissingCanonical checks that recursive idmapped
// flags apply to inherited mounts but not to a canonical device mounted after
// them, with and without read-only policy on the OCI directory.
func TestSetupRootFSIDMappedRbindMissingCanonical(t *testing.T) {
	mappings := []specs.LinuxIDMapping{{ContainerID: 0, HostID: 0, Size: 1}}
	for _, c := range []struct {
		name     string
		readOnly bool
	}{
		{name: "rw"},
		{name: "ro", readOnly: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			options := []string{"rbind", "idmap"}
			if c.readOnly {
				options = append(options, "ro")
			} else {
				options = append(options, "rw")
			}
			testSetupRootFSMissingCanonical(t, options, mappings, openIDMappedMountForTest)
		})
	}
}

// testSetupRootFSMissingCanonical checks canonical creation through full
// rootfs setup while preserving the OCI directory and its nested mount.
func testSetupRootFSMissingCanonical(t *testing.T, options []string, mappings []specs.LinuxIDMapping, mountOpener MountOpener) {
	if os.Geteuid() != 0 {
		t.Skip("mount test requires root")
	}
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		runtime.UnlockOSThread()
		t.Skipf("cannot create a mount namespace: %v", err)
	}
	// Exiting with the thread locked lets the runtime retire it instead of
	// returning this mount namespace to the scheduler.
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	root := t.TempDir()
	sourceDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(sourceDir, "card0"), []byte("card0"), 0644); err != nil {
		t.Fatalf("WriteFile(card0) failed: %v", err)
	}
	if err := os.Symlink("card0", filepath.Join(sourceDir, "alias")); err != nil {
		t.Fatalf("Symlink(alias) failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sourceDir, "nested"), nil, 0644); err != nil {
		t.Fatalf("WriteFile(nested) failed: %v", err)
	}
	if err := unix.Mount("/dev/null", filepath.Join(sourceDir, "nested"), "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the nested device: %v", err)
	}
	t.Cleanup(func() {
		unix.Unmount(filepath.Join(sourceDir, "nested"), unix.MNT_DETACH)
	})
	t.Cleanup(func() {
		unix.Unmount(filepath.Join(root, "dev", "dri", "renderD128"), unix.MNT_DETACH)
		unix.Unmount(filepath.Join(root, "dev", "dri", "nested"), unix.MNT_DETACH)
		unix.Unmount(filepath.Join(root, "dev", "dri"), unix.MNT_DETACH)
		unix.Unmount(root, unix.MNT_DETACH)
		unix.Unmount("/dev", unix.MNT_DETACH)
		unix.Unmount("/sys", unix.MNT_DETACH)
	})
	hostDev := t.TempDir()
	if err := os.Mkdir(filepath.Join(hostDev, "dri"), 0755); err != nil {
		t.Fatalf("Mkdir(host dri) failed: %v", err)
	}
	if err := unix.Mknod(filepath.Join(hostDev, "dri", "renderD128"), unix.S_IFCHR|0600, int(unix.Mkdev(226, 128))); err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skip("creating device nodes requires host root")
		}
		t.Fatalf("Mknod(renderD128) failed: %v", err)
	}
	devChar := writeSysfsDevChar(t, "226:128", "renderD128", "nvidia")
	sysfs := filepath.Dir(filepath.Dir(devChar))
	if err := unix.Mount(sysfs, "/sys", "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the fake sysfs directory: %v", err)
	}
	if err := unix.Mount(hostDev, "/dev", "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind the fake host dev directory: %v", err)
	}
	conf := &config.Config{NVProxy: true, NVProxyAllowedDriverCapabilities: "display", TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
	mount := specs.Mount{
		Type:        "bind",
		Source:      sourceDir,
		Destination: "/dev/dri",
		Options:     options,
		UIDMappings: mappings,
		GIDMappings: mappings,
	}
	spec := &specs.Spec{
		Root:   &specs.Root{Path: root},
		Mounts: []specs.Mount{mount},
		Linux: &specs.Linux{Devices: []specs.LinuxDevice{
			{Path: "/dev/gpu-render", Type: "c", Major: 226, Minor: 128},
		}},
	}
	rootfsConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}
	mountConfs := []specutils.GoferMountConf{rootfsConf, rootfsConf}
	if err := SetupRootFS(spec, conf, mountConfs, 0, mountOpener, nil, "test", t.TempDir()); err != nil {
		t.Fatalf("SetupRootFS() with options %v failed: %v", options, err)
	}
	var st unix.Stat_t
	canonical := filepath.Join(root, "dev", "dri", "renderD128")
	if err := unix.Stat(canonical, &st); err != nil {
		t.Fatalf("stat(canonical node) failed: %v", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFCHR || unix.Major(st.Rdev) != 226 || unix.Minor(st.Rdev) != 128 {
		t.Errorf("canonical node is mode %#o device %d:%d, want character device 226:128", st.Mode, unix.Major(st.Rdev), unix.Minor(st.Rdev))
	}
	if _, err := os.Stat(filepath.Join(sourceDir, "renderD128")); err != nil {
		t.Errorf("canonical placeholder was not created in the bind source: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(root, "dev", "dri", "card0")); err != nil || string(data) != "card0" {
		t.Errorf("ReadFile(card0) = %q, %v, want card0", data, err)
	}
	if target, err := os.Readlink(filepath.Join(root, "dev", "dri", "alias")); err != nil || target != "card0" {
		t.Errorf("Readlink(alias) = %q, %v, want card0", target, err)
	}
	nested := filepath.Join(root, "dev", "dri", "nested")
	if err := unix.Stat(nested, &st); err != nil {
		t.Fatalf("stat(nested mount) failed: %v", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFCHR || unix.Major(st.Rdev) != 1 || unix.Minor(st.Rdev) != 3 {
		t.Errorf("nested mount is mode %#o device %d:%d, want character device 1:3", st.Mode, unix.Major(st.Rdev), unix.Minor(st.Rdev))
	}
	mountOptions := func(path string) []string {
		t.Helper()
		data, err := os.ReadFile("/proc/thread-self/mountinfo")
		if err != nil {
			t.Fatalf("reading thread-self mountinfo failed: %v", err)
		}
		var fields []string
		for _, line := range strings.Split(string(data), "\n") {
			candidate := strings.Fields(line)
			if len(candidate) >= 7 && candidate[4] == path {
				fields = candidate
			}
		}
		if fields == nil {
			t.Fatalf("mount %q is absent from thread-self mountinfo", path)
		}
		return strings.Split(fields[5], ",")
	}
	dri := filepath.Join(root, "dev", "dri")
	wantParentAccess := "rw"
	if slices.Contains(options, "ro") {
		wantParentAccess = "ro"
	}
	if got := mountOptions(dri); !slices.Contains(got, wantParentAccess) {
		t.Errorf("OCI directory options = %v, want %s", got, wantParentAccess)
	}
	if got := mountOptions(canonical); !slices.Contains(got, "rw") {
		t.Errorf("canonical device mount is not writable under the nonrecursive device policy: %v", got)
	}
	if got := mountOptions(canonical); slices.Contains(got, "nodev") {
		t.Errorf("canonical device mount is nodev: %v", got)
	}
	if specutils.IsIDMappedMount(mount) {
		if got := mountOptions(dri); !slices.Contains(got, "nodev") {
			t.Errorf("idmapped OCI directory is not nodev: %v", got)
		}
		if got := mountOptions(nested); !slices.Contains(got, "nodev") {
			t.Errorf("inherited nested mount did not receive recursive nodev: %v", got)
		}
	}
}

// openIDMappedMountForTest returns a detached idmapped copy of the mount source.
func openIDMappedMountForTest(m *specs.Mount, flags uint32) (*os.File, error) {
	var uidMappings []syscall.SysProcIDMap
	for _, mapping := range m.UIDMappings {
		uidMappings = append(uidMappings, syscall.SysProcIDMap{ContainerID: int(mapping.ContainerID), HostID: int(mapping.HostID), Size: int(mapping.Size)})
	}
	var gidMappings []syscall.SysProcIDMap
	for _, mapping := range m.GIDMappings {
		gidMappings = append(gidMappings, syscall.SysProcIDMap{ContainerID: int(mapping.ContainerID), HostID: int(mapping.HostID), Size: int(mapping.Size)})
	}
	proc, err := os.StartProcess("/proc/self/exe", []string{"sandboxsetup_test[getUsernsFD]"}, &os.ProcAttr{Sys: &syscall.SysProcAttr{
		Cloneflags:  unix.CLONE_NEWUSER,
		UidMappings: uidMappings,
		GidMappings: gidMappings,
		Ptrace:      true,
		Pdeathsig:   syscall.SIGKILL,
	}})
	if err != nil {
		return nil, fmt.Errorf("starting user namespace helper: %w", err)
	}
	defer func() {
		proc.Kill()
		proc.Wait()
	}()
	pidfdUsed := false
	proc.WithHandle(func(pidfd uintptr) {
		pidfdUsed = true
	})
	if !pidfdUsed {
		return nil, errors.New("user namespace helper has no pidfd")
	}
	usernsFD, err := os.Open(fmt.Sprintf("/proc/%d/ns/user", proc.Pid))
	if err != nil {
		return nil, fmt.Errorf("opening user namespace: %w", err)
	}
	defer usernsFD.Close()
	if err := proc.Signal(syscall.Signal(0)); err != nil {
		return nil, fmt.Errorf("checking user namespace helper: %w", err)
	}
	openTreeFlags := uint(unix.OPEN_TREE_CLONE | unix.OPEN_TREE_CLOEXEC)
	if flags&unix.MS_REC != 0 {
		openTreeFlags |= unix.AT_RECURSIVE
	}
	fd, err := unix.OpenTree(unix.AT_FDCWD, m.Source, openTreeFlags)
	if err != nil {
		return nil, fmt.Errorf("open_tree(%q): %w", m.Source, err)
	}
	setattrFlags := uint(unix.AT_EMPTY_PATH)
	if slices.Contains(m.Options, "ridmap") {
		setattrFlags |= unix.AT_RECURSIVE
	}
	attr := &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_IDMAP, Userns_fd: uint64(usernsFD.Fd())}
	if err := unix.MountSetattr(fd, "", setattrFlags, attr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("mount_setattr(%q): %w", m.Source, err)
	}
	return os.NewFile(uintptr(fd), m.Source), nil
}

// TestHostRenderNodeIsNvidia checks that the host check accepts a device
// number only when the host's render node file for it has that number and
// sysfs links the number to a render node bound to the nvidia driver. The test
// cannot create device files, so a symbolic link to /dev/null, character
// device 1 3, or to /dev/zero, character device 1 5, stands for the render
// node file dri/renderD3 of character device 1 3.
func TestHostRenderNodeIsNvidia(t *testing.T) {
	for _, c := range []struct {
		name string
		// devFile is the file that dri/renderD3 links to, or none if empty.
		devFile string
		// sysfsNumber is the device number that sysfs links to renderD3.
		sysfsNumber string
		driver      string
		want        bool
	}{
		{name: "nvidia render node", devFile: "/dev/null", sysfsNumber: "1:3", driver: "nvidia", want: true},
		{name: "render node of another driver", devFile: "/dev/null", sysfsNumber: "1:3", driver: "amdgpu", want: false},
		{name: "render node file with another number", devFile: "/dev/zero", sysfsNumber: "1:3", driver: "nvidia", want: false},
		{name: "no render node file", sysfsNumber: "1:3", driver: "nvidia", want: false},
		{name: "number missing from sysfs", devFile: "/dev/null", sysfsNumber: "1:4", driver: "nvidia", want: false},
	} {
		t.Run(c.name, func(t *testing.T) {
			devDir := t.TempDir()
			if err := os.Mkdir(filepath.Join(devDir, "dri"), 0755); err != nil {
				t.Fatalf("os.Mkdir failed: %v", err)
			}
			if c.devFile != "" {
				if err := os.Symlink(c.devFile, filepath.Join(devDir, "dri", "renderD3")); err != nil {
					t.Fatalf("os.Symlink failed: %v", err)
				}
			}
			devChar := writeSysfsDevChar(t, c.sysfsNumber, "renderD3", c.driver)
			if got := hostRenderNodeIsNvidia(devDir, devChar, 1, 3); got != c.want {
				t.Errorf("hostRenderNodeIsNvidia(1, 3) = %t, want %t", got, c.want)
			}
		})
	}
}

// TestHostDeviceHasNumber checks that a host path matches a device number only
// when it is the character device with that number. /dev/null is character
// device 1 3, and a regular file or a directory has device number 0 0.
func TestHostDeviceHasNumber(t *testing.T) {
	dir := t.TempDir()
	regularFile := filepath.Join(dir, "regular")
	if err := os.WriteFile(regularFile, nil, 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", regularFile, err)
	}
	for _, c := range []struct {
		name         string
		path         string
		major, minor int64
		want         bool
	}{
		{name: "same number", path: "/dev/null", major: 1, minor: 3, want: true},
		{name: "other minor", path: "/dev/null", major: 1, minor: 5, want: false},
		{name: "other major", path: "/dev/null", major: 226, minor: 3, want: false},
		{name: "regular file", path: regularFile, major: 1, minor: 3, want: false},
		{name: "regular file numbered 0 0", path: regularFile, major: 0, minor: 0, want: false},
		{name: "directory numbered 0 0", path: dir, major: 0, minor: 0, want: false},
		{name: "missing path", path: "/dev/dri/renderD1048576", major: 1, minor: 3, want: false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := hostDeviceHasNumber(c.path, c.major, c.minor); got != c.want {
				t.Errorf("hostDeviceHasNumber(%q, %d, %d) = %v, want %v", c.path, c.major, c.minor, got, c.want)
			}
		})
	}
}

// writeSysfsDevChar creates a sysfs tree in a temporary directory in which
// the dev/char link for the character device devNum leads to a device named
// nodeName whose parent device is bound to driver, or to no driver if driver
// is empty, and returns the path of the tree's dev/char directory.
func writeSysfsDevChar(t *testing.T, devNum, nodeName, driver string) string {
	t.Helper()
	sysfs := t.TempDir()
	gpu := filepath.Join(sysfs, "devices", "pci0000:00", "0000:00:1e.0")
	node := filepath.Join(gpu, "drm", nodeName)
	if err := os.MkdirAll(node, 0755); err != nil {
		t.Fatalf("os.MkdirAll(%q) failed: %v", node, err)
	}
	if err := os.Symlink("../../../0000:00:1e.0", filepath.Join(node, "device")); err != nil {
		t.Fatalf("os.Symlink failed: %v", err)
	}
	if driver != "" {
		if err := os.Symlink(filepath.Join("../../../bus/pci/drivers", driver), filepath.Join(gpu, "driver")); err != nil {
			t.Fatalf("os.Symlink failed: %v", err)
		}
	}
	devChar := filepath.Join(sysfs, "dev", "char")
	if err := os.MkdirAll(devChar, 0755); err != nil {
		t.Fatalf("os.MkdirAll(%q) failed: %v", devChar, err)
	}
	if err := os.Symlink(filepath.Join("../../devices/pci0000:00/0000:00:1e.0/drm", nodeName), filepath.Join(devChar, devNum)); err != nil {
		t.Fatalf("os.Symlink failed: %v", err)
	}
	return devChar
}

// TestSysfsDeviceIsNvidiaRenderNode checks that sysfs identifies a device
// number as an nvidia render node only when it links the number to a render
// node with that minor number whose device is bound to the nvidia driver,
// including for the minor numbers from 192 up that render nodes share with
// primary nodes.
func TestSysfsDeviceIsNvidiaRenderNode(t *testing.T) {
	for _, c := range []struct {
		name     string
		minor    int64
		nodeName string
		driver   string
		// linkedMinor is the minor number that the tree links, or minor if
		// it is 0.
		linkedMinor int64
		want        bool
	}{
		{name: "render node", minor: 128, nodeName: "renderD128", driver: "nvidia", want: true},
		{name: "render node with an extended minor", minor: 200, nodeName: "renderD200", driver: "nvidia", want: true},
		{name: "primary node with an extended minor", minor: 200, nodeName: "card200", driver: "nvidia", want: false},
		{name: "primary node", minor: 1, nodeName: "card1", driver: "nvidia", want: false},
		{name: "render node named for another minor", minor: 200, nodeName: "renderD201", driver: "nvidia", want: false},
		{name: "amdgpu", minor: 128, nodeName: "renderD128", driver: "amdgpu", want: false},
		{name: "i915", minor: 128, nodeName: "renderD128", driver: "i915", want: false},
		{name: "xe", minor: 128, nodeName: "renderD128", driver: "xe", want: false},
		{name: "driver name with nvidia prefix", minor: 128, nodeName: "renderD128", driver: "nvidia-foo", want: false},
		{name: "unbound device", minor: 128, nodeName: "renderD128", want: false},
		{name: "device number missing from sysfs", minor: 129, nodeName: "renderD128", driver: "nvidia", linkedMinor: 128, want: false},
	} {
		t.Run(c.name, func(t *testing.T) {
			linkedMinor := c.linkedMinor
			if linkedMinor == 0 {
				linkedMinor = c.minor
			}
			devChar := writeSysfsDevChar(t, fmt.Sprintf("226:%d", linkedMinor), c.nodeName, c.driver)
			if got := sysfsDeviceIsNvidiaRenderNode(devChar, 226, c.minor); got != c.want {
				t.Errorf("sysfsDeviceIsNvidiaRenderNode(226, %d) with %s bound to %q = %v, want %v", c.minor, c.nodeName, c.driver, got, c.want)
			}
		})
	}
}

func TestShouldExposeVFIODevice(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{name: "vfio dir", path: "/dev/vfio/vfio", want: true},
		{name: "vfio group", path: "/dev/vfio/0", want: true},
		{name: "vfio dir itself", path: "/dev/vfio", want: true},
		{name: "not vfio", path: "/dev/sda", want: false},
		{name: "empty", path: "", want: false},
	}
	for _, tst := range tests {
		t.Run(tst.name, func(t *testing.T) {
			got := ShouldExposeVFIODevice(tst.path)
			if got != tst.want {
				t.Errorf("ShouldExposeVFIODevice(%q) = %v, want %v", tst.path, got, tst.want)
			}
		})
	}
}

func TestShouldExposeTpuDevice(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		// VFIO devices are always detected as TPU devices regardless of sysfs.
		{name: "vfio device", path: "/dev/vfio/0", want: true},
		{name: "vfio vfio", path: "/dev/vfio/vfio", want: true},
		{name: "not tpu", path: "/dev/sda", want: false},
		{name: "empty", path: "", want: false},
	}
	for _, tst := range tests {
		t.Run(tst.name, func(t *testing.T) {
			got := ShouldExposeTpuDevice(tst.path)
			if got != tst.want {
				t.Errorf("ShouldExposeTpuDevice(%q) = %v, want %v", tst.path, got, tst.want)
			}
		})
	}
}

func TestSafeSetupAndMoveMountDanglingSymlink(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("filepath.EvalSymlinks(t.TempDir()) failed: %v", err)
	}
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, nil, 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", src, err)
	}
	srcFD, err := unix.OpenTree(unix.AT_FDCWD, src, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
	if err != nil {
		if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
			t.Skipf("open_tree unavailable: %v", err)
		}
		t.Fatalf("unix.OpenTree(%q) failed: %v", src, err)
	}
	defer unix.Close(srcFD)

	missing := filepath.Join(dir, "missing")
	dst := filepath.Join(dir, "dst-dangling")
	if err := os.Symlink(missing, dst); err != nil {
		t.Fatalf("os.Symlink() failed: %v", err)
	}
	if err := safeSetupAndMoveMount(srcFD, src, dst, ""); err == nil {
		t.Errorf("safeSetupAndMoveMount(%q -> %q) unexpectedly succeeded", dst, missing)
	} else if errors.Is(err, unix.ENOSYS) || errors.Is(err, os.ErrPermission) {
		t.Fatalf("safeSetupAndMoveMount(%q -> %q) failed unexpectedly: %v", dst, missing, err)
	}
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("os.Lstat(%q) err = %v, want %v", missing, err, os.ErrNotExist)
	}
}

func TestResolveMountsNonDir(t *testing.T) {
	root := t.TempDir()
	dirDst := filepath.Join(root, "dir")
	if err := os.Mkdir(dirDst, 0755); err != nil {
		t.Fatalf("os.Mkdir(%q) failed: %v", dirDst, err)
	}
	fileDst := filepath.Join(root, "file")
	if err := os.WriteFile(fileDst, nil, 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", fileDst, err)
	}
	erofsDst := filepath.Join(root, "erofs")
	if err := os.WriteFile(erofsDst, nil, 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", erofsDst, err)
	}
	fifoDst := filepath.Join(root, "fifo")
	if err := unix.Mkfifo(fifoDst, 0644); err != nil {
		t.Fatalf("unix.Mkfifo(%q) failed: %v", fifoDst, err)
	}
	if err := os.Symlink("/file", filepath.Join(root, "file-link")); err != nil {
		t.Fatalf("os.Symlink failed: %v", err)
	}
	if err := os.Symlink("/dir", filepath.Join(root, "dir-link")); err != nil {
		t.Fatalf("os.Symlink failed: %v", err)
	}

	mounts := []specs.Mount{
		{Type: "bind", Source: "/src/dir", Destination: "/dir"},
		{Type: "bind", Source: "/src/file", Destination: "/file"},
		{Type: "tmpfs", Destination: "/tmp"},
		{Type: "bind", Source: "/src/erofs", Destination: "/erofs"},
		{Type: "bind", Source: "/src/file", Destination: "/file-link"},
		{Type: "bind", Source: "/src/dir", Destination: "/dir-link"},
		{Type: "bind", Source: "/src/fifo", Destination: "/fifo"},
	}
	mountConfs := []specutils.GoferMountConf{
		{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}, // rootfs
		{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
		{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
		{Lower: specutils.Erofs, Upper: specutils.NoOverlay},
		{Lower: specutils.Lisafs, Upper: specutils.MemoryOverlay},
		{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
		{Lower: specutils.Lisafs, Upper: specutils.NoOverlay},
	}

	// /erofs is a file too, but the gofer does not serve it.
	wantNonDir := []bool{false, true, false, false, true, false, true}
	wantDst := []string{"/dir", "/file", "/tmp", "/erofs", "/file", "/dir", "/fifo"}
	for _, withoutChroot := range []bool{false, true} {
		conf := &config.Config{TestOnlyAllowRunAsCurrentUserWithoutChroot: withoutChroot}
		resolved, err := ResolveMounts(conf, mounts, root, mountConfs)
		if err != nil {
			t.Fatalf("ResolveMounts(withoutChroot=%t) failed: %v", withoutChroot, err)
		}
		if len(resolved) != len(mounts) {
			t.Fatalf("ResolveMounts(withoutChroot=%t) returned %d mounts, want %d", withoutChroot, len(resolved), len(mounts))
		}
		for i, m := range resolved {
			if m.NonDir != wantNonDir[i] {
				t.Errorf("ResolveMounts(withoutChroot=%t): mount %d at %q has NonDir = %t, want %t", withoutChroot, i, mounts[i].Destination, m.NonDir, wantNonDir[i])
			}
			if m.Spec.Destination != wantDst[i] {
				t.Errorf("ResolveMounts(withoutChroot=%t): mount %d at %q has destination %q, want %q", withoutChroot, i, mounts[i].Destination, m.Spec.Destination, wantDst[i])
			}
		}
	}
}

func TestWriteReadMounts(t *testing.T) {
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatalf("unix.Pipe() failed: %v", err)
	}
	r := os.NewFile(uintptr(fds[0]), "mounts read")
	defer r.Close()

	want := []specutils.ResolvedMount{
		{Spec: specs.Mount{Type: "bind", Source: "/src", Destination: "/dst", Options: []string{"ro"}}},
		{Spec: specs.Mount{Type: "tmpfs", Destination: "/tmp"}},
		{Spec: specs.Mount{Type: "bind", Source: "/file", Destination: "/file"}, NonDir: true},
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- WriteMounts(fds[1], want)
	}()

	got, err := specutils.ReadMounts(r)
	if err != nil {
		t.Fatalf("ReadMounts() failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("WriteMounts() failed: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ReadMounts() = %+v, want %+v", got, want)
	}
}

func TestLockedMountFlags(t *testing.T) {
	const atimeMask = unix.MS_NOATIME | unix.MS_RELATIME | unix.MS_STRICTATIME
	for _, tc := range []struct {
		name        string
		flags       uint32
		statfsFlags int64
		want        uint32
		wantAttr    uint64
	}{
		{
			name:     "strictatime mount kept",
			want:     unix.MS_STRICTATIME,
			wantAttr: unix.MOUNT_ATTR_STRICTATIME,
		},
		{
			name:        "relatime mount kept",
			statfsFlags: unix.ST_RELATIME,
			want:        unix.MS_RELATIME,
			wantAttr:    unix.MOUNT_ATTR_RELATIME,
		},
		{
			name:        "noatime mount kept",
			statfsFlags: unix.ST_NOATIME,
			want:        unix.MS_NOATIME,
			wantAttr:    unix.MOUNT_ATTR_NOATIME,
		},
		{
			name:        "nodiratime without atime flag keeps noatime",
			flags:       unix.MS_BIND | unix.MS_REC | unix.MS_NOSUID | unix.MS_NODIRATIME,
			statfsFlags: unix.ST_NOATIME,
			want:        unix.MS_NOATIME,
			wantAttr:    unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NOATIME | unix.MOUNT_ATTR_NODIRATIME,
		},
		{
			name:        "strictatime replaces relatime",
			flags:       unix.MS_STRICTATIME,
			statfsFlags: unix.ST_RELATIME,
			want:        0,
			wantAttr:    unix.MOUNT_ATTR_STRICTATIME,
		},
		{
			name:        "strictatime replaces noatime",
			flags:       unix.MS_STRICTATIME,
			statfsFlags: unix.ST_NOATIME,
			want:        0,
			wantAttr:    unix.MOUNT_ATTR_STRICTATIME,
		},
		{
			name:        "relatime replaces noatime",
			flags:       unix.MS_RELATIME,
			statfsFlags: unix.ST_NOATIME,
			want:        0,
			wantAttr:    unix.MOUNT_ATTR_RELATIME,
		},
		{
			name:        "noatime replaces relatime",
			flags:       unix.MS_NOATIME,
			statfsFlags: unix.ST_RELATIME,
			want:        0,
			wantAttr:    unix.MOUNT_ATTR_NOATIME,
		},
		{
			name:        "other flags kept with explicit atime",
			flags:       unix.MS_STRICTATIME,
			statfsFlags: unix.ST_RDONLY | unix.ST_NOEXEC | unix.ST_NODEV | unix.ST_NODIRATIME | unix.ST_RELATIME,
			want:        unix.MS_RDONLY | unix.MS_NOEXEC | unix.MS_NODEV | unix.MS_NODIRATIME,
			wantAttr:    unix.MOUNT_ATTR_RDONLY | unix.MOUNT_ATTR_NOEXEC | unix.MOUNT_ATTR_NODEV | unix.MOUNT_ATTR_NODIRATIME | unix.MOUNT_ATTR_STRICTATIME,
		},
		{
			name:        "ST_NOSUID not kept",
			statfsFlags: unix.ST_NOSUID,
			want:        unix.MS_STRICTATIME,
			wantAttr:    unix.MOUNT_ATTR_STRICTATIME,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := lockedMountFlags(tc.flags, tc.statfsFlags)
			if got != tc.want {
				t.Errorf("lockedMountFlags(%#x, %#x) = %#x, want %#x", tc.flags, tc.statfsFlags, got, tc.want)
			}
			if n := bits.OnesCount32((tc.flags | got) & atimeMask); n != 1 {
				t.Errorf("flags %#x | locked %#x has %d atime flags, want 1", tc.flags, got, n)
			}
			attrSet, attrClr := msFlagsToMountAttr(tc.flags | got)
			if attrSet != tc.wantAttr {
				t.Errorf("msFlagsToMountAttr(%#x) attrSet = %#x, want %#x", tc.flags|got, attrSet, tc.wantAttr)
			}
			if attrClr != unix.MOUNT_ATTR__ATIME {
				t.Errorf("msFlagsToMountAttr(%#x) attrClr = %#x, want %#x", tc.flags|got, attrClr, unix.MOUNT_ATTR__ATIME)
			}
		})
	}
}
