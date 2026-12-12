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
	"math/bits"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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

func TestShouldExposeDevice(t *testing.T) {
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"/dev/nvidia0", true},
		{"/dev/vfio/0", true},
		{"/dev/infiniband/uverbs0", true},
		// Not clean.
		{"/dev/vfio/../sda", false},
		{"/dev/vfio//0", false},
		{"/dev/infiniband/uverbs/../../sda", false},
	} {
		if got := ShouldExposeDevice(tc.path, true, true, true); got != tc.want {
			t.Errorf("ShouldExposeDevice(%q) = %t, want %t", tc.path, got, tc.want)
		}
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

func TestMsFlagsToMountAttr(t *testing.T) {
	for _, tc := range []struct {
		name    string
		flags   uint32
		wantSet uint64
		wantClr uint64
	}{
		{name: "none"},
		{name: "readonly", flags: unix.MS_RDONLY, wantSet: unix.MOUNT_ATTR_RDONLY},
		{name: "nosuid", flags: unix.MS_NOSUID, wantSet: unix.MOUNT_ATTR_NOSUID},
		{name: "nodev", flags: unix.MS_NODEV, wantSet: unix.MOUNT_ATTR_NODEV},
		{name: "noexec", flags: unix.MS_NOEXEC, wantSet: unix.MOUNT_ATTR_NOEXEC},
		{name: "nodiratime", flags: unix.MS_NODIRATIME, wantSet: unix.MOUNT_ATTR_NODIRATIME},
		{
			name:    "noatime",
			flags:   unix.MS_NOATIME,
			wantSet: unix.MOUNT_ATTR_NOATIME,
			wantClr: unix.MOUNT_ATTR__ATIME,
		},
		{
			name:    "relatime",
			flags:   unix.MS_RELATIME,
			wantSet: unix.MOUNT_ATTR_RELATIME,
			wantClr: unix.MOUNT_ATTR__ATIME,
		},
		{
			name:    "strictatime",
			flags:   unix.MS_STRICTATIME,
			wantSet: unix.MOUNT_ATTR_STRICTATIME,
			wantClr: unix.MOUNT_ATTR__ATIME,
		},
		{
			// noatime wins over the other access time flags.
			name:    "noatime and relatime",
			flags:   unix.MS_NOATIME | unix.MS_RELATIME,
			wantSet: unix.MOUNT_ATTR_NOATIME,
			wantClr: unix.MOUNT_ATTR__ATIME,
		},
		{
			name:    "several",
			flags:   unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC,
			wantSet: unix.MOUNT_ATTR_RDONLY | unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV | unix.MOUNT_ATTR_NOEXEC,
		},
		{
			// Flags that are not mount attributes are ignored.
			name:  "bind",
			flags: unix.MS_BIND | unix.MS_REC,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotSet, gotClr := msFlagsToMountAttr(tc.flags)
			if gotSet != tc.wantSet || gotClr != tc.wantClr {
				t.Errorf("msFlagsToMountAttr(%#x) = %#x, %#x, want %#x, %#x", tc.flags, gotSet, gotClr, tc.wantSet, tc.wantClr)
			}
		})
	}
}

// fakeDeviceCreator is a DeviceCreator for tests. Without a create
// function, it fails, so the host's devices are mounted.
type fakeDeviceCreator struct {
	create  func(dev *specs.LinuxDevice) (string, error)
	created int
}

func (f *fakeDeviceCreator) Create(dev *specs.LinuxDevice) (string, error) {
	f.created++
	if f.create == nil {
		return "", errors.New("not permitted")
	}
	return f.create(dev)
}

func TestSetupDev(t *testing.T) {
	nvproxy := &config.Config{NVProxy: true}
	nvidiactl := specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255}
	specWith := func(devs ...specs.LinuxDevice) *specs.Spec {
		return &specs.Spec{Linux: &specs.Linux{Devices: devs}}
	}
	// A fakeDeviceCreator that creates the device in a directory of its
	// own.
	creator := func(t *testing.T) *fakeDeviceCreator {
		dir := devicesDir(t)
		return &fakeDeviceCreator{create: func(dev *specs.LinuxDevice) (string, error) {
			return CreateDevice(dev, dir)
		}}
	}
	// skipIfCantMount skips the test if err is that a mount is not permitted.
	skipIfCantMount := func(t *testing.T, err error) {
		t.Helper()
		if err != nil && strings.Contains(err.Error(), "operation not permitted") {
			t.Skipf("can't mount here: %v", err)
		}
	}

	t.Run("creates the dev directory", func(t *testing.T) {
		for name, spec := range map[string]*specs.Spec{
			"no devices": specWith(),
			"no linux":   {},
		} {
			root := t.TempDir()
			if err := SetupDev(spec, nvproxy, root, "/proc", nil); err != nil {
				t.Fatalf("%s: SetupDev() failed: %v", name, err)
			}
			if fi, err := os.Stat(filepath.Join(root, "dev")); err != nil || !fi.IsDir() {
				t.Errorf("%s: SetupDev() did not create the dev directory: %v", name, err)
			}
		}
	})

	t.Run("skips devices that are not exposed", func(t *testing.T) {
		// /dev/sda is not one of the devices that are exposed, so none is
		// created or mounted.
		root := t.TempDir()
		c := &fakeDeviceCreator{}
		spec := specWith(specs.LinuxDevice{Path: "/dev/sda", Type: "b", Major: 8, Minor: 0})
		if err := SetupDev(spec, nvproxy, root, "/proc", c.Create); err != nil {
			t.Fatalf("SetupDev() failed: %v", err)
		}
		if entries, _ := os.ReadDir(filepath.Join(root, "dev")); len(entries) != 0 {
			t.Errorf("SetupDev() created %v for a device that is not exposed, want nothing", entries)
		}
		if c.created != 0 {
			t.Errorf("SetupDev() asked for a device that is not exposed to be created %d times, want 0", c.created)
		}
	})

	t.Run("mounts the host's device when the creator fails", func(t *testing.T) {
		// The creator creates nothing, and the host has no /dev/nvidia99999
		// to fall back to, so the mount fails.
		root := t.TempDir()
		c := &fakeDeviceCreator{}
		spec := specWith(specs.LinuxDevice{Path: "/dev/nvidia99999", Type: "c", Major: 195, Minor: 99999})
		err := SetupDev(spec, nvproxy, root, "/proc", c.Create)
		if err == nil || !strings.Contains(err.Error(), "/dev/nvidia99999") {
			t.Errorf("SetupDev() = %v, want an error about /dev/nvidia99999", err)
		}
		if c.created != 1 {
			t.Errorf("SetupDev() asked for devices to be created %d times, want 1", c.created)
		}
	})

	t.Run("mounts the host's device when the creator does not create it", func(t *testing.T) {
		// An empty path is a device that the creator does not create.
		root := t.TempDir()
		c := &fakeDeviceCreator{create: func(*specs.LinuxDevice) (string, error) { return "", nil }}
		spec := specWith(specs.LinuxDevice{Path: "/dev/nvidia99999", Type: "c", Major: 195, Minor: 99999})
		err := SetupDev(spec, nvproxy, root, "/proc", c.Create)
		if err == nil || !strings.Contains(err.Error(), "/dev/nvidia99999") {
			t.Errorf("SetupDev() = %v, want an error about /dev/nvidia99999", err)
		}
		if c.created != 1 {
			t.Errorf("SetupDev() asked for devices to be created %d times, want 1", c.created)
		}
	})

	t.Run("skips devices when the proxy is not enabled", func(t *testing.T) {
		// Without /dev/nvidiactl in the spec, nvproxy is not enabled.
		root := t.TempDir()
		spec := specWith(specs.LinuxDevice{Path: "/dev/nvidia99999", Type: "c", Major: 195, Minor: 99999})
		if err := SetupDev(spec, &config.Config{}, root, "/proc", nil); err != nil {
			t.Fatalf("SetupDev() failed: %v", err)
		}
		if entries, _ := os.ReadDir(filepath.Join(root, "dev")); len(entries) != 0 {
			t.Errorf("SetupDev() created %v with nvproxy disabled, want nothing", entries)
		}
	})

	t.Run("mounts a device from the host", func(t *testing.T) {
		// The host has no /dev/nvidia99999 to fall back to, so the mount fails.
		root := t.TempDir()
		spec := specWith(specs.LinuxDevice{Path: "/dev/nvidia99999", Type: "c", Major: 195, Minor: 99999})
		err := SetupDev(spec, nvproxy, root, "/proc", nil)
		if err == nil || !strings.Contains(err.Error(), "/dev/nvidia99999") {
			t.Errorf("SetupDev() = %v, want an error about /dev/nvidia99999", err)
		}
	})

	t.Run("mounts the device that was created", func(t *testing.T) {
		root := t.TempDir()
		c := creator(t)
		err := SetupDev(specWith(nvidiactl), nvproxy, root, "/proc", c.Create)
		dst := filepath.Join(root, "dev", "nvidiactl")
		t.Cleanup(func() { unix.Unmount(dst, unix.MNT_DETACH) })
		skipIfCantMount(t, err)
		if err != nil {
			t.Fatalf("SetupDev() failed: %v", err)
		}
		if c.created != 1 {
			t.Errorf("SetupDev() asked for devices to be created %d times, want 1", c.created)
		}
		var st unix.Stat_t
		if err := unix.Lstat(dst, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR || uint64(st.Rdev) != unix.Mkdev(195, 255) {
			t.Errorf("%s is not the device that was created: %v, mode %#o, number %#x", dst, err, st.Mode, st.Rdev)
		}
	})

	t.Run("keeps the device usable when the root becomes nodev", func(t *testing.T) {
		// SetupRootFS remounts the root nodev after SetupDev when it is read-only
		// or has an overlay. That doesn't reach the device, which is a mount of
		// its own.
		root := t.TempDir()
		if err := unix.Mount("tmpfs", root, "tmpfs", 0, ""); err != nil {
			t.Skipf("can't mount a tmpfs: %v", err)
		}
		t.Cleanup(func() { unix.Unmount(root, unix.MNT_DETACH) })
		err := SetupDev(specWith(nvidiactl), nvproxy, root, "/proc", creator(t).Create)
		dst := filepath.Join(root, "dev", "nvidiactl")
		t.Cleanup(func() { unix.Unmount(dst, unix.MNT_DETACH) })
		skipIfCantMount(t, err)
		if err != nil {
			t.Fatalf("SetupDev() failed: %v", err)
		}

		if err := unix.Mount("", root, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_NODEV, ""); err != nil {
			t.Skipf("can't remount the root nodev: %v", err)
		}
		if !mountNodev(t, filepath.Join(root, "dev")) {
			t.Fatalf("the root is not nodev after the remount")
		}
		if mountNodev(t, dst) {
			t.Errorf("the device is nodev after the root was remounted nodev, want it to have a mount of its own")
		}
	})

	t.Run("replaces a file left where a device was mounted", func(t *testing.T) {
		// Mounting a device needs a file to mount over, and one may be left in
		// place. It is replaced, and the mount then fails here, as the host has no
		// such device.
		root := t.TempDir()
		if err := os.Mkdir(filepath.Join(root, "dev"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "dev", "nvidia99999"), nil, 0644); err != nil {
			t.Fatal(err)
		}
		spec := specWith(specs.LinuxDevice{Path: "/dev/nvidia99999", Type: "c", Major: 195, Minor: 99999})
		err := SetupDev(spec, nvproxy, root, "/proc", nil)
		if err == nil || !strings.Contains(err.Error(), "mounting") {
			t.Errorf("SetupDev() = %v, want it to try to mount the device", err)
		}
	})
}

func TestValidateDevices(t *testing.T) {
	// The Nvidia drivers' major numbers are 195, and 511 for UVM.
	procDir := t.TempDir()
	devices := "Character devices:\n195 nvidia\n511 nvidia-uvm\n"
	if err := os.WriteFile(filepath.Join(procDir, "devices"), []byte(devices), 0644); err != nil {
		t.Fatal(err)
	}
	validateDevice := func(dev *specs.LinuxDevice) error {
		return ValidateDevices([]specs.LinuxDevice{*dev}, procDir)
	}
	for _, tc := range []struct {
		name    string
		dev     specs.LinuxDevice
		wantErr bool
	}{
		{name: "control device", dev: specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255}},
		{name: "unbuffered character device", dev: specs.LinuxDevice{Path: "/dev/nvidia1", Type: "u", Major: 195, Minor: 1}},
		{name: "uvm, which has a dynamic major number", dev: specs.LinuxDevice{Path: "/dev/nvidia-uvm", Type: "c", Major: 511, Minor: 0}},
		{name: "gpu with the numbers of another device", dev: specs.LinuxDevice{Path: "/dev/nvidia0", Type: "c", Major: 1, Minor: 1}, wantErr: true},
		{name: "uvm with the major number of no Nvidia driver", dev: specs.LinuxDevice{Path: "/dev/nvidia-uvm", Type: "c", Major: 510, Minor: 0}, wantErr: true},
		{name: "control device that is a block device", dev: specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "b", Major: 195, Minor: 255}, wantErr: true},
		{name: "gpu that is a fifo", dev: specs.LinuxDevice{Path: "/dev/nvidia0", Type: "p"}, wantErr: true},
		{name: "rdma device that is not on the host", dev: specs.LinuxDevice{Path: "/dev/infiniband/uverbs99999", Type: "c", Major: 231, Minor: 99999}, wantErr: true},
		{name: "tpu device that is a block device", dev: specs.LinuxDevice{Path: "/dev/accel99999", Type: "b", Major: 1, Minor: 3}, wantErr: true},
		{name: "vfio device that is not on the host", dev: specs.LinuxDevice{Path: "/dev/vfio/99999", Type: "c", Major: 241, Minor: 0}, wantErr: true},
		{name: "device that the gofer does not expose", dev: specs.LinuxDevice{Path: "/dev/null", Type: "c", Major: 1, Minor: 3}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateDevice(&tc.dev); (err != nil) != tc.wantErr {
				t.Errorf("validateDevice(%+v) = %v, want error: %t", tc.dev, err, tc.wantErr)
			}
		})
	}

	t.Run("no major numbers to check against", func(t *testing.T) {
		devs := []specs.LinuxDevice{{Path: "/dev/nvidia0", Type: "c", Major: 195, Minor: 0}}
		if err := ValidateDevices(devs, t.TempDir()); err == nil {
			t.Error("ValidateDevices() without /proc/devices = nil, want error")
		}
	})

	t.Run("fails for any device that is not valid", func(t *testing.T) {
		devs := []specs.LinuxDevice{
			{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255},
			{Path: "/dev/nvidia0", Type: "c", Major: 1, Minor: 1},
		}
		if err := ValidateDevices(devs, procDir); err == nil || !strings.Contains(err.Error(), "/dev/nvidia0") {
			t.Errorf("ValidateDevices() = %v, want an error about /dev/nvidia0", err)
		}
	})
}

func TestValidateExposedDevices(t *testing.T) {
	procDir := t.TempDir()
	devices := "Character devices:\n195 nvidia\n511 nvidia-uvm\n"
	if err := os.WriteFile(filepath.Join(procDir, "devices"), []byte(devices), 0644); err != nil {
		t.Fatal(err)
	}
	nvidiactl := specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255}
	uvm := specs.LinuxDevice{Path: "/dev/nvidia-uvm", Type: "c", Major: 511, Minor: 0}
	// The major number of no Nvidia driver.
	stale := specs.LinuxDevice{Path: "/dev/nvidia-uvm", Type: "c", Major: 510, Minor: 0}
	disk := specs.LinuxDevice{Path: "/dev/sda", Type: "b", Major: 8, Minor: 0}
	specWith := func(devs ...specs.LinuxDevice) *specs.Spec {
		return &specs.Spec{Linux: &specs.Linux{Devices: devs}}
	}
	nvproxy := &config.Config{NVProxy: true}
	for _, tc := range []struct {
		name    string
		spec    *specs.Spec
		conf    *config.Config
		wantErr bool
	}{
		{name: "devices that are right", spec: specWith(nvidiactl, uvm), conf: nvproxy},
		{name: "a device with a stale major number", spec: specWith(nvidiactl, stale), conf: nvproxy, wantErr: true},
		{name: "a device of a proxy that is not enabled", spec: specWith(stale), conf: &config.Config{}},
		{name: "a device that SetupDev does not mount", spec: specWith(nvidiactl, disk), conf: nvproxy},
		{name: "no linux section", spec: &specs.Spec{}, conf: nvproxy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			devs := ExposedDevices(tc.spec, tc.conf)
			if err := ValidateDevices(devs, procDir); (err != nil) != tc.wantErr {
				t.Errorf("ValidateDevices() = %v, want error: %t", err, tc.wantErr)
			}
		})
	}
}

func TestValidateHostDeviceExists(t *testing.T) {
	// /dev/null is 1:3 on every host.
	for _, tc := range []struct {
		name    string
		dev     specs.LinuxDevice
		wantErr bool
	}{
		{name: "the device on the host", dev: specs.LinuxDevice{Path: "/dev/null", Type: "c", Major: 1, Minor: 3}},
		{name: "another device's numbers", dev: specs.LinuxDevice{Path: "/dev/null", Type: "c", Major: 1, Minor: 5}, wantErr: true},
		{name: "a path that is not a device", dev: specs.LinuxDevice{Path: "/dev", Type: "c", Major: 1, Minor: 3}, wantErr: true},
		{name: "a path that is not on the host", dev: specs.LinuxDevice{Path: "/dev/not-on-the-host", Type: "c", Major: 1, Minor: 3}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateHostDeviceExists(&tc.dev); (err != nil) != tc.wantErr {
				t.Errorf("validateHostDeviceExists(%+v) = %v, want error: %t", tc.dev, err, tc.wantErr)
			}
		})
	}
}
