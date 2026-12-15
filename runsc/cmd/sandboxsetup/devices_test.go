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

package sandboxsetup

import (
	"os"
	"path/filepath"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
)

// mountNodev reports whether the mount at path is nodev.
func mountNodev(t *testing.T, path string) bool {
	t.Helper()
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		t.Fatalf("statfs(%q) failed: %v", path, err)
	}
	return st.Flags&unix.ST_NODEV != 0
}

// devicesDir mounts the directory that devices are created in, and skips
// the test where that or creating a device is not permitted, as in a user
// namespace.
func devicesDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "dev")
	if err := MountDevicesDir(dir); err != nil {
		t.Skipf("can't mount a tmpfs here: %v", err)
	}
	t.Cleanup(func() { unix.Unmount(dir, unix.MNT_DETACH) })
	probe := filepath.Join(dir, "probe")
	if err := unix.Mknod(probe, unix.S_IFCHR|0600, int(unix.Mkdev(1, 3))); err != nil {
		t.Skipf("can't create a device here: %v", err)
	}
	if err := os.Remove(probe); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestCreateDevice(t *testing.T) {
	// The devices are /dev/null (1:3) and /dev/zero (1:5), which every
	// kernel has. The mode and owner that the spec asks for are not the
	// creating process's own.
	mode, uid, gid := os.FileMode(0600), uint32(os.Geteuid())+1, uint32(os.Getegid())+1
	dir := devicesDir(t)
	if mountNodev(t, dir) {
		t.Errorf("the devices directory is nodev, and devices can't be opened on it")
	}

	for _, tc := range []struct {
		name     string
		dev      specs.LinuxDevice
		wantName string
	}{
		{name: "defaults", dev: specs.LinuxDevice{Path: "/dev/null", Type: "c", Major: 1, Minor: 3}, wantName: "char/1:3"},
		{name: "mode and owner in the spec", dev: specs.LinuxDevice{Path: "/dev/zero", Type: "u", Major: 1, Minor: 5, FileMode: &mode, UID: &uid, GID: &gid}, wantName: "char/1:5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, err := CreateDevice(&tc.dev, dir)
			if err != nil {
				t.Fatalf("CreateDevice() failed: %v", err)
			}
			if want := filepath.Join(dir, tc.wantName); path != want {
				t.Errorf("CreateDevice() = %q, want %q", path, want)
			}
			var st unix.Stat_t
			if err := unix.Stat(path, &st); err != nil {
				t.Fatalf("stat failed: %v", err)
			}
			if want := unix.Mkdev(uint32(tc.dev.Major), uint32(tc.dev.Minor)); st.Mode&unix.S_IFMT != unix.S_IFCHR || uint64(st.Rdev) != want {
				t.Errorf("the device has mode %#o and number %#x, want a character device with number %#x", st.Mode, st.Rdev, want)
			}
			// The device is open to everyone and owned by the creating process,
			// whatever mode and owner the spec asks for.
			if got := os.FileMode(st.Mode).Perm(); got != 0666 {
				t.Errorf("the device has permissions %v, want 0666", got)
			}
			if st.Uid != uint32(os.Geteuid()) || st.Gid != uint32(os.Getegid()) {
				t.Errorf("the device is owned by %d:%d, want %d:%d", st.Uid, st.Gid, os.Geteuid(), os.Getegid())
			}
			// The device can be opened and used.
			f, err := os.OpenFile(path, os.O_RDWR, 0)
			if err != nil {
				t.Fatalf("opening the device: %v", err)
			}
			defer f.Close()
			if _, err := f.Write([]byte("x")); err != nil {
				t.Errorf("writing to the device: %v", err)
			}
		})
	}

	t.Run("unsupported type", func(t *testing.T) {
		for _, devType := range []string{"", "b", "p", "x"} {
			if path, err := CreateDevice(&specs.LinuxDevice{Type: devType, Major: 1, Minor: 7}, dir); err == nil {
				t.Errorf("CreateDevice() of the type %q = %q, want error", devType, path)
			}
		}
	})
	t.Run("exists", func(t *testing.T) {
		// A spec can have the same device twice. The second time it is
		// the node that the first one made.
		dev := specs.LinuxDevice{Path: "/dev/full", Type: "c", Major: 1, Minor: 7}
		first, err := CreateDevice(&dev, dir)
		if err != nil {
			t.Fatalf("CreateDevice(): %v", err)
		}
		dev.Path = "/dev/full-again"
		second, err := CreateDevice(&dev, dir)
		if err != nil || second != first {
			t.Fatalf("CreateDevice() of a device that exists = %q, %v, want %q", second, err, first)
		}
		var st unix.Stat_t
		if err := unix.Lstat(first, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR {
			t.Errorf("Lstat(%q) = mode %#o, %v, want the device that was created", first, st.Mode, err)
		}
	})
	t.Run("exists as another file", func(t *testing.T) {
		// A file of another type under the device's name is not it, and
		// is left there.
		dev := specs.LinuxDevice{Path: "/dev/random", Type: "c", Major: 1, Minor: 8}
		path := filepath.Join(dir, "char/1:8")
		if err := os.WriteFile(path, nil, 0644); err != nil {
			t.Fatal(err)
		}
		if got, err := CreateDevice(&dev, dir); err == nil {
			t.Errorf("CreateDevice() over a regular file = %q, want error", got)
		}
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("Lstat(%q): %v, want the file to be left there", path, err)
		}
	})
}

func TestCreateDeviceDirectoryIsOpen(t *testing.T) {
	// The gofer has to search the directory that devices are created in,
	// and open them, whatever umask runsc runs with.
	dir := devicesDir(t)
	defer unix.Umask(unix.Umask(0077))

	path, err := CreateDevice(&specs.LinuxDevice{Path: "/dev/null", Type: "c", Major: 1, Minor: 3}, dir)
	if err != nil {
		t.Fatalf("CreateDevice() failed: %v", err)
	}
	for p, want := range map[string]os.FileMode{filepath.Dir(path): 0755, path: 0666} {
		var st unix.Stat_t
		if err := unix.Stat(p, &st); err != nil {
			t.Fatalf("stat(%q) failed: %v", p, err)
		}
		if got := os.FileMode(st.Mode).Perm(); got != want {
			t.Errorf("%q has permissions %v, want %v", p, got, want)
		}
	}
}
