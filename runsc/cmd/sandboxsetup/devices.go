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
	"errors"
	"fmt"
	"os"
	"path/filepath"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
)

// DeviceCreator creates the device dev for the gofer, which cannot create it
// itself, because mknod(2) of a device is not permitted in the user
// namespace that it runs in. It returns the path of the device, or an empty
// path if dev is not a device that it creates. The host's device is mounted
// if it returns an empty path or an error.
//
// If nil, the host's devices are mounted.
type DeviceCreator func(dev *specs.LinuxDevice) (string, error)

// MountDevicesDir mounts the tmpfs that devices are created in at dir,
// which it creates if it does not exist.
//
// A tmpfs mounted from a user namespace is nodev, and a device can't be
// opened on it, so this has to run in the initial user namespace. It stays
// mounted for the lifetime of the gofer.
func MountDevicesDir(dir string) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("creating %q: %w", dir, err)
	}
	if err := unix.Mount("dev", dir, "tmpfs", unix.MS_NOSUID|unix.MS_NOEXEC, "mode=755"); err != nil {
		return fmt.Errorf("mounting a tmpfs on %q: %w", dir, err)
	}
	return nil
}

// CreateDevice creates the character device dev in dir, and returns its
// path. It is named by its device number, as in /dev/char. Like the nodes in
// the host's /dev, it is owned by root and open to everyone, so that the
// gofer can open it. The sentry gives the device that the container sees the
// mode and owner from the spec.
//
// Two devices in a spec can be the same device, which has one node. It is
// not an error if that node exists.
//
// This has to run in the mount namespace of the gofer, with the privileges of
// the initial user namespace, after MountDevicesDir.
func CreateDevice(dev *specs.LinuxDevice, dir string) (string, error) {
	if dev.Type != "c" && dev.Type != "u" {
		return "", fmt.Errorf("unsupported device type %q", dev.Type)
	}
	charDir := filepath.Join(dir, "char")
	if err := os.MkdirAll(charDir, 0755); err != nil {
		return "", err
	}
	// The umask can make the directory less open, and the gofer has to
	// search it.
	if err := os.Chmod(charDir, 0755); err != nil {
		return "", err
	}
	const mode = 0666
	path := filepath.Join(charDir, fmt.Sprintf("%d:%d", dev.Major, dev.Minor))
	rdev := unix.Mkdev(uint32(dev.Major), uint32(dev.Minor))
	err := unix.Mknod(path, unix.S_IFCHR|mode, int(rdev))
	if errors.Is(err, unix.EEXIST) {
		var st unix.Stat_t
		if err := unix.Lstat(path, &st); err != nil {
			return "", err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFCHR || uint64(st.Rdev) != rdev {
			return "", fmt.Errorf("%q exists, and is not the device %d:%d", path, dev.Major, dev.Minor)
		}
		return path, nil
	}
	if err != nil {
		return "", fmt.Errorf("mknod(%q): %w", path, err)
	}
	// The mode can differ from the one asked for because of the umask.
	if err := unix.Chmod(path, mode); err != nil {
		os.Remove(path)
		return "", err
	}
	return path, nil
}
