// Copyright 2022 The gVisor Authors.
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

// Package fsutil contains filesystem utilities that can be shared between the
// sentry and other sandbox components.
package fsutil

import (
	"strconv"

	"golang.org/x/sys/unix"
)

// SelfFilestorePrefix is the prefix of the self filestore file name.
const SelfFilestorePrefix = ".gvisor.filestore."

// AutofsSuperMagic is the statfs(2) f_type value for autofs filesystems.
const AutofsSuperMagic = 0x0187

// ControlFDHint describes the parent directory and caller capabilities when
// opening a control FD. When UsePath is set, OpenControlFD keeps O_PATH for
// regular files and ordinary directories without extra syscalls while still
// triggering direct and indirect autofs mounts.
type ControlFDHint struct {
	// UsePath enables O_PATH control FDs for regular files and ordinary
	// directories. When false, OpenControlFD falls back to O_RDONLY|O_NONBLOCK
	// with O_PATH fallback for unreadable/special files.
	UsePath bool

	// HasParent reports whether ParentDevMajor, ParentDevMinor, and
	// ParentIsAutofs are populated from the parent directory.
	HasParent      bool
	ParentDevMajor uint32
	ParentDevMinor uint32
	ParentIsAutofs bool

	// CanFstatfs reports whether the caller's seccomp policy permits fstatfs(2).
	CanFstatfs bool
}

// IsAutofs reports whether fd resides on an autofs filesystem.
func IsAutofs(fd int) bool {
	var statFS unix.Statfs_t
	return unix.Fstatfs(fd, &statFS) == nil && statFS.Type == AutofsSuperMagic
}

// Fstatx retrieves metadata for an open file, including an O_PATH FD.
func Fstatx(fd int, stat *unix.Statx_t) error {
	return unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS|unix.STATX_BTIME, stat)
}

func reopenAutomountDir(fd int, open func(flags int) (int, error), stat *unix.Statx_t) (int, error) {
	// Trigger the automount by name. O_DIRECTORY prevents an I/O open if
	// the name is replaced by a regular file.
	unix.Close(fd)
	fd, err := open(unix.O_RDONLY | unix.O_NONBLOCK | unix.O_DIRECTORY)
	if err != nil && err != unix.ENOENT {
		// The mounted directory may allow search but not reading.
		fd, err = open(unix.O_PATH | unix.O_DIRECTORY)
	}
	if err != nil {
		return -1, err
	}
	if err := Fstatx(fd, stat); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// OpenControlFD opens a file for metadata operations. When hint.UsePath is
// set, regular files are never opened for I/O and ordinary directories also
// retain an O_PATH FD so cold directory lookups avoid an extra open/close
// cycle; direct and indirect autofs triggers are reopened by name to trigger
// mounting. The open callback must not follow a final symlink. If stat is
// non-nil, it is filled with the file's metadata. The returned bool reports
// whether a returned directory resides on an autofs filesystem.
func OpenControlFD(procFD int, hint ControlFDHint, open func(flags int) (int, error), stat *unix.Statx_t) (int, bool, error) {
	if !hint.UsePath {
		fd, err := open(unix.O_RDONLY | unix.O_NONBLOCK)
		if err != nil && err != unix.ENOENT {
			fd, err = open(unix.O_PATH)
		}
		if err != nil {
			return -1, false, err
		}
		if stat != nil {
			if err := Fstatx(fd, stat); err != nil {
				unix.Close(fd)
				return -1, false, err
			}
		}
		return fd, false, nil
	}

	fd, err := open(unix.O_PATH)
	if err != nil {
		return -1, false, err
	}
	var localStat unix.Statx_t
	if stat == nil {
		stat = &localStat
	}
	if err := Fstatx(fd, stat); err != nil {
		unix.Close(fd)
		return -1, false, err
	}
	mode := stat.Mode & unix.S_IFMT
	switch mode {
	case unix.S_IFDIR:
		if !hint.CanFstatfs {
			// Without fstatfs(2) (e.g. HostFSNone gofer), reopen directories by
			// name with O_DIRECTORY so both direct and indirect autofs triggers
			// mount cleanly without risking an I/O open on a regular file.
			fd, err = reopenAutomountDir(fd, open, stat)
			return fd, false, err
		}

		isAutofs := false
		triggerAutomount := stat.Attributes&unix.STATX_ATTR_AUTOMOUNT != 0
		if !triggerAutomount {
			if hint.HasParent {
				if hint.ParentIsAutofs {
					// A directory inside an indirect autofs mount may be a
					// trigger that does not advertise STATX_ATTR_AUTOMOUNT.
					isAutofs = true
					triggerAutomount = true
				} else if stat.Attributes&unix.STATX_ATTR_MOUNT_ROOT != 0 ||
					stat.Dev_major != hint.ParentDevMajor ||
					stat.Dev_minor != hint.ParentDevMinor {
					// Crossed a mount boundary; check once whether this mount
					// root is an autofs filesystem (direct or indirect root).
					isAutofs = IsAutofs(fd)
					triggerAutomount = isAutofs
				}
			} else {
				// Mount root without parent metadata: check once via fstatfs.
				isAutofs = IsAutofs(fd)
				triggerAutomount = isAutofs
			}
		}
		if !triggerAutomount {
			return fd, isAutofs, nil
		}

		fd, err = reopenAutomountDir(fd, open, stat)
		if err != nil {
			return -1, false, err
		}
		return fd, IsAutofs(fd), nil

	case unix.S_IFIFO, unix.S_IFCHR:
		// Preserve a readable FD without opening a replacement by name.
		ioFD, err := unix.Openat(procFD, strconv.Itoa(fd), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
		if err == nil {
			unix.Close(fd)
			return ioFD, false, nil
		}
		return fd, false, nil

	default:
		return fd, false, nil
	}
}

// DirentHandler is a function that handles a dirent.
type DirentHandler func(ino uint64, off int64, ftype uint8, name string, reclen uint16)

// ForEachDirent retrieves all dirents from dirfd using getdents64(2) and
// invokes handleDirent on them.
func ForEachDirent(dirfd int, handleDirent DirentHandler) error {
	if _, err := unix.Seek(dirfd, unix.SEEK_SET, 0); err != nil {
		return err
	}
	var direntsBuf [8192]byte
	for {
		n, err := unix.Getdents(dirfd, direntsBuf[:])
		if err != nil {
			return err
		}
		if n <= 0 {
			return nil
		}
		ParseDirents(direntsBuf[:n], handleDirent)
	}
}

// DirentNames retrieves all dirents from dirfd using getdents64(2) and returns
// all the recorded dirent names.
func DirentNames(dirfd int) ([]string, error) {
	var names []string
	err := ForEachDirent(dirfd, func(_ uint64, _ int64, _ uint8, name string, _ uint16) {
		names = append(names, name)
	})
	return names, err
}

// RenameAt is a convenience wrapper to make the renameat syscall.
//
// RenameAt is equivalent to RenameAt2 with a zero flags argument.
func RenameAt(oldDirFD int, oldName string, newDirFD int, newName string) error {
	return RenameAt2(oldDirFD, oldName, newDirFD, newName, 0)
}
