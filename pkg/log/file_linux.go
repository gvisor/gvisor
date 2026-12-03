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

//go:build linux

package log

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

var (
	errInvalidFileType = errors.New("log destination must be a regular file or /dev/null")
	errKernelFS        = errors.New("log destination is on a kernel-control filesystem")
	errSymlink         = errors.New("symlinks and magic links are not followed for log files")
)

// Filesystem magic numbers from <linux/magic.h> that golang.org/x/sys/unix
// does not define.
const (
	configfsMagic  = 0x62656570
	fuseCtlMagic   = 0x65735543
	mqueueMagic    = 0x19800202
	rpcPipeFSMagic = 0x67596969
)

var nullDev = unix.Mkdev(1, 3)

// openLogFile opens logPath for logging. See OpenFile for the rules that
// logPath must follow.
func openLogFile(logPath string, flags int) (*os.File, error) {
	if strings.HasSuffix(logPath, "/") || strings.HasSuffix(logPath, "/.") {
		return nil, unix.EISDIR
	}
	if isStandardStreamPath(logPath) {
		f, err := os.OpenFile(filepath.Clean(logPath), flags&^(os.O_CREATE|os.O_EXCL)|unix.O_NOCTTY|unix.O_NONBLOCK, 0644)
		if err != nil {
			return nil, err
		}
		if fi, err := f.Stat(); err != nil || !isAllowedStreamMode(fi.Mode()) {
			f.Close()
			if err == nil {
				err = errInvalidFileType
			}
			return nil, err
		}
		if flags&unix.O_NONBLOCK == 0 {
			if _, err := unix.FcntlInt(f.Fd(), unix.F_SETFL, flags); err != nil {
				f.Close()
				return nil, err
			}
		}
		return f, nil
	}

	dir, base := filepath.Split(logPath)
	if dir == "" {
		dir = "."
	} else {
		dir = strings.TrimRight(dir, "/")
		if dir == "" {
			dir = "/"
		}
	}
	if base == "" || base == "." || base == ".." {
		return nil, unix.EISDIR
	}

	dirFD, err := openLogDirFD(dir, flags&os.O_CREATE != 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dirFD)

	// Reject kernel-control filesystems on the parent and probe an existing
	// leaf with O_PATH before opening for I/O so open() side effects are never
	// triggered on mountpoint leaves (e.g. procfs/sysfs/devices).
	if err := ValidateFS(dirFD); err != nil {
		return nil, err
	}
	const resolveFlags = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS
	probeHow := unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: resolveFlags,
	}

	var (
		fd   int
		mode uint32
	)
	for attempt := 0; attempt < 2; attempt++ {
		probeFD, err := openat2Log(dirFD, base, &probeHow)
		var missing bool
		switch {
		case err == nil:
			pMode, valErr := validateLogFile(probeFD)
			_ = unix.Close(probeFD)
			if valErr != nil {
				if pMode == unix.S_IFDIR && flags&(unix.O_WRONLY|unix.O_RDWR) != 0 {
					return nil, unix.EISDIR
				}
				return nil, valErr
			}
		case errors.Is(err, unix.ENOENT):
			missing = true
		default:
			return nil, err
		}

		// O_TRUNC is applied after validation. O_NONBLOCK keeps the open from
		// blocking if a FIFO races in after the O_PATH probe; it is cleared below.
		how := unix.OpenHow{
			Flags:   uint64(flags&^os.O_TRUNC | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY),
			Resolve: resolveFlags,
		}
		if missing && flags&os.O_CREATE != 0 && flags&os.O_EXCL == 0 {
			how.Flags |= unix.O_EXCL
		}
		// openat2 rejects a nonzero mode unless O_CREAT is set.
		if flags&os.O_CREATE != 0 {
			how.Mode = 0644
		}
		fd, err = openat2Log(dirFD, base, &how)
		if err != nil {
			if attempt == 0 && missing && errors.Is(err, unix.EEXIST) && flags&os.O_EXCL == 0 {
				continue
			}
			return nil, err
		}
		mode, err = validateLogFile(fd)
		if err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
		break
	}

	if flags&unix.O_NONBLOCK == 0 {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFL, flags); err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
	}
	// open(2) ignores O_TRUNC on non-regular files; ftruncate does not.
	if flags&os.O_TRUNC != 0 && mode == unix.S_IFREG {
		for {
			err = unix.Ftruncate(fd, 0)
			if err != unix.EINTR {
				break
			}
		}
		if err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
	}
	return os.NewFile(uintptr(fd), logPath), nil
}

func openat2Log(dirFD int, path string, how *unix.OpenHow) (int, error) {
	var (
		fd  int
		err error
	)
	for {
		fd, err = unix.Openat2(dirFD, path, how)
		if err != unix.EINTR {
			break
		}
	}
	switch err {
	case nil:
		return fd, nil
	case unix.ELOOP:
		return -1, fmt.Errorf("%w: %w", errSymlink, err)
	case unix.ENOSYS:
		return -1, fmt.Errorf("openat2(2) is unavailable (Linux 5.6 or later is required): %w", err)
	default:
		return -1, err
	}
}

func openLogDirFD(dir string, create bool) (int, error) {
	const dirFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC
	fd, err := unix.Open(dir, dirFlags, 0)
	if err == unix.ENOENT && create {
		if mkErr := os.MkdirAll(dir, 0755); mkErr != nil {
			return -1, fmt.Errorf("creating parent directory %q: %w", dir, mkErr)
		}
		fd, err = unix.Open(dir, dirFlags, 0)
	}
	if err != nil {
		return -1, fmt.Errorf("opening parent directory %q: %w", dir, err)
	}
	return fd, nil
}

func isStandardStreamPath(path string) bool {
	if strings.Contains(path, "..") {
		return false
	}
	switch filepath.Clean(path) {
	case "/dev/stdout", "/dev/stderr",
		"/dev/fd/1", "/dev/fd/2",
		"/proc/self/fd/1", "/proc/self/fd/2",
		"/proc/thread-self/fd/1", "/proc/thread-self/fd/2":
		return true
	}
	return false
}

func isAllowedStreamMode(m os.FileMode) bool {
	return m.IsRegular() || m&os.ModeNamedPipe != 0 || m&os.ModeCharDevice != 0 || m&os.ModeSocket != 0
}

// validateLogFile returns the file type of fd. It returns an error if fd does
// not refer to a regular file or /dev/null, or if it is on a kernel-control
// filesystem.
func validateLogFile(fd int) (uint32, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return 0, err
	}
	mode := st.Mode & unix.S_IFMT
	switch {
	case mode == unix.S_IFREG:
	case mode == unix.S_IFCHR && st.Rdev == nullDev:
	case mode == unix.S_IFLNK:
		return mode, fmt.Errorf("%w: %w", errSymlink, unix.ELOOP)
	default:
		return mode, errInvalidFileType
	}
	if err := ValidateFS(fd); err != nil {
		return 0, err
	}
	return mode, nil
}

// ValidateFS returns an error if fd refers to a file on a kernel-control
// filesystem. The check uses a denylist and is not exhaustive.
func ValidateFS(fd int) error {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return err
	}
	switch uint32(fs.Type) {
	case unix.AAFS_MAGIC, unix.ANON_INODE_FS_MAGIC, unix.AUTOFS_SUPER_MAGIC,
		unix.BDEVFS_MAGIC, unix.BINDERFS_SUPER_MAGIC, unix.BINFMTFS_MAGIC,
		unix.BPF_FS_MAGIC, unix.CGROUP_SUPER_MAGIC, unix.CGROUP2_SUPER_MAGIC,
		unix.DAXFS_MAGIC, unix.DEBUGFS_MAGIC, unix.DEVMEM_MAGIC,
		unix.DEVPTS_SUPER_MAGIC, unix.DMA_BUF_MAGIC, unix.EFIVARFS_MAGIC,
		unix.GUEST_MEMFD_MAGIC, unix.HUGETLBFS_MAGIC, unix.NSFS_MAGIC,
		unix.OPENPROM_SUPER_MAGIC, unix.PID_FS_MAGIC, unix.PROC_SUPER_MAGIC,
		unix.PSTOREFS_MAGIC, unix.RDTGROUP_SUPER_MAGIC, unix.SECRETMEM_MAGIC,
		unix.SECURITYFS_MAGIC, unix.SELINUX_MAGIC, unix.SMACK_MAGIC,
		unix.SOCKFS_MAGIC, unix.SYSFS_MAGIC, unix.TRACEFS_MAGIC,
		unix.USBDEVICE_SUPER_MAGIC, unix.XENFS_SUPER_MAGIC,
		configfsMagic, fuseCtlMagic, mqueueMagic, rpcPipeFSMagic:
		return errKernelFS
	}
	return nil
}
