// Copyright 2018 The gVisor Authors.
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

package fsutil

import (
	"bytes"
	"os"
	"strconv"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostos"
	"gvisor.dev/gvisor/pkg/syserr"
)

// UnixDirentMaxSize is the maximum size of unix.Dirent in bytes.
var UnixDirentMaxSize = int(unsafe.Sizeof(unix.Dirent{}))

// SupportsProcXattrs reports whether the host allows *xattrat(2) with
// procFD, a handle to the procfs fd directory. Call it at startup, while host
// procfs is mounted and before installing the process's seccomp filter.
func SupportsProcXattrs(procFD int) bool {
	if procFD < 0 {
		return false
	}
	if ver, err := hostos.KernelVersion(); err != nil || ver.LessThan(6, 13) {
		return false
	}
	// An inherited seccomp filter can kill the process instead of returning
	// an errno. Only probe when procfs confirms that there is no filter.
	status, err := os.ReadFile("/proc/self/status")
	if err != nil || !seccompDisabled(status) {
		return false
	}
	// With lookup flags zero, an empty pathname fails without accessing a file.
	// Check each syscall so a missing syscall selects the legacy mode.
	const name = "user.gvisor_probe"
	if _, err := procXattr(unix.SYS_GETXATTRAT, procFD, "", name, nil, 0); err != unix.ENOENT {
		return false
	}
	if _, err := procXattr(unix.SYS_SETXATTRAT, procFD, "", name, nil, 0); err != unix.ENOENT {
		return false
	}
	if _, err := listProcXattr(procFD, "", nil); err != unix.ENOENT {
		return false
	}
	return removeProcXattr(procFD, "", name) == unix.ENOENT
}

func seccompDisabled(status []byte) bool {
	for line := range bytes.Lines(status) {
		if value, ok := bytes.CutPrefix(line, []byte("Seccomp:")); ok {
			return bytes.Equal(bytes.TrimSpace(value), []byte("0"))
		}
	}
	return false
}

// GetProcXattr reads a file's xattr through its procfs magic link.
func GetProcXattr(procFD, fd int, name string, value []byte) (int, error) {
	return procXattr(unix.SYS_GETXATTRAT, procFD, strconv.Itoa(fd), name, value, 0)
}

// SetProcXattr sets a file's xattr through its procfs magic link.
func SetProcXattr(procFD, fd int, name string, value []byte, flags uint32) error {
	_, err := procXattr(unix.SYS_SETXATTRAT, procFD, strconv.Itoa(fd), name, value, flags)
	return err
}

type xattrArgs struct {
	// The kernel's __aligned_u64 pointer has the size and alignment of
	// a pointer on the supported 64-bit host architectures.
	value *byte
	size  uint32
	flags uint32
}

func procXattr(sysno uintptr, procFD int, path, name string, value []byte, flags uint32) (int, error) {
	pathPtr, err := unix.BytePtrFromString(path)
	if err != nil {
		return 0, err
	}
	namePtr, err := unix.BytePtrFromString(name)
	if err != nil {
		return 0, err
	}
	args := xattrArgs{
		value: unsafe.SliceData(value),
		size:  uint32(len(value)),
		flags: flags,
	}
	n, _, errno := unix.Syscall6(sysno, uintptr(procFD), uintptr(unsafe.Pointer(pathPtr)), 0, uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(&args)), unsafe.Sizeof(args))
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}

// ListProcXattr lists a file's xattrs through its procfs magic link.
func ListProcXattr(procFD, fd int, value []byte) (int, error) {
	return listProcXattr(procFD, strconv.Itoa(fd), value)
}

func listProcXattr(procFD int, name string, value []byte) (int, error) {
	path, err := unix.BytePtrFromString(name)
	if err != nil {
		return 0, err
	}
	n, _, errno := unix.Syscall6(unix.SYS_LISTXATTRAT, uintptr(procFD), uintptr(unsafe.Pointer(path)), 0, uintptr(unsafe.Pointer(unsafe.SliceData(value))), uintptr(len(value)), 0)
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}

// RemoveProcXattr removes a file's xattr through its procfs magic link.
func RemoveProcXattr(procFD, fd int, name string) error {
	return removeProcXattr(procFD, strconv.Itoa(fd), name)
}

func removeProcXattr(procFD int, pathname, name string) error {
	path, err := unix.BytePtrFromString(pathname)
	if err != nil {
		return err
	}
	namePtr, err := unix.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, errno := unix.Syscall6(unix.SYS_REMOVEXATTRAT, uintptr(procFD), uintptr(unsafe.Pointer(path)), 0, uintptr(unsafe.Pointer(namePtr)), 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// Utimensat is a convenience wrapper to make the utimensat(2) syscall. It
// additionally handles empty name.
func Utimensat(dirFd int, name string, times [2]unix.Timespec, flags int) error {
	// utimensat(2) doesn't accept empty name, instead name must be nil to make it
	// operate directly on 'dirFd' unlike other *at syscalls.
	var namePtr unsafe.Pointer
	if name != "" {
		nameBytes, err := unix.BytePtrFromString(name)
		if err != nil {
			return err
		}
		namePtr = unsafe.Pointer(nameBytes)
	}

	timesPtr := unsafe.Pointer(&times[0])

	if _, _, errno := unix.Syscall6(
		unix.SYS_UTIMENSAT,
		uintptr(dirFd),
		uintptr(namePtr),
		uintptr(timesPtr),
		uintptr(flags),
		0,
		0); errno != 0 {

		return syserr.FromHost(errno).ToError()
	}
	return nil
}

// RenameAt2 is a convenience wrapper to make the renameat syscall.
func RenameAt2(oldDirFD int, oldName string, newDirFD int, newName string, flags uint32) error {
	var oldNamePtr unsafe.Pointer
	if oldName != "" {
		nameBytes, err := unix.BytePtrFromString(oldName)
		if err != nil {
			return err
		}
		oldNamePtr = unsafe.Pointer(nameBytes)
	}
	var newNamePtr unsafe.Pointer
	if newName != "" {
		nameBytes, err := unix.BytePtrFromString(newName)
		if err != nil {
			return err
		}
		newNamePtr = unsafe.Pointer(nameBytes)
	}

	if _, _, errno := unix.Syscall6(
		unix.SYS_RENAMEAT2,
		uintptr(oldDirFD),
		uintptr(oldNamePtr),
		uintptr(newDirFD),
		uintptr(newNamePtr),
		uintptr(flags),
		0); errno != 0 {

		return syserr.FromHost(errno).ToError()
	}
	return nil
}

// ParseDirents parses dirents from buf. buf must have been populated by
// getdents64(2) syscall. It calls the handleDirent callback for each dirent.
func ParseDirents(buf []byte, handleDirent DirentHandler) {
	for len(buf) > 0 {
		// Interpret the buf populated by unix.Getdents as unix.Dirent.
		dirent := *(*unix.Dirent)(unsafe.Pointer(&buf[0]))

		// Extract the name from buf, since len(unix.Dirent.Name) == 256 is
		// incorrect in general. The name is null-terminated.
		nameBuf := buf[unsafe.Offsetof(dirent.Name):dirent.Reclen]
		nameLen := bytes.IndexByte(nameBuf, 0)
		name := string(nameBuf[:nameLen])

		// Advance buf for the next dirent.
		buf = buf[dirent.Reclen:]

		// Skip `.` and `..` entries. It is anyways ignored by the client. We also
		// don't want to leak information about `..`.
		if name == "." || name == ".." {
			continue
		}

		// Deliver results to caller.
		handleDirent(dirent.Ino, dirent.Off, dirent.Type, name, dirent.Reclen)
	}
}
