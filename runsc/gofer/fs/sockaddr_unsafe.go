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

package fs

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// pathSockaddr returns the address of the host socket at path, and the size of
// the address.
//
// Unlike unix.SockaddrUnix, it uses all the bytes of the address, and it never
// returns an abstract address: a leading '@' is part of the path, and a path
// that contains a NUL byte is an error.
func pathSockaddr(path string) (*unix.RawSockaddrUnix, uintptr, error) {
	sa := &unix.RawSockaddrUnix{Family: unix.AF_UNIX}
	if path == "" || len(path) > len(sa.Path) || strings.IndexByte(path, 0) >= 0 {
		return nil, 0, unix.EINVAL
	}
	for i := range len(path) {
		sa.Path[i] = int8(path[i])
	}
	size := unsafe.Offsetof(sa.Path) + uintptr(len(path))
	if len(path) < len(sa.Path) {
		size++ // The terminating NUL byte. It is optional.
	}
	return sa, size, nil
}

// bindPath binds sock to path.
func bindPath(sock int, path string) error {
	return sockaddrSyscall(unix.SYS_BIND, sock, path)
}

// connectPath connects sock to the host socket at path.
func connectPath(sock int, path string) error {
	return sockaddrSyscall(unix.SYS_CONNECT, sock, path)
}

func sockaddrSyscall(sysno uintptr, sock int, path string) error {
	sa, size, err := pathSockaddr(path)
	if err != nil {
		return err
	}
	if _, _, errno := unix.Syscall(sysno, uintptr(sock), uintptr(unsafe.Pointer(sa)), size); errno != 0 {
		return errno
	}
	return nil
}
