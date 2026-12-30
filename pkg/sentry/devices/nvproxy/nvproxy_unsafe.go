// Copyright 2023 The gVisor Authors.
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

package nvproxy

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/gohacks"
)

// hostIoctlFn issues ioctl(2) on a host file of the frontend devices, for
// the requests of hostIoctl. The requests in save_restore_unsafe.go are
// issued without it. It is not synchronized: no ioctl can run while it is
// set.
var hostIoctlFn = func(fd int32, cmd uintptr, arg unsafe.Pointer) (uintptr, unix.Errno) {
	n, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), cmd, uintptr(arg))
	return n, errno
}

// hostIoctl calls hostIoctlFn with a pointer to params as the argument.
// params does not escape.
func hostIoctl[Params any](fd int32, cmd uintptr, params *Params) (uintptr, unix.Errno) {
	n, errno := hostIoctlFn(fd, cmd, gohacks.Noescape(unsafe.Pointer(params)))
	runtime.KeepAlive(params)
	return n, errno
}

func p64FromPtr(ptr unsafe.Pointer) nvgpu.P64 {
	return nvgpu.P64(uint64(uintptr(ptr)))
}
