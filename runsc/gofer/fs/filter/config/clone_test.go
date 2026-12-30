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

// The rules for MSAN builds permit set_robust_list.
//go:build !msan

package config

import (
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/seccomp"
)

// TestCgoSyscalls verifies the syscalls which cgo adds to the rules, and that
// a thread can be created only with the clone calls of the Go runtime and, if
// cgo is enabled, of musl.
func TestCgoSyscalls(t *testing.T) {
	// musl pthread_create supplies TID and TLS pointers in both supported ABIs.
	const pthreadFlags = unix.CLONE_VM | unix.CLONE_FS | unix.CLONE_FILES |
		unix.CLONE_SIGHAND | unix.CLONE_THREAD | unix.CLONE_SYSVSEM |
		unix.CLONE_SETTLS | unix.CLONE_PARENT_SETTID |
		unix.CLONE_CHILD_CLEARTID | unix.CLONE_DETACHED
	goFlags := uint64(unix.CLONE_VM | unix.CLONE_FS | unix.CLONE_FILES |
		unix.CLONE_SIGHAND | unix.CLONE_THREAD | unix.CLONE_SYSVSEM)
	if seccomp.LINUX_AUDIT_ARCH == linux.AUDIT_ARCH_X86_64 {
		goFlags |= unix.CLONE_SETTLS
	}
	for _, cgo := range []bool{false, true} {
		compiled := compileFilter(t, Options{CgoEnabled: cgo})
		for _, tc := range []struct {
			name    string
			sysno   uintptr
			args    [6]uint64
			allowed bool
		}{
			{"Go thread", unix.SYS_CLONE, [6]uint64{goFlags, 0x1000}, true},
			{"pthread", unix.SYS_CLONE, [6]uint64{pthreadFlags, 0x1000, 0x2000, 0x3000, 0x4000}, cgo},
			{"process", unix.SYS_CLONE, [6]uint64{pthreadFlags &^ unix.CLONE_THREAD, 0x1000, 0x2000, 0x3000, 0x4000}, false},
			{"namespace", unix.SYS_CLONE, [6]uint64{pthreadFlags | unix.CLONE_NEWUSER, 0x1000, 0x2000, 0x3000, 0x4000}, false},
			{"exit signal", unix.SYS_CLONE, [6]uint64{pthreadFlags | uint64(unix.SIGCHLD), 0x1000, 0x2000, 0x3000, 0x4000}, false},
			// The syscalls with which glibc creates and registers threads.
			{"clone3", unix.SYS_CLONE3, [6]uint64{0x1000, 88}, false},
			{"rseq", unix.SYS_RSEQ, [6]uint64{0x1000, 32}, false},
			{"set_robust_list", unix.SYS_SET_ROBUST_LIST, [6]uint64{0x1000, 24}, false},
			{"brk", unix.SYS_BRK, [6]uint64{0x1000}, cgo},
			{"mprotect PROT_READ|PROT_WRITE", unix.SYS_MPROTECT, [6]uint64{0x1000, 4096, unix.PROT_READ | unix.PROT_WRITE}, cgo || isInstrumentationEnabled()},
			{"mprotect PROT_READ", unix.SYS_MPROTECT, [6]uint64{0x1000, 4096, unix.PROT_READ}, isInstrumentationEnabled()},
			// The futex calls of the Go runtime set uaddr2 to 0. Those of musl
			// leave any value in its register.
			{"futex Go wait", unix.SYS_FUTEX, [6]uint64{0x1000, linux.FUTEX_WAIT | linux.FUTEX_PRIVATE_FLAG, 1}, true},
			{"futex musl wait", unix.SYS_FUTEX, [6]uint64{0x1000, linux.FUTEX_WAIT | linux.FUTEX_PRIVATE_FLAG, 1, 0, 0x2000}, cgo},
			{"futex musl wake", unix.SYS_FUTEX, [6]uint64{0x1000, linux.FUTEX_WAKE | linux.FUTEX_PRIVATE_FLAG, 1, 0x3000, 0x2000}, cgo},
			{"futex musl non-private wait", unix.SYS_FUTEX, [6]uint64{0x1000, linux.FUTEX_WAIT, 1, 0, 0x2000}, cgo},
			{"futex musl non-private wake", unix.SYS_FUTEX, [6]uint64{0x1000, linux.FUTEX_WAKE, 1, 0x3000, 0x2000}, cgo},
			{"futex requeue", unix.SYS_FUTEX, [6]uint64{0x1000, linux.FUTEX_REQUEUE | linux.FUTEX_PRIVATE_FLAG, 1, 1, 0x2000}, false},
		} {
			if allowed := filterAllows(t, compiled, tc.sysno, tc.args); allowed != tc.allowed {
				t.Errorf("cgo=%t %s: allowed=%t, want %t", cgo, tc.name, allowed, tc.allowed)
			}
		}
	}
}
