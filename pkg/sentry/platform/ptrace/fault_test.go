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

package ptrace

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/seccomp"
)

// newTestStub creates a stub process for the test. Its exit does not kill this
// process. The current OS thread stays locked until the end of the test.
func newTestStub(t *testing.T) *thread {
	t.Helper()
	if _, err := New(); err != nil {
		t.Fatalf("cannot create platform: %v", err)
	}
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)
	th, err := attachedThread(0, seccomp.KillThread)
	if err != nil {
		t.Fatalf("cannot create stub: %v", err)
	}
	t.Cleanup(th.destroy)
	return th
}

// TestInjectedSyscallFault checks that an injected system call panics, instead
// of retrying forever, if the stub thread faults.
func TestInjectedSyscallFault(t *testing.T) {
	th := newTestStub(t)
	regs := createSyscallRegs(&th.initRegs, unix.SYS_GETPID)
	// Nothing is mapped at address 0.
	regs.SetInstructionPointer(0)
	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("injected system call at address 0 did not panic")
		}
		if msg, want := fmt.Sprint(r), "faulted"; !strings.Contains(msg, want) {
			t.Errorf("got panic %q, want it to contain %q", msg, want)
		}
	}()
	th.syscall(&regs)
}

// TestInjectedSyscallOtherSIGSEGV checks that SIGSEGV from another sender
// (tgkill) does not fail an injected system call.
func TestInjectedSyscallOtherSIGSEGV(t *testing.T) {
	th := newTestStub(t)
	if err := unix.Tgkill(int(th.tgid), int(th.tid), unix.SIGSEGV); err != nil {
		t.Fatalf("cannot send SIGSEGV: %v", err)
	}
	regs := createSyscallRegs(&th.initRegs, unix.SYS_GETPID)
	pid, err := th.syscall(&regs)
	if err != nil {
		t.Fatalf("cannot inject getpid after a SIGSEGV from tgkill: %v", err)
	}
	if want := uintptr(th.tgid); pid != want {
		t.Errorf("injected getpid: got %d, want %d", pid, want)
	}
}
