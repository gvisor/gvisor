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

package systrap

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

// TestInjectedSyscallFault checks that an injected system call fails, instead
// of retrying forever, if the stub thread faults.
func TestInjectedSyscallFault(t *testing.T) {
	th := newTestStub(t)
	regs := createSyscallRegs(&th.initRegs, unix.SYS_GETPID)
	// Nothing is mapped at address 0.
	regs.SetInstructionPointer(0)
	if _, _, err := th.syscall(&regs); !errors.Is(err, errStubFault) {
		t.Errorf("injected system call at address 0: got error %v, want %v", err, errStubFault)
	}
}
