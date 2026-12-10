// Copyright 2021 The gVisor Authors.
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

//go:build amd64
// +build amd64

package systrap

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
)

// syscallStubMessageOffset is the offset of the stub message in the syscall
// thread message. It is hardcoded in stub_amd64.s.
const syscallStubMessageOffset = hostarch.PageSize

const syscallCompletionTrapCode = linux.SI_KERNEL

func (t *syscallThread) idleLoopRegs() arch.Registers {
	regs := t.thread.initRegs
	regs.Rsp = 0
	regs.R12 = uint64(t.stubAddr)
	regs.R13 = uint64(t.sentryMessage.state + 1)
	if t.seccompNotify.Load() >= 0 {
		regs.Rbx = _RUN_SECCOMP_LOOP
	} else {
		regs.Rbx = _RUN_SYSCALL_LOOP
	}
	// Skip the syscall instruction.
	regs.Rip += arch.SyscallWidth
	return regs
}
