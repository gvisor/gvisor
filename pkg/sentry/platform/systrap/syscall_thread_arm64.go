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

//go:build arm64
// +build arm64

package systrap

import (
	"fmt"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
)

// syscallStubMessageOffset is the offset of the stub message in the syscall
// thread message. It is passed to the stub in a register, since the page size
// is only known at runtime on arm64.
var syscallStubMessageOffset = uintptr(hostarch.PageSize)

func (t *syscallThread) detach() (err error) {
	p := t.thread
	released := false
	defer func() {
		if !released {
			p.terminateTraced()
		}
	}()

	// The syscall thread can't handle any signals and doesn't expect to
	// receive anything.
	if err := t.maskAllSignalsAttached(); err != nil {
		return err
	}

	regs := p.initRegs
	regs.Sp = 0
	regs.Regs[12] = uint64(t.stubAddr)
	regs.Regs[13] = uint64(t.sentryMessage.state + 1)
	regs.Regs[19] = uint64(t.stubAddr + syscallStubMessageOffset)
	if t.seccompNotify.Load() >= 0 {
		regs.Regs[9] = _RUN_SECCOMP_LOOP
	} else {
		regs.Regs[9] = _RUN_SYSCALL_LOOP
	}
	// Skip the syscall instruction.
	regs.Pc += arch.SyscallWidth
	if err := p.setRegs(&regs); err != nil {
		return fmt.Errorf("ptrace set regs failed: %w", err)
	}
	if err := p.detachSignal(unix.SIGSTOP); err != nil {
		return err
	}
	released = true
	return t.resumeDetached()
}
