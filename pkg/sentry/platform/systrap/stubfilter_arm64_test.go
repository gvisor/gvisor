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

//go:build arm64
// +build arm64

package systrap

import (
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/platform/systrap/stubfilter"
)

// testBadArch is a compat architecture.
const testBadArch = unix.AUDIT_ARCH_ARM

// setStubExpectedPPID sets the PPID that a new stub process expects.
func setStubExpectedPPID(regs *arch.Registers, ppid uint64) {
	regs.Regs[7] = ppid
}

// archStubPrograms returns nothing for arm64.
func archStubPrograms(stubfilter.StubLayout) []stubProgram {
	return nil
}

// archStubSyscalls returns no system calls: the arm64 sysmsg code has no
// arch-specific system calls.
func archStubSyscalls() []stubSyscall {
	return nil
}

// TestStubFilterRestartArgs checks that only a guest system call with a
// restart code as its first argument returns that code in SECCOMP_RET_DATA.
func TestStubFilterRestartArgs(t *testing.T) {
	f := compileStubFilters(t, testLayout(testMaxUserAddr, testStubStart))
	arg := func(code unix.Errno) uint64 { return uint64(-int64(code)) }
	for _, code := range []unix.Errno{ERESTARTSYS, ERESTARTNOHAND, ERESTART_RESTARTBLOCK} {
		zeroExtended := uint64(uint32(arg(code)))
		for _, c := range []struct {
			arg0 uint64
			want uint32
		}{
			{zeroExtended, trap | uint32(code) | restartArgZeroExtended},
			{arg(code), trap | uint32(code)},
			{0xaaaa*test4GiB | zeroExtended, trap | uint32(code)},
		} {
			for _, stack := range [][]string{{progSysmsg}, stackFutexSysmsg, stackSysmsg} {
				got := f.runStack(t, stack, unix.SYS_EVENTFD2, testGuestIP, [6]uint64{c.arg0})
				if got != c.want {
					t.Errorf("%v: first argument %#x: got %#x, want %#x", stack, c.arg0, got, c.want)
				}
			}
		}
	}

	restart := [6]uint64{arg(ERESTARTSYS)}
	checkStubFilterCases(t, []stubFilterCase{
		{progSysmsg, "guest_eintr", unix.SYS_EVENTFD2, testGuestIP, [6]uint64{arg(unix.EINTR)}, trap},
		{progSysmsg, "guest_restartnointr", unix.SYS_EVENTFD2, testGuestIP, [6]uint64{arg(ERESTARTNOINTR)}, trap},
		{progSysmsg, "guest_lower_upper32", unix.SYS_RT_SIGRETURN, testSysmsgIP - test4GiB, restart, trap | uint32(ERESTARTSYS)},
		{progSysmsg, "init_same_upper32", unix.SYS_RT_SIGRETURN, testInitIP, restart, trap | uint32(ERESTARTSYS)},
		{progSysmsg, "stub", unix.SYS_RT_SIGRETURN, testSysmsgIP, restart, allow},
		{progSysmsg, "stub_sched_yield", unix.SYS_SCHED_YIELD, testSysmsgIP, restart, trap},
		{progSysmsg, "stub_higher_upper32", unix.SYS_RT_SIGRETURN, testStubStart + test4GiB, restart, allow},
	})
}
