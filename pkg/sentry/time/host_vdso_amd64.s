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

#include "textflag.h"

// Exit statuses of the probe process; see host_vdso_unsafe.go.
#define PROBE_READS_CLOCK 0
#define PROBE_SYSCALL 1
#define PROBE_NO_NEW_PRIVS_FAILED 2
#define PROBE_FILTER_FAILED 3
#define PROBE_CLOCK_FAILED 4

// func probeClone(fn, flags, stack uintptr, prog *linux.SockFprog, ts *unix.Timespec) (pid, errno uintptr)
TEXT ·probeClone(SB),NOSPLIT|NOFRAME,$0-56
	// The child keeps these in registers that the system calls and the VDSO
	// preserve.
	MOVQ	fn+0(FP), BX
	CMPQ	BX, $0
	JNE	clone
	MOVQ	runtime·vdsoClockgettimeSym(SB), BX
	CMPQ	BX, $0
	JNE	clone
	// There is no clock_gettime function. Return pid 0 and errno 0, which
	// clone does not return in the parent.
	MOVQ	$0, pid+40(FP)
	MOVQ	$0, errno+48(FP)
	RET

clone:
	MOVQ	prog+24(FP), R12
	MOVQ	ts+32(FP), R13
	MOVQ	flags+8(FP), DI
	MOVQ	stack+16(FP), SI
	MOVQ	$0, DX	// parent_tid
	MOVQ	$0, R10	// child_tid
	MOVQ	$0, R8	// tls
	MOVQ	$56, AX	// SYS_clone
	SYSCALL
	CMPQ	AX, $0
	JEQ	child
	CMPQ	AX, $0xfffffffffffff001
	JLS	ok
	MOVQ	$0, pid+40(FP)
	NEGQ	AX
	MOVQ	AX, errno+48(FP)
	RET
ok:
	MOVQ	AX, pid+40(FP)
	MOVQ	$0, errno+48(FP)
	RET

child:
	// The child runs on its own stack, with all signals blocked. It must not
	// use any Go state.
	MOVQ	$38, DI	// PR_SET_NO_NEW_PRIVS
	MOVQ	$1, SI
	MOVQ	$0, DX
	MOVQ	$0, R10
	MOVQ	$0, R8
	MOVQ	$157, AX	// SYS_prctl
	SYSCALL
	MOVQ	$PROBE_NO_NEW_PRIVS_FAILED, DI
	TESTQ	AX, AX
	JNE	exit

	MOVQ	$1, DI	// SECCOMP_SET_MODE_FILTER
	MOVQ	$0, SI
	MOVQ	R12, DX
	MOVQ	$317, AX	// SYS_seccomp
	SYSCALL
	MOVQ	$PROBE_FILTER_FAILED, DI
	TESTQ	AX, AX
	JNE	exit

	MOVQ	$1, DI	// CLOCK_MONOTONIC
	MOVQ	R13, SI
	ANDQ	$~15, SP
	CALL	BX
	MOVQ	$PROBE_READS_CLOCK, DI
	CMPL	AX, $0
	JEQ	exit
	MOVQ	$PROBE_SYSCALL, DI
	CMPL	AX, $-1	// -EPERM
	JEQ	exit
	MOVQ	$PROBE_CLOCK_FAILED, DI

exit:
	MOVQ	$231, AX	// SYS_exit_group
	SYSCALL
	JMP	exit
