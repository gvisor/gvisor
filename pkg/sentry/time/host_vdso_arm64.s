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
	MOVD	fn+0(FP), R21
	CBNZ	R21, clone
	MOVD	runtime·vdsoClockgettimeSym(SB), R21
	CBNZ	R21, clone
	// There is no clock_gettime function. Return pid 0 and errno 0, which
	// clone does not return in the parent.
	MOVD	ZR, pid+40(FP)
	MOVD	ZR, errno+48(FP)
	RET

clone:
	MOVD	prog+24(FP), R19
	MOVD	ts+32(FP), R20
	MOVD	flags+8(FP), R0
	MOVD	stack+16(FP), R1
	MOVD	ZR, R2	// parent_tid
	MOVD	ZR, R3	// tls
	MOVD	ZR, R4	// child_tid
	MOVD	$220, R8	// SYS_clone
	SVC
	CBZ	R0, child
	CMN	$4095, R0
	BCC	ok
	MOVD	ZR, pid+40(FP)
	NEG	R0, R0
	MOVD	R0, errno+48(FP)
	RET
ok:
	MOVD	R0, pid+40(FP)
	MOVD	ZR, errno+48(FP)
	RET

child:
	// The child runs on its own stack, with all signals blocked. It must not
	// use any Go state.
	MOVD	$38, R0	// PR_SET_NO_NEW_PRIVS
	MOVD	$1, R1
	MOVD	ZR, R2
	MOVD	ZR, R3
	MOVD	ZR, R4
	MOVD	$167, R8	// SYS_prctl
	SVC
	MOVD	$PROBE_NO_NEW_PRIVS_FAILED, R9
	CBNZ	R0, exit

	MOVD	$1, R0	// SECCOMP_SET_MODE_FILTER
	MOVD	ZR, R1
	MOVD	R19, R2
	MOVD	$277, R8	// SYS_seccomp
	SVC
	MOVD	$PROBE_FILTER_FAILED, R9
	CBNZ	R0, exit

	MOVD	$1, R0	// CLOCK_MONOTONIC
	MOVD	R20, R1
	BL	(R21)
	MOVD	$PROBE_READS_CLOCK, R9
	CBZW	R0, exit
	MOVD	$PROBE_SYSCALL, R9
	CMNW	$1, R0	// -EPERM
	BEQ	exit
	MOVD	$PROBE_CLOCK_FAILED, R9

exit:
	MOVD	R9, R0
	MOVD	$94, R8	// SYS_exit_group
	SVC
	B	exit
