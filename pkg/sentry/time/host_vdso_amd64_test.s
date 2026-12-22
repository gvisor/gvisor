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

// clock_gettime functions with the C calling convention.

// probeReadsStub returns 0 without system calls.
TEXT probeReadsStub<>(SB),NOSPLIT|NOFRAME,$0
	XORL	AX, AX
	RET

// probeSyscallStub makes the clock_gettime system call.
TEXT probeSyscallStub<>(SB),NOSPLIT|NOFRAME,$0
	MOVQ	$228, AX	// SYS_clock_gettime
	SYSCALL
	RET

// func probeReadsStubAddr() uintptr
TEXT ·probeReadsStubAddr(SB),NOSPLIT,$0-8
	MOVQ	$probeReadsStub<>(SB), AX
	MOVQ	AX, ret+0(FP)
	RET

// func probeSyscallStubAddr() uintptr
TEXT ·probeSyscallStubAddr(SB),NOSPLIT,$0-8
	MOVQ	$probeSyscallStub<>(SB), AX
	MOVQ	AX, ret+0(FP)
	RET
