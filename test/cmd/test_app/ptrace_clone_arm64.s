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

#include "textflag.h"

// func cloneHelper(flags, stack, args uintptr) int64
TEXT ·cloneHelper(SB), NOSPLIT, $0-32
	MOVD flags+0(FP), R0
	MOVD stack+8(FP), R1
	MOVD $0, R2
	MOVD $0, R3
	MOVD $0, R4
	MOVD args+16(FP), R9
	MOVD $220, R8 // SYS_clone
	SVC
	CBZ R0, child
	MOVD R0, ret+24(FP)
	RET

child:
	MOVD R9, R19
	MOVD $172, R8 // SYS_getpid
	SVC
	MOVW R0, 64(R19)

write_ready:
	MOVD 0(R19), R0
	ADD $64, R19, R1
	MOVD $4, R2
	MOVD $64, R8 // SYS_write
	SVC
	CMP $-4, R0 // -EINTR
	BEQ write_ready
	CMP $4, R0
	BNE fail

read_go:
	MOVD 8(R19), R0
	ADD $64, R19, R1
	MOVD $1, R2
	MOVD $63, R8 // SYS_read
	SVC
	CMP $-4, R0 // -EINTR
	BEQ read_go
	CMP $1, R0
	BNE fail

	MOVD 32(R19), R0
	CBZ R0, do_exec

	MOVD $97, R8 // SYS_unshare
	SVC
	CBNZ R0, fail

	MOVD $'1', R0
	MOVB R0, 64(R19)
write_done:
	MOVD 16(R19), R0
	ADD $64, R19, R1
	MOVD $1, R2
	MOVD $64, R8 // SYS_write
	SVC
	CMP $-4, R0 // -EINTR
	BEQ write_done
	CMP $1, R0
	BNE fail

read_exit:
	MOVD 24(R19), R0
	ADD $64, R19, R1
	MOVD $1, R2
	MOVD $63, R8 // SYS_read
	SVC
	CMP $-4, R0 // -EINTR
	BEQ read_exit
	MOVD $0, R0
	MOVD $94, R8 // SYS_exit_group
	SVC

do_exec:
	MOVD 40(R19), R0
	MOVD 48(R19), R1
	MOVD 56(R19), R2
	MOVD $221, R8 // SYS_execve
	SVC

fail:
	MOVD $1, R0
	MOVD $94, R8 // SYS_exit_group
	SVC
