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

//go:build amd64
// +build amd64

#include "textflag.h"

// func cloneHelper(flags, stack, args uintptr) int64
TEXT ·cloneHelper(SB), NOSPLIT, $0-32
	MOVQ flags+0(FP), DI
	MOVQ stack+8(FP), SI
	XORL DX, DX
	XORL R10, R10
	XORL R8, R8
	MOVQ args+16(FP), R9
	MOVL $56, AX // SYS_clone
	SYSCALL
	TESTQ AX, AX
	JZ child
	MOVQ AX, ret+24(FP)
	RET

child:
	MOVQ R9, R12
	MOVL $39, AX // SYS_getpid
	SYSCALL
	MOVL AX, 64(R12)

write_ready:
	MOVQ 0(R12), DI
	LEAQ 64(R12), SI
	MOVL $4, DX
	MOVL $1, AX // SYS_write
	SYSCALL
	CMPQ AX, $-4 // -EINTR
	JE write_ready
	CMPQ AX, $4
	JNE fail

read_go:
	MOVQ 8(R12), DI
	LEAQ 64(R12), SI
	MOVL $1, DX
	XORL AX, AX // SYS_read
	SYSCALL
	CMPQ AX, $-4 // -EINTR
	JE read_go
	CMPQ AX, $1
	JNE fail

	MOVQ 32(R12), DI
	TESTQ DI, DI
	JZ do_exec

	MOVL $272, AX // SYS_unshare
	SYSCALL
	TESTQ AX, AX
	JNZ fail

	MOVB $'1', 64(R12)
write_done:
	MOVQ 16(R12), DI
	LEAQ 64(R12), SI
	MOVL $1, DX
	MOVL $1, AX // SYS_write
	SYSCALL
	CMPQ AX, $-4 // -EINTR
	JE write_done
	CMPQ AX, $1
	JNE fail

read_exit:
	MOVQ 24(R12), DI
	LEAQ 64(R12), SI
	MOVL $1, DX
	XORL AX, AX // SYS_read
	SYSCALL
	CMPQ AX, $-4 // -EINTR
	JE read_exit
	XORL DI, DI
	MOVL $231, AX // SYS_exit_group
	SYSCALL

do_exec:
	MOVQ 40(R12), DI
	MOVQ 48(R12), SI
	MOVQ 56(R12), DX
	MOVL $59, AX // SYS_execve
	SYSCALL

fail:
	MOVL $1, DI
	MOVL $231, AX // SYS_exit_group
	SYSCALL
