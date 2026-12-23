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

// Package rseq detects the rseq areas of stub processes.
package rseq

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ErrRegistered is returned when a new stub process inherits a registered rseq
// area. The stub unmaps the area, and the host kernel sends SIGSEGV to the
// stub each time that it fails to update the area.
var ErrRegistered = errors.New("stub process inherited a registered rseq area; start the process with GLIBC_TUNABLES=glibc.pthread.rseq=0 (append it with ':' to other glibc tunables)")

// CheckStub returns ErrRegistered if the stopped tracee tid has a registered
// rseq area. It returns nil if the host kernel cannot report this.
//
// Precondition: the caller runs on the tracer OS thread.
func CheckStub(tid int32) error {
	registered, err := Registered(tid)
	if errors.Is(err, unix.EIO) {
		// The host kernel is older than 5.13 or has no rseq support.
		return nil
	}
	if err != nil {
		return err
	}
	if registered {
		return ErrRegistered
	}
	return nil
}

// Registered returns true if the stopped tracee tid has a registered rseq
// area. The error is EIO if the host kernel cannot report this.
//
// Precondition: the caller runs on the tracer OS thread.
func Registered(tid int32) (bool, error) {
	// struct ptrace_rseq_configuration, which starts with rseq_abi_pointer.
	var conf [3]uint64
	if _, _, errno := unix.RawSyscall6(
		unix.SYS_PTRACE,
		unix.PTRACE_GET_RSEQ_CONFIGURATION,
		uintptr(tid),
		unsafe.Sizeof(conf),
		uintptr(unsafe.Pointer(&conf)),
		0,
		0,
	); errno != 0 {
		return false, fmt.Errorf("PTRACE_GET_RSEQ_CONFIGURATION: %w", errno)
	}
	return conf[0] != 0, nil
}
