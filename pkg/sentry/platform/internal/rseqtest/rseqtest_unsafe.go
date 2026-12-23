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

// Package rseqtest registers rseq areas in tests.
package rseqtest

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/platform/internal/rseq"
)

const (
	// rseqLen is sizeof(struct rseq).
	rseqLen = 32

	// rseqSig is the signature of the test rseq area. The kernel checks it
	// only for rseq critical sections, which the tests do not have.
	rseqSig = 0x53053053

	// rseqFlagUnregister is RSEQ_FLAG_UNREGISTER.
	rseqFlagUnregister = 1
)

// ThreadChildren returns the child processes of the current thread.
//
// Precondition: the runtime OS thread must be locked.
func ThreadChildren() (string, error) {
	b, err := os.ReadFile("/proc/thread-self/children")
	return string(b), err
}

// RequireConfiguration skips the test if the host kernel does not report the
// rseq configuration of a tracee.
//
// Precondition: the runtime OS thread must be locked.
func RequireConfiguration(t *testing.T) {
	t.Helper()
	// The tracee is this test binary, which always exists. It stops after
	// execve and is killed there, so it runs no tests. Pdeathsig kills it even
	// if this process dies first, which would let the tracee continue.
	cmd := exec.Command("/proc/self/exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Pdeathsig: unix.SIGKILL,
		Ptrace:    true,
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("cannot start tracee: %v", err)
	}
	defer func() {
		if err := cmd.Process.Kill(); err != nil {
			t.Errorf("cannot kill tracee: %v", err)
		}
		err := cmd.Wait()
		if exitErr, ok := errors.AsType[*exec.ExitError](err); !ok {
			t.Errorf("cannot wait for the end of the tracee: %v", err)
		} else if status := exitErr.Sys().(syscall.WaitStatus); status.Signal() != unix.SIGKILL {
			t.Errorf("tracee ended with %v, want SIGKILL", err)
		}
	}()
	// Wait for the tracee to stop after execve.
	var status unix.WaitStatus
	if _, err := unix.Wait4(cmd.Process.Pid, &status, 0, nil); err != nil || !status.Stopped() {
		t.Fatalf("cannot wait for tracee: status %v, error %v", status, err)
	}
	if _, err := rseq.Registered(int32(cmd.Process.Pid)); errors.Is(err, unix.EIO) {
		t.Skipf("host kernel cannot report the rseq configuration: %v", err)
	} else if err != nil {
		t.Fatal(err)
	}
}

// Register registers an rseq area for the current thread, which must have none,
// and returns a function that unregisters it.
//
// Precondition: the runtime OS thread must be locked.
func Register() (func() error, error) {
	mem, err := unix.Mmap(-1, 0, unix.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return nil, fmt.Errorf("cannot map rseq area: %w", err)
	}
	addr := uintptr(unsafe.Pointer(&mem[0]))
	if _, _, errno := unix.RawSyscall6(unix.SYS_RSEQ, addr, rseqLen, 0, rseqSig, 0, 0); errno != 0 {
		return nil, errors.Join(fmt.Errorf("cannot register rseq area: %w", errno), unix.Munmap(mem))
	}
	return func() error {
		if _, _, errno := unix.RawSyscall6(unix.SYS_RSEQ, addr, rseqLen, rseqFlagUnregister, rseqSig, 0, 0); errno != 0 {
			return fmt.Errorf("cannot unregister rseq area: %w", errno)
		}
		return unix.Munmap(mem)
	}, nil
}
