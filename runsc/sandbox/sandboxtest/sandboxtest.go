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

// Package sandboxtest provides fake sandbox processes for tests.
package sandboxtest

import (
	"errors"
	"io"
	"os/exec"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// StartNetgofer starts a process with the command line of the netgofer of the
// given sandbox. It runs until it is killed, and the test must kill it. It can
// also stand in for a process whose command line does not matter.
func StartNetgofer(t testing.TB, sandboxID string) (pid int) {
	t.Helper()
	// After -c and the commands, the shell accepts any argument.
	cmd := exec.Command("/bin/sh", "-c", "echo ready; read -r _", sandboxID)
	cmd.Args[0] = "runsc-netgofer"
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(errors.Join(err, stdin.Close()))
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting fake netgofer: %v", err)
	}
	t.Cleanup(func() {
		// If the shell is still running, this ends it without SIGKILL.
		if err := stdin.Close(); err != nil {
			t.Errorf("closing stdin of fake netgofer: %v", err)
		}
		err := cmd.Wait()
		if exitErr, ok := errors.AsType[*exec.ExitError](err); !ok || exitErr.Sys().(syscall.WaitStatus).Signal() != unix.SIGKILL {
			t.Errorf("fake netgofer: Wait() = %v, want death by SIGKILL", err)
		}
	})
	// The arguments are not visible to other processes until exec completes,
	// which can be after Start returns.
	const ready = "ready\n"
	got := make([]byte, len(ready))
	if _, err := io.ReadFull(stdout, got); err != nil || string(got) != ready {
		t.Fatalf("fake netgofer wrote (%q, %v), want (%q, nil)", got, err, ready)
	}
	return cmd.Process.Pid
}
