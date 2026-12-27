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

package specutils

import (
	"errors"
	"fmt"
	"os/exec"
	"sync"
	"syscall"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
)

// waitKilled reaps cmd and checks that it was killed.
func waitKilled(t *testing.T, name string, cmd *exec.Cmd) {
	t.Helper()
	err := cmd.Wait()
	if exitErr, ok := errors.AsType[*exec.ExitError](err); !ok || exitErr.Sys().(syscall.WaitStatus).Signal() != unix.SIGKILL {
		t.Errorf("%s.Wait() = %v, want death by SIGKILL", name, err)
	}
}

// TestKillProcessWaitsForExit checks that a process has exited when KillProcess
// returns, even if its exit takes long.
func TestKillProcessWaitsForExit(t *testing.T) {
	// The init process of a PID namespace cannot exit before all other processes
	// in the namespace are reaped. The parent of member is this process, so
	// nsInit cannot exit before member is reaped below.
	nsInit := exec.Command("sleep", "infinity")
	nsInit.SysProcAttr = &unix.SysProcAttr{Cloneflags: unix.CLONE_NEWPID}
	if err := nsInit.Start(); err != nil {
		t.Fatalf("starting nsInit: %v", err)
	}
	t.Cleanup(func() {
		if err := nsInit.Process.Kill(); err != nil {
			t.Errorf("killing nsInit: %v", err)
		}
		waitKilled(t, "nsInit", nsInit)
	})
	pid := nsInit.Process.Pid
	member := exec.Command("sleep", "infinity")
	if err := StartInNS(member, []specs.LinuxNamespace{{
		Type: specs.PIDNamespace,
		Path: fmt.Sprintf("/proc/%d/ns/pid", pid),
	}}); err != nil {
		t.Fatalf("starting member: %v", err)
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		if err := KillProcess(pid, 0); err != nil {
			t.Errorf("KillProcess failed: %v", err)
		}
		if running, err := IsProcessRunning(pid, 0); err != nil || running {
			t.Errorf("IsProcessRunning after KillProcess = (%t, %v), want (false, nil)", running, err)
		}
		// The death of nsInit kills member, so the wait below ends even if
		// KillProcess returned without killing nsInit.
		if err := nsInit.Process.Kill(); err != nil {
			t.Errorf("killing nsInit: %v", err)
		}
	})
	waitKilled(t, "member", member)
	wg.Wait()
}
