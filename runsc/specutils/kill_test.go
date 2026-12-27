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
	"syscall"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
)

// TestKillProcessWaitsForExit checks that a process has exited when KillProcess
// returns, even if its exit takes long.
func TestKillProcessWaitsForExit(t *testing.T) {
	// The init process of a PID namespace cannot exit before all other processes
	// in the namespace are reaped. The parent of member is this process, so
	// nsInit cannot exit before member.Wait reaps member.
	nsInit := exec.Command("sleep", "infinity")
	nsInit.SysProcAttr = &unix.SysProcAttr{Cloneflags: unix.CLONE_NEWPID}
	if err := nsInit.Start(); err != nil {
		t.Fatalf("starting nsInit: %v", err)
	}
	pid := nsInit.Process.Pid
	member := exec.Command("sleep", "infinity")
	if err := StartInNS(member, []specs.LinuxNamespace{{
		Type: specs.PIDNamespace,
		Path: fmt.Sprintf("/proc/%d/ns/pid", pid),
	}}); err != nil {
		t.Fatalf("starting member: %v", errors.Join(err, nsInit.Process.Kill()))
	}

	killed := make(chan error, 1)
	go func() {
		killed <- func() error {
			if err := KillProcess(pid, 0); err != nil {
				// The death of nsInit ends member.Wait.
				return errors.Join(err, nsInit.Process.Kill())
			}
			running, err := IsProcessRunning(pid, 0)
			if err != nil {
				return err
			}
			if running {
				return errors.New("returned before the process exited")
			}
			return nil
		}()
	}()
	checkKilled := func(name string, cmd *exec.Cmd) {
		t.Helper()
		err := cmd.Wait()
		if exitErr, ok := errors.AsType[*exec.ExitError](err); !ok || exitErr.Sys().(syscall.WaitStatus).Signal() != unix.SIGKILL {
			t.Errorf("%s.Wait() = %v, want death by SIGKILL", name, err)
		}
	}
	checkKilled("member", member)
	if err := <-killed; err != nil {
		t.Errorf("KillProcess: %v", err)
	}
	checkKilled("nsInit", nsInit)
}
