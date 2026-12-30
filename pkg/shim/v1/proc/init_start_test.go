// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package proc

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/pkg/stdio"
	runc "github.com/containerd/go-runc"
	"gvisor.dev/gvisor/pkg/shim/v1/runsccmd"
)

// exitMonitor is a ProcessMonitor for a sandbox that exits while `runsc start`
// runs. Only subscribers that subscribed before start see the exit, as with
// the real reaper.
type exitMonitor struct {
	exit runc.Exit
	// started exists once the fake runsc has run `start`.
	started string
}

func (m exitMonitor) Subscribe() chan runc.Exit {
	c := make(chan runc.Exit, 1)
	if _, err := os.Stat(m.started); err == nil {
		return c
	}
	c <- m.exit
	return c
}

func (exitMonitor) Unsubscribe(chan runc.Exit) {}

const (
	waitFails    = `echo 'sandbox no longer running and its exit status is unavailable' >&2; exit 1`
	waitSucceeds = `echo '{"exitStatus":3}'`
)

// newStartInit returns an Init whose fake runsc runs waitCmd for `runsc wait`
// and succeeds for every other command. pid is the sandbox process.
func newStartInit(t *testing.T, id, waitCmd string, root bool, pid int) *Init {
	t.Helper()
	dir := t.TempDir()
	started := filepath.Join(dir, "started")
	fake := filepath.Join(dir, "fake-runsc")
	script := "#!/bin/sh\nfor a; do\n" +
		"  if [ \"$a\" = start ]; then touch " + started + "; exit 0; fi\n" +
		"  if [ \"$a\" = wait ]; then " + waitCmd + "; exit 0; fi\n" +
		"done\nexit 0\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake runsc: %v", err)
	}
	p := New(id, &runsccmd.Runsc{Command: fake, Root: t.TempDir()}, stdio.Stdio{})
	p.pid = pid
	p.Root = root
	p.Monitor = exitMonitor{exit: runc.Exit{Pid: pid, Status: 7}, started: started}
	return p
}

// exitedPid returns the pid of a process that has exited and been reaped.
func exitedPid(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatalf("run true: %v", err)
	}
	return cmd.Process.Pid
}

// runningPid returns the pid of a process that runs until the test ends.
func runningPid(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return cmd.Process.Pid
}

func waitExit(t *testing.T, id string) int {
	t.Helper()
	deadline := time.After(30 * time.Second)
	for {
		select {
		case e := <-ExitCh:
			if e.ID == id {
				return e.Status
			}
		case <-deadline:
			t.Fatalf("no exit reported for %q", id)
		}
	}
}

// TestStartFastExitUsesSandboxStatus verifies that when `runsc wait` fails
// because the root container and its sandbox already exited, the shim reports
// the sandbox's exit status instead of InternalErrorCode.
func TestStartFastExitUsesSandboxStatus(t *testing.T) {
	for _, tc := range []struct {
		name    string
		waitCmd string
		root    bool
		running bool
		want    int
	}{
		{name: "root wait fails", waitCmd: waitFails, root: true, want: 7},
		{name: "root wait fails while sandbox runs", waitCmd: waitFails, root: true, running: true, want: InternalErrorCode},
		{name: "subcontainer wait fails", waitCmd: waitFails, root: false, want: InternalErrorCode},
		{name: "root wait succeeds", waitCmd: waitSucceeds, root: true, want: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := sandboxExitTimeout
			sandboxExitTimeout = time.Minute
			t.Cleanup(func() { sandboxExitTimeout = old })

			pid := exitedPid(t)
			if tc.running {
				pid = runningPid(t)
			}
			id := "start-" + filepath.Base(t.Name())
			p := newStartInit(t, id, tc.waitCmd, tc.root, pid)
			if tc.running {
				// A running sandbox has no exit to report.
				p.Monitor = testProcessMonitor{}
			}
			start := time.Now()
			if err := p.start(context.Background(), nil); err != nil {
				t.Fatalf("start: %v", err)
			}
			if got := waitExit(t, id); got != tc.want {
				t.Errorf("exit status: got %d, want %d", got, tc.want)
			}
			// Only an exited sandbox is worth waiting for.
			if elapsed := time.Since(start); elapsed > 10*time.Second {
				t.Errorf("exit reported after %v, want under 10s", elapsed)
			}
		})
	}
}
