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
	"path/filepath"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/pkg/stdio"
	runc "github.com/containerd/go-runc"
	"gvisor.dev/gvisor/pkg/shim/v1/runsccmd"
)

// exitMonitor is a ProcessMonitor that reports a single process exit to every
// subscriber.
type exitMonitor struct {
	exit runc.Exit
}

func (m exitMonitor) Subscribe() chan runc.Exit {
	c := make(chan runc.Exit, 1)
	c <- m.exit
	return c
}

func (exitMonitor) Unsubscribe(chan runc.Exit) {}

const (
	waitFails    = `echo 'sandbox no longer running and its exit status is unavailable' >&2; exit 1`
	waitSucceeds = `echo '{"exitStatus":3}'`
)

// newStartInit returns an Init whose fake runsc runs waitCmd for `runsc wait`
// and succeeds for every other command.
func newStartInit(t *testing.T, id, waitCmd string, root bool) *Init {
	t.Helper()
	fake := filepath.Join(t.TempDir(), "fake-runsc")
	script := "#!/bin/sh\nfor a; do if [ \"$a\" = wait ]; then " + waitCmd + "; exit 0; fi; done\nexit 0\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake runsc: %v", err)
	}
	p := New(id, &runsccmd.Runsc{Command: fake, Root: t.TempDir()}, stdio.Stdio{})
	p.pid = 1234
	p.Root = root
	p.Monitor = exitMonitor{exit: runc.Exit{Pid: p.pid, Status: 7}}
	return p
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
// See gvisor.dev/issue/18133.
func TestStartFastExitUsesSandboxStatus(t *testing.T) {
	for _, tc := range []struct {
		name    string
		waitCmd string
		root    bool
		want    int
	}{
		{name: "root wait fails", waitCmd: waitFails, root: true, want: 7},
		{name: "subcontainer wait fails", waitCmd: waitFails, root: false, want: InternalErrorCode},
		{name: "root wait succeeds", waitCmd: waitSucceeds, root: true, want: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := "start-" + filepath.Base(t.Name())
			p := newStartInit(t, id, tc.waitCmd, tc.root)
			if err := p.start(context.Background(), nil); err != nil {
				t.Fatalf("start: %v", err)
			}
			if got := waitExit(t, id); got != tc.want {
				t.Errorf("exit status: got %d, want %d", got, tc.want)
			}
		})
	}
}
