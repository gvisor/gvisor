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
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/containerd/console"
	"github.com/containerd/containerd/v2/pkg/stdio"
	runc "github.com/containerd/go-runc"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/shim/v1/runsccmd"
)

// fakePlatform is a no-op stdio.Platform.
type fakePlatform struct{}

func (fakePlatform) CopyConsole(ctx context.Context, con console.Console, id, stdin, stdout, stderr string, wg *sync.WaitGroup) (console.Console, error) {
	return con, nil
}

func (fakePlatform) ShutdownConsole(context.Context, console.Console) error { return nil }

func (fakePlatform) Close() error { return nil }

// closerIO records whether it was closed. The embedded interface is nil; only
// the methods below are called.
type closerIO struct {
	runc.IO
	closed bool
}

func (c *closerIO) Close() error {
	c.closed = true
	return nil
}

func (c *closerIO) Set(*exec.Cmd) {}

// TestCreatedStateStartFailureWithoutIO verifies that a failed start does not
// panic when p.io is nil, as Init.Create leaves it for a terminal.
func TestCreatedStateStartFailureWithoutIO(t *testing.T) {
	p := New("id", &runsccmd.Runsc{Command: "/nonexistent-runsc"}, stdio.Stdio{Terminal: true})
	p.Platform = fakePlatform{}
	p.Sandbox = false

	if err := p.Start(t.Context()); err == nil {
		t.Fatal("Start() succeeded, want error")
	}
	if _, ok := p.initState.(*stoppedState); !ok {
		t.Errorf("initState = %T, want *stoppedState", p.initState)
	}
	if got := p.ExitStatus(); got != InternalErrorCode {
		t.Errorf("ExitStatus() = %d, want %d", got, InternalErrorCode)
	}
}

// TestCreatedStateStartFailureClosesIO verifies that the failure path still
// closes the IO when it exists.
func TestCreatedStateStartFailureClosesIO(t *testing.T) {
	p := New("id", &runsccmd.Runsc{Command: "/nonexistent-runsc"}, stdio.Stdio{})
	p.Platform = fakePlatform{}
	p.Sandbox = false
	cio := &closerIO{}
	p.io = cio

	if err := p.Start(t.Context()); err == nil {
		t.Fatal("Start() succeeded, want error")
	}
	if !cio.closed {
		t.Error("process IO was not closed on start failure")
	}
	if _, ok := p.initState.(*stoppedState); !ok {
		t.Errorf("initState = %T, want *stoppedState", p.initState)
	}
}

// TestCreatedStateStartFailureSandbox verifies that a sandbox is left in the
// created state on start failure, so that it can still be deleted.
func TestCreatedStateStartFailureSandbox(t *testing.T) {
	p := New("id", &runsccmd.Runsc{Command: "/nonexistent-runsc"}, stdio.Stdio{Terminal: true})
	p.Platform = fakePlatform{}
	p.Sandbox = true

	if err := p.Start(t.Context()); err == nil {
		t.Fatal("Start() succeeded, want error")
	}
	if _, ok := p.initState.(*createdState); !ok {
		t.Errorf("initState = %T, want *createdState", p.initState)
	}
}

// TestCreatedStateKillReportsExit verifies which signals to a container that
// did not complete its start report its exit, and that they do so only once.
func TestCreatedStateKillReportsExit(t *testing.T) {
	const (
		stateCreated = `echo '{"id":"id","status":"created"}'`
		stateGone    = "echo 'container does not exist' >&2; exit 1"
		waitFails    = "exit 1"
		hangs        = "exec >/dev/null 2>&1; exec sleep 60"
		noExit       = -1
	)
	for _, tc := range []struct {
		name   string
		signal unix.Signal
		// state, kill and wait are the shell commands that implement the
		// runsc commands of the same name.
		state, kill, wait string
		// want is the reported exit status, or noExit.
		want int
	}{
		{name: "SIGKILL", signal: unix.SIGKILL, state: stateCreated, kill: "exit 0", wait: waitFails, want: InternalErrorCode},
		{name: "SIGTERM", signal: unix.SIGTERM, state: stateCreated, kill: "exit 0", wait: waitFails, want: InternalErrorCode},
		{name: "ExitStatus", signal: unix.SIGKILL, state: stateCreated, kill: "exit 0", wait: `echo '{"id":"id","exitStatus":137}'`, want: 137},
		{name: "Gone", signal: unix.SIGKILL, state: stateGone, kill: "exit 1", wait: waitFails, want: InternalErrorCode},
		{name: "KillTimeout", signal: unix.SIGKILL, state: stateCreated, kill: hangs, wait: waitFails, want: InternalErrorCode},
		{name: "OtherSignal", signal: unix.SIGHUP, state: stateCreated, kill: "exit 0", wait: waitFails, want: noExit},
		{name: "OtherSignalGone", signal: unix.SIGHUP, state: stateGone, kill: "exit 1", wait: waitFails, want: noExit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.kill == hangs {
				old := runscTimeout
				runscTimeout = 300 * time.Millisecond
				t.Cleanup(func() { runscTimeout = old })
			}
			command := filepath.Join(t.TempDir(), "runsc")
			script := fmt.Sprintf(`#!/bin/sh
for arg do
case "$arg" in
state) %s; exit 0 ;;
kill) %s ;;
wait) %s; exit 0 ;;
esac
done
`, tc.state, tc.kill, tc.wait)
			if err := os.WriteFile(command, []byte(script), 0o755); err != nil {
				t.Fatalf("WriteFile(runsc): %v", err)
			}
			p := New(t.Name(), &runsccmd.Runsc{Command: command}, stdio.Stdio{})
			p.Platform = fakePlatform{}
			p.Sandbox = true

			// The result of Kill depends on the case; only the exit matters.
			for range 2 {
				_ = p.Kill(t.Context(), uint32(tc.signal), true)
			}
			if tc.want != noExit {
				select {
				case e := <-ExitCh:
					if e.ID != p.id || e.Status != tc.want {
						t.Errorf("got exit of %q with status %d, want %q with status %d", e.ID, e.Status, p.id, tc.want)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("exit was not reported")
				}
			}
			select {
			case e := <-ExitCh:
				t.Errorf("got unexpected exit %+v", e)
			case <-time.After(50 * time.Millisecond):
			}
		})
	}
}

// TestCreatedStateSetExitedClosesIO verifies that the exit of a container that
// was not started closes its IO, unless runsc already received it on create.
func TestCreatedStateSetExitedClosesIO(t *testing.T) {
	for _, sandbox := range []bool{false, true} {
		t.Run(fmt.Sprintf("sandbox=%t", sandbox), func(t *testing.T) {
			p := New("id", &runsccmd.Runsc{Command: "/nonexistent-runsc"}, stdio.Stdio{})
			p.Platform = fakePlatform{}
			p.Sandbox = sandbox
			cio := &closerIO{}
			p.io = cio

			p.SetExited(InternalErrorCode)
			if want := !sandbox; cio.closed != want {
				t.Errorf("IO closed = %t, want %t", cio.closed, want)
			}
		})
	}
}
