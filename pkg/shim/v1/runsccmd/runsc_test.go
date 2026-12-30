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

//go:build linux

package runsccmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/pkg/sys/reaper"
	runc "github.com/containerd/go-runc"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
)

// TestRunscUpdateCLI verifies Update runs the OCI update flow: JSON resources on
// stdin and "update --resources - <id>" in argv (same contract as go-runc).
func TestRunscUpdateCLI(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	argsLog := filepath.Join(dir, "args.txt")
	stdinLog := filepath.Join(dir, "stdin.txt")
	script := filepath.Join(dir, "fake-runsc")
	scriptBody := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >%q
cat >%q
exit 0
`, argsLog, stdinLog)
	if err := os.WriteFile(script, []byte(scriptBody), 0o755); err != nil {
		t.Fatal(err)
	}

	limit := int64(4096)
	wantRes := &specs.LinuxResources{
		Memory: &specs.LinuxMemory{Limit: &limit},
	}

	r := &Runsc{
		Command: script,
		Root:    filepath.Join(dir, "root"),
	}
	if err := r.Update(ctx, "cid-1", wantRes); err != nil {
		t.Fatalf("Update: %v", err)
	}

	rawArgs, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Fields(string(rawArgs))
	var joined strings.Builder
	for _, a := range args {
		joined.WriteString(a)
		joined.WriteByte(' ')
	}
	s := joined.String()
	// go-runc may pass "--resources -"; we use "--resources=-" (same stdin contract).
	if !strings.Contains(s, "update ") || !strings.Contains(s, "--resources") || !strings.Contains(s, "cid-1") {
		t.Fatalf("argv missing expected update flags: %q", string(rawArgs))
	}

	rawStdin, err := os.ReadFile(stdinLog)
	if err != nil {
		t.Fatal(err)
	}
	var got specs.LinuxResources
	if err := json.Unmarshal(rawStdin, &got); err != nil {
		t.Fatalf("stdin JSON: %v", err)
	}
	if got.Memory == nil || got.Memory.Limit == nil || *got.Memory.Limit != limit {
		t.Fatalf("stdin resources: got %+v, want memory limit %d", got.Memory, limit)
	}
}

// TestCmdOutputDoesNotAliasPooledBuffer verifies that cmdOutput copies its
// output before returning. Its buffers come from a sync.Pool and are released
// on return, so an alias would be overwritten by the next runsc invocation
// while the caller is still unmarshaling it.
func TestCmdOutputDoesNotAliasPooledBuffer(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "fake-runsc")
	const want = "original output"
	scriptBody := fmt.Sprintf("#!/bin/sh\nprintf '%%s' %q\n", want)
	if err := os.WriteFile(script, []byte(scriptBody), 0o755); err != nil {
		t.Fatal(err)
	}

	r := &Runsc{Command: script, Root: filepath.Join(dir, "root")}
	out, _, err := cmdOutput(r.command(t.Context(), "state", "cid-1"), true)
	if err != nil {
		t.Fatalf("cmdOutput: %v", err)
	}
	if string(out) != want {
		t.Fatalf("cmdOutput() = %q, want %q", out, want)
	}

	// Scribble over the pooled buffers, as a subsequent command would.
	for i := 0; i < 8; i++ {
		b := getBuf()
		b.WriteString(strings.Repeat("X", len(want)*4))
		putBuf(b)
	}

	if string(out) != want {
		t.Errorf("cmdOutput() result was corrupted to %q; it aliases a pooled buffer", out)
	}
}

// TestCmdOutputSeparateStderr verifies the non-combined path also copies.
func TestCmdOutputSeparateStderr(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "fake-runsc")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf 'out'\nprintf 'err' >&2\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	r := &Runsc{Command: script, Root: filepath.Join(dir, "root")}
	stdout, stderr, err := cmdOutput(r.command(t.Context(), "state", "cid-1"), false)
	if err != nil {
		t.Fatalf("cmdOutput: %v", err)
	}

	for i := 0; i < 8; i++ {
		b := getBuf()
		b.WriteString(strings.Repeat("X", 64))
		putBuf(b)
	}

	if string(stdout) != "out" {
		t.Errorf("stdout = %q, want %q", stdout, "out")
	}
	if string(stderr) != "err" {
		t.Errorf("stderr = %q, want %q", stderr, "err")
	}
}

// startReaper reaps the children of the test process with containerd's reaper,
// like the shim, until the test ends.
func startReaper(t *testing.T) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, unix.SIGCHLD)
	var wg sync.WaitGroup
	wg.Go(func() {
		for range signals {
			if err := reaper.Reap(); err != nil {
				t.Errorf("Reap: %v", err)
			}
		}
	})
	t.Cleanup(func() {
		signal.Stop(signals)
		close(signals)
		wg.Wait()
	})
}

// cancelAfterExitMonitor is a ProcessMonitor that calls cancel after the command
// exited and before Wait returns.
type cancelAfterExitMonitor struct {
	ProcessMonitor
	cancel func()
}

// Wait implements ProcessMonitor.Wait.
func (m *cancelAfterExitMonitor) Wait(cmd *exec.Cmd, ec chan runc.Exit) (int, error) {
	// The other monitor can reap the command first.
	if err := waitExit(cmd.Process.Pid); err != nil && !errors.Is(err, unix.ECHILD) {
		return -1, err
	}
	m.cancel()
	return m.ProcessMonitor.Wait(cmd, ec)
}

// TestIncompleteOutput checks the calls whose runsc succeeds but leaves a process
// that keeps its output open. Such a call returns while that process still runs,
// and fails only if it returns data from the output. The error then also wraps
// the cause of the context if the context ended after runsc exited.
func TestIncompleteOutput(t *testing.T) {
	oldDelay := waitDelay
	waitDelay = 10 * time.Millisecond
	t.Cleanup(func() { waitDelay = oldDelay })

	errOnly := func(_ any, err error) error { return err }
	for _, monitor := range []struct {
		name string
		next ProcessMonitor
		// start is called before the monitor is used.
		start func(*testing.T)
	}{
		{name: "runc.Monitor", next: runc.Monitor, start: func(*testing.T) {}},
		{name: "reaper.Default", next: reaper.Default, start: startReaper},
	} {
		for _, canceled := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/Canceled=%t", monitor.name, canceled), func(t *testing.T) {
				monitor.start(t)
				for _, tc := range []struct {
					name string
					call func(context.Context, *Runsc) error
					// data is set if the call returns data from the output that
					// stays open.
					data bool
					// stderrOnly is set if only stderr stays open.
					stderrOnly bool
				}{
					{name: "List", data: true, call: func(ctx context.Context, r *Runsc) error { return errOnly(r.List(ctx)) }},
					{name: "ListWithOpenStderr", stderrOnly: true, call: func(ctx context.Context, r *Runsc) error { return errOnly(r.List(ctx)) }},
					{name: "State", data: true, call: func(ctx context.Context, r *Runsc) error { return errOnly(r.State(ctx, "cid")) }},
					{name: "Stats", data: true, call: func(ctx context.Context, r *Runsc) error { return errOnly(r.Stats(ctx, "cid")) }},
					{name: "Top", data: true, call: func(ctx context.Context, r *Runsc) error { return errOnly(r.Top(ctx, "cid")) }},
					{name: "Version", data: true, call: func(ctx context.Context, r *Runsc) error { return errOnly(r.Version(ctx)) }},
					{name: "Wait", data: true, call: func(ctx context.Context, r *Runsc) error { return errOnly(r.Wait(ctx, "cid")) }},
					{name: "WaitWithOptions", data: true, call: func(ctx context.Context, r *Runsc) error { return errOnly(r.WaitWithOptions(ctx, "cid", nil)) }},
					{name: "WaitCheckpoint", call: func(ctx context.Context, r *Runsc) error {
						return errOnly(r.WaitWithOptions(ctx, "cid", &WaitOpts{Checkpoint: true}))
					}},
					{name: "Checkpoint", call: func(ctx context.Context, r *Runsc) error { return r.Checkpoint(ctx, "cid", nil) }},
					{name: "Create", call: func(ctx context.Context, r *Runsc) error { return r.Create(ctx, "cid", "bundle", nil) }},
					{name: "Delete", call: func(ctx context.Context, r *Runsc) error { return r.Delete(ctx, "cid", nil) }},
					{name: "Ps", call: func(ctx context.Context, r *Runsc) error { return r.Ps(ctx, "cid") }},
					{name: "Restore", call: func(ctx context.Context, r *Runsc) error { return r.Restore(ctx, "cid", nil, nil) }},
					{name: "Start", call: func(ctx context.Context, r *Runsc) error { return r.Start(ctx, "cid", nil) }},
				} {
					t.Run(tc.name, func(t *testing.T) {
						dir := t.TempDir()
						fifo := filepath.Join(dir, "release")
						if err := unix.Mkfifo(fifo, 0o600); err != nil {
							t.Fatal(err)
						}
						// The child of the fake runsc writes the rest of the
						// output when this file is closed, after the call. The
						// file is open for reading too, so that no open blocks.
						release, err := os.OpenFile(fifo, os.O_RDWR, 0)
						if err != nil {
							t.Fatal(err)
						}
						defer func() {
							if err := release.Close(); err != nil {
								t.Error(err)
							}
						}()
						fake := filepath.Join(dir, "fake-runsc")
						redirect := ""
						if tc.stderrOnly {
							redirect = "exec >/dev/null\n"
						}
						// Redirect before the fork, so that the child never has the
						// stdout pipe.
						script := fmt.Sprintf("#!/bin/sh\nexec 3<%q\necho null\n%s{ read -r _ <&3; echo suffix; } &\n", fifo, redirect)
						if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
							t.Fatal(err)
						}
						ctx, cancel := context.WithCancelCause(t.Context())
						defer cancel(nil)
						cause := errors.New("canceled by the test")
						next := monitor.next
						if canceled {
							next = &cancelAfterExitMonitor{ProcessMonitor: next, cancel: func() { cancel(cause) }}
						}
						oldMonitor := Monitor
						Monitor = &LogMonitor{Next: next}
						defer func() { Monitor = oldMonitor }()

						err = tc.call(ctx, &Runsc{Command: fake})
						if !tc.data {
							if err != nil {
								t.Errorf("%s = %v, want no error", tc.name, err)
							}
							return
						}
						// os/exec closes the pipe that it reads.
						if !errors.Is(err, os.ErrClosed) {
							t.Errorf("%s = %v, want %v", tc.name, err, os.ErrClosed)
						}
						if got := errors.Is(err, cause); got != canceled {
							t.Errorf("%s = %v, wraps %q: %t, want %t", tc.name, err, cause, got, canceled)
						}
					})
				}
			})
		}
	}
}

// TestNotFoundErrors verifies which errors of State and Delete wrap
// ErrContainerNotFound, and which errors of Kill wrap ErrProcessNotFound. Only
// the output of the command counts, not its path.
func TestNotFoundErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		// output is what the fake runsc prints before it fails. If it is
		// empty, the runsc binary does not exist.
		output        string
		wantContainer bool
		wantProcess   bool
	}{
		{name: "NoContainer", output: "loading container: file does not exist", wantContainer: true},
		{name: "NoProcess", output: "failed to signal pid 1: no such process", wantProcess: true},
		{name: "ProcessOfOtherContainer", output: "process 1 belongs to a different container", wantProcess: true},
		{name: "OtherError", output: "loading container: permission denied"},
		{name: "NoRunsc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &Runsc{Command: filepath.Join(t.TempDir(), "file does not exist, no such process")}
			if tc.output != "" {
				if err := os.WriteFile(r.Command, []byte(fmt.Sprintf("#!/bin/sh\necho %q >&2\nexit 1\n", tc.output)), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			_, stateErr := r.State(t.Context(), "cid")
			for _, call := range []struct {
				name     string
				err      error
				notFound error
				want     bool
			}{
				{name: "State", err: stateErr, notFound: ErrContainerNotFound, want: tc.wantContainer},
				{name: "Delete", err: r.Delete(t.Context(), "cid", nil), notFound: ErrContainerNotFound, want: tc.wantContainer},
				{name: "Kill", err: r.Kill(t.Context(), "cid", 9, nil), notFound: ErrProcessNotFound, want: tc.wantProcess},
			} {
				if tc.output == "" {
					if !errors.Is(call.err, os.ErrNotExist) {
						t.Errorf("%s = %v, want %v", call.name, call.err, os.ErrNotExist)
					}
				} else if _, ok := errors.AsType[*ExitError](call.err); !ok {
					t.Errorf("%s = %v, want an ExitError", call.name, call.err)
				}
				if got := errors.Is(call.err, call.notFound); got != call.want {
					t.Errorf("%s = %v, wraps %q: %t, want %t", call.name, call.err, call.notFound, got, call.want)
				}
			}
		})
	}
}

// brokenIO is an IO whose CloseAfterStart fails.
type brokenIO struct {
	runc.IO
	// stdinOnly is set if the IO leaves stdout and stderr alone.
	stdinOnly bool
	cmd       *exec.Cmd
}

func (b *brokenIO) Set(cmd *exec.Cmd) {
	b.cmd = cmd
	b.IO.Set(cmd)
	if b.stdinOnly {
		cmd.Stdout, cmd.Stderr = nil, nil
	}
}

func (*brokenIO) CloseAfterStart() error { return unix.EIO }

// TestCloseAfterStartError checks that a command does not run on if
// CloseAfterStart fails.
func TestCloseAfterStartError(t *testing.T) {
	fake := filepath.Join(t.TempDir(), "fake-runsc")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nexec sleep infinity\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	null, err := runc.NewNullIO()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := null.Close(); err != nil {
			t.Errorf("cannot close the null IO: %v", err)
		}
	}()
	r := &Runsc{Command: fake}
	for name, call := range map[string]func(runc.IO) error{
		"Start": func(cio runc.IO) error { return r.Start(t.Context(), "cid", cio) },
		"Run": func(cio runc.IO) error {
			_, err := r.Run(t.Context(), "cid", "bundle", &CreateOpts{IO: cio})
			return err
		},
	} {
		for _, stdinOnly := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/StdinOnly=%t", name, stdinOnly), func(t *testing.T) {
				cio := &brokenIO{IO: null, stdinOnly: stdinOnly}
				if err := call(cio); !errors.Is(err, unix.EIO) {
					t.Fatalf("%s = %v, want %v", name, err, unix.EIO)
				}
				if cio.cmd.ProcessState == nil {
					t.Fatal("the command was not waited for")
				}
			})
		}
	}
}

// TestCommandErrorWrapsCause verifies that a command that fails after its
// context ended returns an error that wraps the cause of the context and keeps
// the output of the command, and that a command that fails on its own returns
// neither the cause nor a context error.
func TestCommandErrorWrapsCause(t *testing.T) {
	const output = "container does not exist"
	for _, tc := range []struct {
		name string
		// withIO is set if the output of the command goes to its IO, and so not
		// to the error.
		withIO bool
		call   func(context.Context, *Runsc, runc.IO) error
	}{
		{
			name: "State",
			call: func(ctx context.Context, r *Runsc, _ runc.IO) error {
				_, err := r.State(ctx, "cid")
				return err
			},
		},
		{
			name: "Checkpoint",
			call: func(ctx context.Context, r *Runsc, _ runc.IO) error { return r.Checkpoint(ctx, "cid", nil) },
		},
		{
			name: "Update",
			call: func(ctx context.Context, r *Runsc, _ runc.IO) error {
				return r.Update(ctx, "cid", &specs.LinuxResources{})
			},
		},
		{
			name: "Kill",
			call: func(ctx context.Context, r *Runsc, _ runc.IO) error { return r.Kill(ctx, "cid", 9, nil) },
		},
		{
			name: "Create",
			call: func(ctx context.Context, r *Runsc, _ runc.IO) error { return r.Create(ctx, "cid", "bundle", nil) },
		},
		{
			name:   "CreateWithIO",
			withIO: true,
			call: func(ctx context.Context, r *Runsc, cio runc.IO) error {
				return r.Create(ctx, "cid", "bundle", &CreateOpts{IO: cio})
			},
		},
		{
			name: "Start",
			call: func(ctx context.Context, r *Runsc, _ runc.IO) error { return r.Start(ctx, "cid", nil) },
		},
		{
			name:   "StartWithIO",
			withIO: true,
			call:   func(ctx context.Context, r *Runsc, cio runc.IO) error { return r.Start(ctx, "cid", cio) },
		},
		{
			name: "Exec",
			call: func(ctx context.Context, r *Runsc, _ runc.IO) error {
				return r.Exec(ctx, "cid", specs.Process{}, nil)
			},
		},
		{
			name:   "ExecWithIO",
			withIO: true,
			call: func(ctx context.Context, r *Runsc, cio runc.IO) error {
				return r.Exec(ctx, "cid", specs.Process{}, &ExecOpts{IO: cio})
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []struct {
				name string
				// script follows the output of the fake runsc. started is a
				// FIFO.
				script func(started string) string
				// endBefore and endDuring are set if the context ends before
				// the command starts, or while it runs.
				endBefore, endDuring bool
			}{
				{
					name:      "EndedBeforeStart",
					script:    func(string) string { return "exit 0" },
					endBefore: true,
				},
				{
					name:      "EndedWhileRunning",
					script:    func(started string) string { return fmt.Sprintf("echo started > %q\nexec sleep infinity", started) },
					endDuring: true,
				},
				{
					name:   "Failed",
					script: func(string) string { return "exit 1" },
				},
			} {
				t.Run(mode.name, func(t *testing.T) {
					dir := t.TempDir()
					started := filepath.Join(dir, "started")
					if err := unix.Mkfifo(started, 0o600); err != nil {
						t.Fatal(err)
					}
					fake := filepath.Join(dir, "fake-runsc")
					if err := os.WriteFile(fake, []byte(fmt.Sprintf("#!/bin/sh\necho %q >&2\n%s\n", output, mode.script(started))), 0o755); err != nil {
						t.Fatal(err)
					}
					cio, err := runc.NewNullIO()
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := cio.Close(); err != nil {
							t.Errorf("cannot close the null IO: %v", err)
						}
					}()

					ctx, cancel := context.WithCancelCause(t.Context())
					defer cancel(nil)
					cause := errors.New("caller canceled")
					if mode.endBefore {
						cancel(cause)
					}
					if mode.endDuring {
						go func() {
							// The read returns after the fake runsc writes to
							// the FIFO.
							if _, err := os.ReadFile(started); err != nil {
								t.Errorf("read of %s: %v", started, err)
							}
							cancel(cause)
						}()
					}
					err = tc.call(ctx, &Runsc{Command: fake}, cio)
					if err == nil {
						t.Fatal("the command succeeded")
					}
					ended := mode.endBefore || mode.endDuring
					if errors.Is(err, cause) != ended {
						t.Errorf("error = %v, want one that wraps %q: %t", err, cause, ended)
					}
					if _, ok := errors.AsType[*ExitError](err); ok == ended {
						t.Errorf("error = %v, is an ExitError: %t, want %t", err, ok, !ended)
					}
					if _, ok := errors.AsType[*KilledError](err); ok != mode.endDuring {
						t.Errorf("error = %v, is a KilledError: %t, want %t", err, ok, mode.endDuring)
					}
					if !ended && errors.Is(err, context.Canceled) {
						t.Errorf("error = %v, want no context error", err)
					}
					if !mode.endBefore && !tc.withIO && !strings.Contains(err.Error(), output) {
						t.Errorf("error = %v, want one that contains %q", err, output)
					}
				})
			}
		})
	}
}

// TestRunStatus checks that Run returns an exit status only for the command that
// it ran. The cause of the context is the error of another command, which has a
// status too.
func TestRunStatus(t *testing.T) {
	cause := &ExitError{Command: "prior", Status: 7}
	for _, tc := range []struct {
		name   string
		script string
		// endBefore and endDuring are set if the context ends before the
		// command starts, or while it runs.
		endBefore, endDuring bool
		wantStatus           int
	}{
		{name: "Succeeded", script: "exit 0"},
		{name: "Failed", script: "exit 3", wantStatus: 3},
		{name: "EndedBeforeStart", script: "exit 0", endBefore: true, wantStatus: -1},
		{name: "EndedWhileRunning", script: "exec sleep infinity", endDuring: true, wantStatus: -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := filepath.Join(t.TempDir(), "fake-runsc")
			if err := os.WriteFile(fake, []byte("#!/bin/sh\n"+tc.script+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			if tc.endBefore {
				cancel(cause)
			}
			if tc.endDuring {
				oldMonitor := Monitor
				Monitor = &cancelMonitor{t: t, cancel: func() { cancel(cause) }, killed: make(chan struct{})}
				t.Cleanup(func() { Monitor = oldMonitor })
			}
			var wantErr error
			if tc.endBefore || tc.endDuring {
				wantErr = cause
			}
			status, err := (&Runsc{Command: fake}).Run(ctx, "cid", "bundle", nil)
			if status != tc.wantStatus || !errors.Is(err, wantErr) {
				t.Errorf("Run = (%d, %v), want (%d, %v)", status, err, tc.wantStatus, wantErr)
			}
			if _, ok := errors.AsType[*KilledError](err); ok != tc.endDuring {
				t.Errorf("Run error = %v, is a KilledError: %t, want %t", err, ok, tc.endDuring)
			}
		})
	}
}

// waitExit waits until the child pid exits, and does not reap it.
func waitExit(pid int) error {
	for {
		if err := unix.Waitid(unix.P_PID, pid, nil, unix.WEXITED|unix.WNOWAIT, nil); err != unix.EINTR {
			return err
		}
	}
}

// cancelMonitor is a ProcessMonitor that cancels the context of the command
// before it reaps the command.
type cancelMonitor struct {
	t *testing.T
	// cancel cancels the context of the command.
	cancel func()
	// afterExit is set if cancel is called only after the command exited.
	afterExit bool
	// killed is closed when Cmd.Cancel returns.
	killed chan struct{}
}

// Start implements ProcessMonitor.Start.
func (m *cancelMonitor) Start(cmd *exec.Cmd) (chan runc.Exit, error) {
	cancel := cmd.Cancel
	cmd.Cancel = func() error {
		defer close(m.killed)
		return cancel()
	}
	return nil, cmd.Start()
}

// Wait implements ProcessMonitor.Wait.
func (m *cancelMonitor) Wait(cmd *exec.Cmd, _ chan runc.Exit) (int, error) {
	if m.afterExit {
		if err := waitExit(cmd.Process.Pid); err != nil {
			return -1, err
		}
	}
	m.cancel()
	<-m.killed
	if err := cmd.Wait(); err != nil {
		if _, ok := errors.AsType[*exec.ExitError](err); !ok {
			m.t.Errorf("Cmd.Wait = %v, want nil or an ExitError", err)
		}
	}
	ws := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if ws.Signaled() {
		return 128 + int(ws.Signal()), nil
	}
	return ws.ExitStatus(), nil
}

// TestCancelBeforeReap verifies that a command has a KilledError only if the
// end of its context killed it, and not if it exited before the kill.
func TestCancelBeforeReap(t *testing.T) {
	cause := errors.New("caller canceled")
	exitError := func(status int) func(error) bool {
		return func(err error) bool {
			exitErr, ok := errors.AsType[*ExitError](err)
			return ok && exitErr.Status == status && !errors.Is(err, cause)
		}
	}
	for _, tc := range []struct {
		name      string
		script    string
		afterExit bool
		check     func(error) bool
	}{
		{
			name:      "Failed",
			script:    "exit 7",
			afterExit: true,
			check:     exitError(7),
		},
		{
			name:      "FailedWithStatusOfSIGKILL",
			script:    "exit 137",
			afterExit: true,
			check:     exitError(137),
		},
		{
			name:      "KilledByOther",
			script:    "kill -KILL $$",
			afterExit: true,
			check:     exitError(137),
		},
		{
			name:      "Succeeded",
			script:    "exit 0",
			afterExit: true,
			check:     func(err error) bool { return err == nil },
		},
		{
			name:   "Killed",
			script: "exec sleep infinity",
			check: func(err error) bool {
				_, ok := errors.AsType[*KilledError](err)
				return ok && errors.Is(err, cause)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := filepath.Join(t.TempDir(), "fake-runsc")
			if err := os.WriteFile(fake, []byte("#!/bin/sh\n"+tc.script+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			oldMonitor := Monitor
			Monitor = &cancelMonitor{
				t:         t,
				cancel:    func() { cancel(cause) },
				afterExit: tc.afterExit,
				killed:    make(chan struct{}),
			}
			t.Cleanup(func() { Monitor = oldMonitor })
			if err := (&Runsc{Command: fake}).Pause(ctx, "cid"); !tc.check(err) {
				t.Errorf("Pause = %v (%T)", err, err)
			}
		})
	}
}

// pollingMonitor is a ProcessMonitor that polls for process exit instead of
// blocking a thread in wait4(2).
type pollingMonitor struct{}

// Start implements ProcessMonitor.Start.
func (pollingMonitor) Start(cmd *exec.Cmd) (chan runc.Exit, error) {
	return nil, cmd.Start()
}

// Wait implements ProcessMonitor.Wait.
func (pollingMonitor) Wait(cmd *exec.Cmd, _ chan runc.Exit) (int, error) {
	for {
		var ws unix.WaitStatus
		pid, err := unix.Wait4(cmd.Process.Pid, &ws, unix.WNOHANG, nil)
		if err != nil {
			return -1, err
		}
		if pid == cmd.Process.Pid {
			// Wait for the output to be copied. The process is already
			// reaped, so ignore the error.
			cmd.Wait()
			if ws.Signaled() {
				return 128 + int(ws.Signal()), nil
			}
			return ws.ExitStatus(), nil
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestWaitSurvivesLockedThreadExit verifies that a running "runsc wait"
// started with a parent-death signal is not killed when goroutines exit while
// locked to their OS thread, which makes Go end that thread.
func TestWaitSurvivesLockedThreadExit(t *testing.T) {
	dir := t.TempDir()
	startedDir := filepath.Join(dir, "started")
	if err := os.Mkdir(startedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// The scripts end when release is closed. It is open for reading too, so
	// that no open of the FIFO blocks.
	fifo := filepath.Join(dir, "release")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	release, err := os.OpenFile(fifo, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	closeRelease := sync.OnceValue(release.Close)
	t.Cleanup(func() {
		if err := closeRelease(); err != nil {
			t.Error(err)
		}
	})
	script := filepath.Join(dir, "fake-runsc")
	const wantStatus = 7
	scriptBody := fmt.Sprintf(`#!/bin/sh
exec 3<%q
: >%q/$$ || exit 1
read -r _ <&3
printf '{"exitStatus":%d}'
`, fifo, startedDir, wantStatus)
	if err := os.WriteFile(script, []byte(scriptBody), 0o755); err != nil {
		t.Fatal(err)
	}

	// With one P, the waits may all fork from the main thread, which Go
	// never ends.
	if n := runtime.GOMAXPROCS(0); n < 4 {
		runtime.GOMAXPROCS(4)
		t.Cleanup(func() { runtime.GOMAXPROCS(n) })
	}
	// Like the shim's reaper, do not block a thread in wait4(2): a blocked
	// thread is never ended, which would keep the forking thread alive.
	oldMonitor := Monitor
	Monitor = &LogMonitor{Next: pollingMonitor{}}
	t.Cleanup(func() { Monitor = oldMonitor })

	r := &Runsc{
		Command:      script,
		Root:         filepath.Join(dir, "root"),
		PdeathSignal: unix.SIGKILL,
	}
	// Start the waits from many goroutines, so that without a dedicated
	// locked thread they fork from many OS threads.
	const numWaits = 32
	var wg sync.WaitGroup
	// The end of t.Context() kills the scripts if the test fails early.
	t.Cleanup(wg.Wait)
	ended := make(chan error, numWaits)
	for i := range numWaits {
		wg.Go(func() {
			status, err := r.Wait(t.Context(), fmt.Sprintf("cid-%d", i))
			if err != nil {
				err = fmt.Errorf("Wait(cid-%d): %w", i, err)
			} else if status != wantStatus {
				err = fmt.Errorf("Wait(cid-%d): status %d, want %d", i, status, wantStatus)
			}
			ended <- err
		})
	}

	for {
		entries, err := os.ReadDir(startedDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) == numWaits {
			break
		}
		select {
		case err := <-ended:
			t.Fatalf("a wait ended before its release, error: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}

	// Lock goroutines to threads in batches, holding each batch until all of
	// its goroutines are locked, so that each batch ends several distinct
	// OS threads.
	for range 32 {
		const batch = 16
		var locked, unlock sync.WaitGroup
		locked.Add(batch)
		unlock.Add(1)
		for range batch {
			go func() {
				runtime.LockOSThread()
				locked.Done()
				unlock.Wait()
			}()
		}
		locked.Wait()
		unlock.Done()
	}
	// Give the kernel time to deliver parent-death signals.
	time.Sleep(500 * time.Millisecond)

	if err := closeRelease(); err != nil {
		t.Fatal(err)
	}
	for range numWaits {
		if err := <-ended; err != nil {
			t.Error(err)
		}
	}
}

// tidMonitor is a ProcessMonitor that records the thread ID that starts each
// command.
type tidMonitor struct {
	mu sync.Mutex
	// pdeathsigTIDs holds the thread IDs that started commands with a
	// parent-death signal, and otherTIDs those that started other commands.
	//
	// +checklocks:mu
	pdeathsigTIDs []int
	// +checklocks:mu
	otherTIDs []int
	// waits counts the started commands that Wait has not returned for.
	waits sync.WaitGroup
}

// Start implements ProcessMonitor.Start.
func (m *tidMonitor) Start(cmd *exec.Cmd) (chan runc.Exit, error) {
	tid := unix.Gettid()
	m.mu.Lock()
	if cmd.SysProcAttr != nil && cmd.SysProcAttr.Pdeathsig != 0 {
		m.pdeathsigTIDs = append(m.pdeathsigTIDs, tid)
	} else {
		m.otherTIDs = append(m.otherTIDs, tid)
	}
	m.mu.Unlock()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	m.waits.Add(1)
	return nil, nil
}

// Wait implements ProcessMonitor.Wait.
func (m *tidMonitor) Wait(cmd *exec.Cmd, _ chan runc.Exit) (int, error) {
	defer m.waits.Done()
	err := cmd.Wait()
	if cmd.ProcessState == nil {
		return -1, err
	}
	return cmd.ProcessState.ExitCode(), nil
}

// TestPdeathsigCommandsStartOffCallerThread verifies that a command with a
// parent-death signal starts from an OS thread that is not the thread of the
// caller, and that a command without one starts from the thread of the
// caller. It covers each Runsc start path (direct, and cmdOutput through Wait
// and Kill, with and without IO) and commands started through Monitor
// directly. It checks only which thread starts each command;
// TestWaitSurvivesLockedThreadExit checks that the thread stays alive.
func TestPdeathsigCommandsStartOffCallerThread(t *testing.T) {
	dir := t.TempDir()
	// Exec creates a temporary file in XDG_RUNTIME_DIR.
	t.Setenv("XDG_RUNTIME_DIR", dir)
	script := filepath.Join(dir, "fake-runsc")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	m := &tidMonitor{}
	oldMonitor := Monitor
	Monitor = &LogMonitor{Next: m}
	t.Cleanup(func() { Monitor = oldMonitor })

	r := &Runsc{
		Command:      script,
		Root:         filepath.Join(dir, "root"),
		PdeathSignal: unix.SIGKILL,
	}
	noPdeathsig := &Runsc{
		Command: script,
		Root:    filepath.Join(dir, "root"),
	}
	var ios []runc.IO
	for range 3 {
		io, err := runc.NewNullIO()
		if err != nil {
			t.Fatalf("NewNullIO: %v", err)
		}
		ios = append(ios, io)
	}
	calls := map[string]func(ctx context.Context){
		"Create": func(ctx context.Context) { r.Create(ctx, "cid", dir, nil) },
		"CreateWithIO": func(ctx context.Context) {
			r.Create(ctx, "cid", dir, &CreateOpts{IO: ios[0]})
		},
		"Start":       func(ctx context.Context) { r.Start(ctx, "cid", nil) },
		"StartWithIO": func(ctx context.Context) { r.Start(ctx, "cid", ios[1]) },
		"Exec":        func(ctx context.Context) { r.Exec(ctx, "cid", specs.Process{}, nil) },
		"ExecWithIO": func(ctx context.Context) {
			r.Exec(ctx, "cid", specs.Process{}, &ExecOpts{IO: ios[2]})
		},
		"Run": func(ctx context.Context) { r.Run(ctx, "cid", dir, nil) },
		"Events": func(ctx context.Context) {
			ec, err := r.Events(ctx, "cid", time.Second)
			if err != nil {
				return
			}
			for range ec {
			}
		},
		"Wait": func(ctx context.Context) { r.Wait(ctx, "cid") },
		"Kill": func(ctx context.Context) { r.Kill(ctx, "cid", 9, nil) },
	}

	// Run each call on its own locked thread. Lock all of these threads
	// before any call starts, and keep them until every call returns, so that
	// no call runs on the thread of another call or of a started command.
	var (
		done, release sync.WaitGroup
		mu            sync.Mutex
		callerTIDs    = map[int]bool{}
		noPdeathTID   int
	)
	begin := make(chan struct{})
	release.Add(1)
	run := func(call func(ctx context.Context)) int {
		done.Add(1)
		tidCh := make(chan int, 1)
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			tid := unix.Gettid()
			mu.Lock()
			callerTIDs[tid] = true
			mu.Unlock()
			tidCh <- tid
			<-begin
			call(t.Context())
			done.Done()
			release.Wait()
		}()
		return <-tidCh
	}
	for _, call := range calls {
		run(call)
	}
	noPdeathTID = run(func(ctx context.Context) { noPdeathsig.Kill(ctx, "cid", 9, nil) })
	// A command that does not come from Runsc has no SysProcAttr.
	noAttrTID := run(func(ctx context.Context) {
		cmd := exec.CommandContext(ctx, script)
		if ec, err := Monitor.Start(cmd); err == nil {
			Monitor.Wait(cmd, ec)
		}
	})
	close(begin)
	done.Wait()
	release.Done()
	// Let the Wait calls that run after their Runsc method returned (Events)
	// finish before Monitor is restored.
	m.waits.Wait()

	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.pdeathsigTIDs) != len(calls) {
		t.Fatalf("got %d starts with a parent-death signal, want %d", len(m.pdeathsigTIDs), len(calls))
	}
	for _, tid := range m.pdeathsigTIDs {
		if callerTIDs[tid] {
			t.Errorf("command with a parent-death signal started from caller thread %d", tid)
		}
	}
	if want := map[int]bool{noPdeathTID: true, noAttrTID: true}; len(m.otherTIDs) != len(want) || !want[m.otherTIDs[0]] || !want[m.otherTIDs[1]] || m.otherTIDs[0] == m.otherTIDs[1] {
		t.Errorf("commands without a parent-death signal started from threads %v, want caller threads %d and %d", m.otherTIDs, noPdeathTID, noAttrTID)
	}
}

// reapInStartMonitor is a ProcessMonitor that reaps the command in Start, so the
// command is already reaped when Start returns.
type reapInStartMonitor struct{}

// Start implements ProcessMonitor.Start.
func (reapInStartMonitor) Start(cmd *exec.Cmd) (chan runc.Exit, error) {
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	cmd.Wait()
	ec := make(chan runc.Exit, 1)
	ec <- runc.Exit{Pid: cmd.Process.Pid, Status: cmd.ProcessState.ExitCode()}
	return ec, nil
}

// Wait implements ProcessMonitor.Wait.
func (reapInStartMonitor) Wait(_ *exec.Cmd, ec chan runc.Exit) (int, error) {
	return (<-ec).Status, nil
}

// TestPdeathsigStartGoroutinesExit verifies that the goroutine that starts a
// command with a parent-death signal exits after the command exits, whether
// the monitor reaps the command before or after the goroutine sees the exit.
func TestPdeathsigStartGoroutinesExit(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "fake-runsc")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldMonitor := Monitor
	t.Cleanup(func() { Monitor = oldMonitor })

	// settled returns the lowest goroutine count seen within d.
	settled := func(d time.Duration) int {
		low := runtime.NumGoroutine()
		for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			low = min(low, runtime.NumGoroutine())
		}
		return low
	}
	for _, tc := range []struct {
		name string
		next ProcessMonitor
	}{
		// runc.Monitor reaps the command in its own goroutine.
		{name: "runc.Monitor", next: runc.Monitor},
		// reapInStartMonitor reaps the command before the goroutine waits.
		{name: "reapInStartMonitor", next: reapInStartMonitor{}},
		// pollingMonitor reaps the command only when Wait polls.
		{name: "pollingMonitor", next: pollingMonitor{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			Monitor = &LogMonitor{Next: tc.next}
			r := &Runsc{
				Command:      script,
				Root:         filepath.Join(dir, "root"),
				PdeathSignal: unix.SIGKILL,
			}
			// Warm up, so that goroutines that start on first use are in
			// the baseline.
			if err := r.Kill(t.Context(), "cid", 9, nil); err != nil {
				t.Fatalf("Kill: %v", err)
			}
			base := settled(time.Second)
			const n = 16
			for i := range n {
				if err := r.Kill(t.Context(), "cid", 9, nil); err != nil {
					t.Fatalf("Kill %d: %v", i, err)
				}
			}
			for deadline := time.Now().Add(10 * time.Second); runtime.NumGoroutine() > base; time.Sleep(10 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("%d goroutines after %d commands exited, want at most %d", runtime.NumGoroutine(), n, base)
				}
			}
		})
	}
}

// TestStartErrorWithPdeathsig verifies that an error to start a command with a
// parent-death signal is returned, and that later commands still start.
func TestStartErrorWithPdeathsig(t *testing.T) {
	dir := t.TempDir()
	missing := &Runsc{
		Command:      filepath.Join(dir, "missing-runsc"),
		Root:         filepath.Join(dir, "root"),
		PdeathSignal: unix.SIGKILL,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- missing.Kill(t.Context(), "cid", 9, nil) }()
	select {
	case err := <-errCh:
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("Kill with a missing runsc binary: got error %v, want %v", err, fs.ErrNotExist)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("Kill with a missing runsc binary did not return")
	}

	script := filepath.Join(dir, "fake-runsc")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := &Runsc{
		Command:      script,
		Root:         filepath.Join(dir, "root"),
		PdeathSignal: unix.SIGKILL,
	}
	if err := r.Kill(t.Context(), "cid", 9, nil); err != nil {
		t.Errorf("Kill after a failed start: %v", err)
	}
}

// TestFormatShimLogPath verifies that %ID% tags are replaced with the ID, and
// that a directory path gets the default log file name.
func TestFormatShimLogPath(t *testing.T) {
	for _, tc := range []struct {
		path string
		want string
	}{
		{path: "/var/log/shim.log", want: "/var/log/shim.log"},
		{path: "/var/log/", want: "/var/log/runsc-shim-cid-1.log"},
		{path: "/var/log/%ID%/shim.log", want: "/var/log/cid-1/shim.log"},
		{path: "/var/log/%ID%/", want: "/var/log/cid-1/runsc-shim-cid-1.log"},
		{path: "/var/log/%ID%/%ID%.log", want: "/var/log/cid-1/cid-1.log"},
	} {
		if got := FormatShimLogPath(tc.path, "cid-1"); got != tc.want {
			t.Errorf("FormatShimLogPath(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}
