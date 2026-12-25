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

package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/control/server"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/container"
)

func TestClientNew(t *testing.T) {
	// Test New with nil config
	cNil := New(nil)
	if got, want := cNil.RootDir(), config.DefaultRootDir(); got != want {
		t.Errorf("New(nil).RootDir() = %q, want %q", got, want)
	}

	// Test New with empty RootDir
	cEmpty := New(&config.Config{})
	if got, want := cEmpty.RootDir(), config.DefaultRootDir(); got != want {
		t.Errorf("New(&Config{}).RootDir() = %q, want %q", got, want)
	}

	// Test New with config
	conf := &config.Config{
		RootDir: "/tmp/runsc-test",
		Debug:   true,
	}
	c := New(conf)
	if got := c.RootDir(); got != "/tmp/runsc-test" {
		t.Errorf("RootDir() = %q, want %q", got, "/tmp/runsc-test")
	}
	if got := c.Config(); got != conf {
		t.Errorf("Config() = %v, want %v", got, conf)
	}
	if !c.Config().Debug {
		t.Errorf("Config().Debug = false, want true")
	}

	// Test NewFromRootDir
	cRoot := NewFromRootDir("/tmp/custom-root")
	if got := cRoot.RootDir(); got != "/tmp/custom-root" {
		t.Errorf("NewFromRootDir().RootDir() = %q, want %q", got, "/tmp/custom-root")
	}
}

func TestClientLoadNonExistent(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "runsc-client-test-")
	if err != nil {
		t.Fatalf("MkdirTemp failed: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	c := NewFromRootDir(tmpDir)
	_, err = c.Load(context.Background(), "nonexistent-container-id", container.LoadOpts{})
	if err == nil {
		t.Fatalf("Load() expected error for nonexistent container, got nil")
	}
}

func TestClientPauseResumeStateNonExistent(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "runsc-client-test-")
	if err != nil {
		t.Fatalf("MkdirTemp failed: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	c := NewFromRootDir(tmpDir)
	ctx := context.Background()

	if err := c.Pause(ctx, "nonexistent"); err == nil {
		t.Errorf("Pause() expected error for nonexistent container, got nil")
	}
	if err := c.Resume(ctx, "nonexistent"); err == nil {
		t.Errorf("Resume() expected error for nonexistent container, got nil")
	}
	if _, err := c.State(ctx, "nonexistent"); err == nil {
		t.Errorf("State() expected error for nonexistent container, got nil")
	}
	if _, err := c.Spec(ctx, "nonexistent"); err == nil {
		t.Errorf("Spec() expected error for nonexistent container, got nil")
	}
	if err := c.Kill(ctx, "nonexistent", KillOpts{}); err == nil || !strings.Contains(err.Error(), `loading container "nonexistent"`) {
		t.Errorf("Kill() expected loading error for nonexistent container, got %v", err)
	}
}

func TestClientListEmpty(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "runsc-client-test-")
	if err != nil {
		t.Fatalf("MkdirTemp failed: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	c := NewFromRootDir(tmpDir)
	list, err := c.List(context.Background())
	if err != nil {
		t.Fatalf("List() unexpected error: %v", err)
	}
	if len(list) != 0 {
		t.Errorf("List() returned %d items, want 0", len(list))
	}
}

func TestClientContextCancellation(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "runsc-client-test-")
	if err != nil {
		t.Fatalf("MkdirTemp failed: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	c := NewFromRootDir(tmpDir)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err = c.Load(ctx, "any-id", container.LoadOpts{})
	if err != context.Canceled {
		t.Errorf("Load() with canceled context: got %v, want %v", err, context.Canceled)
	}

	_, err = c.List(ctx)
	if err != context.Canceled {
		t.Errorf("List() with canceled context: got %v, want %v", err, context.Canceled)
	}

	if err := c.Kill(ctx, "any-id", KillOpts{}); !errors.Is(err, context.Canceled) {
		t.Errorf("Kill() with canceled context: got %v, want %v", err, context.Canceled)
	}
}

const sandboxProcessEnv = "RUNSC_CLIENT_TEST_SANDBOX_PROCESS"

func TestMain(m *testing.M) {
	if os.Getenv(sandboxProcessEnv) == "1" {
		// Stand in for a sandbox process: stay alive until killed.
		for {
			if err := unix.Pause(); err != unix.EINTR {
				fmt.Fprintf(os.Stderr, "unix.Pause() = %v, want EINTR\n", err)
				os.Exit(1)
			}
		}
	}
	os.Exit(m.Run())
}

// createContainer writes the state of a root container with the given status
// whose sandbox process stays alive until it is killed. If sockPath is
// non-empty, it is stored as the sandbox's control socket path. createContainer
// returns the container ID and a channel closed when the sandbox process exits.
func createContainer(t *testing.T, rootDir string, status container.Status, sockPath string) (string, <-chan struct{}) {
	t.Helper()
	proc := exec.CommandContext(t.Context(), "/proc/self/exe")
	proc.Env = append(os.Environ(), sandboxProcessEnv+"=1")
	proc.Stderr = os.Stderr
	if err := proc.Start(); err != nil {
		t.Fatalf("error starting fake sandbox process: %v", err)
	}
	exited := make(chan struct{})
	go func() {
		proc.Wait()
		close(exited)
	}()
	t.Cleanup(func() {
		proc.Process.Kill()
		<-exited
	})
	const id = "created"
	path := filepath.Join(rootDir, fmt.Sprintf("%s_sandbox:%s.state", id, id))
	state := fmt.Sprintf(`{"id":%q,"status":%q,"spec":{},"saver":{"rootDir":%q,"id":{"sandboxId":%q,"containerId":%q}},"sandbox":{"id":%q,"pid":%d,"controlSocketPath":%q,"mountHints":{}}}`, id, status, rootDir, id, id, id, proc.Process.Pid, sockPath)
	if err := os.WriteFile(path, []byte(state), 0644); err != nil {
		t.Fatalf("error writing state file %q: %v", path, err)
	}
	return id, exited
}

func TestClientKillInvalidOpts(t *testing.T) {
	ctx := context.Background()
	c := NewFromRootDir(t.TempDir())
	for _, tc := range []struct {
		name    string
		opts    KillOpts
		wantErr string
	}{
		{name: "all+pid", opts: KillOpts{All: true, PID: 1}, wantErr: "at most one of"},
		{name: "all+pgid", opts: KillOpts{All: true, PGID: 1}, wantErr: "at most one of"},
		{name: "pid+pgid", opts: KillOpts{PID: 1, PGID: 1}, wantErr: "at most one of"},
		{name: "negative pid", opts: KillOpts{PID: -1}, wantErr: "invalid pid"},
		{name: "negative pgid", opts: KillOpts{PGID: -1}, wantErr: "invalid pgid"},
		{name: "negative signal", opts: KillOpts{Signal: -1}, wantErr: "invalid signal"},
		{name: "signal too large", opts: KillOpts{Signal: unix.Signal(linux.SignalMaximum + 1)}, wantErr: "invalid signal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The options are validated before the container is loaded, so
			// the error is the validation error although the ID does not
			// exist.
			err := c.Kill(ctx, "nonexistent", tc.opts)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("Kill(%+v) = %v, want error containing %q", tc.opts, err, tc.wantErr)
			}
		})
	}

	if err := KillContainer(nil, KillOpts{}); err == nil {
		t.Errorf("KillContainer(nil) = nil, want error")
	}
}

// TestClientKillCreated checks signal delivery to a container in the Created
// state: the signal and target select between no-op, error, and stopping
// the container.
func TestClientKillCreated(t *testing.T) {
	ctx := context.Background()
	rootDir := t.TempDir()
	c := NewFromRootDir(rootDir)
	id, exited := createContainer(t, rootDir, container.Created, "")

	if err := c.Kill(ctx, "", KillOpts{Signal: unix.SIGKILL}); err == nil {
		t.Fatalf("Kill(\"\") = nil, want error")
	}

	for _, tc := range []struct {
		name    string
		opts    KillOpts
		wantErr string
	}{
		{name: "signal 0", opts: KillOpts{}},
		{name: "non-terminating signal", opts: KillOpts{Signal: unix.SIGUSR1}},
		{name: "max signal", opts: KillOpts{Signal: unix.Signal(linux.SignalMaximum)}},
		{name: "non-terminating signal to all", opts: KillOpts{Signal: unix.SIGUSR1, All: true}},
		{name: "pid", opts: KillOpts{Signal: unix.SIGKILL, PID: 1}, wantErr: "cannot signal a process inside"},
		{name: "pgid", opts: KillOpts{Signal: unix.SIGKILL, PGID: 1}, wantErr: "cannot signal a process group inside"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := c.Kill(ctx, id, tc.opts)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("Kill(%+v) = %v, want nil", tc.opts, err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("Kill(%+v) = %v, want error containing %q", tc.opts, err, tc.wantErr)
			}
			state, err := c.State(ctx, id)
			if err != nil {
				t.Fatalf("State() = %v", err)
			}
			if state.Status != container.Created {
				t.Errorf("container status after Kill(%+v) = %q, want %q", tc.opts, state.Status, container.Created)
			}
		})
	}

	if err := c.Kill(ctx, id, KillOpts{Signal: unix.SIGTERM}); err != nil {
		t.Fatalf("Kill(SIGTERM) = %v, want nil", err)
	}
	<-exited
	state, err := c.State(ctx, id)
	if err != nil {
		t.Fatalf("State() = %v", err)
	}
	if state.Status != container.Stopped {
		t.Errorf("container status after Kill(SIGTERM) = %q, want %q", state.Status, container.Stopped)
	}
}

// containerManager provides the URPC methods inspected by TestClientKillRunning.
// The type name matches sentryapi's "containerManager.*" method prefix.
type containerManager struct {
	mu sync.Mutex
	// +checklocks:mu
	got []sentryapi.SignalArgs
}

func (cm *containerManager) ContainerRuntimeState(_ *string, state *sentryapi.ContainerRuntimeState) error {
	*state = sentryapi.RuntimeStateRunning
	return nil
}

func (cm *containerManager) Signal(args *sentryapi.SignalArgs, _ *struct{}) error {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	cm.got = append(cm.got, *args)
	return nil
}

// TestClientKillRunning checks that Signal, All, PID, and PGID reach the
// sandbox control server with the expected SignalArgs.
func TestClientKillRunning(t *testing.T) {
	ctx := context.Background()
	rootDir := t.TempDir()
	sockPath := filepath.Join(rootDir, "control.sock")
	srv, err := server.Create(sockPath)
	if err != nil {
		t.Fatalf("server.Create() = %v", err)
	}
	cm := &containerManager{}
	srv.Register(cm)
	srv.StartServing()
	t.Cleanup(func() { srv.Stop(0) })

	c := NewFromRootDir(rootDir)
	id, _ := createContainer(t, rootDir, container.Running, sockPath)

	cases := []struct {
		name string
		opts KillOpts
		want sentryapi.SignalArgs
	}{
		{
			name: "signal 0",
			opts: KillOpts{},
			want: sentryapi.SignalArgs{CID: id, Signo: 0, Mode: sentryapi.DeliverToProcess},
		},
		{
			name: "init",
			opts: KillOpts{Signal: unix.SIGTERM},
			want: sentryapi.SignalArgs{CID: id, Signo: int32(unix.SIGTERM), Mode: sentryapi.DeliverToProcess},
		},
		{
			name: "all",
			opts: KillOpts{Signal: unix.SIGKILL, All: true},
			want: sentryapi.SignalArgs{CID: id, Signo: int32(unix.SIGKILL), Mode: sentryapi.DeliverToAllProcesses},
		},
		{
			name: "pid",
			opts: KillOpts{Signal: unix.SIGUSR1, PID: 42},
			want: sentryapi.SignalArgs{CID: id, Signo: int32(unix.SIGUSR1), PID: 42, Mode: sentryapi.DeliverToProcess},
		},
		{
			name: "pgid",
			opts: KillOpts{Signal: unix.SIGHUP, PGID: 99},
			want: sentryapi.SignalArgs{CID: id, Signo: int32(unix.SIGHUP), PID: 99, Mode: sentryapi.DeliverToProcessGroup},
		},
	}

	for _, tc := range cases {
		if err := c.Kill(ctx, id, tc.opts); err != nil {
			t.Fatalf("%s: Kill(%+v) = %v", tc.name, tc.opts, err)
		}
	}

	cm.mu.Lock()
	defer cm.mu.Unlock()
	if len(cm.got) != len(cases) {
		t.Fatalf("got %d Signal RPCs, want %d", len(cm.got), len(cases))
	}
	for i, tc := range cases {
		if cm.got[i] != tc.want {
			t.Errorf("%s: SignalArgs = %+v, want %+v", tc.name, cm.got[i], tc.want)
		}
	}
}

// TestKillContainerReadOnly checks that a container loaded read-only is
// refused with an error rather than a panic.
func TestKillContainerReadOnly(t *testing.T) {
	ctx := context.Background()
	rootDir := t.TempDir()
	c := NewFromRootDir(rootDir)
	id, _ := createContainer(t, rootDir, container.Created, "")

	cont, err := c.Load(ctx, id, container.LoadOpts{ReadOnly: true})
	if err != nil {
		t.Fatalf("Load() = %v", err)
	}
	err = KillContainer(cont, KillOpts{Signal: unix.SIGKILL})
	if err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("KillContainer(read-only) = %v, want read-only error", err)
	}

	cont, err = c.Load(ctx, id, container.LoadOpts{})
	if err != nil {
		t.Fatalf("Load() = %v", err)
	}
	if err := KillContainer(cont, KillOpts{Signal: unix.SIGUSR1}); err != nil {
		t.Fatalf("KillContainer(SIGUSR1) = %v, want nil", err)
	}
}
