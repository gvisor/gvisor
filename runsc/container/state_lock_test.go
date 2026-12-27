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

package container

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/sandbox"
	"gvisor.dev/gvisor/runsc/sandbox/sandboxtest"
	"gvisor.dev/gvisor/runsc/specutils"
)

// waitUntil calls ready until it returns true. It fails the test with what desc
// returns if a result arrives first, because the goroutine that sends it can
// then no longer make ready return true.
func waitUntil(t *testing.T, result <-chan error, ready func() bool, desc func() string) {
	t.Helper()
	for !ready() {
		select {
		case err := <-result:
			t.Fatalf("got result (%v) before %s", err, desc())
		case <-time.After(time.Millisecond):
		}
	}
}

// waitForWaiter waits until something waits for the lock on the file at path.
// The waiter must send to result when it stops waiting.
func waitForWaiter(t *testing.T, path string, result <-chan error) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	inode := fmt.Sprintf(":%d ", info.Sys().(*syscall.Stat_t).Ino)
	var locks []byte
	waitUntil(t, result, func() bool {
		var err error
		if locks, err = os.ReadFile("/proc/locks"); err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(string(locks)) {
			if strings.Contains(line, "-> FLOCK") && strings.Contains(line, inode) {
				return true
			}
		}
		return false
	}, func() string {
		return fmt.Sprintf("a process waited for the lock on %q (inode%s); /proc/locks:\n%s", path, inode, locks)
	})
}

// TestLockReplaced checks that a lock is on the current lock file, even if the
// previous holder deleted the file that it waited for.
func TestLockReplaced(t *testing.T) {
	rootDir := t.TempDir()
	first := StateFile{RootDir: rootDir, ID: retryID}
	second := StateFile{RootDir: rootDir, ID: retryID}
	if err := first.lock(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- second.lock() }()
	waitForWaiter(t, first.lockPath(), done)
	// This deletes the lock file, because there is no state file.
	first.UnlockOrDie()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	locked, err := second.lockFile.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if current, err := os.Stat(second.lockPath()); err != nil || !os.SameFile(locked, current) {
		t.Errorf("Stat(%q) = (%v, %v), want the locked file", second.lockPath(), current, err)
	}
	second.UnlockOrDie()
	checkEmpty(t, rootDir)
}

// TestNewFailureKeepsReplacement checks that a failed creation has finished its
// cleanup when another container can take the ID.
func TestNewFailureKeepsReplacement(t *testing.T) {
	rootDir := t.TempDir()
	id := FullID{SandboxID: "sandbox", ContainerID: "container"}
	// New reads the state file of the sandbox with its own ID locked. A FIFO makes
	// it wait there.
	fifo := buildPath(rootDir, FullID{SandboxID: id.SandboxID, ContainerID: id.SandboxID}, stateFileExtension)
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	created := make(chan error, 1)
	go func() {
		_, err := New(&config.Config{RootDir: rootDir}, Args{
			ID: id.ContainerID,
			Spec: &specs.Spec{Annotations: map[string]string{
				specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeContainer,
				specutils.ContainerdSandboxIDAnnotation:     id.SandboxID,
			}},
		})
		created <- err
	}()
	var writer *os.File
	waitUntil(t, created, func() bool {
		var err error
		// Without O_NONBLOCK, this never returns if New does not open the FIFO.
		writer, err = os.OpenFile(fifo, os.O_WRONLY|unix.O_NONBLOCK, 0)
		if err != nil && !errors.Is(err, unix.ENXIO) {
			t.Fatal(err)
		}
		return err == nil
	}, func() string { return "New() opened the state file of the sandbox" })

	replacement := &Container{
		ID:         id.ContainerID,
		Spec:       &specs.Spec{},
		CreatedAt:  time.Now(),
		Sandbox:    &sandbox.Sandbox{ID: id.SandboxID, MountHints: &sentryapi.PodMountHints{}},
		Saver:      StateFile{RootDir: rootDir, ID: id},
		allowWrite: true,
	}
	replaced := make(chan error, 1)
	go func() {
		if err := replacement.Saver.LockForNew(); err != nil {
			replaced <- err
			return
		}
		defer replacement.Saver.UnlockOrDie()
		replaced <- replacement.saveLocked()
	}()
	waitForWaiter(t, replacement.Saver.lockPath(), replaced)
	// An empty state file is not valid.
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-created; err == nil {
		t.Error("New() succeeded without a sandbox")
	}
	if err := <-replaced; err != nil {
		t.Fatalf("creating the replacement failed: %v", err)
	}
	for _, path := range []string{replacement.Saver.statePath(), replacement.Saver.lockPath()} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("file of the replacement: %v", err)
		}
	}
}

// TestNewSubcontainerFailure checks that a creation that fails before it saves
// the container leaves no files, even if its cleanup fails too, because the
// sandbox runs but cannot be reached.
func TestNewSubcontainerFailure(t *testing.T) {
	rootDir := t.TempDir()
	root := &Container{
		ID:         retryID.ContainerID,
		Spec:       &specs.Spec{},
		Sandbox:    &sandbox.Sandbox{ID: retryID.SandboxID, MountHints: &sentryapi.PodMountHints{}},
		Saver:      StateFile{RootDir: rootDir, ID: retryID},
		allowWrite: true,
	}
	root.Sandbox.Pid.Store(sandboxtest.StartProcess(t, "runsc-sandbox", retryID.SandboxID))
	create(t, root)
	if _, err := New(&config.Config{RootDir: rootDir}, Args{
		ID: "container",
		Spec: &specs.Spec{Annotations: map[string]string{
			specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeContainer,
			specutils.ContainerdSandboxIDAnnotation:     retryID.SandboxID,
		}},
	}); err == nil || !strings.Contains(err.Error(), "no control socket found") {
		t.Errorf("New() = %v, want no control socket", err)
	}
	if err := root.Destroy(); err != nil {
		t.Errorf("Destroy() of the root container failed: %v", err)
	}
	checkEmpty(t, rootDir)
}

// TestNewFailurePoststop checks that a failed creation runs the Poststop hooks
// when its ID is unlocked again.
func TestNewFailurePoststop(t *testing.T) {
	rootDir := t.TempDir()
	hookOutput := filepath.Join(t.TempDir(), "hook")
	if _, err := New(&config.Config{RootDir: rootDir}, Args{
		ID: "container",
		Spec: &specs.Spec{
			Annotations: map[string]string{
				specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeContainer,
				specutils.ContainerdSandboxIDAnnotation:     retryID.SandboxID,
			},
			Hooks: poststopHook(rootDir, hookOutput),
		},
	}); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("New() = %v, want no state file of the sandbox", err)
	}
	checkPoststopHook(t, hookOutput)
}

// TestStartSubcontainerSandbox checks that a subcontainer start uses nothing if
// its sandbox was deleted or has exited, even if another sandbox or process has
// reused its ID or PID.
func TestStartSubcontainerSandbox(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name string
		// instanceID is that of the saved sandbox. The subcontainer has a copy of
		// one with "original".
		instanceID string
		// contents, if not nil, replaces the contents of the state file.
		contents []byte
		// deleted is set if there is no state file.
		deleted bool
		// sandboxID is the last argument of the process with the saved PID.
		sandboxID string
		// identity is the saved identity of that process.
		identity uint64
		// exited is set if that process is a zombie. Its real identity is saved.
		exited bool
		// wantErr is compared by type if it is a json.SyntaxError.
		wantErr error
	}{
		{name: "running", instanceID: "original", sandboxID: retryID.SandboxID},
		{name: "deleted", deleted: true, sandboxID: retryID.SandboxID, wantErr: os.ErrNotExist},
		{name: "replaced", instanceID: "replacement", sandboxID: retryID.SandboxID, wantErr: errReplaced},
		{name: "malformed", contents: []byte("{"), sandboxID: retryID.SandboxID, wantErr: &json.SyntaxError{}},
		{name: "exited", instanceID: "original", sandboxID: retryID.SandboxID, exited: true, wantErr: unix.ESRCH},
		{name: "PID reused", instanceID: "original", sandboxID: "other", wantErr: unix.ESRCH},
		{name: "PID reused, with identity", instanceID: "original", sandboxID: retryID.SandboxID, identity: 1, wantErr: unix.ESRCH},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rootDir := t.TempDir()
			pid := sandboxtest.StartProcess(t, "runsc-sandbox", tc.sandboxID)
			kill := func() {
				if err := specutils.KillProcess(pid, 0); err != nil {
					t.Fatal(err)
				}
			}
			identity := tc.identity
			if tc.exited {
				var err error
				if identity, err = specutils.ProcessIdentity(pid); err != nil {
					t.Error(err)
				}
				kill()
			} else {
				defer kill()
			}
			newSandbox := func(instanceID string) *sandbox.Sandbox {
				s := &sandbox.Sandbox{
					ID:          retryID.SandboxID,
					InstanceID:  instanceID,
					StartTime:   now,
					PidIdentity: identity,
					MountHints:  &sentryapi.PodMountHints{},
				}
				s.Pid.Store(pid)
				return s
			}
			if !tc.deleted {
				root := &Container{
					ID:         retryID.ContainerID,
					Spec:       &specs.Spec{},
					Sandbox:    newSandbox(tc.instanceID),
					Saver:      StateFile{RootDir: rootDir, ID: retryID},
					allowWrite: true,
				}
				root.Sandbox.CPULimits = &sandbox.CPULimits{WillRestore: true}
				create(t, root)
				defer root.Saver.close()
				if tc.contents != nil {
					if err := os.WriteFile(root.Saver.statePath(), tc.contents, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			c := &Container{
				ID:     "container",
				Status: Created,
				Spec: &specs.Spec{Annotations: map[string]string{
					specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeContainer,
				}},
				Sandbox:    newSandbox("original"),
				Saver:      StateFile{RootDir: rootDir, ID: FullID{SandboxID: retryID.SandboxID, ContainerID: "container"}},
				allowWrite: true,
			}
			check := func(name string, err error) {
				t.Helper()
				match := errors.Is(err, tc.wantErr)
				if _, ok := tc.wantErr.(*json.SyntaxError); ok {
					_, match = errors.AsType[*json.SyntaxError](err)
				}
				if !match {
					t.Fatalf("%s = %v, want %T %[3]v", name, err, tc.wantErr)
				}
			}
			process, limits, err := c.openSandbox(&config.Config{})
			check("openSandbox()", err)
			if tc.wantErr == nil {
				if limits == nil || !limits.WillRestore {
					t.Errorf("openSandbox() returned the CPU limits %+v, want those of the root container", limits)
				}
				if err := process.Close(); err != nil {
					t.Error(err)
				}
				return
			}
			create(t, c)
			defer c.Saver.close()
			check("Start()", c.Start(&config.Config{}))
			if c.GoferMountConfs != nil {
				t.Error("Start() began to create the gofer")
			}
		})
	}
}

// TestFinishSubcontainerStartKill checks that a subcontainer start that cannot
// apply the CPU limit kills its own sandbox, and changes nothing that another
// sandbox with the same ID may own, even if that one has reused the PID.
func TestFinishSubcontainerStartKill(t *testing.T) {
	// Changing the limit of a cgroup without a directory fails.
	cgroupDir := filepath.Join(t.TempDir(), "cgroup")
	cg := newCgroupV2(t, cgroupDir)
	if err := os.Remove(cgroupDir); err != nil {
		t.Fatal(err)
	}
	appQuota, runscQuota, period := int64(50000), int64(100000), uint64(100000)
	limits := &sandbox.CPULimits{
		App:       specs.LinuxCPU{Quota: &appQuota, Period: &period},
		Creation:  specs.LinuxCPU{Quota: &runscQuota, Period: &period},
		Lifecycle: specs.LinuxCPU{Quota: &runscQuota, Period: &period},
	}
	now := time.Now()
	for _, tc := range []struct {
		name string
		// instanceID and startTime are those of the saved sandbox. The
		// subcontainer has a copy of one with "original" and now.
		instanceID string
		startTime  time.Time
		// noInstanceIDs removes the instance IDs from both.
		noInstanceIDs bool
		// contents, if not nil, replaces the contents of the state file.
		contents []byte
		// deleted is set if there is no state file.
		deleted bool
		// limits are the saved CPU limits.
		limits *sandbox.CPULimits
		// wantErr is compared by type if it is a json.SyntaxError.
		wantErr error
		// wantIgnored is set if nothing happens if the kernel did not start.
		wantIgnored bool
	}{
		{name: "deleted", deleted: true, wantErr: os.ErrNotExist, wantIgnored: true},
		{name: "replaced", instanceID: "replacement", startTime: now, wantErr: errReplaced, wantIgnored: true},
		{name: "replaced by older runsc", startTime: now.Add(time.Nanosecond), wantErr: errReplaced, wantIgnored: true},
		{name: "replaced, no instance IDs", noInstanceIDs: true, startTime: now.Add(time.Nanosecond), wantErr: errReplaced, wantIgnored: true},
		{name: "malformed", contents: []byte("{"), wantErr: &json.SyntaxError{}},
		{name: "limit fails", instanceID: "original", startTime: now, limits: limits, wantErr: os.ErrNotExist},
		{name: "limit fails, saved by older runsc", startTime: now, limits: limits, wantErr: os.ErrNotExist},
	} {
		for _, kernelStarted := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/kernelStarted=%t", tc.name, kernelStarted), func(t *testing.T) {
				rootDir := t.TempDir()
				socket := filepath.Join(t.TempDir(), "socket")
				if err := os.WriteFile(socket, nil, 0600); err != nil {
					t.Fatal(err)
				}
				pid, reusedPID := startProcess(t), startProcess(t)
				pidfd, err := specutils.OpenProcess(pid, 0)
				if err != nil {
					t.Fatal(err)
				}
				process := os.NewFile(uintptr(pidfd), "pidfd")
				defer process.Close()
				newSandbox := func(instanceID string, startTime time.Time) *sandbox.Sandbox {
					s := &sandbox.Sandbox{
						ID:                retryID.SandboxID,
						InstanceID:        instanceID,
						StartTime:         startTime,
						ControlSocketPath: socket,
						CgroupJSON:        cg,
						Creating:          true,
						MountHints:        &sentryapi.PodMountHints{},
					}
					s.Pid.Store(reusedPID)
					return s
				}
				root := &Container{
					ID:         retryID.ContainerID,
					Spec:       &specs.Spec{},
					Sandbox:    newSandbox(tc.instanceID, tc.startTime),
					Saver:      StateFile{RootDir: rootDir, ID: retryID},
					allowWrite: true,
				}
				root.Sandbox.CPULimits = tc.limits
				statePath := root.Saver.statePath()
				if !tc.deleted {
					create(t, root)
					defer root.Saver.close()
					if tc.contents != nil {
						if err := os.WriteFile(statePath, tc.contents, 0600); err != nil {
							t.Fatal(err)
						}
					}
				}
				before, err := os.ReadFile(statePath)
				if err != nil && !(tc.deleted && os.IsNotExist(err)) {
					t.Fatal(err)
				}
				c := &Container{
					ID:      "container",
					Sandbox: newSandbox("original", now),
					Saver:   StateFile{RootDir: rootDir, ID: FullID{SandboxID: retryID.SandboxID, ContainerID: "container"}},
				}
				if tc.noInstanceIDs {
					c.Sandbox.InstanceID = ""
				}

				ignored := tc.wantIgnored && !kernelStarted
				wantErr := tc.wantErr
				if ignored {
					wantErr = nil
				}
				err = c.finishSubcontainerStart(process, kernelStarted)
				match := errors.Is(err, wantErr)
				if _, ok := wantErr.(*json.SyntaxError); ok {
					_, match = errors.AsType[*json.SyntaxError](err)
				}
				if !match {
					t.Errorf("finishSubcontainerStart(%t) = %v, want %T %[3]v", kernelStarted, err, wantErr)
				}
				for _, p := range []struct {
					name        string
					pid         int
					wantRunning bool
				}{
					{"sandbox", pid, ignored},
					{"process that reused the PID", reusedPID, true},
				} {
					if running, err := specutils.IsProcessRunning(p.pid, 0); err != nil || running != p.wantRunning {
						t.Errorf("%s running = (%t, %v), want (%t, nil)", p.name, running, err, p.wantRunning)
					}
					if err := specutils.KillProcess(p.pid, 0); err != nil {
						t.Error(err)
					}
				}
				if _, err := os.Stat(socket); err != nil {
					t.Errorf("control socket: %v", err)
				}
				if tc.deleted {
					checkEmpty(t, rootDir)
				} else if after, err := os.ReadFile(statePath); err != nil || !bytes.Equal(before, after) {
					t.Errorf("state file = (%q, %v), want %q", after, err, before)
				}
			})
		}
	}
}

// TestConcurrentContainers creates, changes and destroys containers with one ID
// from several users at the same time. It checks that the lock excludes them,
// and that each container is destroyed once.
func TestConcurrentContainers(t *testing.T) {
	const users, rounds = 3, 100
	rootDir := t.TempDir()
	hookOutput := filepath.Join(t.TempDir(), "hook")
	var (
		holders atomic.Int32
		created atomic.Int32
	)
	hold := func() error {
		defer holders.Add(-1)
		if got := holders.Add(1); got != 1 {
			return fmt.Errorf("%d users hold the lock", got)
		}
		time.Sleep(10 * time.Microsecond)
		return nil
	}
	create := func() error {
		c := &Container{
			ID:         retryID.ContainerID,
			CreatedAt:  time.Now(),
			Sandbox:    &sandbox.Sandbox{ID: retryID.SandboxID, MountHints: &sentryapi.PodMountHints{}},
			Saver:      StateFile{RootDir: rootDir, ID: retryID},
			allowWrite: true,
		}
		if err := c.Saver.LockForNew(); err != nil {
			if strings.Contains(err.Error(), "container already exists") {
				return nil
			}
			return err
		}
		defer c.Saver.close()
		defer c.Saver.UnlockOrDie()
		c.Spec = &specs.Spec{Hooks: &specs.Hooks{Poststop: []specs.Hook{{
			Path: "/bin/sh",
			Args: []string{"sh", "-c", `echo "$1" >> "$2"`, "sh", strconv.Itoa(int(created.Add(1))), hookOutput},
		}}}}
		if err := hold(); err != nil {
			return err
		}
		return c.saveLocked()
	}
	use := func(fn func(c *Container) error) error {
		c, err := Load(rootDir, retryID, LoadOpts{Exact: true, SkipCheck: true})
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		return fn(c)
	}
	destroy := func(c *Container) error { return c.Destroy() }

	var g errgroup.Group
	for range users {
		g.Go(func() error {
			for range rounds {
				if err := create(); err != nil {
					return fmt.Errorf("creating: %w", err)
				}
				if err := use(func(c *Container) error {
					defer c.Saver.close()
					err := c.modify(hold)
					if errors.Is(err, os.ErrNotExist) || errors.Is(err, errReplaced) {
						return nil
					}
					return err
				}); err != nil {
					return fmt.Errorf("modifying: %w", err)
				}
				if err := use(destroy); err != nil {
					return fmt.Errorf("destroying: %w", err)
				}
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		t.Fatal(err)
	}
	if err := use(destroy); err != nil {
		t.Fatal(err)
	}
	checkEmpty(t, rootDir)
	// The hooks of two containers can run at the same time.
	want := make([]string, created.Load())
	for i := range want {
		want[i] = strconv.Itoa(i + 1)
	}
	slices.Sort(want)
	got, err := os.ReadFile(hookOutput)
	if ran := slices.Sorted(strings.FieldsSeq(string(got))); err != nil || !slices.Equal(ran, want) {
		t.Errorf("Poststop hooks wrote (%q, %v), want %q", ran, err, want)
	}
}
