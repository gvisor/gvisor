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
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	"gvisor.dev/gvisor/runsc/specutils"
)

// waitForWaiter waits until something waits for the lock on the file at path.
func waitForWaiter(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	inode := fmt.Sprintf(":%d ", info.Sys().(*syscall.Stat_t).Ino)
	for ; ; time.Sleep(time.Millisecond) {
		locks, err := os.ReadFile("/proc/locks")
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(string(locks)) {
			if strings.Contains(line, "-> FLOCK") && strings.Contains(line, inode) {
				return
			}
		}
	}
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
	waitForWaiter(t, first.lockPath())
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
	writer, err := os.OpenFile(fifo, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}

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
	waitForWaiter(t, replacement.Saver.lockPath())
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

// TestFinishSubcontainerStartStale checks that a subcontainer start does not
// change a sandbox that replaced its own, nor remove the control socket at the
// same path.
func TestFinishSubcontainerStartStale(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		for _, kernelStarted := range []bool{false, true} {
			t.Run(fmt.Sprintf("replaced=%t,kernelStarted=%t", replaced, kernelStarted), func(t *testing.T) {
				rootDir := t.TempDir()
				socket := filepath.Join(t.TempDir(), "socket")
				if err := os.WriteFile(socket, nil, 0600); err != nil {
					t.Fatal(err)
				}
				newSandbox := func(startTime time.Time) *sandbox.Sandbox {
					return &sandbox.Sandbox{
						ID:                retryID.SandboxID,
						StartTime:         startTime,
						ControlSocketPath: socket,
						Creating:          true,
						MountHints:        &sentryapi.PodMountHints{},
					}
				}
				now := time.Now()
				if replaced {
					create(t, &Container{
						ID:         retryID.ContainerID,
						Spec:       &specs.Spec{},
						CreatedAt:  now,
						Sandbox:    newSandbox(now),
						Saver:      StateFile{RootDir: rootDir, ID: retryID},
						allowWrite: true,
					})
				}
				c := &Container{
					ID:      "container",
					Sandbox: newSandbox(now.Add(-time.Second)),
					Saver:   StateFile{RootDir: rootDir, ID: FullID{SandboxID: retryID.SandboxID, ContainerID: "container"}},
				}
				var want error
				if kernelStarted {
					want = os.ErrNotExist
					if replaced {
						want = errReplaced
					}
				}
				if err := c.finishSubcontainerStart(kernelStarted); !errors.Is(err, want) {
					t.Errorf("finishSubcontainerStart(%t) = %v, want %v", kernelStarted, err, want)
				}
				if _, err := os.Stat(socket); err != nil {
					t.Errorf("control socket: %v", err)
				}
				if !replaced {
					checkEmpty(t, rootDir)
					return
				}
				root, err := Load(rootDir, retryID, LoadOpts{Exact: true, SkipCheck: true})
				if err != nil {
					t.Fatal(err)
				}
				defer root.Saver.close()
				if !root.Sandbox.Creating {
					t.Error("the start changed the sandbox that replaced its own")
				}
			})
		}
	}
}

// TestFinishSubcontainerStartFailure checks that a subcontainer start that
// cannot apply the CPU limit stops the processes in the saved state of the
// sandbox, not those in its own older copy.
func TestFinishSubcontainerStartFailure(t *testing.T) {
	rootDir := t.TempDir()
	// Changing the limit of a cgroup without a directory fails.
	cgroupDir := filepath.Join(t.TempDir(), "cgroup")
	cg := newCgroupV2(t, cgroupDir)
	if err := os.Remove(cgroupDir); err != nil {
		t.Fatal(err)
	}
	appQuota, lifecycleQuota, period := int64(50000), int64(100000), uint64(100000)
	newSandbox := func(startTime time.Time) *sandbox.Sandbox {
		return &sandbox.Sandbox{
			ID:         retryID.SandboxID,
			StartTime:  startTime,
			CgroupJSON: cg,
			CPULimits: &sandbox.CPULimits{
				App:       specs.LinuxCPU{Quota: &appQuota, Period: &period},
				Creation:  specs.LinuxCPU{Quota: &appQuota, Period: &period},
				Lifecycle: specs.LinuxCPU{Quota: &lifecycleQuota, Period: &period},
			},
			MountHints: &sentryapi.PodMountHints{},
		}
	}
	now := time.Now()
	root := &Container{
		ID:         retryID.ContainerID,
		Spec:       &specs.Spec{},
		CreatedAt:  now,
		Sandbox:    newSandbox(now),
		Saver:      StateFile{RootDir: rootDir, ID: retryID},
		allowWrite: true,
	}
	savedPID, stalePID := startProcess(t), startProcess(t)
	root.Sandbox.Pid.Store(savedPID)
	create(t, root)
	defer root.Saver.close()
	c := &Container{
		ID:      "container",
		Sandbox: newSandbox(now),
		Saver:   StateFile{RootDir: rootDir, ID: FullID{SandboxID: retryID.SandboxID, ContainerID: "container"}},
	}
	c.Sandbox.Pid.Store(stalePID)

	if err := c.finishSubcontainerStart(true /* kernelStarted */); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("finishSubcontainerStart(true) = %v, want %v", err, os.ErrNotExist)
	}
	if running, err := specutils.IsProcessRunning(savedPID, 0); err != nil || running {
		t.Errorf("saved process running = (%t, %v), want (false, nil)", running, err)
	}
	if running, err := specutils.IsProcessRunning(stalePID, 0); err != nil || !running {
		t.Errorf("process of the older copy running = (%t, %v), want (true, nil)", running, err)
	}
	if err := unix.Kill(stalePID, unix.SIGKILL); err != nil {
		t.Error(err)
	}
	saved, err := Load(rootDir, retryID, LoadOpts{Exact: true, SkipCheck: true})
	if err != nil {
		t.Fatal(err)
	}
	defer saved.Saver.close()
	if got := saved.Sandbox.Pid.Load(); got != 0 {
		t.Errorf("saved sandbox PID = %d, want 0", got)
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
			Args: []string{"sh", "-c", "echo " + strconv.Itoa(int(created.Add(1))) + " >> " + hookOutput},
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
	var want strings.Builder
	for i := range created.Load() {
		fmt.Fprintln(&want, i+1)
	}
	if got, err := os.ReadFile(hookOutput); err != nil || string(got) != want.String() {
		t.Errorf("Poststop hooks wrote (%q, %v), want %q", got, err, want.String())
	}
}
