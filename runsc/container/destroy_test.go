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
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/bpf"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/gvisorbinaries"
	"gvisor.dev/gvisor/runsc/sandbox"
	"gvisor.dev/gvisor/runsc/sandbox/sandboxtest"
	"gvisor.dev/gvisor/runsc/specutils"
)

// stopGoferPIDEnv makes the test binary run stopWithoutFDs, with its value as
// the PID of the gofer, instead of the tests.
const stopGoferPIDEnv = "GVISOR_TEST_STOP_GOFER_PID"

// destroyRootDirEnv makes the test binary run destroyWithUnkillable, with its
// value as the root directory, instead of the tests.
const destroyRootDirEnv = "GVISOR_TEST_DESTROY_ROOT_DIR"

// unkillablePIDEnv is the PID of the process that destroyWithUnkillable cannot
// kill.
const unkillablePIDEnv = "GVISOR_TEST_UNKILLABLE_PID"

func init() {
	if goferPID, ok := os.LookupEnv(stopGoferPIDEnv); ok {
		if err := stopWithoutFDs(goferPID); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if rootDir, ok := os.LookupEnv(destroyRootDirEnv); ok {
		if err := destroyWithUnkillable(rootDir); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
}

// uninstallCounter is a cgroup that counts the calls of Uninstall.
type uninstallCounter struct {
	cgroup.Cgroup
	uninstalls int
}

func (c *uninstallCounter) Uninstall() error {
	c.uninstalls++
	return nil
}

// stopWithoutFDs calls Container.stop without and then with free file
// descriptors, which KillProcess needs.
func stopWithoutFDs(goferPID string) error {
	pid, err := strconv.Atoi(goferPID)
	if err != nil {
		return err
	}
	// The gofer is not really a child of this process. A stop that waits for a
	// gofer that it did not kill therefore gets ECHILD, and does not hang.
	cg := &uninstallCounter{}
	c := &Container{ID: "container", goferIsChild: true, CompatCgroup: cgroup.CgroupJSON{Cgroup: cg}}
	c.GoferPid.Store(pid)

	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		return fmt.Errorf("Getrlimit: %w", err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 0, Max: limit.Max}); err != nil {
		return fmt.Errorf("Setrlimit(0): %w", err)
	}
	if err := c.stop(); !errors.Is(err, unix.EMFILE) {
		return fmt.Errorf("stop() without free file descriptors = %v, want EMFILE", err)
	}
	if got := c.GoferPid.Load(); got != pid {
		return fmt.Errorf("GoferPid after failed stop() = %d, want %d", got, pid)
	}
	if cg.uninstalls != 1 {
		return fmt.Errorf("failed stop() uninstalled the cgroup %d times, want 1", cg.uninstalls)
	}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		return fmt.Errorf("Setrlimit(%+v): %w", limit, err)
	}
	if running, err := specutils.IsProcessRunning(pid, 0); err != nil || !running {
		return fmt.Errorf("gofer running after failed stop() = (%t, %v), want (true, nil)", running, err)
	}
	if err := c.stop(); err != nil {
		return fmt.Errorf("second stop() failed: %w", err)
	}
	if running, err := specutils.IsProcessRunning(pid, 0); err != nil || running {
		return fmt.Errorf("gofer running after stop() = (%t, %v), want (false, nil)", running, err)
	}
	if got := c.GoferPid.Load(); got != 0 {
		return fmt.Errorf("GoferPid after stop() = %d, want 0", got)
	}
	return nil
}

// TestStopKillGoferError checks that stop reports that it could not kill the
// gofer, and can be called again.
func TestStopKillGoferError(t *testing.T) {
	// Any process can stand in for the gofer.
	pid := startProcess(t)
	// The child changes its file descriptor limit, which applies to the whole
	// process.
	cmd := exec.Command("/proc/self/exe")
	cmd.Env = append(os.Environ(), stopGoferPIDEnv+"="+strconv.Itoa(pid))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("child failed: %v\n%s", err, out)
	}
}

// destroyWithUnkillable loads the container in rootDir and calls Destroy, which
// must fail because it cannot open a pidfd for one process.
func destroyWithUnkillable(rootDir string) error {
	val, ok := os.LookupEnv(unkillablePIDEnv)
	if !ok {
		return fmt.Errorf("%s is not set", unkillablePIDEnv)
	}
	pid, err := strconv.ParseUint(val, 10, 32)
	if err != nil {
		return err
	}
	c, err := Load(rootDir, retryID, LoadOpts{Exact: true, SkipCheck: true})
	if err != nil {
		return err
	}
	// The offsets are those of nr and args[0] in struct seccomp_data.
	if err := seccomp.SetFilter([]bpf.Instruction{
		bpf.Stmt(bpf.Ld|bpf.Abs|bpf.W, 0),
		bpf.Jump(bpf.Jmp|bpf.Jeq|bpf.K, unix.SYS_PIDFD_OPEN, 0, 3),
		bpf.Stmt(bpf.Ld|bpf.Abs|bpf.W, 16),
		bpf.Jump(bpf.Jmp|bpf.Jeq|bpf.K, uint32(pid), 0, 1),
		bpf.Stmt(bpf.Ret|bpf.K, uint32(linux.SECCOMP_RET_ERRNO.WithReturnCode(uint16(unix.EPERM)))),
		bpf.Stmt(bpf.Ret|bpf.K, uint32(linux.SECCOMP_RET_ALLOW)),
	}); err != nil {
		return fmt.Errorf("SetFilter: %w", err)
	}
	if err := c.Destroy(); !errors.Is(err, unix.EPERM) {
		return fmt.Errorf("Destroy() = %v, want EPERM", err)
	}
	return nil
}

// retryID is the ID of the container of TestDestroyRetry.
var retryID = FullID{SandboxID: "sandbox", ContainerID: "sandbox"}

// startProcess starts a process that is recognized as the netgofer of the
// sandbox of retryID, and that the test must kill.
func startProcess(t *testing.T) (pid int) {
	t.Helper()
	return sandboxtest.StartProcess(t, gvisorbinaries.Netgofer.Name, retryID.SandboxID)
}

// create saves c as a new container.
func create(t *testing.T, c *Container) {
	t.Helper()
	if err := c.Saver.LockForNew(); err != nil {
		t.Fatal(err)
	}
	defer c.Saver.UnlockOrDie()
	if err := c.saveLocked(); err != nil {
		t.Fatal(err)
	}
}

// poststopHook returns a Poststop hook that appends the names of the files in
// rootDir to the file at output, and then "ran" if it could list them.
func poststopHook(rootDir, output string) *specs.Hooks {
	return &specs.Hooks{Poststop: []specs.Hook{{
		Path: "/bin/sh",
		Args: []string{"sh", "-c", `{ ls -A "$1" && echo ran; } >> "$2"`, "sh", rootDir, output},
	}}}
}

// checkPoststopHook checks that the hook that poststopHook returned ran once,
// and that there was no lock file, which there is while the ID is locked.
func checkPoststopHook(t *testing.T, output string) {
	t.Helper()
	if got, err := os.ReadFile(output); err != nil || string(got) != "ran\n" {
		t.Errorf("hook wrote (%q, %v), want one run in an empty directory", got, err)
	}
}

// checkEmpty checks that a root directory has no state or lock files.
func checkEmpty(t *testing.T, rootDir string) {
	t.Helper()
	if entries, err := os.ReadDir(rootDir); err != nil || len(entries) != 0 {
		t.Errorf("ReadDir(%q) = (%v, %v), want no files", rootDir, entries, err)
	}
}

// newCgroupV2 returns a cgroup that owns only the given directory.
func newCgroupV2(t *testing.T, dir string) cgroup.CgroupJSON {
	t.Helper()
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]any{"cgroupv2": map[string]any{
		"Mountpoint":  filepath.Dir(dir),
		"Path":        filepath.Base(dir),
		"Controllers": []string{"cpu", "cpuset", "io", "memory", "pids", "hugetlb"},
		"Own":         []string{dir},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var cg cgroup.CgroupJSON
	if err := json.Unmarshal(data, &cg); err != nil {
		t.Fatal(err)
	}
	return cg
}

// TestDestroyRetry makes each step of Destroy that can be retried fail once.
// Destroy must then finish all other steps, and a second call must finish the
// failed one, in the same process or after the container is loaded again.
func TestDestroyRetry(t *testing.T) {
	const (
		sandboxProcess  = "sandbox"
		goferProcess    = "gofer"
		netgoferProcess = "netgofer"

		controlSocket   = "control-socket"
		containerCgroup = "container-cgroup"
		sandboxCgroup   = "sandbox-cgroup"
		filestore       = "filestore"
		sharedFilestore = "shared-filestore"
		stateFile       = "state-file"
	)
	processes := []string{sandboxProcess, goferProcess, netgoferProcess}
	files := []string{controlSocket, containerCgroup, sandboxCgroup, filestore, sharedFilestore}

	test := func(t *testing.T, failed string, reload bool) {
		t.Parallel()
		dir := t.TempDir()
		rootDir, rootfs, sharedDir := t.TempDir(), t.TempDir(), t.TempDir()
		hookOutput := filepath.Join(dir, "hook")
		paths := map[string]string{
			controlSocket:   filepath.Join(dir, controlSocket),
			containerCgroup: filepath.Join(dir, containerCgroup),
			sandboxCgroup:   filepath.Join(dir, sandboxCgroup),
			filestore:       sentryapi.SelfFilestorePath(rootfs, retryID.SandboxID),
			sharedFilestore: sentryapi.SelfFilestorePath(sharedDir, retryID.SandboxID),
		}
		mountHints, err := sentryapi.NewPodMountHints(&specs.Spec{Annotations: map[string]string{
			sentryapi.MountPrefix + "vol.source": sharedDir,
			sentryapi.MountPrefix + "vol.type":   "tmpfs",
			sentryapi.MountPrefix + "vol.share":  "pod",
		}})
		if err != nil {
			t.Fatal(err)
		}
		c := &Container{
			ID: retryID.ContainerID,
			Spec: &specs.Spec{
				Root:  &specs.Root{Path: rootfs},
				Hooks: poststopHook(rootDir, hookOutput),
			},
			// The sandbox has no control server, so load must not check the status.
			Status:       Running,
			CompatCgroup: newCgroupV2(t, paths[containerCgroup]),
			Sandbox: &sandbox.Sandbox{
				ID:                retryID.SandboxID,
				ControlSocketPath: paths[controlSocket],
				CgroupJSON:        newCgroupV2(t, paths[sandboxCgroup]),
				MountHints:        mountHints,
			},
			Saver:           StateFile{RootDir: rootDir, ID: retryID},
			GoferMountConfs: specutils.GoferMountConfFlags{{Lower: specutils.Lisafs, Upper: specutils.SelfOverlay}},
			allowWrite:      true,
		}
		for _, name := range []string{controlSocket, filestore, sharedFilestore} {
			if name == failed {
				continue // A directory, created below.
			}
			if err := os.WriteFile(paths[name], nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		pids := make(map[string]int)
		for _, name := range processes {
			pids[name] = startProcess(t)
		}
		c.Sandbox.Pid.Store(pids[sandboxProcess])
		c.GoferPid.Store(pids[goferProcess])
		c.Sandbox.NetgoferPid.Store(pids[netgoferProcess])
		create(t, c)

		load := func() *Container {
			t.Helper()
			loaded, err := Load(rootDir, retryID, LoadOpts{Exact: true, SkipCheck: true})
			if err != nil {
				t.Fatalf("Load() failed: %v", err)
			}
			return loaded
		}
		// check checks that only the given resource is left.
		check := func(left string) {
			t.Helper()
			for _, name := range processes {
				if running, err := specutils.IsProcessRunning(pids[name], 0); err != nil || running != (name == left) {
					t.Errorf("IsProcessRunning(%s) = (%t, %v), want (%t, nil)", name, running, err, name == left)
				}
			}
			for _, name := range files {
				if _, err := os.Lstat(paths[name]); name == left && err != nil || name != left && !os.IsNotExist(err) {
					t.Errorf("Lstat(%s) = %v, want existence %t", name, err, name == left)
				}
			}
		}

		// The state files cannot be deleted if this path is a nonempty directory.
		paths[stateFile] = c.Saver.tmpStatePath()
		if pid, ok := pids[failed]; ok {
			// The filter that makes the kill fail cannot be removed, so use it in
			// another process.
			cmd := exec.Command("/proc/self/exe")
			cmd.Env = append(os.Environ(), destroyRootDirEnv+"="+rootDir, unkillablePIDEnv+"="+strconv.Itoa(pid))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("child failed: %v\n%s", err, out)
			}
		} else {
			// A nonempty directory makes removal fail even when run as root.
			child := filepath.Join(paths[failed], "child")
			if err := os.MkdirAll(child, 0755); err != nil {
				t.Fatal(err)
			}
			if err := c.Destroy(); !errors.Is(err, unix.ENOTEMPTY) {
				t.Fatalf("first Destroy() = %v, want ENOTEMPTY", err)
			}
			if err := os.Remove(child); err != nil {
				t.Fatal(err)
			}
		}
		check(failed)
		if _, err := os.Stat(hookOutput); !os.IsNotExist(err) {
			t.Errorf("Stat(hook output) = %v after failed Destroy(), want not exist", err)
		}
		saved := load()
		// Destroy cannot save anything if the state file step fails.
		if failed != stateFile {
			if saved.Status != Stopped {
				t.Errorf("saved status = %v, want %v", saved.Status, Stopped)
			}
			for name, got := range map[string]int{
				sandboxProcess:  saved.Sandbox.Pid.Load(),
				goferProcess:    saved.GoferPid.Load(),
				netgoferProcess: saved.Sandbox.NetgoferPid.Load(),
			} {
				want := 0
				if name == failed {
					want = pids[name]
				}
				if got != want {
					t.Errorf("saved PID of %s = %d, want %d", name, got, want)
				}
			}
		}

		first, second := c, saved
		if reload {
			first, second = saved, c
		}
		// The second call has nothing to do.
		for i, c := range []*Container{first, second} {
			if err := c.Destroy(); err != nil {
				t.Fatalf("Destroy() after %d successful calls failed: %v", i, err)
			}
		}
		check("")
		checkEmpty(t, rootDir)
		checkPoststopHook(t, hookOutput)
	}
	for _, name := range []string{controlSocket, containerCgroup, sandboxCgroup, stateFile} {
		t.Run(name+"/same_process", func(t *testing.T) { test(t, name, false) })
		t.Run(name+"/reload", func(t *testing.T) { test(t, name, true) })
	}
	for _, name := range processes {
		t.Run(name+"/reload", func(t *testing.T) { test(t, name, true) })
	}
}

// TestDestroySubcontainerRetry checks that a subcontainer that its sandbox does
// not destroy can be destroyed once the sandbox has exited.
func TestDestroySubcontainerRetry(t *testing.T) {
	sandboxPID := sandboxtest.StartProcess(t, "runsc-sandbox", retryID.SandboxID)
	rootDir := t.TempDir()
	id := FullID{SandboxID: retryID.SandboxID, ContainerID: "container"}
	c := &Container{
		ID:         id.ContainerID,
		Spec:       &specs.Spec{},
		Status:     Stopped,
		Sandbox:    &sandbox.Sandbox{ID: id.SandboxID, MountHints: &sentryapi.PodMountHints{}},
		Saver:      StateFile{RootDir: rootDir, ID: id},
		allowWrite: true,
	}
	c.Sandbox.Pid.Store(sandboxPID)
	create(t, c)
	// The sandbox has no control socket.
	if err := c.Destroy(); err == nil || !strings.Contains(err.Error(), "no control socket found") {
		t.Errorf("Destroy() = %v, want no control socket error", err)
	}
	if err := specutils.KillProcess(sandboxPID, 0); err != nil {
		t.Fatal(err)
	}
	c, err := Load(rootDir, id, LoadOpts{Exact: true})
	if err != nil {
		t.Fatalf("Load() after failed Destroy() failed: %v", err)
	}
	if err := c.Destroy(); err != nil {
		t.Errorf("Destroy() after the sandbox exited failed: %v", err)
	}
}

// TestDestroyControlSocketLookupError checks that Destroy keeps the container if
// it cannot tell whether the control socket is gone.
func TestDestroyControlSocketLookupError(t *testing.T) {
	rootDir := t.TempDir()
	socketDir := filepath.Join(t.TempDir(), "loop")
	if err := os.Symlink(socketDir, socketDir); err != nil {
		t.Fatal(err)
	}
	c := &Container{
		ID:   retryID.ContainerID,
		Spec: &specs.Spec{},
		Sandbox: &sandbox.Sandbox{
			ID:                retryID.SandboxID,
			ControlSocketPath: filepath.Join(socketDir, "socket"),
			MountHints:        &sentryapi.PodMountHints{},
		},
		Saver:      StateFile{RootDir: rootDir, ID: retryID},
		allowWrite: true,
	}
	create(t, c)
	if err := c.Destroy(); !errors.Is(err, unix.ELOOP) {
		t.Errorf("Destroy() = %v, want ELOOP", err)
	}
	if err := os.Remove(socketDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(socketDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.Sandbox.ControlSocketPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := c.Destroy(); err != nil {
		t.Errorf("second Destroy() failed: %v", err)
	}
	checkEmpty(t, socketDir)
	checkEmpty(t, rootDir)
}

// TestDestroyStale checks that Destroy works on the saved state, not on the state
// from before another process changed it.
func TestDestroyStale(t *testing.T) {
	newContainer := func(t *testing.T, rootDir, instanceID string, createdAt time.Time) *Container {
		t.Helper()
		c := &Container{
			ID:         retryID.ContainerID,
			Spec:       &specs.Spec{},
			Status:     Created,
			InstanceID: instanceID,
			CreatedAt:  createdAt,
			Sandbox:    &sandbox.Sandbox{ID: retryID.SandboxID, MountHints: &sentryapi.PodMountHints{}},
			Saver:      StateFile{RootDir: rootDir, ID: retryID},
			allowWrite: true,
		}
		create(t, c)
		return c
	}
	load := func(t *testing.T, rootDir string) *Container {
		t.Helper()
		c, err := Load(rootDir, retryID, LoadOpts{Exact: true, SkipCheck: true})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	running := func(t *testing.T, pid int) bool {
		t.Helper()
		running, err := specutils.IsProcessRunning(pid, 0)
		if err != nil {
			t.Fatal(err)
		}
		return running
	}

	t.Run("started", func(t *testing.T) {
		rootDir := t.TempDir()
		c := newContainer(t, rootDir, "instance", time.Now())
		stale := load(t, rootDir)
		goferPID, netgoferPID := startProcess(t), startProcess(t)
		if err := c.modify(func() error {
			c.GoferPid.Store(goferPID)
			c.GoferMountConfs = specutils.GoferMountConfFlags{{Lower: specutils.Lisafs}}
			c.Sandbox.NetgoferPid.Store(netgoferPID)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := stale.Destroy(); err != nil {
			t.Errorf("Destroy() failed: %v", err)
		}
		if running(t, goferPID) || running(t, netgoferPID) {
			t.Error("Destroy() did not stop processes started after the container was loaded")
		}
	})

	t.Run("moved", func(t *testing.T) {
		dir := t.TempDir()
		oldRoot, newRoot := filepath.Join(dir, "old"), filepath.Join(dir, "new")
		if err := os.Mkdir(oldRoot, 0755); err != nil {
			t.Fatal(err)
		}
		c := newContainer(t, oldRoot, "instance", time.Now())
		pid := startProcess(t)
		if err := c.modify(func() error {
			c.Sandbox.Pid.Store(pid)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(oldRoot, newRoot); err != nil {
			t.Fatal(err)
		}
		if err := load(t, newRoot).Destroy(); err != nil {
			t.Errorf("Destroy() failed: %v", err)
		}
		if running(t, pid) {
			t.Error("Destroy() did not stop the sandbox")
		}
		checkEmpty(t, newRoot)
	})

	t.Run("deleted", func(t *testing.T) {
		rootDir := t.TempDir()
		c := newContainer(t, rootDir, "instance", time.Now())
		// The stale copy still has a cgroup path, and another container uses it.
		stale := load(t, rootDir)
		path := filepath.Join(t.TempDir(), "cgroup")
		stale.CompatCgroup = newCgroupV2(t, path)
		if err := c.Destroy(); err != nil {
			t.Fatal(err)
		}
		if err := stale.Destroy(); err != nil {
			t.Errorf("Destroy() of the deleted container failed: %v", err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Errorf("Destroy() removed the cgroup of another container: %v", err)
		}
		if _, err := Load(rootDir, retryID, LoadOpts{Exact: true}); !os.IsNotExist(err) {
			t.Errorf("Load() of the deleted container = %v, want not exist", err)
		}
		checkEmpty(t, rootDir)
	})

	t.Run("stopped", func(t *testing.T) {
		rootDir := t.TempDir()
		c := newContainer(t, rootDir, "instance", time.Now())
		sandboxPID, goferPID, netgoferPID := startProcess(t), startProcess(t), startProcess(t)
		if err := c.modify(func() error {
			c.Sandbox.Pid.Store(sandboxPID)
			c.GoferPid.Store(goferPID)
			c.GoferMountConfs = specutils.GoferMountConfFlags{{Lower: specutils.Lisafs}}
			c.Sandbox.NetgoferPid.Store(netgoferPID)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		stale := load(t, rootDir)
		// As a Destroy that fails later does.
		if err := c.modify(c.stop); err != nil {
			t.Fatal(err)
		}
		if err := stale.modify(func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		saved := load(t, rootDir)
		for name, got := range map[string]int{
			"sandbox":  saved.Sandbox.Pid.Load(),
			"gofer":    saved.GoferPid.Load(),
			"netgofer": saved.Sandbox.NetgoferPid.Load(),
		} {
			if got != 0 {
				t.Errorf("PID of the stopped %s = %d after another process saved the container, want 0", name, got)
			}
		}
	})

	for _, tc := range []struct {
		name                      string
		instanceID, newInstanceID string
		age                       time.Duration // Time between the creations.
	}{
		{name: "replaced", instanceID: "old", newInstanceID: "new"},
		{name: "replaced by older runsc", instanceID: "old", age: time.Nanosecond},
		{name: "replaced, no instance IDs", age: time.Nanosecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rootDir := t.TempDir()
			now := time.Now()
			c := newContainer(t, rootDir, tc.instanceID, now)
			stale := load(t, rootDir)
			if err := c.Destroy(); err != nil {
				t.Fatal(err)
			}
			replacement := newContainer(t, rootDir, tc.newInstanceID, now.Add(tc.age))
			pid := startProcess(t)
			if err := replacement.modify(func() error {
				replacement.Sandbox.Pid.Store(pid)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if err := stale.Destroy(); err != nil {
				t.Errorf("Destroy() of the replaced container failed: %v", err)
			}
			if !running(t, pid) {
				t.Error("Destroy() stopped the sandbox of the new container")
			}
			if err := load(t, rootDir).Destroy(); err != nil {
				t.Errorf("Destroy() of the new container failed: %v", err)
			}
		})
	}
}

func TestDestroyGoferMountConfMismatch(t *testing.T) {
	for _, tc := range []struct {
		name  string
		confs specutils.GoferMountConfFlags
	}{
		{name: "no configs", confs: specutils.GoferMountConfFlags{}},
		{name: "missing submount config", confs: specutils.GoferMountConfFlags{
			{Lower: specutils.Lisafs, Upper: specutils.SelfOverlay},
		}},
		{name: "surplus config", confs: specutils.GoferMountConfFlags{
			{Lower: specutils.Lisafs, Upper: specutils.SelfOverlay},
			{Lower: specutils.Lisafs, Upper: specutils.SelfOverlay},
			{Lower: specutils.Lisafs, Upper: specutils.SelfOverlay},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rootDir := t.TempDir()
			c := &Container{
				ID: "container",
				Spec: &specs.Spec{
					Root:   &specs.Root{Path: rootDir},
					Mounts: []specs.Mount{{Type: "bind", Source: t.TempDir(), Destination: "/mnt"}},
				},
				Status:          Stopped,
				Saver:           StateFile{RootDir: t.TempDir(), ID: FullID{SandboxID: "sandbox", ContainerID: "container"}},
				allowWrite:      true,
				GoferMountConfs: tc.confs,
			}
			filestore := sentryapi.SelfFilestorePath(rootDir, c.sandboxID())
			if err := os.WriteFile(filestore, nil, 0600); err != nil {
				t.Fatal(err)
			}
			create(t, c)
			if err := c.Destroy(); err == nil || !strings.Contains(err.Error(), "gofer mount config count") {
				t.Errorf("Destroy() = %v, want a gofer mount config count error", err)
			}
			// Destroy does not remove filestores based on configs that do not
			// match the mounts.
			if _, err := os.Stat(filestore); err != nil {
				t.Errorf("Stat(%q) = %v, want the filestore to remain", filestore, err)
			}
		})
	}
}

func TestDestroySelfFilestore(t *testing.T) {
	for _, mount := range []string{"rootfs", "bind"} {
		for _, state := range []string{"present", "missing_file", "nonempty_directory"} {
			t.Run(mount+"/"+state, func(t *testing.T) {
				mountDir := t.TempDir()
				c := &Container{
					ID:         "container",
					Spec:       &specs.Spec{Root: &specs.Root{Path: mountDir}},
					Status:     Stopped,
					Saver:      StateFile{RootDir: t.TempDir(), ID: FullID{SandboxID: "sandbox", ContainerID: "container"}},
					allowWrite: true,
					GoferMountConfs: specutils.GoferMountConfFlags{
						{Lower: specutils.Lisafs, Upper: specutils.SelfOverlay},
					},
				}
				if mount == "bind" {
					c.Spec.Root.Path = t.TempDir()
					c.Spec.Mounts = []specs.Mount{{Type: "bind", Source: mountDir, Destination: "/mnt"}}
					c.GoferMountConfs[0].Upper = specutils.NoOverlay
					c.GoferMountConfs = append(c.GoferMountConfs, specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.SelfOverlay})
				}
				filestore := sentryapi.SelfFilestorePath(mountDir, c.sandboxID())
				switch state {
				case "present":
					if err := os.WriteFile(filestore, nil, 0600); err != nil {
						t.Fatal(err)
					}
				case "nonempty_directory":
					// A nonempty directory makes removal fail even when run as root.
					if err := os.Mkdir(filestore, 0755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(filestore, "child"), nil, 0600); err != nil {
						t.Fatal(err)
					}
				}

				create(t, c)
				err := c.Destroy()
				if state == "nonempty_directory" {
					if err == nil || !strings.Contains(err.Error(), "failed to delete filestore file") {
						t.Fatalf("Destroy() = %v, want filestore removal error", err)
					}
					// This error must not make it impossible to delete the container.
					checkEmpty(t, c.Saver.RootDir)
				} else {
					if err != nil {
						t.Fatalf("Destroy() failed: %v", err)
					}
					if _, err := os.Stat(filestore); !os.IsNotExist(err) {
						t.Errorf("Stat(%q) = %v, want not exist", filestore, err)
					}
				}
			})
		}
	}
}
