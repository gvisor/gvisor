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
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/sandbox"
	"gvisor.dev/gvisor/runsc/specutils"
)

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

				err := c.Destroy()
				if state == "nonempty_directory" {
					if err == nil || !strings.Contains(err.Error(), "failed to delete filestore file") {
						t.Fatalf("Destroy() = %v, want filestore removal error", err)
					}
					// The container is gone, so its ID must not stay reserved.
					if entries, err := os.ReadDir(c.Saver.RootDir); err != nil || len(entries) != 0 {
						t.Errorf("ReadDir(%q) = %v, %v, want no state files", c.Saver.RootDir, entries, err)
					}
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

// dirWatcher records file system events in a set of directories. The kernel
// reports events from all directories in the order in which they occurred.
type dirWatcher struct {
	fd   int
	dirs map[int32]string
}

// dirEvent is an event on the file at path.
type dirEvent struct {
	mask uint32
	path string
}

func watchDirs(t *testing.T, mask uint32, dirs ...string) *dirWatcher {
	t.Helper()
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		t.Fatalf("InotifyInit1() failed: %v", err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	w := &dirWatcher{fd: fd, dirs: make(map[int32]string)}
	for _, dir := range dirs {
		wd, err := unix.InotifyAddWatch(fd, dir, mask)
		if err != nil {
			t.Fatalf("InotifyAddWatch(%q) failed: %v", dir, err)
		}
		w.dirs[int32(wd)] = dir
	}
	return w
}

// events returns the events since the last call.
func (w *dirWatcher) events(t *testing.T) []dirEvent {
	t.Helper()
	var events []dirEvent
	buf := make([]byte, 64*1024)
	for {
		n, err := unix.Read(w.fd, buf)
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN {
			return events
		}
		if err != nil {
			t.Fatalf("reading inotify events: %v", err)
		}
		for b := buf[:n]; len(b) > 0; {
			wd := int32(binary.NativeEndian.Uint32(b))
			mask := binary.NativeEndian.Uint32(b[4:])
			end := unix.SizeofInotifyEvent + binary.NativeEndian.Uint32(b[12:])
			name := string(bytes.TrimRight(b[unix.SizeofInotifyEvent:end], "\x00"))
			events = append(events, dirEvent{mask: mask, path: filepath.Join(w.dirs[wd], name)})
			b = b[end:]
		}
	}
}

// The state files reserve the container ID, so Destroy must delete them after
// the filestores, and the lock file last.
func TestDestroyDeletesStateFilesLast(t *testing.T) {
	stateDir, rootDir, bindDir, sharedDir := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	mountHints, err := sentryapi.NewPodMountHints(&specs.Spec{Annotations: map[string]string{
		sentryapi.MountPrefix + "vol.source": sharedDir,
		sentryapi.MountPrefix + "vol.type":   "tmpfs",
		sentryapi.MountPrefix + "vol.share":  "pod",
	}})
	if err != nil {
		t.Fatal(err)
	}
	selfConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.SelfOverlay}
	c := &Container{
		ID: "sandbox",
		Spec: &specs.Spec{
			Root:   &specs.Root{Path: rootDir},
			Mounts: []specs.Mount{{Type: "bind", Source: bindDir, Destination: "/mnt"}},
		},
		Status:          Stopped,
		Sandbox:         &sandbox.Sandbox{ID: "sandbox", MountHints: mountHints},
		Saver:           StateFile{RootDir: stateDir, ID: FullID{SandboxID: "sandbox", ContainerID: "sandbox"}},
		allowWrite:      true,
		GoferMountConfs: specutils.GoferMountConfFlags{selfConf, selfConf},
	}
	if err := c.Saver.LockForNew(); err != nil {
		t.Fatal(err)
	}
	if err := c.saveLocked(); err != nil {
		t.Fatal(err)
	}
	c.Saver.UnlockOrDie()
	want := []string{
		sentryapi.SelfFilestorePath(rootDir, c.sandboxID()),
		sentryapi.SelfFilestorePath(bindDir, c.sandboxID()),
		sentryapi.SelfFilestorePath(sharedDir, c.sandboxID()),
	}
	for _, filestore := range want {
		if err := os.WriteFile(filestore, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	want = append(want, c.Saver.statePath(), c.Saver.lockPath())

	w := watchDirs(t, unix.IN_DELETE, stateDir, rootDir, bindDir, sharedDir)
	if err := c.Destroy(); err != nil {
		t.Fatalf("Destroy() failed: %v", err)
	}
	var got []string
	for _, e := range w.events(t) {
		got = append(got, e.path)
	}
	if !slices.Equal(got, want) {
		t.Errorf("Destroy() deleted files in order %q, want %q", got, want)
	}
}

// fakeCgroup is a cgroup that can only be uninstalled.
type fakeCgroup struct {
	cgroup.Cgroup
	uninstall func()
}

// Uninstall implements cgroup.Cgroup.Uninstall.
func (f *fakeCgroup) Uninstall() error {
	f.uninstall()
	return nil
}

// The cgroup of a sandbox that could not be created must be removed after the
// gofer stops, and before the container ID is released.
func TestDestroyLockedRemovesRootCgroup(t *testing.T) {
	gofer := exec.Command("sleep", "1000")
	if err := gofer.Start(); err != nil {
		t.Fatal(err)
	}
	defer gofer.Process.Kill()
	c := &Container{
		ID:           "container",
		Spec:         &specs.Spec{},
		Status:       Creating,
		Saver:        StateFile{RootDir: t.TempDir(), ID: FullID{SandboxID: "container", ContainerID: "container"}},
		allowWrite:   true,
		goferIsChild: true,
	}
	c.GoferPid.Store(gofer.Process.Pid)
	if err := c.Saver.LockForNew(); err != nil {
		t.Fatal(err)
	}
	defer c.Saver.UnlockOrDie()

	uninstalled := 0
	if err := c.destroyLocked(&fakeCgroup{uninstall: func() {
		uninstalled++
		if err := unix.Kill(gofer.Process.Pid, 0); err != unix.ESRCH {
			t.Errorf("Kill(gofer, 0) = %v when the cgroup is removed, want %v", err, unix.ESRCH)
		}
		if _, err := os.Stat(c.Saver.lockPath()); err != nil {
			t.Errorf("lock file is missing when the cgroup is removed: %v", err)
		}
	}}); err != nil {
		t.Fatalf("destroyLocked() failed: %v", err)
	}
	if uninstalled != 1 {
		t.Errorf("cgroup was uninstalled %d times, want 1", uninstalled)
	}
}

// A failed New must hold the lock until it has cleaned up. Otherwise, another
// process can create a container with the same ID, which the cleanup destroys.
func TestNewFailureKeepsLock(t *testing.T) {
	conf := &config.Config{RootDir: t.TempDir()}
	// New fails when it loads this invalid state file, with the lock held.
	sandboxState := buildPath(conf.RootDir, FullID{SandboxID: "sandbox", ContainerID: "sandbox"}, stateFileExtension)
	if err := os.WriteFile(sandboxState, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	lockPath := buildPath(conf.RootDir, FullID{SandboxID: "sandbox", ContainerID: "container"}, "lock")

	w := watchDirs(t, unix.IN_OPEN|unix.IN_CLOSE|unix.IN_DELETE, conf.RootDir)
	_, err := New(conf, Args{
		ID: "container",
		Spec: &specs.Spec{Annotations: map[string]string{
			specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeContainer,
			specutils.ContainerdSandboxIDAnnotation:     "sandbox",
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "cannot load sandbox") {
		t.Fatalf("New() = %v, want an error from loading the sandbox", err)
	}

	events := w.events(t)
	failed := slices.Index(events, dirEvent{mask: unix.IN_OPEN, path: sandboxState})
	if failed < 0 {
		t.Fatalf("New() did not open %q, events: %+v", sandboxState, events)
	}
	// An unlock closes the lock file, and another lock opens it again.
	var got []dirEvent
	for _, e := range events[failed:] {
		if e.path == lockPath {
			got = append(got, e)
		}
	}
	want := []dirEvent{
		{mask: unix.IN_DELETE, path: lockPath},
		{mask: unix.IN_CLOSE_NOWRITE, path: lockPath},
	}
	if !slices.Equal(got, want) {
		t.Errorf("events on the lock file after the failure = %+v, want %+v", got, want)
	}
}

// New must not touch an existing container with the same ID.
func TestNewExistingContainer(t *testing.T) {
	conf := &config.Config{RootDir: t.TempDir()}
	rootDir := t.TempDir()
	c := &Container{
		ID:              "container",
		Spec:            &specs.Spec{Root: &specs.Root{Path: rootDir}},
		Status:          Running,
		Saver:           StateFile{RootDir: conf.RootDir, ID: FullID{SandboxID: "container", ContainerID: "container"}},
		allowWrite:      true,
		GoferMountConfs: specutils.GoferMountConfFlags{{Lower: specutils.Lisafs, Upper: specutils.SelfOverlay}},
	}
	if err := c.Saver.LockForNew(); err != nil {
		t.Fatal(err)
	}
	if err := c.saveLocked(); err != nil {
		t.Fatal(err)
	}
	c.Saver.UnlockOrDie()
	if err := os.WriteFile(sentryapi.SelfFilestorePath(rootDir, c.sandboxID()), nil, 0600); err != nil {
		t.Fatal(err)
	}

	w := watchDirs(t, unix.IN_CREATE|unix.IN_DELETE|unix.IN_MODIFY|unix.IN_MOVE, conf.RootDir, rootDir)
	if _, err := New(conf, Args{ID: c.ID, Spec: c.Spec}); err == nil || !strings.Contains(err.Error(), "container already exists") {
		t.Errorf("New() = %v, want a container already exists error", err)
	}
	if events := w.events(t); len(events) != 0 {
		t.Errorf("New() changed files of the existing container: %+v", events)
	}
}

// testContainer saves the state of a new container with a rootfs filestore, and
// returns the container.
func testContainer(t *testing.T, stateDir, rootDir string, createdAt time.Time) *Container {
	t.Helper()
	c := &Container{
		ID:              "container",
		Spec:            &specs.Spec{Root: &specs.Root{Path: rootDir}},
		Status:          Stopped,
		CreatedAt:       createdAt,
		Saver:           StateFile{RootDir: stateDir, ID: FullID{SandboxID: "container", ContainerID: "container"}},
		allowWrite:      true,
		GoferMountConfs: specutils.GoferMountConfFlags{{Lower: specutils.Lisafs, Upper: specutils.SelfOverlay}},
	}
	if err := c.Saver.LockForNew(); err != nil {
		t.Fatal(err)
	}
	defer c.Saver.UnlockOrDie()
	if err := c.saveLocked(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sentryapi.SelfFilestorePath(rootDir, c.sandboxID()), nil, 0600); err != nil {
		t.Fatal(err)
	}
	return c
}

// startGofer starts a process that stands in for the gofer of c.
func startGofer(t *testing.T, c *Container) *exec.Cmd {
	t.Helper()
	gofer := exec.Command("sleep", "1000")
	if err := gofer.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = gofer.Process.Kill()
		_ = gofer.Wait()
	})
	c.GoferPid.Store(gofer.Process.Pid)
	c.goferIsChild = true
	return gofer
}

// Destroy must not touch a container that reused the ID after another process
// destroyed the original container.
func TestDestroyReplacedContainer(t *testing.T) {
	stateDir, rootDir := t.TempDir(), t.TempDir()
	now := time.Now()
	stale := testContainer(t, stateDir, rootDir, now)
	if err := stale.Saver.Destroy(); err != nil {
		t.Fatal(err)
	}
	replacement := testContainer(t, stateDir, rootDir, now.Add(time.Nanosecond))
	gofer := startGofer(t, replacement)
	// Destroy kills this process if it stops the stale container.
	stale.GoferPid.Store(gofer.Process.Pid)
	stale.goferIsChild = true

	w := watchDirs(t, unix.IN_CREATE|unix.IN_DELETE|unix.IN_MODIFY|unix.IN_MOVE, stateDir, rootDir)
	// Destroy is idempotent.
	for range 2 {
		if err := stale.Destroy(); err != nil {
			t.Errorf("Destroy() of the replaced container failed: %v", err)
		}
	}
	if events := w.events(t); len(events) != 0 {
		t.Errorf("Destroy() changed files of the new container: %+v", events)
	}
	if err := unix.Kill(gofer.Process.Pid, 0); err != nil {
		t.Errorf("Destroy() stopped the gofer of the new container: Kill(gofer, 0) = %v", err)
	}
	if stale.Status != Stopped {
		t.Errorf("status after Destroy() = %v, want %v", stale.Status, Stopped)
	}
}

// A change to the state file does not make it another container.
func TestDestroyChangedStateFile(t *testing.T) {
	stateDir, rootDir := t.TempDir(), t.TempDir()
	now := time.Now()
	c := testContainer(t, stateDir, rootDir, now)
	other := &Container{ID: c.ID, Spec: c.Spec, CreatedAt: now, Saver: StateFile{RootDir: stateDir, ID: c.Saver.ID}, allowWrite: true}
	if err := other.Saver.lock(); err != nil {
		t.Fatal(err)
	}
	if err := other.saveLocked(); err != nil {
		t.Fatal(err)
	}
	other.Saver.UnlockOrDie()

	if err := c.Destroy(); err != nil {
		t.Fatalf("Destroy() failed: %v", err)
	}
	for _, dir := range []string{stateDir, rootDir} {
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Errorf("ReadDir(%q) = %v, %v, want no files", dir, entries, err)
		}
	}
}

// If the state file is missing, Destroy must still free the resources of the
// container, and must not leave a lock file behind.
func TestDestroyMissingStateFile(t *testing.T) {
	stateDir, rootDir := t.TempDir(), t.TempDir()
	c := testContainer(t, stateDir, rootDir, time.Now())
	if err := c.Saver.Destroy(); err != nil {
		t.Fatal(err)
	}
	gofer := startGofer(t, c)

	// Destroy is idempotent.
	for range 2 {
		if err := c.Destroy(); err != nil {
			t.Errorf("Destroy() failed: %v", err)
		}
		for _, dir := range []string{stateDir, rootDir} {
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
				t.Errorf("ReadDir(%q) = %v, %v, want no files", dir, entries, err)
			}
		}
	}
	if err := unix.Kill(gofer.Process.Pid, 0); err != unix.ESRCH {
		t.Errorf("Kill(gofer, 0) = %v after Destroy(), want %v", err, unix.ESRCH)
	}
}

// If Destroy cannot tell which container the state file belongs to, it must not
// delete anything.
func TestDestroyInvalidStateFile(t *testing.T) {
	stateDir, rootDir := t.TempDir(), t.TempDir()
	c := testContainer(t, stateDir, rootDir, time.Now())
	if err := os.Remove(c.Saver.statePath()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.Saver.statePath(), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	w := watchDirs(t, unix.IN_DELETE, stateDir, rootDir)
	if err := c.Destroy(); err == nil {
		t.Error("Destroy() succeeded, want an error")
	}
	if events := w.events(t); len(events) != 0 {
		t.Errorf("Destroy() deleted files: %+v", events)
	}
}

// Creation must fail if a leftover in the rootfs cannot be removed.
func TestRemoveStaleRootfsFilestoreError(t *testing.T) {
	c := &Container{
		Spec:  &specs.Spec{Root: &specs.Root{Path: t.TempDir()}},
		Saver: StateFile{ID: FullID{SandboxID: "sandbox", ContainerID: "sandbox"}},
	}
	if err := os.Mkdir(sentryapi.SelfFilestorePath(c.Spec.Root.Path, c.sandboxID()), 0755); err != nil {
		t.Fatal(err)
	}
	if err := c.removeStaleRootfsFilestore("/"); err == nil || !strings.Contains(err.Error(), "failed to remove stale filestore") {
		t.Errorf("removeStaleRootfsFilestore() = %v, want a removal error", err)
	}
}

func TestCreateGoferFilestoresStale(t *testing.T) {
	const staleData = "stale"
	subcontainer := map[string]string{specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeContainer}
	for _, tc := range []struct {
		name        string
		annotations map[string]string
		// staleRootfs is true if the rootfs has a filestore already.
		staleRootfs bool
		// staleBind is true if the bind mount source has a filestore already.
		staleBind bool
		// anonRootfs is true if the rootfs filestore is in another directory.
		anonRootfs bool
		// repeatMount is true if the bind mount source is mounted twice.
		repeatMount bool
		// shareMount is true if the bind mount is shared within the pod.
		shareMount bool
		// wantRootfsKept is true if the leftover in the rootfs must remain.
		wantRootfsKept bool
		wantErr        bool
	}{
		{
			name: "no leftovers",
		},
		{
			name:        "rootfs leftover",
			staleRootfs: true,
		},
		{
			name:        "sandbox container with rootfs leftover",
			annotations: map[string]string{specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeSandbox},
			staleRootfs: true,
		},
		{
			name:           "subcontainer with rootfs leftover",
			annotations:    subcontainer,
			staleRootfs:    true,
			wantRootfsKept: true,
			wantErr:        true,
		},
		{
			name:           "leftover in rootfs that is not self-backed",
			staleRootfs:    true,
			anonRootfs:     true,
			wantRootfsKept: true,
		},
		{
			name:      "bind mount leftover",
			staleBind: true,
			wantErr:   true,
		},
		{
			name:        "shared mount with leftovers",
			staleRootfs: true,
			staleBind:   true,
			shareMount:  true,
		},
		{
			name:        "repeated mount",
			repeatMount: true,
			wantErr:     true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rootDir, bindDir := t.TempDir(), t.TempDir()
			selfConf := specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.SelfOverlay}
			c := &Container{
				Spec: &specs.Spec{
					Root:        &specs.Root{Path: rootDir},
					Mounts:      []specs.Mount{{Type: "bind", Source: bindDir, Destination: "/mnt"}},
					Annotations: tc.annotations,
				},
				Saver:           StateFile{ID: FullID{SandboxID: "sandbox", ContainerID: "container"}},
				GoferMountConfs: specutils.GoferMountConfFlags{selfConf, selfConf},
			}
			var ovlConf config.Overlay2
			if tc.anonRootfs {
				c.GoferMountConfs[0].Upper = specutils.AnonOverlay
				if err := ovlConf.Set("all:dir=" + t.TempDir()); err != nil {
					t.Fatal(err)
				}
			}
			if tc.repeatMount {
				c.Spec.Mounts = append(c.Spec.Mounts, specs.Mount{Type: "bind", Source: bindDir, Destination: "/mnt2"})
				c.GoferMountConfs = append(c.GoferMountConfs, selfConf)
			}
			mountHints := &sentryapi.PodMountHints{}
			if tc.shareMount {
				var err error
				mountHints, err = sentryapi.NewPodMountHints(&specs.Spec{Annotations: map[string]string{
					sentryapi.MountPrefix + "vol.source": bindDir,
					sentryapi.MountPrefix + "vol.type":   "tmpfs",
					sentryapi.MountPrefix + "vol.share":  "pod",
				}})
				if err != nil {
					t.Fatalf("NewPodMountHints() failed: %v", err)
				}
				if hint := mountHints.FindMount(bindDir); hint == nil || !hint.ShouldShareMount() {
					t.Fatalf("mount %q is not shared", bindDir)
				}
			}
			// The test process stands in for the gofer. Both have the same root.
			c.GoferPid.Store(os.Getpid())
			rootfsFilestore := sentryapi.SelfFilestorePath(rootDir, c.sandboxID())
			bindFilestore := sentryapi.SelfFilestorePath(bindDir, c.sandboxID())
			// writeStale creates a leftover and returns a function that checks that
			// it is still there and unchanged.
			writeStale := func(path string) func() {
				if err := os.WriteFile(path, []byte(staleData), 0600); err != nil {
					t.Fatal(err)
				}
				before, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				return func() {
					t.Helper()
					after, err := os.Stat(path)
					if err != nil {
						t.Errorf("leftover was removed: %v", err)
						return
					}
					if !os.SameFile(before, after) {
						t.Errorf("leftover %q was replaced", path)
					}
					if data, err := os.ReadFile(path); err != nil || string(data) != staleData {
						t.Errorf("ReadFile(%q) = %q, %v, want %q", path, data, err, staleData)
					}
				}
			}
			if tc.staleRootfs {
				checkKept := writeStale(rootfsFilestore)
				if tc.wantRootfsKept {
					defer checkKept()
				}
			}
			if tc.staleBind {
				defer writeStale(bindFilestore)()
			}

			mountConfs, err := specutils.MountConfs(c.Spec.Mounts, c.GoferMountConfs)
			if err != nil {
				t.Fatalf("MountConfs() failed: %v", err)
			}
			files, err := c.createGoferFilestores(ovlConf, mountHints, mountConfs)
			for _, f := range files {
				defer f.Close()
			}

			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "repeated submounts are not supported") {
					t.Errorf("createGoferFilestores() = %v, want a repeated submounts error", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("createGoferFilestores() failed: %v", err)
			}
			filestores := []string{rootfsFilestore, bindFilestore}
			if len(files) != len(filestores) {
				t.Fatalf("createGoferFilestores() returned %d files, want %d", len(files), len(filestores))
			}
			for i, f := range files {
				if i == 0 && tc.anonRootfs {
					// This filestore has no path.
					continue
				}
				got, err := f.Stat()
				if err != nil {
					t.Fatal(err)
				}
				// Only a shared mount can reuse a leftover.
				if reused := tc.staleBind && filestores[i] == bindFilestore; !reused && got.Size() != 0 {
					t.Errorf("filestore %q has size %d, want 0", filestores[i], got.Size())
				}
				want, err := os.Stat(filestores[i])
				if err != nil {
					t.Fatal(err)
				}
				if !os.SameFile(got, want) {
					t.Errorf("returned file %d is not the file at %q", i, filestores[i])
				}
			}
		})
	}
}
