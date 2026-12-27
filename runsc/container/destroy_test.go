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
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/specutils"
)

// stopGoferPIDEnv makes the test binary run stopWithoutFDs, with its value as
// the PID of the gofer, instead of the tests.
const stopGoferPIDEnv = "GVISOR_TEST_STOP_GOFER_PID"

func init() {
	if goferPID, ok := os.LookupEnv(stopGoferPIDEnv); ok {
		if err := stopWithoutFDs(goferPID); err != nil {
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
	gofer := exec.Command("sleep", "infinity")
	if err := gofer.Start(); err != nil {
		t.Fatalf("starting fake gofer: %v", err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			if err := gofer.Process.Kill(); err != nil {
				t.Errorf("killing fake gofer: %v", err)
			}
		}
		err := gofer.Wait()
		if exitErr, ok := errors.AsType[*exec.ExitError](err); !ok || exitErr.Sys().(syscall.WaitStatus).Signal() != unix.SIGKILL {
			t.Errorf("fake gofer: Wait() = %v, want death by SIGKILL", err)
		}
	})
	// The child changes its file descriptor limit, which applies to the whole
	// process.
	cmd := exec.Command("/proc/self/exe")
	cmd.Env = append(os.Environ(), stopGoferPIDEnv+"="+strconv.Itoa(gofer.Process.Pid))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("child failed: %v\n%s", err, out)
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
