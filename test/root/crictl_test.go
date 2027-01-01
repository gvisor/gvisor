// Copyright 2018 The gVisor Authors.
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

package root

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/cleanup"
	"gvisor.dev/gvisor/pkg/test/criutil"
	"gvisor.dev/gvisor/pkg/test/dockerutil"
	"gvisor.dev/gvisor/pkg/test/sandboxposture"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/flag"
)

// Tests for crictl have to be run as root (rather than in a user namespace)
// because crictl creates named network namespaces in /var/run/netns/.

// Sandbox returns a JSON config for a simple sandbox. Sandbox names must be
// unique so different names should be used when running tests on the same
// containerd instance.
func Sandbox(name string) string {
	// Sandbox is a default JSON config for a sandbox.
	s := map[string]any{
		"metadata": map[string]string{
			"name":      name,
			"namespace": "default",
			"uid":       testutil.RandomID(""),
		},
		"linux":         map[string]string{},
		"log_directory": "/tmp",
	}

	v, err := json.Marshal(s)
	if err != nil {
		// This shouldn't happen.
		panic(err)
	}
	return string(v)
}

// SimpleSpec returns a JSON config for a simple container that runs the
// specified command in the specified image.
func SimpleSpec(name, image string, cmd []string, extra map[string]any) string {
	s := map[string]any{
		"metadata": map[string]string{
			"name": name,
		},
		"image": map[string]string{
			"image": testutil.ImageByName(image),
		},
		// Log files are not deleted after root tests are run. Log to random
		// paths to ensure logs are fresh.
		"log_path": fmt.Sprintf("%s.log", testutil.RandomID(name)),
		"stdin":    false,
		"tty":      false,
	}
	if len(cmd) > 0 { // Omit if empty.
		s["command"] = cmd
	}
	for k, v := range extra {
		s[k] = v // Extra settings.
	}
	v, err := json.Marshal(s)
	if err != nil {
		// This shouldn't happen.
		panic(err)
	}
	return string(v)
}

// Httpd is a JSON config for an httpd container.
var Httpd = SimpleSpec("httpd", "basic/httpd", nil, nil)

func TestCrictlSanity(t *testing.T) {
	for _, tc := range []struct {
		name           string
		enableGrouping bool
	}{
		{
			name:           "enableGrouping",
			enableGrouping: true,
		},
		{
			name:           "disableGrouping",
			enableGrouping: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			crictl, cleanup, err := setup(t, tc.enableGrouping)
			if err != nil {
				t.Fatalf("failed to setup crictl: %v", err)
			}
			defer cleanup()
			podID, contID, err := crictl.StartPodAndContainer(containerdRuntime, "basic/httpd", Sandbox("default"), Httpd)
			if err != nil {
				t.Fatalf("start failed: %v", err)
			}

			// Look for the httpd page.
			if err = httpGet(crictl, podID, "index.html"); err != nil {
				t.Fatalf("failed to get page: %v", err)
			}

			// Stop everything.
			if err := crictl.StopPodAndContainers(podID, []string{contID}); err != nil {
				t.Fatalf("stop failed: %v", err)
			}
			waitForNoShim(t, podID)
		})
	}
}

// HttpdMountPaths is a JSON config for an httpd container with additional
// mounts.
var HttpdMountPaths = SimpleSpec("httpd", "basic/httpd", nil, map[string]any{
	"mounts": []map[string]any{
		{
			"container_path": "/var/run/secrets/kubernetes.io/serviceaccount",
			"host_path":      "/var/lib/kubelet/pods/82bae206-cdf5-11e8-b245-8cdcd43ac064/volumes/kubernetes.io~secret/default-token-2rpfx",
			"readonly":       true,
		},
		{
			"container_path": "/etc/hosts",
			"host_path":      "/var/lib/kubelet/pods/82bae206-cdf5-11e8-b245-8cdcd43ac064/etc-hosts",
			"readonly":       false,
		},
		{
			"container_path": "/dev/termination-log",
			"host_path":      "/var/lib/kubelet/pods/82bae206-cdf5-11e8-b245-8cdcd43ac064/containers/httpd/d1709580",
			"readonly":       false,
		},
		{
			"container_path": "/usr/local/apache2/htdocs/test",
			"host_path":      "/var/lib/kubelet/pods/82bae206-cdf5-11e8-b245-8cdcd43ac064",
			"readonly":       true,
		},
	},
	"linux": map[string]any{},
})

func TestMountPaths(t *testing.T) {
	for _, tc := range []struct {
		name           string
		enableGrouping bool
	}{
		{
			name:           "enableGrouping",
			enableGrouping: true,
		},
		{
			name:           "disableGrouping",
			enableGrouping: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			crictl, cleanup, err := setup(t, tc.enableGrouping)
			if err != nil {
				t.Fatalf("failed to setup crictl: %v", err)
			}
			defer cleanup()
			podID, contID, err := crictl.StartPodAndContainer(containerdRuntime, "basic/httpd", Sandbox("default"), HttpdMountPaths)
			if err != nil {
				t.Fatalf("start failed: %v", err)
			}

			// Look for the directory available at /test.
			if err = httpGet(crictl, podID, "test"); err != nil {
				t.Fatalf("failed to get page: %v", err)
			}

			// Stop everything.
			if err := crictl.StopPodAndContainers(podID, []string{contID}); err != nil {
				t.Fatalf("stop failed: %v", err)
			}
		})
	}
}

func TestMountOverSymlinks(t *testing.T) {
	for _, tc := range []struct {
		name           string
		enableGrouping bool
	}{
		{
			name:           "enableGrouping",
			enableGrouping: true,
		},
		{
			name:           "disableGrouping",
			enableGrouping: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			crictl, cleanup, err := setup(t, tc.enableGrouping)
			if err != nil {
				t.Fatalf("failed to setup crictl: %v", err)
			}
			defer cleanup()

			spec := SimpleSpec("busybox", "basic/symlink-resolv", []string{"sleep", "1000"}, nil)
			podID, contID, err := crictl.StartPodAndContainer(containerdRuntime, "basic/symlink-resolv", Sandbox("default"), spec)
			if err != nil {
				t.Fatalf("start failed: %v", err)
			}

			out, err := crictl.Exec(contID, "readlink", "/etc/resolv.conf")
			if err != nil {
				t.Fatalf("readlink failed: %v, out: %s", err, out)
			}
			if want := "/tmp/resolv.conf"; !strings.Contains(string(out), want) {
				t.Fatalf("/etc/resolv.conf is not pointing to %q: %q", want, string(out))
			}

			etc, err := crictl.Exec(contID, "cat", "/etc/resolv.conf")
			if err != nil {
				t.Fatalf("cat failed: %v, out: %s", err, etc)
			}
			tmp, err := crictl.Exec(contID, "cat", "/tmp/resolv.conf")
			if err != nil {
				t.Fatalf("cat failed: %v, out: %s", err, out)
			}
			if tmp != etc {
				t.Fatalf("file content doesn't match:\n\t/etc/resolv.conf: %s\n\t/tmp/resolv.conf: %s", string(etc), string(tmp))
			}

			// Stop everything.
			if err := crictl.StopPodAndContainers(podID, []string{contID}); err != nil {
				t.Fatalf("stop failed: %v", err)
			}
		})
	}
}

// TestHomeDir tests that the HOME environment variable is set for
// Pod containers.
func TestHomeDir(t *testing.T) {
	for _, tc := range []struct {
		name           string
		enableGrouping bool
	}{
		{
			name:           "enableGrouping",
			enableGrouping: true,
		},
		{
			name:           "disableGrouping",
			enableGrouping: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Setup containerd and crictl.
			crictl, cleanup, err := setup(t, tc.enableGrouping)
			if err != nil {
				t.Fatalf("failed to setup crictl: %v", err)
			}
			defer cleanup()

			// Note that container ID returned here is a sub-container. All Pod
			// containers are sub-containers. The root container of the sandbox is the
			// pause container.
			t.Run("sub-container", func(t *testing.T) {
				contSpec := SimpleSpec("subcontainer", "basic/busybox", []string{"sh", "-c", "echo $HOME"}, nil)
				podID, contID, err := crictl.StartPodAndContainer(containerdRuntime, "basic/busybox", Sandbox("default"), contSpec)
				if err != nil {
					t.Fatalf("start failed: %v", err)
				}

				out, err := crictl.Logs(contID)
				if err != nil {
					t.Fatalf("failed retrieving container logs: %v, out: %s", err, out)
				}
				if got, want := strings.TrimSpace(string(out)), "/root"; got != want {
					t.Fatalf("Home directory invalid. Got %q, Want : %q", got, want)
				}

				// Stop everything; note that the pod may have already stopped.
				crictl.StopPodAndContainers(podID, []string{contID})
			})

			// Tests that HOME is set for the exec process.
			t.Run("exec", func(t *testing.T) {
				contSpec := SimpleSpec("exec", "basic/busybox", []string{"sleep", "1000"}, nil)
				podID, contID, err := crictl.StartPodAndContainer(containerdRuntime, "basic/busybox", Sandbox("default"), contSpec)
				if err != nil {
					t.Fatalf("start failed: %v", err)
				}

				out, err := crictl.Exec(contID, "sh", "-c", "echo $HOME")
				if err != nil {
					t.Fatalf("failed retrieving container logs: %v, out: %s", err, out)
				}
				if got, want := strings.TrimSpace(string(out)), "/root"; got != want {
					t.Fatalf("Home directory invalid. Got %q, Want : %q", got, want)
				}

				// Stop everything.
				if err := crictl.StopPodAndContainers(podID, []string{contID}); err != nil {
					t.Fatalf("stop failed: %v", err)
				}
			})
		})
	}
}

// criInspectMemoryLimitBytes reads the Linux memory limit from `crictl inspect`
// via go-template (same data as RuntimeService.ContainerStatus over gRPC).
func criInspectMemoryLimitBytes(cc *criutil.Crictl, contID string) (int64, error) {
	const tmpl = `{{.status.resources.linux.memoryLimitInBytes}}`
	out, err := cc.InspectGoTemplate(contID, tmpl)
	if err != nil {
		return 0, fmt.Errorf("inspect: %w", err)
	}
	n, err := strconv.ParseInt(out, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse memory limit %q: %w", out, err)
	}
	return n, nil
}

// TestCrictlUpdateContainerResources covers the kubelet in-place pod resize path:
// CRI UpdateContainerResources targets the pod workload container (not the pause
// sandbox). runsc updates host compat cgroups and the sentry cgroupfs for that
// container id. CRI-reported memory limit must match via inspect JSON.
func TestCrictlUpdateContainerResources(t *testing.T) {
	crictl, cleanup, err := setup(t, true /* enableGrouping */)
	if err != nil {
		t.Fatalf("failed to setup crictl: %v", err)
	}
	defer cleanup()

	const initMem = int64(64 * 1024 * 1024)
	const updatedMem = int64(96 * 1024 * 1024)

	spec := SimpleSpec("resize", "basic/busybox", []string{"sleep", "1000"}, map[string]any{
		"linux": map[string]any{
			"resources": map[string]any{
				"memory_limit_in_bytes": initMem,
			},
		},
	})
	podID, contID, err := crictl.StartPodAndContainer(containerdRuntime, "basic/busybox", Sandbox(testutil.RandomID("update-res")), spec)
	if err != nil {
		t.Fatalf("start failed: %v", err)
	}
	defer func() {
		if err := crictl.StopPodAndContainers(podID, []string{contID}); err != nil {
			t.Logf("cleanup stop: %v", err)
		}
	}()

	before, err := criInspectMemoryLimitBytes(crictl, contID)
	if err != nil {
		t.Fatalf("inspect before update: %v", err)
	}
	if before != initMem {
		t.Fatalf("memory limit before update: got %d want %d", before, initMem)
	}

	if err := crictl.UpdateContainerResources(contID, updatedMem); err != nil {
		t.Fatalf("UpdateContainerResources: %v", err)
	}

	after, err := criInspectMemoryLimitBytes(crictl, contID)
	if err != nil {
		t.Fatalf("inspect after update: %v", err)
	}
	if after != updatedMem {
		t.Fatalf("memory limit after update: got %d want %d", after, updatedMem)
	}
}

const containerdRuntime = "runsc"

var extraEnv []string

// containerdConfig is the containerd (1.5+) configuration file that
// configures the gVisor shim.
//
// Note that the v2 shim binary name must be containerd-shim-<runtime>-v1.
const containerdConfig = `
version=2
disabled_plugins = ["io.containerd.internal.v1.restart"]
[plugins."io.containerd.grpc.v1.cri"]
  disable_tcp_service = true
[plugins."io.containerd.runtime.v1.linux"]
  shim_debug = true
[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runc]
  runtime_type = "io.containerd.runc.v2"
[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.` + containerdRuntime + `]
  runtime_type = "io.containerd.` + containerdRuntime + `.v1"
  pod_annotations = ["dev.gvisor.*"]
[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.` + containerdRuntime + `.options]
  TypeUrl = "io.containerd.` + containerdRuntime + `.v1.options"
`

// setup sets up before a test. Specifically it:
//   - Creates the /etc/containerd/runsc/config.toml file.
//   - Creates directories and a socket for containerd to utilize.
//   - Runs containerd and waits for it to reach a "ready" state for testing.
//   - Returns a cleanup function that should be called at the end of the test.
func setup(t *testing.T, enableGrouping bool) (*criutil.Crictl, func(), error) {
	runscConfigPath := "/etc/containerd/runsc/config.toml"
	runscConfigDir := path.Dir(runscConfigPath)
	if err := os.MkdirAll(runscConfigDir, 0755); err != nil {
		return nil, nil, fmt.Errorf("failed to create runsc config directory %q: %v", runscConfigDir, err)
	}
	cu := cleanup.Make(func() { os.RemoveAll(runscConfigDir) })
	defer cu.Clean()

	runscConfig := `
log_path = "/tmp/shim-logs/"
log_level = "debug"
grouping = ` + strconv.FormatBool(enableGrouping) + `
[runsc_config]
    debug = "true"
    debug-log = "/tmp/runsc-logs/"
    strace = "true"
    file-access = "shared"
`
	if err := os.WriteFile(runscConfigPath, []byte(runscConfig), 0644); err != nil {
		return nil, nil, fmt.Errorf("failed to write runsc config file %q: %v", runscConfigPath, err)
	}
	t.Logf("Wrote runsc config:\n%s", runscConfig)

	// Create temporary containerd root and state directories, and a socket
	// via which crictl and containerd communicate.
	containerdRoot, err := os.MkdirTemp(testutil.TmpDir(), "containerd-root")
	if err != nil {
		t.Fatalf("failed to create containerd root: %v", err)
	}
	cu.Add(func() { os.RemoveAll(containerdRoot) }) // Cleanup the directory
	t.Logf("Using containerd root: %s", containerdRoot)

	containerdState, err := os.MkdirTemp(testutil.TmpDir(), "containerd-state")
	if err != nil {
		t.Fatalf("failed to create containerd state: %v", err)
	}
	cu.Add(func() { os.RemoveAll(containerdState) })
	t.Logf("Using containerd state: %s", containerdState)

	sockDir, err := os.MkdirTemp(testutil.TmpDir(), "containerd-sock")
	if err != nil {
		t.Fatalf("failed to create containerd socket directory: %v", err)
	}
	cu.Add(func() { os.RemoveAll(sockDir) })
	sockAddr := path.Join(sockDir, "test.sock")
	t.Logf("Using containerd socket: %s", sockAddr)

	// Extract the containerd version.
	versionCmd := exec.Command(getContainerd(), "-v")
	out, err := versionCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("error extracting containerd version: %v (%s)", err, string(out))
	}
	r := regexp.MustCompile(` v([0-9]+)\.([0-9]+)\.([0-9+])`)
	vs := r.FindStringSubmatch(string(out))
	if len(vs) != 4 {
		t.Fatalf("error unexpected version string: %s", string(out))
	}
	major, err := strconv.ParseUint(vs[1], 10, 64)
	if err != nil {
		t.Fatalf("error parsing containerd major version: %v (%s)", err, string(out))
	}
	minor, err := strconv.ParseUint(vs[2], 10, 64)
	if err != nil {
		t.Fatalf("error parsing containerd minor version: %v (%s)", err, string(out))
	}
	t.Logf("Using containerd version: %d.%d", major, minor)

	// Check if containerd supports shim v2.
	if major < 1 || (major == 1 && minor <= 1) {
		t.Skipf("skipping incompatible containerd (want at least 1.2, got %d.%d)", major, minor)
	}

	// We rewrite a configuration. This is based on the current docker
	// configuration for the runtime under test.
	runtime, err := dockerutil.RuntimePath()
	if err != nil {
		t.Fatalf("error discovering runtime path: %v", err)
	}
	t.Logf("Using runtime: %v", runtime)

	// Construct a PATH that includes the runtime directory. This is
	// because the shims will be installed there, and containerd may infer
	// the binary name and search the PATH.
	runtimeDir := path.Dir(runtime)
	modifiedPath, ok := os.LookupEnv("PATH")
	if ok {
		modifiedPath = ":" + modifiedPath // We prepend below.
	}
	modifiedPath = path.Dir(getContainerd()) + modifiedPath
	modifiedPath = runtimeDir + ":" + modifiedPath
	t.Logf("Using PATH: %v", modifiedPath)

	// Generate the configuration for the test.
	config := getContainerdConfig(major, minor)
	t.Logf("Using config: %s", config)
	configFile, configCleanup, err := testutil.WriteTmpFile("containerd-config", config)
	if err != nil {
		t.Fatalf("failed to write containerd config")
	}
	cu.Add(configCleanup)

	// Start containerd.
	args := []string{
		getContainerd(),
		"--config", configFile,
		"--log-level", "debug",
		"--root", containerdRoot,
		"--state", containerdState,
		"--address", sockAddr,
	}
	t.Logf("Using args: %s", strings.Join(args, " "))
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = append(os.Environ(), "PATH="+modifiedPath)
	cmd.Env = append(cmd.Env, extraEnv...)

	// Include output in logs.
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("failed to create stderr pipe: %v", err)
	}
	cu.Add(func() { stderrPipe.Close() })
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("failed to create stdout pipe: %v", err)
	}
	cu.Add(func() { stdoutPipe.Close() })
	var (
		wg     sync.WaitGroup
		stderr bytes.Buffer
		stdout bytes.Buffer
	)
	startupR, startupW := io.Pipe()
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(io.MultiWriter(startupW, &stderr), stderrPipe)
	}()
	go func() {
		defer wg.Done()
		io.Copy(io.MultiWriter(startupW, &stdout), stdoutPipe)
	}()
	cu.Add(func() {
		wg.Wait()
		_ = os.MkdirAll("/tmp/shim-logs", 0755)
		logFile := fmt.Sprintf("/tmp/shim-logs/containerd-%s.log", strings.ReplaceAll(t.Name(), "/", "_"))
		_ = os.WriteFile(logFile, stderr.Bytes(), 0644)
	})

	// Start the process.
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed running containerd: %v", err)
	}

	// Kill must be the last cleanup (as it will be executed first).
	cu.Add(func() {
		// Best effort: ignore errors.
		testutil.KillCommand(cmd)
	})

	// Wait for containerd to boot.
	if err := testutil.WaitUntilRead(startupR, "Start streaming server", 10*time.Second); err != nil {
		t.Fatalf("failed to start containerd: %v", err)
	}

	// Discard all subsequent data.
	go io.Copy(io.Discard, startupR)

	// Create the crictl interface.
	cc := criutil.NewCrictl(t, sockAddr)
	cu.Add(cc.CleanUp)

	return cc, cu.Release(), nil
}

// getShimPIDs finds running containerd-shim-runsc-v1 processes whose
// cwd contains the given ID, and returns their PIDs.
// If id is empty, it finds all shim processes.
func getShimPIDs(id string) ([]string, error) {
	procDir, err := os.Open("/proc")
	if err != nil {
		return nil, fmt.Errorf("failed to open /proc: %v", err)
	}
	defer procDir.Close()
	names, err := procDir.Readdirnames(-1)
	if err != nil {
		return nil, fmt.Errorf("failed to read /proc: %v", err)
	}

	var pids []string
	for _, name := range names {
		if _, err := strconv.Atoi(name); err != nil {
			continue
		}

		cmdlineBytes, err := os.ReadFile(path.Join("/proc", name, "cmdline"))
		if err != nil {
			continue
		}
		if len(cmdlineBytes) == 0 {
			continue
		}
		cmdline := bytes.Split(cmdlineBytes, []byte{0})
		if len(cmdline) == 0 || !strings.HasSuffix(string(cmdline[0]), "containerd-shim-runsc-v1") {
			continue
		}

		if id != "" {
			cwd, err := os.Readlink(path.Join("/proc", name, "cwd"))
			if err != nil {
				continue
			}
			if !strings.Contains(cwd, id) {
				continue
			}
		}
		pids = append(pids, name)
	}
	return pids, nil
}

// getPidsRSS returns the total RSS memory in KB for the given PIDs.
func getPidsRSS(t *testing.T, pids []string) int64 {
	var rssKB int64
	for _, pid := range pids {
		statusBytes, err := os.ReadFile(path.Join("/proc", pid, "status"))
		if err != nil {
			// Cannot read status, skip memory calculation for this process.
			t.Logf("failed to read /proc/%s/status for shim process: %v", pid, err)
			continue
		}
		for _, line := range strings.Split(string(statusBytes), "\n") {
			if strings.HasPrefix(line, "VmRSS:") {
				parts := strings.Fields(line)
				if len(parts) >= 2 {
					rss, err := strconv.ParseInt(parts[1], 10, 64)
					if err == nil {
						rssKB += rss
					}
				}
				break
			}
		}
	}
	return rssKB
}

// countShimProcesses counts running containerd-shim-runsc-v1 processes whose
// cwd contains the given ID. This is done by iterating through /proc/<pid>/cwd
// and checking /proc/<pid>/cmdline for the shim path. Only the pod ID has an
// associated shim process; containerd runs the containers of a pod in the shim
// of the pod.
func countShimProcesses(t *testing.T, id string) (int, error) {
	pids, err := getShimPIDs(id)
	if err != nil {
		return 0, err
	}
	return len(pids), nil
}

// waitForNoShim waits until no containerd-shim-runsc-v1 process remains for
// the given pod ID. The test fails if a shim process remains after the
// timeout.
//
// containerd 2.0 to 2.3 does not send a Shutdown request to a v3 shim after it
// deletes a container that belongs to a sandbox. The shim must still exit once
// the pod is removed.
func waitForNoShim(t *testing.T, podID string) {
	t.Helper()
	if err := testutil.Poll(func() error {
		pids, err := getShimPIDs(podID)
		if err != nil {
			return err
		}
		if len(pids) != 0 {
			return fmt.Errorf("shim processes %v still running for pod %s", pids, podID)
		}
		return nil
	}, 30*time.Second); err != nil {
		t.Errorf("shim not cleaned up after pod removal: %v", err)
	}
}

// TestCrictlOneShim tests that only one shim is created for multiple containers
// in a pod, and that the shim exits after the pod is removed.
func TestCrictlOneShim(t *testing.T) {
	// Setup containerd and crictl.
	crictl, cleanup, err := setup(t, true /* enableGrouping */)
	if err != nil {
		t.Fatalf("failed to setup crictl: %v", err)
	}
	defer cleanup()

	if err := crictl.Import("basic/httpd"); err != nil {
		t.Fatalf("failed to import image: %v", err)
	}

	sbSpec := Sandbox("one-shim")
	sbSpecFile, specCleanup, err := testutil.WriteTmpFile("sbSpec", sbSpec)
	if err != nil {
		t.Fatalf("failed to write sandbox spec: %v", err)
	}
	defer specCleanup()

	podID, err := crictl.RunPod(containerdRuntime, sbSpecFile)
	if err != nil {
		t.Fatalf("failed to run pod: %v", err)
	}
	t.Logf("podID: %v", podID)

	contSpec1 := SimpleSpec("httpd1", "basic/httpd", nil, nil)
	contSpecFile1, specCleanup1, err := testutil.WriteTmpFile("contSpec1", contSpec1)
	if err != nil {
		t.Fatalf("failed to write container spec 1: %v", err)
	}
	defer specCleanup1()

	contID1, err := crictl.Create(podID, contSpecFile1, sbSpecFile)
	t.Logf("container id 1: %v", contID1)
	if err != nil {
		t.Fatalf("failed to create container 1: %v", err)
	}
	if _, err := crictl.Start(contID1); err != nil {
		t.Fatalf("failed to start container 1: %v", err)
	}

	contSpec2 := SimpleSpec("httpd2", "basic/httpd", nil, nil)
	contSpecFile2, specCleanup2, err := testutil.WriteTmpFile("contSpec2", contSpec2)
	if err != nil {
		t.Fatalf("failed to write container spec 2: %v", err)
	}
	defer specCleanup2()

	contID2, err := crictl.Create(podID, contSpecFile2, sbSpecFile)
	t.Logf("container id 2: %v", contID2)
	if err != nil {
		t.Fatalf("failed to create container 2: %v", err)
	}
	if _, err := crictl.Start(contID2); err != nil {
		t.Fatalf("failed to start container 2: %v", err)
	}

	// Check number of shim processes for container ID.
	count, err := countShimProcesses(t, contID1)
	if err != nil {
		t.Fatalf("failed to count shim processes for containerID %s: %v", contID1, err)
	}
	if count != 0 {
		t.Errorf("got %d shim processes for containerID %s, want 0", count, contID1)
	}

	count, err = countShimProcesses(t, contID2)
	if err != nil {
		t.Fatalf("failed to count shim processes for containerID %s: %v", contID2, err)
	}
	if count != 0 {
		t.Errorf("got %d shim processes for containerID %s, want 0", count, contID2)
	}

	// Check number of shim processes for pod ID.
	count, err = countShimProcesses(t, podID)
	if err != nil {
		t.Fatalf("failed to count shim processes for podID %s: %v", podID, err)
	}
	if count != 1 {
		t.Errorf("got %d shim processes for podID %s, want 1", count, podID)
	}

	// Stop everything.
	if err := crictl.StopPodAndContainers(podID, []string{contID1, contID2}); err != nil {
		t.Fatalf("failed to stop pod and containers: %v", err)
	}
	waitForNoShim(t, podID)
}

// TestPauseFirstShimExit tests that the shim exits after the pod is removed
// when the pause process exits before the app container.
func TestPauseFirstShimExit(t *testing.T) {
	crictl, cleanup, err := setup(t, true /* enableGrouping */)
	if err != nil {
		t.Fatalf("failed to setup crictl: %v", err)
	}
	defer cleanup()

	if err := crictl.Import("basic/busybox"); err != nil {
		t.Fatalf("failed to import image: %v", err)
	}

	sbSpec := Sandbox("pause-first")
	sbSpecFile, specCleanup, err := testutil.WriteTmpFile("sbSpec", sbSpec)
	if err != nil {
		t.Fatalf("failed to write sandbox spec: %v", err)
	}
	defer specCleanup()

	podID, err := crictl.RunPod(containerdRuntime, sbSpecFile)
	if err != nil {
		t.Fatalf("failed to run pod: %v", err)
	}

	contSpec := SimpleSpec("cont1", "basic/busybox", []string{"sleep", "1000"}, nil)
	contSpecFile, contSpecCleanup, err := testutil.WriteTmpFile("contSpec", contSpec)
	if err != nil {
		t.Fatalf("failed to write container spec: %v", err)
	}
	defer contSpecCleanup()

	contID, err := crictl.Create(podID, contSpecFile, sbSpecFile)
	if err != nil {
		t.Fatalf("failed to create container: %v", err)
	}
	if _, err := crictl.Start(contID); err != nil {
		t.Fatalf("failed to start container: %v", err)
	}

	// containerd deletes the pause task as soon as the pause process exits.
	if err := crictl.KillTask(podID, "SIGKILL"); err != nil {
		t.Fatalf("failed to kill the pause process: %v", err)
	}
	if err := testutil.Poll(func() error {
		if status, err := crictl.ContainerStatusCTR(podID); err == nil {
			return fmt.Errorf("pause task still present with status %q", status)
		}
		return nil
	}, 30*time.Second); err != nil {
		t.Fatalf("pause task was not deleted: %v", err)
	}

	if err := crictl.StopPodAndContainers(podID, []string{contID}); err != nil {
		t.Fatalf("failed to stop pod and containers: %v", err)
	}
	waitForNoShim(t, podID)
}

// TestExecWithGrouping tests that exec works correctly with shim grouping, and
// that the shim exits after the pod is removed.
func TestExecWithGrouping(t *testing.T) {
	// Setup containerd and crictl.
	crictl, cleanup, err := setup(t, true /* enableGrouping */)
	if err != nil {
		t.Fatalf("failed to setup crictl: %v", err)
	}
	defer cleanup()

	if err := crictl.Import("basic/busybox"); err != nil {
		t.Fatalf("failed to import image: %v", err)
	}

	sbSpec := Sandbox("exec")
	sbSpecFile, specCleanup, err := testutil.WriteTmpFile("sbSpec", sbSpec)
	if err != nil {
		t.Fatalf("failed to write sandbox spec: %v", err)
	}
	defer specCleanup()

	podID, err := crictl.RunPod(containerdRuntime, sbSpecFile)
	if err != nil {
		t.Fatalf("failed to run pod: %v", err)
	}
	t.Logf("podID: %v", podID)

	contSpec1 := SimpleSpec("cont1", "basic/busybox", []string{"sleep", "1000"}, nil)
	contSpecFile1, specCleanup1, err := testutil.WriteTmpFile("contSpec1", contSpec1)
	if err != nil {
		t.Fatalf("failed to write container spec 1: %v", err)
	}
	defer specCleanup1()

	contID1, err := crictl.Create(podID, contSpecFile1, sbSpecFile)
	t.Logf("container id 1: %v", contID1)
	if err != nil {
		t.Fatalf("failed to create container 1: %v", err)
	}
	if _, err := crictl.Start(contID1); err != nil {
		t.Fatalf("failed to start container 1: %v", err)
	}

	contSpec2 := SimpleSpec("cont2", "basic/busybox", []string{"sleep", "1000"}, nil)
	contSpecFile2, specCleanup2, err := testutil.WriteTmpFile("contSpec2", contSpec2)
	if err != nil {
		t.Fatalf("failed to write container spec 2: %v", err)
	}
	defer specCleanup2()

	contID2, err := crictl.Create(podID, contSpecFile2, sbSpecFile)
	t.Logf("container id 2: %v", contID2)
	if err != nil {
		t.Fatalf("failed to create container 2: %v", err)
	}
	if _, err := crictl.Start(contID2); err != nil {
		t.Fatalf("failed to start container 2: %v", err)
	}

	// Check number of shim processes for pod ID.
	count, err := countShimProcesses(t, podID)
	if err != nil {
		t.Fatalf("failed to count shim processes for podID %s: %v", podID, err)
	}
	if count != 1 {
		t.Errorf("got %d shim processes for podID %s, want 1", count, podID)
	}

	if _, err := crictl.Exec(contID1, "sh", "-c", "setsid sleep 5 & echo $!"); err != nil {
		t.Fatalf("failed to start background process in container 1: %v", err)
	}

	// Check number of shim processes for pod ID after exec.
	count, err = countShimProcesses(t, podID)
	if err != nil {
		t.Fatalf("failed to count shim processes for podID %s: %v", podID, err)
	}
	if count != 1 {
		t.Errorf("got %d shim processes for podID %s after exec, want 1", count, podID)
	}

	// Check that both containers are still running by exec'ing 'true'.
	if _, err := crictl.Exec(contID1, "true"); err != nil {
		t.Errorf("container 1 not running after killing exec'd process: %v", err)
	}
	if _, err := crictl.Exec(contID2, "true"); err != nil {
		t.Errorf("container 2 not running after killing exec'd process: %v", err)
	}

	// Stop everything.
	if err := crictl.StopPodAndContainers(podID, []string{contID1, contID2}); err != nil {
		t.Fatalf("failed to stop pod and containers: %v", err)
	}
	waitForNoShim(t, podID)
}

// criContainerState returns the CRI state string (e.g. "CONTAINER_RUNNING",
// "CONTAINER_EXITED") reported by `crictl inspect`.
func criContainerState(cc *criutil.Crictl, contID string) (string, error) {
	return cc.InspectGoTemplate(contID, `{{.status.state}}`)
}

// TestSubcontainerExitAndRemoveWithGrouping verifies that when one container
// in a grouped pod exits naturally and is removed, containerd's internal
// Delete/Shutdown sequence succeeds, the container transitions to
// CONTAINER_EXITED (rather than staying stuck in CONTAINER_RUNNING), the
// shared shim stays alive for the remaining containers, and new containers can
// still be started in the pod.
func TestSubcontainerExitAndRemoveWithGrouping(t *testing.T) {
	crictl, cleanup, err := setup(t, true /* enableGrouping */)
	if err != nil {
		t.Fatalf("failed to setup crictl: %v", err)
	}
	defer cleanup()

	if err := crictl.Import("basic/busybox"); err != nil {
		t.Fatalf("failed to import image: %v", err)
	}

	sbSpec := Sandbox(testutil.RandomID("exit-rm-grouping"))
	sbSpecFile, specCleanup, err := testutil.WriteTmpFile("sbSpec", sbSpec)
	if err != nil {
		t.Fatalf("failed to write sandbox spec: %v", err)
	}
	defer specCleanup()

	podID, err := crictl.RunPod(containerdRuntime, sbSpecFile)
	if err != nil {
		t.Fatalf("failed to run pod: %v", err)
	}

	// Start a long-running sibling container in the pod.
	longSpec := SimpleSpec("long-running", "basic/busybox", []string{"sleep", "1000"}, nil)
	longSpecFile, longCleanup, err := testutil.WriteTmpFile("longSpec", longSpec)
	if err != nil {
		t.Fatalf("failed to write long container spec: %v", err)
	}
	defer longCleanup()

	longContID, err := crictl.Create(podID, longSpecFile, sbSpecFile)
	if err != nil {
		t.Fatalf("failed to create long-running container: %v", err)
	}
	if _, err := crictl.Start(longContID); err != nil {
		t.Fatalf("failed to start long-running container: %v", err)
	}
	remainingConts := []string{longContID}
	defer func() {
		if err := crictl.StopPodAndContainers(podID, remainingConts); err != nil {
			t.Errorf("failed to stop pod and containers: %v", err)
		}
	}()

	// Start a short-lived container that exits immediately (simulating an init
	// container or a job container with restartPolicy: Never).
	shortSpec := SimpleSpec("short-lived", "basic/busybox", []string{"sh", "-c", "exit 0"}, nil)
	shortSpecFile, shortCleanup, err := testutil.WriteTmpFile("shortSpec", shortSpec)
	if err != nil {
		t.Fatalf("failed to write short container spec: %v", err)
	}
	defer shortCleanup()

	shortContID, err := crictl.Create(podID, shortSpecFile, sbSpecFile)
	if err != nil {
		t.Fatalf("failed to create short-lived container: %v", err)
	}
	if _, err := crictl.Start(shortContID); err != nil {
		t.Fatalf("failed to start short-lived container: %v", err)
	}

	// Wait for CRI to observe the container exit. On containerd 2.4+, a failed
	// shim Shutdown RPC causes containerd to retry task deletion indefinitely
	// and never mark the container as CONTAINER_EXITED.
	// See https://github.com/gvisor/gvisor/commit/5066e07d0c32.
	if err := testutil.Poll(func() error {
		state, err := criContainerState(crictl, shortContID)
		if err != nil {
			return err
		}
		if state != "CONTAINER_EXITED" {
			return fmt.Errorf("short-lived container state = %q, want CONTAINER_EXITED", state)
		}
		return nil
	}, 20*time.Second); err != nil {
		t.Fatalf("short-lived container did not transition to CONTAINER_EXITED: %v", err)
	}

	// Remove the exited container while the pod and sibling container remain up.
	if err := crictl.Rm(shortContID); err != nil {
		t.Fatalf("failed to remove exited container %s: %v", shortContID, err)
	}

	// The shared pod shim must still be alive (exactly 1 shim process), and the
	// sibling container must still be running and responsive.
	if count, err := countShimProcesses(t, podID); err != nil {
		t.Fatalf("failed to count shim processes for podID %s: %v", podID, err)
	} else if count != 1 {
		t.Fatalf("got %d shim processes for podID %s after subcontainer removal, want 1", count, podID)
	}
	if state, err := criContainerState(crictl, longContID); err != nil {
		t.Fatalf("failed to inspect long-running container: %v", err)
	} else if state != "CONTAINER_RUNNING" {
		t.Fatalf("long-running container state = %q, want CONTAINER_RUNNING", state)
	}
	if _, err := crictl.Exec(longContID, "true"); err != nil {
		t.Fatalf("exec in long-running container failed after sibling removal: %v", err)
	}

	// Verify a new container can still be created and started in the same pod.
	nextSpec := SimpleSpec("next-cont", "basic/busybox", []string{"sleep", "1000"}, nil)
	nextSpecFile, nextCleanup, err := testutil.WriteTmpFile("nextSpec", nextSpec)
	if err != nil {
		t.Fatalf("failed to write next container spec: %v", err)
	}
	defer nextCleanup()

	nextContID, err := crictl.Create(podID, nextSpecFile, sbSpecFile)
	if err != nil {
		t.Fatalf("failed to create container after sibling removal: %v", err)
	}
	if _, err := crictl.Start(nextContID); err != nil {
		t.Fatalf("failed to start container after sibling removal: %v", err)
	}
	remainingConts = append(remainingConts, nextContID)
}

// TestConcurrentContainersWithGrouping verifies that creating, starting,
// exec'ing, and stopping multiple sub-containers concurrently in a grouped pod
// does not block or break status queries/execs on an already running container.
func TestConcurrentContainersWithGrouping(t *testing.T) {
	crictl, cleanup, err := setup(t, true /* enableGrouping */)
	if err != nil {
		t.Fatalf("failed to setup crictl: %v", err)
	}
	defer cleanup()

	if err := crictl.Import("basic/busybox"); err != nil {
		t.Fatalf("failed to import image: %v", err)
	}

	sbSpec := Sandbox(testutil.RandomID("concurrent-grouping"))
	sbSpecFile, specCleanup, err := testutil.WriteTmpFile("sbSpec", sbSpec)
	if err != nil {
		t.Fatalf("failed to write sandbox spec: %v", err)
	}
	defer specCleanup()

	podID, err := crictl.RunPod(containerdRuntime, sbSpecFile)
	if err != nil {
		t.Fatalf("failed to run pod: %v", err)
	}

	baseSpec := SimpleSpec("base-cont", "basic/busybox", []string{"sleep", "1000"}, nil)
	baseSpecFile, baseCleanup, err := testutil.WriteTmpFile("baseSpec", baseSpec)
	if err != nil {
		t.Fatalf("failed to write base container spec: %v", err)
	}
	defer baseCleanup()

	baseContID, err := crictl.Create(podID, baseSpecFile, sbSpecFile)
	if err != nil {
		t.Fatalf("failed to create base container: %v", err)
	}
	if _, err := crictl.Start(baseContID); err != nil {
		t.Fatalf("failed to start base container: %v", err)
	}
	defer func() {
		if err := crictl.StopPodAndContainers(podID, []string{baseContID}); err != nil {
			t.Errorf("failed to stop pod and base container: %v", err)
		}
	}()

	// Continuously query state and exec on baseContID while sibling containers
	// are concurrently created, started, and removed.
	stopPoller := make(chan struct{})
	pollerErr := make(chan error, 1)
	go func() {
		defer close(pollerErr)
		for {
			select {
			case <-stopPoller:
				return
			default:
			}
			state, err := criContainerState(crictl, baseContID)
			if err != nil {
				pollerErr <- fmt.Errorf("inspecting base container during concurrent creates: %w", err)
				return
			}
			if state != "CONTAINER_RUNNING" {
				pollerErr <- fmt.Errorf("base container state = %q, want CONTAINER_RUNNING", state)
				return
			}
			if _, err := crictl.Exec(baseContID, "true"); err != nil {
				pollerErr <- fmt.Errorf("exec on base container during concurrent creates: %w", err)
				return
			}
		}
	}()

	const numWorkers = 4
	var wg sync.WaitGroup
	workerErrs := make(chan error, numWorkers)
	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			spec := SimpleSpec(fmt.Sprintf("worker-%d", idx), "basic/busybox", []string{"sleep", "1000"}, nil)
			specFile, clean, err := testutil.WriteTmpFile(fmt.Sprintf("workerSpec-%d", idx), spec)
			if err != nil {
				workerErrs <- fmt.Errorf("worker %d WriteTmpFile: %w", idx, err)
				return
			}
			defer clean()

			contID, err := crictl.Create(podID, specFile, sbSpecFile)
			if err != nil {
				workerErrs <- fmt.Errorf("worker %d Create: %w", idx, err)
				return
			}
			if _, err := crictl.Start(contID); err != nil {
				if rmErr := crictl.Rm(contID); rmErr != nil {
					err = fmt.Errorf("%w (cleanup Rm: %w)", err, rmErr)
				}
				workerErrs <- fmt.Errorf("worker %d Start: %w", idx, err)
				return
			}
			if _, err := crictl.Exec(contID, "true"); err != nil {
				if stopErr := crictl.StopContainer(contID); stopErr != nil {
					err = fmt.Errorf("%w (cleanup StopContainer: %w)", err, stopErr)
				}
				workerErrs <- fmt.Errorf("worker %d Exec: %w", idx, err)
				return
			}
			if err := crictl.StopContainer(contID); err != nil {
				workerErrs <- fmt.Errorf("worker %d StopContainer: %w", idx, err)
				return
			}
		}(i)
	}
	wg.Wait()
	close(stopPoller)
	close(workerErrs)

	for err := range workerErrs {
		t.Errorf("concurrent container worker failed: %v", err)
	}
	if err := <-pollerErr; err != nil {
		t.Errorf("base container poller failed: %v", err)
	}

	if count, err := countShimProcesses(t, podID); err != nil {
		t.Fatalf("failed to count shim processes for podID %s: %v", podID, err)
	} else if count != 1 {
		t.Errorf("got %d shim processes for podID %s, want 1", count, podID)
	}
}

// inspectProcessFDs returns the total number of open FDs for pid, the number of
// inotify FDs, and FD targets that match any of the given substrings.
func inspectProcessFDs(pid string, matchSubstrs ...string) (total int, inotifyCount int, matched []string, err error) {
	fdDir := filepath.Join("/proc", pid, "fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return 0, 0, nil, err
	}
	skipped := false
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join(fdDir, e.Name()))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				// The FD closed between ReadDir and Readlink.
				skipped = true
				continue
			}
			return 0, 0, nil, err
		}
		total++
		if target == "anon_inode:inotify" {
			inotifyCount++
		}
		for _, substr := range matchSubstrs {
			if substr != "" && strings.Contains(target, substr) {
				matched = append(matched, target)
				break
			}
		}
	}
	if skipped {
		recheck, err := os.ReadDir(fdDir)
		if err != nil {
			return 0, 0, nil, err
		}
		if len(recheck) == 0 {
			return 0, 0, nil, fmt.Errorf("process %s has no open FDs", pid)
		}
	}
	if total == 0 {
		return 0, 0, nil, fmt.Errorf("process %s has no open FDs", pid)
	}
	return total, inotifyCount, matched, nil
}

// TestSubcontainerRestartsWithGrouping verifies that repeatedly creating,
// starting, stopping, and removing a sub-container inside a grouped pod (as in
// CrashLoopBackOff) keeps the single shared shim process alive with the same
// PID, does not leak FDs (such as per-container shim log files or cgroup
// inotify watches) after containers are removed, and does not disrupt sibling
// containers.
func TestSubcontainerRestartsWithGrouping(t *testing.T) {
	crictl, cleanup, err := setup(t, true /* enableGrouping */)
	if err != nil {
		t.Fatalf("failed to setup crictl: %v", err)
	}
	defer cleanup()

	if err := crictl.Import("basic/busybox"); err != nil {
		t.Fatalf("failed to import image: %v", err)
	}

	sbSpec := Sandbox(testutil.RandomID("restarts-grouping"))
	sbSpecFile, specCleanup, err := testutil.WriteTmpFile("sbSpec", sbSpec)
	if err != nil {
		t.Fatalf("failed to write sandbox spec: %v", err)
	}
	defer specCleanup()

	podID, err := crictl.RunPod(containerdRuntime, sbSpecFile)
	if err != nil {
		t.Fatalf("failed to run pod: %v", err)
	}

	baseSpec := SimpleSpec("sidecar", "basic/busybox", []string{"sleep", "1000"}, nil)
	baseSpecFile, baseCleanup, err := testutil.WriteTmpFile("baseSpec", baseSpec)
	if err != nil {
		t.Fatalf("failed to write sidecar spec: %v", err)
	}
	defer baseCleanup()

	sidecarID, err := crictl.Create(podID, baseSpecFile, sbSpecFile)
	if err != nil {
		t.Fatalf("failed to create sidecar container: %v", err)
	}
	if _, err := crictl.Start(sidecarID); err != nil {
		t.Fatalf("failed to start sidecar container: %v", err)
	}
	defer func() {
		if err := crictl.StopPodAndContainers(podID, []string{sidecarID}); err != nil {
			t.Errorf("failed to stop pod and sidecar: %v", err)
		}
	}()

	initialShims, err := getShimPIDs(podID)
	if err != nil || len(initialShims) != 1 {
		t.Fatalf("getShimPIDs(%s) = %v, %v; want 1 shim PID", podID, initialShims, err)
	}
	initialShimPID := initialShims[0]

	baseFDs, baseInotify, _, err := inspectProcessFDs(initialShimPID)
	if err != nil {
		t.Fatalf("inspectProcessFDs(%s) before restarts: %v", initialShimPID, err)
	}

	const iterations = 5
	removedContIDs := make([]string, 0, iterations)
	for i := 0; i < iterations; i++ {
		restartSpec := SimpleSpec(fmt.Sprintf("restarting-%d", i), "basic/busybox", []string{"sleep", "1000"}, nil)
		restartSpecFile, restartCleanup, err := testutil.WriteTmpFile(fmt.Sprintf("restartSpec-%d", i), restartSpec)
		if err != nil {
			t.Fatalf("iteration %d: WriteTmpFile failed: %v", i, err)
		}

		contID, err := crictl.Create(podID, restartSpecFile, sbSpecFile)
		if err != nil {
			restartCleanup()
			t.Fatalf("iteration %d: Create failed: %v", i, err)
		}
		if _, err := crictl.Start(contID); err != nil {
			if rmErr := crictl.Rm(contID); rmErr != nil {
				t.Logf("iteration %d: cleanup Rm(%s): %v", i, contID, rmErr)
			}
			restartCleanup()
			t.Fatalf("iteration %d: Start failed: %v", i, err)
		}
		if err := crictl.StopContainer(contID); err != nil {
			restartCleanup()
			t.Fatalf("iteration %d: StopContainer failed: %v", i, err)
		}
		removedContIDs = append(removedContIDs, contID)
		restartCleanup()
	}

	shimsAfter, err := getShimPIDs(podID)
	if err != nil || len(shimsAfter) != 1 {
		t.Fatalf("getShimPIDs(%s) after restarts = %v, %v; want 1 shim PID", podID, shimsAfter, err)
	}
	if shimsAfter[0] != initialShimPID {
		t.Errorf("shim PID changed across sub-container restarts: got %s, want %s", shimsAfter[0], initialShimPID)
	} else {
		var afterFDs, afterInotify int
		inspected := false
		if err := testutil.Poll(func() error {
			inspected = false
			fds, inotify, leakedFDs, err := inspectProcessFDs(initialShimPID, removedContIDs...)
			if err != nil {
				return fmt.Errorf("inspectProcessFDs(%s) after restarts: %w", initialShimPID, err)
			}
			afterFDs, afterInotify, inspected = fds, inotify, true
			var errs []error
			if len(leakedFDs) > 0 {
				errs = append(errs, fmt.Errorf("shim still holds open FDs for removed containers: %v", leakedFDs))
			}
			if afterInotify > baseInotify {
				errs = append(errs, fmt.Errorf("shim leaked %d inotify FDs across %d sub-container restarts (before=%d, after=%d)",
					afterInotify-baseInotify, iterations, baseInotify, afterInotify))
			}
			return errors.Join(errs...)
		}, 5*time.Second); err != nil {
			t.Error(err)
		}
		if inspected {
			t.Logf("Shim FDs before=%d (inotify=%d), after %d restarts=%d (inotify=%d)",
				baseFDs, baseInotify, iterations, afterFDs, afterInotify)
		}
	}

	if _, err := crictl.Exec(sidecarID, "true"); err != nil {
		t.Errorf("sidecar container not responsive after sibling restarts: %v", err)
	}
}

// TestTTYContainersRecreateWithGrouping verifies that multiple TTY-enabled
// sub-containers sharing a grouped shim's console platform can output logs
// independently, and that removing all TTY sub-containers does not close or
// break the shared console platform for subsequent TTY containers in the pod.
func TestTTYContainersRecreateWithGrouping(t *testing.T) {
	crictl, cleanup, err := setup(t, true /* enableGrouping */)
	if err != nil {
		t.Fatalf("failed to setup crictl: %v", err)
	}
	defer cleanup()

	if err := crictl.Import("basic/busybox"); err != nil {
		t.Fatalf("failed to import image: %v", err)
	}

	sbSpec := Sandbox(testutil.RandomID("tty-grouping"))
	sbSpecFile, specCleanup, err := testutil.WriteTmpFile("sbSpec", sbSpec)
	if err != nil {
		t.Fatalf("failed to write sandbox spec: %v", err)
	}
	defer specCleanup()

	podID, err := crictl.RunPod(containerdRuntime, sbSpecFile)
	if err != nil {
		t.Fatalf("failed to run pod: %v", err)
	}
	var activeConts []string
	defer func() {
		if err := crictl.StopPodAndContainers(podID, activeConts); err != nil {
			t.Errorf("failed to stop pod and containers: %v", err)
		}
	}()

	startTTYContainer := func(name, msg string) string {
		t.Helper()
		spec := SimpleSpec(name, "basic/busybox", []string{"sh", "-c", `echo "$1" && sleep 1000`, "--", msg}, map[string]any{
			"tty":   true,
			"stdin": true,
		})
		specFile, clean, err := testutil.WriteTmpFile(name, spec)
		if err != nil {
			t.Fatalf("WriteTmpFile(%s): %v", name, err)
		}
		defer clean()

		contID, err := crictl.Create(podID, specFile, sbSpecFile)
		if err != nil {
			t.Fatalf("Create(%s): %v", name, err)
		}
		if _, err := crictl.Start(contID); err != nil {
			t.Fatalf("Start(%s): %v", name, err)
		}
		if err := testutil.Poll(func() error {
			out, err := crictl.Logs(contID)
			if err != nil {
				return err
			}
			if !strings.Contains(out, msg) {
				return fmt.Errorf("logs for %s = %q, want substring %q", name, out, msg)
			}
			return nil
		}, 10*time.Second); err != nil {
			t.Fatalf("waiting for TTY logs on %s: %v", name, err)
		}
		return contID
	}

	tty1 := startTTYContainer("tty-1", "hello-from-tty-1")
	tty2 := startTTYContainer("tty-2", "hello-from-tty-2")

	// Stop and remove both TTY containers, then start a third TTY container to
	// ensure the shared console platform in runscService was not closed when the
	// previous TTY containers were deleted.
	if err := crictl.StopContainer(tty1); err != nil {
		t.Fatalf("StopContainer(tty1): %v", err)
	}
	if err := crictl.StopContainer(tty2); err != nil {
		t.Fatalf("StopContainer(tty2): %v", err)
	}

	tty3 := startTTYContainer("tty-3", "hello-from-tty-3")
	activeConts = append(activeConts, tty3)
}

// TestMultiContainerPauseResumeAndResourcesWithGrouping verifies that pause,
// resume, and in-place resource updates in a grouped pod keep container state
// tracking and resource limits scoped to the targeted sub-container, and that
// containers sharing the shim remain responsive once resumed.
func TestMultiContainerPauseResumeAndResourcesWithGrouping(t *testing.T) {
	crictl, cleanup, err := setup(t, true /* enableGrouping */)
	if err != nil {
		t.Fatalf("failed to setup crictl: %v", err)
	}
	defer cleanup()

	if err := crictl.Import("basic/busybox"); err != nil {
		t.Fatalf("failed to import image: %v", err)
	}

	sbSpec := Sandbox(testutil.RandomID("multi-res-grouping"))
	sbSpecFile, specCleanup, err := testutil.WriteTmpFile("sbSpec", sbSpec)
	if err != nil {
		t.Fatalf("failed to write sandbox spec: %v", err)
	}
	defer specCleanup()

	podID, err := crictl.RunPod(containerdRuntime, sbSpecFile)
	if err != nil {
		t.Fatalf("failed to run pod: %v", err)
	}

	const (
		cont1InitMem    = int64(64 * 1024 * 1024)
		cont1UpdatedMem = int64(96 * 1024 * 1024)
		cont2InitMem    = int64(128 * 1024 * 1024)
	)

	spec1 := SimpleSpec("cont1", "basic/busybox", []string{"sleep", "1000"}, map[string]any{
		"linux": map[string]any{
			"resources": map[string]any{"memory_limit_in_bytes": cont1InitMem},
		},
	})
	specFile1, clean1, err := testutil.WriteTmpFile("spec1", spec1)
	if err != nil {
		t.Fatalf("WriteTmpFile(spec1): %v", err)
	}
	defer clean1()

	spec2 := SimpleSpec("cont2", "basic/busybox", []string{"sleep", "1000"}, map[string]any{
		"linux": map[string]any{
			"resources": map[string]any{"memory_limit_in_bytes": cont2InitMem},
		},
	})
	specFile2, clean2, err := testutil.WriteTmpFile("spec2", spec2)
	if err != nil {
		t.Fatalf("WriteTmpFile(spec2): %v", err)
	}
	defer clean2()

	contID1, err := crictl.Create(podID, specFile1, sbSpecFile)
	if err != nil {
		t.Fatalf("Create(cont1): %v", err)
	}
	if _, err := crictl.Start(contID1); err != nil {
		t.Fatalf("Start(cont1): %v", err)
	}

	contID2, err := crictl.Create(podID, specFile2, sbSpecFile)
	if err != nil {
		t.Fatalf("Create(cont2): %v", err)
	}
	if _, err := crictl.Start(contID2); err != nil {
		t.Fatalf("Start(cont2): %v", err)
	}
	defer func() {
		if err := crictl.StopPodAndContainers(podID, []string{contID1, contID2}); err != nil {
			t.Errorf("failed to stop pod and containers: %v", err)
		}
	}()

	// Pause cont1 and verify containerd/shim state tracking keeps cont1 PAUSED
	// while cont2 still reports RUNNING. Because gVisor's Pause stops the
	// shared Sentry kernel, exec checks run after ResumeContainer below.
	if err := crictl.PauseContainer(contID1); err != nil {
		t.Fatalf("PauseContainer(cont1): %v", err)
	}
	if st1, err := crictl.ContainerStatusCTR(contID1); err != nil || st1 != "PAUSED" {
		t.Fatalf("cont1 status after pause = %q, %v; want PAUSED", st1, err)
	}
	if st2, err := crictl.ContainerStatusCTR(contID2); err != nil || st2 != "RUNNING" {
		t.Fatalf("cont2 status while cont1 paused = %q, %v; want RUNNING", st2, err)
	}

	if err := crictl.ResumeContainer(contID1); err != nil {
		t.Fatalf("ResumeContainer(cont1): %v", err)
	}
	if st1, err := crictl.ContainerStatusCTR(contID1); err != nil || st1 != "RUNNING" {
		t.Fatalf("cont1 status after resume = %q, %v; want RUNNING", st1, err)
	}
	if _, err := crictl.Exec(contID1, "true"); err != nil {
		t.Fatalf("exec on cont1 after resume failed: %v", err)
	}
	if _, err := crictl.Exec(contID2, "true"); err != nil {
		t.Fatalf("exec on cont2 after cont1 resume failed: %v", err)
	}

	// Update cont1 memory limit and verify cont2's memory limit is untouched.
	if err := crictl.UpdateContainerResources(contID1, cont1UpdatedMem); err != nil {
		t.Fatalf("UpdateContainerResources(cont1): %v", err)
	}
	if got1, err := criInspectMemoryLimitBytes(crictl, contID1); err != nil || got1 != cont1UpdatedMem {
		t.Errorf("cont1 memory limit after update = %d, %v; want %d", got1, err, cont1UpdatedMem)
	}
	if got2, err := criInspectMemoryLimitBytes(crictl, contID2); err != nil || got2 != cont2InitMem {
		t.Errorf("cont2 memory limit after cont1 update = %d, %v; want %d", got2, err, cont2InitMem)
	}
}

// TestMultiContainerExitCodesWithGrouping verifies that distinct exit statuses
// across multiple sub-containers in a grouped pod are routed to the right
// container without affecting running siblings.
func TestMultiContainerExitCodesWithGrouping(t *testing.T) {
	crictl, cleanup, err := setup(t, true /* enableGrouping */)
	if err != nil {
		t.Fatalf("failed to setup crictl: %v", err)
	}
	defer cleanup()

	if err := crictl.Import("basic/busybox"); err != nil {
		t.Fatalf("failed to import image: %v", err)
	}

	sbSpec := Sandbox(testutil.RandomID("exit-codes-grouping"))
	sbSpecFile, specCleanup, err := testutil.WriteTmpFile("sbSpec", sbSpec)
	if err != nil {
		t.Fatalf("failed to write sandbox spec: %v", err)
	}
	defer specCleanup()

	podID, err := crictl.RunPod(containerdRuntime, sbSpecFile)
	if err != nil {
		t.Fatalf("failed to run pod: %v", err)
	}

	runSpec := SimpleSpec("running", "basic/busybox", []string{"sleep", "1000"}, nil)
	runSpecFile, runClean, err := testutil.WriteTmpFile("runSpec", runSpec)
	if err != nil {
		t.Fatalf("WriteTmpFile(runSpec): %v", err)
	}
	defer runClean()

	runContID, err := crictl.Create(podID, runSpecFile, sbSpecFile)
	if err != nil {
		t.Fatalf("Create(running): %v", err)
	}
	if _, err := crictl.Start(runContID); err != nil {
		t.Fatalf("Start(running): %v", err)
	}
	allConts := []string{runContID}
	defer func() {
		if err := crictl.StopPodAndContainers(podID, allConts); err != nil {
			t.Errorf("failed to stop pod and containers: %v", err)
		}
	}()

	for _, tc := range []struct {
		name     string
		cmd      []string
		wantCode string
	}{
		{name: "exit-0", cmd: []string{"sh", "-c", "exit 0"}, wantCode: "0"},
		{name: "exit-42", cmd: []string{"sh", "-c", "exit 42"}, wantCode: "42"},
		{name: "exit-sigkill", cmd: []string{"sh", "-c", "kill -9 $$"}, wantCode: "137"},
	} {
		spec := SimpleSpec(tc.name, "basic/busybox", tc.cmd, nil)
		specFile, clean, err := testutil.WriteTmpFile(tc.name, spec)
		if err != nil {
			t.Fatalf("WriteTmpFile(%s): %v", tc.name, err)
		}
		defer clean()

		contID, err := crictl.Create(podID, specFile, sbSpecFile)
		if err != nil {
			t.Fatalf("Create(%s): %v", tc.name, err)
		}
		allConts = append(allConts, contID)
		if _, err := crictl.Start(contID); err != nil {
			t.Fatalf("Start(%s): %v", tc.name, err)
		}

		if err := testutil.Poll(func() error {
			state, err := criContainerState(crictl, contID)
			if err != nil {
				return err
			}
			if state != "CONTAINER_EXITED" {
				return fmt.Errorf("%s state = %q, want CONTAINER_EXITED", tc.name, state)
			}
			return nil
		}, 20*time.Second); err != nil {
			t.Fatalf("waiting for %s to exit: %v", tc.name, err)
		}

		gotCode, err := crictl.InspectGoTemplate(contID, `{{.status.exitCode}}`)
		if err != nil {
			t.Fatalf("inspecting exitCode for %s: %v", tc.name, err)
		}
		if gotCode != tc.wantCode {
			t.Errorf("%s exitCode = %q, want %q", tc.name, gotCode, tc.wantCode)
		}
	}

	if state, err := criContainerState(crictl, runContID); err != nil || state != "CONTAINER_RUNNING" {
		t.Errorf("running sibling state = %q, %v; want CONTAINER_RUNNING", state, err)
	}
}

// runPodStartup is a helper for TestShimGroupingPerformance.
func runPodStartup(t *testing.T, enableGrouping bool, numPods, numContsPerPod int) (time.Duration, int64) {
	crictl, cleanup, err := setup(t, enableGrouping)
	if err != nil {
		t.Fatalf("failed to setup crictl: %v", err)
	}
	defer cleanup()

	if err := crictl.Import("basic/busybox"); err != nil {
		t.Fatalf("failed to import image: %v", err)
	}

	var sbSpecFiles []string
	var sbSpecCleanups []func()
	for i := 0; i < numPods; i++ {
		sbSpec := Sandbox(fmt.Sprintf("pod-%d", i))
		sbSpecFile, specCleanup, err := testutil.WriteTmpFile(fmt.Sprintf("sbSpec-%d", i), sbSpec)
		if err != nil {
			t.Fatalf("failed to write sandbox spec: %v", err)
		}
		sbSpecFiles = append(sbSpecFiles, sbSpecFile)
		sbSpecCleanups = append(sbSpecCleanups, specCleanup)
	}
	defer func() {
		for _, cleanup := range sbSpecCleanups {
			cleanup()
		}
	}()

	var contSpecFiles []string
	var contSpecCleanups []func()
	for j := 0; j < numContsPerPod; j++ {
		contSpec := SimpleSpec(fmt.Sprintf("cont-%d", j), "basic/busybox", []string{"sleep", "1000"}, nil)
		contSpecFile, contSpecCleanup, err := testutil.WriteTmpFile(fmt.Sprintf("contSpec-%d", j), contSpec)
		if err != nil {
			t.Fatalf("failed to write container spec: %v", err)
		}
		contSpecFiles = append(contSpecFiles, contSpecFile)
		contSpecCleanups = append(contSpecCleanups, contSpecCleanup)
	}
	defer func() {
		for _, cleanup := range contSpecCleanups {
			cleanup()
		}
	}()

	start := time.Now()
	for i := 0; i < numPods; i++ {
		podID, err := crictl.RunPod(containerdRuntime, sbSpecFiles[i])
		if err != nil {
			t.Fatalf("failed to run pod: %v", err)
		}

		containerIDs := make([]string, 0, numContsPerPod)
		for j := 0; j < numContsPerPod; j++ {
			contID, err := crictl.Create(podID, contSpecFiles[j], sbSpecFiles[i])
			if err != nil {
				t.Fatalf("failed to create container: %v", err)
			}
			if _, err := crictl.Start(contID); err != nil {
				t.Fatalf("failed to start container: %v", err)
			}
			containerIDs = append(containerIDs, contID)
		}
		if err := crictl.StopPodAndContainers(podID, containerIDs); err != nil {
			t.Errorf("failed to stop pod and containers: %v", err)
		}
	}
	duration := time.Since(start)

	pids, err := getShimPIDs("")
	if err != nil {
		t.Fatalf("failed to get shim pids: %v", err)
	}
	rss := getPidsRSS(t, pids)
	t.Logf("Grouping=%t: %d shim processes using %d KB RSS", enableGrouping, len(pids), rss)

	return duration, rss
}

// TestShimGroupingPerformance measures startup time difference with and
// without shim grouping.
func TestShimGroupingPerformance(t *testing.T) {
	if os.Getenv("RUN_SHIM_GROUPING_PERFORMANCE_TEST") != "true" {
		t.Skip("skipping grouping performance test")
	}
	const numPods = 10
	const numContsPerPod = 5
	var durationWithGrouping, durationWithoutGrouping time.Duration
	var memWithGrouping, memWithoutGrouping int64
	t.Run("WithGrouping", func(t *testing.T) {
		durationWithGrouping, memWithGrouping = runPodStartup(t, true, numPods, numContsPerPod)
	})
	t.Run("WithoutGrouping", func(t *testing.T) {
		durationWithoutGrouping, memWithoutGrouping = runPodStartup(t, false, numPods, numContsPerPod)
	})
	t.Logf("Pod startup with %d pods, %d containers each:", numPods, numContsPerPod)
	t.Logf("  Grouping enabled: %v, memory: %d KB", durationWithGrouping, memWithGrouping)
	t.Logf("  Grouping disabled: %v, memory: %d KB", durationWithoutGrouping, memWithoutGrouping)
	if durationWithoutGrouping > 0 {
		improvement := 100 * (durationWithoutGrouping - durationWithGrouping).Seconds() / durationWithoutGrouping.Seconds()
		t.Logf("  Performance improvement: %.2f%% (%v)", improvement, durationWithoutGrouping-durationWithGrouping)
	}
	if memWithoutGrouping > 0 {
		memSaved := 100 * float64(memWithoutGrouping-memWithGrouping) / float64(memWithoutGrouping)
		t.Logf("  Memory saved: %.2f%% (%d KB)", memSaved, memWithoutGrouping-memWithGrouping)
	}
}

func TestCrictlPauseResume(t *testing.T) {
	crictl, cleanup, err := setup(t, true /* enableGrouping */)
	if err != nil {
		t.Fatalf("failed to setup crictl: %v", err)
	}
	defer cleanup()

	if err := crictl.Import("basic/busybox"); err != nil {
		t.Fatalf("failed to import image: %v", err)
	}

	spec := SimpleSpec("pause-resume", "basic/busybox", []string{"sleep", "1000"}, nil)
	podID, contID, err := crictl.StartPodAndContainer(containerdRuntime, "basic/busybox", Sandbox(testutil.RandomID("pause-resume")), spec)
	if err != nil {
		t.Fatalf("start failed: %v", err)
	}
	defer func() {
		if err := crictl.StopPodAndContainers(podID, []string{contID}); err != nil {
			t.Logf("cleanup stop: %v", err)
		}
	}()

	// Verify initial status is RUNNING.
	status, err := crictl.ContainerStatusCTR(contID)
	if err != nil {
		t.Fatalf("failed to get container status: %v", err)
	}
	if status != "RUNNING" {
		t.Fatalf("unexpected container status: got %q, want RUNNING", status)
	}

	// Pause container.
	if err := crictl.PauseContainer(contID); err != nil {
		t.Fatalf("failed to pause container: %v", err)
	}

	// Verify status is PAUSED.
	status, err = crictl.ContainerStatusCTR(contID)
	if err != nil {
		t.Fatalf("failed to get container status after pause: %v", err)
	}
	if status != "PAUSED" {
		t.Fatalf("unexpected container status after pause: got %q, want PAUSED", status)
	}

	// Resume container.
	if err := crictl.ResumeContainer(contID); err != nil {
		t.Fatalf("failed to resume container: %v", err)
	}

	// Verify status is RUNNING again.
	status, err = crictl.ContainerStatusCTR(contID)
	if err != nil {
		t.Fatalf("failed to get container status after resume: %v", err)
	}
	if status != "RUNNING" {
		t.Fatalf("unexpected container status after resume: got %q, want RUNNING", status)
	}
}

// httpGet GETs the contents of a file served from a pod on port 80.
func httpGet(crictl *criutil.Crictl, podID, filePath string) error {
	// Get the IP of the httpd server.
	ip, err := crictl.PodIP(podID)
	if err != nil {
		return fmt.Errorf("failed to get IP from pod %q: %v", podID, err)
	}

	// GET the page. We may be waiting for the server to start, so retry
	// with a timeout.
	var resp *http.Response
	cb := func() error {
		r, err := http.Get(fmt.Sprintf("http://%s", path.Join(ip, filePath)))
		resp = r
		return err
	}
	if err := testutil.Poll(cb, 20*time.Second); err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return fmt.Errorf("bad status returned: %d", resp.StatusCode)
	}
	return nil
}

func getContainerd() string {
	// Use the local path if it exists, otherwise, use the system one.
	if _, err := os.Stat("/usr/local/bin/containerd"); err == nil {
		return "/usr/local/bin/containerd"
	}
	return "/usr/bin/containerd"
}

// getContainerdConfig returns the containerd config.
// The config could change based on the containerd features enabled
// e.g. enable sandbox API in containerd or not.
var getContainerdConfig = func(major, minor uint64) string {
	return containerdConfig
}

// TestCrictlSandboxPosture checks the security posture of a containerd sandbox.
func TestCrictlSandboxPosture(t *testing.T) {
	if missing := sandboxposture.UnsupportedFeatures(); len(missing) > 0 {
		t.Skipf("This kernel cannot report %s, so a collected posture would not be exhaustive", strings.Join(missing, ", "))
	}
	crictl, cleanup, err := setup(t, false /* enableGrouping */)
	if err != nil {
		t.Fatalf("failed to setup crictl: %v", err)
	}
	defer cleanup()

	podID, contID, err := crictl.StartPodAndContainer(containerdRuntime, "basic/busybox", Sandbox(testutil.RandomID("posture-pod")), SimpleSpec("sleep", "basic/busybox", []string{"sleep", "1000"}, nil))
	if err != nil {
		t.Fatalf("StartPodAndContainer: %v", err)
	}
	defer func() {
		_ = crictl.StopPodAndContainers(podID, []string{contID})
	}()

	shims, err := getShimPIDs(podID)
	if err != nil || len(shims) == 0 {
		t.Fatalf("failed to find shim PIDs for pod %s: %v", podID, err)
	}
	shimPID, err := strconv.Atoi(shims[0])
	if err != nil {
		t.Fatalf("parsing shim PID %q: %v", shims[0], err)
	}

	var sandboxPID int
	if err := testutil.Poll(func() error {
		var err error
		sandboxPID, err = findSandboxUnder(shimPID)
		return err
	}, 10*time.Second); err != nil {
		t.Fatalf("finding sandbox PID under shim %d: %v", shimPID, err)
	}
	t.Logf("Sandbox is PID %d; its parent, the runsc shim, is PID %d", sandboxPID, shimPID)

	ref, err := sandboxposture.ReferenceOf(shimPID, "/proc")
	if err != nil {
		t.Fatalf("Describing reference process %d: %v", shimPID, err)
	}

	conf, err := config.NewFromFlags(flag.CommandLine)
	if err != nil {
		t.Fatalf("Building a configuration from flags: %v", err)
	}

	var extraFDs []string
	if conf.Platform == "kvm" {
		extraFDs = sandboxposture.KVMFDClasses()
	}

	want := sandboxposture.Expected(sandboxposture.ExpectedOpts{
		DirectFS:             true, // containerd config uses file-access = shared
		NetworkMode:          "sandbox",
		EnableRaw:            conf.EnableRaw,
		RequiresCapSysPtrace: sandboxposture.PlatformCapSysPtrace[conf.Platform],
		GoDebug:              sandboxposture.GoDebug(conf.Platform, conf.ProfileEnable),
		Cgroup:               true,
		ExtraFDClasses:       extraFDs,
		CgoEnabled:           config.CgoEnabled,
		ChildOfRef:           true,
		Ref:                  ref,
	})

	got, err := sandboxposture.Collect(sandboxposture.Opts{
		PID:      sandboxPID,
		RefPID:   shimPID,
		ProcRoot: "/proc",
	})
	if err != nil {
		t.Fatalf("Collecting posture of sandbox %d: %v", sandboxPID, err)
	}

	if d := sandboxposture.Diff(want, got); d != "" {
		t.Errorf("Sandbox %d posture diff: %s", sandboxPID, d)
	}
	if !got.Threads.Uniform {
		t.Errorf("Sandbox %d threads divergent:\n  %s", sandboxPID, strings.Join(got.Threads.Divergences, "\n  "))
	}
}

// TestCrictlCgroups checks that containerd properly applies cgroup limits and hierarchy to sandboxes and containers.
func TestCrictlCgroups(t *testing.T) {
	crictl, cleanup, err := setup(t, true /* enableGrouping */)
	if err != nil {
		t.Fatalf("failed to setup crictl: %v", err)
	}
	defer cleanup()

	const memLimit = int64(64 * 1024 * 1024)
	spec := SimpleSpec("cgroup-test", "basic/busybox", []string{"sleep", "1000"}, map[string]any{
		"linux": map[string]any{
			"resources": map[string]any{
				"memory_limit_in_bytes": memLimit,
				"cpu_quota":             int64(50000),
				"cpu_period":            int64(100000),
			},
		},
	})

	podID, contID, err := crictl.StartPodAndContainer(containerdRuntime, "basic/busybox", Sandbox(testutil.RandomID("cgroup-pod")), spec)
	if err != nil {
		t.Fatalf("start failed: %v", err)
	}
	defer func() {
		_ = crictl.StopPodAndContainers(podID, []string{contID})
	}()

	// Verify memory limit through crictl inspect.
	inspectedMem, err := criInspectMemoryLimitBytes(crictl, contID)
	if err != nil {
		t.Fatalf("inspect memory limit: %v", err)
	}
	if inspectedMem != memLimit {
		t.Errorf("got memory limit %d, want %d", inspectedMem, memLimit)
	}

	shims, err := getShimPIDs(podID)
	if err != nil || len(shims) == 0 {
		t.Fatalf("failed to find shim PIDs for pod %s: %v", podID, err)
	}
	shimPID, err := strconv.Atoi(shims[0])
	if err != nil {
		t.Fatalf("parsing shim PID: %v", err)
	}
	var sandboxPID int
	if err := testutil.Poll(func() error {
		var err error
		sandboxPID, err = findSandboxUnder(shimPID)
		return err
	}, 10*time.Second); err != nil {
		t.Fatalf("finding sandbox PID under shim %d: %v", shimPID, err)
	}

	// Verify the sandbox PID is associated with a cgroup.
	cgroupPath := filepath.Join("/proc", strconv.Itoa(sandboxPID), "cgroup")
	cgroupData, err := os.ReadFile(cgroupPath)
	if err != nil {
		t.Fatalf("reading %s: %v", cgroupPath, err)
	}
	if len(strings.TrimSpace(string(cgroupData))) == 0 {
		t.Errorf("cgroup file %s is empty", cgroupPath)
	}
	t.Logf("Sandbox %d cgroups:\n%s", sandboxPID, string(cgroupData))
}

// findSandboxUnder returns the PID of the sandbox process descended from root.
func findSandboxUnder(root int) (int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0, err
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		cmdline, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil {
			continue
		}
		if argv0, _, _ := strings.Cut(string(cmdline), "\x00"); argv0 != "runsc-sandbox" {
			continue
		}
		if descendsFrom(pid, root) {
			return pid, nil
		}
	}
	return 0, fmt.Errorf("no sandbox found under %d", root)
}

// descendsFrom reports whether pid is root or a descendant of root.
func descendsFrom(pid, root int) bool {
	const maxDepth = 32
	for i := 0; pid > 1 && i < maxDepth; i++ {
		if pid == root {
			return true
		}
		parent, err := getParentPID(pid)
		if err != nil {
			return false
		}
		pid = parent
	}
	return false
}

// getParentPID returns the parent PID of the given process.
func getParentPID(pid int) (int, error) {
	stat, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, err
	}
	closeParen := strings.LastIndex(string(stat), ")")
	if closeParen < 0 {
		return 0, fmt.Errorf("malformed stat for %d: %q", pid, string(stat))
	}
	fields := strings.Fields(string(stat[closeParen+1:]))
	if len(fields) < 2 {
		return 0, fmt.Errorf("too few fields in stat for %d: %q", pid, string(stat))
	}
	return strconv.Atoi(fields[1])
}
