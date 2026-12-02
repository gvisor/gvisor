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

package container

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

type renderScopeCgroupRecorder struct {
	cgroup.Cgroup
	calls [][]cgroup.DeviceRule
}

func (r *renderScopeCgroupRecorder) AllowDevices(rules []cgroup.DeviceRule) error {
	r.calls = append(r.calls, slices.Clone(rules))
	return nil
}

func (r *renderScopeCgroupRecorder) NumCPU() (int, error) {
	return 1, nil
}

func (r *renderScopeCgroupRecorder) CPUQuota() (int64, error) {
	return -1, nil
}

func (r *renderScopeCgroupRecorder) CPUPeriod() (int64, error) {
	return 100000, nil
}

func renderScopeMakeCharDevice(t *testing.T, path string, major, minor uint32) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("MkdirAll(%q) failed: %v", filepath.Dir(path), err)
	}
	if err := unix.Mknod(path, unix.S_IFCHR|0600, int(unix.Mkdev(major, minor))); err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skip("creating device nodes requires host root")
		}
		t.Fatalf("Mknod(%q) failed: %v", path, err)
	}
}

func renderScopeMountDirectory(t *testing.T, source, target string) {
	t.Helper()
	if err := unix.Mount(source, target, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind %q over %q: %v", source, target, err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(target, unix.MNT_DETACH); err != nil {
			t.Errorf("unmounting %q failed: %v", target, err)
		}
	})
}

func renderScopePrepareHost(t *testing.T, proxyPath string, renderBacked bool) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("createGoferProcess mount test requires root")
	}
	if err := unix.Mount("", "/", "", unix.MS_SLAVE|unix.MS_REC, ""); err != nil {
		t.Skipf("cannot make the mount namespace private: %v", err)
	}
	hostDev := t.TempDir()
	renderScopeMakeCharDevice(t, filepath.Join(hostDev, "null"), 1, 3)
	renderScopeMakeCharDevice(t, filepath.Join(hostDev, "zero"), 1, 5)
	renderScopeMakeCharDevice(t, filepath.Join(hostDev, strings.TrimPrefix(proxyPath, "/dev/")), 1, 3)
	if renderBacked {
		renderScopeMakeCharDevice(t, filepath.Join(hostDev, "dri/renderD128"), 226, 128)
	}
	renderScopeMountDirectory(t, hostDev, "/dev")
	if !renderBacked {
		return
	}
	sysfs := t.TempDir()
	gpu := filepath.Join(sysfs, "devices", "pci0000:00", "0000:00:1e.0")
	node := filepath.Join(gpu, "drm", "renderD128")
	if err := os.MkdirAll(node, 0755); err != nil {
		t.Fatalf("MkdirAll(%q) failed: %v", node, err)
	}
	if err := os.Symlink("../../../0000:00:1e.0", filepath.Join(node, "device")); err != nil {
		t.Fatalf("Symlink(render device) failed: %v", err)
	}
	if err := os.Symlink("../../../bus/pci/drivers/nvidia", filepath.Join(gpu, "driver")); err != nil {
		t.Fatalf("Symlink(nvidia driver) failed: %v", err)
	}
	devChar := filepath.Join(sysfs, "dev", "char")
	if err := os.MkdirAll(devChar, 0755); err != nil {
		t.Fatalf("MkdirAll(%q) failed: %v", devChar, err)
	}
	if err := os.Symlink("../../devices/pci0000:00/0000:00:1e.0/drm/renderD128", filepath.Join(devChar, "226:128")); err != nil {
		t.Fatalf("Symlink(render device number) failed: %v", err)
	}
	renderScopeMountDirectory(t, sysfs, "/sys")
}

func renderScopeHookSpec(t *testing.T, proxyPath string, renderBacked bool) (*specs.Spec, string) {
	t.Helper()
	root := t.TempDir()
	hookPath := filepath.Join(t.TempDir(), "replace-device.sh")
	hookResult := filepath.Join(t.TempDir(), "hook-result")
	hook := fmt.Sprintf(`#!/bin/sh
exec >"$HOOK_LOG" 2>&1
set -eux
umount "$TEST_ROOT%s"
mount --bind /dev/zero "$TEST_ROOT%s"
stat -c '%%t:%%T' "$TEST_ROOT%s"
`, proxyPath, proxyPath, proxyPath)
	if err := os.WriteFile(hookPath, []byte(hook), 0755); err != nil {
		t.Fatalf("WriteFile(hook) failed: %v", err)
	}
	timeout := 10
	devices := []specs.LinuxDevice{{Path: proxyPath, Type: "c", Major: 1, Minor: 3}}
	if renderBacked {
		devices = append(devices, specs.LinuxDevice{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128})
	}
	return &specs.Spec{
		Root:    &specs.Root{Path: root},
		Process: &specs.Process{Args: []string{"/bin/true"}, Cwd: "/", Env: []string{"NVIDIA_DRIVER_CAPABILITIES=all"}},
		Hooks: &specs.Hooks{CreateContainer: []specs.Hook{{
			Path:    hookPath,
			Args:    []string{hookPath},
			Env:     []string{"TEST_ROOT=" + root, "HOOK_LOG=" + hookResult, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
			Timeout: &timeout,
		}}},
		Linux: &specs.Linux{Devices: devices},
	}, hookResult
}

func renderScopeRunCreateGoferProcess(t *testing.T, proxyPath string, renderBacked bool) {
	t.Helper()
	renderScopePrepareHost(t, proxyPath, renderBacked)
	spec, hookResult := renderScopeHookSpec(t, proxyPath, renderBacked)
	conf := testutil.TestConfig(t)
	conf.Debug = true
	conf.Strace = false
	conf.LogPackets = false
	conf.DirectFS = false
	conf.RootDir = t.TempDir()
	logName := strings.NewReplacer("/", "_").Replace(t.Name())
	conf.LogFilename = filepath.Join(t.TempDir(), logName+".log")
	conf.DebugLog = filepath.Join(t.TempDir(), logName+".%TIMESTAMP%.%COMMAND%.txt")
	conf.GoferNetworkNamespace = config.GoferNetworkNamespaceHost
	conf.NVProxyAllowedDriverCapabilities = "graphics,display"
	switch {
	case strings.HasPrefix(proxyPath, "/dev/nvidia"):
		conf.NVProxy = true
	case strings.HasPrefix(proxyPath, "/dev/vfio"):
		conf.TPUProxy = true
	case strings.HasPrefix(proxyPath, "/dev/infiniband"):
		conf.RDMAProxy = true
	default:
		t.Fatalf("unknown proxy path %q", proxyPath)
	}
	recorder := &renderScopeCgroupRecorder{}
	if err := allowDevices(conf, recorder, spec); err != nil {
		t.Fatalf("allowDevices() failed: %v", err)
	}
	mountHints, err := sentryapi.NewPodMountHints(spec)
	if err != nil {
		t.Fatalf("NewPodMountHints() failed: %v", err)
	}
	specFile, err := specutils.CopySpec(spec)
	if err != nil {
		t.Fatalf("CopySpec() failed: %v", err)
	}
	defer specFile.Close()
	container := &Container{ID: "render-scope-probe", Spec: spec, BundleDir: t.TempDir()}
	var ioFiles, filestores []*os.File
	var devIOFile, mountsFile *os.File
	t.Cleanup(func() {
		for _, file := range slices.Concat(ioFiles, filestores) {
			_ = file.Close()
		}
		if devIOFile != nil {
			_ = devIOFile.Close()
		}
		if mountsFile != nil {
			_ = mountsFile.Close()
		}
		if pid := container.GoferPid.Load(); pid != 0 {
			killErr := specutils.KillProcess(pid, container.GoferPidIdentity)
			var status unix.WaitStatus
			_, waitErr := unix.Wait4(pid, &status, 0, nil)
			t.Logf("gofer cleanup pid=%d kill=%v wait=%v status=%#v", pid, killErr, waitErr, status)
		}
	})
	ioFiles, filestores, devIOFile, mountsFile, err = container.createGoferProcess(conf, specFile, mountHints, false, nil, recorder, nil)
	if err != nil {
		if output, readErr := os.ReadFile(hookResult); readErr == nil {
			t.Logf("hook output:\n%s", output)
		}
		t.Fatalf("createGoferProcess() failed: %v", err)
	}
	var output []byte
	deadline := time.Now().Add(10 * time.Second)
	for {
		output, err = os.ReadFile(hookResult)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("reading hook result failed: %v", err)
		}
		fields := strings.Fields(string(output))
		if len(fields) != 0 && fields[len(fields)-1] == "1:5" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("hook result is %q, want final device 1:5", output)
		}
		time.Sleep(10 * time.Millisecond)
	}
	wantCalls := 1
	if renderBacked {
		wantCalls = 2
	}
	if len(recorder.calls) != wantCalls {
		t.Fatalf("cgroup AllowDevices calls = %d, want %d, rules = %v", len(recorder.calls), wantCalls, recorder.calls)
	}
	canonicalRule := cgroup.DeviceRule{Type: "c", Major: 1, Minor: 3, Access: "rw"}
	zeroRule := cgroup.DeviceRule{Type: "c", Major: 1, Minor: 5, Access: "rw"}
	if !slices.Contains(recorder.calls[0], canonicalRule) || slices.Contains(recorder.calls[0], zeroRule) {
		t.Errorf("initial rules = %v, want canonical 1:3 without replacement 1:5", recorder.calls[0])
	}
	if renderBacked && !slices.Equal(recorder.calls[1], []cgroup.DeviceRule{zeroRule}) {
		t.Errorf("render prepared rules = %v, want exact replacement rule %v", recorder.calls[1], zeroRule)
	}
	var postRules []cgroup.DeviceRule
	if renderBacked {
		postRules = recorder.calls[1]
	}
	t.Logf("RENDER_SCOPE_PROBE proxy=%s render=%t calls=%d final=1:5 initial=%v post=%v", proxyPath, renderBacked, len(recorder.calls), recorder.calls[0], postRules)
}

func TestRenderScopeNoRenderCreateGoferProcess(t *testing.T) {
	for _, proxyPath := range []string{"/dev/nvidiactl", "/dev/vfio/0", "/dev/infiniband/uverbs0"} {
		t.Run(strings.TrimPrefix(proxyPath, "/dev/"), func(t *testing.T) {
			renderScopeRunCreateGoferProcess(t, proxyPath, false)
		})
	}
}

func TestRenderScopeRenderCreateGoferProcess(t *testing.T) {
	renderScopeRunCreateGoferProcess(t, "/dev/nvidiactl", true)
}
