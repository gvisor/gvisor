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

package boot

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/ib"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/devutil"
	"gvisor.dev/gvisor/pkg/fd"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/devices/tpuproxy/vfio"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/state"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/runsc/boot/filter"
	"gvisor.dev/gvisor/runsc/cmd/sandboxsetup"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

const displayCaps = nvconf.CapGraphics | nvconf.CapDisplay

// containerIDForTest returns the container ID registered under name.
func containerIDForTest(l *Loader, name string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.containerIDs[name]
}

// setContainerIDForTest registers a container ID under name.
func setContainerIDForTest(l *Loader, name, cid string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.containerIDs[name] = cid
}

// addNvproxyTestDevGofer adds a root-container dev gofer whose dri directory
// contains nodeNames and returns a context that uses its client.
func addNvproxyTestDevGofer(t *testing.T, l *Loader, nodeNames ...string) context.Context {
	t.Helper()
	return addNvproxyTestDevGoferForContainer(t, l, l.root.containerName, nodeNames...)
}

// addNvproxyTestDevGoferForContainer adds a dev gofer for containerName whose
// canonical render nodes pass validation and returns a context that uses its
// client.
func addNvproxyTestDevGoferForContainer(t *testing.T, l *Loader, containerName string, nodeNames ...string) context.Context {
	t.Helper()
	previousValidator := validateNvproxyRenderNodeFD
	validateNvproxyRenderNodeFD = func(hostFD int32, major, minor uint32) bool {
		return true
	}
	t.Cleanup(func() {
		validateNvproxyRenderNodeFD = previousValidator
	})
	devRoot := t.TempDir()
	driRoot := filepath.Join(devRoot, "dri")
	driCreated := false
	for _, name := range nodeNames {
		if name == "" {
			continue
		}
		if !driCreated {
			if err := os.Mkdir(driRoot, 0755); err != nil {
				t.Fatalf("failed to create dev gofer dri directory: %v", err)
			}
			driCreated = true
		}
		if err := os.WriteFile(filepath.Join(driRoot, name), nil, 0644); err != nil {
			t.Fatalf("failed to create dev gofer node %q: %v", name, err)
		}
	}
	devGoferFD, devGoferCleanup, err := startVerifiedRenderDevGofer(devRoot, l.root.conf)
	if err != nil {
		t.Fatalf("failed to start verified render dev gofer: %v", err)
	}
	t.Cleanup(devGoferCleanup)
	if err := l.k.AddDevGofer(containerName, containerName, devGoferFD); err != nil {
		t.Fatalf("failed to add dev gofer: %v", err)
	}
	devClient := l.k.GetDevGoferClient(containerName)
	if devClient == nil || !devClient.HasVerifiedRenderRoot() {
		t.Fatal("verified render fixture did not advertise private backing")
	}
	return context.WithValue(l.k.SupervisorContext(), devutil.CtxDevGoferClient, devClient)
}

// newNvproxyVFS returns a VFS with nvproxy registered and a tmpfs mount
// namespace for device file creation. It attaches no dev gofer for nil
// nodeNames. Otherwise its dev gofer exposes nodeNames in dri.
func newNvproxyVFS(t *testing.T, caps nvconf.DriverCaps, nodeNames ...string) (context.Context, *auth.Credentials, *Loader, *vfs.VirtualFilesystem, vfs.VirtualDentry, *nvproxy.DeviceInfo) {
	t.Helper()
	l, loaderCleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("failed to create loader: %v", err)
	}
	t.Cleanup(l.Destroy)
	t.Cleanup(loaderCleanup)
	ctx := l.k.SupervisorContext()
	if nodeNames != nil {
		ctx = addNvproxyTestDevGofer(t, l, nodeNames...)
	}
	creds := auth.NewRootCredentials(l.root.procArgs.Credentials.UserNamespace)
	vfsObj := l.k.VFS()
	devInfo := registerNvproxy(t, vfsObj, caps)
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace failed: %v", err)
	}
	t.Cleanup(func() { mntns.DecRef(ctx) })
	root := mntns.Root(ctx)
	t.Cleanup(func() { root.DecRef(ctx) })
	return vfs.WithMountNamespace(ctx, mntns), creds, l, vfsObj, root, devInfo
}

func registerNvproxy(t *testing.T, vfsObj *vfs.VirtualFilesystem, caps nvconf.DriverCaps) *nvproxy.DeviceInfo {
	t.Helper()
	nvproxy.Init()
	devInfo, err := nvproxy.Register(vfsObj, &nvproxy.Options{
		DriverVersion: nvconf.NewDriverVersion(570, 195, 3),
		DriverCaps:    caps,
		HostSettings:  &nvconf.HostSettings{},
	})
	if err != nil {
		t.Fatalf("nvproxy.Register failed: %v", err)
	}
	return devInfo
}

// TestCreateDeviceFilesRegistersRenderNodeAtAnyPath checks a standalone
// render-node-only container. The device number selects the render node at any
// guest path, including paths that otherwise select VFIO or TPU devices.
func TestCreateDeviceFilesRegistersRenderNodeAtAnyPath(t *testing.T) {
	for _, c := range []struct {
		name string
		path string
	}{
		{name: "host path", path: "/dev/dri/renderD128"},
		{name: "other path", path: "/dev/gpu/render"},
		{name: "accel prefix", path: "/dev/accelerator/render"},
		{name: "TPUv4 path", path: "/dev/accel0"},
		{name: "vfio prefix", path: "/dev/vfio/render"},
		{name: "TPUv5 path", path: "/dev/vfio/12"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, creds, l, vfsObj, root, devInfo := newNvproxyVFS(t, displayCaps, "renderD128")
			spec := &specs.Spec{
				Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=display"}},
				Linux: &specs.Linux{Devices: []specs.LinuxDevice{
					{Path: c.path, Type: "c", Major: linux.DRM_MAJOR, Minor: 128},
				}},
			}
			conf := testConfig()
			conf.NVProxy = true
			conf.NVProxyAllowedDriverCapabilities = "graphics,display"
			info := &containerInfo{conf: conf, spec: spec, nvproxyDevInfo: devInfo}
			if err := createDeviceFiles(ctx, creds, info, l, root); err != nil {
				t.Fatalf("createDeviceFiles(%q) failed: %v", c.path, err)
			}
			if vfsObj.GetRegisteredDevice(vfs.CharDevice, linux.DRM_MAJOR, 128) == nil {
				t.Errorf("createDeviceFiles(%q) registered no device for 226:128", c.path)
			}
			if vfsObj.IsDeviceRegistered(vfs.CharDevice, linux.MISC_MAJOR, vfio.VFIO_MINOR) {
				t.Errorf("createDeviceFiles(%q) registered the VFIO control device", c.path)
			}
			stat, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(c.path)}, &vfs.StatOptions{Mask: linux.STATX_TYPE})
			if err != nil {
				t.Fatalf("failed to stat %q: %v", c.path, err)
			}
			if stat.Mode&linux.S_IFMT != linux.S_IFCHR || stat.RdevMajor != linux.DRM_MAJOR || stat.RdevMinor != 128 {
				t.Errorf("%q is type %#o number %d:%d, want a character device numbered 226:128", c.path, stat.Mode&linux.S_IFMT, stat.RdevMajor, stat.RdevMinor)
			}
		})
	}
}

// TestCreateDeviceFilesRegistersOnlyVerifiedRenderNodes checks that only
// render nodes exposed by the dev gofer are registered.
func TestCreateDeviceFilesRegistersOnlyVerifiedRenderNodes(t *testing.T) {
	for _, c := range []struct {
		name            string
		minor           int64
		nodeName        string
		registeredMinor uint32
		wantRegistered  bool
	}{
		{name: "primary node", minor: 0, nodeName: "card0", registeredMinor: 0},
		{name: "extended primary node", minor: 200, nodeName: "card200", registeredMinor: 200},
		{name: "extended render node", minor: 200, nodeName: "renderD200", registeredMinor: 200, wantRegistered: true},
		{name: "minor beyond the DRM character device limit", minor: 1 << 20, nodeName: "card300", registeredMinor: 1 << 20},
		{name: "minor that wraps to a render node's", minor: 1<<32 + 128, nodeName: "renderD128", registeredMinor: 128},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, creds, l, vfsObj, root, devInfo := newNvproxyVFS(t, displayCaps, c.nodeName)
			spec := &specs.Spec{
				Process: &specs.Process{Env: []string{"NVIDIA_DRIVER_CAPABILITIES=display"}},
				Linux: &specs.Linux{Devices: []specs.LinuxDevice{
					{Path: "/dev/dri/node", Type: "c", Major: linux.DRM_MAJOR, Minor: c.minor},
				}},
			}
			conf := testConfig()
			conf.NVProxy = true
			conf.NVProxyAllowedDriverCapabilities = "graphics,display"
			info := &containerInfo{conf: conf, spec: spec, nvproxyDevInfo: devInfo}
			if err := createDeviceFiles(ctx, creds, info, l, root); err != nil {
				t.Fatalf("createDeviceFiles(226:%d) failed: %v", c.minor, err)
			}
			d := vfsObj.GetRegisteredDevice(vfs.CharDevice, linux.DRM_MAJOR, c.registeredMinor)
			if gotRegistered := d != nil; gotRegistered != c.wantRegistered {
				t.Errorf("createDeviceFiles(226:%d) registered %T for 226:%d, want registered %t", c.minor, d, c.registeredMinor, c.wantRegistered)
			}
		})
	}
}

// TestCreateDeviceFilesWithoutDevGofer checks that configurations for which
// the dev gofer exposes no devices still create their device files without
// registering nvproxy render devices.
func TestCreateDeviceFilesWithoutDevGofer(t *testing.T) {
	for _, c := range []struct {
		name  string
		path  string
		minor int64
	}{
		{name: "primary node", path: "/dev/dri/card0", minor: 0},
		{name: "extended primary node", path: "/dev/dri/card200", minor: 200},
		{name: "render node for another driver", path: "/dev/dri/renderD128", minor: 128},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, creds, l, vfsObj, root, devInfo := newNvproxyVFS(t, displayCaps)
			spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: c.path, Type: "c", Major: linux.DRM_MAJOR, Minor: c.minor},
			}}}
			conf := testConfig()
			conf.NVProxy = true
			conf.NVProxyAllowedDriverCapabilities = "graphics,display"
			info := &containerInfo{conf: conf, spec: spec, nvproxyDevInfo: devInfo}
			if err := createDeviceFiles(ctx, creds, info, l, root); err != nil {
				t.Fatalf("createDeviceFiles(%q) without a dev gofer failed: %v", c.path, err)
			}
			if d := vfsObj.GetRegisteredDevice(vfs.CharDevice, linux.DRM_MAJOR, uint32(c.minor)); d != nil {
				t.Errorf("createDeviceFiles(%q) without a dev gofer registered %T, want none", c.path, d)
			}
		})
	}
}

// TestCheckpointRejectsStandaloneRenderNode checks the checkpoint entry point
// for a container with no NVIDIA frontend devices, an RPC-only dev gofer and
// only an extended-minor render node.
func TestCheckpointRejectsStandaloneRenderNode(t *testing.T) {
	conf := testConfig()
	conf.DirectFS = false
	conf.NVProxyAllowedDriverCapabilities = "graphics,display"
	spec := testSpec()
	spec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=display"}
	spec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/gpu/render", Type: "c", Major: linux.DRM_MAJOR, Minor: 200},
	}}
	l, loaderCleanup, err := createLoader(conf, spec)
	if err != nil {
		t.Fatalf("failed to create loader: %v", err)
	}
	t.Cleanup(l.Destroy)
	t.Cleanup(loaderCleanup)
	addNvproxyTestDevGofer(t, l, "renderD200")
	l.root.conf.NVProxy = true
	registerNvproxy(t, l.k.VFS(), displayCaps)
	if err := nvproxy.RegisterDRMRenderNode(l.k.VFS(), linux.DRM_MAJOR, 200, l.k.GetDevGoferClient(l.root.containerName)); err != nil {
		t.Fatalf("RegisterDRMRenderNode() failed: %v", err)
	}
	if err := l.setNvproxyDeviceRemapMetadata(&state.SaveOpts{}); err == nil {
		t.Errorf("setNvproxyDeviceRemapMetadata() succeeded for a standalone render-node container, want an explicit error")
	}
}

// TestCheckpointAllowsExtendedPrimaryNode checks that a primary node whose
// minor overlaps the extended render-node range does not block checkpointing
// without a dev gofer or when an RPC-only dev gofer has no dri directory.
func TestCheckpointAllowsExtendedPrimaryNode(t *testing.T) {
	for _, c := range []struct {
		name      string
		nodeNames []string
	}{
		{name: "no dev gofer", nodeNames: nil},
		{name: "no dri directory", nodeNames: []string{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			conf := testConfig()
			conf.DirectFS = false
			conf.NVProxyAllowedDriverCapabilities = "graphics,display"
			spec := testSpec()
			spec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=display"}
			spec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: "/dev/dri/card200", Type: "c", Major: linux.DRM_MAJOR, Minor: 200},
			}}
			l, loaderCleanup, err := createLoader(conf, spec)
			if err != nil {
				t.Fatalf("failed to create loader: %v", err)
			}
			t.Cleanup(l.Destroy)
			t.Cleanup(loaderCleanup)
			if c.nodeNames != nil {
				addNvproxyTestDevGofer(t, l, c.nodeNames...)
			}
			l.root.conf.NVProxy = true
			displayRequested, err := nvproxyDisplayRequested(spec, l.root.conf)
			if err != nil || !displayRequested {
				t.Errorf("extended primary fixture display request = %t, %v, want true", displayRequested, err)
			}
			if err := l.setNvproxyDeviceRemapMetadata(&state.SaveOpts{}); err != nil {
				t.Errorf("setNvproxyDeviceRemapMetadata() failed for an extended primary-node container: %v", err)
			}
		})
	}
}

func TestRejectNvproxyRenderNodeSpecs(t *testing.T) {
	renderSpec := testSpec()
	renderSpec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=display"}
	renderSpec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/gpu/render", Type: "c", Major: linux.DRM_MAJOR, Minor: 128},
	}}
	extendedRenderSpec := testSpec()
	extendedRenderSpec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=display"}
	extendedRenderSpec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/dri/renderD200", Type: "c", Major: linux.DRM_MAJOR, Minor: 200},
	}}
	computeRenderSpec := testSpec()
	computeRenderSpec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=graphics"}
	computeRenderSpec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/nvidiactl", Type: "c", Major: nvgpu.NV_MAJOR_DEVICE_NUMBER, Minor: nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE},
		{Path: "/dev/gpu/render", Type: "c", Major: linux.DRM_MAJOR, Minor: 128},
	}}
	defaultRenderSpec := testSpec()
	defaultRenderSpec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/nvidiactl", Type: "c", Major: nvgpu.NV_MAJOR_DEVICE_NUMBER, Minor: nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE},
		{Path: "/dev/gpu/render", Type: "c", Major: linux.DRM_MAJOR, Minor: 128},
	}}
	rdmaRenderSpec := testSpec()
	rdmaRenderSpec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=display"}
	rdmaRenderSpec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/infiniband/uverbs0", Type: "c", Major: 231, Minor: 0},
		{Path: "/dev/gpu/render", Type: "c", Major: linux.DRM_MAJOR, Minor: 128},
	}}
	primarySpec := testSpec()
	primarySpec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=display"}
	primarySpec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/dri/card0", Type: "c", Major: linux.DRM_MAJOR, Minor: 0},
	}}
	extendedPrimarySpec := testSpec()
	extendedPrimarySpec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=display"}
	extendedPrimarySpec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/dri/card200", Type: "c", Major: linux.DRM_MAJOR, Minor: 200},
	}}
	for _, c := range []struct {
		name      string
		nvproxy   bool
		caps      string
		spec      *specs.Spec
		nodeName  string
		wantErr   bool
		stale     bool
		rdmaProxy bool
	}{
		{name: "render node with display", nvproxy: true, caps: "graphics,display", spec: renderSpec, nodeName: "renderD128", wantErr: true},
		{name: "extended render node with display", nvproxy: true, caps: "graphics,display", spec: extendedRenderSpec, nodeName: "renderD200", wantErr: true},
		{name: "stale registration without exposure", nvproxy: true, caps: "graphics,display", spec: renderSpec, stale: true},
		{name: "compute-only render node with exposure", nvproxy: true, caps: "graphics,display", spec: computeRenderSpec, nodeName: "renderD128"},
		{name: "default capabilities render node with exposure", nvproxy: true, caps: "graphics,display", spec: defaultRenderSpec, nodeName: "renderD128"},
		{name: "RDMA-only render node without nvproxy", caps: "graphics,display", spec: rdmaRenderSpec, nodeName: "renderD128", rdmaProxy: true},
		{name: "primary node with display", nvproxy: true, caps: "graphics,display", spec: primarySpec, nodeName: "card0"},
		{name: "extended primary node with display", nvproxy: true, caps: "graphics,display", spec: extendedPrimarySpec, nodeName: "card200"},
		{name: "nil spec with nvproxy", nvproxy: true, caps: "graphics,display"},
		{name: "nil spec without nvproxy", caps: "graphics,display"},
	} {
		t.Run(c.name, func(t *testing.T) {
			conf := testConfig()
			conf.NVProxyAllowedDriverCapabilities = c.caps
			conf.RDMAProxy = c.rdmaProxy
			l, loaderCleanup, err := createLoader(conf, testSpec())
			if err != nil {
				t.Fatalf("failed to create loader: %v", err)
			}
			t.Cleanup(l.Destroy)
			t.Cleanup(loaderCleanup)
			l.root.conf.NVProxy = c.nvproxy
			if c.nodeName != "" {
				addNvproxyTestDevGofer(t, l, c.nodeName)
			}
			if c.wantErr || c.stale {
				registerNvproxy(t, l.k.VFS(), displayCaps)
				if err := nvproxy.RegisterDRMRenderNode(l.k.VFS(), uint32(c.spec.Linux.Devices[0].Major), uint32(c.spec.Linux.Devices[0].Minor), l.k.GetDevGoferClient(l.root.containerName)); err != nil {
					t.Fatalf("RegisterDRMRenderNode() failed: %v", err)
				}
			}
			err = rejectNvproxyRenderNodeSpecs(l.k, l.GetContainerConfigs(), map[string]*specs.Spec{l.root.containerName: c.spec})
			if gotErr := err != nil; gotErr != c.wantErr {
				t.Errorf("rejectNvproxyRenderNodeSpecs() = %v, want error %t", err, c.wantErr)
			}
		})
	}
}

// TestRestoreRejectsRenderNodeWithFreshKernel checks that restore rejection
// uses verified dev-gofer nodes before device registration is restored.
func TestRestoreRejectsRenderNodeWithFreshKernel(t *testing.T) {
	conf := testConfig()
	conf.NVProxy = false
	conf.NVProxyAllowedDriverCapabilities = "graphics,display"
	spec := testSpec()
	spec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=display"}
	spec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/nvidiactl", Type: "c", Major: nvgpu.NV_MAJOR_DEVICE_NUMBER, Minor: nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE},
		{Path: "/dev/dri/renderD128", Type: "c", Major: linux.DRM_MAJOR, Minor: 128},
	}}
	l, loaderCleanup, err := createLoader(conf, testSpec())
	if err != nil {
		t.Fatalf("failed to create loader: %v", err)
	}
	t.Cleanup(l.Destroy)
	t.Cleanup(loaderCleanup)
	ctx := addNvproxyTestDevGofer(t, l, "renderD128")
	previousValidator := validateNvproxyRenderNodeFD
	validatorCalls := 0
	validateNvproxyRenderNodeFD = func(hostFD int32, major, minor uint32) bool {
		validatorCalls++
		return true
	}
	t.Cleanup(func() {
		validateNvproxyRenderNodeFD = previousValidator
	})
	if nvproxy.IsDRMRenderNodeRegistered(l.k.VFS(), linux.DRM_MAJOR, 128) {
		t.Fatal("fresh kernel unexpectedly has a registered render node")
	}
	err = rejectRestoredNvproxyRenderNodeSpecs(ctx, l.k, l.GetContainerConfigs(), map[string]*specs.Spec{l.root.containerName: spec}, map[string]*specs.Spec{l.root.containerName: spec})
	if err == nil {
		t.Fatal("restore rejection succeeded with a fresh VFS registry, want an explicit error")
	}
	if validatorCalls != 1 {
		t.Errorf("restore validation calls = %d, want 1, rejection error = %v", validatorCalls, err)
	}
}

// TestCheckpointRejectsRenderNodeWithContainerConfigMismatch checks that a
// child render device is rejected without relying on the root configuration,
// reusable container names or any open GPU descriptors.
func TestCheckpointRejectsRenderNodeWithContainerConfigMismatch(t *testing.T) {
	rootConf := testConfig()
	rootConf.NVProxy = false
	rootConf.NVProxyAllowedDriverCapabilities = "graphics,display"
	rootSpec := testSpec()
	l, loaderCleanup, err := createLoader(rootConf, rootSpec)
	if err != nil {
		t.Fatalf("failed to create loader: %v", err)
	}
	t.Cleanup(l.Destroy)
	t.Cleanup(loaderCleanup)
	ctx := addNvproxyTestDevGoferForContainer(t, l, "child", "renderD128")
	childClient := l.k.GetDevGoferClientByCID("child")
	if childClient == nil {
		t.Fatal("child dev-gofer client not found")
	}
	devInfo := registerNvproxy(t, l.k.VFS(), displayCaps)
	childConf := testConfig()
	childConf.NVProxy = true
	childConf.NVProxyAllowedDriverCapabilities = "graphics,display"
	childSpec := testSpec()
	childSpec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=display"}
	childSpec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/gpu/render", Type: "c", Major: linux.DRM_MAJOR, Minor: 128},
	}}
	creds := auth.NewRootCredentials(l.root.procArgs.Credentials.UserNamespace)
	mntns, err := l.k.VFS().NewMountNamespace(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace failed: %v", err)
	}
	t.Cleanup(func() { mntns.DecRef(ctx) })
	root := mntns.Root(ctx)
	t.Cleanup(func() { root.DecRef(ctx) })
	info := &containerInfo{containerName: "child", conf: childConf, spec: childSpec, nvproxyDevInfo: devInfo}
	if err := createDeviceFiles(ctx, creds, info, l, root); err != nil {
		t.Fatalf("createDeviceFiles() failed: %v", err)
	}
	l.mu.Lock()
	l.registerContainerNameLocked(childSpec, "child", "child", childConf)
	l.mu.Unlock()
	l.k.RegisterContainerName("child", "child")
	if err := l.setNvproxyDeviceRemapMetadata(&state.SaveOpts{}); err == nil {
		t.Error("setNvproxyDeviceRemapMetadata() succeeded for a child render device with a root/child configuration mismatch, want an explicit error")
	}

	replacementSpec := testSpec()
	replacementSpec.Linux = &specs.Linux{}
	l.mu.Lock()
	l.registerContainerNameLocked(replacementSpec, "child-cid-b", "child", testConfig())
	l.mu.Unlock()
	l.k.RegisterContainerName("child-cid-b", "child")
	if got := l.k.GetDevGoferClientByCID("child"); got != childClient {
		t.Fatalf("first child client = %p after name reuse, want retained client %p", got, childClient)
	}
	if !nvproxy.IsDRMRenderNodeClientAuthorized(l.k.VFS(), linux.DRM_MAJOR, 128, childClient) {
		t.Fatal("first child client lost render-node authorization after name reuse")
	}
	if nvproxy.AnyFrontendDevicesOpen(l.k.VFS()) || nvproxy.AnyDRMRenderDevicesOpen(l.k.VFS()) {
		t.Fatal("name-reuse probe unexpectedly has open GPU descriptors")
	}
	if err := l.setNvproxyDeviceRemapMetadata(&state.SaveOpts{}); err == nil {
		t.Error("setNvproxyDeviceRemapMetadata() succeeded with a retained render-authorized client after container name reuse, want an explicit error")
	}
}

// TestRestoreRejectionUsesRestoredContainerConfig checks that restored
// subcontainers use their own config for checkpointed specs.
func TestRestoreRejectionUsesRestoredContainerConfig(t *testing.T) {
	rootConf := testConfig()
	rootConf.NVProxy = false
	rootConf.NVProxyAllowedDriverCapabilities = "graphics,display"
	l, loaderCleanup, err := createLoader(rootConf, testSpec())
	if err != nil {
		t.Fatalf("failed to create loader: %v", err)
	}
	t.Cleanup(l.Destroy)
	t.Cleanup(loaderCleanup)
	childConf := testConfig()
	childConf.NVProxy = true
	childConf.NVProxyAllowedDriverCapabilities = "graphics,display"
	childSpec := testSpec()
	childSpec.Annotations = map[string]string{specutils.ContainerdContainerNameAnnotation: "restored-child"}
	childSpec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=display"}
	childSpec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{{
		Path: "/dev/gpu/render", Type: "c", Major: linux.DRM_MAJOR, Minor: 128,
	}}}
	r := &restorer{checkpointedSpecs: map[string]*specs.Spec{"restored-child": childSpec}}
	containerName := r.registerContainer(l, childSpec, "restored-cid", childConf)
	l.k.RegisterContainerName("restored-cid", containerName)
	if got := l.GetContainerConfigs()[containerName]; got != childConf {
		t.Fatalf("restored container config = %p, want %p", got, childConf)
	}
	ctx := addNvproxyTestDevGoferForContainer(t, l, containerName, "renderD128")
	previousValidator := validateNvproxyRenderNodeFD
	validatorCalls := 0
	validateNvproxyRenderNodeFD = func(hostFD int32, major, minor uint32) bool {
		validatorCalls++
		return true
	}
	t.Cleanup(func() {
		validateNvproxyRenderNodeFD = previousValidator
	})
	err = rejectRestoredNvproxyRenderNodeSpecs(ctx, l.k, l.GetContainerConfigs(), l.GetContainerSpecs(), r.checkpointedSpecs)
	if err == nil {
		t.Error("restore rejection succeeded with a restored child config mismatch, want an explicit error")
	}
	if validatorCalls != 1 {
		t.Errorf("restored-child validation calls = %d, want 1, rejection error = %v", validatorCalls, err)
	}
}

// TestRestoreSubcontainerPreservesDisplayAndDirectFSDecisions checks that a
// permitted display child reaches restore metadata collection with its
// registered config and ordinary DirectFS selection intact.
func TestRestoreSubcontainerPreservesDisplayAndDirectFSDecisions(t *testing.T) {
	rootConf := testConfig()
	rootConf.DisableSeccomp = false
	rootConf.NVProxyAllowedDriverCapabilities = "graphics,display"
	l, loaderCleanup, err := createLoader(rootConf, testSpec())
	if err != nil {
		t.Fatalf("failed to create loader: %v", err)
	}
	t.Cleanup(l.Destroy)
	t.Cleanup(loaderCleanup)
	l.root.conf.NVProxy = true
	childConf := testConfig()
	childConf.DirectFS = true
	childConf.NVProxy = true
	childConf.NVProxyAllowedDriverCapabilities = "graphics,display"
	childSpec := testSpec()
	childSpec.Annotations = map[string]string{specutils.ContainerdContainerNameAnnotation: "restored-child"}
	childSpec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=display"}
	childSpec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/nvidiactl", Type: "c", Major: nvgpu.NV_MAJOR_DEVICE_NUMBER, Minor: nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE},
		{Path: "/dev/gpu/render", Type: "c", Major: linux.DRM_MAJOR, Minor: 128},
	}}
	r := &restorer{totalContainers: 2}
	started, err := r.restoreSubcontainer(childSpec, childConf, l, "restored-cid", nil, nil, nil, nil, true, nil)
	if err != nil {
		t.Fatalf("restoreSubcontainer() failed for a permitted display child: %v", err)
	}
	if started {
		t.Fatal("restoreSubcontainer() started the kernel before the second container")
	}
	if len(r.containers) != 1 {
		t.Fatalf("restored container count = %d, want 1", len(r.containers))
	}
	info := r.containers[0]
	if !info.devGoferOrdinaryDirectFS {
		t.Error("restored container lost ordinary DirectFS selection")
	}
	if got := containerIDForTest(l, "restored-child"); got != "restored-cid" {
		t.Errorf("restored container ID = %q, want restored-cid", got)
	}
	if got := l.GetContainerSpecs()["restored-child"]; got != childSpec {
		t.Errorf("restored container spec = %p, want %p", got, childSpec)
	}
	if got := l.GetContainerConfigs()["restored-child"]; got != childConf {
		t.Errorf("restored container config = %p, want %p", got, childConf)
	}
	t.Logf("RESTORE DISPLAY directfs=%t container=%s", info.devGoferOrdinaryDirectFS, info.containerName)
}

// TestRestoredDisplayAdmissionRejectsVerifiedBacking executes the restore
// validation sequence with mixed backing and independently discovered specs.
func TestRestoredDisplayAdmissionRejectsVerifiedBacking(t *testing.T) {
	for _, c := range []struct {
		name              string
		currentMinor      int64
		checkpointedMinor int64
	}{
		{name: "identical minor", currentMinor: 128, checkpointedMinor: 128},
		{name: "changed minor", currentMinor: 200, checkpointedMinor: 128},
		{name: "current-only discovery", currentMinor: 200},
		{name: "checkpoint-only discovery", checkpointedMinor: 128},
	} {
		t.Run(c.name, func(t *testing.T) {
			rootConf := testConfig()
			rootConf.DisableSeccomp = false
			rootConf.NVProxyAllowedDriverCapabilities = "utility,compute"
			l, loaderCleanup, err := createLoader(rootConf, testSpec())
			if err != nil {
				t.Fatalf("failed to create loader: %v", err)
			}
			t.Cleanup(l.Destroy)
			t.Cleanup(loaderCleanup)
			l.root.conf.NVProxy = true
			l.mu.Lock()
			l.hostFS = filter.HostFSReadWrite
			l.mu.Unlock()
			childConf := testConfig()
			childConf.DirectFS = true
			childConf.NVProxy = true
			childConf.NVProxyAllowedDriverCapabilities = "graphics,display"
			childSpec := testSpec()
			childSpec.Annotations = map[string]string{specutils.ContainerdContainerNameAnnotation: "child"}
			childSpec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=display"}
			childSpec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{{
				Path: "/dev/nvidiactl", Type: "c", Major: nvgpu.NV_MAJOR_DEVICE_NUMBER, Minor: nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE,
			}}}
			if c.currentMinor != 0 {
				childSpec.Linux.Devices = append(childSpec.Linux.Devices, specs.LinuxDevice{
					Path: "/dev/gpu/render", Type: "c", Major: linux.DRM_MAJOR, Minor: c.currentMinor,
				})
			}
			checkpointedSpec := testSpec()
			checkpointedSpec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=all"}
			checkpointedSpec.Linux = &specs.Linux{}
			if c.checkpointedMinor != 0 {
				checkpointedSpec.Linux.Devices = []specs.LinuxDevice{{
					Path: "/dev/gpu/render", Type: "c", Major: linux.DRM_MAJOR, Minor: c.checkpointedMinor,
				}}
			}
			ordinaryDirectFS, err := sandboxsetup.DevGoferNeedsOrdinaryDirectFS(childSpec, childConf)
			if err != nil {
				t.Fatalf("DevGoferNeedsOrdinaryDirectFS() failed: %v", err)
			}
			if !ordinaryDirectFS {
				t.Fatal("DevGoferNeedsOrdinaryDirectFS() = false for mixed backing, want true")
			}
			devRoot := t.TempDir()
			if err := os.Mkdir(filepath.Join(devRoot, "dri"), 0755); err != nil {
				t.Fatalf("Mkdir(dri) failed: %v", err)
			}
			verifiedMinor := c.currentMinor
			if verifiedMinor == 0 {
				verifiedMinor = c.checkpointedMinor
			}
			if err := os.WriteFile(filepath.Join(devRoot, "dri", fmt.Sprintf("renderD%d", verifiedMinor)), nil, 0644); err != nil {
				t.Fatalf("WriteFile(renderD%d) failed: %v", verifiedMinor, err)
			}
			devGoferFD, devCleanup, err := startVerifiedRenderDevGofer(devRoot, childConf)
			if err != nil {
				t.Fatalf("startVerifiedRenderDevGofer() failed: %v", err)
			}
			t.Cleanup(devCleanup)
			previousValidator := validateNvproxyRenderNodeFD
			validatorCalls := 0
			validateNvproxyRenderNodeFD = func(hostFD int32, major, minor uint32) bool {
				validatorCalls++
				return major == linux.DRM_MAJOR && (minor == 128 || minor == 200)
			}
			t.Cleanup(func() {
				validateNvproxyRenderNodeFD = previousValidator
			})
			r := &restorer{
				totalContainers:   2,
				checkpointedSpecs: map[string]*specs.Spec{"child": checkpointedSpec},
			}
			const cid = "child-cid"
			if _, err := r.restoreSubcontainer(childSpec, childConf, l, cid, nil, nil, nil, fd.New(devGoferFD), ordinaryDirectFS, nil); err != nil {
				t.Fatalf("restoreSubcontainer() failed before client registration: %v", err)
			}
			l.k.RegisterContainerName(cid, "child")
			if client := l.k.GetDevGoferClientByCID(cid); client != nil {
				t.Fatal("restoreSubcontainer() unexpectedly registered a client")
			}
			l.mu.Lock()
			mntr := l.newContainerMounter(r.containers[0])
			_, err = mntr.prepareMounts(childConf)
			l.mu.Unlock()
			if err != nil {
				t.Fatalf("prepareMounts() failed: %v", err)
			}
			devClient := l.k.GetDevGoferClientByCID(cid)
			verifiedRenderRoot := devClient != nil && devClient.HasVerifiedRenderRoot()
			if !verifiedRenderRoot {
				t.Fatal("prepareMounts() did not register verified render backing")
			}
			if got := l.k.GetDevGoferClient("child"); got != devClient {
				t.Fatalf("name client = %p, want exact CID client %p", got, devClient)
			}

			ctx := l.k.SupervisorContext()
			stage := "admission"
			err = l.checkRestoredNvproxyDisplayAccess(l.GetContainerSpecs(), r.checkpointedSpecs, l.GetContainerConfigs())
			if err == nil {
				stage = "current-spec-validation"
				err = rejectRestoredNvproxyRenderNodeSpecs(ctx, l.k, l.GetContainerConfigs(), l.GetContainerSpecs(), l.GetContainerSpecs())
			}
			if err == nil {
				stage = "checkpointed-spec-validation"
				err = rejectRestoredNvproxyRenderNodeSpecs(ctx, l.k, l.GetContainerConfigs(), l.GetContainerSpecs(), r.checkpointedSpecs)
			}
			t.Logf("RESTORE ADMISSION ORDER case=%q currentMinor=%d checkpointedMinor=%d ordinaryDirectFS=%t verifiedRoot=%t stage=%s validatorCalls=%d error=%v", c.name, c.currentMinor, c.checkpointedMinor, ordinaryDirectFS, verifiedRenderRoot, stage, validatorCalls, err)
			if err == nil || !strings.Contains(err.Error(), "sandbox seccomp filters do not allow NVIDIA display") {
				t.Errorf("three-call restore sequence error = %v at %s, want display-access error", err, stage)
			}
			if validatorCalls != 0 {
				t.Errorf("validation calls = %d, want 0", validatorCalls)
			}

			unregisterDRMRenderNodeClient(l.k.VFS(), devClient)
			l.k.RemoveDevGofer(cid)
			l.mu.Lock()
			l.unregisterContainerLocked(cid)
			l.mu.Unlock()
			cidRemoved := l.k.GetDevGoferClientByCID(cid) == nil
			nameRemoved := l.k.GetDevGoferClient("child") == nil
			metadataRemoved := containerIDForTest(l, "child") == "" && l.GetContainerSpecs()["child"] == nil && l.GetContainerConfigs()["child"] == nil
			t.Logf("RESTORE ADMISSION CLEANUP case=%q cidRemoved=%t nameRemoved=%t metadataRemoved=%t", c.name, cidRemoved, nameRemoved, metadataRemoved)
			if !cidRemoved || !nameRemoved || !metadataRemoved {
				t.Errorf("restore cleanup cidRemoved=%t nameRemoved=%t metadataRemoved=%t, want all true", cidRemoved, nameRemoved, metadataRemoved)
			}
		})
	}
}

// TestRestoredDisplayAdmissionRequiresCurrentSpecAndConfig checks precheck
// inputs independently of client backing.
func TestRestoredDisplayAdmissionRequiresCurrentSpecAndConfig(t *testing.T) {
	for _, c := range []struct {
		name           string
		missingCurrent bool
		missingConfig  bool
		wantError      string
	}{
		{name: "missing current spec", missingCurrent: true, wantError: "current spec not found"},
		{name: "missing config", missingConfig: true, wantError: "container config not found"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rootConf := testConfig()
			rootConf.DisableSeccomp = false
			rootConf.NVProxyAllowedDriverCapabilities = "utility,compute"
			l, loaderCleanup, err := createLoader(rootConf, testSpec())
			if err != nil {
				t.Fatalf("failed to create loader: %v", err)
			}
			t.Cleanup(l.Destroy)
			t.Cleanup(loaderCleanup)
			l.root.conf.NVProxy = true
			spec := testSpec()
			spec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=display"}
			spec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{{
				Path: "/dev/gpu/render", Type: "c", Major: linux.DRM_MAJOR, Minor: 128,
			}}}
			currentSpecs := map[string]*specs.Spec{"child": spec}
			if c.missingCurrent {
				currentSpecs = nil
			}
			containerConfigs := map[string]*config.Config{"child": testConfig()}
			if c.missingConfig {
				containerConfigs = nil
			}
			err = l.checkRestoredNvproxyDisplayAccess(currentSpecs, map[string]*specs.Spec{"child": spec}, containerConfigs)
			if err == nil || !strings.Contains(err.Error(), c.wantError) {
				t.Errorf("checkRestoredNvproxyDisplayAccess() = %v, want error containing %q", err, c.wantError)
			}
		})
	}
}

// TestRestorePrecheckUsesCheckpointedDevices checks saved device numbers
// against current display permission and the root-installed seccomp filter.
func TestRestorePrecheckUsesCheckpointedDevices(t *testing.T) {
	for _, c := range []struct {
		name               string
		rootAllowed        string
		currentRequested   string
		savedRequested     string
		wantPrecheckErr    bool
		wantValidationErr  bool
		wantValidatorCalls int
	}{
		{name: "current display with saved render device", rootAllowed: "utility,compute", currentRequested: "display", savedRequested: "all", wantPrecheckErr: true},
		{name: "root display permits intended rejection", rootAllowed: "graphics,display", currentRequested: "display", savedRequested: "all", wantValidationErr: true, wantValidatorCalls: 1},
		{name: "saved all with current compute utility", rootAllowed: "utility,compute", currentRequested: "compute,utility", savedRequested: "all"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rootConf := testConfig()
			rootConf.DisableSeccomp = false
			rootConf.NVProxyAllowedDriverCapabilities = c.rootAllowed
			l, loaderCleanup, err := createLoader(rootConf, testSpec())
			if err != nil {
				t.Fatalf("failed to create loader: %v", err)
			}
			l.root.conf.NVProxy = true
			t.Cleanup(l.Destroy)
			t.Cleanup(loaderCleanup)
			childConf := testConfig()
			childConf.NVProxy = true
			childConf.NVProxyAllowedDriverCapabilities = "compute,utility,graphics,display"
			currentSpec := testSpec()
			currentSpec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=" + c.currentRequested}
			currentSpec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{{
				Path: "/dev/gpu", Type: "c", Major: linux.DRM_MAJOR, Minor: 128,
			}}}
			savedSpec := testSpec()
			savedSpec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=" + c.savedRequested}
			savedSpec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{{
				Path: "/dev/gpu", Type: "c", Major: linux.DRM_MAJOR, Minor: 128,
			}}}
			currentSpecs := map[string]*specs.Spec{"child": currentSpec}
			checkpointedSpecs := map[string]*specs.Spec{"child": savedSpec}
			containerConfigs := map[string]*config.Config{"child": childConf}
			setContainerIDForTest(l, "child", "child")
			ctx := addNvproxyTestDevGoferForContainer(t, l, "child", "renderD128")
			previousValidator := validateNvproxyRenderNodeFD
			validatorCalls := 0
			validateNvproxyRenderNodeFD = func(hostFD int32, major, minor uint32) bool {
				validatorCalls++
				return true
			}
			t.Cleanup(func() {
				validateNvproxyRenderNodeFD = previousValidator
			})
			err = l.checkRestoredNvproxyDisplayAccess(currentSpecs, checkpointedSpecs, containerConfigs)
			if gotErr := err != nil; gotErr != c.wantPrecheckErr {
				t.Errorf("checkpointed precheck = %v, want error %t", err, c.wantPrecheckErr)
			}
			if err == nil {
				err = rejectRestoredNvproxyRenderNodeSpecs(ctx, l.k, containerConfigs, currentSpecs, checkpointedSpecs)
				if gotErr := err != nil; gotErr != c.wantValidationErr {
					t.Errorf("checkpointed validation = %v, want error %t", err, c.wantValidationErr)
				}
			}
			if validatorCalls != c.wantValidatorCalls {
				t.Errorf("validation calls = %d, want %d, error = %v", validatorCalls, c.wantValidatorCalls, err)
			}
		})
	}
}

// TestRestoreUsesCurrentRequestedCapabilities checks that saved requests
// cannot widen current display behavior during checkpointed-spec validation.
func TestRestoreUsesCurrentRequestedCapabilities(t *testing.T) {
	for _, c := range []struct {
		name             string
		rootAllowed      string
		currentRequested string
		missingCurrent   bool
		wantCurrentErr   bool
		wantErr          bool
		wantCalls        int
	}{
		{name: "saved all with current compute utility", rootAllowed: "utility,compute", currentRequested: "compute,utility"},
		{name: "current display with saved render exposure", rootAllowed: "graphics,display", currentRequested: "display", wantCurrentErr: true, wantErr: true, wantCalls: 1},
		{name: "saved render exposure without current spec", rootAllowed: "graphics,display", currentRequested: "display", missingCurrent: true, wantErr: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			rootConf := testConfig()
			rootConf.DisableSeccomp = false
			rootConf.NVProxyAllowedDriverCapabilities = c.rootAllowed
			l, loaderCleanup, err := createLoader(rootConf, testSpec())
			if err != nil {
				t.Fatalf("failed to create loader: %v", err)
			}
			l.root.conf.NVProxy = true
			t.Cleanup(l.Destroy)
			t.Cleanup(loaderCleanup)
			childConf := testConfig()
			childConf.NVProxy = true
			childConf.NVProxyAllowedDriverCapabilities = "compute,utility,graphics,display"
			currentSpec := testSpec()
			currentSpec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=" + c.currentRequested}
			currentSpec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{{
				Path: "/dev/gpu", Type: "c", Major: linux.DRM_MAJOR, Minor: 128,
			}}}
			savedSpec := testSpec()
			savedSpec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=all"}
			savedSpec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{{
				Path: "/dev/gpu", Type: "c", Major: linux.DRM_MAJOR, Minor: 128,
			}}}
			currentSpecs := map[string]*specs.Spec{"child": currentSpec}
			if c.missingCurrent {
				currentSpecs = nil
			}
			checkpointedSpecs := map[string]*specs.Spec{"child": savedSpec}
			containerConfigs := map[string]*config.Config{"child": childConf}
			setContainerIDForTest(l, "child", "child")
			ctx := addNvproxyTestDevGoferForContainer(t, l, "child", "renderD128")
			previousValidator := validateNvproxyRenderNodeFD
			validatorCalls := 0
			validateNvproxyRenderNodeFD = func(hostFD int32, major, minor uint32) bool {
				validatorCalls++
				return true
			}
			t.Cleanup(func() {
				validateNvproxyRenderNodeFD = previousValidator
			})
			err = rejectRestoredNvproxyRenderNodeSpecs(ctx, l.k, containerConfigs, currentSpecs, currentSpecs)
			if gotErr := err != nil; gotErr != c.wantCurrentErr {
				t.Errorf("current-spec validation = %v, want error %t", err, c.wantCurrentErr)
			}
			validatorCalls = 0
			err = rejectRestoredNvproxyRenderNodeSpecs(ctx, l.k, containerConfigs, currentSpecs, checkpointedSpecs)
			if gotErr := err != nil; gotErr != c.wantErr {
				t.Errorf("checkpointed-spec validation = %v, want error %t", err, c.wantErr)
			}
			if validatorCalls != c.wantCalls {
				t.Errorf("checkpointed-spec validation calls = %d, want %d, error = %v", validatorCalls, c.wantCalls, err)
			}
		})
	}
}

// TestSubcontainerNvproxyDisplayAccess checks child display-render requests
// against the root's installed seccomp capabilities.
func TestSubcontainerNvproxyDisplayAccess(t *testing.T) {
	for _, c := range []struct {
		name           string
		rootNVProxy    bool
		rootAllowed    string
		disableSeccomp bool
		childRequested string
		withRender     bool
		wantErr        bool
		wantValidators int
	}{
		{name: "incompatible display child", rootNVProxy: true, rootAllowed: "utility,compute", childRequested: "display", withRender: true, wantErr: true},
		{name: "display child without root nvproxy", rootAllowed: "graphics,display", childRequested: "display", withRender: true, wantErr: true},
		{name: "seccomp disabled", rootAllowed: "utility,compute", disableSeccomp: true, childRequested: "display", withRender: true},
		{name: "valid display child with compute root request", rootNVProxy: true, rootAllowed: "graphics,display", childRequested: "display", withRender: true},
		{name: "compute-only child", rootNVProxy: true, rootAllowed: "utility,compute", childRequested: "graphics", withRender: true},
		{name: "display child without render device", rootNVProxy: true, rootAllowed: "utility,compute", childRequested: "display"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rootConf := testConfig()
			rootConf.DisableSeccomp = c.disableSeccomp
			rootConf.NVProxyAllowedDriverCapabilities = c.rootAllowed
			rootSpec := testSpec()
			rootSpec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=utility,compute"}
			l, loaderCleanup, err := createLoader(rootConf, rootSpec)
			if err != nil {
				t.Fatalf("failed to create loader: %v", err)
			}
			l.root.conf.NVProxy = c.rootNVProxy
			t.Cleanup(l.Destroy)
			t.Cleanup(loaderCleanup)
			childConf := testConfig()
			childConf.NVProxy = true
			childConf.NVProxyAllowedDriverCapabilities = "graphics,display"
			childSpec := testSpec()
			childSpec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=" + c.childRequested}
			childSpec.Linux = &specs.Linux{}
			var devClient *devutil.GoferClient
			if c.withRender {
				childSpec.Linux.Devices = []specs.LinuxDevice{{
					Path: "/dev/gpu", Type: "c", Major: linux.DRM_MAJOR, Minor: 128,
				}}
				addNvproxyTestDevGoferForContainer(t, l, "child", "renderD128")
				devClient = l.k.GetDevGoferClientByCID("child")
			}
			previousValidator := validateNvproxyRenderNodeFD
			validatorCalls := 0
			validateNvproxyRenderNodeFD = func(hostFD int32, major, minor uint32) bool {
				validatorCalls++
				return true
			}
			t.Cleanup(func() {
				validateNvproxyRenderNodeFD = previousValidator
			})
			err = l.checkSubcontainerNvproxyDisplayAccess(childSpec, childConf, "child", devClient)
			if gotErr := err != nil; gotErr != c.wantErr {
				t.Errorf("checkSubcontainerNvproxyDisplayAccess() = %v, want error %t", err, c.wantErr)
			}
			if validatorCalls != c.wantValidators {
				t.Errorf("validation calls = %d, want %d", validatorCalls, c.wantValidators)
			}
		})
	}
}

// TestDisplayAdmissionAllowsOrdinaryRenderBacking checks that numeric DRM
// classification alone does not reject display admission without verified
// NVIDIA render backing.
func TestDisplayAdmissionAllowsOrdinaryRenderBacking(t *testing.T) {
	for _, c := range []struct {
		name  string
		path  string
		minor int64
	}{
		{name: "extended primary node", path: "/dev/dri/card200", minor: 200},
		{name: "non-NVIDIA render node", path: "/dev/dri/renderD128", minor: 128},
	} {
		t.Run(c.name, func(t *testing.T) {
			rootConf := testConfig()
			rootConf.DisableSeccomp = false
			rootConf.NVProxyAllowedDriverCapabilities = "utility,compute"
			l, loaderCleanup, err := createLoader(rootConf, testSpec())
			if err != nil {
				t.Fatalf("failed to create loader: %v", err)
			}
			t.Cleanup(l.Destroy)
			t.Cleanup(loaderCleanup)
			l.root.conf.NVProxy = true
			childConf := testConfig()
			childConf.NVProxy = true
			childConf.NVProxyAllowedDriverCapabilities = "graphics,display"
			childSpec := testSpec()
			childSpec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=display"}
			childSpec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{{
				Path: c.path, Type: "c", Major: linux.DRM_MAJOR, Minor: c.minor,
			}}}
			devRoot := t.TempDir()
			if err := os.Mkdir(filepath.Join(devRoot, "dri"), 0755); err != nil {
				t.Fatalf("Mkdir(dri) failed: %v", err)
			}
			if err := os.WriteFile(filepath.Join(devRoot, "dri", "renderD128"), nil, 0644); err != nil {
				t.Fatalf("WriteFile(renderD128) failed: %v", err)
			}
			devGoferFD := startRenderIdentityDevGofer(t, devRoot, childConf)
			if err := l.k.AddDevGofer("child", "child", devGoferFD); err != nil {
				t.Fatalf("AddDevGofer() failed: %v", err)
			}
			setContainerIDForTest(l, "child", "child")
			previousValidator := validateNvproxyRenderNodeFD
			validatorCalls := 0
			validateNvproxyRenderNodeFD = func(hostFD int32, major, minor uint32) bool {
				validatorCalls++
				return true
			}
			t.Cleanup(func() {
				validateNvproxyRenderNodeFD = previousValidator
			})
			startErr := l.checkSubcontainerNvproxyDisplayAccess(childSpec, childConf, "child", l.k.GetDevGoferClientByCID("child"))
			restoreErr := l.checkRestoredNvproxyDisplayAccess(
				map[string]*specs.Spec{"child": childSpec},
				map[string]*specs.Spec{"child": childSpec},
				map[string]*config.Config{"child": childConf},
			)
			minors, discoveryErr := nvproxyRenderNodeMinorsFromGofer(l.k.SupervisorContext(), l.k.GetDevGoferClientByCID("child"))
			t.Logf("ORDINARY DISPLAY ADMISSION start=%v restore=%v minors=%v discoveryErr=%v validatorCalls=%d", startErr, restoreErr, minors, discoveryErr, validatorCalls)
			if startErr != nil || restoreErr != nil {
				t.Fatalf("display admission start=%v restore=%v, want success", startErr, restoreErr)
			}
			if discoveryErr != nil || len(minors) != 0 {
				t.Errorf("ordinary render discovery = %v, %v, want no minors", minors, discoveryErr)
			}
			if validatorCalls != 0 {
				t.Errorf("validation calls = %d, want 0", validatorCalls)
			}
		})
	}
}

// TestRenderNodeRejectionRequiresContainerConfig checks that a missing config
// cannot silently skip render-node rejection.
func TestRenderNodeRejectionRequiresContainerConfig(t *testing.T) {
	l, loaderCleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("failed to create loader: %v", err)
	}
	t.Cleanup(l.Destroy)
	t.Cleanup(loaderCleanup)
	spec := testSpec()
	spec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=display"}
	spec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{{
		Path: "/dev/gpu/render", Type: "c", Major: linux.DRM_MAJOR, Minor: 128,
	}}}
	if err := rejectNvproxyRenderNodeSpecs(l.k, nil, map[string]*specs.Spec{l.root.containerName: spec}); err == nil {
		t.Error("rejectNvproxyRenderNodeSpecs() succeeded without a container config, want an explicit error")
	}
}

// TestStartSubcontainerRejectsVerifiedDisplayBeforeDiscovery checks mixed
// proxy and hook containers with ordinary donation and verified render backing.
func TestStartSubcontainerRejectsVerifiedDisplayBeforeDiscovery(t *testing.T) {
	for _, c := range []struct {
		name   string
		mutate func(*specs.Spec, *config.Config)
	}{
		{name: "NVIDIA proxy", mutate: func(spec *specs.Spec, conf *config.Config) {
			spec.Linux.Devices = append(spec.Linux.Devices, specs.LinuxDevice{
				Path: "/dev/nvidiactl", Type: "c", Major: nvgpu.NV_MAJOR_DEVICE_NUMBER, Minor: nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE,
			})
		}},
		{name: "RDMA proxy", mutate: func(spec *specs.Spec, conf *config.Config) {
			conf.RDMAProxy = true
			spec.Linux.Devices = append(spec.Linux.Devices, specs.LinuxDevice{
				Path: "/dev/infiniband/uverbs0", Type: "c", Major: ib.IB_UVERBS_MAJOR, Minor: 0,
			})
		}},
		{name: "NVIDIA hook", mutate: func(spec *specs.Spec, conf *config.Config) {
			conf.NVProxyDocker = true
			spec.Process.Env = append(spec.Process.Env, "NVIDIA_VISIBLE_DEVICES=all")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			rootConf := testConfig()
			rootConf.DisableSeccomp = false
			rootConf.NVProxyAllowedDriverCapabilities = "compute,utility"
			l, loaderCleanup, err := createLoader(rootConf, testSpec())
			if err != nil {
				t.Fatalf("failed to create loader: %v", err)
			}
			l.root.conf.NVProxy = true
			l.mu.Lock()
			l.hostFS = filter.HostFSReadWrite
			l.mu.Unlock()
			t.Cleanup(l.Destroy)
			t.Cleanup(loaderCleanup)
			l.root.nvproxyDevInfo = registerNvproxy(t, l.k.VFS(), displayCaps)
			cid := "fresh-display-child"
			if err := l.createSubcontainer(cid, nil); err != nil {
				t.Fatalf("createSubcontainer() failed: %v", err)
			}
			spec := testSpec()
			spec.Process.Args = []string{"/nonexistent-executable"}
			spec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=display"}
			spec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{{
				Path: "/dev/gpu/render", Type: "c", Major: linux.DRM_MAJOR, Minor: 128,
			}}}
			conf := testConfig()
			conf.NVProxy = true
			conf.NVProxyAllowedDriverCapabilities = "graphics,display"
			c.mutate(spec, conf)
			ordinaryDirectFS, err := sandboxsetup.DevGoferNeedsOrdinaryDirectFS(spec, conf)
			if err != nil {
				t.Fatalf("DevGoferNeedsOrdinaryDirectFS() failed: %v", err)
			}
			if !ordinaryDirectFS {
				t.Fatal("DevGoferNeedsOrdinaryDirectFS() = false for mixed backing, want true")
			}
			devRoot := t.TempDir()
			if err := os.Mkdir(filepath.Join(devRoot, "dri"), 0755); err != nil {
				t.Fatalf("Mkdir(dri) failed: %v", err)
			}
			if err := os.WriteFile(filepath.Join(devRoot, "dri", "renderD128"), nil, 0644); err != nil {
				t.Fatalf("WriteFile(renderD128) failed: %v", err)
			}
			devGoferFD, devCleanup, err := startVerifiedRenderDevGofer(devRoot, conf)
			if err != nil {
				t.Fatalf("startVerifiedRenderDevGofer() failed: %v", err)
			}
			rootGoferFD, rootCleanup, err := startGofer(spec.Root.Path, conf)
			if err != nil {
				devCleanup()
				t.Fatalf("startGofer(root) failed: %v", err)
			}
			previousValidator := validateNvproxyRenderNodeFD
			validatorCalls := 0
			validateNvproxyRenderNodeFD = func(hostFD int32, major, minor uint32) bool {
				validatorCalls++
				return true
			}
			t.Cleanup(func() {
				validateNvproxyRenderNodeFD = previousValidator
			})
			previousUnregister := unregisterDRMRenderNodeClient
			var failedClient *devutil.GoferClient
			verifiedRenderRoot := false
			unregisterDRMRenderNodeClient = func(vfsObj *vfs.VirtualFilesystem, devClient *devutil.GoferClient) {
				failedClient = devClient
				verifiedRenderRoot = devClient != nil && devClient.HasVerifiedRenderRoot()
				previousUnregister(vfsObj, devClient)
			}
			t.Cleanup(func() {
				unregisterDRMRenderNodeClient = previousUnregister
			})
			stdioFDs := make([]*fd.FD, 3)
			for i := range stdioFDs {
				fdNum, err := unix.Open("/dev/null", unix.O_RDWR|unix.O_CLOEXEC, 0)
				if err != nil {
					t.Fatalf("opening /dev/null failed: %v", err)
				}
				stdioFDs[i] = fd.New(fdNum)
			}
			err = l.startSubcontainer(spec, conf, cid, stdioFDs, []*fd.FD{fd.New(rootGoferFD)}, nil, fd.New(devGoferFD), ordinaryDirectFS, []specutils.GoferMountConf{{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}}, nil)
			rootCleanup()
			devCleanup()
			unregisterDRMRenderNodeClient = previousUnregister
			containerName := l.k.ContainerName(cid)
			t.Logf("MIXED FRESH DISPLAY ADMISSION variant=%q ordinaryDirectFS=%t verifiedRoot=%t error=%v validatorCalls=%d", c.name, ordinaryDirectFS, verifiedRenderRoot, err, validatorCalls)
			if err == nil || !strings.Contains(err.Error(), "sandbox seccomp filters do not allow NVIDIA display") {
				t.Errorf("startSubcontainer() error = %v, want display-access error", err)
			}
			if validatorCalls != 0 {
				t.Errorf("validation calls = %d, want 0 before process creation", validatorCalls)
			}
			if failedClient == nil || !verifiedRenderRoot {
				t.Errorf("failed client = %p verifiedRoot=%t, want the registered verified client", failedClient, verifiedRenderRoot)
			}
			if client := l.k.GetDevGoferClientByCID(cid); client != nil {
				t.Errorf("fresh child client remains registered after rejection")
			}
			if containerName == "" {
				t.Fatal("rejected fresh child has no registered container name")
			}
			if err := l.destroySubcontainer(cid); err != nil {
				t.Fatalf("destroySubcontainer() failed: %v", err)
			}
			if got := containerIDForTest(l, containerName); got != "" {
				t.Errorf("rejected fresh child retained container ID %q", got)
			}
			if got := l.GetContainerSpecs()[containerName]; got != nil {
				t.Errorf("rejected fresh child retained spec %p", got)
			}
			if got := l.GetContainerConfigs()[containerName]; got != nil {
				t.Errorf("rejected fresh child retained config %p", got)
			}
		})
	}
}

// TestFailedSubcontainerStartRevokesClient checks that failed starts and
// normal destruction leave no authorization for the failed client instance.
func TestFailedSubcontainerStartRevokesClient(t *testing.T) {
	rootConf := testConfig()
	rootConf.NVProxyAllowedDriverCapabilities = "graphics,display"
	l, loaderCleanup, err := createLoader(rootConf, testSpec())
	if err != nil {
		t.Fatalf("failed to create loader: %v", err)
	}
	l.mu.Lock()
	l.hostFS = filter.HostFSReadWrite
	l.mu.Unlock()
	t.Cleanup(l.Destroy)
	t.Cleanup(loaderCleanup)
	registerNvproxy(t, l.k.VFS(), displayCaps)
	otherFD, stopOther, err := startGofer(t.TempDir(), rootConf)
	if err != nil {
		t.Fatalf("startGofer(other) failed: %v", err)
	}
	t.Cleanup(stopOther)
	if err := l.k.AddDevGofer("other", "other", otherFD); err != nil {
		t.Fatalf("AddDevGofer(other) failed: %v", err)
	}
	otherClient := l.k.GetDevGoferClient("other")
	if err := nvproxy.RegisterDRMRenderNode(l.k.VFS(), linux.DRM_MAJOR, 128, otherClient); err != nil {
		t.Fatalf("RegisterDRMRenderNode(other) failed: %v", err)
	}
	previousValidator := validateNvproxyRenderNodeFD
	discoveryCalls := 0
	validateNvproxyRenderNodeFD = func(hostFD int32, major, minor uint32) bool {
		discoveryCalls++
		return true
	}
	t.Cleanup(func() {
		validateNvproxyRenderNodeFD = previousValidator
	})
	previousUnregister := unregisterDRMRenderNodeClient
	t.Cleanup(func() {
		unregisterDRMRenderNodeClient = previousUnregister
	})
	for i := 0; i < 2; i++ {
		cid := fmt.Sprintf("failed-start-%d", i)
		if err := l.createSubcontainer(cid, nil); err != nil {
			t.Fatalf("createSubcontainer(%q) failed: %v", cid, err)
		}
		spec := testSpec()
		spec.Process.Args = []string{"/nonexistent-executable"}
		spec.Process.Env = []string{"NVIDIA_DRIVER_CAPABILITIES=display"}
		spec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{{
			Path: "/dev/gpu", Type: "c", Major: linux.DRM_MAJOR, Minor: 128,
		}}}
		conf := testConfig()
		conf.NVProxy = true
		conf.NVProxyAllowedDriverCapabilities = "graphics,display"
		devRoot := t.TempDir()
		if err := os.Mkdir(filepath.Join(devRoot, "dri"), 0755); err != nil {
			t.Fatalf("Mkdir(dri) failed: %v", err)
		}
		if err := os.WriteFile(filepath.Join(devRoot, "dri", "renderD128"), nil, 0644); err != nil {
			t.Fatalf("WriteFile(renderD128) failed: %v", err)
		}
		devGoferFD, devCleanup, err := startVerifiedRenderDevGofer(devRoot, conf)
		if err != nil {
			t.Fatalf("startVerifiedRenderDevGofer() failed: %v", err)
		}
		rootGoferFD, rootCleanup, err := startGofer(spec.Root.Path, conf)
		if err != nil {
			devCleanup()
			t.Fatalf("startGofer(root) failed: %v", err)
		}
		var failedClient *devutil.GoferClient
		unregisterDRMRenderNodeClient = func(vfsObj *vfs.VirtualFilesystem, devClient *devutil.GoferClient) {
			if failedClient == nil {
				failedClient = devClient
			}
			previousUnregister(vfsObj, devClient)
		}
		stdioFDs := make([]*fd.FD, 3)
		stdioFDInts := make([]int, 3)
		for i := range stdioFDs {
			fdNum, err := unix.Open("/dev/null", unix.O_RDWR|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatalf("opening /dev/null failed: %v", err)
			}
			stdioFDInts[i] = fdNum
			stdioFDs[i] = fd.New(fdNum)
		}
		discoveryCalls = 0
		err = l.startSubcontainer(spec, conf, cid, stdioFDs, []*fd.FD{fd.New(rootGoferFD)}, nil, fd.New(devGoferFD), false, []specutils.GoferMountConf{{Lower: specutils.Lisafs, Upper: specutils.NoOverlay}}, nil)
		for _, fdNum := range stdioFDInts {
			_ = unix.Close(fdNum)
		}
		rootCleanup()
		devCleanup()
		unregisterDRMRenderNodeClient = previousUnregister
		t.Logf("startSubcontainer() error = %v", err)
		if discoveryCalls != 1 {
			t.Errorf("discovery calls = %d, want 1 before executable resolution fails", discoveryCalls)
		}
		if err == nil {
			t.Fatal("startSubcontainer() succeeded with a nonexistent executable, want failure")
		}
		if failedClient == nil {
			t.Fatal("startSubcontainer() cleanup did not identify the failed client")
		}
		if client := l.k.GetDevGoferClientByCID(cid); client != nil {
			t.Errorf("failed client remains registered in the kernel: %p", client)
		}
		if nvproxy.IsDRMRenderNodeClientAuthorized(l.k.VFS(), linux.DRM_MAJOR, 128, failedClient) {
			t.Error("failed client remains authorized after start failure")
		}
		if !nvproxy.IsDRMRenderNodeClientAuthorized(l.k.VFS(), linux.DRM_MAJOR, 128, otherClient) {
			t.Error("other authorized client lost authorization after start failure")
		}
		if err := l.destroySubcontainer(cid); err != nil {
			t.Fatalf("destroySubcontainer(%q) failed: %v", cid, err)
		}
		if nvproxy.IsDRMRenderNodeClientAuthorized(l.k.VFS(), linux.DRM_MAJOR, 128, failedClient) {
			t.Error("failed client remains authorized after normal destroy")
		}
		if !nvproxy.IsDRMRenderNodeClientAuthorized(l.k.VFS(), linux.DRM_MAJOR, 128, otherClient) {
			t.Error("other authorized client lost authorization after normal destroy")
		}
	}
}

// TestTPUDeviceRemapIDsSkipDRMDevices checks that DRM character devices at
// VFIO paths do not participate in TPU remap discovery.
func TestTPUDeviceRemapIDsSkipDRMDevices(t *testing.T) {
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/accel/accel0", Type: "c", Major: 10, Minor: 0},
		{Path: "/dev/vfio/4294967295", Type: "c", Major: linux.DRM_MAJOR, Minor: 128},
	}}}
	ids, err := getTPUDeviceRemapIDs(context.Background(), nil, map[string]*specs.Spec{"mixed": spec})
	if err != nil {
		t.Fatalf("getTPUDeviceRemapIDs() failed with a DRM-only VFIO path: %v", err)
	}
	if len(ids) != 0 {
		t.Fatalf("getTPUDeviceRemapIDs() returned %v, want no devices", ids)
	}
}
