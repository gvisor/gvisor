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
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/devices/tpuproxy/vfio"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/state"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

const displayCaps = nvconf.CapGraphics | nvconf.CapDisplay

// newNvproxyVFS returns a VFS with nvproxy registered and a tmpfs mount
// namespace for device file creation.
func newNvproxyVFS(t *testing.T, caps nvconf.DriverCaps) (context.Context, *auth.Credentials, *vfs.VirtualFilesystem, vfs.VirtualDentry, *nvproxy.DeviceInfo) {
	t.Helper()
	l, loaderCleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("failed to create loader: %v", err)
	}
	t.Cleanup(l.Destroy)
	t.Cleanup(loaderCleanup)
	ctx := l.k.SupervisorContext()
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
	return vfs.WithMountNamespace(ctx, mntns), creds, vfsObj, root, devInfo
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
			ctx, creds, vfsObj, root, devInfo := newNvproxyVFS(t, displayCaps)
			spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: c.path, Type: "c", Major: linux.DRM_MAJOR, Minor: 128},
			}}}
			info := &containerInfo{conf: testConfig(), spec: spec, nvproxyDevInfo: devInfo}
			if err := createDeviceFiles(ctx, creds, info, vfsObj, root); err != nil {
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

// TestCreateDeviceFilesRegistersOnlyRenderNodeNumbers checks that primary
// nodes, out-of-range minors and minors that wrap in uint32 are not registered.
func TestCreateDeviceFilesRegistersOnlyRenderNodeNumbers(t *testing.T) {
	for _, c := range []struct {
		name            string
		minor           int64
		registeredMinor uint32
	}{
		{name: "primary node", minor: 0, registeredMinor: 0},
		{name: "minor beyond the DRM character device", minor: 300, registeredMinor: 300},
		{name: "minor that wraps to a render node's", minor: 1<<32 + 128, registeredMinor: 128},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, creds, vfsObj, root, devInfo := newNvproxyVFS(t, displayCaps)
			spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{
				{Path: "/dev/dri/node", Type: "c", Major: linux.DRM_MAJOR, Minor: c.minor},
			}}}
			info := &containerInfo{conf: testConfig(), spec: spec, nvproxyDevInfo: devInfo}
			if err := createDeviceFiles(ctx, creds, info, vfsObj, root); err != nil {
				t.Fatalf("createDeviceFiles(226:%d) failed: %v", c.minor, err)
			}
			if d := vfsObj.GetRegisteredDevice(vfs.CharDevice, linux.DRM_MAJOR, c.registeredMinor); d != nil {
				t.Errorf("createDeviceFiles(226:%d) registered %T for 226:%d, want none", c.minor, d, c.registeredMinor)
			}
		})
	}
}

// TestCheckpointRejectsStandaloneRenderNode checks the checkpoint entry point
// for a container with no NVIDIA frontend devices and only a render node.
func TestCheckpointRejectsStandaloneRenderNode(t *testing.T) {
	conf := testConfig()
	conf.NVProxyAllowedDriverCapabilities = "graphics,display"
	spec := testSpec()
	spec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/gpu/render", Type: "c", Major: linux.DRM_MAJOR, Minor: 128},
	}}
	l, loaderCleanup, err := createLoader(conf, spec)
	if err != nil {
		t.Fatalf("failed to create loader: %v", err)
	}
	t.Cleanup(l.Destroy)
	t.Cleanup(loaderCleanup)
	l.root.conf.NVProxy = true
	if err := l.setNvproxyDeviceRemapMetadata(&state.SaveOpts{}); err == nil {
		t.Errorf("setNvproxyDeviceRemapMetadata() succeeded for a standalone render-node container, want an explicit error")
	}
}

func TestRejectNvproxyRenderNodeSpecs(t *testing.T) {
	renderSpec := testSpec()
	renderSpec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/gpu/render", Type: "c", Major: linux.DRM_MAJOR, Minor: 128},
	}}
	primarySpec := testSpec()
	primarySpec.Linux = &specs.Linux{Devices: []specs.LinuxDevice{
		{Path: "/dev/dri/card0", Type: "c", Major: linux.DRM_MAJOR, Minor: 0},
	}}
	for _, c := range []struct {
		name    string
		nvproxy bool
		caps    string
		spec    *specs.Spec
		wantErr bool
	}{
		{name: "render node with display", nvproxy: true, caps: "graphics,display", spec: renderSpec, wantErr: true},
		{name: "render node without display", nvproxy: true, caps: "graphics", spec: renderSpec},
		{name: "render node without nvproxy", caps: "graphics,display", spec: renderSpec},
		{name: "primary node with display", nvproxy: true, caps: "graphics,display", spec: primarySpec},
		{name: "nil spec", nvproxy: true, caps: "graphics,display"},
	} {
		t.Run(c.name, func(t *testing.T) {
			conf := testConfig()
			conf.NVProxy = c.nvproxy
			conf.NVProxyAllowedDriverCapabilities = c.caps
			err := rejectNvproxyRenderNodeSpecs(conf, map[string]*specs.Spec{"test": c.spec})
			if gotErr := err != nil; gotErr != c.wantErr {
				t.Errorf("rejectNvproxyRenderNodeSpecs() = %v, want error %t", err, c.wantErr)
			}
		})
	}
}
