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
	"os"
	"strings"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/runsc/config"
)

func TestGoferToHostRPCMountNSThread(t *testing.T) {
	// The mount namespace of this process stands in for the gofer's, which joining
	// needs privileges for.
	rpc := &goferToHostRPC{goferPID: os.Getpid(), spec: &specs.Spec{}, conf: &config.Config{}}
	dir := t.TempDir()
	var want unix.Stat_t
	if err := unix.Stat(dir, &want); err != nil {
		t.Fatalf("stat(%q) failed: %v", dir, err)
	}

	var thread chan mountNSRequest
	for i := 0; i < 2; i++ {
		var res OpenMountResult
		err := rpc.OpenMount(&OpenMountArgs{Mount: &specs.Mount{Source: dir}}, &res)
		if err != nil && strings.Contains(err.Error(), "not permitted") {
			t.Skipf("can't join a mount namespace here: %v", err)
		}
		if err != nil {
			t.Fatalf("OpenMount() failed: %v", err)
		}
		if len(res.Files) != 1 {
			t.Fatalf("OpenMount() returned %d files, want 1", len(res.Files))
		}
		var got unix.Stat_t
		if err := unix.Fstat(int(res.Files[0].Fd()), &got); err != nil {
			t.Fatalf("fstat failed: %v", err)
		}
		res.Files[0].Close()
		if got.Dev != want.Dev || got.Ino != want.Ino {
			t.Errorf("OpenMount() opened %d:%d, want %d:%d", got.Dev, got.Ino, want.Dev, want.Ino)
		}
		// Every request is served by the thread that the first one started.
		if i == 0 {
			thread = rpc.mountNSRequests
		} else if rpc.mountNSRequests != thread {
			t.Errorf("the second request started another thread")
		}
	}
}

func TestGoferToHostRPCMountNSThreadSetupFailure(t *testing.T) {
	// There is no gofer with this PID, so the thread can't join its mount
	// namespace. Every request gets that error, and not only the first one.
	rpc := &goferToHostRPC{goferPID: -1, spec: &specs.Spec{}, conf: &config.Config{}}
	for i := 0; i < 3; i++ {
		var res OpenMountResult
		err := rpc.OpenMount(&OpenMountArgs{Mount: &specs.Mount{Source: t.TempDir()}}, &res)
		if err == nil || !strings.Contains(err.Error(), "mount namespace thread") {
			t.Errorf("OpenMount() #%d = %v, want an error from the mount namespace thread", i, err)
		}
	}
}

func TestGoferToHostRPCDevicesDirFailure(t *testing.T) {
	// The gofer exposes a device, so the thread makes the directory that
	// devices are created in, and mounts a tmpfs on it. There is no /proc/fs
	// in this process's mount namespace to make it in, so the thread can't
	// be set up, and every request gets that error.
	nvidiactl := specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255}
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{nvidiactl}}}
	conf := &config.Config{NVProxy: true}
	if !shouldCreateDeviceNodes(spec, conf) {
		t.Skip("device nodes are not created in this environment")
	}
	rpc := &goferToHostRPC{goferPID: os.Getpid(), spec: spec, conf: conf}
	var res CreateDeviceResult
	err := rpc.CreateDevice(&DeviceArgs{Device: nvidiactl}, &res)
	if err != nil && strings.Contains(err.Error(), "not permitted") {
		t.Skipf("can't join a mount namespace here: %v", err)
	}
	if err == nil || !strings.Contains(err.Error(), "devices dir") {
		t.Errorf("CreateDevice() = %v, want an error about the devices directory", err)
	}
	var openRes OpenMountResult
	if err := rpc.OpenMount(&OpenMountArgs{Mount: &specs.Mount{Source: t.TempDir()}}, &openRes); err == nil || !strings.Contains(err.Error(), "devices dir") {
		t.Errorf("OpenMount() = %v, want the same error", err)
	}
}

func TestGoferToHostRPCDevicesDirNoChroot(t *testing.T) {
	// Without a chroot, the gofer doesn't make /proc/fs/dev, so there is nothing
	// to mount even though it exposes a device, and other requests are served.
	nvidiactl := specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255}
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{nvidiactl}}}
	conf := &config.Config{NVProxy: true, TestOnlyAllowRunAsCurrentUserWithoutChroot: true}
	rpc := &goferToHostRPC{goferPID: os.Getpid(), spec: spec, conf: conf}
	var res OpenMountResult
	err := rpc.OpenMount(&OpenMountArgs{Mount: &specs.Mount{Source: t.TempDir()}}, &res)
	if err != nil && strings.Contains(err.Error(), "not permitted") {
		t.Skipf("can't join a mount namespace here: %v", err)
	}
	if err != nil {
		t.Fatalf("OpenMount() failed: %v", err)
	}
	res.Files[0].Close()
}

func TestGoferToHostRPCDevicesWithoutDeviceNodes(t *testing.T) {
	// Without devices to expose, no device nodes are created, so the
	// host's are mounted, and a request to create a device fails without
	// starting the thread that joins the gofer's mount namespace.
	nvidiactl := specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255}
	rpc := &goferToHostRPC{goferPID: os.Getpid(), spec: &specs.Spec{}, conf: &config.Config{}}
	var res CreateDeviceResult
	if err := rpc.CreateDevice(&DeviceArgs{Device: nvidiactl}, &res); err == nil {
		t.Errorf("CreateDevice() = %q, want an error", res.Path)
	}
	if rpc.mountNSRequests != nil {
		t.Errorf("CreateDevice() started the mount namespace thread")
	}
}

func TestGoferToHostRPCCreateDeviceOnlyForSpecDevices(t *testing.T) {
	nvidiactl := specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255}
	spec := &specs.Spec{Linux: &specs.Linux{Devices: []specs.LinuxDevice{nvidiactl}}}
	conf := &config.Config{NVProxy: true}
	if !shouldCreateDeviceNodes(spec, conf) {
		t.Skip("device nodes are not created in this environment")
	}
	// There is no gofer to create devices for, so it is only the check
	// against the spec that fails these, without starting the thread.
	rpc := &goferToHostRPC{goferPID: -1, spec: spec, conf: conf}
	for _, tc := range []struct {
		name string
		dev  specs.LinuxDevice
	}{
		{name: "the numbers of another device", dev: specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "c", Major: 1, Minor: 1}},
		{name: "a device that the spec does not have", dev: specs.LinuxDevice{Path: "/dev/nvidia0", Type: "c", Major: 195, Minor: 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var res CreateDeviceResult
			err := rpc.CreateDevice(&DeviceArgs{Device: tc.dev}, &res)
			if err == nil || !strings.Contains(err.Error(), "not a device to create") {
				t.Errorf("CreateDevice(%+v) = %v, want an error that it is not a device to create", tc.dev, err)
			}
			if rpc.mountNSRequests != nil {
				t.Errorf("CreateDevice() started the mount namespace thread")
			}
		})
	}
}
