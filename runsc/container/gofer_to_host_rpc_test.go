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
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/runsc/cmd/sandboxsetup"
)

func TestGoferToHostRPCMountNSThread(t *testing.T) {
	// The mount namespace of this process stands in for the gofer's, which joining
	// needs privileges for.
	rpc := &goferToHostRPC{goferPID: os.Getpid()}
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
	rpc := &goferToHostRPC{goferPID: -1}
	for i := 0; i < 3; i++ {
		var res OpenMountResult
		err := rpc.OpenMount(&OpenMountArgs{Mount: &specs.Mount{Source: t.TempDir()}}, &res)
		if err == nil || !strings.Contains(err.Error(), "mount namespace thread") {
			t.Errorf("OpenMount() #%d = %v, want an error from the mount namespace thread", i, err)
		}
	}
}

func TestGoferToHostRPCDevicesDirFailure(t *testing.T) {
	// There are devices to create, so the thread makes the directory that
	// they are created in, and mounts a tmpfs on it. There is no /proc/fs in
	// this process's mount namespace to make it in, so the thread can't be
	// set up, and every request gets that error.
	nvidiactl := specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255}
	rpc := &goferToHostRPC{goferPID: os.Getpid(), devices: []specs.LinuxDevice{nvidiactl}}
	var res CreateDeviceResult
	err := rpc.CreateDevice(&CreateDeviceArgs{Device: nvidiactl}, &res)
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

func TestGoferToHostRPCNoDevices(t *testing.T) {
	// With no devices to create, there is no directory to mount, so other
	// requests are served, and a request to create a device creates
	// nothing, without starting the thread that joins the gofer's mount
	// namespace.
	nvidiactl := specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255}
	rpc := &goferToHostRPC{goferPID: os.Getpid()}
	var res CreateDeviceResult
	if err := rpc.CreateDevice(&CreateDeviceArgs{Device: nvidiactl}, &res); err != nil || res.Path != "" {
		t.Errorf("CreateDevice() = %q, %v, want no device", res.Path, err)
	}
	if rpc.mountNSRequests != nil {
		t.Errorf("CreateDevice() started the mount namespace thread")
	}
	var openRes OpenMountResult
	err := rpc.OpenMount(&OpenMountArgs{Mount: &specs.Mount{Source: t.TempDir()}}, &openRes)
	if err != nil && strings.Contains(err.Error(), "not permitted") {
		t.Skipf("can't join a mount namespace here: %v", err)
	}
	if err != nil {
		t.Fatalf("OpenMount() failed: %v", err)
	}
	openRes.Files[0].Close()
}

func TestGoferToHostRPCCreateDeviceOnlyForValidatedDevices(t *testing.T) {
	nvidiactl := specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255}
	nvidia0 := specs.LinuxDevice{Path: "/dev/nvidia0", Type: "c", Major: 195, Minor: 0}
	// There is no gofer to create devices for, so it is only the check
	// against the validated devices that keeps these from being created,
	// without starting the thread. /dev/nvidia0 is in the spec, but it was
	// not validated.
	rpc := &goferToHostRPC{goferPID: -1, devices: []specs.LinuxDevice{nvidiactl}}
	for _, tc := range []struct {
		name string
		dev  specs.LinuxDevice
	}{
		{name: "the numbers of another device", dev: specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "c", Major: 1, Minor: 1}},
		{name: "a device that was not validated", dev: nvidia0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var res CreateDeviceResult
			err := rpc.CreateDevice(&CreateDeviceArgs{Device: tc.dev}, &res)
			if err != nil || res.Path != "" {
				t.Errorf("CreateDevice(%+v) = %q, %v, want no device", tc.dev, res.Path, err)
			}
			if rpc.mountNSRequests != nil {
				t.Errorf("CreateDevice() started the mount namespace thread")
			}
		})
	}
}

// goferMountNSEnv is set in the process that stands in for the gofer in
// TestGoferToHostRPCCreateDevice.
const goferMountNSEnv = "RUNSC_TEST_GOFER_MOUNTNS"

func TestGoferToHostRPCCreateDevice(t *testing.T) {
	if os.Getenv(goferMountNSEnv) != "" {
		// As the gofer does, mount the tmpfs that the devices directory
		// is made in, and wait for the test to end.
		if err := unix.Mount("runsc-root", sandboxsetup.ProcFDBindMount, "tmpfs", 0, ""); err != nil {
			fmt.Printf("mount: %v\n", err)
			return
		}
		fmt.Println("ready")
		bufio.NewReader(os.Stdin).ReadString('\n')
		return
	}
	// A process in a mount namespace of its own stands in for the gofer.
	cmd := exec.Command(os.Args[0], "-test.run=^TestGoferToHostRPCCreateDevice$")
	cmd.Env = append(os.Environ(), goferMountNSEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("can't start a process in a mount namespace here: %v", err)
	}
	t.Cleanup(func() {
		stdin.Close()
		cmd.Wait()
	})
	if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || line != "ready\n" {
		t.Skipf("can't mount a tmpfs in a mount namespace here: %q, %v", line, err)
	}

	// /dev/null (1:3) is a device that every kernel has. It is in the
	// spec twice, under two paths.
	null := specs.LinuxDevice{Path: "/dev/nvidiactl", Type: "c", Major: 1, Minor: 3}
	again := specs.LinuxDevice{Path: "/dev/nvidia0", Type: "c", Major: 1, Minor: 3}
	rpc := &goferToHostRPC{goferPID: cmd.Process.Pid, devices: []specs.LinuxDevice{null, again}}
	for _, dev := range []specs.LinuxDevice{null, again} {
		var res CreateDeviceResult
		err := rpc.CreateDevice(&CreateDeviceArgs{Device: dev}, &res)
		if errors.Is(err, unix.EPERM) {
			t.Skipf("can't create a device here: %v", err)
		}
		if err != nil {
			t.Fatalf("CreateDevice(%+v): %v", dev, err)
		}
		if want := devicesDir + "/char/1:3"; res.Path != want {
			t.Errorf("CreateDevice(%+v) = %q, want %q", dev, res.Path, want)
		}
		// The device is in the mount namespace of the gofer, and can be
		// opened there.
		path := fmt.Sprintf("/proc/%d/root%s", cmd.Process.Pid, res.Path)
		var st unix.Stat_t
		if err := unix.Stat(path, &st); err != nil {
			t.Fatalf("stat(%q): %v", path, err)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFCHR || uint64(st.Rdev) != unix.Mkdev(1, 3) {
			t.Errorf("%q has mode %#o and number %#x, want the character device 1:3", path, st.Mode, st.Rdev)
		}
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("opening the device: %v", err)
		}
		f.Close()
	}
	// It is not in this process's mount namespace.
	if _, err := os.Stat(devicesDir); err == nil {
		t.Errorf("%s is in the mount namespace of the test", devicesDir)
	}
}
