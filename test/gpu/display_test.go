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

// Package display_test tests containers that request the NVIDIA display driver
// capability.
package display_test

import (
	"context"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/docker/docker/api/types/container"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/test/dockerutil"
)

// expectGVisor is whether the runtime under test is gVisor, which selects the
// probe results the test requires.
var expectGVisor = flag.Bool("expect-gvisor", false, "require the probe results of a gVisor runtime that allows display")

// displayProbe opens the render node in argv[1] and /dev/nvidia-modeset, and
// prints one "key value" line per result.
const displayProbe = `
import ctypes, errno, os, queue, signal, sys, threading, time

libc = ctypes.CDLL(None, use_errno=True)
libc.ioctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p]
libc.read.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
libc.read.restype = ctypes.c_ssize_t
libc.pread.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_longlong]
libc.pread.restype = ctypes.c_ssize_t

signal.signal(signal.SIGUSR1, lambda signum, frame: None)
signal.siginterrupt(signal.SIGUSR1, True)

def ioctl(fd, cmd, arg):
    if libc.ioctl(fd, cmd, arg) < 0:
        return errno.errorcode[ctypes.get_errno()]
    return "OK"

def iowr(nr, size):
    return (3 << 30) | (size << 16) | (ord("d") << 8) | nr

def interrupt_result(fd, op):
    results = queue.Queue()
    started = threading.Event()
    def worker():
        buf = ctypes.create_string_buffer(1)
        started.set()
        ctypes.set_errno(0)
        if op == "read":
            ret = libc.read(fd, buf, 1)
        else:
            ret = libc.pread(fd, buf, 1, 0)
        results.put((ret, ctypes.get_errno()))
    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    if not started.wait(1):
        return "NOT_STARTED"
    ident = thread.ident
    native_id = thread.native_id
    deadline = time.monotonic() + 2
    sleeping = False
    while time.monotonic() < deadline:
        try:
            with open("/proc/self/task/%d/status" % native_id) as status:
                sleeping = any("S (sleeping)" in line for line in status)
        except FileNotFoundError:
            pass
        if sleeping:
            break
        try:
            ret, err = results.get_nowait()
            return "EARLY_%s" % errno.errorcode.get(err, ret)
        except queue.Empty:
            pass
    if not sleeping:
        signal.pthread_kill(ident, signal.SIGUSR1)
        return "NOT_BLOCKED"
    signal.pthread_kill(ident, signal.SIGUSR1)
    try:
        ret, err = results.get(timeout=2)
    except queue.Empty:
        return "TIMEOUT"
    thread.join(timeout=1)
    if ret >= 0:
        return "RET_%d" % ret
    return errno.errorcode.get(err, str(err))

class DRMVersion(ctypes.Structure):
    _fields_ = [("major", ctypes.c_int), ("minor", ctypes.c_int),
                ("patchlevel", ctypes.c_int),
                ("name_len", ctypes.c_size_t), ("name", ctypes.c_void_p),
                ("date_len", ctypes.c_size_t), ("date", ctypes.c_void_p),
                ("desc_len", ctypes.c_size_t), ("desc", ctypes.c_void_p)]

def probe_render_node(path, extended):
    try:
        fd = os.open(path, os.O_RDWR)
    except OSError as e:
        print("render_open", errno.errorcode[e.errno])
        return
    print("render_open OK")

    name = ctypes.create_string_buffer(64)
    version = DRMVersion(name_len=len(name), name=ctypes.addressof(name))
    print("version", ioctl(fd, iowr(0x00, ctypes.sizeof(DRMVersion)), ctypes.byref(version)))
    print("version_name", name.value.decode())
    if extended:
        print("read_interrupted", interrupt_result(fd, "read"))
        print("pread_interrupted", interrupt_result(fd, "pread"))
    os.close(fd)

def probe_modeset():
    try:
        fd = os.open("/dev/nvidia-modeset", os.O_RDWR)
    except OSError as e:
        print("modeset_open", errno.errorcode[e.errno])
        return
    print("modeset_open OK")
    os.close(fd)

probe_render_node(sys.argv[1], len(sys.argv) > 2 and sys.argv[2] == "gvisor")
probe_modeset()
`

// nvidiaRenderNode returns the path of the render node of an NVIDIA GPU on the
// host, or "" if there is none.
func nvidiaRenderNode(t *testing.T) string {
	t.Helper()
	nodes, err := filepath.Glob("/sys/class/drm/renderD*")
	if err != nil {
		t.Fatalf("failed to list render nodes: %v", err)
	}
	for _, node := range nodes {
		vendor, err := os.ReadFile(filepath.Join(node, "device", "vendor"))
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(vendor)) == "0x10de" {
			return filepath.Join("/dev/dri", filepath.Base(node))
		}
	}
	return ""
}

// otherRenderNodePath returns a render node path other than hostPath.
func otherRenderNodePath(hostPath string) string {
	if hostPath == "/dev/dri/renderD128" {
		return "/dev/dri/renderD129"
	}
	return "/dev/dri/renderD128"
}

// displayAllowed returns true if the runtime's flags allow the display driver
// capability.
func displayAllowed() (bool, error) {
	conf, err := dockerutil.RuntimeConfig()
	if err != nil {
		return false, err
	}
	caps, _, err := nvconf.DriverCapsFromString(conf.NVProxyAllowedDriverCapabilities)
	if err != nil {
		return false, err
	}
	return caps&nvconf.CapDisplay != 0, nil
}

// TestDisplayDevices checks that a container requesting the display capability
// starts, and probes the NVIDIA render node and /dev/nvidia-modeset in it, with
// runc and with gVisor. The render node has a different path in the container,
// so the test does not depend on the host path. The test maps both host devices
// into the container explicitly, since libnvidia-container never provides a
// render node, and requires both devices to open. With gVisor, the probe also
// checks that read and pread block until interrupted. --expect-gvisor selects
// the gVisor results, and then the test also fails unless the runtime allows
// the display capability.
func TestDisplayDevices(t *testing.T) {
	ctx := context.Background()
	renderNode := nvidiaRenderNode(t)
	if renderNode == "" {
		t.Fatal("no NVIDIA render node on the host, load nvidia-drm")
	}
	if _, err := os.Stat("/dev/nvidia-modeset"); err != nil {
		t.Fatalf("no /dev/nvidia-modeset on the host, run nvidia-modprobe -m: %v", err)
	}
	isGVisor := *expectGVisor
	if isGVisor {
		allowed, err := displayAllowed()
		if err != nil {
			t.Fatalf("failed to read the runtime's arguments: %v", err)
		}
		if !allowed {
			t.Fatal("the runtime does not allow the display capability, install it with --nvproxy-allowed-driver-capabilities=all,display")
		}
	}

	c := dockerutil.MakeContainer(ctx, t)
	defer c.CleanUp(ctx)
	opts, err := dockerutil.GPURunOpts(dockerutil.SniffGPUOpts{
		Capabilities:         "compute,utility,graphics,display",
		DisableSnifferReason: "the sniffer does not know nvidia-drm ioctls",
	})
	if err != nil {
		t.Fatalf("failed to get GPU run options: %v", err)
	}
	opts.Image = "basic/python"
	opts.Entrypoint = []string{"python3"}
	containerRenderNode := otherRenderNodePath(renderNode)
	probeMode := "native"
	if isGVisor {
		probeMode = "gvisor"
	}
	for _, dev := range []container.DeviceMapping{
		{PathOnHost: renderNode, PathInContainer: containerRenderNode},
		{PathOnHost: "/dev/nvidia-modeset", PathInContainer: "/dev/nvidia-modeset"},
	} {
		dev.CgroupPermissions = "rwm"
		opts.Devices = append(opts.Devices, dev)
	}
	out, err := c.Run(ctx, opts, "-c", displayProbe, containerRenderNode, probeMode)
	if err != nil {
		t.Fatalf("failed to run the probe: %v, output:\n%s", err, out)
	}
	t.Logf("probe output:\n%s", out)
	got := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if key, value, ok := strings.Cut(line, " "); ok {
			got[key] = value
		}
	}
	for _, tc := range []struct {
		name string
		// want holds the probe results with runc, and with gVisor if
		// gVisorWant is nil.
		want map[string]string
		// gVisorWant holds the probe results with gVisor, or nil if they are
		// the same as want.
		gVisorWant map[string]string
	}{
		{
			name: "render_node",
			want: map[string]string{
				"render_open":  "OK",
				"version":      "OK",
				"version_name": "nvidia-drm",
			},
			gVisorWant: map[string]string{
				"render_open":       "OK",
				"version":           "OK",
				"version_name":      "nvidia-drm",
				"read_interrupted":  "EINTR",
				"pread_interrupted": "EINTR",
			},
		},
		{
			name: "nvidia_modeset",
			want: map[string]string{
				"modeset_open": "OK",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := tc.want
			if isGVisor && tc.gVisorWant != nil {
				want = tc.gVisorWant
			}
			for key, value := range want {
				if got[key] != value {
					t.Errorf("%s = %q, want %q", key, got[key], value)
				}
			}
		})
	}
}
