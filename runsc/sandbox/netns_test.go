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

package sandbox

import (
	"net/netip"
	"os"
	"runtime"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func init() {
	// Reserve the initial thread for main so namespace tests use threads that
	// can exit if namespace restoration fails. Locking during init pins main
	// to this thread: https://pkg.go.dev/runtime#LockOSThread.
	runtime.LockOSThread()
}

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("Skipping integration test: must run as root")
	}
}

func setupTestNamespace(t *testing.T) {
	t.Helper()

	// Network namespaces are per-thread. Pin before saving or changing one.
	runtime.LockOSThread()
	restoreFailed := false
	t.Cleanup(func() {
		if !restoreFailed {
			runtime.UnlockOSThread()
		}
	})
	origNs, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("Failed to get current netns: %v", err)
	}

	t.Cleanup(func() { unix.Close(origNs) })

	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Fatalf("Failed to unshare netns: %v", err)
	}

	t.Cleanup(func() {
		if err := unix.Setns(origNs, unix.CLONE_NEWNET); err != nil {
			// Let the test goroutine exit with the thread locked rather than
			// returning a thread in the wrong namespace to the runtime.
			restoreFailed = true
			t.Errorf("Failed to restore original netns: %v", err)
		}
	})
}

func createVethPair(t *testing.T, name string) netlink.Link {
	t.Helper()

	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{
			Name: name,
		},
		PeerName: name + "-peer",
	}

	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatalf("Failed to create veth pair: %v", err)
	}
	t.Cleanup(func() {
		if err := netlink.LinkDel(veth); err != nil {
			t.Errorf("Failed to delete veth pair: %v", err)
		}
	})

	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatalf("Failed to get veth link: %v", err)
	}
	return link
}

func setupVethInterface(t *testing.T, name string, prefix netip.Prefix) netlink.Link {
	t.Helper()

	setupTestNamespace(t)
	link := createVethPair(t, name)

	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatalf("Failed to bring up interface: %v", err)
	}

	addr := &netlink.Addr{IPNet: prefixIPNet(prefix)}
	if err := netlink.AddrAdd(link, addr); err != nil {
		t.Fatalf("Failed to add address: %v", err)
	}

	return link
}
