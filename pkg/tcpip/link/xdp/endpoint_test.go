// Copyright 2024 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package xdp

import (
	"bytes"
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/stopfd"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/runsc/sandbox/bpf"
)

func TestSetAddress(t *testing.T) {
	ep := &endpoint{
		addr: "xyz",
	}
	addrs := []tcpip.LinkAddress{"abc", "def"}
	for _, addr := range addrs {
		ep.SetLinkAddress(addr)

		if want, v := addr, ep.LinkAddress(); want != v {
			t.Errorf("LinkAddress() = %v, want %v", v, want)
		}
	}
}

type fakeNetworkDispatcher struct{}

func (*fakeNetworkDispatcher) DeliverNetworkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {
}

func (*fakeNetworkDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

// TestReattachAfterDetach checks that an endpoint can be reattached after
// detaching. It polls a socketpair that never becomes readable, since an
// AF_XDP socket needs privileges.
func TestReattachAfterDetach(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		t.Fatalf("Socketpair = %v", err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	stopFD, err := stopfd.New()
	if err != nil {
		t.Fatalf("stopfd.New = %v", err)
	}
	ep := &endpoint{
		fd:     fds[0],
		stopFD: stopFD,
	}
	defer ep.Close()

	for i := 0; i < 3; i++ {
		ep.Attach(&fakeNetworkDispatcher{})
		exited := make(chan struct{})
		go func() {
			ep.Wait()
			close(exited)
		}()
		select {
		case <-exited:
			t.Fatalf("attachment %d: dispatch loop exited while attached", i)
		case <-time.After(100 * time.Millisecond):
		}

		detached := make(chan struct{})
		go func() {
			ep.Attach(nil)
			close(detached)
		}()
		select {
		case <-detached:
		case <-time.After(10 * time.Second):
			t.Fatalf("attachment %d: Attach(nil) did not return", i)
		}
		<-exited
	}
}

const testEtherType tcpip.NetworkProtocolNumber = 0x88b5

// blockingNetworkDispatcher blocks the first test packet until unblock is
// closed.
type blockingNetworkDispatcher struct {
	once    sync.Once
	entered chan struct{}
	unblock chan struct{}
}

func (d *blockingNetworkDispatcher) DeliverNetworkPacket(proto tcpip.NetworkProtocolNumber, _ *stack.PacketBuffer) {
	if proto != testEtherType {
		return
	}
	d.once.Do(func() {
		close(d.entered)
		<-d.unblock
	})
}

func (*blockingNetworkDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {
}

// markerNetworkDispatcher closes found when it receives a test frame whose
// payload starts with marker.
type markerNetworkDispatcher struct {
	marker byte
	once   sync.Once
	found  chan struct{}
}

func (d *markerNetworkDispatcher) DeliverNetworkPacket(proto tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	if proto != testEtherType {
		return
	}
	if b, ok := pkt.Data().PullUp(1); ok && b[0] == d.marker {
		d.once.Do(func() { close(d.found) })
	}
}

func (*markerNetworkDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

func skipOrFatal(t *testing.T, op string, err error) {
	t.Helper()
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, ebpf.ErrNotSupported) {
		t.Skipf("%s: %v", op, err)
	}
	t.Fatalf("%s = %v", op, err)
}

// newVethEndpoint creates a veth pair in a new network namespace and an
// AF_XDP endpoint on one end. The returned function sends a test frame whose
// payload starts with the given marker from the other end.
func newVethEndpoint(t *testing.T) (stack.LinkEndpoint, func(marker byte)) {
	t.Helper()
	// The thread stays in the new network namespace until the test exits.
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		skipOrFatal(t, "Unshare(CLONE_NEWNET)", err)
	}
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "xdp0"}, PeerName: "xdp1"}); err != nil {
		skipOrFatal(t, "LinkAdd(veth)", err)
	}
	var attrs [2]*netlink.LinkAttrs
	for i, name := range []string{"xdp0", "xdp1"} {
		l, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatalf("LinkByName(%q) = %v", name, err)
		}
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatalf("LinkSetUp(%q) = %v", name, err)
		}
		attrs[i] = l.Attrs()
	}

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpf.AFXDPProgram))
	if err != nil {
		t.Fatalf("LoadCollectionSpecFromReader = %v", err)
	}
	var objs struct {
		Program *ebpf.Program `ebpf:"xdp_prog"`
		SockMap *ebpf.Map     `ebpf:"sock_map"`
	}
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		skipOrFatal(t, "LoadAndAssign", err)
	}
	t.Cleanup(func() {
		objs.Program.Close()
		objs.SockMap.Close()
	})
	xdpLink, err := link.AttachRawLink(link.RawLinkOptions{
		Program: objs.Program,
		Attach:  ebpf.AttachXDP,
		Target:  attrs[0].Index,
	})
	if err != nil {
		skipOrFatal(t, "AttachRawLink", err)
	}
	t.Cleanup(func() { xdpLink.Close() })

	fd, err := unix.Socket(unix.AF_XDP, unix.SOCK_RAW, 0)
	if err != nil {
		skipOrFatal(t, "Socket(AF_XDP)", err)
	}
	ep, err := New(&Options{
		FD:             fd,
		Address:        tcpip.LinkAddress(attrs[0].HardwareAddr),
		InterfaceIndex: attrs[0].Index,
		Bind:           true,
	})
	if err != nil {
		unix.Close(fd)
		t.Fatalf("New = %v", err)
	}
	// After a failure, Attach(nil) may still be running, so leak ep and fd
	// rather than block on or close what it uses.
	t.Cleanup(func() {
		if !t.Failed() {
			ep.Close()
			unix.Close(fd)
		}
	})
	key, val := uint32(0), uint32(fd)
	if err := objs.SockMap.Update(&key, &val, 0); err != nil {
		t.Fatalf("SockMap.Update = %v", err)
	}

	pfd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		t.Fatalf("Socket(AF_PACKET) = %v", err)
	}
	t.Cleanup(func() { unix.Close(pfd) })
	frame := make([]byte, header.EthernetMinimumSize+46)
	header.Ethernet(frame).Encode(&header.EthernetFields{
		SrcAddr: tcpip.LinkAddress(attrs[1].HardwareAddr),
		DstAddr: tcpip.LinkAddress(attrs[0].HardwareAddr),
		Type:    testEtherType,
	})
	to := &unix.SockaddrLinklayer{Ifindex: attrs[1].Index}
	send := func(marker byte) {
		frame[header.EthernetMinimumSize] = marker
		if err := unix.Sendto(pfd, frame, 0, to); err != nil {
			t.Fatalf("Sendto = %v", err)
		}
	}
	return ep, send
}

// TestDetachWhileReceiving checks that an AF_XDP endpoint can be detached
// while packets are queued, and reattached afterwards. It needs root.
func TestDetachWhileReceiving(t *testing.T) {
	ep, send := newVethEndpoint(t)

	d := &blockingNetworkDispatcher{entered: make(chan struct{}), unblock: make(chan struct{})}
	var unblockOnce sync.Once
	unblock := func() { unblockOnce.Do(func() { close(d.unblock) }) }
	t.Cleanup(unblock)
	ep.Attach(d)
	send(0)
	select {
	case <-d.entered:
	case <-time.After(10 * time.Second):
		t.Fatalf("packet not delivered")
	}
	// Queue packets in the RX ring while dispatch is blocked.
	for i := 0; i < 8; i++ {
		send(0)
	}
	time.Sleep(100 * time.Millisecond)
	detached := make(chan struct{})
	go func() {
		ep.Attach(nil)
		close(detached)
	}()
	// IsAttached blocks if Attach(nil) waits for the blocked delivery with
	// the endpoint lock held.
	detaching := make(chan struct{})
	go func() {
		for ep.IsAttached() {
			time.Sleep(time.Millisecond)
		}
		close(detaching)
	}()
	select {
	case <-detaching:
	case <-time.After(10 * time.Second):
		t.Fatalf("IsAttached did not return false during Attach(nil)")
	}
	unblock()
	select {
	case <-detached:
	case <-time.After(10 * time.Second):
		t.Fatalf("Attach(nil) did not return")
	}

	const marker = 1
	c := &markerNetworkDispatcher{marker: marker, found: make(chan struct{})}
	ep.Attach(c)
	send(marker)
	select {
	case <-c.found:
	case <-time.After(10 * time.Second):
		t.Fatalf("no packet delivered after reattach")
	}
	ep.Attach(nil)
}
