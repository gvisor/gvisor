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
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sentry/socket/netstack"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/pkg/waiter"
	"gvisor.dev/gvisor/runsc/boot/listeners"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
)

func TestExternalListeners(t *testing.T) {
	const nic = 2
	addr := netip.MustParseAddr("10.0.0.1")
	got := externalListeners([]stack.Listener{
		{Protocol: tcp.ProtocolNumber, Port: 1, IPv4: true, IPv6: true},
		{Protocol: udp.ProtocolNumber, Port: 2, Addr: addr, IPv4: true},
		{Protocol: tcp.ProtocolNumber, Port: 3, NIC: nic, IPv4: true},
		{Protocol: tcp.ProtocolNumber, Port: 4, NIC: nic + 1, IPv4: true},
		{Protocol: tcp.ProtocolNumber, Port: 5, Addr: netip.MustParseAddr("127.0.0.1"), IPv4: true},
		{Protocol: tcp.ProtocolNumber, Port: 6, Addr: netip.IPv6Loopback(), IPv6: true},
		{Protocol: udp.ProtocolNumber, Port: 7, Addr: netip.MustParseAddr("224.0.0.1"), IPv4: true},
	}, nic)
	want := []listeners.Listener{
		{Port: 1, IPv4: true, IPv6: true},
		{UDP: true, Port: 2, Addr: addr, IPv4: true},
		{Port: 3, IPv4: true},
	}
	if !slices.Equal(got, want) {
		t.Errorf("externalListeners() = %+v, want %+v", got, want)
	}
}

const netgoferTestTimeout = 10 * time.Second

// newNetgoferLink returns a stack with a link to netgofer, and the ends of the
// link and of the listener updates that netgofer has.
func newNetgoferLink(t *testing.T, killSandbox func()) (s *stack.Stack, netgoferLink, netgoferUpdates *os.File) {
	t.Helper()
	s, netgoferLink, netgoferUpdates, err := createNetgoferLink(t, killSandbox, nil)
	if err != nil {
		t.Fatalf("CreateLinksAndRoutes(): %v", err)
	}
	return s, netgoferLink, netgoferUpdates
}

// createNetgoferLink is like newNetgoferLink, but returns the error of
// CreateLinksAndRoutes. If pcap is not nil, the sandbox writes the packets to it.
func createNetgoferLink(t *testing.T, killSandbox func(), pcap *os.File) (s *stack.Stack, netgoferLink, netgoferUpdates *os.File, _ error) {
	t.Helper()
	creator := &sandboxNetstackCreator{clock: tcpip.NewStdClock(), uid: &testUniqueIDProvider{}}
	inetStack, err := creator.CreateStack()
	if err != nil {
		t.Fatalf("CreateStack(): %v", err)
	}
	s = inetStack.(*netstack.Stack).Stack
	t.Cleanup(s.Destroy)

	// socketpair returns the file for the sandbox and the one for netgofer.
	socketpair := func() (*os.File, *os.File) {
		t.Helper()
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("Socketpair(): %v", err)
		}
		sandbox, netgofer := os.NewFile(uintptr(fds[0]), "sandbox"), os.NewFile(uintptr(fds[1]), "netgofer")
		t.Cleanup(func() {
			_ = sandbox.Close()
			_ = netgofer.Close()
		})
		return sandbox, netgofer
	}
	link, netgoferLink := socketpair()
	updates, netgoferUpdates := socketpair()
	// The kernel uses its minimum size, so that a few messages fill the socket.
	if err := unix.SetsockoptInt(int(updates.Fd()), unix.SOL_SOCKET, unix.SO_SNDBUF, 1); err != nil {
		t.Fatalf("SetsockoptInt(): %v", err)
	}

	files := []*os.File{link}
	if pcap != nil {
		files = append(files, pcap)
	}
	n := &Network{Stack: s, killSandbox: killSandbox}
	err = n.CreateLinksAndRoutes(&sentryapi.CreateLinksAndRoutesArgs{
		FilePayload: urpc.FilePayload{Files: append(files, updates)},
		PCAP:        pcap != nil,
		FDBasedLinks: []sentryapi.FDBasedLink{{
			Name:          "eth0",
			MTU:           1500,
			Addresses:     []netip.Prefix{netip.MustParsePrefix("10.0.0.2/24")},
			NumChannels:   1,
			IsPacket:      []bool{false},
			PreConfigured: true,
			IsProxy:       true,
		}},
		SendListeners: true,
	}, nil)
	// CreateLinksAndRoutes uses copies. netgofer only notices that the sandbox
	// closed the link if no other copy is open.
	_ = link.Close()
	_ = updates.Close()
	return s, netgoferLink, netgoferUpdates, err
}

// checkUpdatesClosed checks that the sandbox closes the socket for the listeners.
// It does not read the messages, because that also unblocks the sandbox.
func checkUpdatesClosed(t *testing.T, netgoferUpdates *os.File) {
	t.Helper()
	fds := []unix.PollFd{{Fd: int32(netgoferUpdates.Fd()), Events: unix.POLLRDHUP}}
	for {
		n, err := unix.Poll(fds, int(netgoferTestTimeout/time.Millisecond))
		if err == unix.EINTR {
			continue
		}
		if err != nil || n != 1 {
			t.Errorf("the sandbox did not close the socket: Poll() = %d, %v", n, err)
		}
		return
	}
}

// TestNetgoferLink checks what the sandbox tells netgofer, and that it exits if
// netgofer does.
func TestNetgoferLink(t *testing.T) {
	killed := make(chan struct{})
	s, netgoferLink, netgoferUpdates := newNetgoferLink(t, func() { close(killed) })

	ep, tcpipErr := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, new(waiter.Queue))
	if tcpipErr != nil {
		t.Fatalf("NewEndpoint(): %v", tcpipErr)
	}
	wantUpdate := func(step string, want ...listeners.Listener) {
		t.Helper()
		if err := unix.SetsockoptTimeval(int(netgoferUpdates.Fd()), unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: int64(netgoferTestTimeout / time.Second)}); err != nil {
			t.Fatalf("SetsockoptTimeval(): %v", err)
		}
		buf := make([]byte, listeners.MaxMessageSize)
		size, err := unix.Read(int(netgoferUpdates.Fd()), buf)
		if err != nil {
			t.Fatalf("%s: netgofer got no message: %v", step, err)
		}
		got, err := listeners.Unmarshal(buf[:size])
		if err != nil {
			t.Fatalf("%s: Unmarshal(): %v", step, err)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: netgofer got the listeners %+v, want %+v", step, got, want)
		}
	}
	if err := ep.Bind(tcpip.FullAddress{Port: 80}); err != nil {
		t.Fatalf("Bind(): %v", err)
	}
	if err := ep.Listen(1); err != nil {
		t.Fatalf("Listen(): %v", err)
	}
	wantUpdate("listen", listeners.Listener{Port: 80, IPv4: true})
	ep.Close()
	wantUpdate("close")

	select {
	case <-killed:
		t.Fatal("the sandbox was killed while netgofer was running")
	default:
	}
	_ = netgoferLink.Close()
	select {
	case <-killed:
	case <-time.After(netgoferTestTimeout):
		t.Error("the sandbox still runs without netgofer")
	}
}

// TestListenerUpdatesRetry checks that netgofer gets the listeners after an
// error, also if they do not change again.
func TestListenerUpdatesRetry(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socketpair(): %v", err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	if err := unix.SetsockoptTimeval(fds[1], unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 10}); err != nil {
		t.Fatalf("SetsockoptTimeval(): %v", err)
	}
	setSendBuffer := func(size int) {
		t.Helper()
		if err := unix.SetsockoptInt(fds[0], unix.SOL_SOCKET, unix.SO_SNDBUF, size); err != nil {
			t.Fatalf("SetsockoptInt(SO_SNDBUF, %d): %v", size, err)
		}
	}
	// Large messages fail with EMSGSIZE.
	setSendBuffer(1)

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	defer s.Destroy()
	stop, err := (&Network{Stack: s}).startListenerUpdates(fds[0], 1)
	if err != nil {
		t.Fatalf("startListenerUpdates(): %v", err)
	}
	defer stop()

	// Each bind causes at most one message, and there is one retry.
	received := make(chan int, listeners.Max+1)
	go func() {
		defer close(received)
		buf := make([]byte, listeners.MaxMessageSize)
		for {
			n, err := unix.Read(fds[1], buf)
			if err == unix.EINTR {
				continue
			}
			if err != nil || n == 0 {
				return
			}
			ls, err := listeners.Unmarshal(buf[:n])
			if err != nil {
				t.Errorf("Unmarshal(): %v", err)
				return
			}
			received <- len(ls)
			if len(ls) == listeners.Max {
				return
			}
		}
	}()
	for port := range uint16(listeners.Max) {
		ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, new(waiter.Queue))
		if err != nil {
			t.Fatalf("NewEndpoint(): %v", err)
		}
		if err := ep.Bind(tcpip.FullAddress{Port: 1000 + port}); err != nil {
			t.Fatalf("Bind(): %v", err)
		}
	}
	// Let the last update fail.
	time.Sleep(100 * time.Millisecond)
	setSendBuffer(1 << 20)
	last := 0
	for last = range received {
	}
	if last != listeners.Max {
		t.Errorf("netgofer got %d listeners at last, want %d", last, listeners.Max)
	}
}

// TestListenerUpdatesStop checks that the sandbox closes the socket for the
// listeners when it removes the link to netgofer.
func TestListenerUpdatesStop(t *testing.T) {
	for _, tc := range []struct {
		name string
		// changes is the number of times that the listeners change before the
		// sandbox removes the link. netgofer reads none of them.
		changes int
	}{
		{name: "idle"},
		// More messages than the socket can hold.
		{name: "blocked", changes: 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, netgoferUpdates := newNetgoferLink(t, func() { t.Error("the sandbox was killed") })
			for range tc.changes {
				ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, new(waiter.Queue))
				if err != nil {
					t.Fatalf("NewEndpoint(): %v", err)
				}
				if err := ep.Bind(tcpip.FullAddress{Port: 53}); err != nil {
					t.Fatalf("Bind(): %v", err)
				}
				ep.Close()
				// Let the sandbox send this change before the next one.
				time.Sleep(20 * time.Microsecond)
			}
			for id := range s.NICInfo() {
				if err := s.RemoveNIC(id); err != nil {
					t.Fatalf("RemoveNIC(%d): %v", id, err)
				}
			}
			checkUpdatesClosed(t, netgoferUpdates)
		})
	}
}

// TestListenerUpdatesStopSetupError checks that the sandbox closes the socket for
// the listeners if it cannot finish the link to netgofer.
func TestListenerUpdatesStopSetupError(t *testing.T) {
	// The sandbox cannot write to this file.
	pcap, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("os.Open(): %v", err)
	}
	defer pcap.Close()
	_, _, netgoferUpdates, err := createNetgoferLink(t, func() { t.Error("the sandbox was killed") }, pcap)
	if err == nil {
		t.Fatal("CreateLinksAndRoutes() succeeded, want an error")
	}
	checkUpdatesClosed(t, netgoferUpdates)
}

// TestNetgoferClosedDuringSave checks that a checkpoint does not wait forever if
// netgofer exits at the same time. A checkpoint removes the link while it holds
// a lock that is necessary to kill the containers.
func TestNetgoferClosedDuringSave(t *testing.T) {
	var kernelMu sync.Mutex
	killing := make(chan struct{})
	killed := make(chan struct{})
	s, netgoferLink, _ := newNetgoferLink(t, func() {
		close(killing)
		kernelMu.Lock()
		defer kernelMu.Unlock()
		close(killed)
	})
	wait := func(c <-chan struct{}, msg string) {
		t.Helper()
		select {
		case <-c:
		case <-time.After(netgoferTestTimeout):
			t.Error(msg)
		}
	}

	kernelMu.Lock()
	_ = netgoferLink.Close()
	wait(killing, "the sandbox still runs without netgofer")
	removed := make(chan struct{})
	go func() {
		defer close(removed)
		for id := range s.NICInfo() {
			if err := s.RemoveNIC(id); err != nil {
				t.Errorf("RemoveNIC(%d): %v", id, err)
			}
		}
	}()
	wait(removed, "the checkpoint cannot remove the link")
	kernelMu.Unlock()
	wait(killed, "the sandbox was not killed after the checkpoint")
}
