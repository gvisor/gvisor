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

package stack_test

import (
	"bytes"
	"context"
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"testing"

	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestListenerTracker(t *testing.T) {
	const nicID = 1
	addr := netip.MustParseAddr("10.0.0.1")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	defer s.Destroy()
	if err := s.CreateNIC(nicID, loopback.New()); err != nil {
		t.Fatalf("CreateNIC(): %s", err)
	}
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(addr, 24),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress(): %s", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})
	tracker := stack.NewListenerTracker()
	s.SetListenerTracker(tracker)

	// check verifies the listeners, and whether they changed since the last call.
	check := func(step string, changed bool, want ...stack.Listener) {
		t.Helper()
		select {
		case <-tracker.Changed():
			if !changed {
				t.Errorf("%s: Changed() has a value, want none", step)
			}
		default:
			if changed {
				t.Errorf("%s: Changed() has no value, want one", step)
			}
		}
		got := tracker.Listeners()
		if !slices.Equal(got, want) {
			t.Fatalf("%s: Listeners() = %+v, want %+v", step, got, want)
		}
	}
	newEP := func(transport tcpip.TransportProtocolNumber, network tcpip.NetworkProtocolNumber) tcpip.Endpoint {
		t.Helper()
		ep, err := s.NewEndpoint(transport, network, new(waiter.Queue))
		if err != nil {
			t.Fatalf("NewEndpoint(): %s", err)
		}
		return ep
	}
	bind := func(ep tcpip.Endpoint, a tcpip.FullAddress) {
		t.Helper()
		if err := ep.Bind(a); err != nil {
			t.Fatalf("Bind(%+v): %s", a, err)
		}
	}
	listen := func(ep tcpip.Endpoint) {
		t.Helper()
		if err := ep.Listen(1); err != nil {
			t.Fatalf("Listen(): %s", err)
		}
	}

	// Two TCP endpoints share a port. Only the first and last change the set.
	tcpListener := stack.Listener{Protocol: tcp.ProtocolNumber, Port: 80, IPv4: true, IPv6: true}
	var eps [2]tcpip.Endpoint
	for i := range eps {
		eps[i] = newEP(tcp.ProtocolNumber, ipv6.ProtocolNumber)
		eps[i].SocketOptions().SetReusePort(true)
		bind(eps[i], tcpip.FullAddress{Port: 80})
	}
	check("TCP bind", false)
	listen(eps[0])
	check("first TCP listen", true, tcpListener)
	listen(eps[1])
	check("second TCP listen", false, tcpListener)
	listen(eps[1])
	check("repeated TCP listen", false, tcpListener)
	eps[0].Close()
	check("first TCP close", false, tcpListener)

	udpListener := stack.Listener{Protocol: udp.ProtocolNumber, Addr: addr, Port: 53, IPv4: true}
	udpEP := newEP(udp.ProtocolNumber, ipv4.ProtocolNumber)
	bind(udpEP, tcpip.FullAddress{Addr: addr, Port: 53})
	check("UDP bind", true, tcpListener, udpListener)

	client := newEP(udp.ProtocolNumber, ipv4.ProtocolNumber)
	bind(client, tcpip.FullAddress{})
	check("UDP bind to any port", false, tcpListener, udpListener)
	client.Close()

	// A server can connect to its client, and still needs its port.
	if err := udpEP.Connect(tcpip.FullAddress{Addr: addr, Port: 54}); err != nil {
		t.Fatalf("Connect(): %s", err)
	}
	check("UDP connect", false, tcpListener, udpListener)
	udpEP.Disconnect()
	check("UDP disconnect", false, tcpListener, udpListener)

	// shutdown(2) stops a TCP listener.
	if err := eps[1].Shutdown(tcpip.ShutdownRead); err != nil {
		t.Fatalf("Shutdown(): %s", err)
	}
	check("TCP shutdown", true, udpListener)
	listen(eps[1])
	check("TCP listen after shutdown", true, udpListener, tcpListener)
	eps[1].Close()
	check("last TCP close", true, udpListener)
	udpEP.Close()
	check("UDP close", true)

	// An endpoint without a read side drops all packets, also after it was
	// connected.
	udpEP = newEP(udp.ProtocolNumber, ipv4.ProtocolNumber)
	defer udpEP.Close()
	bind(udpEP, tcpip.FullAddress{Addr: addr, Port: 53})
	check("second UDP bind", true, udpListener)
	// This returns an error for an endpoint that is not connected, as on Linux.
	udpEP.Shutdown(tcpip.ShutdownRead)
	check("UDP shutdown", true)
	if err := udpEP.Connect(tcpip.FullAddress{Addr: addr, Port: 54}); err != nil {
		t.Fatalf("Connect(): %s", err)
	}
	udpEP.Disconnect()
	check("UDP disconnect after shutdown", false)
}

// TestListenerTrackerRestore checks that a tracker that is set after loading a
// stack gets its listeners in the same order.
func TestListenerTrackerRestore(t *testing.T) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	defer s.Destroy()
	s.SetListenerTracker(stack.NewListenerTracker())
	listener := func(protocol tcpip.TransportProtocolNumber, port uint16) stack.Listener {
		return stack.Listener{Protocol: protocol, Port: port, IPv4: true, IPv6: true}
	}
	start := func(s *stack.Stack, l stack.Listener) tcpip.Endpoint {
		t.Helper()
		ep, err := s.NewEndpoint(l.Protocol, ipv6.ProtocolNumber, new(waiter.Queue))
		if err != nil {
			t.Fatalf("NewEndpoint(): %s", err)
		}
		if err := ep.Bind(tcpip.FullAddress{Port: l.Port}); err != nil {
			t.Fatalf("Bind(): %s", err)
		}
		if l.Protocol == tcp.ProtocolNumber {
			if err := ep.Listen(1); err != nil {
				t.Fatalf("Listen(): %s", err)
			}
		}
		return ep
	}
	// The ports are not in order, so that no other order looks correct.
	var want []stack.Listener
	for _, port := range []uint16{80, 22, 443, 53, 90, 8080, 25, 5432} {
		want = append(want, listener(tcp.ProtocolNumber, port), listener(udp.ProtocolNumber, port))
	}
	// These two are older, but they stop before the save.
	start(s, listener(tcp.ProtocolNumber, 21)).Close()
	start(s, listener(udp.ProtocolNumber, 123)).Shutdown(tcpip.ShutdownRead)
	for _, l := range want {
		start(s, l)
	}
	var buf bytes.Buffer
	if _, err := state.Save(context.Background(), &buf, s); err != nil {
		t.Fatalf("Save(): %s", err)
	}

	restored := stack.New(stack.Options{})
	defer restored.Destroy()
	if _, err := state.Load(context.Background(), &buf, restored); err != nil {
		t.Fatalf("Load(): %s", err)
	}
	tracker := stack.NewListenerTracker()
	restored.SetListenerTracker(tracker)
	restored.Restore()
	// TCP listeners are restored in the background.
	tcpip.AsyncLoading.Wait()

	select {
	case <-tracker.Changed():
	default:
		t.Error("Changed() has no value, want one")
	}
	if got := tracker.Listeners(); !slices.Equal(got, want) {
		t.Errorf("Listeners() = %+v, want %+v", got, want)
	}
	// A new listener is newer than all restored ones.
	l := listener(tcp.ProtocolNumber, 81)
	start(restored, l)
	want = append(want, l)
	if got := tracker.Listeners(); !slices.Equal(got, want) {
		t.Errorf("Listeners() after a new listener = %+v, want %+v", got, want)
	}
}

// TestListenerTrackerRestoreConnected checks that a UDP server that is connected
// to its client is still the same listener after a restore, also if it then
// connects to a client with another IP version.
func TestListenerTrackerRestoreConnected(t *testing.T) {
	const nicID = 1
	addr4 := netip.MustParseAddr("10.0.0.1")
	addr6 := netip.MustParseAddr("fd42::1")
	newStack := func() *stack.Stack {
		t.Helper()
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
		})
		t.Cleanup(s.Destroy)
		if err := s.CreateNIC(nicID, loopback.New()); err != nil {
			t.Fatalf("CreateNIC(): %s", err)
		}
		for _, a := range []tcpip.ProtocolAddress{
			{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(addr4, 24)},
			{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(addr6, 64)},
		} {
			if err := s.AddProtocolAddress(nicID, a, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress(%+v): %s", a, err)
			}
		}
		s.SetRouteTable([]tcpip.Route{
			{Destination: header.IPv4EmptySubnet, NIC: nicID},
			{Destination: header.IPv6EmptySubnet, NIC: nicID},
		})
		return s
	}
	s := newStack()
	tracker := stack.NewListenerTracker()
	s.SetListenerTracker(tracker)
	ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv6.ProtocolNumber, new(waiter.Queue))
	if err != nil {
		t.Fatalf("NewEndpoint(): %s", err)
	}
	if err := ep.Bind(tcpip.FullAddress{Port: 53}); err != nil {
		t.Fatalf("Bind(): %s", err)
	}
	// The client has an IPv4 address, which is mapped for an IPv6 endpoint.
	if err := ep.Connect(tcpip.FullAddress{Addr: netip.AddrFrom16(addr4.As16()), Port: 54}); err != nil {
		t.Fatalf("Connect(): %s", err)
	}
	// Until it connects to another client, it only gets IPv4 packets.
	want := []stack.Listener{{Protocol: udp.ProtocolNumber, Port: 53, IPv4: true}}
	if got := tracker.Listeners(); !slices.Equal(got, want) {
		t.Fatalf("Listeners() before the save = %+v, want %+v", got, want)
	}
	var buf bytes.Buffer
	if _, err := state.Save(context.Background(), &buf, s); err != nil {
		t.Fatalf("Save(): %s", err)
	}

	restored := stack.New(stack.Options{})
	defer restored.Destroy()
	if _, err := state.Load(context.Background(), &buf, restored); err != nil {
		t.Fatalf("Load(): %s", err)
	}
	// The interfaces are not saved. They come from the new sandbox.
	restored.ReplaceConfig(newStack())
	tracker = stack.NewListenerTracker()
	restored.SetListenerTracker(tracker)
	restored.Restore()
	if got := tracker.Listeners(); !slices.Equal(got, want) {
		t.Errorf("Listeners() after the restore = %+v, want %+v", got, want)
	}

	eps := restored.RegisteredEndpoints()
	if len(eps) != 1 {
		t.Fatalf("got %d endpoints after the restore, want 1", len(eps))
	}
	if err := eps[0].(tcpip.Endpoint).Connect(tcpip.FullAddress{Addr: addr6, Port: 54}); err != nil {
		t.Fatalf("Connect() after the restore: %s", err)
	}
	want[0].IPv4, want[0].IPv6 = false, true
	if got := tracker.Listeners(); !slices.Equal(got, want) {
		t.Errorf("Listeners() after the second connect = %+v, want %+v", got, want)
	}
}

// TestListenerTrackerSamePeer checks two UDP endpoints that share a port and connect
// to the same peer. The port must stay listed until the last endpoint is closed.
func TestListenerTrackerSamePeer(t *testing.T) {
	const port = 53
	addr := netip.MustParseAddr("10.0.0.1")
	peer := tcpip.FullAddress{Addr: addr, Port: 1000}
	for _, tc := range []struct {
		name string
		// reusePort is whether the second endpoint has SO_REUSEPORT when it connects.
		reusePort bool
		// ownDevice is set if the endpoints have their own device instead of
		// SO_REUSEPORT, and the second one moves to the first one's device before
		// it connects.
		ownDevice bool
	}{
		{name: "both connect", reusePort: true},
		{name: "option cleared after bind"},
		{name: "device changed after bind", ownDevice: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
			})
			defer s.Destroy()
			for _, nic := range []tcpip.NICID{1, 2} {
				if err := s.CreateNIC(nic, loopback.New()); err != nil {
					t.Fatalf("CreateNIC(%d): %s", nic, err)
				}
			}
			pa := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(addr, 24)}
			if err := s.AddProtocolAddress(1, pa, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress(): %s", err)
			}
			s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
			tracker := stack.NewListenerTracker()
			s.SetListenerTracker(tracker)
			setDevice := func(ep tcpip.Endpoint, device int) {
				t.Helper()
				if err := ep.SocketOptions().SetBindToDevice(int32(device)); err != nil {
					t.Fatalf("SetBindToDevice(%d): %s", device, err)
				}
			}

			var eps [2]tcpip.Endpoint
			for i := range eps {
				ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, new(waiter.Queue))
				if err != nil {
					t.Fatalf("NewEndpoint(): %s", err)
				}
				defer ep.Close()
				if tc.ownDevice {
					setDevice(ep, i+1)
				}
				ep.SocketOptions().SetReusePort(!tc.ownDevice)
				if err := ep.Bind(tcpip.FullAddress{Port: port}); err != nil {
					t.Fatalf("Bind(): %s", err)
				}
				eps[i] = ep
			}
			// check compares the listeners and the peers that reach an endpoint.
			check := func(when string, fromPeer bool) {
				t.Helper()
				if ls := tracker.Listeners(); (len(ls) != 0) != fromPeer {
					t.Errorf("%s: got listeners %+v, want any only if packets can arrive", when, ls)
				}
				for remote, want := range map[uint16]bool{peer.Port: fromPeer, peer.Port + 1: false} {
					id := stack.TransportEndpointID{Local: netip.AddrPortFrom(addr, port), Remote: netip.AddrPortFrom(addr, remote)}
					got := false
					for _, nic := range []tcpip.NICID{1, 2} {
						got = got || s.FindTransportEndpoint(ipv4.ProtocolNumber, udp.ProtocolNumber, id, nic) != nil
					}
					if got != want {
						t.Errorf("%s: the stack finds an endpoint for remote port %d = %t, want %t", when, remote, got, want)
					}
				}
			}

			if err := eps[0].Connect(peer); err != nil {
				t.Fatalf("first Connect(): %s", err)
			}
			eps[1].SocketOptions().SetReusePort(tc.reusePort)
			if tc.ownDevice {
				setDevice(eps[1], 1)
			}
			if err := eps[1].Connect(peer); err != nil {
				t.Fatalf("second Connect(): %s", err)
			}
			check("after both Connect()", true)
			eps[0].Close()
			check("after the first Close()", true)
			eps[1].Close()
			check("after the last Close()", false)
		})
	}
}

// TestListenerTrackerUDPSequences does random operations on a UDP endpoint and
// compares the listeners with the packets that the stack delivers to it.
func TestListenerTrackerUDPSequences(t *testing.T) {
	for seed := int64(0); seed < 200; seed++ {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			testListenerTrackerUDPSequence(t, rand.New(rand.NewSource(seed)))
		})
	}
}

func testListenerTrackerUDPSequence(t *testing.T, rng *rand.Rand) {
	const port = 53
	nics := []tcpip.NICID{1, 2}
	addrs := map[tcpip.NetworkProtocolNumber]netip.Addr{
		ipv4.ProtocolNumber: netip.MustParseAddr("10.0.0.1"),
		ipv6.ProtocolNumber: netip.MustParseAddr("fd42::1"),
	}
	newStack := func() *stack.Stack {
		t.Helper()
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
		})
		t.Cleanup(s.Destroy)
		var routes []tcpip.Route
		for _, nic := range nics {
			if err := s.CreateNIC(nic, loopback.New()); err != nil {
				t.Fatalf("CreateNIC(%d): %s", nic, err)
			}
			for proto, a := range addrs {
				pa := tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: netip.PrefixFrom(a, a.BitLen())}
				if err := s.AddProtocolAddress(nic, pa, stack.AddressProperties{}); err != nil {
					t.Fatalf("AddProtocolAddress(%d, %+v): %s", nic, pa, err)
				}
			}
			routes = append(routes, tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nic}, tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nic})
		}
		s.SetRouteTable(routes)
		return s
	}

	s := newStack()
	tracker := stack.NewListenerTracker()
	s.SetListenerTracker(tracker)
	network := []tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber, ipv6.ProtocolNumber}[rng.Intn(2)]
	ep, err := s.NewEndpoint(udp.ProtocolNumber, network, new(waiter.Queue))
	if err != nil {
		t.Fatalf("NewEndpoint(): %s", err)
	}
	ep.SocketOptions().SetV6Only(network == ipv6.ProtocolNumber && rng.Intn(3) == 0)
	if err := ep.SocketOptions().SetBindToDevice(int32(rng.Intn(3))); err != nil {
		t.Fatalf("SetBindToDevice(): %s", err)
	}
	// Bind to all addresses, or to one that the endpoint supports.
	var local netip.Addr
	if rng.Intn(2) == 0 {
		local = addrs[network]
		if network == ipv6.ProtocolNumber && !ep.SocketOptions().GetV6Only() && rng.Intn(2) == 0 {
			local = netip.AddrFrom16(addrs[ipv4.ProtocolNumber].As16())
		}
	}
	if err := ep.Bind(tcpip.FullAddress{Addr: local, Port: port}); err != nil {
		t.Fatalf("Bind(%s): %s", local, err)
	}

	steps := []string{"bind to " + local.String()}
	check := func() {
		t.Helper()
		// The listeners must have exactly the NICs and IP versions for which the
		// stack finds the endpoint.
		for _, nic := range nics {
			for proto, a := range addrs {
				id := stack.TransportEndpointID{Local: netip.AddrPortFrom(a, port), Remote: netip.AddrPortFrom(a, 1000)}
				registered := s.FindTransportEndpoint(proto, udp.ProtocolNumber, id, nic) != nil
				listed := slices.ContainsFunc(tracker.Listeners(), func(l stack.Listener) bool {
					return l.Port == port && (l.NIC == 0 || l.NIC == nic) && (proto == ipv4.ProtocolNumber && l.IPv4 || proto == ipv6.ProtocolNumber && l.IPv6)
				})
				if registered != listed {
					t.Fatalf("%v: NIC %d and protocol %#x: registered = %t, but Listeners() = %+v", steps, nic, proto, registered, tracker.Listeners())
				}
			}
		}
		if ls := tracker.Listeners(); len(ls) != 1 {
			t.Fatalf("%v: got listeners %+v, want 1", steps, ls)
		}
	}
	check()
	for i := 0; i < 8; i++ {
		switch op := rng.Intn(5); op {
		case 0, 1:
			nic := rng.Intn(3)
			steps = append(steps, []string{"any device", "device 1", "device 2"}[nic])
			if err := ep.SocketOptions().SetBindToDevice(int32(nic)); err != nil {
				t.Fatalf("SetBindToDevice(%d): %s", nic, err)
			}
		case 2:
			// An IPv4 socket cannot connect to an IPv6 address.
			proto := ipv4.ProtocolNumber
			if network == ipv6.ProtocolNumber && rng.Intn(2) == 0 {
				proto = ipv6.ProtocolNumber
			}
			a := addrs[proto]
			if network == ipv6.ProtocolNumber {
				a = netip.AddrFrom16(a.As16())
			}
			steps = append(steps, "connect to "+a.String())
			if err := ep.Connect(tcpip.FullAddress{Addr: a, Port: 1000}); err != nil {
				steps = append(steps, "failed: "+err.String())
			}
		case 3:
			steps = append(steps, "disconnect")
			if err := ep.Disconnect(); err != nil {
				t.Fatalf("%v: %s", steps, err)
			}
		case 4:
			steps = append(steps, "restore")
			var buf bytes.Buffer
			if _, err := state.Save(context.Background(), &buf, s); err != nil {
				t.Fatalf("Save(): %s", err)
			}
			s = stack.New(stack.Options{})
			t.Cleanup(s.Destroy)
			if _, err := state.Load(context.Background(), &buf, s); err != nil {
				t.Fatalf("Load(): %s", err)
			}
			s.ReplaceConfig(newStack())
			tracker = stack.NewListenerTracker()
			s.SetListenerTracker(tracker)
			s.Restore()
			eps := s.RegisteredEndpoints()
			// An endpoint with both IP versions is registered for each of them.
			if len(slices.Compact(eps)) != 1 {
				t.Fatalf("%v: got endpoints %v, want one", steps, eps)
			}
			ep = eps[0].(tcpip.Endpoint)
		}
		check()
	}
}

// TestListenerTrackerTCPSequences does random operations on a TCP endpoint and
// checks that it is a listener exactly when a client can connect to it.
func TestListenerTrackerTCPSequences(t *testing.T) {
	for seed := int64(0); seed < 100; seed++ {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			testListenerTrackerTCPSequence(t, rand.New(rand.NewSource(seed)))
		})
	}
}

func testListenerTrackerTCPSequence(t *testing.T, rng *rand.Rand) {
	const (
		nicID = 1
		port  = 80
	)
	addr := netip.MustParseAddr("10.0.0.1")
	newStack := func() *stack.Stack {
		t.Helper()
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		})
		t.Cleanup(s.Destroy)
		if err := s.CreateNIC(nicID, loopback.New()); err != nil {
			t.Fatalf("CreateNIC(): %s", err)
		}
		pa := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(addr, 24)}
		if err := s.AddProtocolAddress(nicID, pa, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress(): %s", err)
		}
		s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})
		return s
	}
	newEndpoint := func(s *stack.Stack, wq *waiter.Queue) tcpip.Endpoint {
		t.Helper()
		ep, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, wq)
		if err != nil {
			t.Fatalf("NewEndpoint(): %s", err)
		}
		return ep
	}
	// canConnect returns true if the port accepts a connection.
	canConnect := func(s *stack.Stack) bool {
		t.Helper()
		var wq waiter.Queue
		client := newEndpoint(s, &wq)
		defer client.Abort()
		entry, ch := waiter.NewChannelEntry(waiter.WritableEvents | waiter.EventErr | waiter.EventHUp)
		wq.EventRegister(&entry)
		defer wq.EventUnregister(&entry)
		if err := client.Connect(tcpip.FullAddress{Addr: addr, Port: port}); err != nil {
			if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
				t.Fatalf("Connect(): %s", err)
			}
			<-ch
		}
		return tcp.EndpointState(client.State()) == tcp.StateEstablished
	}

	s := newStack()
	tracker := stack.NewListenerTracker()
	s.SetListenerTracker(tracker)
	bind := func() tcpip.Endpoint {
		t.Helper()
		ep := newEndpoint(s, new(waiter.Queue))
		if err := ep.Bind(tcpip.FullAddress{Port: port}); err != nil {
			t.Fatalf("Bind(): %s", err)
		}
		return ep
	}
	ep := bind()
	listening := false
	steps := []string{"bind"}
	for i := 0; i < 8; i++ {
		switch rng.Intn(5) {
		case 0, 1:
			steps = append(steps, "listen")
			if err := ep.Listen(100); err != nil {
				t.Fatalf("%v: %s", steps, err)
			}
			listening = true
		case 2:
			steps = append(steps, "shutdown")
			// This returns an error if the endpoint does not listen.
			_ = ep.Shutdown(tcpip.ShutdownRead)
		case 3:
			steps = append(steps, "close and bind")
			ep.Close()
			ep = bind()
			listening = false
		case 4:
			if !listening {
				// Only registered endpoints can be found after a restore.
				continue
			}
			steps = append(steps, "restore")
			var buf bytes.Buffer
			// The sentry also does this, so that no packets are processed.
			s.Pause()
			if _, err := state.Save(context.Background(), &buf, s); err != nil {
				t.Fatalf("Save(): %s", err)
			}
			s.Resume()
			s = stack.New(stack.Options{})
			t.Cleanup(s.Destroy)
			if _, err := state.Load(context.Background(), &buf, s); err != nil {
				t.Fatalf("Load(): %s", err)
			}
			s.ReplaceConfig(newStack())
			tracker = stack.NewListenerTracker()
			s.SetListenerTracker(tracker)
			s.Restore()
			tcpip.AsyncLoading.Wait()
			ep = nil
			for _, r := range s.RegisteredEndpoints() {
				if r := r.(tcpip.Endpoint); tcp.EndpointState(r.State()) == tcp.StateListen {
					ep = r
				}
			}
			if ep == nil {
				t.Fatalf("%v: no listening endpoint", steps)
			}
		}
		listed := len(tracker.Listeners()) == 1
		if got := canConnect(s); got != listed {
			t.Fatalf("%v: a client can connect = %t, but Listeners() = %+v", steps, got, tracker.Listeners())
		}
	}
}
