// Copyright 2018 The gVisor Authors.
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
	"io"
	"math"
	"math/rand"
	"net/netip"
	"strconv"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/ports"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	testDstPort = 1234
	testSrcPort = 4096
)

var (
	testDstAddrV6 = netip.MustParseAddr("a00::2")
	testSrcAddrV6 = netip.MustParseAddr("a00::1")

	testSrcAddrV4 = netip.AddrFrom4([4]byte{10, 0, 0, 1})
	testDstAddrV4 = netip.AddrFrom4([4]byte{10, 0, 0, 2})
)

type testContext struct {
	linkEps map[tcpip.NICID]*channel.Endpoint
	s       *stack.Stack
	wq      waiter.Queue
}

// newDualTestContextMultiNIC creates the testing context and also linkEpIDs NICs.
func newDualTestContextMultiNIC(t *testing.T, mtu uint32, linkEpIDs []tcpip.NICID) *testContext {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	linkEps := make(map[tcpip.NICID]*channel.Endpoint)
	for _, linkEpID := range linkEpIDs {
		channelEp := channel.New(256, mtu, "")
		if err := s.CreateNIC(linkEpID, channelEp); err != nil {
			t.Fatalf("CreateNIC failed: %s", err)
		}
		linkEps[linkEpID] = channelEp

		protocolAddrV4 := tcpip.ProtocolAddress{
			Protocol:          ipv4.ProtocolNumber,
			AddressWithPrefix: tcpip.FullPrefix(testDstAddrV4),
		}
		if err := s.AddProtocolAddress(linkEpID, protocolAddrV4, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress(%d, %+v, {}): %s", linkEpID, protocolAddrV4, err)
		}

		protocolAddrV6 := tcpip.ProtocolAddress{
			Protocol:          ipv6.ProtocolNumber,
			AddressWithPrefix: tcpip.FullPrefix(testDstAddrV6),
		}
		if err := s.AddProtocolAddress(linkEpID, protocolAddrV6, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress(%d, %+v, {}): %s", linkEpID, protocolAddrV6, err)
		}
	}

	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: 1},
		{Destination: header.IPv6EmptySubnet, NIC: 1},
	})

	return &testContext{
		s:       s,
		linkEps: linkEps,
	}
}

type headers struct {
	srcPort uint16
	dstPort uint16
}

func newPayload() []byte {
	b := make([]byte, 30+rand.Intn(100))
	for i := range b {
		b[i] = byte(rand.Intn(256))
	}
	return b
}

func (c *testContext) sendV4Packet(payload []byte, h *headers, linkEpID tcpip.NICID) {
	buf := make([]byte, header.UDPMinimumSize+header.IPv4MinimumSize+len(payload))
	payloadStart := len(buf) - len(payload)
	copy(buf[payloadStart:], payload)

	// Initialize the IP header.
	ip := header.IPv4(buf)
	ip.Encode(&header.IPv4Fields{
		TOS:         0x80,
		TotalLength: uint16(len(buf)),
		TTL:         65,
		Protocol:    uint8(udp.ProtocolNumber),
		SrcAddr:     testSrcAddrV4,
		DstAddr:     testDstAddrV4,
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	// Initialize the UDP header.
	u := header.UDP(buf[header.IPv4MinimumSize:])
	u.Encode(&header.UDPFields{
		SrcPort: h.srcPort,
		DstPort: h.dstPort,
		Length:  uint16(header.UDPMinimumSize + len(payload)),
	})

	// Calculate the UDP pseudo-header checksum.
	xsum := header.PseudoHeaderChecksum(udp.ProtocolNumber, testSrcAddrV4, testDstAddrV4, uint16(len(u)))

	// Calculate the UDP checksum and set it.
	xsum = checksum.Checksum(payload, xsum)
	u.SetChecksum(^u.CalculateChecksum(xsum))

	// Inject packet.
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(buf),
	})
	c.linkEps[linkEpID].InjectInbound(ipv4.ProtocolNumber, pkt)
}

func (c *testContext) sendV6Packet(payload []byte, h *headers, linkEpID tcpip.NICID) {
	// Allocate a buffer for data and headers.
	buf := make([]byte, header.UDPMinimumSize+header.IPv6MinimumSize+len(payload))
	copy(buf[len(buf)-len(payload):], payload)

	// Initialize the IP header.
	ip := header.IPv6(buf)
	ip.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(header.UDPMinimumSize + len(payload)),
		TransportProtocol: udp.ProtocolNumber,
		HopLimit:          65,
		SrcAddr:           testSrcAddrV6,
		DstAddr:           testDstAddrV6,
	})

	// Initialize the UDP header.
	u := header.UDP(buf[header.IPv6MinimumSize:])
	u.Encode(&header.UDPFields{
		SrcPort: h.srcPort,
		DstPort: h.dstPort,
		Length:  uint16(header.UDPMinimumSize + len(payload)),
	})

	// Calculate the UDP pseudo-header checksum.
	xsum := header.PseudoHeaderChecksum(udp.ProtocolNumber, testSrcAddrV6, testDstAddrV6, uint16(len(u)))

	// Calculate the UDP checksum and set it.
	xsum = checksum.Checksum(payload, xsum)
	u.SetChecksum(^u.CalculateChecksum(xsum))

	// Inject packet.
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(buf),
	})
	c.linkEps[linkEpID].InjectInbound(ipv6.ProtocolNumber, pkt)
}

func TestTransportDemuxerRegister(t *testing.T) {
	for _, test := range []struct {
		name  string
		proto tcpip.NetworkProtocolNumber
		want  tcpip.Error
	}{
		{"failure", ipv6.ProtocolNumber, &tcpip.ErrUnknownProtocol{}},
		{"success", ipv4.ProtocolNumber, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
			})
			var wq waiter.Queue
			ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
			if err != nil {
				t.Fatal(err)
			}
			tEP, ok := ep.(stack.TransportEndpoint)
			if !ok {
				t.Fatalf("%T does not implement stack.TransportEndpoint", ep)
			}
			if got, want := s.RegisterTransportEndpoint([]tcpip.NetworkProtocolNumber{test.proto}, udp.ProtocolNumber, stack.TransportEndpointID{}, tEP, ports.Flags{}, 0), test.want; got != want {
				t.Fatalf("s.RegisterTransportEndpoint(...) = %s, want %s", got, want)
			}
		})
	}
}

func TestTransportDemuxerRegisterMultiple(t *testing.T) {
	type test struct {
		flags ports.Flags
		want  tcpip.Error
	}
	for _, subtest := range []struct {
		name  string
		tests []test
	}{
		{"zeroFlags", []test{
			{ports.Flags{}, nil},
			{ports.Flags{}, &tcpip.ErrPortInUse{}},
		}},
		{"multibindFlags", []test{
			// Allow multiple registrations same TransportEndpointID with multibind flags.
			{ports.Flags{LoadBalanced: true, MostRecent: true}, nil},
			{ports.Flags{LoadBalanced: true, MostRecent: true}, nil},
			// Disallow registration w/same ID for a non-multibindflag.
			{ports.Flags{TupleOnly: true}, &tcpip.ErrPortInUse{}},
		}},
	} {
		t.Run(subtest.name, func(t *testing.T) {
			s := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
			})
			var eps []tcpip.Endpoint
			for idx, test := range subtest.tests {
				var wq waiter.Queue
				ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
				if err != nil {
					t.Fatal(err)
				}
				eps = append(eps, ep)
				tEP, ok := ep.(stack.TransportEndpoint)
				if !ok {
					t.Fatalf("%T does not implement stack.TransportEndpoint", ep)
				}
				id := stack.TransportEndpointID{Local: netip.AddrPortFrom(netip.Addr{}, 1)}
				if got, want := s.RegisterTransportEndpoint([]tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber}, udp.ProtocolNumber, id, tEP, test.flags, 0), test.want; got != want {
					t.Fatalf("test index: %d, s.RegisterTransportEndpoint(ipv4.ProtocolNumber, udp.ProtocolNumber, _, _, %+v, 0) = %s, want %s", idx, test.flags, got, want)
				}
			}
			for _, ep := range eps {
				ep.Close()
			}
		})
	}
}

// TCP local-only endpoints with overlapping addresses or devices must conflict
// unless they share a multibind flag, while disjoint addresses, disjoint
// devices, connected 4-tuples, and UDP endpoints must not conflict.
func TestTransportDemuxerLocalOnlyConflicts(t *testing.T) {
	newEP := func(t *testing.T, s *stack.Stack, proto tcpip.TransportProtocolNumber) (tcpip.Endpoint, stack.TransportEndpoint) {
		t.Helper()
		var wq waiter.Queue
		ep, err := s.NewEndpoint(proto, ipv4.ProtocolNumber, &wq)
		if err != nil {
			t.Fatalf("NewEndpoint failed: %s", err)
		}
		tEP, ok := ep.(stack.TransportEndpoint)
		if !ok {
			t.Fatalf("%T does not implement stack.TransportEndpoint", ep)
		}
		return ep, tEP
	}

	protos := []tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber}
	spec1 := stack.TransportEndpointID{Local: netip.AddrPortFrom(testSrcAddrV4, testDstPort)}
	spec2 := stack.TransportEndpointID{Local: netip.AddrPortFrom(testDstAddrV4, testDstPort)}
	wild := stack.TransportEndpointID{Local: netip.AddrPortFrom(netip.Addr{}, testDstPort)}
	conn := stack.TransportEndpointID{
		Local:  netip.AddrPortFrom(testDstAddrV4, testDstPort),
		Remote: netip.AddrPortFrom(testSrcAddrV4, testSrcPort),
	}
	tupleOnly := ports.Flags{TupleOnly: true}
	reusePort := ports.Flags{TupleOnly: true, LoadBalanced: true}
	mostRecent := ports.Flags{MostRecent: true}

	assertPortInUse := func(t *testing.T, desc string, err tcpip.Error) {
		t.Helper()
		if _, ok := err.(*tcpip.ErrPortInUse); !ok {
			t.Fatalf("%s = %v, want *tcpip.ErrPortInUse", desc, err)
		}
	}

	t.Run("SpecificBlocksWildcardAndReleasesOnUnregister", func(t *testing.T) {
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		})
		defer s.Destroy()

		ep1, tEP1 := newEP(t, s, tcp.ProtocolNumber)
		defer ep1.Close()
		ep2, tEP2 := newEP(t, s, tcp.ProtocolNumber)
		defer ep2.Close()

		if err := s.RegisterTransportEndpoint(protos, tcp.ProtocolNumber, spec1, tEP1, tupleOnly, 0); err != nil {
			t.Fatalf("RegisterTransportEndpoint(spec1) = %s, want nil", err)
		}
		assertPortInUse(t, "CheckRegisterTransportEndpoint(wild)", s.CheckRegisterTransportEndpoint(protos, tcp.ProtocolNumber, wild, tupleOnly, 0))
		assertPortInUse(t, "RegisterTransportEndpoint(wild)", s.RegisterTransportEndpoint(protos, tcp.ProtocolNumber, wild, tEP2, tupleOnly, 0))
		// Disjoint specific IP and connected 4-tuple must still succeed.
		if err := s.CheckRegisterTransportEndpoint(protos, tcp.ProtocolNumber, spec2, tupleOnly, 0); err != nil {
			t.Fatalf("CheckRegisterTransportEndpoint(spec2) = %s, want nil", err)
		}
		if err := s.CheckRegisterTransportEndpoint(protos, tcp.ProtocolNumber, conn, tupleOnly, 0); err != nil {
			t.Fatalf("CheckRegisterTransportEndpoint(conn) = %s, want nil", err)
		}

		// After unregistering spec1, wildcard must succeed.
		s.UnregisterTransportEndpoint(protos, tcp.ProtocolNumber, spec1, tEP1, tupleOnly, 0)
		if err := s.CheckRegisterTransportEndpoint(protos, tcp.ProtocolNumber, wild, tupleOnly, 0); err != nil {
			t.Fatalf("CheckRegisterTransportEndpoint(wild) after unregister = %s, want nil", err)
		}
		if err := s.RegisterTransportEndpoint(protos, tcp.ProtocolNumber, wild, tEP2, tupleOnly, 0); err != nil {
			t.Fatalf("RegisterTransportEndpoint(wild) after unregister = %s, want nil", err)
		}
	})

	t.Run("WildcardBlocksSpecific", func(t *testing.T) {
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		})
		defer s.Destroy()

		ep1, tEP1 := newEP(t, s, tcp.ProtocolNumber)
		defer ep1.Close()
		ep2, tEP2 := newEP(t, s, tcp.ProtocolNumber)
		defer ep2.Close()

		if err := s.RegisterTransportEndpoint(protos, tcp.ProtocolNumber, wild, tEP1, tupleOnly, 0); err != nil {
			t.Fatalf("RegisterTransportEndpoint(wild) = %s, want nil", err)
		}
		assertPortInUse(t, "CheckRegisterTransportEndpoint(spec1)", s.CheckRegisterTransportEndpoint(protos, tcp.ProtocolNumber, spec1, tupleOnly, 0))
		assertPortInUse(t, "RegisterTransportEndpoint(spec1)", s.RegisterTransportEndpoint(protos, tcp.ProtocolNumber, spec1, tEP2, tupleOnly, 0))
	})

	t.Run("ReusePortAndUDPExemption", func(t *testing.T) {
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		})
		defer s.Destroy()

		ep1, tEP1 := newEP(t, s, tcp.ProtocolNumber)
		defer ep1.Close()
		ep2, tEP2 := newEP(t, s, tcp.ProtocolNumber)
		defer ep2.Close()
		ep3, tEP3 := newEP(t, s, tcp.ProtocolNumber)
		defer ep3.Close()

		if err := s.RegisterTransportEndpoint(protos, tcp.ProtocolNumber, spec1, tEP1, reusePort, 0); err != nil {
			t.Fatalf("RegisterTransportEndpoint(spec1, reusePort) = %s, want nil", err)
		}
		assertPortInUse(t, "CheckRegisterTransportEndpoint(wild, tupleOnly)", s.CheckRegisterTransportEndpoint(protos, tcp.ProtocolNumber, wild, tupleOnly, 0))
		if err := s.RegisterTransportEndpoint(protos, tcp.ProtocolNumber, spec2, tEP2, tupleOnly, 0); err != nil {
			t.Fatalf("RegisterTransportEndpoint(spec2, tupleOnly) = %s, want nil", err)
		}
		// Wildcard with LoadBalanced conflicts with spec2 which lacks LoadBalanced.
		assertPortInUse(t, "CheckRegisterTransportEndpoint(wild, reusePort) with non-reusePort spec2", s.CheckRegisterTransportEndpoint(protos, tcp.ProtocolNumber, wild, reusePort, 0))
		s.UnregisterTransportEndpoint(protos, tcp.ProtocolNumber, spec2, tEP2, tupleOnly, 0)
		if err := s.RegisterTransportEndpoint(protos, tcp.ProtocolNumber, wild, tEP3, reusePort, 0); err != nil {
			t.Fatalf("RegisterTransportEndpoint(wild, reusePort) = %s, want nil", err)
		}

		// UDP bind conflicts are checked by PortManager; demuxer does not reject
		// cross-address or cross-device UDP re-registrations (e.g. on disconnect).
		s2 := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
		})
		defer s2.Destroy()
		u1, tu1 := newEP(t, s2, udp.ProtocolNumber)
		defer u1.Close()
		u2, tu2 := newEP(t, s2, udp.ProtocolNumber)
		defer u2.Close()
		if err := s2.RegisterTransportEndpoint(protos, udp.ProtocolNumber, wild, tu1, mostRecent, 0); err != nil {
			t.Fatalf("RegisterTransportEndpoint(wild, mostRecent) = %s, want nil", err)
		}
		if err := s2.RegisterTransportEndpoint(protos, udp.ProtocolNumber, spec1, tu2, ports.Flags{}, 0); err != nil {
			t.Fatalf("RegisterTransportEndpoint(spec1, empty flags) = %s, want nil", err)
		}
	})

	t.Run("BindToDeviceConflicts", func(t *testing.T) {
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		})
		defer s.Destroy()

		ep1, tEP1 := newEP(t, s, tcp.ProtocolNumber)
		defer ep1.Close()
		ep2, tEP2 := newEP(t, s, tcp.ProtocolNumber)
		defer ep2.Close()

		if err := s.RegisterTransportEndpoint(protos, tcp.ProtocolNumber, wild, tEP1, tupleOnly, 1); err != nil {
			t.Fatalf("RegisterTransportEndpoint(dev=1) = %s, want nil", err)
		}
		assertPortInUse(t, "CheckRegisterTransportEndpoint(dev=0)", s.CheckRegisterTransportEndpoint(protos, tcp.ProtocolNumber, wild, tupleOnly, 0))
		assertPortInUse(t, "CheckRegisterTransportEndpoint(spec1, dev=0)", s.CheckRegisterTransportEndpoint(protos, tcp.ProtocolNumber, spec1, tupleOnly, 0))
		// Disjoint non-zero NIC does not conflict.
		if err := s.RegisterTransportEndpoint(protos, tcp.ProtocolNumber, wild, tEP2, tupleOnly, 2); err != nil {
			t.Fatalf("RegisterTransportEndpoint(dev=2) = %s, want nil", err)
		}
		// Connected 4-tuple also enforces NIC 0 vs specific NIC conflict.
		ep3, tEP3 := newEP(t, s, tcp.ProtocolNumber)
		defer ep3.Close()
		ep4, tEP4 := newEP(t, s, tcp.ProtocolNumber)
		defer ep4.Close()
		if err := s.RegisterTransportEndpoint(protos, tcp.ProtocolNumber, conn, tEP3, tupleOnly, 1); err != nil {
			t.Fatalf("RegisterTransportEndpoint(conn, dev=1) = %s, want nil", err)
		}
		assertPortInUse(t, "RegisterTransportEndpoint(conn, dev=0)", s.RegisterTransportEndpoint(protos, tcp.ProtocolNumber, conn, tEP4, tupleOnly, 0))
		if err := s.RegisterTransportEndpoint(protos, tcp.ProtocolNumber, conn, tEP4, tupleOnly, 2); err != nil {
			t.Fatalf("RegisterTransportEndpoint(conn, dev=2) = %s, want nil", err)
		}
	})

	t.Run("ConnectedDoesNotBlockLocalOnly", func(t *testing.T) {
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		})
		defer s.Destroy()

		ep1, tEP1 := newEP(t, s, tcp.ProtocolNumber)
		defer ep1.Close()
		ep2, tEP2 := newEP(t, s, tcp.ProtocolNumber)
		defer ep2.Close()

		if err := s.RegisterTransportEndpoint(protos, tcp.ProtocolNumber, conn, tEP1, tupleOnly, 0); err != nil {
			t.Fatalf("RegisterTransportEndpoint(conn) = %s, want nil", err)
		}
		if err := s.RegisterTransportEndpoint(protos, tcp.ProtocolNumber, wild, tEP2, tupleOnly, 0); err != nil {
			t.Fatalf("RegisterTransportEndpoint(wild) with connected = %s, want nil", err)
		}
	})
}

// Rebuilding the local-only port index in afterLoad preserves wildcard vs.
// specific-address conflict checks across stack save/restore.
func TestTransportDemuxerLocalOnlyRestore(t *testing.T) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	defer s.Destroy()

	var wq waiter.Queue
	ep, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint failed: %s", err)
	}
	defer ep.Close()
	tEP, ok := ep.(stack.TransportEndpoint)
	if !ok {
		t.Fatalf("%T does not implement stack.TransportEndpoint", ep)
	}

	protos := []tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber}
	spec := stack.TransportEndpointID{Local: netip.AddrPortFrom(testSrcAddrV4, testDstPort)}
	wild := stack.TransportEndpointID{Local: netip.AddrPortFrom(netip.Addr{}, testDstPort)}
	tupleOnly := ports.Flags{TupleOnly: true}

	if err := s.RegisterTransportEndpoint(protos, tcp.ProtocolNumber, spec, tEP, tupleOnly, 0); err != nil {
		t.Fatalf("RegisterTransportEndpoint(spec) = %s, want nil", err)
	}

	var buf bytes.Buffer
	if _, err := state.Save(context.Background(), &buf, s); err != nil {
		t.Fatalf("state.Save: %s", err)
	}

	restored := stack.New(stack.Options{})
	defer restored.Destroy()
	if _, err := state.Load(context.Background(), &buf, restored); err != nil {
		t.Fatalf("state.Load: %s", err)
	}

	if err := restored.CheckRegisterTransportEndpoint(protos, tcp.ProtocolNumber, wild, tupleOnly, 0); err == nil {
		t.Fatalf("restored CheckRegisterTransportEndpoint(wild) = nil, want *tcpip.ErrPortInUse")
	} else if _, ok := err.(*tcpip.ErrPortInUse); !ok {
		t.Fatalf("restored CheckRegisterTransportEndpoint(wild) = %v, want *tcpip.ErrPortInUse", err)
	}
	var wq2 waiter.Queue
	ep2, err := restored.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq2)
	if err != nil {
		t.Fatalf("restored NewEndpoint failed: %s", err)
	}
	defer ep2.Close()
	if err := restored.RegisterTransportEndpoint(protos, tcp.ProtocolNumber, wild, ep2.(stack.TransportEndpoint), tupleOnly, 0); err == nil {
		t.Fatalf("restored RegisterTransportEndpoint(wild) = nil, want *tcpip.ErrPortInUse")
	} else if _, ok := err.(*tcpip.ErrPortInUse); !ok {
		t.Fatalf("restored RegisterTransportEndpoint(wild) = %v, want *tcpip.ErrPortInUse", err)
	}
}

// TestBindToDeviceDistribution injects varied packets on input devices and checks that
// the distribution of packets received matches expectations.
func TestBindToDeviceDistribution(t *testing.T) {
	type endpointSockopts struct {
		reuse        bool
		bindToDevice tcpip.NICID
	}
	tcs := []struct {
		name string
		// endpoints will received the inject packets.
		endpoints []endpointSockopts
		// wantDistributions is the want ratio of packets received on each
		// endpoint for each NIC on which packets are injected.
		wantDistributions map[tcpip.NICID][]float64
	}{
		{
			name: "BindPortReuse",
			// 5 endpoints that all have reuse set.
			endpoints: []endpointSockopts{
				{reuse: true, bindToDevice: 0},
				{reuse: true, bindToDevice: 0},
				{reuse: true, bindToDevice: 0},
				{reuse: true, bindToDevice: 0},
				{reuse: true, bindToDevice: 0},
			},
			wantDistributions: map[tcpip.NICID][]float64{
				// Injected packets on dev0 get distributed evenly.
				1: {0.2, 0.2, 0.2, 0.2, 0.2},
			},
		},
		{
			name: "BindToDevice",
			// 3 endpoints with various bindings.
			endpoints: []endpointSockopts{
				{reuse: false, bindToDevice: 1},
				{reuse: false, bindToDevice: 2},
				{reuse: false, bindToDevice: 3},
			},
			wantDistributions: map[tcpip.NICID][]float64{
				// Injected packets on dev0 go only to the endpoint bound to dev0.
				1: {1, 0, 0},
				// Injected packets on dev1 go only to the endpoint bound to dev1.
				2: {0, 1, 0},
				// Injected packets on dev2 go only to the endpoint bound to dev2.
				3: {0, 0, 1},
			},
		},
		{
			name: "ReuseAndBindToDevice",
			// 6 endpoints with various bindings.
			endpoints: []endpointSockopts{
				{reuse: true, bindToDevice: 1},
				{reuse: true, bindToDevice: 1},
				{reuse: true, bindToDevice: 2},
				{reuse: true, bindToDevice: 2},
				{reuse: true, bindToDevice: 2},
				{reuse: true, bindToDevice: 0},
			},
			wantDistributions: map[tcpip.NICID][]float64{
				// Injected packets on dev0 get distributed among endpoints bound to
				// dev0.
				1: {0.5, 0.5, 0, 0, 0, 0},
				// Injected packets on dev1 get distributed among endpoints bound to
				// dev1 or unbound.
				2: {0, 0, 1. / 3, 1. / 3, 1. / 3, 0},
				// Injected packets on dev999 go only to the unbound.
				1000: {0, 0, 0, 0, 0, 1},
			},
		},
	}
	protos := map[string]tcpip.NetworkProtocolNumber{
		"IPv4": ipv4.ProtocolNumber,
		"IPv6": ipv6.ProtocolNumber,
	}

	for _, test := range tcs {
		for protoName, protoNum := range protos {
			for device, wantDistribution := range test.wantDistributions {
				t.Run(test.name+protoName+"-"+strconv.Itoa(int(device)), func(t *testing.T) {
					// Create the NICs.
					var devices []tcpip.NICID
					for d := range test.wantDistributions {
						devices = append(devices, d)
					}
					c := newDualTestContextMultiNIC(t, defaultMTU, devices)

					// Create endpoints and bind each to a NIC, sometimes reusing ports.
					eps := make(map[tcpip.Endpoint]int)
					pollChannel := make(chan tcpip.Endpoint)
					for i, endpoint := range test.endpoints {
						// Try to receive the data.
						wq := waiter.Queue{}
						we, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
						wq.EventRegister(&we)
						t.Cleanup(func() {
							wq.EventUnregister(&we)
							close(ch)
						})

						var err tcpip.Error
						ep, err := c.s.NewEndpoint(udp.ProtocolNumber, protoNum, &wq)
						if err != nil {
							t.Fatalf("NewEndpoint failed: %s", err)
						}
						t.Cleanup(ep.Close)
						eps[ep] = i

						go func(ep tcpip.Endpoint) {
							for range ch {
								pollChannel <- ep
							}
						}(ep)

						ep.SocketOptions().SetReusePort(endpoint.reuse)
						if err := ep.SocketOptions().SetBindToDevice(int32(endpoint.bindToDevice)); err != nil {
							t.Fatalf("SetSockOpt(&%T(%d)) on endpoint %d failed: %s", endpoint.bindToDevice, endpoint.bindToDevice, i, err)
						}

						var dstAddr netip.Addr
						switch protoNum {
						case ipv4.ProtocolNumber:
							dstAddr = testDstAddrV4
						case ipv6.ProtocolNumber:
							dstAddr = testDstAddrV6
						default:
							t.Fatalf("unexpected protocol number: %d", protoNum)
						}
						if err := ep.Bind(tcpip.FullAddress{Addr: dstAddr, Port: testDstPort}); err != nil {
							t.Fatalf("ep.Bind(...) on endpoint %d failed: %s", i, err)
						}
					}

					// Repeated packets check flow affinity, not hash distribution.
					// Send two packets per source port to cover more distinct flows.
					npackets := 10_000
					nports := npackets / 2
					if got, want := len(test.endpoints), len(wantDistribution); got != want {
						t.Fatalf("got len(test.endpoints) = %d, want %d", got, want)
					}
					endpoints := make(map[uint16]tcpip.Endpoint)
					stats := make(map[tcpip.Endpoint]int)
					for i := 0; i < npackets; i++ {
						// Send a packet.
						port := uint16(i % nports)
						payload := newPayload()
						hdrs := &headers{
							srcPort: testSrcPort + port,
							dstPort: testDstPort,
						}
						switch protoNum {
						case ipv4.ProtocolNumber:
							c.sendV4Packet(payload, hdrs, device)
						case ipv6.ProtocolNumber:
							c.sendV6Packet(payload, hdrs, device)
						default:
							t.Fatalf("unexpected protocol number: %d", protoNum)
						}

						ep := <-pollChannel
						if _, err := ep.Read(io.Discard, tcpip.ReadOptions{}); err != nil {
							t.Fatalf("Read on endpoint %d failed: %s", eps[ep], err)
						}
						stats[ep]++
						if i < nports {
							endpoints[uint16(i)] = ep
						} else {
							// Check that all packets from one client are handled by the same
							// socket.
							if want, got := endpoints[port], ep; want != got {
								t.Fatalf("Packet sent on port %d expected on endpoint %d but received on endpoint %d", port, eps[want], eps[got])
							}
						}
					}

					// Check that a packet distribution is as expected.
					for ep, i := range eps {
						wantRatio := wantDistribution[i]
						wantRecv := wantRatio * float64(npackets)
						actualRecv := stats[ep]
						actualRatio := float64(stats[ep]) / float64(npackets)
						// Allow a five-percentage-point deviation.
						if math.Abs(actualRatio-wantRatio) > 0.05 {
							t.Errorf("want about %.0f%% (%.0f of %d) packets to arrive on endpoint %d, got %.0f%% (%d of %d)", wantRatio*100, wantRecv, npackets, i, actualRatio*100, actualRecv, npackets)
						}
					}
				})
			}
		}
	}
}
