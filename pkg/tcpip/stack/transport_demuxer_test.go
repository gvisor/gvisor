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
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net/netip"
	"strconv"
	"testing"

	"github.com/google/go-cmp/cmp"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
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

// TestTransportDemuxerRegisterUnsupported checks that an endpoint is not
// registered for lists of network protocols that are not supported.
func TestTransportDemuxerRegisterUnsupported(t *testing.T) {
	for _, test := range []struct {
		name      string
		netProtos []tcpip.NetworkProtocolNumber
	}{
		{name: "None"},
		{
			name:      "Duplicate",
			netProtos: []tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber, ipv4.ProtocolNumber},
		},
		{
			name:      "Three",
			netProtos: []tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber, ipv6.ProtocolNumber, header.ARPProtocolNumber},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := newDualTestContextMultiNIC(t, defaultMTU, nil)
			id := stack.TransportEndpointID{Local: netip.AddrPortFrom(netip.Addr{}, testDstPort)}
			want := tcpip.Error(&tcpip.ErrNotSupported{})
			err := c.s.CheckRegisterTransportEndpoint(test.netProtos, udp.ProtocolNumber, id, ports.Flags{}, 0)
			if diff := cmp.Diff(want, err); diff != "" {
				t.Errorf("CheckRegisterTransportEndpoint(%v) mismatch (-want +got):\n%s", test.netProtos, diff)
			}
			var ep countingTransportEndpoint
			err = c.s.RegisterTransportEndpoint(test.netProtos, udp.ProtocolNumber, id, &ep, ports.Flags{}, 0)
			if diff := cmp.Diff(want, err); diff != "" {
				t.Errorf("RegisterTransportEndpoint(%v) mismatch (-want +got):\n%s", test.netProtos, diff)
			}

			// This fails if the endpoint is registered for either protocol.
			dual := []tcpip.NetworkProtocolNumber{ipv6.ProtocolNumber, ipv4.ProtocolNumber}
			if err := c.s.RegisterTransportEndpoint(dual, udp.ProtocolNumber, id, &ep, ports.Flags{}, 0); err != nil {
				t.Errorf("RegisterTransportEndpoint(%v) = %s", dual, err)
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

// countingTransportEndpoint counts the packets that it receives.
type countingTransportEndpoint struct {
	packets int
	errors  int
}

// HandlePacket implements stack.TransportEndpoint.HandlePacket.
func (e *countingTransportEndpoint) HandlePacket(stack.TransportEndpointID, *stack.PacketBuffer) {
	e.packets++
}

// HandleError implements stack.TransportEndpoint.HandleError.
func (e *countingTransportEndpoint) HandleError(stack.TransportError, *stack.PacketBuffer) {
	e.errors++
}

// Abort implements stack.TransportEndpoint.Abort.
func (*countingTransportEndpoint) Abort() {}

// Wait implements stack.TransportEndpoint.Wait.
func (*countingTransportEndpoint) Wait() {}

// demuxRegistration is an endpoint for TestDeliverNICFallback to register.
type demuxRegistration struct {
	netProtos    []tcpip.NetworkProtocolNumber
	id           stack.TransportEndpointID
	flags        ports.Flags
	bindToDevice tcpip.NICID
}

// TestDeliverNICFallback checks which endpoint gets a packet when some of the
// endpoints that match it are bound to another device.
func TestDeliverNICFallback(t *testing.T) {
	v4 := []tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber}
	v6 := []tcpip.NetworkProtocolNumber{ipv6.ProtocolNumber}
	dual := []tcpip.NetworkProtocolNumber{ipv6.ProtocolNumber, ipv4.ProtocolNumber}
	exactV4 := stack.TransportEndpointID{
		Local:  netip.AddrPortFrom(testDstAddrV4, testDstPort),
		Remote: netip.AddrPortFrom(testSrcAddrV4, testSrcPort),
	}
	exactV6 := stack.TransportEndpointID{
		Local:  netip.AddrPortFrom(testDstAddrV6, testDstPort),
		Remote: netip.AddrPortFrom(testSrcAddrV6, testSrcPort),
	}
	localV4 := stack.TransportEndpointID{Local: netip.AddrPortFrom(testDstAddrV4, testDstPort)}
	wildcard := stack.TransportEndpointID{Local: netip.AddrPortFrom(netip.Addr{}, testDstPort)}

	for _, test := range []struct {
		name     string
		netProto tcpip.NetworkProtocolNumber
		regs     []demuxRegistration
		nicID    tcpip.NICID
		// want is the index in regs of the endpoint that gets the packet,
		// or -1 if no endpoint gets it.
		want int
	}{
		{
			name:     "ExactOnOtherNIC",
			netProto: ipv4.ProtocolNumber,
			regs:     []demuxRegistration{{netProtos: v4, id: exactV4, bindToDevice: 2}, {netProtos: v4, id: wildcard}},
			nicID:    1,
			want:     1,
		},
		{
			name:     "ExactOnPacketNIC",
			netProto: ipv4.ProtocolNumber,
			regs:     []demuxRegistration{{netProtos: v4, id: exactV4, bindToDevice: 2}, {netProtos: v4, id: wildcard}},
			nicID:    2,
			want:     0,
		},
		{
			name:     "IPv6ExactOnOtherNIC",
			netProto: ipv6.ProtocolNumber,
			regs:     []demuxRegistration{{netProtos: v6, id: exactV6, bindToDevice: 2}, {netProtos: v6, id: wildcard}},
			nicID:    1,
			want:     1,
		},
		{
			name:     "DualStackWildcard",
			netProto: ipv4.ProtocolNumber,
			regs:     []demuxRegistration{{netProtos: v4, id: exactV4, bindToDevice: 2}, {netProtos: dual, id: wildcard}},
			nicID:    1,
			want:     1,
		},
		{
			name:     "UnboundBestMatchWins",
			netProto: ipv4.ProtocolNumber,
			regs:     []demuxRegistration{{netProtos: v4, id: exactV4}, {netProtos: v4, id: wildcard, bindToDevice: 1}},
			nicID:    1,
			want:     0,
		},
		{
			name:     "AllOnOtherNIC",
			netProto: ipv4.ProtocolNumber,
			regs:     []demuxRegistration{{netProtos: v4, id: exactV4, bindToDevice: 2}, {netProtos: v4, id: wildcard, bindToDevice: 2}},
			nicID:    1,
			want:     -1,
		},
		{
			name:     "ReusePortGroupOnOtherNIC",
			netProto: ipv4.ProtocolNumber,
			regs: []demuxRegistration{
				{netProtos: v4, id: localV4, flags: ports.Flags{LoadBalanced: true}, bindToDevice: 2},
				{netProtos: v4, id: localV4, flags: ports.Flags{LoadBalanced: true}, bindToDevice: 2},
				{netProtos: v4, id: wildcard},
			},
			nicID: 1,
			want:  2,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := newDualTestContextMultiNIC(t, defaultMTU, []tcpip.NICID{1, 2})
			eps := make([]countingTransportEndpoint, len(test.regs))
			for i, reg := range test.regs {
				if err := c.s.RegisterTransportEndpoint(reg.netProtos, udp.ProtocolNumber, reg.id, &eps[i], reg.flags, reg.bindToDevice); err != nil {
					t.Fatalf("RegisterTransportEndpoint(%+v) = %s", reg, err)
				}
			}

			id := exactV4
			if test.netProto == ipv6.ProtocolNumber {
				id = exactV6
			}
			var want stack.TransportEndpoint
			if test.want >= 0 {
				want = &eps[test.want]
			}
			if got := c.s.FindTransportEndpoint(test.netProto, udp.ProtocolNumber, id, test.nicID); got != want {
				t.Errorf("FindTransportEndpoint(%d, _, %+v, %d) = %p, want %p", test.netProto, id, test.nicID, got, want)
			}

			unknownPortErrors := c.s.Stats().UDP.UnknownPortErrors.Value()
			h := headers{srcPort: testSrcPort, dstPort: testDstPort}
			if test.netProto == ipv6.ProtocolNumber {
				c.sendV6Packet(newPayload(), &h, test.nicID)
			} else {
				c.sendV4Packet(newPayload(), &h, test.nicID)
			}
			for i := range eps {
				wantPackets := 0
				if i == test.want {
					wantPackets = 1
				}
				if eps[i].packets != wantPackets {
					t.Errorf("endpoint %d got %d packets, want %d", i, eps[i].packets, wantPackets)
				}
			}
			wantUnknownPortErrors := unknownPortErrors
			if test.want < 0 {
				wantUnknownPortErrors++
			}
			if got := c.s.Stats().UDP.UnknownPortErrors.Value(); got != wantUnknownPortErrors {
				t.Errorf("got UnknownPortErrors = %d, want %d", got, wantUnknownPortErrors)
			}
		})
	}
}

// sendV4PortUnreachable injects into linkEP an ICMPv4 port unreachable error
// for a trans packet that was sent from testDstAddrV4:testDstPort to
// testSrcAddrV4:testSrcPort.
func sendV4PortUnreachable(linkEP *channel.Endpoint, trans tcpip.TransportProtocolNumber) {
	const transportBytes = 8
	buf := make([]byte, header.IPv4MinimumSize+header.ICMPv4MinimumSize+header.IPv4MinimumSize+transportBytes)

	ip := header.IPv4(buf)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(buf)),
		TTL:         65,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     testSrcAddrV4,
		DstAddr:     testDstAddrV4,
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	icmp := header.ICMPv4(buf[header.IPv4MinimumSize:])
	icmp.SetType(header.ICMPv4DstUnreachable)
	icmp.SetCode(header.ICMPv4PortUnreachable)

	inner := header.IPv4(icmp[header.ICMPv4MinimumSize:])
	inner.Encode(&header.IPv4Fields{
		TotalLength: uint16(header.IPv4MinimumSize + transportBytes),
		TTL:         65,
		Protocol:    uint8(trans),
		SrcAddr:     testDstAddrV4,
		DstAddr:     testSrcAddrV4,
	})
	inner.SetChecksum(^inner.CalculateChecksum())
	// Both TCP and UDP start with the source and destination ports.
	transHdr := inner[header.IPv4MinimumSize:]
	binary.BigEndian.PutUint16(transHdr, testDstPort)
	binary.BigEndian.PutUint16(transHdr[2:], testSrcPort)

	icmp.SetChecksum(0)
	icmp.SetChecksum(^checksum.Checksum(icmp, 0))

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(buf),
	})
	linkEP.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
}

// TestDeliverErrorNICFallback checks which endpoint gets an ICMP error when
// the endpoint that matches it best is bound to another device.
func TestDeliverErrorNICFallback(t *testing.T) {
	exact := stack.TransportEndpointID{
		Local:  netip.AddrPortFrom(testDstAddrV4, testDstPort),
		Remote: netip.AddrPortFrom(testSrcAddrV4, testSrcPort),
	}
	wildcard := stack.TransportEndpointID{Local: netip.AddrPortFrom(netip.Addr{}, testDstPort)}

	for _, test := range []struct {
		name  string
		trans tcpip.TransportProtocolNumber
		nicID tcpip.NICID
		// noExact is true if there is no exact endpoint.
		noExact bool
		// wantWildcard and wantExact are the number of errors that the
		// wildcard and the exact endpoint get.
		wantWildcard int
		wantExact    int
	}{
		{name: "UDPOnOtherNIC", trans: udp.ProtocolNumber, nicID: 1, wantWildcard: 1},
		{name: "UDPOnExactNIC", trans: udp.ProtocolNumber, nicID: 2, wantExact: 1},
		// A TCP error is never delivered to a less specific endpoint, such as
		// a listener.
		{name: "TCPOnOtherNIC", trans: tcp.ProtocolNumber, nicID: 1},
		{name: "TCPNoExact", trans: tcp.ProtocolNumber, nicID: 1, noExact: true},
		{name: "TCPOnExactNIC", trans: tcp.ProtocolNumber, nicID: 2, wantExact: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol, tcp.NewProtocol},
			})
			defer s.Destroy()
			linkEPs := make(map[tcpip.NICID]*channel.Endpoint)
			for _, nicID := range []tcpip.NICID{1, 2} {
				linkEPs[nicID] = channel.New(1, defaultMTU, "")
				if err := s.CreateNIC(nicID, linkEPs[nicID]); err != nil {
					t.Fatalf("CreateNIC(%d, _) = %s", nicID, err)
				}
				protocolAddr := tcpip.ProtocolAddress{
					Protocol:          ipv4.ProtocolNumber,
					AddressWithPrefix: tcpip.FullPrefix(testDstAddrV4),
				}
				if err := s.AddProtocolAddress(nicID, protocolAddr, stack.AddressProperties{}); err != nil {
					t.Fatalf("AddProtocolAddress(%d, %+v, {}) = %s", nicID, protocolAddr, err)
				}
			}

			netProtos := []tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber}
			var wildcardEP, exactEP countingTransportEndpoint
			if err := s.RegisterTransportEndpoint(netProtos, test.trans, wildcard, &wildcardEP, ports.Flags{}, 0); err != nil {
				t.Fatalf("RegisterTransportEndpoint(%+v) = %s", wildcard, err)
			}
			if !test.noExact {
				if err := s.RegisterTransportEndpoint(netProtos, test.trans, exact, &exactEP, ports.Flags{}, 2); err != nil {
					t.Fatalf("RegisterTransportEndpoint(%+v) = %s", exact, err)
				}
			}

			sendV4PortUnreachable(linkEPs[test.nicID], test.trans)
			if wildcardEP.errors != test.wantWildcard || exactEP.errors != test.wantExact {
				t.Errorf("got %d errors to the wildcard endpoint and %d to the exact endpoint, want %d and %d", wildcardEP.errors, exactEP.errors, test.wantWildcard, test.wantExact)
			}
		})
	}
}

// TestDeliverOnArrivalNIC checks that the device of an endpoint is compared with
// the NIC on which a packet arrives, not with the NIC that has its destination
// address.
func TestDeliverOnArrivalNIC(t *testing.T) {
	const (
		arrivalNICID tcpip.NICID = iota + 1
		addressNICID
	)
	send := func(c *testContext, packet func([]byte, *headers, tcpip.NICID)) {
		packet(newPayload(), &headers{srcPort: testSrcPort, dstPort: testDstPort}, arrivalNICID)
	}
	for _, packet := range []struct {
		name      string
		netProto  tcpip.NetworkProtocolNumber
		localAddr netip.Addr
		send      func(*testContext)
		count     func(*countingTransportEndpoint) int
	}{
		{
			name:      "IPv4",
			netProto:  ipv4.ProtocolNumber,
			localAddr: testDstAddrV4,
			send:      func(c *testContext) { send(c, c.sendV4Packet) },
			count:     func(ep *countingTransportEndpoint) int { return ep.packets },
		},
		{
			name:      "IPv6",
			netProto:  ipv6.ProtocolNumber,
			localAddr: testDstAddrV6,
			send:      func(c *testContext) { send(c, c.sendV6Packet) },
			count:     func(ep *countingTransportEndpoint) int { return ep.packets },
		},
		{
			name:      "IPv4Error",
			netProto:  ipv4.ProtocolNumber,
			localAddr: testDstAddrV4,
			send:      func(c *testContext) { sendV4PortUnreachable(c.linkEps[arrivalNICID], udp.ProtocolNumber) },
			count:     func(ep *countingTransportEndpoint) int { return ep.errors },
		},
	} {
		for _, test := range []struct {
			name string
			// devices are the devices of the endpoints. Only the first one gets the
			// packet, if wantDelivered is true.
			devices       []tcpip.NICID
			wantDelivered bool
		}{
			{name: "OverAddressNIC", devices: []tcpip.NICID{arrivalNICID, addressNICID}, wantDelivered: true},
			{name: "OverUnbound", devices: []tcpip.NICID{arrivalNICID, 0}, wantDelivered: true},
			{name: "UnboundOverAddressNIC", devices: []tcpip.NICID{0, addressNICID}, wantDelivered: true},
			{name: "OnlyAddressNIC", devices: []tcpip.NICID{addressNICID}},
		} {
			t.Run(packet.name+"/"+test.name, func(t *testing.T) {
				c := newDualTestContextMultiNIC(t, defaultMTU, []tcpip.NICID{arrivalNICID, addressNICID})
				defer c.s.Destroy()
				if err := c.s.RemoveAddress(arrivalNICID, packet.localAddr); err != nil {
					t.Fatalf("RemoveAddress(%d, %s) = %s", arrivalNICID, packet.localAddr, err)
				}
				if err := c.s.SetForwardingDefaultAndAllNICs(packet.netProto, true); err != nil {
					t.Fatalf("SetForwardingDefaultAndAllNICs(%d, true) = %s", packet.netProto, err)
				}
				id := stack.TransportEndpointID{Local: netip.AddrPortFrom(packet.localAddr, testDstPort)}
				eps := make([]countingTransportEndpoint, len(test.devices))
				for i, device := range test.devices {
					if err := c.s.RegisterTransportEndpoint([]tcpip.NetworkProtocolNumber{packet.netProto}, udp.ProtocolNumber, id, &eps[i], ports.Flags{}, device); err != nil {
						t.Fatalf("RegisterTransportEndpoint(%+v) on device %d = %s", id, device, err)
					}
				}

				packet.send(c)
				for i, device := range test.devices {
					want := 0
					if test.wantDelivered && i == 0 {
						want = 1
					}
					if got := packet.count(&eps[i]); got != want {
						t.Errorf("endpoint on device %d got %d packets, want %d", device, got, want)
					}
				}
			})
		}
	}
}

// TestLocalPacketToSharedAddress checks that a packet that the stack sends to
// itself through a NIC reaches the endpoint that is bound to this NIC, even if
// another NIC has the same address.
func TestLocalPacketToSharedAddress(t *testing.T) {
	nicIDs := []tcpip.NICID{1, 2}
	const loopbackNICID tcpip.NICID = 3
	for _, protocol := range []struct {
		name   string
		number tcpip.NetworkProtocolNumber
		addr   netip.Addr
	}{
		{name: "IPv4", number: ipv4.ProtocolNumber, addr: testDstAddrV4},
		{name: "IPv6LinkLocal", number: ipv6.ProtocolNumber, addr: netip.MustParseAddr("fe80::1")},
	} {
		for _, sendNICID := range nicIDs {
			t.Run(fmt.Sprintf("%s/NIC%d", protocol.name, sendNICID), func(t *testing.T) {
				s := stack.New(stack.Options{
					NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
					TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
					HandleLocal:        true,
				})
				defer s.Destroy()
				if err := s.CreateNIC(loopbackNICID, loopback.New()); err != nil {
					t.Fatalf("CreateNIC(%d, _) = %s", loopbackNICID, err)
				}
				addr := tcpip.FullAddress{NIC: sendNICID, Addr: protocol.addr, Port: testDstPort}
				id := stack.TransportEndpointID{Local: netip.AddrPortFrom(protocol.addr, testDstPort)}
				eps := make(map[tcpip.NICID]*countingTransportEndpoint)
				for _, nicID := range nicIDs {
					if err := s.CreateNIC(nicID, channel.New(1, defaultMTU, "")); err != nil {
						t.Fatalf("CreateNIC(%d, _) = %s", nicID, err)
					}
					protocolAddr := tcpip.ProtocolAddress{
						Protocol:          protocol.number,
						AddressWithPrefix: tcpip.FullPrefix(protocol.addr),
					}
					if err := s.AddProtocolAddress(nicID, protocolAddr, stack.AddressProperties{}); err != nil {
						t.Fatalf("AddProtocolAddress(%d, %+v, {}) = %s", nicID, protocolAddr, err)
					}
					eps[nicID] = &countingTransportEndpoint{}
					if err := s.RegisterTransportEndpoint([]tcpip.NetworkProtocolNumber{protocol.number}, udp.ProtocolNumber, id, eps[nicID], ports.Flags{}, nicID); err != nil {
						t.Fatalf("RegisterTransportEndpoint(%+v) on device %d = %s", id, nicID, err)
					}
				}

				sender, err := s.NewEndpoint(udp.ProtocolNumber, protocol.number, &waiter.Queue{})
				if err != nil {
					t.Fatalf("NewEndpoint(_, %d, _) = %s", protocol.number, err)
				}
				defer sender.Close()
				bindAddr := tcpip.FullAddress{NIC: sendNICID, Addr: protocol.addr}
				if err := sender.Bind(bindAddr); err != nil {
					t.Fatalf("Bind(%+v) = %s", bindAddr, err)
				}
				if _, err := sender.Write(bytes.NewReader(newPayload()), tcpip.WriteOptions{To: &addr}); err != nil {
					t.Fatalf("Write(_, {To: %+v}) = %s", addr, err)
				}
				for _, nicID := range nicIDs {
					want := 0
					if nicID == sendNICID {
						want = 1
					}
					if got := eps[nicID].packets; got != want {
						t.Errorf("endpoint on device %d got %d packets, want %d", nicID, got, want)
					}
				}
			})
		}
	}
}

// TestDeliverPacketDuringUnregister checks that each packet reaches an
// endpoint when a more specific endpoint is unregistered concurrently.
func TestDeliverPacketDuringUnregister(t *testing.T) {
	for _, test := range []struct {
		name string
		// wildcardNetProtos are the network protocols of the wildcard
		// endpoint.
		wildcardNetProtos []tcpip.NetworkProtocolNumber
		netProto          tcpip.NetworkProtocolNumber
		// bindToDevice is the device of the exact endpoint.
		bindToDevice tcpip.NICID
	}{
		{
			name:              "IPv4",
			wildcardNetProtos: []tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber},
			netProto:          ipv4.ProtocolNumber,
		},
		{
			name:              "IPv6",
			wildcardNetProtos: []tcpip.NetworkProtocolNumber{ipv6.ProtocolNumber},
			netProto:          ipv6.ProtocolNumber,
		},
		{
			name:              "DualStack",
			wildcardNetProtos: []tcpip.NetworkProtocolNumber{ipv6.ProtocolNumber, ipv4.ProtocolNumber},
			netProto:          ipv4.ProtocolNumber,
		},
		{
			name:              "BindToDevice",
			wildcardNetProtos: []tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber},
			netProto:          ipv4.ProtocolNumber,
			bindToDevice:      1,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := newDualTestContextMultiNIC(t, defaultMTU, []tcpip.NICID{1})

			var wildcard countingTransportEndpoint
			wildcardID := stack.TransportEndpointID{Local: netip.AddrPortFrom(netip.Addr{}, testDstPort)}
			if err := c.s.RegisterTransportEndpoint(test.wildcardNetProtos, udp.ProtocolNumber, wildcardID, &wildcard, ports.Flags{}, 0); err != nil {
				t.Fatalf("RegisterTransportEndpoint(%+v) = %s", wildcardID, err)
			}

			src, dst := testSrcAddrV4, testDstAddrV4
			send := c.sendV4Packet
			if test.netProto == ipv6.ProtocolNumber {
				src, dst = testSrcAddrV6, testDstAddrV6
				send = c.sendV6Packet
			}

			// Packets reach exact on the injecting goroutine only while it
			// is registered. The other goroutine only registers and
			// unregisters it.
			var exact countingTransportEndpoint
			exactNetProtos := []tcpip.NetworkProtocolNumber{test.netProto}
			exactID := stack.TransportEndpointID{
				Local:  netip.AddrPortFrom(dst, testDstPort),
				Remote: netip.AddrPortFrom(src, testSrcPort),
			}
			stop := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				for {
					select {
					case <-stop:
						return
					default:
					}
					if err := c.s.RegisterTransportEndpoint(exactNetProtos, udp.ProtocolNumber, exactID, &exact, ports.Flags{}, test.bindToDevice); err != nil {
						t.Errorf("RegisterTransportEndpoint(%+v) = %s", exactID, err)
						return
					}
					c.s.UnregisterTransportEndpoint(exactNetProtos, udp.ProtocolNumber, exactID, &exact, ports.Flags{}, test.bindToDevice)
				}
			}()

			const packets = 100000
			payload := newPayload()
			h := headers{srcPort: testSrcPort, dstPort: testDstPort}
			for i := 0; i < packets; i++ {
				send(payload, &h, 1)
			}
			close(stop)
			<-done

			if got := wildcard.packets + exact.packets; got != packets {
				t.Errorf("got %d packets (%d to the wildcard endpoint, %d to the exact endpoint), want %d", got, wildcard.packets, exact.packets, packets)
			}
		})
	}
}

// TestFindSharedLocalAddress checks which endpoint gets local traffic, which
// arrives on the loopback NIC, when several NICs have its destination address.
func TestFindSharedLocalAddress(t *testing.T) {
	const (
		loopbackNICID tcpip.NICID = iota + 1
		sharedNICID1
		sharedNICID2
		otherNICID
	)
	protocols := []struct {
		name         string
		number       tcpip.NetworkProtocolNumber
		loopbackAddr netip.Addr
		sharedAddr   netip.Addr
		otherAddr    netip.Addr
	}{
		{name: "IPv4", number: ipv4.ProtocolNumber, loopbackAddr: netip.AddrFrom4([4]byte{127, 0, 0, 1}), sharedAddr: testDstAddrV4, otherAddr: testSrcAddrV4},
		{name: "IPv6", number: ipv6.ProtocolNumber, loopbackAddr: header.IPv6Loopback, sharedAddr: testDstAddrV6, otherAddr: testSrcAddrV6},
	}

	for _, test := range []struct {
		name string
		// devices are the devices of the endpoints.
		devices []tcpip.NICID
		// want is the device of the endpoint that gets the packet. If found is
		// false, no endpoint gets it.
		want  tcpip.NICID
		found bool
	}{
		{name: "First", devices: []tcpip.NICID{sharedNICID1}, want: sharedNICID1, found: true},
		{name: "Second", devices: []tcpip.NICID{sharedNICID2}, want: sharedNICID2, found: true},
		{name: "LowestID", devices: []tcpip.NICID{sharedNICID2, sharedNICID1}, want: sharedNICID1, found: true},
		{name: "OverLoopback", devices: []tcpip.NICID{loopbackNICID, sharedNICID2}, want: sharedNICID2, found: true},
		{name: "OverUnbound", devices: []tcpip.NICID{0, sharedNICID2}, want: sharedNICID2, found: true},
		{name: "LoopbackOverOther", devices: []tcpip.NICID{0, loopbackNICID, otherNICID}, want: loopbackNICID, found: true},
		{name: "UnboundOverOther", devices: []tcpip.NICID{0, otherNICID}, want: 0, found: true},
		{name: "OnlyOther", devices: []tcpip.NICID{otherNICID}},
	} {
		for _, protocol := range protocols {
			t.Run(test.name+"/"+protocol.name, func(t *testing.T) {
				id := stack.TransportEndpointID{Local: netip.AddrPortFrom(protocol.sharedAddr, testDstPort)}
				s := stack.New(stack.Options{
					NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
					TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
				})
				defer s.Destroy()
				for _, nic := range []struct {
					id   tcpip.NICID
					ep   stack.LinkEndpoint
					addr netip.Addr
				}{
					{loopbackNICID, loopback.New(), protocol.loopbackAddr},
					{sharedNICID1, channel.New(0, defaultMTU, ""), protocol.sharedAddr},
					{sharedNICID2, channel.New(0, defaultMTU, ""), protocol.sharedAddr},
					{otherNICID, channel.New(0, defaultMTU, ""), protocol.otherAddr},
				} {
					if err := s.CreateNIC(nic.id, nic.ep); err != nil {
						t.Fatalf("CreateNIC(%d, _) = %s", nic.id, err)
					}
					protocolAddr := tcpip.ProtocolAddress{
						Protocol:          protocol.number,
						AddressWithPrefix: tcpip.FullPrefix(nic.addr),
					}
					if err := s.AddProtocolAddress(nic.id, protocolAddr, stack.AddressProperties{}); err != nil {
						t.Fatalf("AddProtocolAddress(%d, %+v, {}) = %s", nic.id, protocolAddr, err)
					}
				}
				eps := make(map[tcpip.NICID]*countingTransportEndpoint)
				for _, device := range test.devices {
					eps[device] = &countingTransportEndpoint{}
					if err := s.RegisterTransportEndpoint([]tcpip.NetworkProtocolNumber{protocol.number}, tcp.ProtocolNumber, id, eps[device], ports.Flags{}, device); err != nil {
						t.Fatalf("RegisterTransportEndpoint(%+v) on device %d = %s", id, device, err)
					}
				}

				var want stack.TransportEndpoint
				if test.found {
					want = eps[test.want]
				}
				// Repeat, because the iteration order of Go maps is random.
				for i := 0; i < 100; i++ {
					if got := s.FindTransportEndpoint(protocol.number, tcp.ProtocolNumber, id, loopbackNICID); got != want {
						t.Fatalf("FindTransportEndpoint(...) = %p, want %p (device %d, found = %t)", got, want, test.want, test.found)
					}
				}
			})
		}
	}
}

// BenchmarkFindTransportEndpoint measures the lookup of the best and the worst
// match for an ID, without the delivery of a packet.
func BenchmarkFindTransportEndpoint(b *testing.B) {
	packetID := stack.TransportEndpointID{
		Local:  netip.AddrPortFrom(testDstAddrV4, testDstPort),
		Remote: netip.AddrPortFrom(testSrcAddrV4, testSrcPort),
	}
	for _, test := range []struct {
		name string
		id   stack.TransportEndpointID
	}{
		{name: "Exact", id: packetID},
		{name: "Wildcard", id: stack.TransportEndpointID{Local: netip.AddrPortFrom(netip.Addr{}, testDstPort)}},
	} {
		b.Run(test.name, func(b *testing.B) {
			s := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
			})
			defer s.Destroy()
			var ep countingTransportEndpoint
			if err := s.RegisterTransportEndpoint([]tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber}, tcp.ProtocolNumber, test.id, &ep, ports.Flags{}, 0); err != nil {
				b.Fatalf("RegisterTransportEndpoint(%+v) = %s", test.id, err)
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if got := s.FindTransportEndpoint(ipv4.ProtocolNumber, tcp.ProtocolNumber, packetID, 1); got != &ep {
					b.Fatalf("FindTransportEndpoint(...) = %p, want %p", got, &ep)
				}
			}
		})
	}
}
