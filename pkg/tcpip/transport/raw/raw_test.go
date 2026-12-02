// Copyright 2022 The gVisor Authors.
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

package raw_test

import (
	"bytes"
	"fmt"
	"os"
	"testing"

	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checker"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/testing/context"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	testTOS = 0x80
	testTTL = 65
)

func TestReceiveControlMessage(t *testing.T) {
	var payload = [...]byte{0, 1, 2, 3, 4, 5}

	for _, flow := range []context.TestFlow{context.UnicastV4, context.UnicastV6, context.UnicastV6Only, context.MulticastV4, context.MulticastV6, context.MulticastV6Only, context.Broadcast} {
		t.Run(flow.String(), func(t *testing.T) {
			for _, test := range []struct {
				name             string
				optionProtocol   tcpip.NetworkProtocolNumber
				getReceiveOption func(tcpip.Endpoint) bool
				setReceiveOption func(tcpip.Endpoint, bool)
				presenceChecker  checker.ControlMessagesChecker
				absenceChecker   checker.ControlMessagesChecker
			}{
				{
					name:             "TOS",
					optionProtocol:   header.IPv4ProtocolNumber,
					getReceiveOption: func(ep tcpip.Endpoint) bool { return ep.SocketOptions().GetReceiveTOS() },
					setReceiveOption: func(ep tcpip.Endpoint, value bool) { ep.SocketOptions().SetReceiveTOS(value) },
					presenceChecker:  checker.ReceiveTOS(testTOS),
					absenceChecker:   checker.NoTOSReceived(),
				},
				{
					name:             "TClass",
					optionProtocol:   header.IPv6ProtocolNumber,
					getReceiveOption: func(ep tcpip.Endpoint) bool { return ep.SocketOptions().GetReceiveTClass() },
					setReceiveOption: func(ep tcpip.Endpoint, value bool) { ep.SocketOptions().SetReceiveTClass(value) },
					presenceChecker:  checker.ReceiveTClass(testTOS),
					absenceChecker:   checker.NoTClassReceived(),
				},
				{
					name:             "TTL",
					optionProtocol:   header.IPv4ProtocolNumber,
					getReceiveOption: func(ep tcpip.Endpoint) bool { return ep.SocketOptions().GetReceiveTTL() },
					setReceiveOption: func(ep tcpip.Endpoint, value bool) { ep.SocketOptions().SetReceiveTTL(value) },
					presenceChecker:  checker.ReceiveTTL(testTTL),
					absenceChecker:   checker.NoTTLReceived(),
				},
				{
					name:             "HopLimit",
					optionProtocol:   header.IPv6ProtocolNumber,
					getReceiveOption: func(ep tcpip.Endpoint) bool { return ep.SocketOptions().GetReceiveHopLimit() },
					setReceiveOption: func(ep tcpip.Endpoint, value bool) { ep.SocketOptions().SetReceiveHopLimit(value) },
					presenceChecker:  checker.ReceiveHopLimit(testTTL),
					absenceChecker:   checker.NoHopLimitReceived(),
				},
				{
					name:             "IPPacketInfo",
					optionProtocol:   header.IPv4ProtocolNumber,
					getReceiveOption: func(ep tcpip.Endpoint) bool { return ep.SocketOptions().GetReceivePacketInfo() },
					setReceiveOption: func(ep tcpip.Endpoint, value bool) { ep.SocketOptions().SetReceivePacketInfo(value) },
					presenceChecker: func() checker.ControlMessagesChecker {
						h := flow.MakeHeader4Tuple(context.Incoming)
						return checker.ReceiveIPPacketInfo(tcpip.IPPacketInfo{
							NIC: context.NICID,
							// TODO(https://gvisor.dev/issue/3556): Expect the NIC's address
							// instead of the header destination address for the LocalAddr
							// field.
							LocalAddr:       h.Dst.Addr,
							DestinationAddr: h.Dst.Addr,
						})
					}(),
					absenceChecker: checker.NoIPPacketInfoReceived(),
				},
				{
					name:             "IPv6PacketInfo",
					optionProtocol:   header.IPv6ProtocolNumber,
					getReceiveOption: func(ep tcpip.Endpoint) bool { return ep.SocketOptions().GetIPv6ReceivePacketInfo() },
					setReceiveOption: func(ep tcpip.Endpoint, value bool) { ep.SocketOptions().SetIPv6ReceivePacketInfo(value) },
					presenceChecker: func() checker.ControlMessagesChecker {
						h := flow.MakeHeader4Tuple(context.Incoming)
						return checker.ReceiveIPv6PacketInfo(tcpip.IPv6PacketInfo{
							NIC:  context.NICID,
							Addr: h.Dst.Addr,
						})
					}(),
					absenceChecker: checker.NoIPv6PacketInfoReceived(),
				},
			} {
				t.Run(test.name, func(t *testing.T) {
					c := context.New(t, []stack.TransportProtocolFactory{udp.NewProtocol})
					defer c.Cleanup()

					c.CreateRawEndpointForFlow(flow, header.UDPProtocolNumber)
					if err := c.EP.Bind(tcpip.FullAddress{Port: context.StackPort}); err != nil {
						c.T.Fatalf("Bind failed: %s", err)
					}
					if flow.IsMulticast() {
						netProto := flow.NetProto()
						addr := flow.GetMulticastAddr()
						if err := c.Stack.JoinGroup(netProto, context.NICID, addr); err != nil {
							c.T.Fatalf("JoinGroup(%d, %d, %s): %s", netProto, context.NICID, addr, err)
						}
					}

					buf := context.BuildUDPPacket(payload[:], flow, context.Incoming, testTOS, testTTL, false)
					expectedReadData := buf
					if flow.IsV6() {
						// Raw IPv6 endpoints do not return the network header.
						expectedReadData = expectedReadData[header.IPv6MinimumSize:]
					}

					if test.getReceiveOption(c.EP) {
						t.Fatal("got getReceiveOption() = true, want = false")
					}

					test.setReceiveOption(c.EP, true)
					if !test.getReceiveOption(c.EP) {
						t.Fatal("got getReceiveOption() = false, want = true")
					}

					c.InjectPacket(flow.NetProto(), buf)
					if flow.NetProto() == test.optionProtocol {
						c.ReadFromEndpointExpectSuccess(expectedReadData, flow, test.presenceChecker)
					} else {
						c.ReadFromEndpointExpectSuccess(expectedReadData, flow, test.absenceChecker)
					}
				})
			}
		})
	}
}

// TestRawIPv6PMTUDUsesDeviceMTU checks that strategies at and above PROBE use
// the outgoing device MTU rather than a smaller route MTU.
func TestRawIPv6PMTUDUsesDeviceMTU(t *testing.T) {
	for _, strategy := range []tcpip.PMTUDStrategy{
		tcpip.PMTUDiscoveryProbe,
		tcpip.PMTUDiscoveryInterface,
		tcpip.PMTUDiscoveryOmit,
	} {
		t.Run(fmt.Sprint(strategy), func(t *testing.T) {
			c := context.NewWithOptions(t, []stack.TransportProtocolFactory{udp.NewProtocol}, context.Options{MTU: 1500, HandleLocal: true})
			defer c.Cleanup()
			c.Stack.SetRouteTable([]tcpip.Route{{
				Destination: tcpip.Address(context.TestV6Addr).WithPrefix().Subnet(),
				NIC:         context.NICID,
				MTU:         1280,
			}})
			c.CreateRawEndpoint(header.IPv6ProtocolNumber, header.UDPProtocolNumber)
			if err := c.EP.SetSockOptInt(tcpip.IPv6MTUDiscoverOption, int(strategy)); err != nil {
				t.Fatalf("SetSockOptInt(%v): %v", strategy, err)
			}
			if err := c.EP.Connect(tcpip.FullAddress{Addr: context.TestV6Addr, Port: context.TestPort}); err != nil {
				t.Fatalf("Connect: %v", err)
			}
			payload := make([]byte, 1400)
			n, err := c.EP.Write(bytes.NewReader(payload), tcpip.WriteOptions{})
			if err != nil || n != int64(len(payload)) {
				t.Errorf("raw write = %d, %v, want %d, nil", n, err, len(payload))
				return
			}
			pkt := c.LinkEP.Read()
			if pkt == nil {
				t.Fatal("raw write emitted no packet")
			}
			wantPacketSize := header.IPv6MinimumSize + len(payload)
			if got := pkt.Size(); got != wantPacketSize {
				t.Errorf("packet size = %d, want one unfragmented packet of %d bytes", got, wantPacketSize)
			}
			ip := header.IPv6(pkt.NetworkHeader().Slice())
			if got := ip.NextHeader(); got != uint8(header.UDPProtocolNumber) {
				t.Errorf("IPv6 next header = %d, want UDP %d", got, header.UDPProtocolNumber)
			}
			if got, want := ip.PayloadLength(), uint16(len(payload)); got != want {
				t.Errorf("IPv6 payload length = %d, want %d", got, want)
			}
			pkt.DecRef()
			if extra := c.LinkEP.Read(); extra != nil {
				extra.DecRef()
				t.Fatal("raw write emitted an extra packet")
			}
		})
	}
}

func TestRawIPv4HDRINCLPMTUDUsesDeviceMTU(t *testing.T) {
	c := context.NewWithOptions(t, []stack.TransportProtocolFactory{udp.NewProtocol, icmp.NewProtocol4}, context.Options{MTU: 1500, HandleLocal: true})
	defer c.Cleanup()
	c.Stack.SetRouteTable([]tcpip.Route{{
		Destination: context.TestAddr.WithPrefix().Subnet(),
		NIC:         context.NICID,
		MTU:         1280,
	}})
	c.CreateRawEndpoint(header.IPv4ProtocolNumber, header.ICMPv4ProtocolNumber)
	if err := c.EP.SetSockOptInt(tcpip.MTUDiscoverOption, int(tcpip.PMTUDiscoveryProbe)); err != nil {
		t.Fatalf("SetSockOptInt: %v", err)
	}
	c.EP.SocketOptions().SetHeaderIncluded(true)
	if err := c.EP.Connect(tcpip.FullAddress{Addr: context.TestAddr, Port: context.TestPort}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	payload := make([]byte, 1400)
	ip := header.IPv4(payload[:header.IPv4MinimumSize])
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(payload)),
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     context.StackAddr,
		DstAddr:     context.TestAddr,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	if n, err := c.EP.Write(bytes.NewReader(payload), tcpip.WriteOptions{}); err != nil || n != int64(len(payload)) {
		t.Fatalf("raw HDRINCL write = %d, %v, want %d, nil", n, err, len(payload))
	}
	pkt := c.LinkEP.Read()
	if pkt == nil {
		t.Fatal("raw HDRINCL write emitted no packet")
	}
	if got := pkt.Size(); got != len(payload) {
		t.Errorf("packet size = %d, want one unfragmented packet of %d bytes", got, len(payload))
	}
	pkt.DecRef()
	if extra := c.LinkEP.Read(); extra != nil {
		extra.DecRef()
		t.Fatal("raw HDRINCL write fragmented despite device-MTU validation")
	}
}

func TestRawIPv4HDRINCLPMTUDDeviceMTUBoundary(t *testing.T) {
	c := context.NewWithOptions(t, []stack.TransportProtocolFactory{udp.NewProtocol, icmp.NewProtocol4}, context.Options{MTU: 1500, HandleLocal: true})
	defer c.Cleanup()
	c.Stack.SetRouteTable([]tcpip.Route{{
		Destination: context.TestAddr.WithPrefix().Subnet(),
		NIC:         context.NICID,
		MTU:         1280,
	}})
	c.CreateRawEndpoint(header.IPv4ProtocolNumber, header.ICMPv4ProtocolNumber)
	if err := c.EP.SetSockOptInt(tcpip.MTUDiscoverOption, int(tcpip.PMTUDiscoveryProbe)); err != nil {
		t.Fatalf("SetSockOptInt: %v", err)
	}
	c.EP.SocketOptions().SetHeaderIncluded(true)
	if err := c.EP.Connect(tcpip.FullAddress{Addr: context.TestAddr, Port: context.TestPort}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	for _, test := range []struct {
		size        int
		wantTooLong bool
	}{
		{size: 1400},
		{size: 1500},
		{size: 1501, wantTooLong: true},
	} {
		t.Run(fmt.Sprint(test.size), func(t *testing.T) {
			payload := make([]byte, test.size)
			ip := header.IPv4(payload[:header.IPv4MinimumSize])
			ip.Encode(&header.IPv4Fields{
				TotalLength: uint16(len(payload)),
				TTL:         64,
				Protocol:    uint8(header.ICMPv4ProtocolNumber),
				SrcAddr:     context.StackAddr,
				DstAddr:     context.TestAddr,
			})
			ip.SetChecksum(^ip.CalculateChecksum())
			n, err := c.EP.Write(bytes.NewReader(payload), tcpip.WriteOptions{})
			if test.wantTooLong {
				if _, ok := err.(*tcpip.ErrMessageTooLong); !ok || n != 0 {
					t.Fatalf("raw HDRINCL write = %d, %T %v, want 0, ErrMessageTooLong", n, err, err)
				}
			} else if err != nil || n != int64(len(payload)) {
				t.Errorf("raw HDRINCL write = %d, %T %v, want %d, nil", n, err, err, len(payload))
				return
			}
			pkt := c.LinkEP.Read()
			if test.wantTooLong {
				if pkt != nil {
					pkt.DecRef()
					t.Fatal("rejected raw HDRINCL write emitted a packet")
				}
				return
			}
			if pkt == nil {
				t.Fatal("raw HDRINCL write emitted no packet")
			}
			if got := pkt.Size(); got != len(payload) {
				t.Errorf("packet size = %d, want %d", got, len(payload))
			}
			pkt.DecRef()
			if extra := c.LinkEP.Read(); extra != nil {
				extra.DecRef()
				t.Fatal("raw HDRINCL write emitted an extra packet")
			}
		})
	}
}

func TestMain(m *testing.M) {
	refs.SetLeakMode(refs.LeaksPanic)
	code := m.Run()
	refs.DoLeakCheck()
	os.Exit(code)
}

func TestRawExperimentHeaderMTU(t *testing.T) {
	for _, test := range []struct {
		name        string
		netProto    tcpip.NetworkProtocolNumber
		remote      tcpip.Address
		pmtudOpt    tcpip.SockOptInt
		payloadLen  int
		wantTooLong bool
	}{
		{name: "IPv4Corrected", netProto: header.IPv4ProtocolNumber, remote: context.TestAddr, pmtudOpt: tcpip.MTUDiscoverOption, payloadLen: 1476},
		{name: "IPv4Overflow", netProto: header.IPv4ProtocolNumber, remote: context.TestAddr, pmtudOpt: tcpip.MTUDiscoverOption, payloadLen: 1480, wantTooLong: true},
		{name: "IPv6Corrected", netProto: header.IPv6ProtocolNumber, remote: context.TestV6Addr, pmtudOpt: tcpip.IPv6MTUDiscoverOption, payloadLen: 1452},
		{name: "IPv6Overflow", netProto: header.IPv6ProtocolNumber, remote: context.TestV6Addr, pmtudOpt: tcpip.IPv6MTUDiscoverOption, payloadLen: 1460, wantTooLong: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := context.NewWithOptions(t, []stack.TransportProtocolFactory{udp.NewProtocol}, context.Options{MTU: 1500, HandleLocal: true, EnableExperimentIPOption: true})
			defer c.Cleanup()
			c.Stack.SetRouteTable([]tcpip.Route{{Destination: test.remote.WithPrefix().Subnet(), NIC: context.NICID, MTU: 1280}})
			c.CreateRawEndpoint(test.netProto, header.UDPProtocolNumber)
			if err := c.EP.SetSockOptInt(test.pmtudOpt, int(tcpip.PMTUDiscoveryOmit)); err != nil {
				t.Fatalf("SetSockOptInt: %v", err)
			}
			c.EP.SocketOptions().SetExperimentOptionValue(99)
			if err := c.EP.Connect(tcpip.FullAddress{Addr: test.remote, Port: context.TestPort}); err != nil {
				t.Fatalf("Connect: %v", err)
			}
			payload := make([]byte, test.payloadLen)
			n, err := c.EP.Write(bytes.NewReader(payload), tcpip.WriteOptions{})
			if test.wantTooLong {
				if _, ok := err.(*tcpip.ErrMessageTooLong); !ok || n != 0 {
					t.Fatalf("raw write = %d, %T %v, want 0, ErrMessageTooLong", n, err, err)
				}
				if pkt := c.LinkEP.Read(); pkt != nil {
					pkt.DecRef()
					t.Fatal("rejected raw write emitted a packet")
				}
				return
			}
			if err != nil || n != int64(len(payload)) {
				t.Fatalf("raw write = %d, %v, want %d, nil", n, err, len(payload))
			}
			first := c.LinkEP.Read()
			if first == nil {
				t.Fatal("raw write emitted no packet")
			}
			baseHeaderLen, experimentHeaderLen := 20, 4
			if test.netProto == header.IPv6ProtocolNumber {
				baseHeaderLen, experimentHeaderLen = 40, 8
			}
			wantSize := test.payloadLen + baseHeaderLen + experimentHeaderLen
			if got := first.Size(); got != wantSize {
				t.Errorf("first packet size = %d, want exact unfragmented size %d", got, wantSize)
			}
			first.DecRef()
			if extra := c.LinkEP.Read(); extra != nil {
				extra.DecRef()
				t.Fatal("raw write emitted an extra fragment")
			}
		})
	}
}

func TestRawHeaderIncludedSnapshotPMTUD(t *testing.T) {
	c := context.NewWithOptions(t, []stack.TransportProtocolFactory{udp.NewProtocol}, context.Options{MTU: 1500, HandleLocal: true, EnableExperimentIPOption: true})
	defer c.Cleanup()
	c.Stack.SetRouteTable([]tcpip.Route{{Destination: context.TestAddr.WithPrefix().Subnet(), NIC: context.NICID, MTU: 1280}})
	c.CreateRawEndpoint(header.IPv4ProtocolNumber, header.UDPProtocolNumber)
	if err := c.EP.SetSockOptInt(tcpip.MTUDiscoverOption, int(tcpip.PMTUDiscoveryOmit)); err != nil {
		t.Fatalf("SetSockOptInt: %v", err)
	}
	c.EP.SocketOptions().SetExperimentOptionValue(99)
	if err := c.EP.Connect(tcpip.FullAddress{Addr: context.TestAddr, Port: context.TestPort}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	payload := make([]byte, 1480)
	var messageTooLongCount, malformedHeaderCount int
	for i := 0; i < 100000; i++ {
		c.EP.SocketOptions().SetHeaderIncluded(true)
		toggled := make(chan struct{})
		go func() {
			c.EP.SocketOptions().SetHeaderIncluded(false)
			close(toggled)
		}()
		n, err := c.EP.Write(bytes.NewReader(payload), tcpip.WriteOptions{})
		<-toggled
		if err == nil {
			t.Fatalf("raw write succeeded with an inconsistent header snapshot at iteration %d, n = %d", i, n)
		}
		switch err.(type) {
		case *tcpip.ErrMessageTooLong:
			messageTooLongCount++
		case *tcpip.ErrMalformedHeader:
			malformedHeaderCount++
		default:
			t.Fatalf("raw write error at iteration %d = %T %v, want EMSGSIZE or a stable-header malformed error", i, err, err)
		}
		for {
			pkt := c.LinkEP.Read()
			if pkt == nil {
				break
			}
			pkt.DecRef()
			t.Fatalf("rejected raw write emitted a packet at iteration %d", i)
		}
	}
	if messageTooLongCount == 0 {
		t.Error("raw writes never exercised the stable non-HDRINCL EMSGSIZE outcome")
	}
	if malformedHeaderCount == 0 {
		t.Error("raw writes never exercised the stable HDRINCL malformed-header outcome")
	}
}
