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

package ipv4_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	nodeLoID, nodeEthID, nodeBridgeID, nodeEth1ID = 1, 2, 3, 4
	nodePort                                      = 6443
)

var (
	nodeEthAddr  = netip.AddrFrom4([4]byte{10, 0, 2, 15})
	nodeEth1Addr = netip.AddrFrom4([4]byte{192, 168, 1, 5})
	nodePodAddr  = netip.AddrFrom4([4]byte{10, 42, 0, 5})
)

// node is a stack that models a Kubernetes node. eth0 has the default route,
// the bridge cni0 has the route of the pod subnet, and a TCP listener waits on
// the port of the API server. The stack has HandleLocal, as the stack of a
// sandbox has.
type node struct {
	s                 *stack.Stack
	listener          tcpip.Endpoint
	eth, bridge, eth1 *channel.Endpoint
}

// newNode creates the stack. With eth1 it adds a second NIC without a default
// route. With forwarding off, the stack does not forward between its NICs.
func newNode(t *testing.T, forwarding, withEth1 bool) *node {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		HandleLocal:        true,
	})
	t.Cleanup(s.Destroy)
	n := &node{s: s, eth: channel.New(256, 1500, ""), bridge: channel.New(256, 1500, ""), eth1: channel.New(256, 1500, "")}
	nics := []struct {
		id   tcpip.NICID
		ep   stack.LinkEndpoint
		addr netip.Prefix
	}{
		{nodeLoID, loopback.New(), netip.PrefixFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 8)},
		{nodeEthID, n.eth, netip.PrefixFrom(nodeEthAddr, 24)},
		{nodeBridgeID, n.bridge, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 42, 0, 1}), 24)},
	}
	routes := []tcpip.Route{
		{Destination: header.IPv4LoopbackSubnet, NIC: nodeLoID},
		{Destination: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 42, 0, 0}), 24), NIC: nodeBridgeID},
		{Destination: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 2, 0}), 24), NIC: nodeEthID},
	}
	if withEth1 {
		nics = append(nics, struct {
			id   tcpip.NICID
			ep   stack.LinkEndpoint
			addr netip.Prefix
		}{nodeEth1ID, n.eth1, netip.PrefixFrom(nodeEth1Addr, 24)})
		routes = append(routes, tcpip.Route{Destination: netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168, 1, 0}), 24), NIC: nodeEth1ID})
	}
	routes = append(routes, tcpip.Route{Destination: header.IPv4EmptySubnet, Gateway: netip.AddrFrom4([4]byte{10, 0, 2, 2}), NIC: nodeEthID})
	for _, nic := range nics {
		if err := s.CreateNIC(nic.id, nic.ep); err != nil {
			t.Fatalf("CreateNIC(%d): %v", nic.id, err)
		}
		pa := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: nic.addr}
		if err := s.AddProtocolAddress(nic.id, pa, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress(%d): %v", nic.id, err)
		}
	}
	s.SetRouteTable(routes)
	if err := s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, forwarding); err != nil {
		t.Fatalf("SetForwardingDefaultAndAllNICs: %v", err)
	}

	var wq waiter.Queue
	ep, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	t.Cleanup(ep.Close)
	if err := ep.Bind(tcpip.FullAddress{Port: nodePort}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if err := ep.Listen(256); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	n.listener = ep
	return n
}

// holdLoopbackCopy makes the loopback NIC own a temporary copy of the address
// of eth0, as a local route of the node does while a connection uses it. The
// test keeps the copy until it ends.
func (n *node) holdLoopbackCopy(t *testing.T) {
	t.Helper()
	r, err := n.s.FindRoute(0, nodeEthAddr, nodeEthAddr, ipv4.ProtocolNumber, false)
	if err != nil {
		t.Fatalf("FindRoute(local): %v", err)
	}
	t.Cleanup(r.Release)
	if got := n.s.CheckLocalAddress(nodeLoID, ipv4.ProtocolNumber, nodeEthAddr); got != nodeLoID {
		t.Fatalf("CheckLocalAddress(lo, %s) = %d, want %d: the loopback NIC has no copy", nodeEthAddr, got, nodeLoID)
	}
}

// readWithin returns the next packet that ep sent, or nil after d.
func readWithin(ep *channel.Endpoint, d time.Duration) *stack.PacketBuffer {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return ep.ReadContext(ctx)
}

// TestForwardedSynAnswerLeavesThroughTheRouteOfThePeer checks the model of a
// Kubernetes node. A pod connects to the address of eth0, and the packet arrives
// on the bridge. The default route leaves through eth0, and the route of the pod
// subnet leaves through the bridge. Linux sends the SYN-ACK through the bridge,
// because the route table of the destination decides, and not the NIC that owns
// the source address of the reply. The loopback copy of the address was the
// cause of the random choice between eth0 and lo.
func TestForwardedSynAnswerLeavesThroughTheRouteOfThePeer(t *testing.T) {
	for _, tc := range []struct {
		name     string
		loopback bool
	}{
		{"eth0 owns the address", false},
		{"eth0 and the loopback copy own the address", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newNode(t, true, false)
			if tc.loopback {
				n.holdLoopbackCopy(t)
			}
			// Each SYN uses its own source port, as each probe of a pod does.
			const syns = 64
			for i := 0; i < syns; i++ {
				injectTCP(n.bridge, nodePodAddr, nodeEthAddr, uint16(40000+i), header.TCPFlagSyn)
			}
			for i := 0; i < syns; i++ {
				pkt := readWithin(n.bridge, 5*time.Second)
				if pkt == nil {
					t.Fatalf("SYN-ACK %d did not leave through the bridge; eth0 sent %d packets", i, n.eth.Drain())
				}
				pkt.DecRef()
			}
			if got := n.eth.Drain(); got != 0 {
				t.Errorf("eth0 sent %d packets for the pod, want 0", got)
			}
		})
	}
}

// TestForwardedBroadcastIsNotAnswered checks that a packet for the directed
// broadcast address of eth0 still counts as a broadcast when it arrives on the
// bridge. A TCP listener must not answer a SYN to a broadcast address.
func TestForwardedBroadcastIsNotAnswered(t *testing.T) {
	n := newNode(t, true, false)
	n.holdLoopbackCopy(t)
	broadcast := netip.AddrFrom4([4]byte{10, 0, 2, 255})
	for i := 0; i < 8; i++ {
		injectTCP(n.bridge, nodePodAddr, broadcast, uint16(40000+i), header.TCPFlagSyn)
	}
	if pkt := readWithin(n.bridge, 500*time.Millisecond); pkt != nil {
		pkt.DecRef()
		t.Fatal("the stack answered a SYN to the broadcast address through the bridge")
	}
	if got := n.eth.Drain(); got != 0 {
		t.Errorf("eth0 sent %d packets for a SYN to the broadcast address, want 0", got)
	}
}

// TestSynOnSecondNICAnswersThroughTheRouteTable checks a host with two NICs. A
// SYN from the Internet arrives on eth1 for the address of eth0. eth1 has no
// route to the sender, so the reply leaves through the default route of eth0, as
// in Linux.
func TestSynOnSecondNICAnswersThroughTheRouteTable(t *testing.T) {
	n := newNode(t, true, true)
	sender := netip.AddrFrom4([4]byte{8, 8, 8, 8})
	injectTCP(n.eth1, sender, nodeEthAddr, 40000, header.TCPFlagSyn)
	pkt := readWithin(n.eth, 5*time.Second)
	if pkt == nil {
		t.Fatalf("the SYN-ACK did not leave through eth0; eth1 sent %d packets", n.eth1.Drain())
	}
	pkt.DecRef()
	if got := n.eth1.Drain(); got != 0 {
		t.Errorf("eth1 sent %d packets, want 0", got)
	}
}

// TestSynForAnotherNICIsAnsweredWithoutForwarding checks the weak host model
// of Linux: a packet for an address of another NIC is local, so the stack
// answers it also when forwarding is off.
func TestSynForAnotherNICIsAnsweredWithoutForwarding(t *testing.T) {
	n := newNode(t, false, false)
	injectTCP(n.bridge, nodePodAddr, nodeEthAddr, 40000, header.TCPFlagSyn)
	pkt := readWithin(n.bridge, 5*time.Second)
	if pkt == nil {
		t.Fatalf("the stack did not answer through the bridge without forwarding; eth0 sent %d packets", n.eth.Drain())
	}
	pkt.DecRef()
	if got := n.eth.Drain(); got != 0 {
		t.Errorf("eth0 sent %d packets, want 0", got)
	}
}

func TestEchoReplyUsesRouteToPeer(t *testing.T) {
	n := newNode(t, true, true)
	sender := netip.AddrFrom4([4]byte{8, 8, 8, 8})
	request, _ := newICMPEchoPacket(t, sender, nodeEthAddr, 64, packetOptions{})
	defer request.DecRef()
	n.eth1.InjectInbound(ipv4.ProtocolNumber, request)

	reply := n.eth.Read()
	if reply == nil {
		t.Fatalf("no echo reply on eth0; eth1 sent %d packets", n.eth1.Drain())
	}
	defer reply.DecRef()
	ip := header.IPv4(reply.NetworkHeader().Slice())
	if ip.SourceAddress() != nodeEthAddr || ip.DestinationAddress() != sender {
		t.Errorf("got echo reply from %s to %s, want %s to %s", ip.SourceAddress(), ip.DestinationAddress(), nodeEthAddr, sender)
	}
	if got := header.ICMPv4(reply.TransportHeader().Slice()).Type(); got != header.ICMPv4EchoReply {
		t.Errorf("got ICMP type %d, want Echo Reply", got)
	}
}

func TestSynAckUsesListenerTOS(t *testing.T) {
	n := newNode(t, false, true)
	sender := netip.AddrFrom4([4]byte{8, 8, 8, 8})
	const tos = 0x10
	n.s.AddRoute(tcpip.Route{Destination: tcpip.FullPrefix(sender), NIC: nodeEth1ID, RouteAttrs: tcpip.RouteAttrs{TOS: tos}})
	if err := n.listener.SetSockOptInt(tcpip.IPv4TOSOption, tos); err != nil {
		t.Fatalf("SetSockOptInt(IPv4TOSOption): %v", err)
	}
	injectTCP(n.eth1, sender, nodeEth1Addr, 40000, header.TCPFlagSyn)
	pkt := readWithin(n.eth1, 5*time.Second)
	if pkt == nil {
		t.Fatalf("no SYN-ACK on the TOS route; eth0 sent %d packets", n.eth.Drain())
	}
	defer pkt.DecRef()
	if got := header.TCP(pkt.TransportHeader().Slice()).Flags(); got != header.TCPFlagSyn|header.TCPFlagAck {
		t.Errorf("got TCP flags %s, want SYN-ACK", got)
	}
}

func TestListenerResetUsesBoundDevice(t *testing.T) {
	n := newNode(t, false, true)
	n.s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nodeEth1ID, RouteAttrs: tcpip.RouteAttrs{Metric: 100}})
	if err := n.listener.SocketOptions().SetBindToDevice(nodeEth1ID); err != nil {
		t.Fatalf("SetBindToDevice: %v", err)
	}
	sender := netip.AddrFrom4([4]byte{8, 8, 8, 8})
	injectTCP(n.eth1, sender, nodeEth1Addr, 40000, header.TCPFlagSyn|header.TCPFlagAck)
	pkt := readWithin(n.eth1, 5*time.Second)
	if pkt == nil {
		t.Fatalf("no reset on the bound device; eth0 sent %d packets", n.eth.Drain())
	}
	defer pkt.DecRef()
	if got := header.TCP(pkt.TransportHeader().Slice()).Flags(); got != header.TCPFlagRst {
		t.Errorf("got TCP flags %s, want RST", got)
	}
}

func injectTCP(ep *channel.Endpoint, src, dst netip.Addr, srcPort uint16, flags header.TCPFlags) {
	b := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(b)),
		TTL:         64,
		Protocol:    uint8(tcp.ProtocolNumber),
		SrcAddr:     src,
		DstAddr:     dst,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	th := header.TCP(b[header.IPv4MinimumSize:])
	th.Encode(&header.TCPFields{
		SrcPort:    srcPort,
		DstPort:    nodePort,
		SeqNum:     1000,
		DataOffset: header.TCPMinimumSize,
		Flags:      flags,
		WindowSize: 65535,
	})
	xsum := header.PseudoHeaderChecksum(tcp.ProtocolNumber, src, dst, header.TCPMinimumSize)
	th.SetChecksum(^th.CalculateChecksum(xsum))
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	defer pkt.DecRef()
	ep.InjectInbound(ipv4.ProtocolNumber, pkt)
}

// TestPinnedRouteDoesNotLeaveThroughAnotherNICWithoutForwarding checks the
// SO_BINDTODEVICE case: a lookup pinned to eth1 with the address of eth0 and a
// remote that only eth0 reaches fails without forwarding, as in Linux.
func TestPinnedRouteDoesNotLeaveThroughAnotherNICWithoutForwarding(t *testing.T) {
	n := newNode(t, false, true)
	sender := netip.AddrFrom4([4]byte{8, 8, 8, 8})
	r, err := n.s.FindRoute(nodeEth1ID, nodeEthAddr, sender, ipv4.ProtocolNumber, false)
	if err == nil {
		defer r.Release()
		t.Fatalf("FindRoute(eth1, %s, %s) = route through NIC %d, want an error", nodeEthAddr, sender, r.OutgoingNIC())
	}
}

func TestCrossNICDeliveryRejectsLocalSource(t *testing.T) {
	n := newNode(t, false, true)
	injectTCP(n.bridge, nodeEth1Addr, nodeEthAddr, 40000, header.TCPFlagSyn)
	if got := n.s.Stats().IP.InvalidSourceAddressesReceived.Value(); got != 1 {
		t.Errorf("got %d invalid sources, want 1", got)
	}
	if got := n.s.Stats().IP.PacketsDelivered.Value(); got != 0 {
		t.Errorf("delivered %d packets with a local source, want 0", got)
	}
}

// Cross-interface delivery requires a live configured owner, even when a
// local connection holds a temporary copy of the address on loopback.
func TestPacketForAddressOfDisabledNICIsNotLocal(t *testing.T) {
	for _, tc := range []struct {
		name     string
		loopback bool
	}{
		{"no copy", false},
		{"temporary loopback copy", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newNode(t, false, false)
			if tc.loopback {
				n.holdLoopbackCopy(t)
			}
			if err := n.s.DisableNIC(nodeEthID); err != nil {
				t.Fatalf("DisableNIC: %v", err)
			}
			injectTCP(n.bridge, nodePodAddr, nodeEthAddr, 40000, header.TCPFlagSyn)
			if got := n.s.Stats().IP.InvalidDestinationAddressesReceived.Value(); got != 1 {
				t.Errorf("got %d invalid destinations, want 1", got)
			}
			if pkt := readWithin(n.bridge, 500*time.Millisecond); pkt != nil {
				pkt.DecRef()
				t.Fatal("the stack answered a SYN for the address of a disabled NIC")
			}
		})
	}
}
