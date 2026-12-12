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
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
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
	eth, bridge, eth1 *channel.Endpoint
}

// newNode creates the stack. With eth1 it adds a second NIC without a default
// route. With forwarding off, the stack does not forward between its NICs.
func newNode(t *testing.T, forwarding, withEth1 bool) *node {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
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
	if got := r.OutgoingNIC(); got != nodeLoID {
		t.Fatalf("local route to %s uses NIC %d, want loopback NIC %d", nodeEthAddr, got, nodeLoID)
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
				injectSyn(n.bridge, nodePodAddr, nodeEthAddr, uint16(40000+i))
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
		injectSyn(n.bridge, nodePodAddr, broadcast, uint16(40000+i))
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
	injectSyn(n.eth1, sender, nodeEthAddr, 40000)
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
	injectSyn(n.bridge, nodePodAddr, nodeEthAddr, 40000)
	pkt := readWithin(n.bridge, 5*time.Second)
	if pkt == nil {
		t.Fatalf("the stack did not answer through the bridge without forwarding; eth0 sent %d packets", n.eth.Drain())
	}
	pkt.DecRef()
	if got := n.eth.Drain(); got != 0 {
		t.Errorf("eth0 sent %d packets, want 0", got)
	}
}

func injectSyn(ep *channel.Endpoint, src, dst netip.Addr, srcPort uint16) {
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
		Flags:      header.TCPFlagSyn,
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

func TestLoopbackCopyDoesNotKeepDisabledNICAddressLocal(t *testing.T) {
	n := newNode(t, false, true)
	n.holdLoopbackCopy(t)
	n.s.AddRoute(tcpip.Route{Destination: tcpip.FullPrefix(nodeEthAddr), NIC: nodeEth1ID})
	if err := n.s.DisableNIC(nodeEthID); err != nil {
		t.Fatalf("DisableNIC: %v", err)
	}

	for _, forwarding := range []bool{false, true} {
		if err := n.s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, forwarding); err != nil {
			t.Fatalf("SetForwardingDefaultAndAllNICs: %v", err)
		}
		if r, err := n.s.FindRoute(0, nodeEthAddr, nodePodAddr, ipv4.ProtocolNumber, false); err == nil {
			t.Errorf("forwarding=%t: route through NIC %d borrowed %s without a live owner", forwarding, r.OutgoingNIC(), nodeEthAddr)
			r.Release()
		}
		drops := n.s.Stats().IP.InvalidDestinationAddressesReceived
		before := drops.Value()
		injectSyn(n.bridge, nodePodAddr, nodeEthAddr, 40000)
		if !forwarding {
			if got := drops.Value() - before; got != 1 {
				t.Errorf("SYNs rejected as non-local = %d, want 1", got)
			}
			continue
		}
		pkt := n.eth1.Read()
		if pkt == nil {
			t.Fatal("no forwarded SYN on eth1")
		}
		h := header.IPv4(pkt.NetworkHeader().Slice())
		if h.SourceAddress() != nodePodAddr || h.DestinationAddress() != nodeEthAddr || h.TTL() != 63 {
			t.Errorf("forwarded packet = %s -> %s, TTL %d, want %s -> %s, TTL 63", h.SourceAddress(), h.DestinationAddress(), h.TTL(), nodePodAddr, nodeEthAddr)
		}
		pkt.DecRef()
	}
}

func TestPublishedProxyARPIgnoresLoopbackCopy(t *testing.T) {
	n := newNode(t, false, true)
	n.holdLoopbackCopy(t)
	n.s.AddRoute(tcpip.Route{Destination: tcpip.FullPrefix(nodeEthAddr), NIC: nodeEth1ID})
	const (
		noReply = iota
		localReply
		proxyReply

		podMAC    = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x05")
		bridgeMAC = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01")
	)
	n.bridge.SetLinkAddress(bridgeMAC)
	check := func(reason string, target netip.Addr, want int) {
		t.Helper()
		if got, wantProxy := n.s.ProxyARPReply(nodeBridgeID, nodePodAddr, target), want == proxyReply; got != wantProxy {
			t.Errorf("%s: ProxyARPReply(%s) = %t, want %t", reason, target, got, wantProxy)
		}

		req := make(header.ARP, header.ARPSize)
		req.SetIPv4OverEthernet()
		req.SetOp(header.ARPRequest)
		copy(req.HardwareAddressSender(), podMAC)
		copy(req.ProtocolAddressSender(), nodePodAddr.AsSlice())
		copy(req.ProtocolAddressTarget(), target.AsSlice())
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(req)})
		pkt.PktType = tcpip.PacketBroadcast
		n.bridge.InjectInbound(arp.ProtocolNumber, pkt)
		pkt.DecRef()

		reply := n.bridge.Read()
		if reply == nil {
			if want != noReply {
				t.Errorf("%s: no ARP reply on the bridge for %s", reason, target)
			}
			return
		}
		defer reply.DecRef()
		if want == noReply {
			t.Errorf("%s: unexpected packet on the bridge for %s", reason, target)
			return
		}
		h := header.ARP(reply.NetworkHeader().Slice())
		if reply.NetworkProtocolNumber != arp.ProtocolNumber || !h.IsValid() || h.Op() != header.ARPReply {
			t.Fatalf("%s: expected ARP reply, got protocol %d, header %x", reason, reply.NetworkProtocolNumber, h)
		}
		senderIP := netip.AddrFrom4([4]byte(h.ProtocolAddressSender()))
		senderMAC := tcpip.LinkAddress(h.HardwareAddressSender())
		if senderIP != target || senderMAC != bridgeMAC {
			t.Errorf("%s: ARP sender = %s at %s, want %s at %s", reason, senderIP, senderMAC, target, bridgeMAC)
		}
		targetIP := netip.AddrFrom4([4]byte(h.ProtocolAddressTarget()))
		targetMAC := tcpip.LinkAddress(h.HardwareAddressTarget())
		if targetIP != nodePodAddr || targetMAC != podMAC {
			t.Errorf("%s: ARP target = %s at %s, want %s at %s", reason, targetIP, targetMAC, nodePodAddr, podMAC)
		}
	}
	check("without forwarding or publication", nodeEthAddr, localReply)
	if err := n.s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true); err != nil {
		t.Fatalf("SetForwardingDefaultAndAllNICs: %v", err)
	}
	if err := n.s.DisableNIC(nodeEthID); err != nil {
		t.Fatalf("DisableNIC: %v", err)
	}
	check("unpublished", nodeEthAddr, noReply)
	if err := n.s.AddProxyARPEntry(stack.ProxyARPEntry{NIC: nodeBridgeID, Address: nodeEthAddr}); err != nil {
		t.Fatalf("AddProxyARPEntry: %v", err)
	}
	check("published with eth0 down", nodeEthAddr, proxyReply)
	if err := n.s.EnableNIC(nodeEthID); err != nil {
		t.Fatalf("EnableNIC: %v", err)
	}
	check("eth0 owns the target again", nodeEthAddr, localReply)
	check("loopback address", header.IPv4Loopback, noReply)
	check("eth0 subnet broadcast", netip.MustParseAddr("10.0.2.255"), noReply)
	if err := n.s.SetNICNetworkProtocolEnabled(nodeEthID, ipv4.ProtocolNumber, false); err != nil {
		t.Fatalf("SetNICNetworkProtocolEnabled: %v", err)
	}
	check("IPv4 disabled on eth0", nodeEthAddr, proxyReply)
}

// TestPacketForAddressOfDisabledNICIsNotLocal checks that an address of a NIC
// that is down is not local, as Linux removes its local route.
func TestPacketForAddressOfDisabledNICIsNotLocal(t *testing.T) {
	n := newNode(t, false, false)
	if err := n.s.DisableNIC(nodeEthID); err != nil {
		t.Fatalf("DisableNIC: %v", err)
	}
	injectSyn(n.bridge, nodePodAddr, nodeEthAddr, 40000)
	if pkt := readWithin(n.bridge, 500*time.Millisecond); pkt != nil {
		pkt.DecRef()
		t.Fatalf("the stack answered a SYN for the address of a disabled NIC")
	}
}

func TestLocalSourceRejectedWithoutReversePathFiltering(t *testing.T) {
	n := newNode(t, false, true)
	vip := netip.MustParseAddr("192.0.2.9")
	addr := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.FullPrefix(vip)}
	if err := n.s.AddProtocolAddress(nodeLoID, addr, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}

	stats := n.s.Stats().IP
	for _, src := range []netip.Addr{nodeEth1Addr, vip} {
		for _, dst := range []netip.Addr{nodeEthAddr, nodeEth1Addr} {
			delivered := stats.PacketsDelivered.Value()
			dropped := stats.InvalidSourceAddressesReceived.Value()
			injectSyn(n.eth, src, dst, 40000)
			if got := stats.PacketsDelivered.Value() - delivered; got != 0 {
				t.Errorf("%s -> %s: delivered %d packets, want 0", src, dst, got)
			}
			if got := stats.InvalidSourceAddressesReceived.Value() - dropped; got != 1 {
				t.Errorf("%s -> %s: rejected %d sources, want 1", src, dst, got)
			}
		}
	}
}

func TestStrictReversePathUsesPacketTOS(t *testing.T) {
	n := newNode(t, false, true)
	sender := netip.MustParseAddr("198.51.100.1")
	n.s.AddRoute(tcpip.Route{Destination: tcpip.FullPrefix(sender), NIC: nodeEth1ID, RouteAttrs: tcpip.RouteAttrs{Table: 100}})
	rule := stack.PolicyRule{Priority: 100, Action: stack.RuleActionToTable, Table: 100, TOS: 0x10, SuppressPrefixLen: -1}
	if err := n.s.AddRule(ipv4.ProtocolNumber, rule, stack.RuleInsert{}); err != nil {
		t.Fatal(err)
	}
	if err := n.s.SetIPv4DeviceSetting("all", stack.IPv4RPFilter, 1); err != nil {
		t.Fatal(err)
	}
	stats := n.s.Stats().IP
	for _, tc := range []struct {
		tos       uint8
		delivered uint64
	}{
		{0, 0},
		{0x10, 1},
		{0x13, 1},
	} {
		b := make([]byte, header.IPv4MinimumSize+header.ICMPv4MinimumSize)
		ip := header.IPv4(b)
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(b)),
			TTL:         ipv4.DefaultTTL,
			TOS:         tc.tos,
			Protocol:    uint8(header.ICMPv4ProtocolNumber),
			SrcAddr:     sender,
			DstAddr:     nodeEthAddr,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		echo := header.ICMPv4(b[header.IPv4MinimumSize:])
		echo.SetType(header.ICMPv4EchoReply)
		echo.SetChecksum(header.ICMPv4Checksum(echo, 0))
		delivered := stats.PacketsDelivered.Value()
		dropped := stats.InvalidSourceAddressesReceived.Value()
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
		n.eth1.InjectInbound(ipv4.ProtocolNumber, pkt)
		pkt.DecRef()
		if got := stats.PacketsDelivered.Value() - delivered; got != tc.delivered {
			t.Errorf("TOS %#x: delivered %d, want %d", tc.tos, got, tc.delivered)
		}
		if got := stats.InvalidSourceAddressesReceived.Value() - dropped; got != 1-tc.delivered {
			t.Errorf("TOS %#x: rejected %d sources, want %d", tc.tos, got, 1-tc.delivered)
		}
	}

}
