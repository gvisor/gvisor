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
	"errors"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	testcontext "gvisor.dev/gvisor/pkg/tcpip/transport/tcp/testing/context"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	fibEth0 = tcpip.NICID(1)
	fibWG0  = tcpip.NICID(2)
)

func fibAddr(a, b, c, d byte) netip.Addr { return netip.AddrFrom4([4]byte{a, b, c, d}) }

func fibSubnet(t *testing.T, a, b, c, d byte, prefix int) netip.Prefix {
	t.Helper()
	return netip.PrefixFrom(fibAddr(a, b, c, d), prefix).Masked()
}

// newFibStack returns a stack with eth0 (10.0.0.2/24) and wg0 (10.9.0.2/32).
// The table main holds the route to 10.0.0.0/24 and a default route through
// 10.0.0.1 on eth0, as a host with one uplink has.
func newFibStack(t *testing.T, transports ...stack.TransportProtocolFactory) *stack.Stack {
	t.Helper()
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: transports})
	t.Cleanup(s.Destroy)
	for _, n := range []struct {
		id   tcpip.NICID
		name string
		addr netip.Prefix
	}{
		{fibEth0, "eth0", netip.PrefixFrom(fibAddr(10, 0, 0, 2), 24)},
		{fibWG0, "wg0", netip.PrefixFrom(fibAddr(10, 9, 0, 2), 32)},
	} {
		if err := s.CreateNICWithOptions(n.id, channel.New(8, 1500, ""), stack.NICOptions{Name: n.name}); err != nil {
			t.Fatalf("CreateNIC %s: %v", n.name, err)
		}
		if err := s.AddProtocolAddress(n.id, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: n.addr}, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress %s: %v", n.name, err)
		}
	}
	s.AddRoute(tcpip.Route{Destination: fibSubnet(t, 10, 0, 0, 0, 24), NIC: fibEth0})
	s.AddRoute(tcpip.Route{Destination: fibSubnet(t, 0, 0, 0, 0, 0), Gateway: fibAddr(10, 0, 0, 1), NIC: fibEth0})
	return s
}

// outgoingNIC returns the NIC that FindRouteFlow picks, or the lookup error.
func outgoingNIC(t *testing.T, s *stack.Stack, flow stack.RouteFlow, dst netip.Addr) (tcpip.NICID, tcpip.Error) {
	t.Helper()
	r, err := s.FindRouteFlow(flow, 0, netip.Addr{}, dst, ipv4.ProtocolNumber, false)
	if err != nil {
		return 0, err
	}
	defer r.Release()
	return r.NICID(), nil
}

func TestFindRouteUsesTheTableMainWithTheDefaultRules(t *testing.T) {
	s := newFibStack(t)
	if got, err := outgoingNIC(t, s, stack.RouteFlow{}, fibAddr(8, 8, 8, 8)); err != nil || got != fibEth0 {
		t.Fatalf("lookup = (%d, %v), want NIC %d", got, err, fibEth0)
	}
	rules := s.Rules(ipv4.ProtocolNumber)
	var priorities []uint32
	for _, r := range rules {
		priorities = append(priorities, r.Priority)
	}
	if len(priorities) != 3 || priorities[0] != 0 || priorities[1] != 32766 || priorities[2] != 32767 {
		t.Errorf("default IPv4 rule priorities = %v, want [0 32766 32767]", priorities)
	}
	if n := len(s.Rules(header.IPv6ProtocolNumber)); n != 2 {
		t.Errorf("default IPv6 rule count = %d, want 2", n)
	}
}

func TestGatewayPolicyLookup(t *testing.T) {
	const table = 100
	gateway := fibAddr(192, 0, 2, 1)
	link := tcpip.Route{
		Destination: fibSubnet(t, 192, 0, 2, 0, 24),
		NIC:         fibWG0,
		RouteAttrs:  tcpip.RouteAttrs{Table: table},
	}
	s := newFibStack(t)
	s.AddRoute(link)
	via := tcpip.Route{Destination: header.IPv4EmptySubnet, Gateway: gateway}
	if id, err := s.LookupGateway(&via); err == nil {
		t.Fatalf("gateway in unreferenced table resolved to NIC %d", id)
	}
	via.Table = table
	if id, err := s.LookupGateway(&via); err != nil || id != fibWG0 {
		t.Fatalf("gateway in target table = (%d, %v), want (%d, nil)", id, err, fibWG0)
	}

	rule := stack.PolicyRule{Priority: 50, Action: stack.RuleActionToTable, Table: table, SuppressPrefixLen: -1}
	if err := s.AddRule(ipv4.ProtocolNumber, rule, stack.RuleInsert{}); err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	via.Table = tcpip.RouteTableMain
	if id, err := s.LookupGateway(&via); err != nil || id != fibWG0 {
		t.Fatalf("gateway through rule = (%d, %v), want (%d, nil)", id, err, fibWG0)
	}
	via.NIC = fibEth0
	if id, err := s.LookupGateway(&via); err == nil {
		t.Fatalf("gateway on wrong device resolved to NIC %d", id)
	}
	via.NIC = 0
	link.ScopeSet = true
	link.Scope = 0
	s.SetRouteTable([]tcpip.Route{link})
	if id, err := s.LookupGateway(&via); err == nil {
		t.Fatalf("gateway through universe-scope route resolved to NIC %d", id)
	}
}

func TestRouteTypesEndTheLookupWithTheirError(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  tcpip.RouteType
		want tcpip.Error
	}{
		{"blackhole", tcpip.RouteTypeBlackhole, &tcpip.ErrRouteBlackhole{}},
		{"unreachable", tcpip.RouteTypeUnreachable, &tcpip.ErrHostUnreachable{}},
		{"prohibit", tcpip.RouteTypeProhibit, &tcpip.ErrRouteProhibited{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newFibStack(t)
			rt := tcpip.Route{Destination: fibSubnet(t, 10, 42, 0, 0, 26), RouteAttrs: tcpip.RouteAttrs{Type: tc.typ}}
			if _, err := s.InsertRoute(rt, stack.RouteInsert{Create: true, Excl: true}); err != nil {
				t.Fatalf("InsertRoute: %v", err)
			}
			_, err := outgoingNIC(t, s, stack.RouteFlow{}, fibAddr(10, 42, 0, 5))
			if err == nil || err.String() != tc.want.String() {
				t.Errorf("lookup inside the prefix = %v, want %v", err, tc.want)
			}
			if got, err := outgoingNIC(t, s, stack.RouteFlow{}, fibAddr(10, 42, 0, 70)); err != nil || got != fibEth0 {
				t.Errorf("lookup outside the prefix = (%d, %v), want NIC %d", got, err, fibEth0)
			}
		})
	}
}

func TestMoreSpecificRouteBeatsBlackhole(t *testing.T) {
	s := newFibStack(t)
	s.AddRoute(tcpip.Route{Destination: fibSubnet(t, 10, 42, 0, 0, 26), RouteAttrs: tcpip.RouteAttrs{Type: tcpip.RouteTypeBlackhole}})
	s.AddRoute(tcpip.Route{Destination: fibSubnet(t, 10, 42, 0, 7, 32), NIC: fibWG0})
	if got, err := outgoingNIC(t, s, stack.RouteFlow{}, fibAddr(10, 42, 0, 7)); err != nil || got != fibWG0 {
		t.Errorf("lookup of the pod address = (%d, %v), want NIC %d", got, err, fibWG0)
	}
	if _, err := outgoingNIC(t, s, stack.RouteFlow{}, fibAddr(10, 42, 0, 8)); err == nil {
		t.Errorf("lookup of another address in the block succeeded, want the blackhole error")
	}
}

func TestThrowRouteSendsTheLookupToTheNextRule(t *testing.T) {
	s := newFibStack(t)
	// Table 100 throws 8.8.8.0/24, so the table main answers with its default route.
	s.AddRoute(tcpip.Route{Destination: fibSubnet(t, 8, 8, 8, 0, 24), RouteAttrs: tcpip.RouteAttrs{Table: 100, Type: tcpip.RouteTypeThrow}})
	s.AddRoute(tcpip.Route{Destination: fibSubnet(t, 0, 0, 0, 0, 0), NIC: fibWG0, RouteAttrs: tcpip.RouteAttrs{Table: 100}})
	if err := s.AddRule(ipv4.ProtocolNumber, stack.PolicyRule{Priority: 100, Action: stack.RuleActionToTable, Table: 100, SuppressPrefixLen: -1}, stack.RuleInsert{Excl: true}); err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	if got, err := outgoingNIC(t, s, stack.RouteFlow{}, fibAddr(8, 8, 8, 8)); err != nil || got != fibEth0 {
		t.Errorf("thrown destination = (%d, %v), want NIC %d", got, err, fibEth0)
	}
	if got, err := outgoingNIC(t, s, stack.RouteFlow{}, fibAddr(1, 1, 1, 1)); err != nil || got != fibWG0 {
		t.Errorf("other destination = (%d, %v), want NIC %d", got, err, fibWG0)
	}
}

func TestFwmarkRuleSelectsAnotherTable(t *testing.T) {
	s := newFibStack(t)
	s.AddRoute(tcpip.Route{Destination: fibSubnet(t, 0, 0, 0, 0, 0), NIC: fibWG0, RouteAttrs: tcpip.RouteAttrs{Table: 100}})
	rule := stack.PolicyRule{Priority: 100, Action: stack.RuleActionToTable, Table: 100, Mark: 1, MarkMask: 0xffffffff, SuppressPrefixLen: -1}
	if err := s.AddRule(ipv4.ProtocolNumber, rule, stack.RuleInsert{Excl: true}); err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	dst := fibAddr(8, 8, 8, 8)
	if got, err := outgoingNIC(t, s, stack.RouteFlow{Mark: 1}, dst); err != nil || got != fibWG0 {
		t.Errorf("marked lookup = (%d, %v), want NIC %d", got, err, fibWG0)
	}
	if got, err := outgoingNIC(t, s, stack.RouteFlow{Mark: 2}, dst); err != nil || got != fibEth0 {
		t.Errorf("other mark = (%d, %v), want NIC %d", got, err, fibEth0)
	}
	if got, err := outgoingNIC(t, s, stack.RouteFlow{}, dst); err != nil || got != fibEth0 {
		t.Errorf("no mark = (%d, %v), want NIC %d", got, err, fibEth0)
	}
}

// TestWGQuickFullTunnelRules builds the rules and tables that wg-quick makes
// for AllowedIPs 0.0.0.0/0: every packet without the mark of the tunnel socket
// goes to wg0, and a more specific route of the table main still wins.
func TestWGQuickFullTunnelRules(t *testing.T) {
	s := newFibStack(t)
	const wgMark = 51820
	s.AddRoute(tcpip.Route{Destination: fibSubnet(t, 0, 0, 0, 0, 0), NIC: fibWG0, RouteAttrs: tcpip.RouteAttrs{Table: wgMark}})
	notMark := stack.PolicyRule{Priority: 32765, Action: stack.RuleActionToTable, Table: wgMark, Mark: wgMark, MarkMask: 0xffffffff, Invert: true, SuppressPrefixLen: -1}
	suppress := stack.PolicyRule{Priority: 32764, Action: stack.RuleActionToTable, Table: tcpip.RouteTableMain, SuppressPrefixLen: 0}
	for _, r := range []stack.PolicyRule{notMark, suppress} {
		if err := s.AddRule(ipv4.ProtocolNumber, r, stack.RuleInsert{Excl: true}); err != nil {
			t.Fatalf("AddRule: %v", err)
		}
	}
	for _, tc := range []struct {
		name string
		mark uint32
		dst  netip.Addr
		want tcpip.NICID
	}{
		{"internet without mark", 0, fibAddr(8, 8, 8, 8), fibWG0},
		{"tunnel socket", wgMark, fibAddr(8, 8, 8, 8), fibEth0},
		{"local subnet without mark", 0, fibAddr(10, 0, 0, 7), fibEth0},
		{"other mark", 7, fibAddr(8, 8, 8, 8), fibWG0},
	} {
		got, err := outgoingNIC(t, s, stack.RouteFlow{Mark: tc.mark}, tc.dst)
		if err != nil || got != tc.want {
			t.Errorf("%s = (%d, %v), want NIC %d", tc.name, got, err, tc.want)
		}
	}
}

func TestNamedSourceKeepsWinningPolicyRoute(t *testing.T) {
	s := newFibStack(t)
	if err := s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true); err != nil {
		t.Fatalf("SetForwardingDefaultAndAllNICs: %v", err)
	}
	src := fibAddr(10, 0, 0, 2)
	dst := fibAddr(10, 0, 0, 7)
	gw := fibAddr(10, 9, 0, 1)
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: fibWG0, Gateway: gw, RouteAttrs: tcpip.RouteAttrs{Table: 100}})
	rule := stack.PolicyRule{Priority: 100, Action: stack.RuleActionToTable, Table: 100, Src: src, SrcLen: 32, SuppressPrefixLen: -1}
	if err := s.AddRule(ipv4.ProtocolNumber, rule, stack.RuleInsert{}); err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	r, err := s.FindRouteFlow(stack.RouteFlow{}, 0, src, dst, ipv4.ProtocolNumber, false)
	if err != nil {
		t.Fatalf("FindRouteFlow(%s, %s): %v", src, dst, err)
	}
	defer r.Release()
	if r.OutgoingNIC() != fibWG0 || r.LocalAddress() != src || r.NextHop() != gw {
		t.Errorf("route = %s via %s on NIC %d, want %s via %s on NIC %d", r.LocalAddress(), r.NextHop(), r.OutgoingNIC(), src, gw, fibWG0)
	}
}

func TestRuleSourceAndInterfaceMatches(t *testing.T) {
	s := newFibStack(t)
	s.AddRoute(tcpip.Route{Destination: fibSubnet(t, 0, 0, 0, 0, 0), NIC: fibWG0, RouteAttrs: tcpip.RouteAttrs{Table: 100}})
	from := fibAddr(192, 168, 7, 0)
	rules := []stack.PolicyRule{
		{Priority: 100, Action: stack.RuleActionToTable, Table: 100, Src: from, SrcLen: 24, SuppressPrefixLen: -1},
		{Priority: 200, Action: stack.RuleActionToTable, Table: 100, InputName: "eth0", SuppressPrefixLen: -1},
	}
	for _, r := range rules {
		if err := s.AddRule(ipv4.ProtocolNumber, r, stack.RuleInsert{Excl: true}); err != nil {
			t.Fatalf("AddRule: %v", err)
		}
	}
	dst := fibAddr(8, 8, 8, 8)
	if got, err := outgoingNIC(t, s, stack.RouteFlow{Source: fibAddr(192, 168, 7, 9)}, dst); err != nil || got != fibWG0 {
		t.Errorf("forwarded packet from the source prefix = (%d, %v), want NIC %d", got, err, fibWG0)
	}
	if got, err := outgoingNIC(t, s, stack.RouteFlow{Source: fibAddr(192, 168, 8, 9)}, dst); err != nil || got != fibEth0 {
		t.Errorf("forwarded packet from another source = (%d, %v), want NIC %d", got, err, fibEth0)
	}
	if got, err := outgoingNIC(t, s, stack.RouteFlow{InputNIC: fibEth0}, dst); err != nil || got != fibWG0 {
		t.Errorf("packet from eth0 = (%d, %v), want NIC %d", got, err, fibWG0)
	}
	if got, err := outgoingNIC(t, s, stack.RouteFlow{InputNIC: fibWG0}, dst); err != nil || got != fibEth0 {
		t.Errorf("packet from wg0 = (%d, %v), want NIC %d", got, err, fibEth0)
	}
}

func loadTCPStack(t *testing.T, original *stack.Stack) *stack.Stack {
	t.Helper()
	var buf bytes.Buffer
	if _, err := state.Save(t.Context(), &buf, original); err != nil {
		t.Fatalf("Save: %v", err)
	}
	restored := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	t.Cleanup(restored.Destroy)
	restored.SetAllowLiveTCPMigration(true)
	if _, err := state.Load(t.Context(), &buf, restored); err != nil {
		t.Fatalf("Load: %v", err)
	}
	return restored
}

func TestTCPRestoreLinkLocalScope(t *testing.T) {
	c := testcontext.New(t, 1500)
	t.Cleanup(c.Cleanup)
	c.Stack().SetAllowLiveTCPMigration(true)
	c.Stack().SetRemoveConf(true)
	c.Stack().SetRouteTable(nil)
	local := netip.MustParseAddr("fe80::1")
	peer := tcpip.FullAddress{NIC: fibEth0, Addr: netip.MustParseAddr("fe80::2"), Port: testcontext.TestPort}
	addr := tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(local, 64)}
	if err := c.Stack().AddProtocolAddress(peer.NIC, addr, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	c.CreateV6Endpoint(true)
	err := c.EP.Connect(peer)
	if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
		t.Fatalf("Connect: %v, want connection started", err)
	}
	syn := c.GetV6PacketWithAddrs(local, peer.Addr)
	defer syn.Release()
	h := header.TCP(header.IPv6(syn.AsSlice()).Payload())
	c.SendV6PacketWithAddrs(nil, &testcontext.Headers{
		SrcPort: peer.Port,
		DstPort: h.SourcePort(),
		Flags:   header.TCPFlagSyn | header.TCPFlagAck,
		SeqNum:  testcontext.TestInitialSequenceNumber,
		AckNum:  seqnum.Value(h.SequenceNumber()).Add(1),
		RcvWnd:  30000,
	}, peer.Addr, local)
	c.GetV6PacketWithAddrs(local, peer.Addr).Release()
	if got, err := c.EP.GetRemoteAddress(); err != nil || got != peer {
		t.Fatalf("peer before save = (%+v, %v), want %+v", got, err, peer)
	}

	restored := loadTCPStack(t, c.Stack())
	link := channel.New(8, 1500, "")
	if err := restored.CreateNIC(peer.NIC, link); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	if err := restored.AddProtocolAddress(peer.NIC, addr, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress after load: %v", err)
	}
	restored.Restore()
	id := stack.TransportEndpointID{
		Local:  netip.AddrPortFrom(local, h.SourcePort()),
		Remote: netip.AddrPortFrom(peer.Addr, peer.Port),
	}
	ep, ok := restored.FindTransportEndpoint(ipv6.ProtocolNumber, tcp.ProtocolNumber, id, peer.NIC).(*tcp.Endpoint)
	if !ok || ep.EndpointState() != tcp.StateEstablished {
		t.Fatal("missing established link-local connection after restore without a FIB route")
	}
	if got, err := ep.GetRemoteAddress(); err != nil || got != peer {
		t.Fatalf("peer after restore = (%+v, %v), want %+v", got, err, peer)
	}
}

func TestTCPRestoreRemapsOnlyBoundSourceNIC(t *testing.T) {
	const sourceNIC tcpip.NICID = 3
	for _, tc := range []struct {
		name    string
		wantNIC tcpip.NICID
		device  tcpip.NICID
		egress  tcpip.NICID
	}{
		{"unbound", 0, 0, fibWG0},
		{"bound", sourceNIC, 0, fibWG0},
		{"bound to device", sourceNIC, fibEth0, fibEth0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testcontext.New(t, 1500)
			t.Cleanup(c.Cleanup)
			c.Stack().SetAllowLiveTCPMigration(true)
			c.Stack().SetRemoveConf(true)
			c.Create(-1)
			if err := c.EP.SocketOptions().SetBindToDevice(int32(tc.device)); err != nil {
				t.Fatalf("SetBindToDevice: %v", err)
			}
			if tc.wantNIC != 0 {
				if err := c.EP.Bind(tcpip.FullAddress{NIC: fibEth0, Addr: testcontext.StackAddr}); err != nil {
					t.Fatalf("Bind: %v", err)
				}
			}
			c.Connect(testcontext.TestInitialSequenceNumber, 30000, nil)

			restored := loadTCPStack(t, c.Stack())
			egress := channel.New(8, 1500, "")
			for _, n := range []struct {
				id   tcpip.NICID
				addr netip.Prefix
				link *channel.Endpoint
			}{
				{sourceNIC, testcontext.StackAddrWithPrefix, channel.New(8, 1500, "")},
				{tc.egress, tcpip.FullPrefix(fibAddr(10, 9, 0, 2)), egress},
			} {
				if err := restored.CreateNIC(n.id, n.link); err != nil {
					t.Fatalf("CreateNIC(%d): %v", n.id, err)
				}
				addr := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: n.addr}
				if err := restored.AddProtocolAddress(n.id, addr, stack.AddressProperties{}); err != nil {
					t.Fatalf("AddProtocolAddress(%d): %v", n.id, err)
				}
			}
			if err := restored.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true); err != nil {
				t.Fatalf("SetForwardingDefaultAndAllNICs: %v", err)
			}
			rule := stack.PolicyRule{Priority: 100, Action: stack.RuleActionToTable, Table: 100, Src: testcontext.StackAddr, SrcLen: 32, SuppressPrefixLen: -1}
			if err := restored.AddRule(ipv4.ProtocolNumber, rule, stack.RuleInsert{}); err != nil {
				t.Fatalf("AddRule: %v", err)
			}
			restored.SetRouteTable([]tcpip.Route{
				{Destination: header.IPv4EmptySubnet, NIC: tc.egress, RouteAttrs: tcpip.RouteAttrs{Table: rule.Table}},
				{Destination: header.IPv4EmptySubnet, NIC: sourceNIC},
			})
			restored.Restore()
			for _, ep := range restored.RegisteredEndpoints() {
				e, ok := ep.(*tcp.Endpoint)
				if !ok || e.EndpointState() != tcp.StateEstablished {
					continue
				}
				local, err := e.GetLocalAddress()
				if err != nil || local.Addr != testcontext.StackAddr || local.NIC != tc.wantNIC {
					t.Fatalf("GetLocalAddress = (%+v, %v), want %s on NIC %d", local, err, testcontext.StackAddr, tc.wantNIC)
				}
				if _, err := e.Write(bytes.NewReader([]byte{1}), tcpip.WriteOptions{}); err != nil {
					t.Fatalf("Write after migration: %v", err)
				}
				pkt := egress.Read()
				if pkt == nil {
					t.Fatalf("no packet on NIC %d after migration", tc.egress)
				}
				defer pkt.DecRef()
				if got := pkt.Network().SourceAddress(); got != testcontext.StackAddr {
					t.Fatalf("source = %s, want %s", got, testcontext.StackAddr)
				}
				return
			}
			t.Fatal("no established TCP endpoint after migration")
		})
	}
}

func TestTCPRestoreKeepsTrafficClassRoute(t *testing.T) {
	const (
		mark = 17
		tos  = 0x10
	)
	for _, want := range []tcp.EndpointState{tcp.StateEstablished, tcp.StateSynSent} {
		t.Run(want.String(), func(t *testing.T) {
			c := testcontext.New(t, 1500)
			t.Cleanup(c.Cleanup)
			c.Stack().SetAllowLiveTCPMigration(true)
			c.Stack().SetRemoveConf(true)
			rule := stack.PolicyRule{Priority: 100, Action: stack.RuleActionToTable, Table: 100, Mark: mark, MarkMask: 0xffffffff, SuppressPrefixLen: -1}
			if err := c.Stack().AddRule(ipv4.ProtocolNumber, rule, stack.RuleInsert{}); err != nil {
				t.Fatalf("AddRule: %v", err)
			}
			route := tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: fibEth0, RouteAttrs: tcpip.RouteAttrs{Table: rule.Table, TOS: tos}}
			c.Stack().SetRouteTable([]tcpip.Route{route})
			c.Create(-1)
			c.EP.SocketOptions().SetMark(mark)
			if err := c.EP.SetSockOptInt(tcpip.IPv4TOSOption, tos); err != nil {
				t.Fatalf("SetSockOptInt: %v", err)
			}
			if want == tcp.StateEstablished {
				c.Connect(testcontext.TestInitialSequenceNumber, 30000, nil)
			} else {
				err := c.EP.Connect(tcpip.FullAddress{Addr: testcontext.TestAddr, Port: testcontext.TestPort})
				if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
					t.Fatalf("Connect: %v, want connection started", err)
				}
			}
			if got := tcp.EndpointState(c.EP.State()); got != want {
				t.Fatalf("before save: state = %v, want %v", got, want)
			}
			restored := loadTCPStack(t, c.Stack())
			if err := restored.CreateNIC(1, channel.New(8, 1500, "")); err != nil {
				t.Fatalf("CreateNIC: %v", err)
			}
			addr := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: testcontext.StackAddrWithPrefix}
			if err := restored.AddProtocolAddress(1, addr, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress: %v", err)
			}
			restored.SetRouteTable([]tcpip.Route{route})
			restored.Restore()
			for _, ep := range restored.RegisteredEndpoints() {
				if e, ok := ep.(*tcp.Endpoint); ok && e.EndpointState() == want {
					return
				}
			}
			t.Fatalf("no restored TCP endpoint in state %v with the original mark and TOS", want)
		})
	}
}

func TestBoundIPv4OnLinkFallback(t *testing.T) {
	primary := fibAddr(10, 9, 0, 2)
	secondary := fibAddr(192, 0, 2, 2)
	uplink := fibAddr(10, 0, 0, 2)
	for _, tc := range []struct {
		name       string
		proto      tcpip.TransportProtocolNumber
		bind       netip.Addr
		unnumbered bool
		want       netip.Addr
	}{
		{"TCP wildcard", tcp.ProtocolNumber, netip.Addr{}, false, primary},
		{"TCP exact", tcp.ProtocolNumber, secondary, false, secondary},
		{"TCP unnumbered", tcp.ProtocolNumber, netip.Addr{}, true, uplink},
		{"UDP wildcard", udp.ProtocolNumber, netip.Addr{}, false, primary},
		{"UDP exact", udp.ProtocolNumber, secondary, false, secondary},
		{"UDP unnumbered", udp.ProtocolNumber, netip.Addr{}, true, uplink},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newFibStack(t, tcp.NewProtocol, udp.NewProtocol)
			if tc.unnumbered {
				if err := s.RemoveAddress(fibWG0, primary); err != nil {
					t.Fatalf("RemoveAddress: %v", err)
				}
			} else {
				addr := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.FullPrefix(secondary)}
				if err := s.AddProtocolAddress(fibWG0, addr, stack.AddressProperties{}); err != nil {
					t.Fatalf("AddProtocolAddress: %v", err)
				}
			}
			ep, err := s.NewEndpoint(tc.proto, ipv4.ProtocolNumber, &waiter.Queue{})
			if err != nil {
				t.Fatalf("NewEndpoint: %v", err)
			}
			defer ep.Close()
			if err := ep.SocketOptions().SetBindToDevice(int32(fibWG0)); err != nil {
				t.Fatalf("SetBindToDevice: %v", err)
			}
			if err := ep.Bind(tcpip.FullAddress{Addr: tc.bind}); err != nil {
				t.Fatalf("Bind: %v", err)
			}
			dst := tcpip.FullAddress{Addr: fibAddr(192, 0, 2, 1), Port: 8080}
			err = ep.Connect(dst)
			if tc.proto == tcp.ProtocolNumber {
				if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
					t.Fatalf("Connect: %v, want connection started", err)
				}
			} else {
				if err != nil {
					t.Fatalf("Connect: %v", err)
				}
				if _, err := ep.Write(bytes.NewReader([]byte{1}), tcpip.WriteOptions{}); err != nil {
					t.Fatalf("Write: %v", err)
				}
			}
			pkt := s.GetLinkEndpointByName("wg0").(*channel.Endpoint).Read()
			if pkt == nil {
				t.Fatal("no packet on wg0 without a matching route")
			}
			defer pkt.DecRef()
			if src, dest := pkt.Network().SourceAddress(), pkt.Network().DestinationAddress(); src != tc.want || dest != dst.Addr {
				t.Fatalf("packet on wg0 = %s -> %s, want %s -> %s", src, dest, tc.want, dst.Addr)
			}
		})
	}
}

func TestUnnumberedBoundIPv4KeepsGateway(t *testing.T) {
	s := newFibStack(t)
	if err := s.RemoveAddress(fibWG0, fibAddr(10, 9, 0, 2)); err != nil {
		t.Fatalf("RemoveAddress: %v", err)
	}
	for _, addr := range []struct {
		ip  netip.Addr
		peb stack.PrimaryEndpointBehavior
	}{
		{header.IPv4Loopback, stack.FirstPrimaryEndpoint},
		{fibAddr(192, 0, 2, 2), stack.CanBePrimaryEndpoint},
	} {
		pa := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.FullPrefix(addr.ip)}
		if err := s.AddProtocolAddress(fibEth0, pa, stack.AddressProperties{PEB: addr.peb}); err != nil {
			t.Fatalf("AddProtocolAddress(%s): %v", addr.ip, err)
		}
	}
	dst := fibAddr(192, 0, 2, 1)
	gw := fibAddr(10, 9, 0, 1)
	s.AddRoute(tcpip.Route{Destination: tcpip.FullPrefix(dst), Gateway: gw, NIC: fibWG0})
	r, err := s.FindRouteFlow(stack.RouteFlow{BoundNIC: fibWG0}, 0, netip.Addr{}, dst, ipv4.ProtocolNumber, false)
	if err != nil {
		t.Fatalf("FindRouteFlow: %v", err)
	}
	defer r.Release()
	if r.OutgoingNIC() != fibWG0 || r.NextHop() != gw || r.LocalAddress() != fibAddr(10, 0, 0, 2) {
		t.Fatalf("route = %s via %s on NIC %d, want 10.0.0.2 via %s on NIC %d", r.LocalAddress(), r.NextHop(), r.OutgoingNIC(), gw, fibWG0)
	}
}

func TestConnectHonorsBoundDevicePolicy(t *testing.T) {
	for _, proto := range []tcpip.TransportProtocolNumber{tcp.ProtocolNumber, udp.ProtocolNumber} {
		s := newFibStack(t, tcp.NewProtocol, udp.NewProtocol)
		if err := s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true); err != nil {
			t.Fatalf("SetForwardingDefaultAndAllNICs: %v", err)
		}
		ep, err := s.NewEndpoint(proto, ipv4.ProtocolNumber, &waiter.Queue{})
		if err != nil {
			t.Fatalf("NewEndpoint(%d): %v", proto, err)
		}
		defer ep.Close()
		if err := ep.SocketOptions().SetBindToDevice(int32(fibWG0)); err != nil {
			t.Fatalf("SetBindToDevice: %v", err)
		}
		dst := tcpip.FullAddress{NIC: fibEth0, Addr: fibAddr(192, 0, 2, 1), Port: 8080}
		s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: fibWG0, Gateway: fibAddr(10, 9, 0, 1)})
		if err := s.AddRule(ipv4.ProtocolNumber, stack.PolicyRule{Priority: 100, Action: stack.RuleActionProhibit, OutputName: "wg0"}, stack.RuleInsert{}); err != nil {
			t.Fatalf("AddRule: %v", err)
		}
		err = ep.Connect(dst)
		if _, ok := err.(*tcpip.ErrHostUnreachable); !ok {
			t.Errorf("protocol %d: Connect with conflicting NIC = %v, want host unreachable", proto, err)
		}
		dst.NIC = 0
		err = ep.Connect(dst)
		if proto == tcp.ProtocolNumber {
			if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
				t.Fatalf("TCP Connect bound to wg0: %v, want connection started", err)
			}
		} else {
			if err != nil {
				t.Fatalf("UDP Connect bound to wg0: %v", err)
			}
			if _, err := ep.Write(bytes.NewReader([]byte{1}), tcpip.WriteOptions{}); err != nil {
				t.Fatalf("UDP Write: %v", err)
			}
		}
		pkt := s.GetLinkEndpointByName("wg0").(*channel.Endpoint).Read()
		if pkt == nil {
			t.Fatalf("protocol %d: no packet on wg0 after FIB rejection", proto)
		}
		if next := pkt.EgressRoute.NextHop; next.IsValid() {
			t.Errorf("protocol %d: packet on wg0 via %s, want on-link", proto, next)
		}
		pkt.DecRef()
	}
}

func setOutputDNAT(s *stack.Stack, proto tcpip.NetworkProtocolNumber, backend netip.Addr) {
	ipt := s.IPTables()
	table := ipt.GetTable(stack.NATID, backend.Is6())
	i := table.BuiltinChains[stack.Output]
	table.Rules[i].Filter = stack.IPHeaderFilter{Protocol: udp.ProtocolNumber, CheckProtocol: true}
	table.Rules[i].Target = &stack.DNATTarget{NetworkProtocol: proto, Addr: backend, ChangeAddress: true}
	table.Rules[i+1].Target = &stack.AcceptTarget{}
	ipt.ForceReplaceTable(stack.NATID, table, backend.Is6())
}

func TestOutputDNATLocalDestinationHonorsBoundDevice(t *testing.T) {
	for _, tc := range []struct {
		name    string
		proto   tcpip.NetworkProtocolNumber
		src     netip.Addr
		dst     netip.Addr
		backend netip.Addr
	}{
		{"IPv4", ipv4.ProtocolNumber, fibAddr(10, 0, 0, 2), fibAddr(203, 0, 113, 1), fibAddr(192, 0, 2, 1)},
		{"IPv6 link-local", ipv6.ProtocolNumber, netip.MustParseAddr("fe80::1"), netip.MustParseAddr("fe80::3"), netip.MustParseAddr("fe80::2")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
				HandleLocal:        true,
			})
			defer s.Destroy()
			eth0 := channel.New(4, 1500, "")
			for _, n := range []struct {
				id   tcpip.NICID
				link *channel.Endpoint
				addr netip.Addr
			}{
				{fibEth0, eth0, tc.src},
				{fibWG0, channel.New(4, 1500, ""), tc.backend},
			} {
				if err := s.CreateNIC(n.id, n.link); err != nil {
					t.Fatalf("CreateNIC(%d): %v", n.id, err)
				}
				addr := tcpip.ProtocolAddress{Protocol: tc.proto, AddressWithPrefix: tcpip.FullPrefix(n.addr)}
				if err := s.AddProtocolAddress(n.id, addr, stack.AddressProperties{}); err != nil {
					t.Fatalf("AddProtocolAddress(%d): %v", n.id, err)
				}
			}
			s.AddRoute(tcpip.Route{Destination: netip.PrefixFrom(tc.src, 0).Masked(), NIC: fibEth0})
			setOutputDNAT(s, tc.proto, tc.backend)
			ep, err := s.NewEndpoint(udp.ProtocolNumber, tc.proto, &waiter.Queue{})
			if err != nil {
				t.Fatalf("NewEndpoint: %v", err)
			}
			defer ep.Close()
			if err := ep.SocketOptions().SetBindToDevice(int32(fibEth0)); err != nil {
				t.Fatalf("SetBindToDevice: %v", err)
			}
			dst := tcpip.FullAddress{Addr: tc.dst, Port: 8080}
			if _, err := ep.Write(bytes.NewReader([]byte{1}), tcpip.WriteOptions{To: &dst}); err != nil {
				t.Fatalf("Write: %v", err)
			}
			pkt := eth0.Read()
			if pkt == nil {
				t.Fatal("no packet on eth0 for a backend owned only by wg0")
			}
			defer pkt.DecRef()
			if got := pkt.Network().DestinationAddress(); got != tc.backend {
				t.Fatalf("destination = %s, want %s", got, tc.backend)
			}
		})
	}
}

func TestOutputDNATMatchesPacketPolicy(t *testing.T) {
	for _, tc := range []struct {
		name    string
		proto   tcpip.NetworkProtocolNumber
		option  tcpip.SockOptInt
		src     netip.Addr
		dst     netip.Addr
		backend netip.Addr
	}{
		{"IPv4", ipv4.ProtocolNumber, tcpip.IPv4TOSOption, fibAddr(10, 0, 0, 2), fibAddr(203, 0, 113, 1), fibAddr(192, 0, 2, 1)},
		{"IPv6", ipv6.ProtocolNumber, tcpip.IPv6TrafficClassOption, netip.MustParseAddr("2001:db8:1::2"), netip.MustParseAddr("2001:db8:2::1"), netip.MustParseAddr("2001:db8:3::1")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
			})
			defer s.Destroy()
			eth0 := channel.New(4, 1500, "")
			if err := s.CreateNIC(fibEth0, eth0); err != nil {
				t.Fatalf("CreateNIC: %v", err)
			}
			if err := s.AddProtocolAddress(fibEth0, tcpip.ProtocolAddress{Protocol: tc.proto, AddressWithPrefix: tcpip.FullPrefix(tc.src)}, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress: %v", err)
			}
			wg0 := channel.New(4, 1500, "")
			if err := s.CreateNIC(fibWG0, wg0); err != nil {
				t.Fatalf("CreateNIC(wg0): %v", err)
			}
			if err := s.AddProtocolAddress(fibWG0, tcpip.ProtocolAddress{Protocol: tc.proto, AddressWithPrefix: tcpip.FullPrefix(tc.backend.Next())}, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress(wg0): %v", err)
			}
			if err := s.SetForwardingDefaultAndAllNICs(tc.proto, true); err != nil {
				t.Fatalf("SetForwardingDefaultAndAllNICs: %v", err)
			}
			s.AddRoute(tcpip.Route{Destination: tcpip.FullPrefix(tc.dst), NIC: fibEth0})
			s.AddRoute(tcpip.Route{Destination: tcpip.FullPrefix(tc.backend), NIC: fibWG0})
			rule := stack.PolicyRule{
				Priority: 100, Action: stack.RuleActionProhibit,
				Src: tc.src, SrcLen: uint8(tc.src.BitLen()),
				Dst: tc.backend, DstLen: uint8(tc.backend.BitLen()),
				TOS: 0x10, Mark: 17, MarkMask: 0xffffffff,
			}
			if err := s.AddRule(tc.proto, rule, stack.RuleInsert{}); err != nil {
				t.Fatalf("AddRule: %v", err)
			}
			setOutputDNAT(s, tc.proto, tc.backend)

			ep, err := s.NewEndpoint(udp.ProtocolNumber, tc.proto, &waiter.Queue{})
			if err != nil {
				t.Fatalf("NewEndpoint: %v", err)
			}
			defer ep.Close()
			ep.SocketOptions().SetMark(17)
			if err := ep.SetSockOptInt(tc.option, 0x10); err != nil {
				t.Fatalf("SetSockOptInt: %v", err)
			}
			dst := tcpip.FullAddress{Addr: tc.dst, Port: 8080}
			_, err = ep.Write(bytes.NewReader([]byte{1}), tcpip.WriteOptions{To: &dst})
			if _, ok := err.(*tcpip.ErrRouteProhibited); !ok {
				t.Fatalf("Write after DNAT = %v, want prohibited", err)
			}

			ep.SocketOptions().SetMark(0)
			if err := ep.SocketOptions().SetBindToDevice(int32(fibEth0)); err != nil {
				t.Fatalf("SetBindToDevice(eth0): %v", err)
			}
			_, err = ep.Write(bytes.NewReader([]byte{1}), tcpip.WriteOptions{To: &dst})
			if tc.proto == ipv4.ProtocolNumber {
				if err != nil {
					t.Fatalf("Write bound to eth0 after IPv4 DNAT: %v", err)
				}
				pkt := eth0.Read()
				if pkt == nil {
					t.Fatal("no on-link packet on eth0 after IPv4 DNAT")
				}
				defer pkt.DecRef()
				if got := pkt.Network().DestinationAddress(); got != tc.backend {
					t.Fatalf("packet on eth0 sent to %s, want %s", got, tc.backend)
				}
			} else if _, ok := err.(*tcpip.ErrNetworkUnreachable); !ok {
				t.Fatalf("Write bound to eth0 after IPv6 DNAT = %v, want network unreachable", err)
			}
			if pkt := wg0.Read(); pkt != nil {
				pkt.DecRef()
				t.Fatal("bound DNAT packet escaped on wg0")
			}
			if err := ep.SocketOptions().SetBindToDevice(0); err != nil {
				t.Fatalf("SetBindToDevice(0): %v", err)
			}
			if _, err := ep.Write(bytes.NewReader([]byte{1}), tcpip.WriteOptions{To: &dst}); err != nil {
				t.Fatalf("Write unbound after DNAT: %v", err)
			}
			pkt := wg0.Read()
			if pkt == nil {
				t.Fatal("no packet on wg0 after unbound DNAT")
			}
			defer pkt.DecRef()
			if got := pkt.Network().DestinationAddress(); got != tc.backend {
				t.Fatalf("packet on wg0 sent to %s, want %s", got, tc.backend)
			}
		})
	}
}

func TestUDPConnectChecksSelectedSource(t *testing.T) {
	s := newFibStack(t, udp.NewProtocol)
	rule := stack.PolicyRule{Priority: 100, Action: stack.RuleActionProhibit, Src: fibAddr(10, 0, 0, 2), SrcLen: 32}
	if err := s.AddRule(ipv4.ProtocolNumber, rule, stack.RuleInsert{}); err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &waiter.Queue{})
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	defer ep.Close()
	dst := tcpip.FullAddress{Addr: fibAddr(192, 0, 2, 1), Port: 8080}
	err = ep.Connect(dst)
	if _, ok := err.(*tcpip.ErrRouteProhibited); !ok {
		t.Fatalf("Connect with automatic source = %v, want prohibited", err)
	}
	if err := ep.Bind(tcpip.FullAddress{}); err != nil {
		t.Fatalf("Bind after rejected connect: %v", err)
	}
	err = ep.Connect(dst)
	if _, ok := err.(*tcpip.ErrRouteProhibited); !ok {
		t.Fatalf("Connect after wildcard bind = %v, want prohibited", err)
	}
}

func TestWildcardBoundUDPSourceAfterRestore(t *testing.T) {
	s := newFibStack(t, udp.NewProtocol)
	s.SetRemoveConf(true)
	ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &waiter.Queue{})
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	defer ep.Close()
	bind := tcpip.FullAddress{Port: 12345}
	if err := ep.Bind(bind); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	dst := tcpip.FullAddress{Addr: fibAddr(192, 0, 2, 1), Port: 8080}
	if err := ep.Connect(dst); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	local, err := ep.GetLocalAddress()
	if err != nil || local.Addr != fibAddr(10, 0, 0, 2) {
		t.Fatalf("connected local address = (%+v, %v), want 10.0.0.2", local, err)
	}
	var buf bytes.Buffer
	if _, err := state.Save(t.Context(), &buf, s); err != nil {
		t.Fatalf("Save: %v", err)
	}

	for _, tc := range []struct {
		name     string
		prohibit bool
	}{
		{"new preferred source", false},
		{"original source prohibited", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			restored := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
			})
			defer restored.Destroy()
			if _, err := state.Load(t.Context(), bytes.NewReader(buf.Bytes()), restored); err != nil {
				t.Fatalf("Load: %v", err)
			}
			link := channel.New(4, 1500, "")
			if err := restored.CreateNIC(fibEth0, link); err != nil {
				t.Fatalf("CreateNIC: %v", err)
			}
			preferred := fibAddr(10, 0, 0, 3)
			for _, addr := range []netip.Addr{preferred, local.Addr} {
				pa := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.FullPrefix(addr)}
				if err := restored.AddProtocolAddress(fibEth0, pa, stack.AddressProperties{}); err != nil {
					t.Fatalf("AddProtocolAddress(%s): %v", addr, err)
				}
			}
			restored.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: fibEth0, SourceHint: preferred}})
			if tc.prohibit {
				rule := stack.PolicyRule{Priority: 100, Action: stack.RuleActionProhibit, Src: local.Addr, SrcLen: 32}
				if err := restored.AddRule(ipv4.ProtocolNumber, rule, stack.RuleInsert{}); err != nil {
					t.Fatalf("AddRule: %v", err)
				}
			}
			restored.Restore()
			eps := restored.RegisteredEndpoints()
			if tc.prohibit {
				if len(eps) != 0 {
					t.Fatal("restored a socket whose selected source is prohibited")
				}
				return
			}
			if len(eps) != 1 {
				t.Fatalf("restored %d endpoints, want 1", len(eps))
			}
			conn := eps[0].(tcpip.Endpoint)
			if got, err := conn.GetLocalAddress(); err != nil || got != local {
				t.Fatalf("restored local address = (%+v, %v), want %+v", got, err, local)
			}
			for _, to := range []*tcpip.FullAddress{nil, &dst} {
				if _, err := conn.Write(bytes.NewReader([]byte{1}), tcpip.WriteOptions{To: to}); err != nil {
					t.Fatalf("Write(To: %v): %v", to, err)
				}
				pkt := link.Read()
				if pkt == nil {
					t.Fatalf("no datagram after restore for To: %v", to)
				}
				got := pkt.Network().SourceAddress()
				pkt.DecRef()
				if got != local.Addr {
					t.Fatalf("Write(To: %v) source = %s, want %s", to, got, local.Addr)
				}
			}
			if err := conn.Disconnect(); err != nil {
				t.Fatalf("Disconnect: %v", err)
			}
			if got, err := conn.GetLocalAddress(); err != nil || got != bind {
				t.Fatalf("disconnected local address = (%+v, %v), want %+v", got, err, bind)
			}
		})
	}
}

func TestConnectedUDPSendToAcrossInterfaces(t *testing.T) {
	s := newFibStack(t, udp.NewProtocol)
	ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &waiter.Queue{})
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	defer ep.Close()
	if err := ep.Bind(tcpip.FullAddress{}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	peer := tcpip.FullAddress{Addr: fibAddr(192, 0, 2, 1), Port: 8080}
	if err := ep.Connect(peer); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	other := tcpip.FullAddress{Addr: fibAddr(198, 51, 100, 1), Port: 8080}
	s.SetRouteTable([]tcpip.Route{
		{Destination: tcpip.FullPrefix(other.Addr), NIC: fibWG0},
		{Destination: tcpip.FullPrefix(peer.Addr), NIC: fibWG0},
	})
	link := s.GetLinkEndpointByName("wg0").(*channel.Endpoint)
	for _, to := range []tcpip.FullAddress{other, peer} {
		if _, err := ep.Write(bytes.NewReader([]byte{1}), tcpip.WriteOptions{To: &to}); err != nil {
			t.Fatalf("Write(To: %v): %v", to, err)
		}
		pkt := link.Read()
		if pkt == nil {
			t.Fatalf("no datagram for %s on wg0", to.Addr)
		}
		src, dst := pkt.Network().SourceAddress(), pkt.Network().DestinationAddress()
		pkt.DecRef()
		if src != fibAddr(10, 0, 0, 2) || dst != to.Addr {
			t.Fatalf("datagram on wg0 = %s -> %s, want 10.0.0.2 -> %s", src, dst, to.Addr)
		}
	}
}

func TestConnectedUDPRevalidatesPolicy(t *testing.T) {
	dst := fibAddr(192, 0, 2, 1)
	for _, tc := range []struct {
		name   string
		rule   stack.PolicyRule
		change func(*testing.T, *stack.Stack, tcpip.Endpoint)
	}{
		{
			name: "socket mark",
			rule: stack.PolicyRule{Action: stack.RuleActionProhibit, Mark: 17, MarkMask: 0xffffffff},
			change: func(_ *testing.T, _ *stack.Stack, ep tcpip.Endpoint) {
				ep.SocketOptions().SetMark(17)
			},
		},
		{
			name: "traffic class",
			rule: stack.PolicyRule{Action: stack.RuleActionProhibit, TOS: 0x10},
			change: func(t *testing.T, _ *stack.Stack, ep tcpip.Endpoint) {
				if err := ep.SetSockOptInt(tcpip.IPv4TOSOption, 0x10); err != nil {
					t.Fatalf("SetSockOptInt: %v", err)
				}
			},
		},
		{
			name: "renamed output device",
			rule: stack.PolicyRule{Action: stack.RuleActionProhibit, OutputName: "uplink"},
			change: func(t *testing.T, s *stack.Stack, _ tcpip.Endpoint) {
				if err := s.SetNICName(fibEth0, "uplink"); err != nil {
					t.Fatalf("SetNICName: %v", err)
				}
			},
		},
		{
			name: "new rule",
			change: func(t *testing.T, s *stack.Stack, _ tcpip.Endpoint) {
				if err := s.AddRule(ipv4.ProtocolNumber, stack.PolicyRule{Priority: 100, Action: stack.RuleActionProhibit}, stack.RuleInsert{}); err != nil {
					t.Fatalf("AddRule: %v", err)
				}
			},
		},
		{
			name: "deleted rule",
			rule: stack.PolicyRule{Action: stack.RuleActionToTable, Table: 100, SuppressPrefixLen: -1},
			change: func(t *testing.T, s *stack.Stack, _ tcpip.Endpoint) {
				if _, err := s.DeleteRule(ipv4.ProtocolNumber, stack.RuleMatch{Priority: 100, HasPrio: true}); err != nil {
					t.Fatalf("DeleteRule: %v", err)
				}
			},
		},
		{
			name: "replaced route",
			change: func(t *testing.T, s *stack.Stack, _ tcpip.Endpoint) {
				rt := tcpip.Route{Destination: header.IPv4EmptySubnet, RouteAttrs: tcpip.RouteAttrs{Type: tcpip.RouteTypeProhibit}}
				if _, err := s.InsertRoute(rt, stack.RouteInsert{Replace: true}); err != nil {
					t.Fatalf("InsertRoute: %v", err)
				}
			},
		},
		{
			name: "new route",
			change: func(_ *testing.T, s *stack.Stack, _ tcpip.Endpoint) {
				s.AddRoute(tcpip.Route{Destination: tcpip.FullPrefix(dst), RouteAttrs: tcpip.RouteAttrs{Type: tcpip.RouteTypeProhibit}})
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newFibStack(t, udp.NewProtocol)
			if tc.rule.Action == stack.RuleActionToTable {
				s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: fibEth0, RouteAttrs: tcpip.RouteAttrs{Table: 100}})
				s.AddRoute(tcpip.Route{Destination: tcpip.FullPrefix(dst), RouteAttrs: tcpip.RouteAttrs{Type: tcpip.RouteTypeProhibit}})
			}
			if tc.rule.Action != 0 {
				tc.rule.Priority = 100
				if err := s.AddRule(ipv4.ProtocolNumber, tc.rule, stack.RuleInsert{}); err != nil {
					t.Fatalf("AddRule: %v", err)
				}
			}
			ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &waiter.Queue{})
			if err != nil {
				t.Fatalf("NewEndpoint: %v", err)
			}
			defer ep.Close()
			if tc.rule.OutputName != "" {
				if err := ep.SocketOptions().SetBindToDevice(int32(fibEth0)); err != nil {
					t.Fatalf("SetBindToDevice: %v", err)
				}
			}
			if err := ep.Connect(tcpip.FullAddress{Addr: dst, Port: 8080}); err != nil {
				t.Fatalf("Connect: %v", err)
			}
			tc.change(t, s, ep)
			n, err := ep.Write(bytes.NewReader([]byte{1}), tcpip.WriteOptions{})
			if tc.rule.OutputName != "" {
				if err != nil || n != 1 {
					t.Fatalf("Write after rename = (%d, %v), want (1, nil)", n, err)
				}
				pkt := s.GetLinkEndpointByName(tc.rule.OutputName).(*channel.Endpoint).Read()
				if pkt == nil {
					t.Fatal("no datagram on the renamed device")
				}
				defer pkt.DecRef()
				if next := pkt.EgressRoute.NextHop; next.IsValid() {
					t.Fatalf("datagram after rename via %s, want on-link", next)
				}
				return
			}
			if n != 0 || err == nil {
				t.Fatalf("Write after policy change = (%d, %v), want prohibited", n, err)
			} else if _, ok := err.(*tcpip.ErrRouteProhibited); !ok {
				t.Fatalf("Write after policy change: %v, want prohibited", err)
			}
		})
	}
}

func TestRuleActionsBlackholeProhibitUnreachable(t *testing.T) {
	for _, tc := range []struct {
		action stack.RuleAction
		want   string
	}{
		{stack.RuleActionBlackhole, (&tcpip.ErrRouteBlackhole{}).String()},
		{stack.RuleActionProhibit, (&tcpip.ErrRouteProhibited{}).String()},
		{stack.RuleActionUnreachable, (&tcpip.ErrNetworkUnreachable{}).String()},
	} {
		s := newFibStack(t)
		rule := stack.PolicyRule{Priority: 100, Action: tc.action, Mark: 5, MarkMask: 0xffffffff, SuppressPrefixLen: -1}
		if err := s.AddRule(ipv4.ProtocolNumber, rule, stack.RuleInsert{Excl: true}); err != nil {
			t.Fatalf("AddRule: %v", err)
		}
		_, err := outgoingNIC(t, s, stack.RouteFlow{Mark: 5}, fibAddr(8, 8, 8, 8))
		if err == nil || err.String() != tc.want {
			t.Errorf("action %d lookup = %v, want %q", tc.action, err, tc.want)
		}
		if got, err := outgoingNIC(t, s, stack.RouteFlow{}, fibAddr(8, 8, 8, 8)); err != nil || got != fibEth0 {
			t.Errorf("action %d unmarked lookup = (%d, %v), want NIC %d", tc.action, got, err, fibEth0)
		}
	}
}

func TestGotoRuleSkipsTheRulesInBetween(t *testing.T) {
	s := newFibStack(t)
	s.AddRoute(tcpip.Route{Destination: fibSubnet(t, 0, 0, 0, 0, 0), NIC: fibWG0, RouteAttrs: tcpip.RouteAttrs{Table: 100}})
	for _, r := range []stack.PolicyRule{
		{Priority: 100, Action: stack.RuleActionGoto, Goto: 300, SuppressPrefixLen: -1},
		{Priority: 200, Action: stack.RuleActionBlackhole, SuppressPrefixLen: -1},
		{Priority: 300, Action: stack.RuleActionToTable, Table: 100, SuppressPrefixLen: -1},
	} {
		if err := s.AddRule(ipv4.ProtocolNumber, r, stack.RuleInsert{Excl: true}); err != nil {
			t.Fatalf("AddRule %d: %v", r.Priority, err)
		}
	}
	if got, err := outgoingNIC(t, s, stack.RouteFlow{}, fibAddr(8, 8, 8, 8)); err != nil || got != fibWG0 {
		t.Errorf("lookup = (%d, %v), want NIC %d", got, err, fibWG0)
	}
	if err := s.AddRule(ipv4.ProtocolNumber, stack.PolicyRule{Priority: 500, Action: stack.RuleActionGoto, Goto: 400}, stack.RuleInsert{}); !errors.Is(err, stack.ErrRuleInvalid) {
		t.Errorf("goto to a lower priority = %v, want ErrRuleInvalid", err)
	}
}

func TestAddRuleOrdersRulesAndRejectsDuplicates(t *testing.T) {
	s := newFibStack(t)
	// A rule added with AutoPriority gets 32765, and the next one gets
	// 32764, as the successive "ip rule add" commands of wg-quick do.
	// The assigned priorities are observed in Rules rather than by querying
	// a default in advance. The probe rules are deleted again so the
	// explicit-priority checks below start from the default rules.
	autoRule := stack.PolicyRule{Action: stack.RuleActionToTable, Table: 101, SuppressPrefixLen: -1}
	for _, want := range [][]uint32{{32765}, {32764, 32765}} {
		if err := s.AddRule(ipv4.ProtocolNumber, autoRule, stack.RuleInsert{AutoPriority: true}); err != nil {
			t.Fatalf("AddRule with AutoPriority: %v", err)
		}
		var got []uint32
		for _, r := range s.Rules(ipv4.ProtocolNumber) {
			if r.Table == autoRule.Table {
				got = append(got, r.Priority)
			}
		}
		if len(got) != len(want) {
			t.Fatalf("auto-priority rule priorities = %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("auto-priority rule priorities = %v, want %v", got, want)
			}
		}
	}
	for _, prio := range []uint32{32764, 32765} {
		if _, err := s.DeleteRule(ipv4.ProtocolNumber, stack.RuleMatch{HasPrio: true, Priority: prio}); err != nil {
			t.Fatalf("DeleteRule auto-priority probe at %d: %v", prio, err)
		}
	}
	rule := stack.PolicyRule{Priority: 32765, Action: stack.RuleActionToTable, Table: 100, SuppressPrefixLen: -1}
	if err := s.AddRule(ipv4.ProtocolNumber, rule, stack.RuleInsert{Excl: true}); err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	if err := s.AddRule(ipv4.ProtocolNumber, rule, stack.RuleInsert{Excl: true}); !errors.Is(err, stack.ErrRuleExists) {
		t.Errorf("duplicate rule with Excl = %v, want ErrRuleExists", err)
	}
	// rule_exists() compares the whole rule. A rule with another priority, mark,
	// or interface is a new rule, although it names the same table.
	for name, other := range map[string]stack.PolicyRule{
		"another priority": {Priority: 32764, Action: stack.RuleActionToTable, Table: 100, SuppressPrefixLen: -1},
		"a mark":           {Priority: 32765, Action: stack.RuleActionToTable, Table: 100, Mark: 7, MarkMask: 0xffffffff, SuppressPrefixLen: -1},
		"an interface":     {Priority: 32765, Action: stack.RuleActionToTable, Table: 100, InputName: "eth0", SuppressPrefixLen: -1},
		"a suppress":       {Priority: 32765, Action: stack.RuleActionToTable, Table: 100, SuppressPrefixLen: 0},
	} {
		if err := s.AddRule(ipv4.ProtocolNumber, other, stack.RuleInsert{Excl: true}); err != nil {
			t.Errorf("rule with %s and Excl = %v, want success", name, err)
		}
		if _, err := s.DeleteRule(ipv4.ProtocolNumber, stack.RuleMatch{HasPrio: true, Priority: other.Priority, Action: other.Action, Mark: &other.Mark, InputName: &other.InputName, Suppress: &other.SuppressPrefixLen}); err != nil {
			t.Fatalf("DeleteRule: %v", err)
		}
	}
	if err := s.AddRule(ipv4.ProtocolNumber, rule, stack.RuleInsert{}); err != nil {
		t.Errorf("duplicate rule without Excl = %v, want success", err)
	}
	var got []uint32
	for _, r := range s.Rules(ipv4.ProtocolNumber) {
		got = append(got, r.Priority)
	}
	want := []uint32{0, 32765, 32765, 32766, 32767}
	if len(got) != len(want) {
		t.Fatalf("priorities = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("priorities = %v, want %v", got, want)
		}
	}
}

func TestDeleteRuleMatchesGivenFieldsOnly(t *testing.T) {
	s := newFibStack(t)
	rule := stack.PolicyRule{Priority: 100, Action: stack.RuleActionToTable, Table: 100, Mark: 3, MarkMask: 0xffffffff, SuppressPrefixLen: -1}
	if err := s.AddRule(ipv4.ProtocolNumber, rule, stack.RuleInsert{Excl: true}); err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	if _, err := s.DeleteRule(ipv4.ProtocolNumber, stack.RuleMatch{HasPrio: true, Priority: 101}); !errors.Is(err, stack.ErrRuleNotFound) {
		t.Errorf("delete of a missing priority = %v, want ErrRuleNotFound", err)
	}
	if _, err := s.DeleteRule(ipv4.ProtocolNumber, stack.RuleMatch{HasPrio: true, Priority: 100}); err != nil {
		t.Errorf("delete by priority = %v", err)
	}
	if _, err := s.DeleteRule(ipv4.ProtocolNumber, stack.RuleMatch{HasPrio: true, Priority: 32766}); err != nil {
		t.Errorf("delete of the default rule main = %v", err)
	}
	if _, err := outgoingNIC(t, s, stack.RouteFlow{}, fibAddr(8, 8, 8, 8)); err == nil {
		t.Errorf("lookup without the rule main succeeded, want network unreachable")
	}
}

func TestIPv4RouteTOSPrecedesMetric(t *testing.T) {
	s := newFibStack(t)
	dst := fibAddr(192, 0, 2, 1)
	prefix := netip.PrefixFrom(dst, 24).Masked()
	for _, rt := range []tcpip.Route{
		{Destination: prefix, NIC: fibEth0, RouteAttrs: tcpip.RouteAttrs{Metric: 10}},
		{Destination: prefix, NIC: fibWG0, RouteAttrs: tcpip.RouteAttrs{TOS: 0x10, Metric: 20}},
		{Destination: prefix, NIC: fibEth0, RouteAttrs: tcpip.RouteAttrs{TOS: 0x10, Metric: 20}},
		{Destination: prefix, NIC: fibEth0, RouteAttrs: tcpip.RouteAttrs{TOS: 0x10, Metric: 30}},
	} {
		if _, err := s.InsertRoute(rt, stack.RouteInsert{Create: true, Append: true}); err != nil {
			t.Fatalf("InsertRoute(%+v): %v", rt, err)
		}
	}
	for _, tc := range []struct {
		tos  uint8
		want tcpip.NICID
	}{
		{0x10, fibWG0},
		{0x13, fibWG0},
		{0x08, fibEth0},
		{0, fibEth0},
	} {
		if got, err := outgoingNIC(t, s, stack.RouteFlow{TOS: tc.tos}, dst); err != nil || got != tc.want {
			t.Errorf("lookup with TOS %#x = (%d, %v), want NIC %d", tc.tos, got, err, tc.want)
		}
	}
}

func TestInsertRouteFollowsNetlinkFlags(t *testing.T) {
	s := newFibStack(t)
	dst := fibSubnet(t, 10, 50, 0, 0, 24)
	first := tcpip.Route{Destination: dst, NIC: fibEth0, RouteAttrs: tcpip.RouteAttrs{Metric: 10}}
	if res, err := s.InsertRoute(first, stack.RouteInsert{Create: true, Excl: true}); err != nil || !res.Added {
		t.Fatalf("add = (%+v, %v)", res, err)
	}
	other := first
	other.NIC = fibWG0
	if _, err := s.InsertRoute(other, stack.RouteInsert{Create: true, Excl: true}); !errors.Is(err, stack.ErrRouteExists) {
		t.Errorf("add with the same key = %v, want ErrRouteExists", err)
	}
	if _, err := s.InsertRoute(first, stack.RouteInsert{Create: true, Append: true}); !errors.Is(err, stack.ErrRouteExists) {
		t.Errorf("append of an identical route = %v, want ErrRouteExists", err)
	}
	if res, err := s.InsertRoute(other, stack.RouteInsert{Create: true, Replace: true}); err != nil || !res.Replaced {
		t.Errorf("replace = (%+v, %v)", res, err)
	}
	if got, err := outgoingNIC(t, s, stack.RouteFlow{}, fibAddr(10, 50, 0, 3)); err != nil || got != fibWG0 {
		t.Errorf("lookup after the replace = (%d, %v), want NIC %d", got, err, fibWG0)
	}
	missing := tcpip.Route{Destination: fibSubnet(t, 10, 51, 0, 0, 24), NIC: fibEth0}
	if _, err := s.InsertRoute(missing, stack.RouteInsert{Replace: true}); !errors.Is(err, stack.ErrRouteNotFound) {
		t.Errorf("replace without a route and without Create = %v, want ErrRouteNotFound", err)
	}
	// A lower metric wins, and a prepended route wins over an equal metric.
	low := tcpip.Route{Destination: dst, NIC: fibEth0, RouteAttrs: tcpip.RouteAttrs{Metric: 5}}
	if _, err := s.InsertRoute(low, stack.RouteInsert{Create: true, Excl: true}); err != nil {
		t.Fatalf("add of the lower metric: %v", err)
	}
	if got, err := outgoingNIC(t, s, stack.RouteFlow{}, fibAddr(10, 50, 0, 3)); err != nil || got != fibEth0 {
		t.Errorf("lookup with two metrics = (%d, %v), want NIC %d", got, err, fibEth0)
	}
}

func TestDeleteRouteMatchesGivenFieldsOnly(t *testing.T) {
	s := newFibStack(t)
	dst := fibSubnet(t, 10, 60, 0, 0, 24)
	rt := tcpip.Route{Destination: dst, NIC: fibWG0, RouteAttrs: tcpip.RouteAttrs{Table: 100, Metric: 7, Protocol: 80, Scope: 253, ScopeSet: true, Type: tcpip.RouteTypeUnicast}}
	if _, err := s.InsertRoute(rt, stack.RouteInsert{Create: true, Excl: true}); err != nil {
		t.Fatalf("add: %v", err)
	}
	for _, tc := range []struct {
		name string
		m    stack.RouteMatch
		want bool
	}{
		{"other table", stack.RouteMatch{Table: 101, Destination: dst}, false},
		{"other metric", stack.RouteMatch{Table: 100, Destination: dst, Metric: 8}, false},
		{"other protocol", stack.RouteMatch{Table: 100, Destination: dst, Protocol: 3}, false},
		{"scope universe", stack.RouteMatch{Table: 100, Destination: dst, HasScope: true, Scope: 0}, false},
		{"other NIC", stack.RouteMatch{Table: 100, Destination: dst, NIC: fibEth0}, false},
		{"other type", stack.RouteMatch{Table: 100, Destination: dst, Type: tcpip.RouteTypeBlackhole}, false},
		{"all fields", stack.RouteMatch{Table: 100, Destination: dst, Metric: 7, Protocol: 80, HasScope: true, Scope: 253, NIC: fibWG0, Type: tcpip.RouteTypeUnicast}, true},
	} {
		if _, ok := s.DeleteRoute(tc.m); ok != tc.want {
			t.Errorf("%s: DeleteRoute = %v, want %v", tc.name, ok, tc.want)
		}
	}
	if _, ok := s.DeleteRoute(stack.RouteMatch{Table: 100, Destination: dst}); ok {
		t.Errorf("route still exists after the delete that named every field")
	}
	if _, err := s.InsertRoute(rt, stack.RouteInsert{Create: true, Excl: true}); err != nil {
		t.Fatalf("add again: %v", err)
	}
	if _, ok := s.DeleteRoute(stack.RouteMatch{Table: 100, Destination: dst}); !ok {
		t.Errorf("delete that names only the table and the destination found no route")
	}
}

func TestLookupRouteIPv4OutputFallback(t *testing.T) {
	s := newFibStack(t)
	dst := fibAddr(198, 51, 100, 10)
	rt, err := s.LookupRoute(stack.RouteFlow{}, fibWG0, netip.Addr{}, dst, ipv4.ProtocolNumber)
	if err != nil || rt.NIC != fibWG0 || rt.Gateway.IsValid() || rt.SourceHint != fibAddr(10, 9, 0, 2) || rt.Destination != tcpip.FullPrefix(dst) {
		t.Fatalf("output lookup = (%+v, %v), want %s on-link on wg0 from 10.9.0.2", rt, err, dst)
	}

	s.SetRouteTable(nil)
	_, err = s.LookupRoute(stack.RouteFlow{InputNIC: fibEth0}, fibWG0, netip.Addr{}, dst, ipv4.ProtocolNumber)
	if _, ok := err.(*tcpip.ErrNetworkUnreachable); !ok {
		t.Errorf("input lookup = %v, want network unreachable", err)
	}

	if err := s.RemoveAddress(fibWG0, fibAddr(10, 9, 0, 2)); err != nil {
		t.Fatalf("RemoveAddress: %v", err)
	}
	rt, err = s.LookupRoute(stack.RouteFlow{}, fibWG0, netip.Addr{}, dst, ipv4.ProtocolNumber)
	if err != nil || rt.NIC != fibWG0 || rt.Gateway.IsValid() || rt.SourceHint != fibAddr(10, 0, 0, 2) {
		t.Errorf("unnumbered output lookup = (%+v, %v), want %s on-link on wg0 from 10.0.0.2", rt, err, dst)
	}
}

func TestLookupRouteAnswersLikeRouteGet(t *testing.T) {
	s := newFibStack(t)
	s.AddRoute(tcpip.Route{Destination: fibSubnet(t, 0, 0, 0, 0, 0), NIC: fibWG0, RouteAttrs: tcpip.RouteAttrs{Table: 100}})
	rule := stack.PolicyRule{Priority: 100, Action: stack.RuleActionToTable, Table: 100, Mark: 9, MarkMask: 0xffffffff, SuppressPrefixLen: -1}
	if err := s.AddRule(ipv4.ProtocolNumber, rule, stack.RuleInsert{Excl: true}); err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	rt, err := s.LookupRoute(stack.RouteFlow{Mark: 9}, 0, netip.Addr{}, fibAddr(8, 8, 8, 8), ipv4.ProtocolNumber)
	if err != nil || rt.NIC != fibWG0 || rt.TableID() != 100 {
		t.Errorf("marked LookupRoute = (%+v, %v), want NIC %d in table 100", rt, err, fibWG0)
	}
	rt, err = s.LookupRoute(stack.RouteFlow{}, 0, netip.Addr{}, fibAddr(8, 8, 8, 8), ipv4.ProtocolNumber)
	if err != nil || rt.NIC != fibEth0 || rt.TableID() != tcpip.RouteTableMain {
		t.Errorf("unmarked LookupRoute = (%+v, %v), want NIC %d in the table main", rt, err, fibEth0)
	}
}

// newCalicoStack returns a stack like a Calico node: eth0 with an address, and
// count links without an address, each with a host route to one pod.
func newCalicoStack(tb testing.TB, count int) *stack.Stack {
	tb.Helper()
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}})
	tb.Cleanup(func() { s.Close() })
	if err := s.CreateNICWithOptions(1, channel.New(8, 1500, ""), stack.NICOptions{Name: "eth0"}); err != nil {
		tb.Fatalf("CreateNIC eth0: %v", err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(fibAddr(10, 0, 2, 15), 24)}, stack.AddressProperties{}); err != nil {
		tb.Fatalf("AddProtocolAddress: %v", err)
	}
	s.AddRoute(tcpip.Route{Destination: netip.PrefixFrom(fibAddr(10, 0, 2, 0), 24), NIC: 1})
	s.AddRoute(tcpip.Route{Destination: netip.PrefixFrom(fibAddr(0, 0, 0, 0), 0), Gateway: fibAddr(10, 0, 2, 2), NIC: 1})
	s.AddRoute(tcpip.Route{Destination: netip.PrefixFrom(fibAddr(10, 42, 0, 0), 26), RouteAttrs: tcpip.RouteAttrs{Type: tcpip.RouteTypeBlackhole}})
	for i := 0; i < count; i++ {
		id := tcpip.NICID(i + 2)
		if err := s.CreateNICWithOptions(id, channel.New(8, 1500, ""), stack.NICOptions{Name: "cali" + string(rune('a'+i%26)) + string(rune('a'+i/26))}); err != nil {
			tb.Fatalf("CreateNIC: %v", err)
		}
		if _, err := s.SetNICForwarding(id, ipv4.ProtocolNumber, true); err != nil {
			tb.Fatalf("SetNICForwarding: %v", err)
		}
		s.AddRoute(tcpip.Route{Destination: netip.PrefixFrom(fibAddr(10, 42, 0, byte(i)), 32), NIC: id})
	}
	return s
}

// BenchmarkFindRoute measures a route lookup on a Calico node with 200 pod
// routes. The default rule 0 names the table local, which holds no route, and
// the lookup must not read the whole list for it.
func BenchmarkFindRoute(b *testing.B) {
	s := newCalicoStack(b, 200)
	for _, tc := range []struct {
		name string
		dst  netip.Addr
	}{
		{"pod_first", fibAddr(10, 42, 0, 0)},
		{"pod_last", fibAddr(10, 42, 0, 199)},
		{"internet", fibAddr(8, 8, 8, 8)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				r, err := s.FindRoute(0, fibAddr(10, 0, 2, 15), tc.dst, ipv4.ProtocolNumber, false)
				if err != nil {
					b.Fatalf("FindRoute: %v", err)
				}
				r.Release()
			}
		})
	}
}

// TestRuleForAnEmptyTableChangesNoLookup checks that the skip of a table
// without routes does not change a result, also when a route enters the table
// or leaves it.
func TestRuleForAnEmptyTableChangesNoLookup(t *testing.T) {
	s := newFibStack(t)
	if got, err := outgoingNIC(t, s, stack.RouteFlow{}, fibAddr(8, 8, 8, 8)); err != nil || got != fibEth0 {
		t.Fatalf("lookup = (%d, %v), want NIC %d", got, err, fibEth0)
	}
	// A route in the table local, which has none at the start, must count at
	// once, because rule 0 looks it up first.
	local := tcpip.Route{Destination: fibSubnet(t, 8, 8, 8, 0, 24), NIC: fibWG0, RouteAttrs: tcpip.RouteAttrs{Table: tcpip.RouteTableLocal}}
	if _, err := s.InsertRoute(local, stack.RouteInsert{Create: true}); err != nil {
		t.Fatalf("InsertRoute: %v", err)
	}
	if got, err := outgoingNIC(t, s, stack.RouteFlow{}, fibAddr(8, 8, 8, 8)); err != nil || got != fibWG0 {
		t.Errorf("lookup with a route in the table local = (%d, %v), want NIC %d", got, err, fibWG0)
	}
	if _, ok := s.DeleteRoute(stack.RouteMatch{Table: tcpip.RouteTableLocal, Destination: local.Destination}); !ok {
		t.Fatalf("DeleteRoute found no route")
	}
	if got, err := outgoingNIC(t, s, stack.RouteFlow{}, fibAddr(8, 8, 8, 8)); err != nil || got != fibEth0 {
		t.Errorf("lookup after the route left = (%d, %v), want NIC %d", got, err, fibEth0)
	}
}

// TestFIBUnspecifiedAddrsAndInvalidPrefix checks netip semantics in FIB
// routing. Explicit 0.0.0.0 and :: match only their own family's default
// routes. Empty netip.Addr{} stays wildcard, and an invalid netip.Prefix{}
// route never panics, overtakes default routes, or matches lookups.
func TestFIBUnspecifiedAddrsAndInvalidPrefix(t *testing.T) {
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}})
	t.Cleanup(s.Close)

	for _, n := range []struct {
		id   tcpip.NICID
		name string
		v4   netip.Prefix
		v6   netip.Prefix
	}{
		{fibEth0, "eth0", netip.MustParsePrefix("10.0.0.2/24"), netip.MustParsePrefix("fd00:1::2/64")},
		{fibWG0, "wg0", netip.MustParsePrefix("10.9.0.2/32"), netip.MustParsePrefix("fd00:2::2/64")},
	} {
		if err := s.CreateNICWithOptions(n.id, channel.New(8, 1500, ""), stack.NICOptions{Name: n.name}); err != nil {
			t.Fatalf("CreateNIC %s: %v", n.name, err)
		}
		if err := s.AddProtocolAddress(n.id, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: n.v4}, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress v4 %s: %v", n.name, err)
		}
		if err := s.AddProtocolAddress(n.id, tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: n.v6}, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress v6 %s: %v", n.name, err)
		}
	}

	// Insert an invalid metric-0 prefix before a metric-100 default route so
	// route sorting must keep Bits() == -1 strictly after valid /0 routes.
	s.AddRoute(tcpip.Route{Destination: netip.Prefix{}, NIC: fibWG0})
	s.AddRoute(tcpip.Route{
		Destination: header.IPv4EmptySubnet,
		Gateway:     fibAddr(10, 0, 0, 1),
		NIC:         fibEth0,
		RouteAttrs:  tcpip.RouteAttrs{Metric: 100},
	})
	s.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: fibWG0, RouteAttrs: tcpip.RouteAttrs{Metric: 1024}})
	if _, err := s.InsertRoute(tcpip.Route{Destination: netip.Prefix{}, NIC: fibWG0, RouteAttrs: tcpip.RouteAttrs{Table: 100}}, stack.RouteInsert{Create: true}); err != nil {
		t.Fatalf("InsertRoute invalid prefix: %v", err)
	}
	if _, err := s.InsertRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: fibWG0, RouteAttrs: tcpip.RouteAttrs{Table: 101}}, stack.RouteInsert{Create: true}); err != nil {
		t.Fatalf("InsertRoute table 101 default: %v", err)
	}

	// Table 100 has no prefix suppression and holds only an invalid prefix.
	// Table 101 suppresses /0 routes so wildcard and non-wildcard lookups fall
	// through to the main table on fibEth0.
	for _, rule := range []stack.PolicyRule{
		{Priority: 50, Action: stack.RuleActionToTable, Table: 100, SuppressPrefixLen: -1},
		{Priority: 60, Action: stack.RuleActionToTable, Table: 101, SuppressPrefixLen: 0},
	} {
		if err := s.AddRule(ipv4.ProtocolNumber, rule, stack.RuleInsert{Excl: true}); err != nil {
			t.Fatalf("AddRule v4 prio %d: %v", rule.Priority, err)
		}
		if err := s.AddRule(ipv6.ProtocolNumber, rule, stack.RuleInsert{Excl: true}); err != nil {
			t.Fatalf("AddRule v6 prio %d: %v", rule.Priority, err)
		}
	}

	// Verify invalid netip.Prefix{} sorts strictly after valid /0 routes even
	// when the valid /0 route has a higher metric.
	routes := s.GetRouteTable()
	if len(routes) == 0 || routes[len(routes)-1].Destination.IsValid() {
		t.Fatalf("expected invalid netip.Prefix{} route to sort last, got %+v", routes)
	}

	// Wildcard remoteAddr (empty netip.Addr{}) must skip both the table-100
	// invalid prefix and the suppressed table-101 /0 route and land on fibEth0.
	rWild, err := s.FindRouteFlow(stack.RouteFlow{}, 0, netip.Addr{}, netip.Addr{}, ipv4.ProtocolNumber, false)
	if err != nil {
		t.Fatalf("FindRouteFlow(wildcard): %v", err)
	}
	if got := rWild.NICID(); got != fibEth0 {
		t.Errorf("FindRouteFlow(wildcard) NIC = %d, want %d", got, fibEth0)
	}
	rWild.Release()

	// Explicit 0.0.0.0 resolves to the IPv4 default route on fibEth0.
	r4, err := s.FindRouteFlow(stack.RouteFlow{}, 0, netip.Addr{}, netip.MustParseAddr("0.0.0.0"), ipv4.ProtocolNumber, false)
	if err != nil {
		t.Fatalf("FindRouteFlow(0.0.0.0): %v", err)
	}
	if got := r4.NICID(); got != fibEth0 {
		t.Errorf("FindRouteFlow(0.0.0.0) NIC = %d, want %d", got, fibEth0)
	}
	r4.Release()

	// Explicit :: resolves to the IPv6 default route on fibWG0.
	r6, err := s.FindRouteFlow(stack.RouteFlow{}, 0, netip.Addr{}, netip.MustParseAddr("::"), ipv6.ProtocolNumber, false)
	if err != nil {
		t.Fatalf("FindRouteFlow(::): %v", err)
	}
	if got := r6.NICID(); got != fibWG0 {
		t.Errorf("FindRouteFlow(::) NIC = %d, want %d", got, fibWG0)
	}
	r6.Release()

	// Normal IPv4 destination still bypasses the invalid prefix and hits fibEth0.
	if got, err := outgoingNIC(t, s, stack.RouteFlow{}, fibAddr(8, 8, 8, 8)); err != nil || got != fibEth0 {
		t.Errorf("outgoingNIC(8.8.8.8) = (%d, %v), want (%d, nil)", got, err, fibEth0)
	}

	// Empty localAddr does not match a SrcLen>0 rule, while explicit 0.0.0.0
	// matches a /1 rule for 0.0.0.0/1.
	srcRule := stack.PolicyRule{
		Priority:          10,
		Action:            stack.RuleActionBlackhole,
		Src:               netip.MustParseAddr("0.0.0.0"),
		SrcLen:            1,
		SuppressPrefixLen: -1,
	}
	if err := s.AddRule(ipv4.ProtocolNumber, srcRule, stack.RuleInsert{Excl: true}); err != nil {
		t.Fatalf("AddRule src 0.0.0.0/1: %v", err)
	}
	if got, err := outgoingNIC(t, s, stack.RouteFlow{}, fibAddr(8, 8, 8, 8)); err != nil || got != fibEth0 {
		t.Errorf("empty localAddr matched 0.0.0.0/1 rule: (%d, %v), want (%d, nil)", got, err, fibEth0)
	}
	if _, err := s.FindRouteFlow(stack.RouteFlow{Source: netip.MustParseAddr("0.0.0.0")}, 0, netip.Addr{}, fibAddr(8, 8, 8, 8), ipv4.ProtocolNumber, false); err == nil {
		t.Error("explicit 0.0.0.0 source missed 0.0.0.0/1 blackhole rule")
	}
}
