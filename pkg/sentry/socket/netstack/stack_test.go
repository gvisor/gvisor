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

package netstack_test

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/sentry/socket/netstack"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestDestroyNilStack(t *testing.T) {
	s := &netstack.Stack{
		Stack: nil,
	}
	// This should not panic.
	s.Destroy()
}

func TestNewRouteGatewayRequiresPolicyPath(t *testing.T) {
	for _, tc := range []struct {
		name   string
		family uint8
		proto  tcpip.NetworkProtocolNumber
		prefix string
		gw     string
		want   *syserr.Error
	}{
		{"IPv4", linux.AF_INET, ipv4.ProtocolNumber, "192.0.2.0/24", "192.0.2.1", syserr.ErrNetworkUnreachable},
		{"IPv6", linux.AF_INET6, ipv6.ProtocolNumber, "2001:db8::/64", "2001:db8::1", syserr.ErrHostUnreachable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &netstack.Stack{Stack: stack.New(stack.Options{
				NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			})}
			defer s.Stack.Destroy()
			if err := s.Stack.CreateNIC(1, channel.New(4, 1500, "")); err != nil {
				t.Fatalf("CreateNIC: %v", err)
			}
			s.Stack.AddRoute(tcpip.Route{
				Destination: netip.MustParsePrefix(tc.prefix),
				NIC:         1,
				RouteAttrs:  tcpip.RouteAttrs{Table: 100},
			})
			add := func() *syserr.Error {
				msg := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: linux.RTM_NEWROUTE, Flags: linux.NLM_F_CREATE})
				msg.Put(&linux.RouteMessage{Family: tc.family, Table: linux.RT_TABLE_MAIN, Type: linux.RTN_UNICAST})
				msg.PutAttr(linux.RTA_GATEWAY, primitive.AsByteSlice(netip.MustParseAddr(tc.gw).AsSlice()))
				return s.NewRoute(context.Background(), msg)
			}
			if err := add(); err != tc.want {
				t.Fatalf("NewRoute without a rule = %v, want %v", err, tc.want)
			}
			rule := stack.PolicyRule{Priority: 10, Action: stack.RuleActionToTable, Table: 100, SuppressPrefixLen: -1}
			if err := s.Stack.AddRule(tc.proto, rule, stack.RuleInsert{}); err != nil {
				t.Fatalf("AddRule: %v", err)
			}
			if err := add(); err != nil {
				t.Fatalf("NewRoute with a rule: %v", err)
			}
		})
	}
}

func TestRouteAttributeLength(t *testing.T) {
	for _, tc := range []struct {
		name   string
		family uint8
		attr   uint16
		bits   uint8
		size   int
		want   *syserr.Error
	}{
		{"IPv4 empty", linux.AF_INET, linux.RTA_SRC, 0, 0, syserr.ErrRange},
		{"IPv4 short", linux.AF_INET, linux.RTA_SRC, 0, 3, syserr.ErrRange},
		{"IPv4 complete", linux.AF_INET, linux.RTA_SRC, 0, 4, nil},
		{"IPv6 empty prefix", linux.AF_INET6, linux.RTA_SRC, 0, 0, nil},
		{"IPv6 short prefix", linux.AF_INET6, linux.RTA_SRC, 65, 8, syserr.ErrInvalidArgument},
		{"IPv6 complete prefix", linux.AF_INET6, linux.RTA_SRC, 65, 9, syserr.ErrNotSupported},
		{"IPv4 short destination", linux.AF_INET, linux.RTA_DST, 24, 3, syserr.ErrRange},
		{"IPv4 short gateway", linux.AF_INET, linux.RTA_GATEWAY, 0, 3, syserr.ErrRange},
		{"IPv6 short gateway", linux.AF_INET6, linux.RTA_GATEWAY, 0, 3, syserr.ErrRange},
		{"IPv6 /16 destination", linux.AF_INET6, linux.RTA_DST, 16, 2, nil},
		{"IPv6 /24 destination", linux.AF_INET6, linux.RTA_DST, 24, 3, nil},
		{"IPv6 short destination", linux.AF_INET6, linux.RTA_DST, 64, 2, syserr.ErrInvalidArgument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &netstack.Stack{Stack: stack.New(stack.Options{})}
			defer s.Stack.Destroy()
			request := func(typ uint16) *nlmsg.Message {
				msg := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: typ, Flags: linux.NLM_F_CREATE})
				rt := linux.RouteMessage{Family: tc.family, Type: linux.RTN_BLACKHOLE}
				switch tc.attr {
				case linux.RTA_DST:
					rt.DstLen = tc.bits
				case linux.RTA_SRC:
					rt.SrcLen = tc.bits
				}
				msg.Put(&rt)
				msg.PutAttr(tc.attr, primitive.AsByteSlice(make([]byte, tc.size)))
				return msg
			}
			ctx := context.Background()
			if err := s.NewRoute(ctx, request(linux.RTM_NEWROUTE)); err != tc.want {
				t.Errorf("NewRoute = %v, want %v", err, tc.want)
			}
			if err := s.RemoveRoute(ctx, request(linux.RTM_DELROUTE)); err != tc.want {
				t.Errorf("RemoveRoute = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestRemoveRouteRemovesFirstMatchOnly(t *testing.T) {
	s := &netstack.Stack{
		Stack: stack.New(stack.Options{}),
	}
	dst := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, 0}), 24)
	s.Stack.AddRoute(tcpip.Route{Destination: dst, NIC: 1})
	s.Stack.AddRoute(tcpip.Route{Destination: dst, NIC: 2})

	delRoute := func() *syserr.Error {
		msg := nlmsg.NewMessage(linux.NetlinkMessageHeader{
			Type: linux.RTM_DELROUTE,
		})
		msg.Put(&linux.RouteMessage{
			Family: linux.AF_INET,
			DstLen: 24,
			Scope:  linux.RT_SCOPE_NOWHERE,
		})
		msg.PutAttr(linux.RTA_DST, primitive.AsByteSlice([]byte{10, 0, 0, 0}))
		return s.RemoveRoute(context.Background(), msg)
	}

	if err := delRoute(); err != nil {
		t.Fatalf("first RemoveRoute failed: %v", err)
	}
	if got := s.Stack.GetRouteTable(); len(got) != 1 || got[0].NIC != 2 {
		t.Fatalf("route table after first RemoveRoute = %v, want only the NIC 2 route", got)
	}
	if err := delRoute(); err != nil {
		t.Fatalf("second RemoveRoute failed: %v", err)
	}
	if got := s.Stack.GetRouteTable(); len(got) != 0 {
		t.Fatalf("route table after second RemoveRoute = %v, want empty", got)
	}
	if err := delRoute(); err != syserr.ErrNoProcess {
		t.Fatalf("third RemoveRoute = %v, want %v", err, syserr.ErrNoProcess)
	}
}

// While external networking is paused, bringing a non-loopback interface up
// with SIOCSIFFLAGS or RTM_NEWLINK records it as up but leaves it without
// carrier. Resuming enables only interfaces that are up.
func TestSetInterfaceUpWhileExternalNetworkingPaused(t *testing.T) {
	const (
		loopbackNICID = 1
		externalNICID = 2
	)
	ctx := context.Background()
	for _, test := range []struct {
		name  string
		setUp func(s *netstack.Stack, id tcpip.NICID, up bool) *syserr.Error
	}{
		{
			name: "SIOCSIFFLAGS",
			setUp: func(s *netstack.Stack, id tcpip.NICID, up bool) *syserr.Error {
				var flags uint32
				if up {
					flags = linux.IFF_UP
				}
				return s.SetInterfaceFlags(ctx, id, flags)
			},
		},
		{
			name: "RTM_NEWLINK",
			setUp: func(s *netstack.Stack, id tcpip.NICID, up bool) *syserr.Error {
				var flags uint32
				if up {
					flags = linux.IFF_UP
				}
				msg := nlmsg.NewMessage(linux.NetlinkMessageHeader{
					Type:  linux.RTM_NEWLINK,
					Flags: linux.NLM_F_REQUEST,
				})
				msg.Put(&linux.InterfaceInfoMessage{
					Family: linux.AF_UNSPEC,
					Index:  int32(id),
					Flags:  flags,
					Change: linux.IFF_UP,
				})
				return s.SetInterface(ctx, msg)
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := &netstack.Stack{
				Stack: stack.New(stack.Options{
					NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
				}),
			}
			defer s.Stack.Destroy()
			if err := s.Stack.CreateNIC(loopbackNICID, loopback.New()); err != nil {
				t.Fatalf("CreateNIC(%d, _): %s", loopbackNICID, err)
			}
			if err := s.Stack.CreateNIC(externalNICID, channel.New(0, 1500, "\x02\x00\x00\x00\x00\x01")); err != nil {
				t.Fatalf("CreateNIC(%d, _): %s", externalNICID, err)
			}

			setUp := func(up bool) {
				t.Helper()
				if err := test.setUp(s, externalNICID, up); err != nil {
					t.Fatalf("setting IFF_UP to %t on NIC %d: %v", up, externalNICID, err)
				}
			}
			const carrier = linux.IFF_RUNNING | linux.IFF_LOWER_UP
			checkFlags := func(want uint32) {
				t.Helper()
				iface, ok := s.Interfaces()[externalNICID]
				if !ok {
					t.Fatalf("interface %d not found", externalNICID)
				}
				if got := iface.Flags & (linux.IFF_UP | carrier); got != want {
					t.Errorf("interface flags = %#x, want %#x", got, want)
				}
				if got, want := s.Stack.CheckNIC(externalNICID), want&carrier != 0; got != want {
					t.Errorf("CheckNIC(%d) = %t, want %t", externalNICID, got, want)
				}
			}

			s.Stack.DisableAllNonLoopbackNICs()
			checkFlags(linux.IFF_UP)

			// Taking the interface down and up again while paused does not
			// enable it.
			setUp(false)
			checkFlags(0)
			setUp(true)
			checkFlags(linux.IFF_UP)

			s.Stack.EnableAllNonLoopbackNICs()
			checkFlags(linux.IFF_UP | carrier)

			// An interface that was taken down stays down across a pause and
			// resume.
			setUp(false)
			s.Stack.DisableAllNonLoopbackNICs()
			s.Stack.EnableAllNonLoopbackNICs()
			checkFlags(0)
			setUp(true)
			checkFlags(linux.IFF_UP | carrier)
		})
	}
}

// RouteTable lists routes in Linux FIB dump order instead of netstack's
// longest-prefix-first lookup order.
func TestRouteTableDumpOrder(t *testing.T) {
	s := &netstack.Stack{
		Stack: stack.New(stack.Options{}),
	}
	v4Gateway := netip.MustParseAddr("10.88.0.1")
	v6Gateway := netip.MustParseAddr("2001:db8:0:1::1")
	for _, rt := range []struct {
		cidr    string
		nic     tcpip.NICID
		gateway netip.Addr
	}{
		{"0.0.0.0/0", 1, v4Gateway},
		{"::/0", 1, v6Gateway},
		{"192.168.0.0/16", 1, netip.Addr{}},
		{"10.0.0.0/8", 1, v4Gateway},
		{"fe80::/64", 1, netip.Addr{}},
		{"2001:db8::/32", 1, v6Gateway},
		{"10.0.0.0/24", 1, v4Gateway},
		{"10.0.0.0/24", 2, v4Gateway},
		{"127.0.0.0/8", 3, netip.Addr{}},
		{"2001:db8:1::/48", 1, v6Gateway},
		{"::1/128", 3, netip.Addr{}},
		{"169.254.1.1/32", 1, netip.Addr{}},
		{"2001:db8:1:2::/64", 1, v6Gateway},
		{"10.1.0.0/16", 1, v4Gateway},
		{"2001:db8:0:1::/64", 1, netip.Addr{}},
	} {
		s.Stack.AddRoute(tcpip.Route{
			Destination: netip.MustParsePrefix(rt.cidr),
			Gateway:     rt.gateway,
			NIC:         rt.nic,
		})
	}

	var got []string
	for _, rt := range s.RouteTable() {
		got = append(got, fmt.Sprintf("%s/%d nic%d", net.IP(rt.DstAddr), rt.DstLen, rt.OutputInterface))
	}
	want := []string{
		// IPv4 by ascending destination, longer prefixes first for equal
		// destinations; same-destination routes keep their relative order.
		"0.0.0.0/0 nic1",
		"10.0.0.0/24 nic1",
		"10.0.0.0/24 nic2",
		"10.0.0.0/8 nic1",
		"10.1.0.0/16 nic1",
		"127.0.0.0/8 nic3",
		"169.254.1.1/32 nic1",
		"192.168.0.0/16 nic1",
		// IPv6 in fib6 post-order: more specific routes precede the routes
		// containing them, so the default route comes last.
		"::1/128 nic3",
		"2001:db8:0:1::/64 nic1",
		"2001:db8:1:2::/64 nic1",
		"2001:db8:1::/48 nic1",
		"2001:db8::/32 nic1",
		"fe80::/64 nic1",
		"::/0 nic1",
	}
	if !slices.Equal(got, want) {
		t.Errorf("RouteTable() order:\ngot  %q\nwant %q", got, want)
	}

	// Lookups still use netstack's longest-prefix-first order.
	if got := s.Stack.GetRouteTable()[0].Destination.Bits(); got != 128 {
		t.Errorf("GetRouteTable()[0] prefix = %d, want 128", got)
	}
}
