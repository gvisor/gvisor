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

package vxlan

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/link/pipe"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

func newTestStack(t *testing.T) *stack.Stack {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	t.Cleanup(func() {
		s.Close()
		s.Wait()
	})
	return s
}

func addAddr(t *testing.T, s *stack.Stack, nic tcpip.NICID, addr netip.Addr, prefix int) {
	t.Helper()
	proto := ipv4.ProtocolNumber
	if addr.Is6() {
		proto = ipv6.ProtocolNumber
	}
	pa := tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: netip.PrefixFrom(addr, prefix)}
	if err := s.AddProtocolAddress(nic, pa, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress(%d, %v): %v", nic, addr, err)
	}
}

func mustSubnet(t *testing.T, addr netip.Addr, ones int) netip.Prefix {
	t.Helper()
	sub := netip.PrefixFrom(addr, ones).Masked()
	if !sub.IsValid() {
		t.Fatalf("invalid subnet %v/%d", addr, ones)
	}
	return sub
}

// TestLinksThatRouteThroughEachOtherDropTheLoop sets up two links whose outer
// routes leave through each other, with neighbor and FDB entries that would
// carry a frame around forever. The first link drops the packet, so the second
// link sends nothing and the goroutine does not overflow its stack.
func TestLinksThatRouteThroughEachOtherDropTheLoop(t *testing.T) {
	s := newTestStack(t)
	mk := func(id tcpip.NICID, vni uint32, port uint16, overlay netip.Addr) *Endpoint {
		ep, err := New(s, Config{ID: id, VNI: vni, Port: port})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := s.CreateNIC(id, ep); err != nil {
			t.Fatalf("CreateNIC: %v", err)
		}
		addAddr(t, s, id, overlay, 24)
		return ep
	}
	v1 := mk(1, 7, 4789, ip4(192, 168, 1, 1))
	v2 := mk(2, 8, 4790, ip4(192, 168, 2, 1))
	s.SetRouteTable([]tcpip.Route{
		{Destination: mustSubnet(t, ip4(192, 168, 1, 0), 24), NIC: 1},
		{Destination: mustSubnet(t, ip4(192, 168, 2, 0), 24), NIC: 2},
	})
	macA, macB, macC := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x0a"), tcpip.LinkAddress("\x02\x00\x00\x00\x00\x0b"), tcpip.LinkAddress("\x02\x00\x00\x00\x00\x0c")
	// A frame for macA leaves v1 for 192.168.2.9, which routes through v2. v2
	// would send a frame for macB to 192.168.1.9, which routes through v1, and
	// so on.
	if err := s.AddStaticNeighbor(2, ipv4.ProtocolNumber, ip4(192, 168, 2, 9), macB); err != nil {
		t.Fatal(err)
	}
	if err := s.AddStaticNeighbor(1, ipv4.ProtocolNumber, ip4(192, 168, 1, 9), macC); err != nil {
		t.Fatal(err)
	}
	for _, e := range []struct {
		ep  *Endpoint
		mac tcpip.LinkAddress
		to  netip.Addr
	}{{v1, macA, ip4(192, 168, 2, 9)}, {v1, macC, ip4(192, 168, 2, 9)}, {v2, macB, ip4(192, 168, 1, 9)}} {
		if err := e.ep.FDBUpdate(e.mac, NUDPermanent, NTFSelf, Remote{IP: e.to, Port: 4789, VNI: 7}, UpdateMode{Create: true}); err != nil {
			t.Fatal(err)
		}
	}
	frame := make([]byte, 60)
	copy(frame, macA)
	var pkts stack.PacketBufferList
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
	defer pkt.DecRef()
	pkts.PushBack(pkt)
	if n, err := v1.WritePackets(pkts); n != 1 || err != nil {
		t.Fatalf("WritePackets = %d, %v; want 1, nil", n, err)
	}
	if got := s.NICInfo()[2].Stats.Tx.Packets.Value(); got != 0 {
		t.Fatalf("the second link sent %d packets, want 0 because the first link drops the loop", got)
	}
}

// loopBreaker counts the frames that a bridge port receives. At limit frames
// it calls stop, so a transmit loop ends before the goroutine overflows its
// stack.
type loopBreaker struct {
	frames, limit int
	stop          func()
}

// WriteNotify implements channel.Notification. The channel calls it on the
// goroutine that writes the frame.
func (b *loopBreaker) WriteNotify() {
	b.frames++
	if b.frames == b.limit {
		b.stop()
	}
}

// TestLinkUnderABridgeThatCarriesItsOuterRouteBoundsTheNesting sets up a link
// as a port of the bridge that carries the outer route of the link:
//
//	ip link add br0 type bridge
//	ip addr add 192.168.50.1/24 dev br0
//	ip link add vx0 type vxlan id 1 remote 192.168.50.2 dstport 8472
//	ip link set vx0 master br0
//	ip neigh add 192.168.50.2 lladdr 02:00:00:00:00:01 dev br0 nud permanent
//
// The bridge floods a frame for 192.168.50.2 to the link. The link wraps the
// frame and sends the outer packet to 192.168.50.2 through the bridge again.
// The outer route leaves through the bridge, which is not a vxlan link, so the
// guard of the outer route does not drop the packet. A second bridge port
// counts the frames. The link must wrap a frame eight times at most, which is
// the transmit recursion limit of Linux.
func TestLinkUnderABridgeThatCarriesItsOuterRouteBoundsTheNesting(t *testing.T) {
	const (
		bridgeNIC tcpip.NICID = 1
		vxlanNIC  tcpip.NICID = 2
		probeNIC  tcpip.NICID = 3
		// wantFrames is the first frame plus one outer packet for each of the
		// eight permitted transmit calls.
		wantFrames = 1 + 8
	)
	s := newTestStack(t)
	if err := s.CreateNIC(bridgeNIC, stack.NewBridgeEndpoint(1500)); err != nil {
		t.Fatalf("CreateNIC(bridge): %v", err)
	}
	addAddr(t, s, bridgeNIC, ip4(192, 168, 50, 1), 24)
	remote := ip4(192, 168, 50, 2)
	vx, err := New(s, Config{ID: vxlanNIC, VNI: 1, Port: DefaultPort, Group: remote})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := s.CreateNIC(vxlanNIC, vx); err != nil {
		t.Fatalf("CreateNIC(vxlan): %v", err)
	}
	probe := channel.New(1024, 1500, "\x02\x00\x00\x00\x00\x03")
	if err := s.CreateNIC(probeNIC, probe); err != nil {
		t.Fatalf("CreateNIC(probe): %v", err)
	}
	for _, port := range []tcpip.NICID{vxlanNIC, probeNIC} {
		if err := s.SetNICCoordinator(port, bridgeNIC); err != nil {
			t.Fatalf("SetNICCoordinator(%d): %v", port, err)
		}
	}
	s.SetRouteTable([]tcpip.Route{{Destination: mustSubnet(t, ip4(192, 168, 50, 0), 24), NIC: bridgeNIC}})
	if err := s.AddStaticNeighbor(bridgeNIC, ipv4.ProtocolNumber, remote, "\x02\x00\x00\x00\x00\x01"); err != nil {
		t.Fatalf("AddStaticNeighbor: %v", err)
	}
	// Without a bound, the loop never ends. The breaker removes the only FDB
	// entry of the link at 16 frames, so the test fails and does not crash.
	breaker := &loopBreaker{limit: 16, stop: func() {
		if err := vx.FDBDelete(zeroMAC, Remote{}); err != nil {
			t.Errorf("FDBDelete: %v", err)
		}
	}}
	probe.AddNotify(breaker)

	c, err := gonet.DialUDP(s, nil, &tcpip.FullAddress{Addr: remote, Port: 9000}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("loop")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if breaker.frames != wantFrames {
		t.Fatalf("the bridge sent %d frames for one datagram, want %d: the first frame and 8 nested outer packets", breaker.frames, wantFrames)
	}
}

// transmitGate holds each writer of the underlay inside its transmit call
// until release closes.
type transmitGate struct {
	arrived chan struct{}
	release chan struct{}
}

// WriteNotify implements channel.Notification.
func (g *transmitGate) WriteNotify() {
	g.arrived <- struct{}{}
	<-g.release
}

// TestTransmitsOfManyGoroutinesAreNotNested keeps 32 goroutines inside a
// transmit call of one link at the same time. The nesting bound counts the
// calls of one goroutine only, so every frame must reach the underlay.
func TestTransmitsOfManyGoroutinesAreNotNested(t *testing.T) {
	const senders = 32
	s := newTestStack(t)
	ch := channel.New(senders, 1514, "\x02\x00\x00\x00\x00\x01")
	if err := s.CreateNIC(underlayNIC, ethernet.New(ch)); err != nil {
		t.Fatal(err)
	}
	addAddr(t, s, underlayNIC, ip4(10, 0, 0, 1), 24)
	if err := s.AddStaticNeighbor(underlayNIC, ipv4.ProtocolNumber, ip4(10, 0, 0, 2), "\x02\x00\x00\x00\x00\x02"); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: mustSubnet(t, ip4(10, 0, 0, 0), 24), NIC: underlayNIC}})
	ep, err := New(s, Config{ID: overlayNIC, VNI: 7, Port: 4789, Group: ip4(10, 0, 0, 2)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateNIC(overlayNIC, ep); err != nil {
		ep.Close()
		t.Fatal(err)
	}
	gate := &transmitGate{arrived: make(chan struct{}, senders), release: make(chan struct{})}
	ch.AddNotify(gate)
	var wg sync.WaitGroup
	for range senders {
		wg.Go(func() {
			var pkts stack.PacketBufferList
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(make([]byte, 60))})
			defer pkt.DecRef()
			pkts.PushBack(pkt)
			ep.WritePackets(pkts)
		})
	}
	// A sender that the link drops returns at once and never arrives.
	arrived := 0
	timeout := time.After(5 * time.Second)
wait:
	for arrived < senders {
		select {
		case <-gate.arrived:
			arrived++
		case <-timeout:
			break wait
		}
	}
	close(gate.release)
	wg.Wait()
	if arrived != senders {
		t.Fatalf("%d of %d concurrent frames reached the underlay", arrived, senders)
	}
}

// singleNode returns a stack with one underlay NIC on a pipe with the MTU.
func singleNode(t *testing.T, pipeMTU uint32, addr netip.Addr) *stack.Stack {
	t.Helper()
	s := newTestStack(t)
	p, _ := pipe.New("\x02\x00\x00\x00\x00\x01", "\x02\x00\x00\x00\x00\x02", pipeMTU)
	if err := s.CreateNIC(1, ethernet.New(p)); err != nil {
		t.Fatal(err)
	}
	addAddr(t, s, 1, addr, 24)
	return s
}

func TestMTUCapsAtTheLargestOuterPacket(t *testing.T) {
	// The pipe MTU includes the Ethernet header, so the NIC has 65536.
	s := singleNode(t, 65536+14, ip4(10, 0, 0, 1))
	if info, _ := s.SingleNICInfo(1); info.MTU != 65536 {
		t.Fatalf("underlay MTU = %d, want 65536", info.MTU)
	}
	ep, err := New(s, Config{ID: 2, VNI: 1, Link: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Close()
	if got, want := ep.MTU(), uint32(65535-Overhead4); got != want {
		t.Errorf("derived MTU on a 65536 underlay = %d, want %d", got, want)
	}
	cfg := Config{VNI: 2}
	if got, want := cfg.MaxMTU(), uint32(65535-Overhead4); got != want {
		t.Errorf("MaxMTU for IPv4 = %d, want %d", got, want)
	}
	cfg.Local = netip.AddrFrom16([16]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	if got, want := cfg.MaxMTU(), uint32(65535-Overhead6); got != want {
		t.Errorf("MaxMTU for IPv6 = %d, want %d", got, want)
	}
	for _, mtu := range []uint32{MinMTU - 1, 65535 - Overhead4 + 1, 65535} {
		if _, err := New(s, Config{ID: 3, VNI: 3, MTU: mtu}); !errors.Is(err, ErrBadMTU) {
			t.Errorf("New with MTU %d = %v, want ErrBadMTU", mtu, err)
		}
	}
	for _, mtu := range []uint32{MinMTU, 1450, 65535 - Overhead4} {
		e, err := New(s, Config{ID: 3, VNI: uint32(10 + mtu%7), Port: uint16(5000 + mtu%1000), MTU: mtu})
		if err != nil {
			t.Errorf("New with MTU %d = %v, want success", mtu, err)
			continue
		}
		e.Close()
	}
}

func TestDerivedMTUMinimum(t *testing.T) {
	for _, test := range []struct {
		name     string
		local    netip.Addr
		overhead uint32
	}{
		{"IPv4", ip4(0, 0, 0, 0), Overhead4},
		{"IPv6", netip.IPv6Unspecified(), Overhead6},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := Config{ID: overlayNIC, VNI: 7, Link: underlayNIC, Local: test.local}
			for _, mtu := range []uint32{test.overhead - 1, test.overhead, 100, test.overhead + MinMTU - 1, test.overhead + MinMTU} {
				s := singleNode(t, mtu+header.EthernetMinimumSize, ip4(10, 0, 0, 1))
				ep, err := New(s, cfg)
				if err != nil {
					t.Fatalf("underlay MTU %d: New: %v", mtu, err)
				}
				if got := ep.MTU(); got != MinMTU {
					t.Errorf("underlay MTU %d: derived MTU = %d, want %d", mtu, got, MinMTU)
				}
				ep.Close()
			}
			cfg.Link = 0
			ep, err := New(newTestStack(t), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer ep.Close()
			if got := ep.MTU(); got != 1500 {
				t.Errorf("MTU without an underlay link = %d, want 1500", got)
			}
		})
	}
}

func TestMTUOnTheUsualUnderlayIs1450(t *testing.T) {
	s := singleNode(t, 1514, ip4(10, 0, 0, 1))
	ep, err := New(s, Config{ID: 2, VNI: 1, Link: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Close()
	if ep.MTU() != 1450 {
		t.Errorf("MTU over a 1500 underlay = %d, want 1450", ep.MTU())
	}
}

func TestFDBLimit(t *testing.T) {
	var tb fdb
	now := time.Now()
	r := Remote{IP: ip4(10, 0, 0, 1)}
	mac := func(i int) tcpip.LinkAddress { return tcpip.LinkAddress([]byte{2, 0, 0, 0, byte(i >> 8), byte(i)}) }
	for i := range 3 {
		if err := tb.update(mac(i), NUDPermanent, 0, r, UpdateMode{Create: true}, now, 0, 3); err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
	}
	if err := tb.update(mac(3), NUDPermanent, 0, r, UpdateMode{Create: true}, now, 0, 3); !errors.Is(err, ErrNoSpace) {
		t.Errorf("fourth static entry with limit 3 = %v, want ErrNoSpace", err)
	}
	if err := tb.update(mac(0), NUDPermanent, 0, Remote{IP: ip4(10, 0, 0, 2)}, UpdateMode{Create: true, Replace: true}, now, 0, 3); err != nil {
		t.Errorf("replace in a full table = %v, want success", err)
	}
	if !tb.learn(mac(9), r, 3, now, 0) {
		t.Error("learning in a full table dropped the frame")
	}
	if _, ok := tb.entries[mac(9)]; ok {
		t.Error("learning added an entry to a full table")
	}
}

// TestFDBHasNoLimitByDefault adds more entries than the old fixed table size.
// Linux sets vxlan->cfg.addrmax to 0 by default, and vxlan_fdb_create then
// accepts every entry.
func TestFDBHasNoLimitByDefault(t *testing.T) {
	var tb fdb
	now := time.Now()
	r := Remote{IP: ip4(10, 0, 0, 1)}
	mac := func(i int) tcpip.LinkAddress {
		return tcpip.LinkAddress([]byte{2, 0, 0, byte(i >> 16), byte(i >> 8), byte(i)})
	}
	const count = 70000
	for i := range count {
		if err := tb.update(mac(i), NUDPermanent, 0, r, UpdateMode{Create: true}, now, 0, 0); err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
	}
	if !tb.learn(mac(count), r, 0, now, 0) {
		t.Error("learning in a large table dropped the frame")
	}
	if got := len(tb.entries); got != count+1 {
		t.Errorf("entries = %d, want %d", got, count+1)
	}
}

// TestEndpointLimitCountsTheGroupEntry creates a link with IFLA_VXLAN_LIMIT=3
// and a default remote. The all-zeros entry of the remote counts, as every
// vxlan_fdb_create call counts in vxlan->addrcnt, so two more entries fit.
func TestEndpointLimitCountsTheGroupEntry(t *testing.T) {
	s := singleNode(t, 1514, ip4(10, 0, 0, 1))
	ep, err := New(s, Config{ID: 2, VNI: 1, Link: 1, Group: ip4(10, 0, 0, 9), Limit: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Close()
	mac := func(i int) tcpip.LinkAddress { return tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, byte(i)}) }
	create := UpdateMode{Create: true, Excl: true}
	for i := range 2 {
		if err := ep.FDBUpdate(mac(i), NUDPermanent, NTFSelf, Remote{IP: ip4(10, 0, 0, 2)}, create); err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
	}
	if err := ep.FDBUpdate(mac(2), NUDPermanent, NTFSelf, Remote{IP: ip4(10, 0, 0, 2)}, create); !errors.Is(err, ErrNoSpace) {
		t.Errorf("fourth entry with limit 3 = %v, want ErrNoSpace", err)
	}
	if err := ep.FDBDelete(mac(0), Remote{IP: ip4(10, 0, 0, 2)}); err != nil {
		t.Fatal(err)
	}
	if err := ep.FDBUpdate(mac(2), NUDPermanent, NTFSelf, Remote{IP: ip4(10, 0, 0, 2)}, create); err != nil {
		t.Errorf("entry after a delete = %v, want success", err)
	}
}

// TestFDBLimitAboveTheOldCapApplies sets a limit above the old fixed table
// size. The limit is the only cap, so the table stops at the limit.
func TestFDBLimitAboveTheOldCapApplies(t *testing.T) {
	var tb fdb
	now := time.Now()
	r := Remote{IP: ip4(10, 0, 0, 1)}
	mac := func(i int) tcpip.LinkAddress {
		return tcpip.LinkAddress([]byte{2, 0, 0, byte(i >> 16), byte(i >> 8), byte(i)})
	}
	const limit = 70000
	for i := range limit {
		if err := tb.update(mac(i), NUDPermanent, 0, r, UpdateMode{Create: true}, now, 0, limit); err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
	}
	if err := tb.update(mac(limit), NUDPermanent, 0, r, UpdateMode{Create: true}, now, 0, limit); !errors.Is(err, ErrNoSpace) {
		t.Errorf("entry %d with limit %d = %v, want ErrNoSpace", limit, limit, err)
	}
}

// TestEntryHasNoRemoteLimit appends more remotes than the old fixed list
// size. Linux appends one vxlan_rdst per remote without a cap.
func TestEntryHasNoRemoteLimit(t *testing.T) {
	var tb fdb
	now := time.Now()
	const count = 3000
	for i := range count {
		r := Remote{IP: netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})}
		if err := tb.update(zeroMAC, NUDPermanent, 0, r, UpdateMode{Create: true, Append: true}, now, 0, 0); err != nil {
			t.Fatalf("remote %d: %v", i, err)
		}
	}
	if got := len(tb.entries[zeroMAC].remotes); got != count {
		t.Errorf("remotes = %d, want %d", got, count)
	}
}

func TestLearningSweepsExpiredEntriesBeforeItCountsTheLimit(t *testing.T) {
	var tb fdb
	now := time.Now()
	const ageing = 300 * time.Second
	old := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01")
	tb.learn(old, Remote{IP: ip4(10, 0, 0, 1)}, 1, now, ageing)
	if tb.nextExpiry.IsZero() || tb.nextExpiry.After(now.Add(ageing)) {
		t.Fatalf("nextExpiry = %v, want at most %v", tb.nextExpiry, now.Add(ageing))
	}
	fresh := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x02")
	if !tb.learn(fresh, Remote{IP: ip4(10, 0, 0, 2)}, 1, now.Add(ageing+time.Second), ageing) {
		t.Fatal("learning dropped the frame")
	}
	if _, ok := tb.entries[old]; ok {
		t.Error("the expired entry survived the learn")
	}
	if _, ok := tb.entries[fresh]; !ok {
		t.Error("the table is full of expired entries, so learning must add the new one")
	}
}

func TestLookupScansOnlyWhenAnEntryIsDue(t *testing.T) {
	var tb fdb
	now := time.Now()
	const ageing = 300 * time.Second
	r := Remote{IP: ip4(10, 0, 0, 1)}
	for i := range 100 {
		tb.learn(tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, byte(i)}), r, 0, now, ageing)
	}
	tb.mu.Lock()
	before := tb.nextExpiry
	tb.expiredLocked(now.Add(ageing-time.Second), ageing)
	if !tb.nextExpiry.Equal(before) || len(tb.entries) != 100 {
		t.Errorf("a call before the first expiry changed the table: %d entries, bound %v, want 100 entries and %v", len(tb.entries), tb.nextExpiry, before)
	}
	tb.expiredLocked(now.Add(ageing+time.Second), ageing)
	if len(tb.entries) != 0 || !tb.nextExpiry.IsZero() {
		t.Errorf("after the expiry: %d entries, bound %v, want none and no bound", len(tb.entries), tb.nextExpiry)
	}
	tb.mu.Unlock()
}

func BenchmarkLookup10kLearnedEntries(b *testing.B) {
	var tb fdb
	now := time.Now()
	const ageing = 300 * time.Second
	r := Remote{IP: ip4(10, 0, 0, 1)}
	for i := range 10000 {
		tb.learn(tcpip.LinkAddress([]byte{2, 0, 0, 0, byte(i >> 8), byte(i)}), r, 0, now, ageing)
	}
	key := tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 7})
	var scratch [4]Remote
	b.ResetTimer()
	for range b.N {
		tb.lookup(key, now, ageing, scratch[:0])
	}
}

func TestDuplicateVNIFailsForAnyLocalAddressOfTheFamilyAndPort(t *testing.T) {
	s := singleNode(t, 1514, ip4(10, 0, 0, 1))
	a, err := New(s, Config{ID: 2, VNI: 7, Port: 4789, Local: ip4(10, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if _, err := New(s, Config{ID: 3, VNI: 7, Port: 4789}); !errors.Is(err, ErrDuplicate) {
		t.Errorf("a wildcard link with the VNI of a specific link = %v, want ErrDuplicate", err)
	}
	b, err := New(s, Config{ID: 3, VNI: 8, Port: 4789})
	if err != nil {
		t.Fatalf("a wildcard link with another VNI on the same port = %v, want success", err)
	}
	defer b.Close()
	if _, err := New(s, Config{ID: 4, VNI: 8, Port: 4789, Local: ip4(10, 0, 0, 1)}); !errors.Is(err, ErrDuplicate) {
		t.Errorf("a specific link with the VNI of a wildcard link = %v, want ErrDuplicate", err)
	}
	// The same VNI on another port, and the same VNI in another stack, are fine.
	c, err := New(s, Config{ID: 4, VNI: 7, Port: 4790})
	if err != nil {
		t.Fatalf("the same VNI on another port = %v", err)
	}
	c.Close()
}

// TestIPv6UnderlayCarriesTheFrames sends frames over an IPv6 outer packet. The
// link has an IPv6 local address, so it binds an IPv6 UDP endpoint and its
// remotes are IPv6 addresses.
func TestIPv6UnderlayCarriesTheFrames(t *testing.T) {
	pa, pb := pipe.New("\x02\x00\x00\x00\x00\x01", "\x02\x00\x00\x00\x00\x02", 1514)
	ip6 := func(last byte) netip.Addr {
		return netip.AddrFrom16([16]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last})
	}
	mk := func(p *pipe.Endpoint, under, over netip.Addr) *node {
		s := newTestStack(t)
		if err := s.CreateNIC(underlayNIC, ethernet.New(p)); err != nil {
			t.Fatal(err)
		}
		addAddr(t, s, underlayNIC, under, 64)
		ep, err := New(s, Config{ID: overlayNIC, VNI: 7, Port: 4789, Local: under})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := s.CreateNIC(overlayNIC, ep); err != nil {
			t.Fatal(err)
		}
		addAddr(t, s, overlayNIC, over, 24)
		s.SetRouteTable([]tcpip.Route{
			{Destination: mustSubnet(t, ip6(0), 64), NIC: underlayNIC},
			{Destination: mustSubnet(t, ip4(192, 168, 1, 0), 24), NIC: overlayNIC},
		})
		return &node{stack: s, vxlan: ep, underlay: under, overlay: over}
	}
	a, b := mk(pa, ip6(1), ip4(192, 168, 1, 1)), mk(pb, ip6(2), ip4(192, 168, 1, 2))
	if cfg := a.vxlan.Config(); !cfg.IPv6() {
		t.Fatal("a link with an IPv6 local address is not an IPv6 link")
	}
	connect(t, a, b)
	if !echo(t, a, b, 9000, "six", 5*time.Second) {
		t.Fatal("datagram did not cross an IPv6 underlay")
	}
	// An IPv4 remote on an IPv6 link is refused.
	err := a.vxlan.FDBUpdate("\x02\x00\x00\x00\x00\x55", NUDPermanent, NTFSelf, Remote{IP: ip4(10, 0, 0, 1)}, UpdateMode{Create: true})
	if !errors.Is(err, ErrBadAddress) {
		t.Errorf("an IPv4 remote on an IPv6 link = %v, want ErrBadAddress", err)
	}
}

func TestDisabledVXLANPortDoesNotLearnOrForward(t *testing.T) {
	const (
		bridgeNIC = 3
		probeNIC  = 4
	)
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	t.Cleanup(s.Destroy)
	ep, err := New(s, Config{ID: overlayNIC, VNI: 7, Learning: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateNICWithOptions(overlayNIC, ep, stack.NICOptions{Disabled: true}); err != nil {
		ep.Close()
		t.Fatal(err)
	}
	probe := channel.New(4, 1500, "\x02\x00\x00\x00\x00\x04")
	if err := s.CreateNIC(probeNIC, probe); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateNIC(bridgeNIC, stack.NewBridgeEndpoint(1500)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []tcpip.NICID{overlayNIC, probeNIC} {
		if err := s.SetNICCoordinator(id, bridgeNIC); err != nil {
			t.Fatal(err)
		}
	}

	check := func(src tcpip.LinkAddress, wantFrames int) {
		t.Helper()
		datagram := make([]byte, headerLen+60)
		datagram[0], datagram[6] = flagVNI, 7
		header.Ethernet(datagram[headerLen:]).Encode(&header.EthernetFields{
			SrcAddr: src,
			DstAddr: header.EthernetBroadcastAddress,
			Type:    ipv4.ProtocolNumber,
		})
		ep.sock.deliver(datagram, ip4(10, 0, 0, 2))
		if got := probe.Drain(); got != wantFrames {
			t.Errorf("forwarded %d frames from %s, want %d", got, src, wantFrames)
		}
		if got := ep.FDB(); len(got) != wantFrames || len(got) == 1 && got[0].MAC != src {
			t.Errorf("FDB for %s = %+v, want %d learned addresses", src, got, wantFrames)
		}
	}
	check("\x02\x00\x00\x00\x00\x11", 0)
	if err := s.EnableNIC(overlayNIC); err != nil {
		t.Fatal(err)
	}
	const peer = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x12")
	check(peer, 1)
	if err := ep.FDBDelete(peer, Remote{}); err != nil {
		t.Fatal(err)
	}
	if err := s.DisableNIC(overlayNIC); err != nil {
		t.Fatal(err)
	}
	check("\x02\x00\x00\x00\x00\x13", 0)
}

func newTransmitTunnel(t *testing.T, cfg Config) (*stack.Stack, *channel.Endpoint, *Endpoint) {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	t.Cleanup(s.Destroy)
	out := channel.New(8, 1500, "")
	if err := s.CreateNIC(underlayNIC, out); err != nil {
		t.Fatal(err)
	}
	local := ip4(10, 0, 0, 1)
	addAddr(t, s, underlayNIC, local, 24)
	s.SetRouteTable([]tcpip.Route{subnetRoute(local, underlayNIC)})
	cfg.ID = overlayNIC
	cfg.Group = ip4(10, 0, 0, 2)
	ep, err := New(s, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateNIC(overlayNIC, ep); err != nil {
		ep.Close()
		t.Fatal(err)
	}
	return s, out, ep
}

func TestDisabledVXLANTransmit(t *testing.T) {
	s, out, ep := newTransmitTunnel(t, Config{})
	frame := make([]byte, 60)
	header.Ethernet(frame).Encode(&header.EthernetFields{
		SrcAddr: ep.LinkAddress(),
		DstAddr: header.EthernetBroadcastAddress,
		Type:    ipv4.ProtocolNumber,
	})
	if err := s.DisableNIC(overlayNIC); err != nil {
		t.Fatal(err)
	}
	err := s.WriteRawPacket(overlayNIC, ipv4.ProtocolNumber, buffer.MakeWithData(frame))
	if _, ok := err.(*tcpip.ErrNetworkDown); !ok {
		t.Errorf("disabled raw write: got %v, want ErrNetworkDown", err)
	}
	err = s.WritePacketToRemote(overlayNIC, header.EthernetBroadcastAddress, ipv4.ProtocolNumber, buffer.Buffer{})
	if _, ok := err.(*tcpip.ErrNetworkDown); !ok {
		t.Errorf("disabled cooked write: got %v, want ErrNetworkDown", err)
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
	defer pkt.DecRef()
	var pkts stack.PacketBufferList
	pkts.PushBack(pkt)
	ep.WritePackets(pkts)
	if got := out.Drain(); got != 0 {
		t.Errorf("disabled VXLAN emitted %d outer packets", got)
	}
	if err := s.EnableNIC(overlayNIC); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteRawPacket(overlayNIC, ipv4.ProtocolNumber, buffer.MakeWithData(frame)); err != nil {
		t.Fatal(err)
	}
	if got := out.Drain(); got != 1 {
		t.Errorf("re-enabled VXLAN emitted %d outer packets, want 1", got)
	}
}

func TestOuterIPv4DFRespectsRouteMTU(t *testing.T) {
	for _, test := range []struct {
		name     string
		df       uint8
		routeMTU uint32
		payload  int
		want     int
	}{
		{"fits link", 1, 0, 1450, 1},
		{"exceeds link", 1, 0, 1451, 0},
		{"fits link below route MTU", 1, 1600, 1450, 1},
		{"exceeds link below route MTU", 1, 1600, 1451, 1},
		{"fragmentation allowed", 0, 0, 1451, 2},
		{"fragmentation at route MTU", 0, 1200, 1151, 2},
		{"fits route", 1, 1200, 1150, 1},
		{"exceeds route", 1, 1200, 1151, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, out, _ := newTransmitTunnel(t, Config{DF: test.df, MTU: 1500})
			if test.routeMTU != 0 {
				route := subnetRoute(ip4(10, 0, 0, 1), underlayNIC)
				route.MTU = test.routeMTU
				s.SetRouteTable([]tcpip.Route{route})
			}
			if err := s.WritePacketToRemote(overlayNIC, header.EthernetBroadcastAddress, ipv4.ProtocolNumber, buffer.MakeWithData(make([]byte, test.payload))); err != nil {
				t.Fatal(err)
			}
			if got := out.NumQueued(); got != test.want {
				t.Fatalf("got %d outer packets, want %d", got, test.want)
			}
			if test.want == 1 {
				pkt := out.Read()
				defer pkt.DecRef()
				ip := header.IPv4(pkt.NetworkHeader().Slice())
				if ip.Flags() != header.IPv4FlagDontFragment || int(ip.TotalLength()) != test.payload+Overhead4 {
					t.Errorf("outer IPv4 flags = %#x, length = %d, want DF and length %d", ip.Flags(), ip.TotalLength(), test.payload+Overhead4)
				}
			}
		})
	}
}

func TestRawAndBridgedFramesRespectMTU(t *testing.T) {
	t.Run("outer fragmentation allowed", func(t *testing.T) { testFrameMTU(t, 0) })
	t.Run("outer DF", func(t *testing.T) { testFrameMTU(t, 1) })
}

func testFrameMTU(t *testing.T, df uint8) {
	const (
		mtu        = 128
		bridgeNIC  = 3
		ingressNIC = 4
	)
	s, out, ep := newTransmitTunnel(t, Config{MTU: mtu, DF: df})
	in := channel.New(1, 1514, "\x02\x00\x00\x00\x00\x04")
	if err := s.CreateNIC(ingressNIC, ethernet.New(in)); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateNIC(bridgeNIC, stack.NewBridgeEndpoint(1500)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []tcpip.NICID{ingressNIC, overlayNIC} {
		if err := s.SetNICCoordinator(id, bridgeNIC); err != nil {
			t.Fatal(err)
		}
	}
	wantFragments := 0
	if df == 0 {
		wantFragments = 2
	}
	for _, test := range []struct {
		payload     int
		proto       tcpip.NetworkProtocolNumber
		overlayMTU  uint32
		wantRaw     int
		wantBridged int
	}{
		{mtu, ipv4.ProtocolNumber, mtu, 1, 1},
		{mtu + 1, ipv4.ProtocolNumber, mtu, 0, 1},
		{mtu + 4, ipv4.ProtocolNumber, mtu, 0, 1},
		{mtu + 5, ipv4.ProtocolNumber, mtu, 0, 0},
		{200 - header.EthernetMinimumSize, ipv4.ProtocolNumber, mtu, 0, 0},
		{mtu, header.EthernetProtocol8021Q, mtu, 1, 1},
		{mtu + 1, header.EthernetProtocol8021Q, mtu, 0, 1},
		{mtu + 4, header.EthernetProtocol8021Q, mtu, 0, 1},
		{mtu + 5, header.EthernetProtocol8021Q, mtu, 0, 0},
		{mtu, header.EthernetProtocol8021AD, mtu, 0, 1},
		{mtu + 4, header.EthernetProtocol8021AD, mtu, 0, 1},
		{mtu + 5, header.EthernetProtocol8021AD, mtu, 0, 0},
		{1450, header.EthernetProtocol8021Q, 1450, wantFragments, wantFragments},
	} {
		ep.SetMTU(test.overlayMTU)
		hdrLen := header.EthernetMinimumSize
		if test.proto != ipv4.ProtocolNumber {
			hdrLen = header.EthernetMaximumSize
		}
		frame := make([]byte, hdrLen+test.payload)
		header.Ethernet(frame).Encode(&header.EthernetFields{
			SrcAddr: "\x02\x00\x00\x00\x00\x05",
			DstAddr: header.EthernetBroadcastAddress,
			Type:    test.proto,
		})
		if test.proto != ipv4.ProtocolNumber {
			binary.BigEndian.PutUint16(frame[hdrLen-2:], uint16(ipv4.ProtocolNumber))
		}
		if err := s.WriteRawPacket(overlayNIC, ipv4.ProtocolNumber, buffer.MakeWithData(frame)); err != nil {
			t.Fatal(err)
		}
		if got := out.Drain(); got != test.wantRaw {
			t.Errorf("raw %+v: got %d outer packets", test, got)
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
		in.InjectInbound(ipv4.ProtocolNumber, pkt)
		pkt.DecRef()
		if got := out.Drain(); got != test.wantBridged {
			t.Errorf("bridged %+v: got %d outer packets", test, got)
		}
	}
}

// outerPacket sends one frame through a link whose underlay is a channel
// endpoint, and returns the outer UDP header and the whole outer packet.
func outerPacket(t *testing.T, cfg Config) (header.UDP, []byte) {
	t.Helper()
	s := newTestStack(t)
	ch := channel.New(8, 1514, "\x02\x00\x00\x00\x00\x01")
	if err := s.CreateNIC(underlayNIC, ethernet.New(ch)); err != nil {
		t.Fatal(err)
	}
	addAddr(t, s, underlayNIC, ip4(10, 0, 0, 1), 24)
	if err := s.AddStaticNeighbor(underlayNIC, ipv4.ProtocolNumber, ip4(10, 0, 0, 2), "\x02\x00\x00\x00\x00\x02"); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: mustSubnet(t, ip4(10, 0, 0, 0), 24), NIC: underlayNIC}})
	cfg.ID = overlayNIC
	cfg.VNI, cfg.Port = 7, 4789
	ep, err := New(s, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateNIC(overlayNIC, ep); err != nil {
		ep.Close()
		t.Fatal(err)
	}
	mac := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x0a")
	if err := ep.FDBUpdate(mac, NUDPermanent, NTFSelf, Remote{IP: ip4(10, 0, 0, 2), Port: 4789, VNI: 7}, UpdateMode{Create: true}); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 60)
	copy(frame, mac)
	var pkts stack.PacketBufferList
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
	defer pkt.DecRef()
	pkts.PushBack(pkt)
	ep.WritePackets(pkts)
	out := ch.Read()
	if out == nil {
		t.Fatal("the link sent no outer packet")
	}
	defer out.DecRef()
	v := out.ToView()
	defer v.Release()
	b := append([]byte(nil), v.AsSlice()...)
	ip := header.IPv4(b[header.EthernetMinimumSize:])
	if ip.TransportProtocol() != header.UDPProtocolNumber || ip.DestinationAddress() != ip4(10, 0, 0, 2) {
		t.Fatalf("outer packet = protocol %d to %v, want UDP to 10.0.0.2", ip.TransportProtocol(), ip.DestinationAddress())
	}
	return header.UDP(ip.Payload()), b[header.EthernetMinimumSize:]
}

func TestUDPChecksumDefaultsToOff(t *testing.T) {
	udpHdr, _ := outerPacket(t, Config{})
	if udpHdr.Checksum() != 0 {
		t.Errorf("outer checksum = %#x, want 0 without udpcsum", udpHdr.Checksum())
	}
	if udpHdr.DestinationPort() != 4789 {
		t.Errorf("outer destination port = %d, want 4789", udpHdr.DestinationPort())
	}
}

func TestUDPChecksumWhenRequested(t *testing.T) {
	udpHdr, ipPacket := outerPacket(t, Config{UDPCsum: true})
	ip := header.IPv4(ipPacket)
	if udpHdr.Checksum() == 0 {
		t.Fatal("outer checksum is 0 with udpcsum")
	}
	length := uint16(len(udpHdr))
	sum := checksum.Combine(header.PseudoHeaderChecksum(header.UDPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), length), checksum.Checksum(udpHdr, 0))
	if sum != 0xffff {
		t.Errorf("the outer checksum does not verify: sum = %#x, want 0xffff", sum)
	}
	if got := binary.BigEndian.Uint16(udpHdr[4:]); got != length {
		t.Errorf("UDP length = %d, want %d", got, length)
	}
}

// TestOuterSourcePortIsInTheRange checks the outer source port of real
// packets against the range of the link.
func TestOuterSourcePortIsInTheRange(t *testing.T) {
	udpHdr, _ := outerPacket(t, Config{PortLow: 41000, PortHigh: 41009})
	if p := udpHdr.SourcePort(); p < 41000 || p > 41009 {
		t.Errorf("outer source port = %d, want 41000 to 41009", p)
	}
}
