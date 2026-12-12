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
	"testing/synctest"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/sentry/socket/netstack"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/link/packetsocket"
	"gvisor.dev/gvisor/pkg/tcpip/link/qdisc/fifo"
	"gvisor.dev/gvisor/pkg/tcpip/link/qdisc/tbf"
	"gvisor.dev/gvisor/pkg/tcpip/link/veth"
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

// TestInterfaceGenerationTracksNICMembership checks for changes between link dumps.
func TestInterfaceGenerationTracksNICMembership(t *testing.T) {
	s := netstack.NewStack(stack.New(stack.Options{}), 1)
	defer s.Stack.Destroy()
	_, before := s.InterfacesWithGeneration()
	if err := s.Stack.CreateNIC(1, channel.New(1, 1500, "")); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	ifaces, added := s.InterfacesWithGeneration()
	if _, ok := ifaces[1]; !ok || added == before {
		t.Errorf("after creation: NIC present = %t, generation %d -> %d, want present and changed", ok, before, added)
	}
	if _, again := s.InterfacesWithGeneration(); again != added {
		t.Errorf("generation without a link change = %d, want %d", again, added)
	}
	if err := s.RemoveInterface(context.Background(), 1); err != nil {
		t.Fatalf("RemoveInterface: %v", err)
	}
	ifaces, removed := s.InterfacesWithGeneration()
	if len(ifaces) != 0 || removed == added || removed == before {
		t.Errorf("after removal: %d interfaces, generations %d -> %d -> %d, want none and distinct generations", len(ifaces), before, added, removed)
	}
}

func TestWrappedLoopbackCountsNetworkBytes(t *testing.T) {
	s := stack.New(stack.Options{})
	defer s.Destroy()
	if err := s.CreateNIC(1, ethernet.NewWithNetworkMTU(loopback.New())); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	const size = 64
	if err := s.WritePacketToRemote(1, "", 0, buffer.MakeWithData(make([]byte, size))); err != nil {
		t.Fatalf("WritePacketToRemote: %v", err)
	}
	ni := s.NICInfo()[1]
	if ni.RxPackets != 1 || ni.TxPackets != 1 || ni.RxBytes != size || ni.TxBytes != size {
		t.Errorf("RX %d bytes/%d packets, TX %d bytes/%d packets, want %d bytes/1 packet each", ni.RxBytes, ni.RxPackets, ni.TxBytes, ni.TxPackets, size)
	}
}

func TestVethCountsEthernetFrame(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := stack.New(stack.Options{})
		defer s.Destroy()
		tx, rx := veth.NewPair(1500, 1)
		defer tx.Close()
		if err := s.CreateNIC(1, ethernet.NewWithNetworkMTU(tx)); err != nil {
			t.Fatalf("CreateNIC(tx): %v", err)
		}
		if err := s.CreateNIC(2, ethernet.NewWithNetworkMTU(rx)); err != nil {
			t.Fatalf("CreateNIC(rx): %v", err)
		}
		const frameSize = 64
		if err := s.WriteRawPacket(1, 0, buffer.MakeWithData(make([]byte, frameSize))); err != nil {
			t.Fatalf("WriteRawPacket: %v", err)
		}
		synctest.Wait()
		nics := s.NICInfo()
		if got := nics[1].TxBytes; got != frameSize {
			t.Errorf("veth TX bytes = %d, want %d", got, frameSize)
		}
		if got := nics[2].RxBytes; got != frameSize {
			t.Errorf("veth RX bytes = %d, want %d", got, frameSize)
		}

		bridge := stack.NewBridgeEndpoint(1500)
		bridge.SetLinkAddress("\x02\x00\x00\x00\x00\x03")
		rx.SetLinkAddress("\x02\x00\x00\x00\x00\x02")
		out := channel.New(1, 1500, "\x02\x00\x00\x00\x00\x04")
		if err := s.CreateNIC(3, bridge); err != nil {
			t.Fatalf("CreateNIC(bridge): %v", err)
		}
		if err := s.CreateNIC(4, ethernet.New(out)); err != nil {
			t.Fatalf("CreateNIC(out): %v", err)
		}
		for _, id := range []tcpip.NICID{2, 4} {
			if err := s.SetNICCoordinator(id, 3); err != nil {
				t.Fatalf("SetNICCoordinator(%d): %v", id, err)
			}
		}
		for _, dst := range []tcpip.LinkAddress{"\x02\x00\x00\x00\x00\x05", bridge.LinkAddress()} {
			if err := s.WritePacketToRemote(1, dst, 0, buffer.MakeWithData(make([]byte, frameSize-header.EthernetMinimumSize))); err != nil {
				t.Fatalf("WritePacketToRemote(%s): %v", dst, err)
			}
			synctest.Wait()
		}
		nics = s.NICInfo()
		if got := nics[2]; got.RxPackets != 3 || got.RxBytes != 3*frameSize {
			t.Errorf("veth RX = %d packets/%d bytes, want 3/%d", got.RxPackets, got.RxBytes, 3*frameSize)
		}
		const payloadSize = frameSize - header.EthernetMinimumSize
		if got := nics[3]; got.RxPackets != 1 || got.RxBytes != payloadSize {
			t.Errorf("bridge RX = %d packets/%d bytes, want 1/%d", got.RxPackets, got.RxBytes, payloadSize)
		}
		if got := nics[4]; got.TxPackets != 1 || got.TxBytes != frameSize || out.NumQueued() != 1 {
			t.Errorf("forwarded = %d packets/%d bytes, queued = %d, want 1/%d, queued = 1", got.TxPackets, got.TxBytes, out.NumQueued(), frameSize)
		}
	})
}

func newVethStack(t *testing.T, protocols ...stack.NetworkProtocolFactory) *netstack.Stack {
	t.Helper()
	s := netstack.NewStack(stack.New(stack.Options{NetworkProtocols: protocols}), 1)
	t.Cleanup(s.Stack.Destroy)
	tx, rx := veth.NewPair(1500, 1)
	t.Cleanup(tx.Close)
	for i, ep := range []*veth.Endpoint{tx, rx} {
		if err := s.Stack.CreateNIC(tcpip.NICID(i+1), packetsocket.New(ethernet.NewWithNetworkMTU(ep))); err != nil {
			t.Fatalf("CreateNIC(%d): %v", i+1, err)
		}
	}
	return s
}

func TestBridgeMulticastLinkStats(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newVethStack(t)
		if err := s.Stack.CreateNIC(3, stack.NewBridgeEndpoint(1500)); err != nil {
			t.Fatalf("CreateNIC(bridge): %v", err)
		}
		if err := s.Stack.SetNICCoordinator(2, 3); err != nil {
			t.Fatalf("SetNICCoordinator: %v", err)
		}
		for i, dst := range []tcpip.LinkAddress{header.EthernetBroadcastAddress, "\x01\x00\x5e\x00\x00\x01", "\x33\x33\x00\x00\x00\x01"} {
			if err := s.Stack.WritePacketToRemote(1, dst, 0x88b5, buffer.MakeWithData(make([]byte, 64))); err != nil {
				t.Fatalf("WritePacketToRemote(%s): %v", dst, err)
			}
			synctest.Wait()
			ifaces := s.Interfaces()
			if got := ifaces[3].Stats; got[0] != uint64(i+1) || got[8] != uint64(i) {
				t.Errorf("after %s: bridge rx_packets/multicast = %d/%d, want %d/%d", dst, got[0], got[8], i+1, i)
			}
			if got := ifaces[2].Stats[8]; got != 0 {
				t.Errorf("after %s: veth multicast = %d, want 0", dst, got)
			}
		}
	})
}

// TestVethIPv4OtherHostDrops distinguishes IPv4 MAC mismatches from ordinary RX drops.
func TestVethIPv4OtherHostDrops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newVethStack(t, ipv4.NewProtocol)
		const other = tcpip.LinkAddress("\x00\x11\x22\x33\x44\x55")
		peer := s.Stack.NICInfo()[2].LinkAddress
		for _, dst := range []tcpip.LinkAddress{other, peer} {
			ip := make(header.IPv4, header.IPv4MinimumSize)
			ip.Encode(&header.IPv4Fields{
				TotalLength: header.IPv4MinimumSize,
				TTL:         64,
				SrcAddr:     netip.MustParseAddr("192.0.2.1"),
				DstAddr:     netip.MustParseAddr("192.0.2.2"),
			})
			ip.SetChecksum(^ip.CalculateChecksum())
			if err := s.Stack.WritePacketToRemote(1, dst, ipv4.ProtocolNumber, buffer.MakeWithData(ip)); err != nil {
				t.Fatalf("WritePacketToRemote(%s): %v", dst, err)
			}
			synctest.Wait()
			ifaces := s.Interfaces()
			if got := ifaces[2].Stats; got[24] != 1 || got[6] != 0 {
				t.Errorf("after sending to %s: peer rx_otherhost_dropped = %d, rx_dropped = %d, want 1, 0", dst, got[24], got[6])
			}
			if got := ifaces[1].Stats[24]; got != 0 {
				t.Errorf("sender rx_otherhost_dropped = %d, want 0", got)
			}
		}
		if got := s.Stack.Stats().IP.PacketsReceived.Value(); got != 1 {
			t.Errorf("IPv4 packets received = %d, want only the peer-addressed packet", got)
		}
	})
}

func TestVethDropsToDisabledPeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newVethStack(t)
		if err := s.Stack.DisableNIC(2); err != nil {
			t.Fatalf("DisableNIC: %v", err)
		}
		if err := s.Stack.WriteRawPacket(1, 0, buffer.MakeWithData(make([]byte, 64))); err != nil {
			t.Fatalf("WriteRawPacket: %v", err)
		}
		synctest.Wait()
		ifaces := s.Interfaces()
		if got, want := *ifaces[1].Stats, (inet.LinkStats{7: 1}); got != want {
			t.Errorf("sender counters = %v, want only one TX drop", got)
		}
		if got := *ifaces[2].Stats; got != (inet.LinkStats{}) {
			t.Errorf("disabled peer counters = %v, want zero", got)
		}
	})
}

func TestVethStatsSurviveNamespaceMove(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := newVethStack(t)
		dst := netstack.NewStack(stack.New(stack.Options{}), 2)
		t.Cleanup(dst.Stack.Destroy)
		for i, size := range []int{64, 80} {
			if err := src.Stack.WriteRawPacket(tcpip.NICID(i+1), 0, buffer.MakeWithData(make([]byte, size))); err != nil {
				t.Fatalf("WriteRawPacket(%d): %v", i+1, err)
			}
			synctest.Wait()
		}
		id, err := src.Stack.SetNICStack(1, dst.Stack)
		if err != nil {
			t.Fatalf("SetNICStack: %v", err)
		}
		want := inet.LinkStats{0: 1, 1: 1, 2: 80, 3: 64, 6: 1}
		if got := *dst.Interfaces()[int32(id)].Stats; got != want {
			t.Errorf("moved link counters = %v, want %v", got, want)
		}
		if stats := dst.Stack.Stats().NICs; stats.Tx.Packets.Value() != 0 || stats.Rx.Packets.Value() != 0 {
			t.Errorf("destination inherited %d TX and %d RX packets", stats.Tx.Packets.Value(), stats.Rx.Packets.Value())
		}
		if err := dst.Stack.WriteRawPacket(id, 0, buffer.MakeWithData(make([]byte, 96))); err != nil {
			t.Fatalf("WriteRawPacket after move: %v", err)
		}
		synctest.Wait()
		if got := dst.Interfaces()[int32(id)].Stats; got[1] != 2 || got[3] != 160 {
			t.Errorf("moved TX = %d packets/%d bytes, want 2/160", got[1], got[3])
		}
		if got := dst.Stack.Stats().NICs.Tx.Bytes.Value(); got != 96 {
			t.Errorf("destination TX bytes = %d, want 96", got)
		}
		if got := src.Stack.Stats().NICs.Tx.Bytes.Value(); got != 144 {
			t.Errorf("source TX bytes = %d, want 144", got)
		}
	})
}

func TestLinkStatsReportTransmitDrops(t *testing.T) {
	s := netstack.NewStack(stack.New(stack.Options{}), 1)
	defer s.Stack.Destroy()
	ep := channel.New(1, 1500, "")
	q := fifo.New(ep, 1, 0)
	if err := s.Stack.CreateNICWithOptions(1, ep, stack.NICOptions{Name: "eth0", QDisc: q}); err != nil {
		q.Close()
		t.Fatalf("CreateNICWithOptions: %v", err)
	}
	if err := s.Stack.CreateNIC(2, loopback.New()); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	before := s.Interfaces()[1].Stats
	err := s.Stack.WriteRawPacket(1, 0, buffer.MakeWithData(make([]byte, 64)))
	if _, ok := err.(*tcpip.ErrNoBufferSpace); !ok {
		t.Fatalf("WriteRawPacket = %v, want ErrNoBufferSpace", err)
	}
	ifaces := s.Interfaces()
	if got := *ifaces[1].Stats; got != (inet.LinkStats{}) {
		t.Errorf("link counters after qdisc rejection = %v, want zero", got)
	}
	if before[7] != 0 || ifaces[2].Stats[7] != 0 {
		t.Errorf("unexpected drops: earlier snapshot = %d, other NIC = %d", before[7], ifaces[2].Stats[7])
	}
	var dev inet.StatDev
	if err := s.Statistics(&dev, "eth0"); err != nil {
		t.Fatalf("Statistics: %v", err)
	}
	if dev[11] != 0 {
		t.Errorf("/proc/net/dev tx_dropped = %d, want 0", dev[11])
	}
}

type partialBatchEndpoint struct {
	*channel.Endpoint
	entered chan int
	resume  chan struct{}
}

func (e *partialBatchEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	e.entered <- pkts.Len()
	<-e.resume
	if pkts.Len() == 1 {
		return 1, nil
	}
	return 1, &tcpip.ErrWouldBlock{}
}

func TestLinkStatsOnQDiscCompletion(t *testing.T) {
	for _, name := range []string{"fifo", "tbf"} {
		t.Run(name, func(t *testing.T) {
			s := netstack.NewStack(stack.New(stack.Options{}), 1)
			defer s.Stack.Destroy()
			ep := &partialBatchEndpoint{
				Endpoint: channel.New(1, 1500, ""),
				entered:  make(chan int, 2),
				resume:   make(chan struct{}),
			}
			var q stack.QueueingDiscipline
			if name == "fifo" {
				q = fifo.New(ep, 1, 4)
			} else {
				var err error
				q, err = tbf.New(ep, s.Stack.Clock(), 1<<20, 4096, 4)
				if err != nil {
					t.Fatalf("tbf.New: %v", err)
				}
			}
			if err := s.Stack.CreateNICWithOptions(1, ep, stack.NICOptions{Name: "eth0", QDisc: q}); err != nil {
				q.Close()
				t.Fatalf("CreateNICWithOptions: %v", err)
			}
			defer close(ep.resume)
			write := func(size int) {
				if err := s.Stack.WriteRawPacket(1, 0, buffer.MakeWithData(make([]byte, size))); err != nil {
					t.Fatalf("WriteRawPacket(%d): %v", size, err)
				}
			}
			write(64)
			if n := <-ep.entered; n != 1 {
				t.Fatalf("initial batch size = %d, want 1", n)
			}
			write(80)
			write(96)
			write(112)
			if got := *s.Interfaces()[1].Stats; got != (inet.LinkStats{}) {
				t.Errorf("in-flight link counters = %v, want zero", got)
			}
			ep.resume <- struct{}{}
			if n := <-ep.entered; n != 3 {
				t.Fatalf("second batch size = %d, want 3", n)
			}
			if got, want := *s.Interfaces()[1].Stats, (inet.LinkStats{1: 1, 3: 64}); got != want {
				t.Errorf("first completion = %v, want %v", got, want)
			}
			ep.resume <- struct{}{}
			q.Close()
			if got, want := *s.Interfaces()[1].Stats, (inet.LinkStats{1: 2, 3: 144, 7: 2}); got != want {
				t.Errorf("partial batch completion = %v, want %v", got, want)
			}
		})
	}
}

type pausedLoopback struct {
	stack.LinkEndpoint
	resume chan struct{}
}

// WritePackets pauses after loopback delivery and before transmit completion.
func (e *pausedLoopback) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	n, err := e.LinkEndpoint.WritePackets(pkts)
	<-e.resume
	return n, err
}

// TestLinkStatsDuringTraffic checks that loopback publishes both directions together.
func TestLinkStatsDuringTraffic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := netstack.NewStack(stack.New(stack.Options{
			NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		}), 1)
		defer s.Stack.Destroy()
		ep := &pausedLoopback{LinkEndpoint: loopback.New(), resume: make(chan struct{})}
		if err := s.Stack.CreateNICWithOptions(1, ep, stack.NICOptions{Name: "lo"}); err != nil {
			t.Fatalf("CreateNICWithOptions: %v", err)
		}

		const (
			size  = 64
			count = 4096
		)
		done := make(chan tcpip.Error, 1)
		go func() {
			payload := make([]byte, size)
			for range count {
				if err := s.Stack.WriteRawPacket(1, ipv4.ProtocolNumber, buffer.MakeWithData(payload)); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()

		synctest.Wait()
		inFlight := *s.Interfaces()[1].Stats
		close(ep.resume)
		if want := (inet.LinkStats{0: 1, 1: 1, 2: size, 3: size}); inFlight != want {
			t.Errorf("loopback counters during first write = %v, want %v", inFlight, want)
		}
		for range count {
			stats := s.Interfaces()[1].Stats
			if stats[0] != stats[1] || stats[2] != stats[3] || stats[2] != size*stats[0] {
				t.Errorf("inconsistent counters for %d-byte packets: RX %d bytes/%d packets, TX %d bytes/%d packets", size, stats[2], stats[0], stats[3], stats[1])
				break
			}
		}
		if err := <-done; err != nil {
			t.Fatalf("WriteRawPacket: %v", err)
		}
		want := inet.LinkStats{0: count, 1: count, 2: count * size, 3: count * size}
		if got := *s.Interfaces()[1].Stats; got != want {
			t.Errorf("loopback counters after traffic = %v, want %v", got, want)
		}
	})
}

func TestLinkStatsReportFullChannelDrops(t *testing.T) {
	s := netstack.NewStack(stack.New(stack.Options{}), 1)
	defer s.Stack.Destroy()
	ep := channel.New(1, 1500, "")
	if err := s.Stack.CreateNICWithOptions(1, ep, stack.NICOptions{Name: "tun0"}); err != nil {
		t.Fatalf("CreateNICWithOptions: %v", err)
	}
	for _, size := range []int{64, 128} {
		if err := s.Stack.WriteRawPacket(1, 0, buffer.MakeWithData(make([]byte, size))); err != nil {
			t.Fatalf("WriteRawPacket(%d): %v", size, err)
		}
	}
	if got := ep.Drain(); got != 1 {
		t.Fatalf("drained %d packets, want 1", got)
	}
	if got, want := *s.Interfaces()[1].Stats, (inet.LinkStats{1: 1, 3: 64, 7: 1}); got != want {
		t.Errorf("link counters = %v, want %v", got, want)
	}
	var dev inet.StatDev
	if err := s.Statistics(&dev, "tun0"); err != nil {
		t.Fatalf("Statistics: %v", err)
	}
	if dev[8] != 64 || dev[9] != 1 || dev[11] != 1 {
		t.Errorf("/proc/net/dev TX: %d bytes, %d packets, %d drops, want 64, 1, 1", dev[8], dev[9], dev[11])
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
