// Copyright 2021 The gVisor Authors.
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

package stack

import (
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/testutil"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcpconntrack"
)

func TestConntrackSnapshotCountersAndDelete(t *testing.T) {
	ct := ConnTrack{
		clock: faketime.NewManualClock(),
	}
	ct.init()

	pkt := genTCPPacket(genTCPOpts{})
	defer pkt.DecRef()

	tu := ct.getConnAndUpdate(pkt, true /* skipChecksumValidation */)
	if tu == nil {
		t.Fatal("getConnAndUpdate() returned nil tuple")
	}

	key := tupleOfID(tu.tupleID)
	if _, ok := ct.Lookup(key); ok {
		t.Fatalf("Lookup(%v) before finalize = found, want not found", key)
	}
	if !tu.conn.finalize() {
		t.Fatal("conn.finalize() = false, want true")
	}

	got, ok := ct.Lookup(tupleOfID(tu.tupleID.reply()))
	if !ok {
		t.Fatal("Lookup(reply) = not found, want found")
	}
	if got.Original != key {
		t.Fatalf("Lookup(reply).Original = %v, want %v", got.Original, key)
	}

	if err := got.Update(ConntrackUpdate{Mark: 0xabc, MarkMask: 0xfff}); err != nil {
		t.Fatalf("setting initial mark: %v", err)
	}
	if err := got.Update(ConntrackUpdate{Mark: 0x310, MarkMask: 0xf0}); err != nil {
		t.Fatalf("changing masked mark: %v", err)
	}

	got, ok = ct.Lookup(key)
	if !ok {
		t.Fatalf("Lookup(%v) after SetMark = not found, want found", key)
	}
	if got.Mark != 0x91c {
		t.Fatalf("Lookup(%v) after SetMark: Mark = %#x, want 0x91c", key, got.Mark)
	}

	wantCounters := [2]ConntrackCounters{
		{Packets: 1, Bytes: uint64(pkt.Size())},
		{},
	}
	if counters := got.TakeCounters(); counters != wantCounters {
		t.Fatalf("TakeCounters() = %+v, want %+v", counters, wantCounters)
	}

	got, ok = ct.Lookup(key)
	if !ok {
		t.Fatalf("Lookup(%v) after TakeCounters = not found, want found", key)
	}
	if want := ([2]ConntrackCounters{}); got.Counters != want {
		t.Fatalf("Lookup(%v) after TakeCounters: Counters = %+v, want %+v", key, got.Counters, want)
	}

	originalID := got.ID
	if !got.Delete() {
		t.Fatal("first Delete() = false, want true")
	}
	if got.Delete() {
		t.Fatal("second Delete() = true, want false")
	}

	if _, ok := ct.Lookup(key); ok {
		t.Fatalf("Lookup(%v) after Delete = found, want not found", key)
	}

	tu = ct.getConnAndUpdate(pkt, true /* skipChecksumValidation */)
	if tu == nil {
		t.Fatal("getConnAndUpdate() after Delete returned nil tuple")
	}
	if !tu.conn.finalize() {
		t.Fatal("conn.finalize() after Delete = false, want true")
	}

	got, ok = ct.Lookup(key)
	if !ok {
		t.Fatalf("Lookup(%v) after recreation = not found, want found", key)
	}
	if got.ID == originalID {
		t.Fatalf("recreated connection reused ID %d", originalID)
	}
	if got.Mark != 0 {
		t.Fatalf("recreated Lookup(%v): Mark = %#x, want 0", key, got.Mark)
	}
	if got.Counters[0].Packets != 1 {
		t.Fatalf(
			"recreated Lookup(%v): original counters = %+v, want 1 packet",
			key,
			got.Counters[0],
		)
	}
}

func TestConntrackRelatedICMPDoesNotRefreshUDP(t *testing.T) {
	clock := faketime.NewManualClock()
	ct := ConnTrack{clock: clock}
	ct.init()
	udp := v6PacketBuffer()
	defer udp.DecRef()
	tuple := ct.getConnAndUpdate(udp, true)
	if tuple == nil || !tuple.conn.finalize() {
		t.Fatal("failed to confirm UDP flow")
	}
	clock.Advance(1)
	key := tupleOfID(tuple.tupleID)
	before, ok := ct.Lookup(key)
	if !ok {
		t.Fatal("missing UDP flow")
	}
	pkt := NewPacketBuffer(PacketBufferOptions{
		ReserveHeaderBytes: header.IPv6MinimumSize + header.ICMPv6MinimumSize,
		Payload:            udp.ToBuffer(),
	})
	defer pkt.DecRef()
	pkt.NetworkProtocolNumber, pkt.TransportProtocolNumber = header.IPv6ProtocolNumber, header.ICMPv6ProtocolNumber
	icmp := header.ICMPv6(pkt.TransportHeader().Push(header.ICMPv6MinimumSize))
	icmp.SetType(header.ICMPv6DstUnreachable)
	icmp.SetCode(header.ICMPv6PortUnreachable)
	header.IPv6(pkt.NetworkHeader().Push(header.IPv6MinimumSize)).Encode(&header.IPv6Fields{
		SrcAddr:           key.Dst,
		DstAddr:           key.Src,
		TransportProtocol: header.ICMPv6ProtocolNumber,
		PayloadLength:     uint16(header.ICMPv6MinimumSize + udp.Size()),
	})
	if related := ct.getConnAndUpdate(pkt, true); related != &tuple.conn.reply {
		t.Fatal("ICMP error did not associate with UDP reply tuple")
	}
	after, ok := ct.Lookup(key)
	if !ok || after.Counters != before.Counters || after.Status != before.Status || after.Timeout != before.Timeout {
		t.Errorf("ICMP error changed UDP flow: before %+v, after %+v, live = %t", before, after, ok)
	}
}

func TestConntrackUDPStreamTimeout(t *testing.T) {
	clock := faketime.NewManualClock()
	ct := ConnTrack{clock: clock}
	ct.init()
	pkt := v6PacketBuffer()
	defer pkt.DecRef()
	tuple := ct.getConnAndUpdate(pkt, true)
	if tuple == nil || !tuple.conn.finalize() {
		t.Fatal("failed to confirm UDP flow")
	}
	key := tupleOfID(tuple.tupleID)
	check := func(timeout time.Duration, status uint32) {
		t.Helper()
		entry, ok := ct.Lookup(key)
		if !ok || entry.Timeout != timeout || entry.Status&(conntrackStatusSeenReply|conntrackStatusAssured) != status {
			t.Fatalf("live = %t, timeout = %v, status = %#x, want %v and reply/assured bits %#x", ok, entry.Timeout, entry.Status, timeout, status)
		}
	}
	check(30*time.Second, 0)
	reply := v6PacketBuffer()
	defer reply.DecRef()
	ip := header.IPv6(reply.NetworkHeader().Slice())
	ip.SetSourceAddress(key.Dst)
	ip.SetDestinationAddress(key.Src)
	udp := header.UDP(reply.TransportHeader().Slice())
	udp.SetSourcePort(key.DstPort)
	udp.SetDestinationPort(key.SrcPort)
	scanned, ok := ct.Lookup(key)
	if !ok {
		t.Fatal("UDP flow disappeared before its reply")
	}
	ct.getConnAndUpdate(reply, true)
	if scanned.DeleteIfMatch(ConntrackMatch{StatusMask: conntrackStatusSeenReply}) {
		t.Fatal("an unreplied-only flush deleted a flow that received a reply after scanning")
	}
	check(30*time.Second, conntrackStatusSeenReply)
	clock.Advance(2 * time.Second)
	ct.getConnAndUpdate(pkt, true)
	check(30*time.Second, conntrackStatusSeenReply)
	clock.Advance(time.Second)
	ct.getConnAndUpdate(pkt, true)
	check(120*time.Second, conntrackStatusSeenReply|conntrackStatusAssured)
	clock.Advance(121 * time.Second)
	if _, live := ct.Lookup(key); live {
		t.Error("UDP stream outlived its timeout")
	}
}

func TestConntrackEchoTimeout(t *testing.T) {
	clock := faketime.NewManualClock()
	ct := ConnTrack{clock: clock}
	ct.init()
	pkt := NewPacketBuffer(PacketBufferOptions{ReserveHeaderBytes: header.IPv6MinimumSize + header.ICMPv6MinimumSize})
	defer pkt.DecRef()
	pkt.NetworkProtocolNumber, pkt.TransportProtocolNumber = header.IPv6ProtocolNumber, header.ICMPv6ProtocolNumber
	echo := header.ICMPv6(pkt.TransportHeader().Push(header.ICMPv6MinimumSize))
	echo.SetType(header.ICMPv6EchoRequest)
	echo.SetIdent(1)
	header.IPv6(pkt.NetworkHeader().Push(header.IPv6MinimumSize)).Encode(&header.IPv6Fields{
		SrcAddr:           srcAddr,
		DstAddr:           dstAddr,
		TransportProtocol: header.ICMPv6ProtocolNumber,
		PayloadLength:     header.ICMPv6MinimumSize,
	})
	tuple := ct.getConnAndUpdate(pkt, true)
	if tuple == nil || !tuple.conn.finalize() {
		t.Fatal("failed to confirm echo flow")
	}
	key := tupleOfID(tuple.tupleID)
	if entry, ok := ct.Lookup(key); !ok || entry.Timeout != 30*time.Second {
		t.Fatalf("echo timeout = %v, live = %t, want 30s and live", entry.Timeout, ok)
	}
	clock.Advance(31 * time.Second)
	if _, live := ct.Lookup(key); live {
		t.Error("echo flow outlived its timeout")
	}
}

type conntrackTCPStep struct {
	reply   bool
	seq     uint32
	ack     uint32
	flags   header.TCPFlags
	state   uint8
	timeout time.Duration
	assured bool
}

func TestConntrackTCPHandshakeAndClose(t *testing.T) {
	firstFin := []conntrackTCPStep{
		{false, 10, 0, header.TCPFlagSyn, 1, 120 * time.Second, false},
		{true, 20, 11, header.TCPFlagSyn | header.TCPFlagAck, 2, 60 * time.Second, false},
		{false, 11, 21, header.TCPFlagAck, 3, 5 * 24 * time.Hour, true},
		{false, 1000011, 21, header.TCPFlagFin | header.TCPFlagAck, 3, 5 * 24 * time.Hour, true},
		{true, 21, 12, header.TCPFlagFin | header.TCPFlagAck, 3, 5 * 24 * time.Hour, true},
		{false, 11, 21, header.TCPFlagFin | header.TCPFlagAck, 4, 120 * time.Second, true},
	}
	t.Run("acknowledged FIN", func(t *testing.T) {
		checkConntrackTCP(t, append(firstFin,
			conntrackTCPStep{true, 21, 12, header.TCPFlagAck, 5, 60 * time.Second, true},
			conntrackTCPStep{true, 21, 12, header.TCPFlagFin | header.TCPFlagAck, 6, 30 * time.Second, true},
			conntrackTCPStep{false, 12, 22, header.TCPFlagAck, 7, 120 * time.Second, true},
		))
	})
	t.Run("retransmitted FIN", func(t *testing.T) {
		checkConntrackTCP(t, append(firstFin,
			conntrackTCPStep{true, 1000021, 12, header.TCPFlagFin | header.TCPFlagAck, 4, 120 * time.Second, true},
			conntrackTCPStep{false, 11, 21, header.TCPFlagFin | header.TCPFlagAck, 6, 30 * time.Second, true},
		))
	})
}

func TestConntrackTCPLoosePickup(t *testing.T) {
	t.Run("teardown", func(t *testing.T) {
		checkConntrackTCP(t, []conntrackTCPStep{
			{false, 1000, 5000, header.TCPFlagAck, 3, 5 * time.Minute, false},
			{true, 5000, 1000, header.TCPFlagAck, 3, 5 * time.Minute, false},
			{false, 1000, 5000, header.TCPFlagAck, 3, 5 * 24 * time.Hour, true},
			{false, 1000, 5000, header.TCPFlagFin | header.TCPFlagAck, 4, 120 * time.Second, true},
			{true, 5000, 1001, header.TCPFlagAck, 5, 60 * time.Second, true},
			{true, 5000, 1001, header.TCPFlagFin | header.TCPFlagAck, 6, 30 * time.Second, true},
			{false, 1001, 5001, header.TCPFlagAck, 7, 120 * time.Second, true},
		})
	})
	t.Run("packet state", func(t *testing.T) {
		ct := ConnTrack{clock: faketime.NewManualClock()}
		ct.init()
		var key ConntrackTuple
		for i, step := range []struct {
			reply    bool
			seq, ack uint32
			want     ConnTrackState
		}{
			{false, 1000, 5000, ConnTrackStateNew},
			{true, 5000, 1000, ConnTrackStateEstablishedReply},
			{false, 1000, 5000, ConnTrackStateEstablished},
		} {
			flags := header.TCPFlagAck
			opts := genTCPOpts{seqNum: &step.seq, ackNum: &step.ack, flags: &flags}
			if step.reply {
				opts.srcAddr, opts.dstAddr = &key.Dst, &key.Src
				opts.srcPort, opts.dstPort = &key.DstPort, &key.SrcPort
			}
			pkt := genTCPPacket(opts)
			tuple := ct.getConnAndUpdate(pkt, true)
			pkt.DecRef()
			if tuple == nil || !tuple.conn.finalize() {
				t.Fatalf("segment %d: failed to confirm", i)
			}
			if !key.Src.IsValid() {
				key = tupleOfID(tuple.tupleID)
			}
			if got := tuple.conn.getConnTrackState(tuple.reply); got != step.want {
				t.Errorf("segment %d: state = %d, want %d", i, got, step.want)
			}
		}
	})
}

func checkConntrackTCP(t *testing.T, steps []conntrackTCPStep) {
	ct := ConnTrack{clock: faketime.NewManualClock()}
	ct.init()
	var key ConntrackTuple
	for _, step := range steps {
		opts := genTCPOpts{seqNum: &step.seq, ackNum: &step.ack, flags: &step.flags}
		if step.reply {
			opts.srcAddr, opts.dstAddr = &key.Dst, &key.Src
			opts.srcPort, opts.dstPort = &key.DstPort, &key.SrcPort
		}
		pkt := genTCPPacket(opts)
		tuple := ct.getConnAndUpdate(pkt, true)
		pkt.DecRef()
		if tuple == nil || !tuple.conn.finalize() {
			t.Fatalf("failed to confirm TCP segment %+v", step)
		}
		if !key.Src.IsValid() {
			key = tupleOfID(tuple.tupleID)
		}
		entry, live := ct.Lookup(key)
		if !live || entry.TCP.State != step.state || entry.Timeout != step.timeout || (entry.Status&conntrackStatusAssured != 0) != step.assured {
			t.Fatalf("after %+v: live = %t, TCP state = %d, timeout = %v, status = %#x", step, live, entry.TCP.State, entry.Timeout, entry.Status)
		}
	}
}

func TestConntrackUpdateLifetimeAndStatus(t *testing.T) {
	clock := faketime.NewManualClock()
	ct := ConnTrack{clock: clock}
	ct.init()
	pkt := genTCPPacket(genTCPOpts{})
	defer pkt.DecRef()
	tu := ct.getConnAndUpdate(pkt, true)
	if tu == nil || !tu.conn.finalize() {
		t.Fatal("failed to confirm SYN")
	}
	key := tupleOfID(tu.tupleID)
	entry, ok := ct.Lookup(key)
	if !ok {
		t.Fatal("confirmed SYN not found")
	}
	tcp := ConntrackTCPUpdate{
		State:       new(uint8(conntrackTCPEstablished)),
		WindowScale: [2]*uint8{new(uint8(4)), new(uint8(7))},
		Flags:       [2]uint8{0xff, 1},
		FlagsMask:   [2]uint8{3, 1},
	}
	const timeout = 10 * time.Second
	const status = uint32(conntrackStatusConfirmed | conntrackStatusAssured | conntrackStatusFixedTimeout)
	if err := entry.Update(ConntrackUpdate{TCP: &tcp, Timeout: new(timeout), Status: new(status)}); err != nil {
		t.Fatalf("changing conntrack metadata: %v", err)
	}
	if entry.DeleteIfMatch(ConntrackMatch{StatusMask: conntrackStatusAssured}) {
		t.Fatal("deleted an assured flow based on stale status")
	}
	changed, ok := ct.Lookup(key)
	if !ok || changed.Status&status != status || changed.Timeout != timeout {
		t.Fatalf("updated entry = %+v, found = %t", changed, ok)
	}
	want := ConntrackTCPInfo{State: conntrackTCPEstablished, WindowScale: [2]uint8{4, 7}, Flags: [2]uint8{3, 1}}
	if changed.TCP != want {
		t.Errorf("TCP metadata = %+v, want %+v", changed.TCP, want)
	}
	tu.conn.stateMu.RLock()
	orig, reply := tu.conn.tcb.WindowScale()
	tu.conn.stateMu.RUnlock()
	if orig != 4 || reply != 7 {
		t.Errorf("TCP window shifts = (%d, %d), want (4, 7)", orig, reply)
	}
	err := entry.Update(ConntrackUpdate{Timeout: new(time.Hour)})
	if _, ok := err.(*tcpip.ErrNotPermitted); !ok {
		t.Errorf("changing a fixed timeout: got %v, want EPERM", err)
	}
	clock.Advance(timeout / 2)
	if got := ct.getConnAndUpdate(pkt, true); got != tu {
		t.Fatalf("SYN retransmission used a different tuple: %p, want %p", got, tu)
	}
	if got, ok := ct.Lookup(key); !ok || got.TCP.State != conntrackTCPEstablished {
		t.Fatalf("SYN retransmission reverted the updated TCP state: %+v, found = %t", got.TCP, ok)
	}
	clock.Advance(timeout/2 + time.Nanosecond)
	if _, ok := ct.Lookup(key); ok {
		t.Error("SYN retransmission extended a fixed timeout")
	}
}

func TestReap(t *testing.T) {
	// Initialize conntrack.
	clock := faketime.NewManualClock()
	ct := ConnTrack{
		clock: clock,
	}
	ct.init()
	ct.checkNumTuples(t, 0)

	// We set rt.routeInfo.Loop to avoid a panic when IPTHandlePacket calls
	// rt.RequiresTXTransportChecksum.
	var rt Route
	rt.routeInfo.Loop = PacketLoop

	// Simulate sending a SYN. This will get the connection into conntrack, but
	// the connection won't be considered established. Thus the timeout for
	// reaping is unestablishedTimeout.
	pkt1 := genTCPPacket(genTCPOpts{})
	pkt1.tuple = ct.getConnAndUpdate(pkt1, true /* skipChecksumValidation */)
	IPTHandlePacket(pkt1, Output, &rt)
	if pkt1.NATDone(DNAT) {
		t.Fatal("IPTHandlePacket() shouldn't perform any NAT")
	}
	ct.checkNumTuples(t, 1)

	// Travel a little into the future and send the same SYN. This should update
	// the expiration time, but per #6748 didn't.
	clock.Advance(unestablishedTimeout / 2)
	pkt2 := genTCPPacket(genTCPOpts{})
	pkt2.tuple = ct.getConnAndUpdate(pkt2, true /* skipChecksumValidation */)
	IPTHandlePacket(pkt2, Output, &rt)
	if pkt2.NATDone(DNAT) {
		t.Fatal("handlePacket() shouldn't perform any NAT")
	}
	ct.checkNumTuples(t, 1)

	// Travel farther into the future - enough that failing to update the
	// expiration time would cause a reaping - and reap the whole table. Make
	// sure the connection hasn't been reaped.
	clock.Advance(unestablishedTimeout * 3 / 4)
	ct.reapEverything()
	ct.checkNumTuples(t, 1)

	// Travel past unestablishedTimeout to confirm the tuple is gone.
	clock.Advance(unestablishedTimeout / 2)
	ct.reapEverything()
	ct.checkNumTuples(t, 0)

}

func TestWindowScaling(t *testing.T) {
	tcs := []struct {
		name        string
		windowSize  uint16
		synScale    uint8
		synAckScale uint8
		dataLen     int
		finalSeq    uint32
	}{
		{
			name:       "no scale, full overlap",
			windowSize: 4,
			dataLen:    2,
			finalSeq:   2,
		},
		{
			name:       "no scale, partial overlap",
			windowSize: 4,
			dataLen:    8,
			finalSeq:   4,
		},
		{
			name:        "scale, full overlap",
			windowSize:  4,
			synScale:    1,
			synAckScale: 1,
			dataLen:     6,
			finalSeq:    6,
		},
		{
			name:        "scale, partial overlap",
			windowSize:  4,
			synScale:    1,
			synAckScale: 1,
			dataLen:     10,
			finalSeq:    8,
		},
		{
			name:        "SYN scale larger",
			windowSize:  4,
			synScale:    2,
			synAckScale: 1,
			dataLen:     10,
			finalSeq:    8,
		},
		{
			name:        "SYN/ACK scale larger",
			windowSize:  4,
			synScale:    1,
			synAckScale: 2,
			dataLen:     10,
			finalSeq:    10,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			testWindowScaling(t, tc.windowSize, tc.synScale, tc.synAckScale, tc.dataLen, tc.finalSeq)
		})
	}
}

// testWindowScaling performs a TCP handshake with the given parameters,
// attaching dataLen bytes as the payload to the final ACK.
func testWindowScaling(t *testing.T, windowSize uint16, synScale, synAckScale uint8, dataLen int, finalSeq uint32) {
	// Initialize conntrack.
	clock := faketime.NewManualClock()
	ct := ConnTrack{
		clock: clock,
	}
	ct.init()
	ct.checkNumTuples(t, 0)

	// We set rt.routeInfo.Loop to avoid a panic when IPTHandlePacket calls
	// rt.RequiresTXTransportChecksum.
	var rt Route
	rt.routeInfo.Loop = PacketLoop

	var (
		rwnd           = windowSize
		seqOrig        = uint32(10)
		seqRepl        = uint32(20)
		flags          = header.TCPFlags(header.TCPFlagSyn)
		originatorAddr = testutil.MustParse4("1.0.0.1")
		responderAddr  = testutil.MustParse4("1.0.0.2")
		originatorPort = uint16(5555)
		responderPort  = uint16(6666)
	)

	// Send SYN outbound through conntrack, simulating the Output hook.
	synPkt := genTCPPacket(genTCPOpts{
		windowSize:  &rwnd,
		windowScale: synScale,
		seqNum:      &seqOrig,
		flags:       &flags,
		srcAddr:     &originatorAddr,
		dstAddr:     &responderAddr,
		srcPort:     &originatorPort,
		dstPort:     &responderPort,
	})
	synPkt.tuple = ct.getConnAndUpdate(synPkt, true /* skipChecksumValidation */)
	IPTHandlePacket(synPkt, Output, &rt)
	if synPkt.NATDone(DNAT) {
		t.Fatal("IPTHandlePacket() shouldn't perform any NAT")
	}
	ct.checkNumTuples(t, 1)

	// Simulate the Postrouting hook.
	synPkt.tuple.conn.finalize()
	conn := synPkt.tuple.conn
	synPkt.tuple = nil
	ct.checkNumTuples(t, 2)
	conn.stateMu.Lock()
	if got, want := conn.tcb.State(), tcpconntrack.ResultConnecting; got != want {
		t.Fatalf("connection in state %v, but wanted %v", got, want)
	}
	conn.stateMu.Unlock()
	conn.checkOriginalSeq(t, seqOrig+1)

	// Send SYN/ACK, simulating the Prerouting hook.
	seqOrig++
	flags |= header.TCPFlagAck
	synAckPkt := genTCPPacket(genTCPOpts{
		windowSize:  &windowSize,
		windowScale: synAckScale,
		seqNum:      &seqRepl,
		ackNum:      &seqOrig,
		flags:       &flags,
		srcAddr:     &responderAddr,
		dstAddr:     &originatorAddr,
		srcPort:     &responderPort,
		dstPort:     &originatorPort,
	})
	synAckPkt.tuple = ct.getConnAndUpdate(synAckPkt, true /* skipChecksumValidation */)
	IPTHandlePacket(synAckPkt, Prerouting, &rt)
	if synAckPkt.NATDone(DNAT) {
		t.Fatal("IPTHandlePacket() shouldn't perform any NAT")
	}
	ct.checkNumTuples(t, 2)

	// Simulate the Input hook.
	synAckPkt.tuple.conn.finalize()
	synAckPkt.tuple = nil
	ct.checkNumTuples(t, 2)
	conn.stateMu.Lock()
	if got, want := conn.tcb.State(), tcpconntrack.ResultAlive; got != want {
		t.Fatalf("connection in state %v, but wanted %v", got, want)
	}
	info := conn.tcpInfo
	conn.stateMu.Unlock()
	for dir, scale := range [2]uint8{synScale, synAckScale} {
		offered := info.Flags[dir]&conntrackTCPWindowScale != 0
		if offered != (scale != 0) || info.WindowScale[dir] != scale {
			t.Errorf("direction %d: window scale = %d, offered = %t, SYN option = %d", dir, info.WindowScale[dir], offered, scale)
		}
	}
	conn.checkReplySeq(t, seqRepl+1)

	// Send ACK with a payload, simulating the Output hook.
	seqRepl++
	flags = header.TCPFlagAck
	ackPkt := genTCPPacket(genTCPOpts{
		windowSize: &windowSize,
		seqNum:     &seqOrig,
		ackNum:     &seqRepl,
		flags:      &flags,
		data:       make([]byte, dataLen),
		srcAddr:    &originatorAddr,
		dstAddr:    &responderAddr,
		srcPort:    &originatorPort,
		dstPort:    &responderPort,
	})
	ackPkt.tuple = ct.getConnAndUpdate(ackPkt, true /* skipChecksumValidation */)
	IPTHandlePacket(ackPkt, Output, &rt)
	if ackPkt.NATDone(DNAT) {
		t.Fatal("IPTHandlePacket() shouldn't perform any NAT")
	}
	ct.checkNumTuples(t, 2)

	// Simulate the Postrouting hook.
	ackPkt.tuple.conn.finalize()
	ackPkt.tuple = nil
	ct.checkNumTuples(t, 2)
	conn.stateMu.Lock()
	if got, want := conn.tcb.State(), tcpconntrack.ResultAlive; got != want {
		t.Fatalf("connection in state %v, but wanted %v", got, want)
	}
	conn.stateMu.Unlock()
	// Depending on the test, all or a fraction of dataLen will go towards
	// advancing the sequence number.
	conn.checkOriginalSeq(t, finalSeq+seqOrig)

	// Go into the future to make sure we don't reap active connections quickly.
	clock.Advance(unestablishedTimeout * 2)
	ct.reapEverything()
	ct.checkNumTuples(t, 2)

	// Go way into the future to make sure we eventually reap active connections.
	clock.Advance(establishedTimeout)
	ct.reapEverything()
	ct.checkNumTuples(t, 0)
}

type genTCPOpts struct {
	windowSize  *uint16
	windowScale uint8
	seqNum      *uint32
	ackNum      *uint32
	flags       *header.TCPFlags
	data        []byte
	srcAddr     *netip.Addr
	dstAddr     *netip.Addr
	srcPort     *uint16
	dstPort     *uint16
}

// genTCPPacket returns an initialized IPv4 TCP packet.
func genTCPPacket(opts genTCPOpts) *PacketBuffer {
	// Get values from opts.
	windowSize := uint16(50000)
	if opts.windowSize != nil {
		windowSize = *opts.windowSize
	}
	tcpHdrSize := uint8(header.TCPMinimumSize)
	if opts.windowScale != 0 {
		tcpHdrSize += 4 // 3 bytes of window scale plus 1 of padding.
	}
	seqNum := uint32(7777)
	if opts.seqNum != nil {
		seqNum = *opts.seqNum
	}
	ackNum := uint32(8888)
	if opts.ackNum != nil {
		ackNum = *opts.ackNum
	}
	flags := header.TCPFlagSyn
	if opts.flags != nil {
		flags = *opts.flags
	}
	srcAddr := testutil.MustParse4("1.0.0.1")
	if opts.srcAddr != nil {
		srcAddr = *opts.srcAddr
	}
	dstAddr := testutil.MustParse4("1.0.0.2")
	if opts.dstAddr != nil {
		dstAddr = *opts.dstAddr
	}
	srcPort := uint16(5555)
	if opts.srcPort != nil {
		srcPort = *opts.srcPort
	}
	dstPort := uint16(6666)
	if opts.dstPort != nil {
		dstPort = *opts.dstPort
	}

	// Initialize the PacketBuffer.
	packetLen := header.IPv4MinimumSize + uint16(tcpHdrSize)
	pkt := NewPacketBuffer(PacketBufferOptions{
		ReserveHeaderBytes: int(packetLen),
		Payload:            buffer.MakeWithData(opts.data),
	})
	pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
	pkt.TransportProtocolNumber = header.TCPProtocolNumber

	// Craft the TCP header, including the window scale option if necessary.
	tcpHdr := header.TCP(pkt.TransportHeader().Push(int(tcpHdrSize)))
	tcpHdr[:header.TCPMinimumSize].Encode(&header.TCPFields{
		SrcPort:    srcPort,
		DstPort:    dstPort,
		SeqNum:     seqNum,
		AckNum:     ackNum,
		DataOffset: tcpHdrSize,
		Flags:      flags,
		WindowSize: windowSize,
		Checksum:   0, // Conntrack doesn't verify the checksum.
	})
	if opts.windowScale != 0 {
		// Set the window scale option, which is 3 bytes long. The option is
		// properly padded because the final remaining byte is already zeroed.
		_ = header.EncodeWSOption(int(opts.windowScale), tcpHdr[header.TCPMinimumSize:])
	}

	// Craft an IPv4 header.
	ipHdr := header.IPv4(pkt.NetworkHeader().Push(header.IPv4MinimumSize))
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: packetLen,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     srcAddr,
		DstAddr:     dstAddr,
		Checksum:    0, // Conntrack doesn't verify the checksum.
	})

	return pkt
}

// checkNumTuples checks that there are exactly want tuples tracked by
// conntrack.
func (ct *ConnTrack) checkNumTuples(t *testing.T, want int) {
	t.Helper()
	ct.mu.RLock()
	defer ct.mu.RUnlock()

	var total int
	for idx := range ct.buckets {
		ct.buckets[idx].mu.RLock()
		total += ct.buckets[idx].tuples.Len()
		ct.buckets[idx].mu.RUnlock()
	}

	if total != want {
		t.Fatalf("checkNumTuples: got %d, wanted %d", total, want)
	}
}

func (ct *ConnTrack) reapEverything() {
	var bucket int
	for {
		newBucket, _ := ct.reapUnused(bucket, 0 /* ignored */)
		// We started reaping at bucket 0. If the next bucket isn't after our
		// current bucket, we've gone through them all.
		if newBucket <= bucket {
			break
		}
		bucket = newBucket
	}
}

func (cn *conn) checkOriginalSeq(t *testing.T, seq uint32) {
	t.Helper()
	cn.stateMu.Lock()
	defer cn.stateMu.Unlock()

	if got, want := cn.tcb.OriginalSendSequenceNumber(), seqnum.Value(seq); got != want {
		t.Fatalf("checkOriginalSeq: got %d, wanted %d", got, want)
	}
}

func (cn *conn) checkReplySeq(t *testing.T, seq uint32) {
	t.Helper()
	cn.stateMu.Lock()
	defer cn.stateMu.Unlock()

	if got, want := cn.tcb.ReplySendSequenceNumber(), seqnum.Value(seq); got != want {
		t.Fatalf("checkReplySeq: got %d, wanted %d", got, want)
	}
}
