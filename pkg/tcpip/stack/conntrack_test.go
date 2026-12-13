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
	"math/rand"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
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

	if !got.SetMark(0xabc, 0xfff) {
		t.Fatal("SetMark(0xabc, 0xfff) = false, want true")
	}
	if !got.SetMark(0x10, 0xf0) {
		t.Fatal("SetMark(0x10, 0xf0) = false, want true")
	}

	got, ok = ct.Lookup(key)
	if !ok {
		t.Fatalf("Lookup(%v) after SetMark = not found, want found", key)
	}
	if got.Mark != 0xa1c {
		t.Fatalf("Lookup(%v) after SetMark: Mark = %#x, want 0xa1c", key, got.Mark)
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

func TestPacketConntrackAttachmentOutlivesTableEntry(t *testing.T) {
	t.Run("NoOptions", func(t *testing.T) {
		testPacketConntrackAttachment(t, nil)
	})
	t.Run("FourNOPs", func(t *testing.T) {
		nop := &header.IPv4SerializableNOPOption{}
		testPacketConntrackAttachment(t, header.IPv4OptionsSerializer{nop, nop, nop, nop})
	})
}

func testPacketConntrackAttachment(t *testing.T, options header.IPv4OptionsSerializer) {
	clock := faketime.NewManualClock()
	it := DefaultTables(clock, rand.New(rand.NewSource(0)))
	it.ForceReplaceTable(FilterID, it.GetTable(FilterID, false), false)
	ct := &it.connections

	srcAddr := testutil.MustParse4("192.0.2.1")
	dstAddr := testutil.MustParse4("192.0.2.2")
	srcPort := uint16(5000)
	dstPort := uint16(5001)

	ipHeaderLen := header.IPv4MinimumSize + int(options.Length())
	udp := func(src, dst netip.Addr, sport, dport uint16) *PacketBuffer {
		pkt := NewPacketBuffer(PacketBufferOptions{
			ReserveHeaderBytes: ipHeaderLen + header.UDPMinimumSize,
		})
		pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
		pkt.TransportProtocolNumber = header.UDPProtocolNumber

		udpHdr := header.UDP(pkt.TransportHeader().Push(int(header.UDPMinimumSize)))
		udpHdr.Encode(&header.UDPFields{
			SrcPort: sport,
			DstPort: dport,
			Length:  header.UDPMinimumSize,
		})

		ipHdr := header.IPv4(pkt.NetworkHeader().Push(ipHeaderLen))
		ipHdr.Encode(&header.IPv4Fields{
			TotalLength: uint16(pkt.Size()),
			Protocol:    uint8(header.UDPProtocolNumber),
			SrcAddr:     src,
			DstAddr:     dst,
			Options:     options,
		})

		return pkt
	}

	original := udp(srcAddr, dstAddr, srcPort, dstPort)
	defer original.DecRef()

	ct.GetConnAndUpdatePkt(original, true)
	first, info, ok := original.PacketConntrack(FilterID)
	if !ok || info != conntrackInfoNew || first.ID == 0 {
		t.Fatalf("original association = %+v, info=%d, present=%t; want a new flow", first, info, ok)
	}
	if _, _, present := original.PacketConntrack(RawID); present {
		t.Fatal("raw exposed speculative conntrack association")
	}
	icmpError := func() *PacketBuffer {
		pkt := NewPacketBuffer(PacketBufferOptions{
			ReserveHeaderBytes: header.IPv4MinimumSize + header.ICMPv4MinimumSize,
			Payload:            BufferSince(original.NetworkHeader()),
		})
		pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
		pkt.TransportProtocolNumber = header.ICMPv4ProtocolNumber
		icmpHdr := header.ICMPv4(pkt.TransportHeader().Push(header.ICMPv4MinimumSize))
		icmpHdr.SetType(header.ICMPv4DstUnreachable)
		icmpHdr.SetCode(header.ICMPv4PortUnreachable)
		ipHdr := header.IPv4(pkt.NetworkHeader().Push(header.IPv4MinimumSize))
		ipHdr.Encode(&header.IPv4Fields{
			TotalLength: uint16(pkt.Size()),
			Protocol:    uint8(header.ICMPv4ProtocolNumber),
			SrcAddr:     dstAddr,
			DstAddr:     srcAddr,
		})
		return pkt
	}
	reject := icmpError()
	defer reject.DecRef()
	reject.AttachICMPErrorConntrack(original, ICMPErrorFromNetwork)
	raw, info, ok := reject.PacketConntrack(RawID)
	if !ok || raw.ID != first.ID || info != conntrackInfoRelatedReply || raw.Status&conntrackStatusConfirmed != 0 {
		t.Fatalf("REJECT association at raw = %+v, info=%d, present=%t; want unconfirmed related reply for %d", raw, info, ok, first.ID)
	}
	if !original.FinalizeConnTrack() {
		t.Fatal("original.FinalizeConnTrack() failed")
	}
	checkICMPErrorDestination(t, it, icmpError, first.ID, testutil.MustParse4("192.0.2.3"))
	icmp := icmpError()
	defer icmp.DecRef()
	icmp.AttachICMPErrorConntrack(original, ICMPErrorFromTransport)
	clock.Advance(3 * time.Second)
	quoted := icmpError()
	defer quoted.DecRef()
	for _, errPkt := range []*PacketBuffer{icmp, quoted} {
		if !it.CheckOutput(errPkt, TargetContext{}, nil) || !errPkt.IsReplyPacket() {
			t.Fatal("OUTPUT lost the reverse association of a related ICMP error")
		}
		if _, _, present := errPkt.PacketConntrack(RawID); present {
			t.Fatal("raw OUTPUT exposed the UDP connection for a port unreachable error")
		}
		got, info, ok := errPkt.PacketConntrack(FilterID)
		if !ok || got.ID != first.ID || info != conntrackInfoRelatedReply {
			t.Fatalf("ICMP OUTPUT association = %+v, info=%d, present=%t; want related reply for %d", got, info, ok, first.ID)
		}
		if got.Status&(conntrackStatusSeenReply|conntrackStatusAssured) != 0 || got.Counters != first.Counters || got.Timeout != first.Timeout-3*time.Second {
			t.Fatalf("ICMP OUTPUT advanced the UDP flow: status=%#x, counters=%+v, timeout=%v", got.Status, got.Counters, got.Timeout)
		}
	}
	reply := udp(dstAddr, srcAddr, dstPort, srcPort)
	defer reply.DecRef()
	ct.GetConnAndUpdatePkt(reply, true)
	replySnap, info, ok := reply.PacketConntrack(FilterID)
	if !ok || replySnap.ID != first.ID || info != conntrackInfoEstablishedReply {
		t.Fatalf("reply association = %+v, info=%d, present=%t; want established reply to %d", replySnap, info, ok, first.ID)
	}
	if replySnap.Status&conntrackStatusSeenReply == 0 || replySnap.Status&conntrackStatusAssured != 0 {
		t.Fatalf("first reply status = %#x; want seen-reply but not assured", replySnap.Status)
	}
	next := udp(srcAddr, dstAddr, srcPort, dstPort)
	defer next.DecRef()
	ct.GetConnAndUpdatePkt(next, true)
	nextSnap, info, ok := next.PacketConntrack(FilterID)
	if !ok || nextSnap.ID != first.ID || info != conntrackInfoEstablished || nextSnap.Status&conntrackStatusAssured == 0 {
		t.Fatalf("next association = %+v, info=%d, present=%t; want assured original of %d", nextSnap, info, ok, first.ID)
	}
	delayedReply, info, ok := reply.PacketConntrack(FilterID)
	if !ok || delayedReply.ID != first.ID || info != conntrackInfoEstablishedReply || delayedReply.Status&conntrackStatusAssured == 0 {
		t.Fatalf("delayed reply association = %+v, info=%d, present=%t; want original reply classification with live assured status", delayedReply, info, ok)
	}
	pending := icmpError()
	defer pending.DecRef()
	pending.AttachICMPErrorConntrack(original, ICMPErrorFromTransport)
	entry, ok := ct.Lookup(first.Original)
	if !ok || !entry.Delete() {
		t.Fatalf("could not delete flow %d", first.ID)
	}
	if _, ok := ct.Lookup(first.Original); ok {
		t.Fatalf("flow %d is still in the table after Delete", first.ID)
	}
	if !it.CheckOutput(pending, TargetContext{}, nil) {
		t.Fatal("OUTPUT dropped a pending ICMP error after flow deletion")
	}
	if got, info, ok := pending.PacketConntrack(FilterID); ok {
		t.Fatalf("pending ICMP error after Delete has flow %d, info=%d; want no association", got.ID, info)
	}
	stale, info, ok := original.PacketConntrack(FilterID)
	if !ok || stale.ID != first.ID || info != conntrackInfoNew || stale.Status&conntrackStatusDying == 0 {
		t.Fatalf("original association after Delete = %+v, info=%d, present=%t; want retained new flow %d", stale, info, ok, first.ID)
	}
}

func TestICMPv6ErrorDestination(t *testing.T) {
	it := DefaultTables(faketime.NewManualClock(), rand.New(rand.NewSource(0)))
	it.ForceReplaceTable(FilterID, it.GetTable(FilterID, true), true)
	original := v6PacketBuffer()
	defer original.DecRef()
	if !it.CheckPrerouting(original, TargetContext{}, nil) || !it.CheckInput(original, TargetContext{}, nil) {
		t.Fatal("input dropped the UDP datagram")
	}
	flow, _, ok := original.PacketConntrack(FilterID)
	if !ok {
		t.Fatal("UDP datagram has no conntrack association")
	}
	icmpError := func() *PacketBuffer {
		pkt := NewPacketBuffer(PacketBufferOptions{
			ReserveHeaderBytes: header.IPv6MinimumSize + header.ICMPv6MinimumSize,
			Payload:            BufferSince(original.NetworkHeader()),
		})
		pkt.NetworkProtocolNumber = header.IPv6ProtocolNumber
		pkt.TransportProtocolNumber = header.ICMPv6ProtocolNumber
		icmp := header.ICMPv6(pkt.TransportHeader().Push(header.ICMPv6MinimumSize))
		icmp.SetType(header.ICMPv6DstUnreachable)
		icmp.SetCode(header.ICMPv6PortUnreachable)
		ip := header.IPv6(pkt.NetworkHeader().Push(header.IPv6MinimumSize))
		ip.Encode(&header.IPv6Fields{
			PayloadLength:     uint16(pkt.Size() - header.IPv6MinimumSize),
			TransportProtocol: header.ICMPv6ProtocolNumber,
			SrcAddr:           dstAddr,
			DstAddr:           srcAddr,
		})
		return pkt
	}
	checkICMPErrorDestination(t, it, icmpError, flow.ID, testutil.MustParse6("d::4"))
}

func checkICMPErrorDestination(t *testing.T, it *IPTables, icmpError func() *PacketBuffer, flowID uint32, other netip.Addr) {
	t.Helper()
	addressed := icmpError()
	defer addressed.DecRef()
	if !it.CheckPrerouting(addressed, TargetContext{}, nil) || !addressed.IsReplyPacket() {
		t.Fatal("PREROUTING did not associate the ICMP error with the quoted flow")
	}
	if got, info, ok := addressed.PacketConntrack(FilterID); !ok || got.ID != flowID || info != conntrackInfoRelatedReply {
		t.Fatalf("ICMP association = %+v, info=%d, present=%t; want related reply for %d", got, info, ok, flowID)
	}

	misaddressed := icmpError()
	defer misaddressed.DecRef()
	misaddressed.Network().SetDestinationAddress(other)
	if !it.CheckPrerouting(misaddressed, TargetContext{}, nil) {
		t.Fatal("PREROUTING dropped the misaddressed ICMP error")
	}
	if _, _, ok := misaddressed.PacketConntrack(FilterID); ok || misaddressed.IsConnTrackConfigured() {
		t.Fatal("PREROUTING associated a misaddressed ICMP error with the quoted flow")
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
	// lastUsed, but per #6748 didn't.
	clock.Advance(unestablishedTimeout / 2)
	pkt2 := genTCPPacket(genTCPOpts{})
	pkt2.tuple = ct.getConnAndUpdate(pkt2, true /* skipChecksumValidation */)
	IPTHandlePacket(pkt2, Output, &rt)
	if pkt2.NATDone(DNAT) {
		t.Fatal("handlePacket() shouldn't perform any NAT")
	}
	ct.checkNumTuples(t, 1)

	// Travel farther into the future - enough that failing to update lastUsed
	// would cause a reaping - and reap the whole table. Make sure the connection
	// hasn't been reaped.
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
	conn.stateMu.Unlock()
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
