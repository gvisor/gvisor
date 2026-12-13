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

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/testutil"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcpconntrack"
)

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
	if IPTHandlePacket(pkt1, Output, &rt) {
		t.Fatal("IPTHandlePacket() shouldn't perform any NAT")
	}
	ct.checkNumTuples(t, 1)

	// Travel a little into the future and send the same SYN. This should update
	// lastUsed, but per #6748 didn't.
	clock.Advance(unestablishedTimeout / 2)
	pkt2 := genTCPPacket(genTCPOpts{})
	pkt2.tuple = ct.getConnAndUpdate(pkt2, true /* skipChecksumValidation */)
	if IPTHandlePacket(pkt2, Output, &rt) {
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
	if IPTHandlePacket(synPkt, Output, &rt) {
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
	if IPTHandlePacket(synAckPkt, Prerouting, &rt) {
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
	if IPTHandlePacket(ackPkt, Output, &rt) {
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
	// A SYN-ACK advertises an unscaled window. A subsequent ACK in that
	// direction enables scaling, so retransmitting the data can use it.
	conn.checkOriginalSeq(t, seqOrig+min(uint32(dataLen), uint32(windowSize)))
	replyAck := genTCPPacket(genTCPOpts{
		windowSize: &windowSize,
		seqNum:     &seqRepl,
		ackNum:     &seqOrig,
		flags:      &flags,
		srcAddr:    &responderAddr,
		dstAddr:    &originatorAddr,
		srcPort:    &responderPort,
		dstPort:    &originatorPort,
	})
	defer replyAck.DecRef()
	if got := ct.getConnAndUpdate(replyAck, true /* skipChecksumValidation */); got != &conn.reply {
		t.Fatal("window update did not use the existing reply tuple")
	}
	if got := ct.getConnAndUpdate(ackPkt, true /* skipChecksumValidation */); got != &conn.original {
		t.Fatal("data retransmission did not use the existing original tuple")
	}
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

// ctSegment is one segment of the TCP connection between the client and the
// server.
type ctSegment struct {
	// fromClient indicates that the client sends the segment.
	fromClient bool
	flags      header.TCPFlags
	seq, ack   uint32
	// data is the TCP payload carried by the segment.
	data []byte
}

// ctPacket returns the IPv4 packet of a segment. The client is 1.0.0.1:5555
// and the server is 1.0.0.2:6666.
func ctPacket(s ctSegment) *PacketBuffer {
	srcAddr, dstAddr := testutil.MustParse4("1.0.0.1"), testutil.MustParse4("1.0.0.2")
	srcPort, dstPort := uint16(5555), uint16(6666)
	if !s.fromClient {
		srcAddr, dstAddr = dstAddr, srcAddr
		srcPort, dstPort = dstPort, srcPort
	}
	return genTCPPacket(genTCPOpts{
		seqNum:  &s.seq,
		ackNum:  &s.ack,
		flags:   &s.flags,
		srcAddr: &srcAddr,
		dstAddr: &dstAddr,
		srcPort: &srcPort,
		dstPort: &dstPort,
		data:    s.data,
	})
}

// ctSend tracks the segment and finalizes the connection that carries it, as
// the iptables hooks do before the segment leaves the stack. It returns that
// connection.
func ctSend(t *testing.T, ct *ConnTrack, s ctSegment) *conn {
	t.Helper()
	pkt := ctPacket(s)
	defer pkt.DecRef()
	tup := ct.getConnAndUpdate(pkt, true /* skipChecksumValidation */)
	if tup == nil {
		t.Fatalf("segment with flags %#x from the client=%t has no connection", s.flags, s.fromClient)
	}
	if !tup.conn.finalize() {
		t.Fatal("the connection of the segment failed to finalize")
	}
	return tup.conn
}

var ctHandshake = []ctSegment{
	{fromClient: true, flags: header.TCPFlagSyn, seq: 1000},
	{flags: header.TCPFlagSyn | header.TCPFlagAck, seq: 5000, ack: 1001},
	{fromClient: true, flags: header.TCPFlagAck, seq: 1001, ack: 5001},
}

var ctClose = []ctSegment{
	{fromClient: true, flags: header.TCPFlagFin | header.TCPFlagAck, seq: 1001, ack: 5001},
	{flags: header.TCPFlagAck, seq: 5001, ack: 1002},
	{flags: header.TCPFlagFin | header.TCPFlagAck, seq: 5001, ack: 1002},
	{fromClient: true, flags: header.TCPFlagAck, seq: 1002, ack: 5002},
}

// ctRun sends the segments in order and returns the connection that carries
// the last one.
func ctRun(t *testing.T, ct *ConnTrack, segments []ctSegment) *conn {
	t.Helper()
	var cn *conn
	for _, s := range segments {
		cn = ctSend(t, ct, s)
	}
	return cn
}

func TestConnTrackFirstReplyResetRetiresBothTuples(t *testing.T) {
	syn := ctPacket(ctHandshake[0])
	defer syn.DecRef()
	timeExceeded := NewPacketBuffer(PacketBufferOptions{
		ReserveHeaderBytes: header.IPv4MinimumSize + header.ICMPv4MinimumSize,
		Payload:            syn.ToBuffer(),
	})
	defer timeExceeded.DecRef()
	timeExceeded.NetworkProtocolNumber = header.IPv4ProtocolNumber
	timeExceeded.TransportProtocolNumber = header.ICMPv4ProtocolNumber
	header.ICMPv4(timeExceeded.TransportHeader().Push(header.ICMPv4MinimumSize)).SetType(header.ICMPv4TimeExceeded)
	ip := header.IPv4(timeExceeded.NetworkHeader().Push(header.IPv4MinimumSize))
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(timeExceeded.Size()),
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     syn.Network().DestinationAddress(),
		DstAddr:     syn.Network().SourceAddress(),
	})
	invalid := ctPacket(ctSegment{flags: header.TCPFlagSyn | header.TCPFlagRst | header.TCPFlagAck, ack: 1001})
	defer invalid.DecRef()

	for _, tc := range []struct {
		name        string
		intervening *PacketBuffer
	}{
		{"immediate refusal", nil},
		{"after ICMP time exceeded quoting the SYN", timeExceeded},
		{"after invalid TCP flags", invalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ct := ConnTrack{clock: faketime.NewManualClock()}
			ct.init()
			cn := ctSend(t, &ct, ctHandshake[0])
			if tc.intervening != nil {
				if got := ct.getConnAndUpdate(tc.intervening, true /* skipChecksumValidation */); got != &cn.reply {
					t.Fatal("intervening packet did not match the SYN's reply tuple")
				}
				if got := ctSend(t, &ct, ctHandshake[0]); got != cn {
					t.Fatal("retransmitted SYN did not use the original binding")
				}
			}
			refusal := ctSegment{flags: header.TCPFlagRst | header.TCPFlagAck, ack: 1001}
			if got := ctSend(t, &ct, refusal); got != cn {
				t.Fatal("refusal did not use the SYN's NAT binding")
			}
			if ct.connForTID(cn.original.tupleID) != nil || ct.connForTID(cn.reply.tupleID) != nil {
				t.Error("the refused connection is still visible to new packets")
			}
		})
	}
}

// TestConnTrackSYNReopensClosedTCP checks that a SYN on the tuple of a closed
// TCP connection starts a new connection, as Linux does for a connection in
// TIME_WAIT or CLOSE. A reset connection only reopens when the SYN arrives in
// the original direction and either a FIN was seen or the last segment was a
// RST in the SYN's direction.
func TestConnTrackSYNReopensClosedTCP(t *testing.T) {
	syn := ctSegment{fromClient: true, flags: header.TCPFlagSyn, seq: 9000}
	reset := ctSegment{fromClient: true, flags: header.TCPFlagRst | header.TCPFlagAck, seq: 1001, ack: 5001}
	resetHistory := append(append([]ctSegment{}, ctHandshake...), reset)
	resetReply := ctSegment{flags: header.TCPFlagRst | header.TCPFlagAck, seq: 5001, ack: 1001}
	resetReplyHistory := append(append([]ctSegment{}, ctHandshake...), resetReply)
	refusedAfterSYNACK := append(append([]ctSegment{}, ctHandshake[:2]...), resetReply)
	refusedAfterInvalidACKs := append(append([]ctSegment{}, ctHandshake[:2]...),
		ctSegment{fromClient: true, flags: header.TCPFlagAck, seq: 1001, ack: 5000},
		ctSegment{fromClient: true, flags: header.TCPFlagAck, seq: 1001, ack: 5002},
		ctSegment{fromClient: true, flags: header.TCPFlagAck, seq: 60000, ack: 5001},
		resetReply)
	simultaneousSYNs := []ctSegment{ctHandshake[0], {flags: header.TCPFlagSyn, seq: 5000}}
	originalSYNACK := ctSegment{fromClient: true, flags: header.TCPFlagSyn | header.TCPFlagAck, seq: 1000, ack: 5001}
	simultaneousSYNACKs := append(append([]ctSegment{}, simultaneousSYNs...), originalSYNACK, ctHandshake[1])
	refusedDuringSimultaneousOpen := append(append([]ctSegment{}, simultaneousSYNACKs...), resetReply)
	replyACK := ctSegment{flags: header.TCPFlagAck, seq: 5001, ack: 1001}
	resetAfterSimultaneousOpen := append(append([]ctSegment{}, simultaneousSYNACKs...), replyACK, resetReply)
	resetReplyAckHistory := append(append([]ctSegment{}, resetReplyHistory...),
		ctSegment{fromClient: true, flags: header.TCPFlagAck, seq: 1001, ack: 5001})
	// refusedHistory has the closed port answer the initial SYN with a RST+ACK.
	refusedHistory := []ctSegment{{fromClient: true, flags: header.TCPFlagSyn, seq: 9000}, {flags: header.TCPFlagRst | header.TCPFlagAck, seq: 0, ack: 9001}}
	// staleReplyAck is a reply ACK with an in-window seq but a stale ack
	// below the lower bound, so it must not replace the recorded reset.
	staleAck := int32(1001 - 66001)
	staleReplyAck := ctSegment{flags: header.TCPFlagAck, seq: 5001, ack: uint32(staleAck)}
	// resetClientStaleAckHistory appends the stale ACK, which is below the
	// lower bound, to a client reset; it must not replace the recorded reset.
	resetClientStaleAckHistory := append(append([]ctSegment{}, resetHistory...), staleReplyAck)
	finResetReplyHistory := append(append([]ctSegment{}, ctHandshake...),
		ctSegment{flags: header.TCPFlagFin | header.TCPFlagAck, seq: 5001, ack: 1001},
		ctSegment{fromClient: true, flags: header.TCPFlagAck, seq: 1001, ack: 5002},
		ctSegment{flags: header.TCPFlagRst | header.TCPFlagAck, seq: 5002, ack: 1001})
	unacknowledgedFinResetHistory := append(append([]ctSegment{}, ctHandshake...),
		ctSegment{flags: header.TCPFlagFin | header.TCPFlagAck, seq: 5001, ack: 1001},
		ctSegment{flags: header.TCPFlagRst | header.TCPFlagAck, seq: 5002, ack: 1001})
	clientData := ctSegment{fromClient: true, flags: header.TCPFlagAck, seq: 1001, ack: 5001, data: []byte("request")}
	pureACKHistory := append(append([]ctSegment{}, ctHandshake...), clientData,
		ctSegment{flags: header.TCPFlagAck, seq: 5001, ack: 1001, data: []byte("reply")},
		ctSegment{fromClient: true, flags: header.TCPFlagAck, seq: 1008, ack: 5006})
	clientAbort := ctSegment{fromClient: true, flags: header.TCPFlagRst | header.TCPFlagAck, seq: 1008, ack: 5006}
	resetAfterPureACK := append(pureACKHistory, clientAbort)
	resetAfterOldRST := append(append([]ctSegment{}, pureACKHistory...),
		ctSegment{fromClient: true, flags: header.TCPFlagRst, seq: 1000}, clientAbort)
	resetAfterCrossedFIN := append(append([]ctSegment{}, ctHandshake...),
		ctSegment{flags: header.TCPFlagFin | header.TCPFlagAck, seq: 5001, ack: 1001, data: []byte("reply")},
		clientData,
		ctSegment{flags: header.TCPFlagRst | header.TCPFlagAck, seq: 5007, ack: 1008})
	closedHistory := append(append([]ctSegment{}, ctHandshake...), ctClose...)
	tests := []struct {
		name     string
		segments []ctSegment
		// state is the state of the TCB of the connection after segments.
		state   tcpconntrack.Result
		next    ctSegment
		wantNew bool
	}{
		{"after the graceful close", closedHistory, tcpconntrack.ResultClosedByOriginator, syn, true},
		{"in the reply direction after the graceful close", closedHistory, tcpconntrack.ResultClosedByOriginator, ctSegment{flags: header.TCPFlagSyn, seq: 9000}, true},
		{"after a reset from the client", resetHistory, tcpconntrack.ResultReset, syn, true},
		{"after a reset from the responder", resetReplyHistory, tcpconntrack.ResultReset, syn, false},
		{"after a reset from the responder and a late ACK", resetReplyAckHistory, tcpconntrack.ResultReset, syn, false},
		{"after a reset from the client and a stale ACK", resetClientStaleAckHistory, tcpconntrack.ResultReset, syn, true},
		{"after a FIN and a reset from the responder", finResetReplyHistory, tcpconntrack.ResultReset, syn, true},
		{"after an unacknowledged FIN and a reset from the responder", unacknowledgedFinResetHistory, tcpconntrack.ResultReset, syn, true},
		{"after a client reset following a pure ACK with data in flight", resetAfterPureACK, tcpconntrack.ResultReset, syn, true},
		{"after a client reset following a pure ACK and a stale RST", resetAfterOldRST, tcpconntrack.ResultReset, syn, true},
		{"after a responder reset when its FIN crossed client data", resetAfterCrossedFIN, tcpconntrack.ResultReset, syn, true},
		{"during the handshake", ctHandshake[:1], tcpconntrack.ResultConnecting, syn, false},
		{"after a refused handshake", refusedHistory, tcpconntrack.ResultReset, syn, true},
		{"in the reply direction after a refused handshake", refusedHistory, tcpconntrack.ResultReset, ctSegment{flags: header.TCPFlagSyn, seq: 7000}, true},
		{"after a refusal following SYN-ACK but before the final ACK", refusedAfterSYNACK, tcpconntrack.ResultReset, syn, false},
		{"after a refusal following invalid handshake ACKs", refusedAfterInvalidACKs, tcpconntrack.ResultReset, syn, false},
		{"after refusal during simultaneous open", refusedDuringSimultaneousOpen, tcpconntrack.ResultReset, syn, false},
		{"after a responder reset following completed simultaneous open", resetAfterSimultaneousOpen, tcpconntrack.ResultReset, syn, false},
		{"on an established connection", ctHandshake, tcpconntrack.ResultAlive, syn, false},
		{"after the close of one side", append(append([]ctSegment{}, ctHandshake...), ctClose[0]), tcpconntrack.ResultAlive, syn, false},
		{"by a SYN-ACK on a closed connection", closedHistory, tcpconntrack.ResultClosedByOriginator,
			ctSegment{flags: header.TCPFlagSyn | header.TCPFlagAck, seq: 9000, ack: 9001}, false},
		{"by an ACK on a closed connection", closedHistory, tcpconntrack.ResultClosedByOriginator,
			ctSegment{fromClient: true, flags: header.TCPFlagAck, seq: 1002, ack: 5002}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clock := faketime.NewManualClock()
			ct := ConnTrack{clock: clock}
			ct.init()
			first := ctRun(t, &ct, tc.segments)
			first.stateMu.RLock()
			gotState := first.tcb.State()
			first.stateMu.RUnlock()
			if gotState != tc.state {
				t.Fatalf("connection is in state %v after the setup, want %v", gotState, tc.state)
			}
			second := ctSend(t, &ct, tc.next)
			if gotNew := second != first; gotNew != tc.wantNew {
				t.Errorf("segment with flags %#x started a new connection = %t, want %t", tc.next.flags, gotNew, tc.wantNew)
			}
			if tc.wantNew {
				if !first.timedOut(clock.NowMonotonic()) {
					t.Error("the old connection still answers lookups")
				}
				if got := first.expiresIn(); got != 0 {
					t.Errorf("the old connection expires in %v, want 0", got)
				}
				if tup := ct.connForTID(second.reply.tupleID); tup != &second.reply {
					t.Errorf("lookup of the reply tuple returned %p, want the reply tuple of the new connection", tup)
				}
			}
			// The reuse path unlinks the retired connection's tuples when the
			// new one is inserted, so only two tuples remain whether or not
			// the SYN reopened.
			ct.checkNumTuples(t, 2)
			ct.reapEverything()
			if tc.wantNew {
				ct.checkNumTuples(t, 2)
			}
		})
	}
}

// TestConnTrackReconnectAfterResponderReset checks that a connection reset by the
// responder keeps its tuple for a reconnection, and that the new handshake of
// the tuple reaches the established state in the same connection.
func TestConnTrackReconnectAfterResponderReset(t *testing.T) {
	clock := faketime.NewManualClock()
	ct := ConnTrack{clock: clock}
	ct.init()
	resetFromResponder := ctSegment{flags: header.TCPFlagRst | header.TCPFlagAck, seq: 5001, ack: 1001}
	first := ctRun(t, &ct, append(append([]ctSegment{}, ctHandshake...), resetFromResponder))
	reconnect := []ctSegment{
		{fromClient: true, flags: header.TCPFlagSyn, seq: 9000},
		{flags: header.TCPFlagSyn | header.TCPFlagAck, seq: 7000, ack: 9001},
		{fromClient: true, flags: header.TCPFlagAck, seq: 9001, ack: 7001},
	}
	for _, s := range reconnect {
		if cn := ctSend(t, &ct, s); cn != first {
			t.Fatalf("segment with flags %#x started a new connection, want the retained one", s.flags)
		}
	}
	first.stateMu.RLock()
	gotState := first.tcb.State()
	first.stateMu.RUnlock()
	if gotState != tcpconntrack.ResultAlive {
		t.Fatalf("connection is in state %v after the reconnection, want %v", gotState, tcpconntrack.ResultAlive)
	}
	ct.checkNumTuples(t, 2)
}

// TestConnTrackReconnectWithSYNPayloadAfterResponderReset checks that a
// connection reset by the responder keeps its tuple for a reconnection whose
// SYN carries a 10-byte payload, and that the new handshake reaches the
// established state in the same connection. The SYN-ACK must acknowledge the
// SYN including its payload to restart the handshake, exercising
// payload-length dispatch through the packet path.
func TestConnTrackReconnectWithSYNPayloadAfterResponderReset(t *testing.T) {
	clock := faketime.NewManualClock()
	ct := ConnTrack{clock: clock}
	ct.init()
	resetFromResponder := ctSegment{flags: header.TCPFlagRst | header.TCPFlagAck, seq: 5001, ack: 1001}
	first := ctRun(t, &ct, append(append([]ctSegment{}, ctHandshake...), resetFromResponder))
	reconnect := []ctSegment{
		{fromClient: true, flags: header.TCPFlagSyn, seq: 9000, data: []byte("0123456789")},
		{flags: header.TCPFlagSyn | header.TCPFlagAck, seq: 7000, ack: 9011},
		{fromClient: true, flags: header.TCPFlagAck, seq: 9011, ack: 7001},
	}
	for _, s := range reconnect {
		if cn := ctSend(t, &ct, s); cn != first {
			t.Fatalf("segment with flags %#x started a new connection, want the retained one", s.flags)
		}
	}
	first.stateMu.RLock()
	gotState := first.tcb.State()
	first.stateMu.RUnlock()
	if gotState != tcpconntrack.ResultAlive {
		t.Fatalf("connection is in state %v after the reconnection, want %v", gotState, tcpconntrack.ResultAlive)
	}
	ct.checkNumTuples(t, 2)
}
