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

package tcp

import (
	"bytes"
	"context"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestSendBufferStateSnapshot(t *testing.T) {
	var ep Endpoint
	var snapshot TCPSndBufState
	// Neither the initial nor updated endpoint state contains this value.
	snapshot.AutoTuneSndBufDisabled.Store(2)

	// The socket option callback does not take sndQueueMu. Join only after
	// both accesses so that the wait group cannot serialize them.
	var wg sync.WaitGroup
	wg.Go(func() {
		_ = ep.OnSetSendBufferSize(4096)
	})
	wg.Go(func() {
		ep.sndQueueInfo.sndQueueMu.Lock()
		ep.sndQueueInfo.CloneState(&snapshot)
		ep.sndQueueInfo.sndQueueMu.Unlock()
	})
	wg.Wait()

	ep.sndQueueInfo.sndQueueMu.Lock()
	sourceDisabled := ep.sndQueueInfo.AutoTuneSndBufDisabled.Load()
	ep.sndQueueInfo.sndQueueMu.Unlock()
	if sourceDisabled != 1 {
		t.Errorf("source AutoTuneSndBufDisabled = %d, want 1", sourceDisabled)
	}
	if got := snapshot.AutoTuneSndBufDisabled.Load(); got > 1 {
		t.Errorf("snapshot AutoTuneSndBufDisabled = %d, want 0 or 1", got)
	}
}

func queueListenerRSTs(t *testing.T, st *stack.Stack, p *processor, packets int, consumed func()) *Endpoint {
	t.Helper()
	ep := &Endpoint{stack: st}
	ep.segmentQueue.ep = ep
	ep.state.Store(uint32(StateListen))
	for range packets {
		s := newSegment()
		s.flags = header.TCPFlagRst
		s.pkt = stack.NewPacketBuffer(stack.PacketBufferOptions{OnRelease: consumed})
		queued := ep.enqueueSegment(s)
		s.DecRef()
		if !queued {
			t.Fatal("listener rejected an empty RST segment")
		}
	}
	p.epQ.enqueue(ep)
	return ep
}

func TestProcessorYieldsAfterReadyEndpoints(t *testing.T) {
	st := stack.New(stack.Options{})
	defer st.Destroy()
	var p processor
	var blockedPackets, readyPackets int
	blocked := queueListenerRSTs(t, st, &p, 1, func() { blockedPackets++ })
	queueListenerRSTs(t, st, &p, maxSegmentsPerWake+1, func() { readyPackets++ })

	func() {
		blocked.StopWork()
		defer blocked.ResumeWork()
		if !p.drainQueue() {
			t.Error("processor drained the queue while the first listener was locked")
		}
		if blockedPackets != 0 || readyPackets != maxSegmentsPerWake {
			t.Errorf("before yielding: processed %d blocked and %d ready packets, want 0 and %d", blockedPackets, readyPackets, maxSegmentsPerWake)
		}
	}()

	if p.drainQueue() || blockedPackets != 1 || readyPackets != maxSegmentsPerWake+1 {
		t.Errorf("after unlocking: processed %d blocked and %d ready packets, want 1 and %d with the queue drained", blockedPackets, readyPackets, maxSegmentsPerWake+1)
	}
}

func TestProcessorRetriesUnlockedEndpoint(t *testing.T) {
	st := stack.New(stack.Options{})
	defer st.Destroy()
	var p processor
	var processed int
	blocked := queueListenerRSTs(t, st, &p, 1, func() { processed++ })
	peerReady := make(chan struct{})
	resume := make(chan struct{})
	queueListenerRSTs(t, st, &p, 1, func() {
		close(peerReady)
		<-resume
	})

	done := make(chan bool, 1)
	func() {
		blocked.StopWork()
		defer blocked.ResumeWork()
		go func() { done <- p.drainQueue() }()
		select {
		case <-peerReady:
		case <-done:
			t.Fatal("processor returned before serving the ready peer")
		}
	}()
	close(resume)
	if yielded := <-done; yielded || processed != 1 {
		t.Errorf("after listener unlocked: yielded=%t, processed=%d, want false, 1", yielded, processed)
	}
}

func TestCoalesceChunkSizing(t *testing.T) {
	ep := &Endpoint{
		amss:        65476,
		waiterQueue: &waiter.Queue{},
	}
	newSeg := func(payload []byte) *segment {
		s := newSegment()
		s.pkt = stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(payload),
		})
		s.dataMemSize = SegOverheadSize + len(payload)
		return s
	}
	deliver := func(payload []byte) {
		s := newSeg(payload)
		defer s.DecRef()
		ep.mu.Lock()
		defer ep.mu.Unlock()
		ep.readyToRead(s)
	}
	tailViewCap := func() int {
		ep.mu.Lock()
		defer ep.mu.Unlock()
		ep.rcvQueueMu.Lock()
		defer ep.rcvQueueMu.Unlock()
		vl, _ := ep.rcvQueue.Back().pkt.AsViewList()
		return vl.Back().Capacity()
	}
	defer func() {
		ep.mu.Lock()
		defer ep.mu.Unlock()
		ep.rcvQueueMu.Lock()
		defer ep.rcvQueueMu.Unlock()
		for !ep.rcvQueue.Empty() {
			s := ep.rcvQueue.Front()
			ep.rcvQueue.Remove(s)
			s.DecRef()
		}
	}()

	// Seed a front segment (never coalesced into) and a full 1 KiB record tail.
	deliver([]byte("front"))
	record := make([]byte, 1024)
	deliver(record)

	// A small trailing delimiter after a full 1 KiB record should allocate a
	// small chunk rather than rounding up to SegOverheadSize (~1 KiB).
	deliver([]byte("\r\n"))

	if got := tailViewCap(); got >= SegOverheadSize {
		t.Errorf("first small spill allocated %d-byte chunk, want < %d", got, SegOverheadSize)
	}
	ep.rcvQueueMu.Lock()
	nextCap := ep.rcvCoalesceChunkCap
	ep.rcvQueueMu.Unlock()
	if nextCap == 0 || nextCap >= SegOverheadSize {
		t.Errorf("rcvCoalesceChunkCap after first spill = %d, want in (0, %d)", nextCap, SegOverheadSize)
	}

	// Another 1 KiB record starts a new tail and resets the chunk cap.
	deliver(record)
	ep.rcvQueueMu.Lock()
	resetCap := ep.rcvCoalesceChunkCap
	ep.rcvQueueMu.Unlock()
	if resetCap != 0 {
		t.Errorf("rcvCoalesceChunkCap after new tail = %d, want 0", resetCap)
	}

	// A sustained run of small segments grows the chunk cap and allocated chunk
	// size up to at least SegOverheadSize.
	small := make([]byte, 32)
	for range 64 {
		deliver(small)
	}
	if got := tailViewCap(); got < SegOverheadSize {
		t.Errorf("tail chunk capacity after run of small segments = %d, want >= %d", got, SegOverheadSize)
	}
	ep.rcvQueueMu.Lock()
	grownCap := ep.rcvCoalesceChunkCap
	ep.rcvQueueMu.Unlock()
	if grownCap != SegOverheadSize {
		t.Errorf("rcvCoalesceChunkCap after run of small segments = %d, want %d", grownCap, SegOverheadSize)
	}
}

func TestPostXmitEnablesResendTimerWithUnackedData(t *testing.T) {
	clock := faketime.NewManualClock()
	st := stack.New(stack.Options{Clock: clock})
	defer st.Destroy()

	ep := &Endpoint{stack: st}
	var snd sender
	snd.ep = ep
	snd.SndUna = seqnum.Value(1000)
	snd.SndNxt = seqnum.Value(1001)
	// Loss recovery can leave Outstanding at zero while segments remain
	// unacknowledged. The resend timer must still be armed so the lost tail
	// is retransmitted on RTO (RFC 6298, section 5.1).
	snd.Outstanding = 0
	snd.RTO = time.Second
	snd.resendTimer.init(clock, func() {})
	defer snd.resendTimer.cleanup()
	snd.probeTimer.init(clock, func() {})
	defer snd.probeTimer.cleanup()

	ep.mu.Lock()
	defer ep.mu.Unlock()
	snd.postXmit(false /* dataSent */, false /* shouldScheduleProbe */)
	if !snd.resendTimer.enabled() {
		t.Fatal("resendTimer is not enabled while unacknowledged data is pending")
	}
	if got := snd.resendTimer.target.Sub(clock.NowMonotonic()); got != snd.RTO {
		t.Fatalf("resendTimer target = %v from now, want %v", got, snd.RTO)
	}
}

// wireSegment is a single TCP segment observed on or injected into the link
// endpoint.
type wireSegment struct {
	srcPort uint16
	dstPort uint16
	seq     uint32
	ack     uint32
	flags   header.TCPFlags
	payload []byte
}

// readWireSegment reads one outbound IPv4/TCP packet from the link endpoint.
func readWireSegment(t *testing.T, link *channel.Endpoint, ctx context.Context) wireSegment {
	t.Helper()
	pkt := link.ReadContext(ctx)
	if pkt == nil {
		t.Fatalf("no packet on link endpoint: %v", ctx.Err())
	}
	defer pkt.DecRef()
	view := pkt.ToView()
	defer view.Release()
	ip := header.IPv4(view.AsSlice())
	tcp := header.TCP(ip.Payload())
	return wireSegment{
		srcPort: tcp.SourcePort(),
		dstPort: tcp.DestinationPort(),
		seq:     tcp.SequenceNumber(),
		ack:     tcp.AckNumber(),
		flags:   tcp.Flags(),
		payload: append([]byte(nil), tcp.Payload()...),
	}
}

// injectTCPSegment injects an inbound IPv4/TCP segment with no payload.
func injectTCPSegment(t *testing.T, link *channel.Endpoint, src, dst netip.Addr, srcPort, dstPort uint16, seq, ack uint32, flags header.TCPFlags, window uint16) {
	t.Helper()
	b := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(b)),
		TTL:         64,
		Protocol:    uint8(ProtocolNumber),
		SrcAddr:     src,
		DstAddr:     dst,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	tcp := header.TCP(b[header.IPv4MinimumSize:])
	tcp.Encode(&header.TCPFields{
		SrcPort:    srcPort,
		DstPort:    dstPort,
		SeqNum:     seq,
		AckNum:     ack,
		DataOffset: header.TCPMinimumSize,
		Flags:      flags,
		WindowSize: window,
	})
	pseudo := header.PseudoHeaderChecksum(ProtocolNumber, src, dst, header.TCPMinimumSize)
	tcp.SetChecksum(^tcp.CalculateChecksum(pseudo))
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	defer pkt.DecRef()
	link.InjectInbound(ipv4.ProtocolNumber, pkt)
}

// TestPostXmitArmsResendTimerDeliversTailOnWire drives a real connection over
// a channel link endpoint with a manual clock, forces the postXmit
// precondition (zero Outstanding with an unacknowledged tail), and proves
// that the resend timer then fires a wire retransmission which delivers the
// remaining stream. Without the postXmit fix the resend timer is never armed
// and no retransmission appears on the wire.
func TestPostXmitArmsResendTimerDeliversTailOnWire(t *testing.T) {
	const (
		nicID      tcpip.NICID = 1
		remotePort uint16      = 40000
		payloadLen             = 100
		mtu        uint32      = header.IPv4MinimumSize + header.TCPMinimumSize + payloadLen
		peerISS                = 7000
	)
	local := netip.AddrFrom4([4]byte{192, 0, 2, 1})
	remote := netip.AddrFrom4([4]byte{192, 0, 2, 2})

	clock := faketime.NewManualClock()
	link := channel.New(16, mtu, "")
	s := stack.New(stack.Options{
		Clock:              clock,
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	t.Cleanup(func() {
		s.Destroy()
		link.Close()
	})
	if err := s.CreateNIC(nicID, link); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(local, 24),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})

	var wq waiter.Queue
	raw, err := s.NewEndpoint(ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	ep := raw.(*Endpoint)
	t.Cleanup(ep.Close)

	if err := ep.Connect(tcpip.FullAddress{Addr: remote, Port: remotePort}); err != nil {
		if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
			t.Fatalf("Connect: %v", err)
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	syn := readWireSegment(t, link, ctx)
	if syn.flags != header.TCPFlagSyn || syn.dstPort != remotePort {
		t.Fatalf("SYN packet flags=%v dstPort=%d, want SYN to port %d", syn.flags, syn.dstPort, remotePort)
	}
	irs := syn.seq
	localPort := syn.srcPort

	// Complete the handshake without TCP options (no SACK, timestamps, or
	// window scaling). The small MTU makes each 100-byte write one segment.
	injectTCPSegment(t, link, remote, local, remotePort, localPort, peerISS, irs+1,
		header.TCPFlagSyn|header.TCPFlagAck, 65535)
	ackOfHandshake := readWireSegment(t, link, ctx)
	if ackOfHandshake.flags&header.TCPFlagAck == 0 || ackOfHandshake.ack != peerISS+1 {
		t.Fatalf("handshake ACK flags=%v ack=%d, want ACK of %d", ackOfHandshake.flags, ackOfHandshake.ack, peerISS+1)
	}
	deadline := time.Now().Add(5 * time.Second)
	for ep.State() != uint32(StateEstablished) {
		if time.Now().After(deadline) {
			t.Fatalf("endpoint state = %d, want %d (established)", ep.State(), uint32(StateEstablished))
		}
		time.Sleep(time.Millisecond)
	}

	// Write two segments. Both leave the host unacknowledged; the peer then
	// cumulatively acknowledges the first so only the tail remains in flight.
	ep.mu.Lock()
	segLen := int(ep.snd.MaxPayloadSize)
	ep.mu.Unlock()
	data := make([]byte, 2*segLen)
	for i := range data {
		data[i] = byte(i)
	}
	if n, err := ep.Write(bytes.NewReader(data), tcpip.WriteOptions{}); err != nil || n != int64(len(data)) {
		t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(data))
	}
	first := readWireSegment(t, link, ctx)
	second := readWireSegment(t, link, ctx)
	if first.seq != irs+1 || len(first.payload) != segLen || !bytes.Equal(first.payload, data[:segLen]) {
		t.Fatalf("first segment seq=%d segLen=%d, want seq=%d segLen=%d", first.seq, len(first.payload), irs+1, segLen)
	}
	if second.seq != irs+1+uint32(segLen) || len(second.payload) != segLen || !bytes.Equal(second.payload, data[segLen:]) {
		t.Fatalf("second segment seq=%d segLen=%d, want seq=%d segLen=%d", second.seq, len(second.payload), irs+1+uint32(segLen), segLen)
	}

	injectTCPSegment(t, link, remote, local, remotePort, localPort, peerISS+1, irs+1+uint32(segLen),
		header.TCPFlagAck, 65535)
	deadline = time.Now().Add(5 * time.Second)
	for {
		ep.mu.Lock()
		outstanding := ep.snd.Outstanding
		ep.mu.Unlock()
		if outstanding == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sender Outstanding = %d, want 1 (only the tail in flight)", outstanding)
		}
		time.Sleep(time.Millisecond)
	}

	// Seed the loss-recovery estimate: Outstanding drops to zero while the
	// tail segment is still unacknowledged, and no timer is armed.
	ep.mu.Lock()
	ep.snd.Outstanding = 0
	ep.snd.resendTimer.disable()
	ep.snd.probeTimer.disable()
	ep.snd.postXmit(false /* dataSent */, false /* shouldScheduleProbe */)
	if !ep.snd.resendTimer.enabled() {
		ep.mu.Unlock()
		t.Fatal("postXmit did not arm the resend timer with unacknowledged tail data and zero Outstanding")
	}
	rto := ep.snd.RTO
	ep.mu.Unlock()

	// The resend timer must fire and retransmit the tail on the wire.
	clock.Advance(rto)
	rtx := readWireSegment(t, link, ctx)
	if rtx.seq != irs+1+uint32(segLen) || !bytes.Equal(rtx.payload, data[segLen:]) {
		t.Fatalf("retransmitted segment seq=%d payload=%v, want seq=%d payload of second segment", rtx.seq, rtx.payload, irs+1+uint32(segLen))
	}

	// Acknowledging the retransmission drains the stream.
	injectTCPSegment(t, link, remote, local, remotePort, localPort, peerISS+1, irs+1+2*uint32(segLen),
		header.TCPFlagAck, 65535)
	deadline = time.Now().Add(5 * time.Second)
	for {
		ep.mu.Lock()
		drained := ep.snd.SndUna == ep.snd.SndNxt
		ep.mu.Unlock()
		if drained {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("sender did not drain after the tail was acknowledged")
		}
		time.Sleep(time.Millisecond)
	}

	// The connection stays healthy: new data is transmitted immediately.
	more := []byte{1, 2, 3, 4}
	if n, err := ep.Write(bytes.NewReader(more), tcpip.WriteOptions{}); err != nil || n != int64(len(more)) {
		t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(more))
	}
	next := readWireSegment(t, link, ctx)
	if next.seq != irs+1+2*uint32(segLen) || !bytes.Equal(next.payload, more) {
		t.Fatalf("post-recovery segment seq=%d payload=%v, want seq=%d payload=%v", next.seq, next.payload, irs+1+2*uint32(segLen), more)
	}
}
