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
	"context"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestListenerShrinkingBacklogUsesCookies(t *testing.T) {
	// Bound waits with real time, but do not advance the stack's clock. This
	// keeps SYN-ACK retransmissions and handshake expiry out of this test.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	link := channel.New(16, 1500, "")
	s := stack.New(stack.Options{
		Clock:              faketime.NewManualClock(),
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	t.Cleanup(func() {
		s.Destroy()
		link.Close()
	})

	// Exercise backlog-based cookie selection, not unconditional cookies.
	alwaysUseSynCookies := tcpip.TCPAlwaysUseSynCookies(false)
	if err := s.SetTransportProtocolOption(ProtocolNumber, &alwaysUseSynCookies); err != nil {
		t.Fatalf("SetTransportProtocolOption(TCPAlwaysUseSynCookies=false): %v", err)
	}

	const (
		nicID       tcpip.NICID = 1
		listenPort  uint16      = 8080
		cookiePort  uint16      = 40002
		cookieSeq   uint32      = 200
		initialSize             = 4
		reducedSize             = 2
	)
	local := netip.AddrFrom4([4]byte{192, 0, 2, 1})
	remote := netip.AddrFrom4([4]byte{192, 0, 2, 2})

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
	endpoint, err := s.NewEndpoint(ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	listener := endpoint.(*Endpoint)
	t.Cleanup(listener.Close)

	if err := listener.Bind(tcpip.FullAddress{Port: listenPort}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	// Endpoint.Listen takes the accept queue capacity directly. The SYN
	// backlog is one less; the syscall layer's backlog adjustment is not used.
	if err := listener.Listen(initialSize); err != nil {
		t.Fatalf("Listen(%d): %v", initialSize, err)
	}

	entry, ready := waiter.NewChannelEntry(waiter.ReadableEvents)
	wq.EventRegister(&entry)
	defer wq.EventUnregister(&entry)

	send := func(port uint16, flags header.TCPFlags, seq, ack uint32) {
		t.Helper()
		b := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
		ip := header.IPv4(b)
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(b)),
			TTL:         64,
			Protocol:    uint8(ProtocolNumber),
			SrcAddr:     remote,
			DstAddr:     local,
		})
		ip.SetChecksum(^ip.CalculateChecksum())

		tcp := header.TCP(b[header.IPv4MinimumSize:])
		tcp.Encode(&header.TCPFields{
			SrcPort:    port,
			DstPort:    listenPort,
			SeqNum:     seq,
			AckNum:     ack,
			DataOffset: header.TCPMinimumSize,
			Flags:      flags,
			WindowSize: 65535,
		})
		pseudo := header.PseudoHeaderChecksum(ProtocolNumber, remote, local, header.TCPMinimumSize)
		tcp.SetChecksum(^tcp.CalculateChecksum(pseudo))

		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(b),
		})
		defer pkt.DecRef()
		link.InjectInbound(ipv4.ProtocolNumber, pkt)
	}

	readSYNACK := func(port uint16, ack uint32) uint32 {
		t.Helper()
		pkt := link.ReadContext(ctx)
		if pkt == nil {
			t.Fatalf("no SYN-ACK for port %d: %v", port, ctx.Err())
		}
		defer pkt.DecRef()

		b := pkt.TransportHeader().Slice()
		if len(b) < header.TCPMinimumSize {
			t.Fatalf("TCP header length = %d, want at least %d", len(b), header.TCPMinimumSize)
		}
		h := header.TCP(b)
		if h.SourcePort() != listenPort ||
			h.DestinationPort() != port ||
			h.Flags() != header.TCPFlagSyn|header.TCPFlagAck ||
			h.AckNumber() != ack {
			t.Fatalf("packet src=%d dst=%d flags=%v ACK=%d, want src=%d dst=%d SYN-ACK ACK=%d",
				h.SourcePort(), h.DestinationPort(), h.Flags(), h.AckNumber(),
				listenPort, port, ack)
		}
		return h.SequenceNumber()
	}

	type listenerState struct {
		capacity        int
		pending         int
		accepted        int
		cookiesSent     uint64
		cookiesReceived uint64
	}
	snapshot := func() listenerState {
		// A SYN-ACK becomes observable before handleListenSegment finishes
		// updating pendingEndpoints or its cookie statistics. After reading
		// that packet, take mu to wait for the handling critical section.
		listener.mu.Lock()
		defer listener.mu.Unlock()
		listener.acceptMu.Lock()
		defer listener.acceptMu.Unlock()
		return listenerState{
			capacity:        listener.acceptQueue.capacity,
			pending:         len(listener.acceptQueue.pendingEndpoints),
			accepted:        listener.acceptQueue.endpoints.Len(),
			cookiesSent:     s.Stats().TCP.ListenOverflowSynCookieSent.Value(),
			cookiesReceived: s.Stats().TCP.ListenOverflowSynCookieRcvd.Value(),
		}
	}
	checkState := func(stage string, want listenerState) {
		t.Helper()
		if got := snapshot(); got != want {
			t.Fatalf("%s: listener state = %+v, want %+v", stage, got, want)
		}
	}

	checkState("initial listener", listenerState{capacity: initialSize})

	// Leave two distinct connections in SYN-RCVD without sending their ACKs.
	for _, port := range []uint16{40000, 40001} {
		send(port, header.TCPFlagSyn, 100, 0)
		_ = readSYNACK(port, 101)
	}
	checkState("before shrinking", listenerState{
		capacity: initialSize,
		pending:  2,
	})

	if err := listener.Listen(reducedSize); err != nil {
		t.Fatalf("Listen(%d): %v", reducedSize, err)
	}
	checkState("after shrinking", listenerState{
		capacity: reducedSize,
		pending:  2,
	})

	// The two existing handshakes exceed the reduced SYN backlog of one.
	// A new SYN must use a cookie instead of allocating a third pending slot.
	send(cookiePort, header.TCPFlagSyn, cookieSeq, 0)
	cookie := readSYNACK(cookiePort, cookieSeq+1)
	checkState("after cookie SYN-ACK", listenerState{
		capacity:    reducedSize,
		pending:     2,
		cookiesSent: 1,
	})

	// A valid cookie ACK must still establish a connection even though the
	// pending SYN queue exceeds its new limit; the accept queue is empty.
	send(cookiePort, header.TCPFlagAck, cookieSeq+1, cookie+1)
	for {
		var peer tcpip.FullAddress
		accepted, _, err := listener.Accept(&peer)
		if err == nil {
			t.Cleanup(accepted.Close)
			if peer.Addr != remote || peer.Port != cookiePort {
				t.Fatalf("accepted peer = %+v, want address %v and port %d", peer, remote, cookiePort)
			}
			if got, want := accepted.State(), uint32(StateEstablished); got != want {
				t.Fatalf("accepted endpoint state = %d, want %d", got, want)
			}
			checkState("after accepting cookie connection", listenerState{
				capacity:        reducedSize,
				pending:         2,
				cookiesSent:     1,
				cookiesReceived: 1,
			})
			return
		}
		if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
			t.Fatalf("Accept: %v", err)
		}
		select {
		case <-ready:
		case <-ctx.Done():
			t.Fatalf("cookie ACK did not establish a connection: %v", ctx.Err())
		}
	}
}

// TestListenerOnSetReceiveBufferSizePublishesAtomically verifies that
// OnSetReceiveBufferSize commits the new buffer size once via its set callback
// while holding e.mu and e.rcvQueueMu alongside UserDisabled, and that
// SocketOptions.SetReceiveBufferSize performs no second outer store.
func TestListenerOnSetReceiveBufferSizePublishesAtomically(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	link := channel.New(16, 1500, "")
	s := stack.New(stack.Options{
		Clock:              faketime.NewManualClock(),
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	t.Cleanup(func() {
		s.Destroy()
		link.Close()
	})

	const (
		nicID          tcpip.NICID = 1
		listenPort     uint16      = 8080
		clientSeq      uint32      = 100
		defaultBufSize             = 64 << 10
		raisedBufSize              = 4 << 20
		reducedBufSize             = 256 << 10
		maxBufSize                 = 32 << 20
	)
	local := netip.AddrFrom4([4]byte{192, 0, 2, 1})
	remote := netip.AddrFrom4([4]byte{192, 0, 2, 2})

	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	if err := s.SetTransportProtocolOption(ProtocolNumber, &moderate); err != nil {
		t.Fatalf("SetTransportProtocolOption(TCPModerateReceiveBufferOption): %v", err)
	}
	bufRange := tcpip.TCPReceiveBufferSizeRangeOption{
		Min:     MinBufferSize,
		Default: defaultBufSize,
		Max:     maxBufSize,
	}
	if err := s.SetTransportProtocolOption(ProtocolNumber, &bufRange); err != nil {
		t.Fatalf("SetTransportProtocolOption(TCPReceiveBufferSizeRangeOption): %v", err)
	}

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
	endpoint, err := s.NewEndpoint(ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	listener := endpoint.(*Endpoint)
	t.Cleanup(listener.Close)

	if err := listener.Bind(tcpip.FullAddress{Port: listenPort}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if err := listener.Listen(4); err != nil {
		t.Fatalf("Listen: %v", err)
	}

	// Verify OnSetReceiveBufferSize invokes set exactly once while holding
	// listener.mu and listener.rcvQueueMu with UserDisabled already set, so a
	// concurrent childReceiveBufferSettings() reader blocks until the new size
	// is committed and never observes a torn (defaultBufSize, locked=true) pair.
	inSet := make(chan struct{})
	proceed := make(chan struct{})
	setterDone := make(chan struct{})
	var (
		setCalls    int
		committedSz int64
		muHeld      bool
	)
	go func() {
		defer close(setterDone)
		listener.OnSetReceiveBufferSize(raisedBufSize, func(sz int64) {
			setCalls++
			committedSz = sz
			if listener.mu.TryLock() {
				listener.mu.Unlock()
			} else {
				muHeld = true
			}
			close(inSet)
			<-proceed
			listener.ops.SetReceiveBufferSize(sz, false /* notify */)
		})
	}()

	<-inSet
	type bufSettings struct {
		size   int64
		locked bool
	}
	readerDone := make(chan bufSettings, 1)
	go func() {
		sz, locked := listener.childReceiveBufferSettings()
		readerDone <- bufSettings{size: sz, locked: locked}
	}()
	// Confirm childReceiveBufferSettings blocks on rcvQueueMu while set is paused.
	select {
	case got := <-readerDone:
		t.Fatalf("childReceiveBufferSettings returned %+v while OnSetReceiveBufferSize held rcvQueueMu", got)
	case <-time.After(10 * time.Millisecond):
	}
	close(proceed)
	<-setterDone
	if got := <-readerDone; got != (bufSettings{size: raisedBufSize, locked: true}) {
		t.Fatalf("childReceiveBufferSettings() = %+v, want {size:%d locked:true}", got, raisedBufSize)
	}
	if setCalls != 1 || committedSz != raisedBufSize || !muHeld {
		t.Fatalf("OnSetReceiveBufferSize commit = {calls:%d sz:%d muHeld:%t}, want {calls:1 sz:%d muHeld:true}",
			setCalls, committedSz, muHeld, raisedBufSize)
	}

	send := func(clientPort uint16, flags header.TCPFlags, seq, ack uint32, opts []byte) {
		t.Helper()
		tcpLen := header.TCPMinimumSize + len(opts)
		b := make([]byte, header.IPv4MinimumSize+tcpLen)
		ip := header.IPv4(b)
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(b)),
			TTL:         64,
			Protocol:    uint8(ProtocolNumber),
			SrcAddr:     remote,
			DstAddr:     local,
		})
		ip.SetChecksum(^ip.CalculateChecksum())

		tcpHdr := header.TCP(b[header.IPv4MinimumSize:])
		tcpHdr.Encode(&header.TCPFields{
			SrcPort:    clientPort,
			DstPort:    listenPort,
			SeqNum:     seq,
			AckNum:     ack,
			DataOffset: uint8(tcpLen),
			Flags:      flags,
			WindowSize: 65535,
		})
		copy(b[header.IPv4MinimumSize+header.TCPMinimumSize:], opts)
		pseudo := header.PseudoHeaderChecksum(ProtocolNumber, remote, local, uint16(tcpLen))
		tcpHdr.SetChecksum(^tcpHdr.CalculateChecksum(pseudo))

		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(b),
		})
		defer pkt.DecRef()
		link.InjectInbound(ipv4.ProtocolNumber, pkt)
	}

	entry, ready := waiter.NewChannelEntry(waiter.ReadableEvents)
	wq.EventRegister(&entry)
	defer wq.EventUnregister(&entry)

	connectAndCheck := func(clientPort uint16, wantBufSize int64) {
		t.Helper()
		var synOpts [4]byte
		synOpts[0] = header.TCPOptionNOP
		header.EncodeWSOption(4, synOpts[1:])
		send(clientPort, header.TCPFlagSyn, clientSeq, 0, synOpts[:])

		pkt := link.ReadContext(ctx)
		if pkt == nil {
			t.Fatalf("port %d: no SYN-ACK received: %v", clientPort, ctx.Err())
		}
		defer pkt.DecRef()

		h := header.TCP(pkt.TransportHeader().Slice())
		if got, want := h.Flags(), header.TCPFlagSyn|header.TCPFlagAck; got != want {
			t.Fatalf("port %d: SYN-ACK flags = %v, want %v", clientPort, got, want)
		}
		rcvdOpts := header.ParseSynOptions(h.Options(), true /* isAck */)
		if wantWS := FindWndScale(seqnum.Size(wantBufSize)); rcvdOpts.WS != wantWS {
			t.Fatalf("port %d: SYN-ACK window scale = %d, want %d (buffer size %d)", clientPort, rcvdOpts.WS, wantWS, wantBufSize)
		}

		send(clientPort, header.TCPFlagAck, clientSeq+1, h.SequenceNumber()+1, nil)
		var accepted tcpip.Endpoint
		for {
			accepted, _, err = listener.Accept(nil)
			if err == nil {
				break
			}
			if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
				t.Fatalf("port %d: Accept: %v", clientPort, err)
			}
			select {
			case <-ready:
			case <-ctx.Done():
				t.Fatalf("port %d: timed out waiting for Accept: %v", clientPort, ctx.Err())
			}
		}
		t.Cleanup(accepted.Close)

		if got := accepted.SocketOptions().GetReceiveBufferSize(); got != wantBufSize {
			t.Fatalf("port %d: accepted receive buffer size = %d, want %d", clientPort, got, wantBufSize)
		}
		childEP := accepted.(*Endpoint)
		childEP.rcvQueueMu.Lock()
		disabled := childEP.RcvAutoParams.Disabled
		childUserDisabled := childEP.RcvAutoParams.UserDisabled
		childEP.rcvQueueMu.Unlock()
		if !disabled || !childUserDisabled {
			t.Fatalf("port %d: accepted RcvAutoParams = {Disabled: %t, UserDisabled: %t}, want both true", clientPort, disabled, childUserDisabled)
		}
	}

	connectAndCheck(40000, raisedBufSize)
	listener.SocketOptions().SetReceiveBufferSize(reducedBufSize, true /* notify */)
	connectAndCheck(40001, reducedBufSize)
}

// TestQueuedSegmentAfterDeviceChange tests what happens to a segment that is in
// the queue of a listener when the listener moves to another device.
func TestQueuedSegmentAfterDeviceChange(t *testing.T) {
	const (
		nicID      tcpip.NICID = 1
		otherNICID tcpip.NICID = 2
		clientPort uint16      = 40000
		listenPort uint16      = 8080
	)
	local := netip.AddrFrom4([4]byte{192, 0, 2, 1})
	remote := netip.AddrFrom4([4]byte{192, 0, 2, 2})

	for _, test := range []struct {
		name string
		// newListener is true if another listener has the port on the device on
		// which the segment arrived.
		newListener bool
		// segments are the flags of the queued segments.
		segments []header.TCPFlags
		// want are the flags of the only reply.
		want header.TCPFlags
	}{
		{
			name:        "NewListener",
			newListener: true,
			segments:    []header.TCPFlags{header.TCPFlagSyn},
			want:        header.TCPFlagSyn | header.TCPFlagAck,
		},
		{
			name:     "NoListener",
			segments: []header.TCPFlags{header.TCPFlagRst, header.TCPFlagSyn},
			want:     header.TCPFlagRst | header.TCPFlagAck,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			link := channel.New(16, 1500, "")
			s := stack.New(stack.Options{
				Clock:              faketime.NewManualClock(),
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
			})
			t.Cleanup(func() {
				s.Destroy()
				link.Close()
			})
			if err := s.CreateNIC(nicID, link); err != nil {
				t.Fatalf("CreateNIC(%d): %s", nicID, err)
			}
			if err := s.CreateNIC(otherNICID, channel.New(1, 1500, "")); err != nil {
				t.Fatalf("CreateNIC(%d): %s", otherNICID, err)
			}
			protocolAddr := tcpip.ProtocolAddress{
				Protocol:          ipv4.ProtocolNumber,
				AddressWithPrefix: netip.PrefixFrom(local, 24),
			}
			if err := s.AddProtocolAddress(nicID, protocolAddr, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress(%d, %+v): %s", nicID, protocolAddr, err)
			}
			s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})

			listen := func() *Endpoint {
				t.Helper()
				ep, err := s.NewEndpoint(ProtocolNumber, ipv4.ProtocolNumber, &waiter.Queue{})
				if err != nil {
					t.Fatalf("NewEndpoint: %s", err)
				}
				t.Cleanup(ep.Close)
				if err := ep.SocketOptions().SetBindToDevice(int32(nicID)); err != nil {
					t.Fatalf("SetBindToDevice(%d): %s", nicID, err)
				}
				if err := ep.Bind(tcpip.FullAddress{Port: listenPort}); err != nil {
					t.Fatalf("Bind: %s", err)
				}
				if err := ep.Listen(4); err != nil {
					t.Fatalf("Listen: %s", err)
				}
				return ep.(*Endpoint)
			}
			listener := listen()

			// SetBindToDevice takes the lock of the endpoint, and nothing stays
			// in the queue when the lock is free. So take the segments out of the
			// queue, and put them back after the change.
			listener.LockUser()
			for _, flags := range test.segments {
				b := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
				ip := header.IPv4(b)
				ip.Encode(&header.IPv4Fields{
					TotalLength: uint16(len(b)),
					TTL:         64,
					Protocol:    uint8(ProtocolNumber),
					SrcAddr:     remote,
					DstAddr:     local,
				})
				ip.SetChecksum(^ip.CalculateChecksum())
				tcp := header.TCP(ip.Payload())
				tcp.Encode(&header.TCPFields{
					SrcPort:    clientPort,
					DstPort:    listenPort,
					DataOffset: header.TCPMinimumSize,
					Flags:      flags,
					WindowSize: 65535,
				})
				tcp.SetChecksum(^tcp.CalculateChecksum(header.PseudoHeaderChecksum(ProtocolNumber, remote, local, header.TCPMinimumSize)))
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
					Payload: buffer.MakeWithData(b),
				})
				link.InjectInbound(ipv4.ProtocolNumber, pkt)
				pkt.DecRef()
			}
			var queued []*segment
			for s := listener.segmentQueue.dequeue(); s != nil; s = listener.segmentQueue.dequeue() {
				queued = append(queued, s)
			}
			listener.UnlockUser()
			if got, want := len(queued), len(test.segments); got != want {
				t.Fatalf("got %d queued segments, want %d", got, want)
			}

			if err := listener.SocketOptions().SetBindToDevice(int32(otherNICID)); err != nil {
				t.Fatalf("SetBindToDevice(%d): %s", otherNICID, err)
			}
			var newListener *Endpoint
			if test.newListener {
				newListener = listen()
			}
			listener.LockUser()
			for _, s := range queued {
				if !listener.enqueueSegment(s) {
					t.Error("enqueueSegment() = false, want true")
				}
				s.DecRef()
			}
			listener.UnlockUser()

			pkt := link.ReadContext(t.Context())
			if pkt == nil {
				t.Fatal("got no reply")
			}
			defer pkt.DecRef()
			if got := header.TCP(pkt.TransportHeader().Slice()); got.Flags() != test.want || got.AckNumber() != 1 {
				t.Errorf("got reply with flags = %s, ack = %d, want flags = %s, ack = 1", got.Flags(), got.AckNumber(), test.want)
			}
			if test.newListener {
				// The reply is sent before the handshake is recorded, but both
				// happen under the lock.
				newListener.mu.Lock()
				defer newListener.mu.Unlock()
				newListener.acceptMu.Lock()
				defer newListener.acceptMu.Unlock()
				if got := len(newListener.acceptQueue.pendingEndpoints); got != 1 {
					t.Errorf("new listener has %d pending handshakes, want 1", got)
				}
			}
		})
	}
}

// TestListenPortInUse tests that a dual-stack endpoint that cannot listen,
// because another listener has the IPv4 port, stays bound and gets no segments.
func TestListenPortInUse(t *testing.T) {
	const (
		nicID      tcpip.NICID = 1
		clientPort uint16      = 40000
		listenPort uint16      = 8080
	)
	localV4 := netip.AddrFrom4([4]byte{192, 0, 2, 1})
	remoteV4 := netip.AddrFrom4([4]byte{192, 0, 2, 2})
	localV6 := netip.MustParseAddr("2001:db8::1")
	remoteV6 := netip.MustParseAddr("2001:db8::2")

	link := channel.New(16, 1500, "")
	s := stack.New(stack.Options{
		Clock:              faketime.NewManualClock(),
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	t.Cleanup(func() {
		s.Destroy()
		link.Close()
	})
	if err := s.CreateNIC(nicID, link); err != nil {
		t.Fatalf("CreateNIC(%d): %s", nicID, err)
	}
	for _, protocolAddr := range []tcpip.ProtocolAddress{
		{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(localV4, 24)},
		{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(localV6, 64)},
	} {
		if err := s.AddProtocolAddress(nicID, protocolAddr, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress(%d, %+v): %s", nicID, protocolAddr, err)
		}
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	bind := func(netProto tcpip.NetworkProtocolNumber) *Endpoint {
		t.Helper()
		ep, err := s.NewEndpoint(ProtocolNumber, netProto, &waiter.Queue{})
		if err != nil {
			t.Fatalf("NewEndpoint(_, %d, _): %s", netProto, err)
		}
		t.Cleanup(ep.Close)
		ep.SocketOptions().SetReuseAddress(true)
		if err := ep.Bind(tcpip.FullAddress{Port: listenPort}); err != nil {
			t.Fatalf("Bind: %s", err)
		}
		return ep.(*Endpoint)
	}
	dualStack, v4 := bind(ipv6.ProtocolNumber), bind(ipv4.ProtocolNumber)
	if err := v4.Listen(4); err != nil {
		t.Fatalf("Listen: %s", err)
	}

	sendSYN := func(netProto tcpip.NetworkProtocolNumber) {
		src, dst := remoteV4, localV4
		ipSize := header.IPv4MinimumSize
		if netProto == ipv6.ProtocolNumber {
			src, dst = remoteV6, localV6
			ipSize = header.IPv6MinimumSize
		}
		b := make([]byte, ipSize+header.TCPMinimumSize)
		if netProto == ipv6.ProtocolNumber {
			header.IPv6(b).Encode(&header.IPv6Fields{
				PayloadLength:     header.TCPMinimumSize,
				TransportProtocol: ProtocolNumber,
				HopLimit:          64,
				SrcAddr:           src,
				DstAddr:           dst,
			})
		} else {
			ip := header.IPv4(b)
			ip.Encode(&header.IPv4Fields{
				TotalLength: uint16(len(b)),
				TTL:         64,
				Protocol:    uint8(ProtocolNumber),
				SrcAddr:     src,
				DstAddr:     dst,
			})
			ip.SetChecksum(^ip.CalculateChecksum())
		}
		tcp := header.TCP(b[ipSize:])
		tcp.Encode(&header.TCPFields{
			SrcPort:    clientPort,
			DstPort:    listenPort,
			DataOffset: header.TCPMinimumSize,
			Flags:      header.TCPFlagSyn,
			WindowSize: 65535,
		})
		tcp.SetChecksum(^tcp.CalculateChecksum(header.PseudoHeaderChecksum(ProtocolNumber, src, dst, header.TCPMinimumSize)))
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
		defer pkt.DecRef()
		link.InjectInbound(netProto, pkt)
	}

	// While v4 cannot queue a segment, the delivery of a SYN to it keeps its
	// registration locked, so no endpoint can register for the IPv4 port. Another
	// goroutine holds the lock, because this one takes locks that precede it.
	locked, unlock := make(chan struct{}), make(chan struct{})
	go func() {
		v4.segmentQueue.mu.Lock()
		defer v4.segmentQueue.mu.Unlock()
		close(locked)
		<-unlock
	}()
	<-locked
	delivered := make(chan struct{})
	go func() {
		defer close(delivered)
		sendSYN(ipv4.ProtocolNumber)
	}()
	for v4.stats.SegmentsReceived.Value() == 0 {
		runtime.Gosched()
	}
	listenErr := make(chan tcpip.Error, 1)
	go func() {
		listenErr <- dualStack.Listen(4)
	}()
	// If Listen registers for the IPv6 port before it finds the conflict, it
	// waits there, and the endpoint can get a SYN.
	id := stack.TransportEndpointID{
		Local:  netip.AddrPortFrom(localV6, listenPort),
		Remote: netip.AddrPortFrom(remoteV6, clientPort),
	}
	for len(listenErr) == 0 && s.FindTransportEndpoint(ipv6.ProtocolNumber, ProtocolNumber, id, nicID) == nil {
		runtime.Gosched()
	}
	sendSYN(ipv6.ProtocolNumber)
	close(unlock)
	<-delivered
	if err := <-listenErr; !cmp.Equal(err, tcpip.Error(&tcpip.ErrPortInUse{})) {
		t.Errorf("Listen() = %v, want %s", err, &tcpip.ErrPortInUse{})
	}

	// There is one reply to each SYN.
	for i := 0; i < 2; i++ {
		pkt := link.ReadContext(t.Context())
		if pkt == nil {
			t.Fatal("got no reply")
		}
		want := header.TCPFlagSyn | header.TCPFlagAck
		if pkt.NetworkProtocolNumber == ipv6.ProtocolNumber {
			want = header.TCPFlagRst | header.TCPFlagAck
		}
		if got := header.TCP(pkt.TransportHeader().Slice()).Flags(); got != want {
			t.Errorf("got reply with flags = %s on protocol %d, want %s", got, pkt.NetworkProtocolNumber, want)
		}
		pkt.DecRef()
	}

	v4.Close()
	if err := dualStack.Listen(4); err != nil {
		t.Errorf("Listen after the other listener closed: %s", err)
	}
}

// TestConcurrentListenPortInUse tests that if two endpoints listen on the same
// port at the same time, one of them stays bound, and can listen when the other
// one is closed.
func TestConcurrentListenPortInUse(t *testing.T) {
	const (
		iterations        = 10000
		listenPort uint16 = 8080
	)
	s := stack.New(stack.Options{
		Clock:              faketime.NewManualClock(),
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	defer s.Destroy()

	for _, test := range []struct {
		name      string
		netProtos [2]tcpip.NetworkProtocolNumber
	}{
		{
			name:      "IPv4",
			netProtos: [2]tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber, ipv4.ProtocolNumber},
		},
		{
			name:      "dual-stack",
			netProtos: [2]tcpip.NetworkProtocolNumber{ipv6.ProtocolNumber, ipv6.ProtocolNumber},
		},
		{
			name:      "IPv4 and dual-stack",
			netProtos: [2]tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber, ipv6.ProtocolNumber},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			for range iterations {
				var eps [2]tcpip.Endpoint
				for i, netProto := range test.netProtos {
					ep, err := s.NewEndpoint(ProtocolNumber, netProto, &waiter.Queue{})
					if err != nil {
						t.Fatalf("NewEndpoint(_, %d, _): %s", netProto, err)
					}
					ep.SocketOptions().SetReuseAddress(true)
					if err := ep.Bind(tcpip.FullAddress{Port: listenPort}); err != nil {
						t.Fatalf("Bind: %s", err)
					}
					eps[i] = ep
				}

				var errs [2]tcpip.Error
				var ready atomicbitops.Int32
				var wg sync.WaitGroup
				for i, ep := range eps {
					wg.Go(func() {
						// Spin, so that the calls start as close together as possible.
						ready.Add(1)
						for ready.Load() != int32(len(eps)) {
							runtime.Gosched()
						}
						errs[i] = ep.Listen(1)
					})
				}
				wg.Wait()

				winner, loser := 0, 1
				if errs[winner] != nil {
					winner, loser = loser, winner
				}
				if errs[winner] != nil {
					t.Fatalf("Listen() = %s and %s, want one success", errs[0], errs[1])
				}
				if err := errs[loser]; !cmp.Equal(err, tcpip.Error(&tcpip.ErrPortInUse{})) {
					t.Fatalf("Listen() = %v for the second listener, want %s", err, &tcpip.ErrPortInUse{})
				}
				eps[winner].Close()
				if err := eps[loser].Listen(1); err != nil {
					t.Fatalf("Listen after the other listener closed: %s", err)
				}
				eps[loser].Close()
			}
		})
	}
}
