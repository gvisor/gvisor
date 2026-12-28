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
	"slices"
	"testing"
	"testing/synctest"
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

// injectTCP makes a TCP segment arrive on link. It sets the offset, the window
// and the checksum of fields.
func injectTCP(
	link *channel.Endpoint,
	src, dst netip.Addr,
	fields header.TCPFields,
	options []byte,
) {
	tcpSize := header.TCPMinimumSize + len(options)
	fields.DataOffset = uint8(tcpSize)
	fields.WindowSize = 65535

	var b []byte
	var tcp header.TCP
	netProto := ipv4.ProtocolNumber
	if src.Is4() {
		b = make([]byte, header.IPv4MinimumSize+tcpSize)
		ip := header.IPv4(b)
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(b)),
			TTL:         64,
			Protocol:    uint8(ProtocolNumber),
			SrcAddr:     src,
			DstAddr:     dst,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		tcp = b[header.IPv4MinimumSize:]
	} else {
		netProto = ipv6.ProtocolNumber
		b = make([]byte, header.IPv6MinimumSize+tcpSize)
		header.IPv6(b).Encode(&header.IPv6Fields{
			PayloadLength:     uint16(tcpSize),
			TransportProtocol: ProtocolNumber,
			HopLimit:          64,
			SrcAddr:           src,
			DstAddr:           dst,
		})
		tcp = b[header.IPv6MinimumSize:]
	}
	tcp.Encode(&fields)
	copy(tcp[header.TCPMinimumSize:], options)
	tcp.SetChecksum(^tcp.CalculateChecksum(header.PseudoHeaderChecksum(ProtocolNumber, src, dst, uint16(tcpSize))))

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(b),
	})
	defer pkt.DecRef()
	link.InjectInbound(netProto, pkt)
}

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
		injectTCP(link, remote, local, header.TCPFields{
			SrcPort: port,
			DstPort: listenPort,
			SeqNum:  seq,
			AckNum:  ack,
			Flags:   flags,
		}, nil /* options */)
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

	send := func(srcPort uint16, flags header.TCPFlags, seq, ack uint32, opts []byte) {
		injectTCP(link, remote, local, header.TCPFields{
			SrcPort: srcPort,
			DstPort: listenPort,
			SeqNum:  seq,
			AckNum:  ack,
			Flags:   flags,
		}, opts)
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

// TestSegmentForNewListener tests which listener gets a SYN that first reaches
// an endpoint that gives it up.
func TestSegmentForNewListener(t *testing.T) {
	const (
		nicID      tcpip.NICID = 1
		otherNICID tcpip.NICID = 2
		clientPort uint16      = 40000
		listenPort uint16      = 8080
		oldSeq     uint32      = 100
		newSeq     uint32      = 1000
	)
	local := netip.AddrFrom4([4]byte{192, 0, 2, 1})
	remote := netip.AddrFrom4([4]byte{192, 0, 2, 2})

	type listenerKind struct {
		name     string
		netProto tcpip.NetworkProtocolNumber
		addr     netip.Addr
		v6Only   bool
	}
	v4 := listenerKind{name: "IPv4", netProto: ipv4.ProtocolNumber}
	v4Addr := listenerKind{name: "IPv4Address", netProto: ipv4.ProtocolNumber, addr: local}
	dualStack := listenerKind{name: "DualStack", netProto: ipv6.ProtocolNumber}
	v6Only := listenerKind{name: "IPv6Only", netProto: ipv6.ProtocolNumber, v6Only: true}

	// These are the reasons why the first endpoint gives up the SYN.
	const (
		// The endpoint is a connection in TIME-WAIT.
		timeWait = "TimeWait"
		// The endpoint is a connection that gets a RST before the SYN.
		reset = "Reset"
		// The endpoint is a listener that closes.
		listenerClose = "ListenerClose"
		// The endpoint is a listener that moves to another device.
		deviceChange = "DeviceChange"
	)
	for _, reason := range []string{timeWait, reset, listenerClose, deviceChange} {
		for _, old := range []listenerKind{v4, dualStack} {
			for _, test := range []struct {
				name         string
				newListeners []listenerKind
				// want is the listener that starts a handshake, or the zero value
				// if none does.
				want listenerKind
				// synCookies makes the listener that gets the SYN the only one that
				// accepts the ACK of the handshake.
				synCookies bool
			}{
				{name: "None"},
				{name: "IPv4", newListeners: []listenerKind{v4}, want: v4},
				{name: "IPv4Address", newListeners: []listenerKind{v4Addr}, want: v4Addr},
				{name: "DualStack", newListeners: []listenerKind{dualStack}, want: dualStack},
				{name: "DualStackAndIPv4Address", newListeners: []listenerKind{dualStack, v4Addr}, want: v4Addr},
				{name: "IPv6Only", newListeners: []listenerKind{v6Only}},
				{name: "IPv6OnlyAndIPv4", newListeners: []listenerKind{v6Only, v4}, want: v4},
				{name: "SharedPort", newListeners: slices.Repeat([]listenerKind{v4}, 8), want: v4, synCookies: true},
			} {
				t.Run(reason+"/From"+old.name+"/To"+test.name, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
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

						listen := func(kind listenerKind) *Endpoint {
							t.Helper()
							ep, err := s.NewEndpoint(ProtocolNumber, kind.netProto, &waiter.Queue{})
							if err != nil {
								t.Fatalf("NewEndpoint(_, %d, _): %s", kind.netProto, err)
							}
							t.Cleanup(ep.Close)
							ep.SocketOptions().SetV6Only(kind.v6Only)
							ep.SocketOptions().SetReusePort(true)
							if reason == deviceChange {
								if err := ep.SocketOptions().SetBindToDevice(int32(nicID)); err != nil {
									t.Fatalf("SetBindToDevice(%d): %s", nicID, err)
								}
							}
							if err := ep.Bind(tcpip.FullAddress{Addr: kind.addr, Port: listenPort}); err != nil {
								t.Fatalf("%s: Bind: %s", kind.name, err)
							}
							if err := ep.Listen(4); err != nil {
								t.Fatalf("%s: Listen: %s", kind.name, err)
							}
							return ep.(*Endpoint)
						}
						send := func(flags header.TCPFlags, seq, ack uint32) {
							injectTCP(link, remote, local, header.TCPFields{
								SrcPort: clientPort,
								DstPort: listenPort,
								SeqNum:  seq,
								AckNum:  ack,
								Flags:   flags,
							}, nil /* options */)
						}
						// expect reads the segment that the stack has sent when it is idle,
						// and returns its sequence number.
						expect := func(flags header.TCPFlags, ack uint32) uint32 {
							t.Helper()
							synctest.Wait()
							pkt := link.Read()
							if pkt == nil {
								t.Fatalf("got no segment, want flags = %s, ack = %d", flags, ack)
							}
							defer pkt.DecRef()
							h := header.TCP(pkt.TransportHeader().Slice())
							if h.Flags() != flags || h.AckNumber() != ack {
								t.Errorf("got segment with flags = %s, ack = %d, want flags = %s, ack = %d", h.Flags(), h.AckNumber(), flags, ack)
							}
							return h.SequenceNumber()
						}

						oldListener := listen(old)
						var conn *Endpoint
						if reason == timeWait || reason == reset {
							send(header.TCPFlagSyn, oldSeq, 0)
							iss := expect(header.TCPFlagSyn|header.TCPFlagAck, oldSeq+1)
							send(header.TCPFlagAck, oldSeq+1, iss+1)
							synctest.Wait()
							accepted, _, err := oldListener.Accept(nil)
							if err != nil {
								t.Fatalf("Accept: %s", err)
							}
							t.Cleanup(accepted.Close)
							conn = accepted.(*Endpoint)
							if reason == timeWait {
								conn.Close()
								expect(header.TCPFlagFin|header.TCPFlagAck, oldSeq+1)
								send(header.TCPFlagFin|header.TCPFlagAck, oldSeq+1, iss+2)
								expect(header.TCPFlagAck, oldSeq+2)
							}
							oldListener.Close()
						}

						synCookies := tcpip.TCPAlwaysUseSynCookies(test.synCookies)
						if err := s.SetTransportProtocolOption(ProtocolNumber, &synCookies); err != nil {
							t.Fatalf("SetTransportProtocolOption(_, &%T(%t)): %s", synCookies, synCookies, err)
						}

						// The segments stay in the queue of the first endpoint until the
						// protocol resumes. Nothing replies to a RST.
						proto := s.TransportProtocolInstance(ProtocolNumber)
						proto.Pause()
						send(header.TCPFlagRst, oldSeq+1, 0)
						send(header.TCPFlagSyn, newSeq, 0)
						if reason == deviceChange {
							if err := oldListener.SocketOptions().SetBindToDevice(int32(otherNICID)); err != nil {
								t.Fatalf("SetBindToDevice(%d): %s", otherNICID, err)
							}
						}
						var newListeners []*Endpoint
						for _, kind := range test.newListeners {
							newListeners = append(newListeners, listen(kind))
						}
						if reason == listenerClose {
							oldListener.Close()
						}
						proto.Resume()

						if test.want != (listenerKind{}) {
							iss := expect(header.TCPFlagSyn|header.TCPFlagAck, newSeq+1)
							if test.synCookies {
								// Only a connection acknowledges the FIN.
								send(header.TCPFlagAck, newSeq+1, iss+1)
								send(header.TCPFlagFin|header.TCPFlagAck, newSeq+1, iss+1)
								expect(header.TCPFlagAck, newSeq+2)
								return
							}
						} else if reason != timeWait {
							expect(header.TCPFlagRst|header.TCPFlagAck, newSeq+1)
						} else {
							// The connection keeps the SYN and stays in TIME-WAIT.
							synctest.Wait()
							conn.mu.Lock()
							state := conn.EndpointState()
							conn.mu.Unlock()
							if state != StateTimeWait {
								t.Errorf("connection is in state %s, want %s", state, StateTimeWait)
							}
							if pkt := link.Read(); pkt != nil {
								t.Errorf("got segment with flags = %s, want none", header.TCP(pkt.TransportHeader().Slice()).Flags())
								pkt.DecRef()
							}
						}
						for i, ep := range newListeners {
							kind := test.newListeners[i]
							want := 0
							if kind == test.want {
								want = 1
							}
							ep.mu.Lock()
							ep.acceptMu.Lock()
							got := len(ep.acceptQueue.pendingEndpoints)
							ep.acceptMu.Unlock()
							ep.mu.Unlock()
							if got != want {
								t.Errorf("%s listener has %d pending handshakes, want %d", kind.name, got, want)
							}
						}
					})
				})
			}
		}
	}
}

// TestListenPortInUse tests that a dual-stack endpoint that cannot listen,
// because another listener has the IPv4 port, stays bound and gets no segments.
func TestListenPortInUse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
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

		sendSYN := func(src, dst netip.Addr) {
			injectTCP(link, src, dst, header.TCPFields{
				SrcPort: clientPort,
				DstPort: listenPort,
				Flags:   header.TCPFlagSyn,
			}, nil /* options */)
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
			sendSYN(remoteV4, localV4)
		}()
		for v4.stats.SegmentsReceived.Value() == 0 {
			select {
			case <-delivered:
				close(unlock)
				t.Fatal("the IPv4 listener got no SYN")
			default:
				runtime.Gosched()
			}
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
		sendSYN(remoteV6, localV6)
		close(unlock)
		<-delivered
		if err := <-listenErr; !cmp.Equal(err, tcpip.Error(&tcpip.ErrPortInUse{})) {
			t.Errorf("Listen() = %v, want %s", err, &tcpip.ErrPortInUse{})
		}

		// There is one reply to each SYN.
		synctest.Wait()
		for i := 0; i < 2; i++ {
			pkt := link.Read()
			if pkt == nil {
				t.Fatalf("got %d replies, want 2", i)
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
	})
}

// TestListenIPv6PortInUse tests that a dual-stack endpoint that cannot listen,
// because another listener has the IPv6 port, does not keep the IPv4 port from
// other listeners, and can listen when both ports are free.
func TestListenIPv6PortInUse(t *testing.T) {
	const listenPort uint16 = 8080
	s := stack.New(stack.Options{
		Clock:              faketime.NewManualClock(),
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	t.Cleanup(s.Destroy)

	bind := func(netProto tcpip.NetworkProtocolNumber, v6Only bool) tcpip.Endpoint {
		t.Helper()
		ep, err := s.NewEndpoint(ProtocolNumber, netProto, &waiter.Queue{})
		if err != nil {
			t.Fatalf("NewEndpoint(_, %d, _): %s", netProto, err)
		}
		t.Cleanup(ep.Close)
		ep.SocketOptions().SetReuseAddress(true)
		ep.SocketOptions().SetV6Only(v6Only)
		if err := ep.Bind(tcpip.FullAddress{Port: listenPort}); err != nil {
			t.Fatalf("Bind: %s", err)
		}
		return ep
	}
	dualStack := bind(ipv6.ProtocolNumber, false /* v6Only */)
	v6 := bind(ipv6.ProtocolNumber, true /* v6Only */)
	v4 := bind(ipv4.ProtocolNumber, false /* v6Only */)

	if err := v6.Listen(1); err != nil {
		t.Fatalf("Listen on the IPv6 port: %s", err)
	}
	if err := dualStack.Listen(1); !cmp.Equal(err, tcpip.Error(&tcpip.ErrPortInUse{})) {
		t.Fatalf("Listen on both ports = %v, want %s", err, &tcpip.ErrPortInUse{})
	}
	if err := v4.Listen(1); err != nil {
		t.Fatalf("Listen on the IPv4 port: %s", err)
	}
	v6.Close()
	v4.Close()
	if err := dualStack.Listen(1); err != nil {
		t.Errorf("Listen after the other listeners closed: %s", err)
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
