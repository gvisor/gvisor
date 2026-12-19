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

package tcp_cwnd_options_test

import (
	"bytes"
	"context"
	"math"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	nicID     = 1
	mss       = 100
	stackPort = 80
	peerPort  = 4000
	peerISS   = seqnum.Value(1000)

	// quiet is how long the stack must send nothing to end a burst.
	quiet = 200 * time.Millisecond
)

var (
	stackAddr = netip.AddrFrom4([4]byte{192, 0, 2, 1})
	peerAddr  = netip.AddrFrom4([4]byte{192, 0, 2, 2})
)

// conn is an established connection whose peer is played by the test.
type conn struct {
	t     *testing.T
	clock *faketime.ManualClock
	link  *channel.Endpoint
	stack *stack.Stack
	ep    tcpip.Endpoint
	// next is the sequence number that the peer expects next.
	next seqnum.Value
}

func newStack(t *testing.T, clock tcpip.Clock) *stack.Stack {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		Clock:              clock,
	})
	t.Cleanup(s.Destroy)
	return s
}

func newConn(t *testing.T, opts ...tcpip.SettableTransportProtocolOption) *conn {
	t.Helper()
	c := &conn{t: t, clock: faketime.NewManualClock(), link: channel.New(4096, 1500, "")}
	s := newStack(t, c.clock)
	c.stack = s
	for _, opt := range opts {
		if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, opt); err != nil {
			t.Fatalf("SetTransportProtocolOption(%T): %s", opt, err)
		}
	}
	if err := s.CreateNIC(nicID, c.link); err != nil {
		t.Fatalf("CreateNIC: %s", err)
	}
	addr := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(stackAddr, 24)}
	if err := s.AddProtocolAddress(nicID, addr, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %s", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})

	var wq waiter.Queue
	listener, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint: %s", err)
	}
	t.Cleanup(listener.Close)
	if err := listener.Bind(tcpip.FullAddress{Port: stackPort}); err != nil {
		t.Fatalf("Bind: %s", err)
	}
	if err := listener.Listen(10); err != nil {
		t.Fatalf("Listen: %s", err)
	}
	we, ready := waiter.NewChannelEntry(waiter.ReadableEvents)
	wq.EventRegister(&we)
	defer wq.EventUnregister(&we)

	opt := make([]byte, 8)
	n := header.EncodeMSSOption(mss, opt)
	n += header.EncodeWSOption(7, opt[n:])
	header.EncodeNOP(opt[n:])
	c.inject(peerISS, 0, header.TCPFlagSyn, opt)
	synAck := c.read(10 * time.Second)
	if synAck == nil || synAck.Flags() != header.TCPFlagSyn|header.TCPFlagAck {
		t.Fatalf("got %v, want a SYN-ACK", synAck)
	}
	c.next = seqnum.Value(synAck.SequenceNumber()).Add(1)
	c.inject(peerISS+1, c.next, header.TCPFlagAck, nil)
	select {
	case <-ready:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the connection")
	}
	if c.ep, _, err = listener.Accept(nil); err != nil {
		t.Fatalf("Accept: %s", err)
	}
	t.Cleanup(c.ep.Abort)
	return c
}

// inject delivers a segment with no payload from the peer.
func (c *conn) inject(seq, ack seqnum.Value, flags header.TCPFlags, opts []byte) {
	tcpLen := header.TCPMinimumSize + len(opts)
	b := make([]byte, header.IPv4MinimumSize+tcpLen)
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(b)),
		TTL:         64,
		Protocol:    uint8(tcp.ProtocolNumber),
		SrcAddr:     peerAddr,
		DstAddr:     stackAddr,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	h := header.TCP(b[header.IPv4MinimumSize:])
	h.Encode(&header.TCPFields{
		SrcPort:    peerPort,
		DstPort:    stackPort,
		SeqNum:     uint32(seq),
		AckNum:     uint32(ack),
		DataOffset: uint8(tcpLen),
		Flags:      flags,
		WindowSize: math.MaxUint16,
	})
	copy(h[header.TCPMinimumSize:], opts)
	xsum := header.PseudoHeaderChecksum(tcp.ProtocolNumber, peerAddr, stackAddr, uint16(tcpLen))
	h.SetChecksum(^checksum.Checksum(h, xsum))
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	defer pkt.DecRef()
	c.link.InjectInbound(ipv4.ProtocolNumber, pkt)
}

// read returns the next segment from the stack, or nil after timeout.
func (c *conn) read(timeout time.Duration) header.TCP {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	pkt := c.link.ReadContext(ctx)
	if pkt == nil {
		return nil
	}
	defer pkt.DecRef()
	v := pkt.ToView()
	defer v.Release()
	return header.TCP(header.IPv4(v.ToSlice()).Payload())
}

func (c *conn) write(segments int) {
	c.t.Helper()
	r := bytes.NewReader(make([]byte, segments*mss))
	if n, err := c.ep.Write(r, tcpip.WriteOptions{}); err != nil || n != int64(segments*mss) {
		c.t.Fatalf("Write: n = %d, err = %v", n, err)
	}
}

// burst returns the number of data segments that the stack sends before it
// needs an acknowledgement.
func (c *conn) burst() int {
	n := 0
	for h := c.read(quiet); h != nil; h = c.read(quiet) {
		if l := len(h.Payload()); l > 0 {
			n++
			c.next = seqnum.Value(h.SequenceNumber()).Add(seqnum.Size(l))
		}
	}
	return n
}

// drain acknowledges bursts until the stack has nothing left to send.
func (c *conn) drain() {
	for {
		c.inject(peerISS+1, c.next, header.TCPFlagAck, nil)
		if c.burst() == 0 {
			return
		}
	}
}

func (c *conn) cwnd() int {
	c.t.Helper()
	var info tcpip.TCPInfoOption
	if err := c.ep.GetSockOpt(&info); err != nil {
		c.t.Fatalf("GetSockOpt(TCPInfoOption): %s", err)
	}
	return int(info.SndCwnd)
}

func TestDefaults(t *testing.T) {
	s := newStack(t, faketime.NewManualClock())
	var initial tcpip.TCPInitialCwndOption
	if err := s.TransportProtocolOption(tcp.ProtocolNumber, &initial); err != nil || initial != tcp.InitialCwnd {
		t.Errorf("got initial window = (%d, %v), want (%d, nil)", initial, err, tcp.InitialCwnd)
	}
	restart := tcpip.TCPRestartCwndOption(1)
	if err := s.TransportProtocolOption(tcp.ProtocolNumber, &restart); err != nil || restart != 0 {
		t.Errorf("got restart window = (%d, %v), want (0, nil)", restart, err)
	}
}

func TestZeroInitialCwndIsRejected(t *testing.T) {
	s := newStack(t, faketime.NewManualClock())
	var zero tcpip.TCPInitialCwndOption
	err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &zero)
	if _, ok := err.(*tcpip.ErrInvalidOptionValue); !ok {
		t.Errorf("got SetTransportProtocolOption(0) = %v, want %s", err, &tcpip.ErrInvalidOptionValue{})
	}
}

func TestCwndOptions(t *testing.T) {
	// wholeWindow means that the idle period does not reduce the window.
	const wholeWindow = -1
	for _, cc := range []tcpip.CongestionControlOption{"reno", "cubic"} {
		for _, test := range []struct {
			name        string
			initial     tcpip.TCPInitialCwndOption
			restart     tcpip.TCPRestartCwndOption
			wantRestart int
		}{
			{"defaults", tcp.InitialCwnd, 0, tcp.InitialCwnd},
			{"restart follows initial", 32, 0, 32},
			{"small initial", 2, 0, 2},
			{"larger restart", tcp.InitialCwnd, 64, 64},
			{"restart below initial", 32, 4, 32},
			{"restart above window", tcp.InitialCwnd, 100000, wholeWindow},
			{"no restart", tcp.InitialCwnd, math.MaxUint32, wholeWindow},
		} {
			t.Run(string(cc)+"/"+test.name, func(t *testing.T) {
				t.Parallel()
				c := newConn(t, &cc, &test.initial, &test.restart)

				c.write(300)
				if got, want := c.burst(), int(test.initial); got != want {
					t.Errorf("got first burst = %d segments, want %d", got, want)
				}
				c.drain()
				grown := c.cwnd()
				if grown <= 64 {
					t.Fatalf("got window = %d segments, want more than 64", grown)
				}

				c.clock.Advance(tcp.MaxRTO + time.Second)
				want := test.wantRestart
				if want == wholeWindow {
					want = grown
				}
				c.write(grown + 10)
				if got := c.burst(); got != want {
					t.Errorf("got burst after idle = %d segments, want %d", got, want)
				}
			})
		}
	}
}

func TestOptionsApplyToLaterConnectionsOnly(t *testing.T) {
	initial := tcpip.TCPInitialCwndOption(32)
	c := newConn(t, &initial)
	later := tcpip.TCPInitialCwndOption(4)
	if err := c.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &later); err != nil {
		t.Fatalf("SetTransportProtocolOption(%d): %s", later, err)
	}
	// A change of congestion control starts again from the initial window.
	cc := tcpip.CongestionControlOption("cubic")
	if err := c.ep.SetSockOpt(&cc); err != nil {
		t.Fatalf("SetSockOpt(%s): %s", cc, err)
	}
	c.write(100)
	if got, want := c.burst(), int(initial); got != want {
		t.Errorf("got first burst = %d segments, want %d", got, want)
	}
}

// TestCubicDoesNotGrowWhileIdle checks that a window kept through an idle
// period grows no faster afterwards.
func TestCubicDoesNotGrowWhileIdle(t *testing.T) {
	const rtt = 50 * time.Millisecond
	cc := tcpip.CongestionControlOption("cubic")
	initial := tcpip.TCPInitialCwndOption(100)
	restart := tcpip.TCPRestartCwndOption(math.MaxUint32)
	c := newConn(t, &cc, &initial, &restart)
	start := c.next

	// Measure the RTT and grow the window, then lose a segment to leave slow
	// start with a window above the initial one.
	c.write(1000)
	c.burst()
	c.clock.Advance(rtt)
	c.inject(peerISS+1, c.next, header.TCPFlagAck, nil)
	lost := c.next
	c.burst()
	highest := c.next
	c.clock.Advance(rtt)
	for i := 0; i < 3; i++ {
		c.inject(peerISS+1, lost, header.TCPFlagAck, nil)
	}
	c.burst()
	if c.next.LessThan(highest) {
		c.next = highest
	}
	for end := start.Add(1000 * mss); c.next.LessThan(end); c.burst() {
		c.clock.Advance(rtt)
		c.inject(peerISS+1, c.next, header.TCPFlagAck, nil)
	}
	c.clock.Advance(rtt)
	c.drain()
	before := c.cwnd()
	if before <= int(initial) {
		t.Fatalf("got window = %d segments, want more than %d", before, initial)
	}

	c.clock.Advance(time.Minute)
	c.write(2 * before)
	if got := c.burst(); got != before {
		t.Errorf("got burst after idle = %d segments, want %d", got, before)
	}
	c.clock.Advance(rtt)
	c.inject(peerISS+1, c.next, header.TCPFlagAck, nil)
	c.burst()
	if got, limit := c.cwnd(), before+before/10; got > limit {
		t.Errorf("got window = %d segments one RTT after idle, want at most %d", got, limit)
	}
}
