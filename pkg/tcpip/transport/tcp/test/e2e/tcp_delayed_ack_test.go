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

package tcp_delayed_ack_test

import (
	"bytes"
	gocontext "context"
	"fmt"
	"io"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checker"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/stack/gro"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp/test/e2e"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp/testing/context"
	"gvisor.dev/gvisor/pkg/test/testutil"
)

const (
	// delayedAckTimeout is Linux's TCP_DELACK_MIN.
	delayedAckTimeout = 40 * time.Millisecond

	// quickAcks is Linux's TCP_MAX_QUICKACKS.
	quickAcks = 16

	// peerMSS is the MSS that the peer advertises.
	peerMSS = 1460
)

type delayedAckContext struct {
	*context.Context
	t     *testing.T
	clock *faketime.ManualClock
	peer  *context.RawEndpoint

	// unread is the number of bytes the peer sent in order that the
	// endpoint has not read.
	unread int
}

// newDelayedAckContext connects an endpoint to a peer that advertises
// peerMSS. setup, if not nil, is called after creating the endpoint and before
// connecting it.
func newDelayedAckContext(t *testing.T, opts context.Options, setup func(*context.Context)) *delayedAckContext {
	clock := faketime.NewManualClock()
	opts.EnableV4 = true
	opts.MTU = e2e.DefaultMTU
	opts.Clock = clock
	c := context.NewWithOpts(t, opts)
	t.Cleanup(c.Cleanup)
	c.Create(-1 /* epRcvBuf */)
	if setup != nil {
		setup(c)
	}
	const iss = context.TestInitialSequenceNumber
	mssOpt := make([]byte, header.TCPOptionMSSLength)
	header.EncodeMSSOption(peerMSS, mssOpt)
	c.Connect(iss, 30000, mssOpt)
	return &delayedAckContext{
		Context: c,
		t:       t,
		clock:   clock,
		peer: &context.RawEndpoint{
			C:          c,
			SrcPort:    context.TestPort,
			DstPort:    c.Port,
			Flags:      header.TCPFlagAck,
			NextSeqNum: iss + 1,
			AckNum:     c.IRS + 1,
			WndSize:    30000,
		},
	}
}

// send sends n bytes in order and waits until the endpoint has processed them.
func (c *delayedAckContext) send(n int) {
	c.t.Helper()
	c.peer.SendPacket(make([]byte, n), nil)
	c.unread += n
	// The queue size is read under the endpoint lock, so once it includes the
	// data, the endpoint has also decided whether to acknowledge it.
	if err := testutil.Poll(func() error {
		if got, err := c.EP.GetSockOptInt(tcpip.ReceiveQueueSizeOption); err != nil || got != c.unread {
			return fmt.Errorf("receive queue size = (%d, %v), want %d", got, err, c.unread)
		}
		return nil
	}, time.Second); err != nil {
		c.t.Fatal(err)
	}
}

// read reads everything the peer sent.
func (c *delayedAckContext) read() {
	c.t.Helper()
	res, err := c.EP.Read(io.Discard, tcpip.ReadOptions{})
	if err != nil || res.Count != c.unread {
		c.t.Fatalf("Read = (%d, %s), want %d", res.Count, err, c.unread)
	}
	c.unread = 0
}

// respond sends one byte, checks that it acknowledges everything the peer
// sent, and acknowledges it from the peer's next segment.
func (c *delayedAckContext) respond() {
	c.t.Helper()
	if _, err := c.EP.Write(bytes.NewReader([]byte{1}), tcpip.WriteOptions{}); err != nil {
		c.t.Fatalf("Write: %s", err)
	}
	b := c.GetPacket()
	defer b.Release()
	checker.IPv4(c.t, b,
		checker.PayloadLen(header.TCPMinimumSize+1),
		checker.TCP(
			checker.TCPFlagsMatch(header.TCPFlagAck, ^header.TCPFlagPsh),
			checker.TCPAckNum(uint32(c.peer.NextSeqNum)),
		),
	)
	c.peer.AckNum++
}

// warmUp uses up the quick ACKs at the start of the connection.
func (c *delayedAckContext) warmUp() {
	c.t.Helper()
	for i := 0; i < quickAcks; i++ {
		c.send(1)
		c.checkACK()
	}
}

// checkACK checks that the endpoint has acknowledged everything the peer sent.
func (c *delayedAckContext) checkACK() {
	c.t.Helper()
	b := c.GetPacket()
	defer b.Release()
	checker.IPv4(c.t, b, checker.TCP(
		checker.TCPFlags(header.TCPFlagAck),
		checker.TCPAckNum(uint32(c.peer.NextSeqNum)),
	))
}

// checkNoPacket checks that the endpoint has not sent anything. Packets sent
// for received data or from timers are queued before send and Advance return.
func (c *delayedAckContext) checkNoPacket(msg string) {
	c.t.Helper()
	if b := c.GetPacketNonBlocking(); b != nil {
		b.Release()
		c.t.Fatal(msg)
	}
}

// checkDelayedACK checks that the endpoint acknowledges everything the peer
// sent after delayedAckTimeout, and not before.
func (c *delayedAckContext) checkDelayedACK() {
	c.t.Helper()
	c.checkNoPacket("ACK sent without delay")
	c.clock.Advance(delayedAckTimeout - time.Millisecond)
	c.checkNoPacket("ACK sent before the delayed ACK timeout")
	c.clock.Advance(time.Millisecond)
	c.checkACK()
}

func TestDelayedACK(t *testing.T) {
	c := newDelayedAckContext(t, context.Options{}, nil)
	// Data sent before any data is received is not a response, so the
	// connection keeps its quick ACKs.
	c.respond()
	c.warmUp()
	c.send(1)
	c.checkDelayedACK()
	if got := c.Stack().Stats().TCP.DelayedACKs.Value(); got != 1 {
		t.Errorf("got %d delayed ACKs, want 1", got)
	}
}

// setDelayedACK sets tcpip.TCPDelayedACKEnabled on s.
func setDelayedACK(t *testing.T, s *stack.Stack, v bool) {
	t.Helper()
	opt := tcpip.TCPDelayedACKEnabled(v)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &opt); err != nil {
		t.Fatalf("SetTransportProtocolOption(%T(%t)): %s", opt, v, err)
	}
}

func TestDelayedACKDisabled(t *testing.T) {
	c := newDelayedAckContext(t, context.Options{}, func(c *context.Context) {
		setDelayedACK(t, c.Stack(), false)
	})
	c.warmUp()
	c.send(1)
	c.checkACK()
}

func TestDelayedACKTwoFullSegments(t *testing.T) {
	// Full-sized segments from the peer are smaller than the segments the
	// endpoint may send.
	const mss = 536
	c := newDelayedAckContext(t, context.Options{}, func(c *context.Context) {
		if err := c.EP.SetSockOptInt(tcpip.MaxSegOption, mss); err != nil {
			t.Fatalf("SetSockOptInt(MaxSegOption, %d): %s", mss, err)
		}
	})
	c.warmUp()
	c.send(mss)
	c.checkNoPacket("ACK sent for one full-sized segment")
	c.send(mss)
	c.checkACK()
}

func TestDelayedACKSmallerFullSegments(t *testing.T) {
	c := newDelayedAckContext(t, context.Options{}, nil)
	c.warmUp()
	c.send(peerMSS)
	c.checkDelayedACK()

	// The peer now sends smaller full-sized segments, for example after its
	// path MTU decreased.
	const mss = 536
	c.send(mss)
	c.checkNoPacket("ACK sent for one full-sized segment")
	c.send(mss)
	c.checkACK()
}

// groDispatcher delivers packets from GRO to the endpoint.
type groDispatcher struct {
	c *delayedAckContext
}

// DeliverNetworkPacket implements stack.NetworkDispatcher.DeliverNetworkPacket.
func (d groDispatcher) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	d.c.InjectInbound(protocol, pkt)
}

// DeliverLinkPacket implements stack.NetworkDispatcher.DeliverLinkPacket.
func (groDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

func TestDelayedACKGRO(t *testing.T) {
	// GRO does not update checksums, so links that use it validate them.
	c := newDelayedAckContext(t, context.Options{RXChecksumOffload: true}, nil)
	c.warmUp()

	// GRO coalesces two full-sized segments, which are acknowledged
	// immediately.
	g := gro.GRO{Dispatcher: groDispatcher{c}}
	g.Init(true)
	rcvd := c.Stack().Stats().IP.PacketsReceived.Value()
	for i := 0; i < 2; i++ {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: c.BuildSegment(make([]byte, peerMSS), &context.Headers{
				SrcPort: c.peer.SrcPort,
				DstPort: c.peer.DstPort,
				Flags:   header.TCPFlagAck,
				SeqNum:  c.peer.NextSeqNum,
				AckNum:  c.peer.AckNum,
				RcvWnd:  c.peer.WndSize,
			}),
		})
		pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
		g.Enqueue(pkt)
		pkt.DecRef()
		c.peer.NextSeqNum = c.peer.NextSeqNum.Add(peerMSS)
	}
	g.Flush()
	c.checkACK()
	if got := c.Stack().Stats().IP.PacketsReceived.Value() - rcvd; got != 1 {
		t.Fatalf("got %d packets from GRO, want 1", got)
	}
}

func TestDelayedACKFilledGap(t *testing.T) {
	c := newDelayedAckContext(t, context.Options{}, nil)
	c.warmUp()

	// Out-of-order data is acknowledged immediately.
	gap := c.peer.NextSeqNum
	c.peer.NextSeqNum++
	c.peer.SendPacket([]byte{1}, nil)
	c.peer.NextSeqNum = gap
	b := c.GetPacket()
	checker.IPv4(t, b, checker.TCP(
		checker.TCPFlags(header.TCPFlagAck),
		checker.TCPAckNum(uint32(gap)),
	))
	b.Release()

	// So is the data that fills the gap.
	c.peer.SendPacket([]byte{1}, nil)
	c.peer.NextSeqNum++
	c.checkACK()
}

func TestDelayedACKPiggyback(t *testing.T) {
	c := newDelayedAckContext(t, context.Options{}, nil)
	c.warmUp()
	c.send(1)
	c.checkNoPacket("ACK sent without delay")
	c.respond()
	c.clock.Advance(delayedAckTimeout)
	c.checkNoPacket("ACK sent after the response carried it")
}

func TestDelayedACKRead(t *testing.T) {
	// The initial rcvMSS.
	const mss = 536
	for _, tc := range []struct {
		name    string
		flags   header.TCPFlags
		size    int
		wantACK bool
	}{
		{"Small", header.TCPFlagAck, 1, true},
		{"FullSizedPushed", header.TCPFlagAck | header.TCPFlagPsh, mss, true},
		{"FullSized", header.TCPFlagAck, mss, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newDelayedAckContext(t, context.Options{}, nil)
			c.warmUp()
			c.peer.Flags = tc.flags
			c.send(tc.size)
			c.checkNoPacket("ACK sent without delay")
			c.read()
			if tc.wantACK {
				c.checkACK()
			} else {
				c.checkDelayedACK()
			}
		})
	}
}

func TestDelayedACKInteractive(t *testing.T) {
	c := newDelayedAckContext(t, context.Options{}, nil)
	c.warmUp()
	c.send(1)
	c.respond()

	// Responses carry the ACKs of requests that the application read.
	c.send(1)
	c.read()
	c.checkNoPacket("ACK sent after reading a request")
	c.respond()

	// Unless the application reads more than one small segment.
	c.send(1)
	c.send(1)
	c.checkNoPacket("ACK sent without delay")
	c.read()
	c.checkACK()

	// The connection is not interactive after a response misses the delayed
	// ACK.
	c.send(1)
	c.read()
	c.checkDelayedACK()
	c.send(1)
	c.read()
	c.checkACK()
}

func TestDelayedACKLinkWriteError(t *testing.T) {
	c := newDelayedAckContext(t, context.Options{
		LinkWriteError: func(pkts stack.PacketBufferList) tcpip.Error {
			for _, pkt := range pkts.AsSlice() {
				if pkt.Data().Size() != 0 {
					return &tcpip.ErrNoBufferSpace{}
				}
			}
			return nil
		},
	}, nil)
	c.warmUp()
	c.send(1)

	// The link rejects the response, so the ACK is still sent on time.
	if _, err := c.EP.Write(bytes.NewReader([]byte{1}), tcpip.WriteOptions{}); err != nil {
		t.Fatalf("Write: %s", err)
	}
	c.checkDelayedACK()
}

func TestDelayedACKQuickAck(t *testing.T) {
	t.Run("Set", func(t *testing.T) {
		c := newDelayedAckContext(t, context.Options{}, nil)
		c.warmUp()
		c.send(1)
		c.respond()
		c.send(1)
		c.read()
		c.checkNoPacket("ACK sent after reading a request")
		c.EP.SocketOptions().SetQuickAck(true)
		c.checkACK()
	})
	t.Run("Clear", func(t *testing.T) {
		c := newDelayedAckContext(t, context.Options{}, func(c *context.Context) {
			c.EP.SocketOptions().SetQuickAck(false)
		})
		c.send(1)
		c.checkDelayedACK()
	})
}

func TestDelayedACKRestore(t *testing.T) {
	for _, delayedACK := range []bool{true, false} {
		t.Run(fmt.Sprintf("DelayedACK=%t", delayedACK), func(t *testing.T) {
			c := newDelayedAckContext(t, context.Options{}, func(c *context.Context) {
				c.EP.SocketOptions().SetQuickAck(false)
			})
			c.Stack().SetAllowLiveTCPMigration(true)
			c.Stack().SetRemoveConf(true)
			c.send(1)
			c.checkNoPacket("ACK sent without delay")

			var buf bytes.Buffer
			if _, err := state.Save(t.Context(), &buf, c.Stack()); err != nil {
				t.Fatalf("Save: %v", err)
			}
			s := stack.New(stack.Options{
				TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			})
			defer s.Destroy()
			s.SetAllowLiveTCPMigration(true)
			if _, err := state.Load(t.Context(), &buf, s); err != nil {
				t.Fatalf("Load: %v", err)
			}
			ep := channel.New(10, e2e.DefaultMTU, "")
			if err := s.CreateNIC(1, ep); err != nil {
				t.Fatalf("CreateNIC: %s", err)
			}
			if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
				Protocol:          ipv4.ProtocolNumber,
				AddressWithPrefix: context.StackAddrWithPrefix,
			}, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress: %s", err)
			}
			s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
			setDelayedACK(t, s, delayedACK)
			s.Restore()

			if delayedACK {
				// The ACK that was delayed at save is sent after
				// restore. The restored stack uses the saved clock.
				s.Clock().(*faketime.ManualClock).Advance(delayedAckTimeout)
			} else {
				// New data is acknowledged immediately.
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
					Payload: c.BuildSegment([]byte{1}, &context.Headers{
						SrcPort: c.peer.SrcPort,
						DstPort: c.peer.DstPort,
						Flags:   header.TCPFlagAck,
						SeqNum:  c.peer.NextSeqNum,
						AckNum:  c.peer.AckNum,
						RcvWnd:  c.peer.WndSize,
					}),
				})
				ep.InjectInbound(ipv4.ProtocolNumber, pkt)
				pkt.DecRef()
				c.peer.NextSeqNum++
			}
			ctx, cancel := gocontext.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				t.Fatal("no ACK after restore")
			}
			defer pkt.DecRef()
			v := pkt.ToView()
			defer v.Release()
			checker.IPv4(t, v, checker.TCP(
				checker.TCPFlags(header.TCPFlagAck),
				checker.TCPAckNum(uint32(c.peer.NextSeqNum)),
			))
		})
	}
}

// TestWindowGrowthNotification checks the ACK sent when receive buffer
// auto-tuning opens enough space for the peer to send a full segment.
func TestWindowGrowthNotification(t *testing.T) {
	const mtu = 1500
	const mss = mtu - header.IPv4MinimumSize - header.TCPMinimumSize
	const initial, maxBuf = 32 << 10, 1 << 20
	// Half the buffer is available for payload. Leave less than an MSS
	// free, then optionally send the rest of the advertised window.
	const almostFull = (initial / 2) / mss * mss
	// With an odd size, free memory and the payload window may round
	// differently. Leave exactly one byte less than an MSS after Read.
	const odd = initial + 3
	for _, tc := range []struct {
		name    string
		size    int
		queued  int
		fill    bool
		unacked int
		wantACK bool
	}{
		{name: "Open", size: initial, queued: mss},
		// Read reaches one MSS locally without sending an ACK.
		{name: "ReadReachesMSS", size: initial, queued: initial/2 - mss + 1, wantACK: true},
		{name: "BelowMSS", size: initial, queued: almostFull, wantACK: true},
		{name: "Closed", size: initial, queued: almostFull, fill: true, wantACK: true},
		{name: "PendingACK", size: initial, queued: almostFull - mss, unacked: mss, wantACK: true},
		{name: "SmallPendingACK", size: initial, queued: almostFull, unacked: 64, wantACK: true},
		{name: "OneByteBelowMSS", size: odd, queued: odd/2 - mss + 2, wantACK: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := faketime.NewManualClock()
			ctx := context.NewWithOpts(t, context.Options{EnableV4: true, MTU: mtu, Clock: clock})
			t.Cleanup(ctx.Cleanup)
			sizes := tcpip.TCPReceiveBufferSizeRangeOption{Min: 1, Default: tc.size, Max: maxBuf}
			if err := ctx.Stack().SetTransportProtocolOption(tcp.ProtocolNumber, &sizes); err != nil {
				t.Fatal(err)
			}
			auto := tcpip.TCPModerateReceiveBufferOption(true)
			if err := ctx.Stack().SetTransportProtocolOption(tcp.ProtocolNumber, &auto); err != nil {
				t.Fatal(err)
			}
			ctx.WindowScale = uint8(tcp.FindWndScale(maxBuf))
			peer := ctx.CreateConnectedWithOptionsNoDelay(header.TCPSynOptions{WS: 4})
			c := &delayedAckContext{Context: ctx, t: t, clock: clock, peer: peer}

			// Accumulate enough reads to grow the buffer on the next RTT.
			for i := 0; i <= tc.size/2; i += mss {
				clock.Advance(time.Millisecond)
				c.send(mss)
				c.read()
				c.EP.ModerateRecvBuf(mss)
			}
			for left := tc.queued; left > 0; left -= mss {
				clock.Advance(time.Millisecond)
				c.send(min(left, mss))
			}

			// Flush any delayed ACK and take the last window seen by the peer.
			lastWindow := func() int {
				t.Helper()
				clock.Advance(delayedAckTimeout)
				window := -1
				for b := c.GetPacketNonBlocking(); b != nil; b = c.GetPacketNonBlocking() {
					h := header.TCP(header.IPv4(b.AsSlice()).Payload())
					if h.AckNumber() == uint32(peer.NextSeqNum) {
						window = int(h.WindowSize()) << c.RcvdWindowScale
					}
					b.Release()
				}
				if window < 0 {
					t.Fatal("missing cumulative ACK before growth")
				}
				return window
			}
			before := lastWindow()
			if before == 0 || (before-tc.unacked < mss) != tc.wantACK {
				t.Fatalf("unexpected advertised window before growth: %d", before)
			}
			if tc.fill {
				c.send(before)
				before = lastWindow()
				if before != 0 {
					t.Fatalf("window = %d, want 0", before)
				}
			}
			if tc.unacked != 0 {
				c.send(tc.unacked)
				c.checkNoPacket("expected the last segment to have a pending ACK")
			}
			if got := c.EP.SocketOptions().GetReceiveBufferSize(); got != int64(tc.size) {
				t.Fatalf("receive buffer size = %d, want %d", got, tc.size)
			}

			// Read one byte without releasing the first queued segment.
			res, err := c.EP.Read(&tcpip.LimitedWriter{W: io.Discard, N: 1}, tcpip.ReadOptions{})
			if err != nil || res.Count != 1 {
				t.Fatalf("Read = (%d, %v), want (1, nil)", res.Count, err)
			}
			c.checkNoPacket("read sent an ACK before auto-tuning")
			c.EP.ModerateRecvBuf(res.Count)
			size := c.EP.SocketOptions().GetReceiveBufferSize()
			if size <= int64(tc.size) {
				t.Fatalf("receive buffer did not grow: %d", size)
			}
			t.Logf("buffer grew from %d to %d with advertised window %d", tc.size, size, before)
			if tc.wantACK {
				b := c.GetPacketNonBlocking()
				if b == nil {
					t.Fatal("no window update after auto-tuning")
				}
				defer b.Release()
				checker.IPv4(t, b, checker.TCP(
					checker.TCPFlags(header.TCPFlagAck),
					checker.TCPAckNum(uint32(peer.NextSeqNum)),
				))
				window := int(header.TCP(header.IPv4(b.AsSlice()).Payload()).WindowSize()) << c.RcvdWindowScale
				t.Logf("updated window = %d", window)
				if window < mss {
					t.Errorf("window = %d, want at least %d", window, mss)
				}
			}
			clock.Advance(time.Second)
			c.checkNoPacket("extra ACK after auto-tuning")
		})
	}
}
