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

package tcp_auth_test

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestMain(m *testing.M) {
	refs.SetLeakMode(refs.LeaksPanic)
	code := m.Run()
	// Allow TCP async work to complete to avoid false reports of leaks.
	time.Sleep(1 * time.Second)
	refs.DoLeakCheck()
	os.Exit(code)
}

// These tests run two stacks against each other over a link that the test
// can watch, cut and add packets to, which the test context of one stack
// does not have. The test also makes segments itself, with an implementation
// of the signature that is not the one under test.

const (
	authNIC  = tcpip.NICID(1)
	authPort = 1234
	authMTU  = 1500
)

var (
	authAddr4 = [2]tcpip.Address{tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), tcpip.AddrFrom4([4]byte{10, 0, 0, 2})}
	authAddr6 = [2]tcpip.Address{tcpip.AddrFrom16([16]byte{0: 0xfd, 15: 1}), tcpip.AddrFrom16([16]byte{0: 0xfd, 15: 2})}

	// authPeer4 is the address of a peer that the test implements itself.
	authPeer4 = tcpip.AddrFrom4([4]byte{10, 0, 0, 9})
)

// authSegment is a TCP segment seen on the link.
type authSegment struct {
	// from is the index of the stack that sent it.
	from int
	// raw is the IP packet.
	raw      []byte
	src, dst tcpip.Address
	tcp      header.TCP // the header, with options
	payload  []byte
	auth     header.TCPAuthOption
	// delivered is true when the other stack has taken the packet.
	delivered bool
}

func (s authSegment) String() string {
	return fmt.Sprintf("%d: %v:%d > %v:%d [%v] seq %d ack %d len %d options % x", s.from, s.src, s.tcp.SourcePort(), s.dst, s.tcp.DestinationPort(), s.tcp.Flags(), s.tcp.SequenceNumber(), s.tcp.AckNumber(), len(s.payload), s.tcp.Options())
}

type authLink struct {
	t       *testing.T
	nicOpts []func(*channel.Endpoint)

	mu sync.Mutex
	// stacks and nics are the two ends of the link, and detach takes an end
	// off the link.
	stacks [2]*stack.Stack
	nics   [2]*channel.Endpoint
	detach [2]func()
	// filter, if set, sees every segment and says whether it is delivered.
	filter func(authSegment) bool
	seen   []authSegment
	// forwarded is the number of packets of each stack that the link has
	// delivered or dropped, and sentBefore the number of packets that the
	// stack had sent when it came on the link.
	forwarded, sentBefore [2]uint64
}

func newAuthStack(t *testing.T) *stack.Stack {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocolWithOptions(ipv6.Options{})},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	sack := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		t.Fatalf("SetTransportProtocolOption(SACK): %v", err)
	}
	return s
}

// addNIC gives s the interface, the addresses and the routes of end i of the
// link.
func (l *authLink) addNIC(s *stack.Stack, i int) *channel.Endpoint {
	l.t.Helper()
	// The queue has room for what a stack sends at once: the link loses
	// only what the filter of a test tells it to.
	nic := channel.New(1<<14, authMTU, "")
	for _, o := range l.nicOpts {
		o(nic)
	}
	if err := s.CreateNIC(authNIC, nic); err != nil {
		l.t.Fatalf("CreateNIC: %v", err)
	}
	for proto, addr := range map[tcpip.NetworkProtocolNumber]tcpip.Address{ipv4.ProtocolNumber: authAddr4[i], ipv6.ProtocolNumber: authAddr6[i]} {
		pa := tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: addr.WithPrefix()}
		if err := s.AddProtocolAddress(authNIC, pa, stack.AddressProperties{}); err != nil {
			l.t.Fatalf("AddProtocolAddress(%v): %v", addr, err)
		}
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: authNIC},
		{Destination: header.IPv6EmptySubnet, NIC: authNIC},
	})
	return nic
}

// attach makes s, with its interface nic, end i of the link.
func (l *authLink) attach(i int, s *stack.Stack, nic *channel.Endpoint) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	l.mu.Lock()
	l.stacks[i], l.nics[i] = s, nic
	l.forwarded[i], l.sentBefore[i] = 0, s.Stats().IP.PacketsSent.Value()
	l.detach[i] = func() {
		cancel()
		<-done
	}
	l.mu.Unlock()
	go func() {
		defer close(done)
		for {
			pkt := nic.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			b := bytes.Clone(v.AsSlice())
			v.Release()
			pkt.DecRef()
			l.forward(i, b)
		}
	}()
}

func newAuthLink(t *testing.T, nicOpts ...func(*channel.Endpoint)) *authLink {
	t.Helper()
	l := &authLink{t: t, nicOpts: nicOpts}
	for i := range l.stacks {
		s := newAuthStack(t)
		l.attach(i, s, l.addNIC(s, i))
	}
	t.Cleanup(func() {
		for _, detach := range l.detach {
			detach()
		}
		for _, s := range l.stacks {
			s.Destroy()
		}
	})
	return l
}

func parseAuthSegment(from int, b []byte) (authSegment, bool) {
	seg := authSegment{from: from, raw: b}
	var l4 []byte
	switch b[0] >> 4 {
	case 4:
		ip := header.IPv4(b)
		if ip.TransportProtocol() != header.TCPProtocolNumber {
			return seg, false
		}
		seg.src, seg.dst, l4 = ip.SourceAddress(), ip.DestinationAddress(), ip.Payload()
	case 6:
		ip := header.IPv6(b)
		if ip.NextHeader() != uint8(header.TCPProtocolNumber) {
			return seg, false
		}
		seg.src, seg.dst, l4 = ip.SourceAddress(), ip.DestinationAddress(), ip.Payload()
	}
	seg.tcp = header.TCP(l4)[:header.TCP(l4).DataOffset()]
	seg.payload = header.TCP(l4).Payload()
	seg.auth, _ = header.ParseTCPAuthOption(seg.tcp.Options())
	return seg, true
}

// forward takes a packet that stack from sent to the other stack.
func (l *authLink) forward(from int, b []byte) {
	defer func() {
		l.mu.Lock()
		l.forwarded[from]++
		l.mu.Unlock()
	}()
	seg, ok := parseAuthSegment(from, b)
	if !ok {
		l.inject(1-from, b)
		return
	}
	l.mu.Lock()
	n := len(l.seen)
	l.seen = append(l.seen, seg)
	deliver := l.filter == nil || l.filter(seg)
	l.mu.Unlock()
	if !deliver {
		return
	}
	l.inject(1-from, b)
	l.mu.Lock()
	l.seen[n].delivered = true
	l.mu.Unlock()
}

// waitForwarded waits until the link has delivered or dropped every packet
// that stack i has sent.
func (l *authLink) waitForwarded(i int) {
	l.t.Helper()
	waitFor(l.t, "the link to forward the packets of a stack", func() bool {
		sent := l.stacks[i].Stats().IP.PacketsSent.Value()
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.forwarded[i] == sent-l.sentBefore[i]
	})
}

// inject gives stack to a packet.
func (l *authLink) inject(to int, b []byte) {
	proto := ipv4.ProtocolNumber
	if b[0]>>4 == 6 {
		proto = ipv6.ProtocolNumber
	}
	l.mu.Lock()
	nic := l.nics[to]
	l.mu.Unlock()
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	nic.InjectInbound(proto, pkt)
	pkt.DecRef()
}

func (l *authLink) setFilter(f func(authSegment) bool) {
	l.mu.Lock()
	l.filter = f
	l.mu.Unlock()
}

func (l *authLink) segments() []authSegment {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]authSegment(nil), l.seen...)
}

// waitFor waits until cond is true.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !cond(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// waitSegment waits for a segment on the link that match accepts, among the
// segments after the first start segments, and returns it.
func (l *authLink) waitSegment(start int, what string, match func(authSegment) bool) authSegment {
	l.t.Helper()
	var found authSegment
	waitFor(l.t, what, func() bool {
		segs := l.segments()
		for _, seg := range segs[min(start, len(segs)):] {
			if match(seg) {
				found = seg
				return true
			}
		}
		return false
	})
	return found
}

// waitQuiet waits until each stack has the acknowledgment of all that it sent
// on the one connection of the link.
func (l *authLink) waitQuiet() {
	l.t.Helper()
	waitFor(l.t, "the stacks to acknowledge all data", func() bool {
		var end, acked [2]seqnum.Value
		for _, seg := range l.segments() {
			e := seqnum.Value(seg.tcp.SequenceNumber()).Add(seqnum.Size(len(seg.payload)))
			if seg.tcp.Flags().Intersects(header.TCPFlagSyn | header.TCPFlagFin) {
				e++
			}
			if end[seg.from].LessThan(e) || end[seg.from] == 0 {
				end[seg.from] = e
			}
			if seg.delivered && seg.tcp.Flags().Contains(header.TCPFlagAck) {
				acked[1-seg.from] = seqnum.Value(seg.tcp.AckNumber())
			}
		}
		return end == acked
	})
}

// last returns the last segment that stack from sent.
func (l *authLink) last(from int) authSegment {
	l.t.Helper()
	segs := l.segments()
	for i := len(segs) - 1; i >= 0; i-- {
		if segs[i].from == from {
			return segs[i]
		}
	}
	l.t.Fatalf("stack %d sent no segment", from)
	return authSegment{}
}

func (l *authLink) stats(i int) tcpip.TCPStats {
	return l.stacks[i].Stats().TCP
}

func (l *authLink) addr(i int, v6 bool) tcpip.Address {
	if v6 {
		return authAddr6[i]
	}
	return authAddr4[i]
}

func (l *authLink) setSynCookies(i int) {
	l.t.Helper()
	opt := tcpip.TCPAlwaysUseSynCookies(true)
	if err := l.stacks[i].SetTransportProtocolOption(tcp.ProtocolNumber, &opt); err != nil {
		l.t.Fatalf("SetTransportProtocolOption(%T): %v", opt, err)
	}
}

func netProto(v6 bool) tcpip.NetworkProtocolNumber {
	if v6 {
		return ipv6.ProtocolNumber
	}
	return ipv4.ProtocolNumber
}

type sockOpts []tcpip.SettableSocketOption

func (l *authLink) newEndpoint(i int, v6 bool, opts sockOpts) (tcpip.Endpoint, *waiter.Queue) {
	l.t.Helper()
	var wq waiter.Queue
	ep, err := l.stacks[i].NewEndpoint(tcp.ProtocolNumber, netProto(v6), &wq)
	if err != nil {
		l.t.Fatalf("NewEndpoint: %v", err)
	}
	for _, o := range opts {
		if err := ep.SetSockOpt(o); err != nil {
			l.t.Fatalf("SetSockOpt(%#v): %v", o, err)
		}
	}
	return ep, &wq
}

type authListener struct {
	ep tcpip.Endpoint
	wq *waiter.Queue
}

// listen makes stack i listen on authPort.
func (l *authLink) listen(i int, v6 bool, opts sockOpts) *authListener {
	l.t.Helper()
	ep, wq := l.newEndpoint(i, v6, opts)
	if err := ep.Bind(tcpip.FullAddress{Port: authPort}); err != nil {
		l.t.Fatalf("Bind: %v", err)
	}
	if err := ep.Listen(8); err != nil {
		l.t.Fatalf("Listen: %v", err)
	}
	l.t.Cleanup(ep.Close)
	return &authListener{ep: ep, wq: wq}
}

type authConn struct {
	*gonet.TCPConn
	ep tcpip.Endpoint
}

func (l *authLink) newConn(ep tcpip.Endpoint, wq *waiter.Queue) *authConn {
	c := &authConn{TCPConn: gonet.NewTCPConn(wq, ep), ep: ep}
	l.t.Cleanup(func() { c.Close() })
	return c
}

// connect starts a connection from stack i to remote. It returns a channel
// that gets an event when the handshake ends.
func (l *authLink) connect(i int, v6 bool, opts sockOpts, remote tcpip.FullAddress) (tcpip.Endpoint, *waiter.Queue, <-chan struct{}) {
	l.t.Helper()
	ep, wq := l.newEndpoint(i, v6, opts)
	if err := ep.Bind(tcpip.FullAddress{Addr: l.addr(i, v6)}); err != nil {
		l.t.Fatalf("Bind: %v", err)
	}
	entry, notify := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&entry)
	l.t.Cleanup(func() { wq.EventUnregister(&entry) })
	if err := ep.Connect(remote); err != nil {
		if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
			l.t.Fatalf("Connect(%+v): %v", remote, err)
		}
	}
	return ep, wq, notify
}

// dial opens a connection from stack i to the other stack's authPort.
func (l *authLink) dial(i int, v6 bool, opts sockOpts) *authConn {
	l.t.Helper()
	ep, wq, done := l.connect(i, v6, opts, tcpip.FullAddress{Addr: l.addr(1-i, v6), Port: authPort})
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		ep.Abort()
		l.t.Fatalf("the handshake did not end")
	}
	if err := ep.LastError(); err != nil {
		ep.Close()
		l.t.Fatalf("Connect: %v", err)
	}
	return l.newConn(ep, wq)
}

// accept takes a connection from ln, or returns nil if none comes in time.
func (l *authLink) accept(ln *authListener, timeout time.Duration) *authConn {
	l.t.Helper()
	entry, notify := waiter.NewChannelEntry(waiter.ReadableEvents)
	ln.wq.EventRegister(&entry)
	defer ln.wq.EventUnregister(&entry)
	deadline := time.After(timeout)
	for {
		ep, wq, err := ln.ep.Accept(nil)
		if _, ok := err.(*tcpip.ErrWouldBlock); ok {
			select {
			case <-notify:
				continue
			case <-deadline:
				return nil
			}
		}
		if err != nil {
			l.t.Fatalf("Accept: %v", err)
		}
		return l.newConn(ep, wq)
	}
}

// mustAccept takes a connection from ln.
func (l *authLink) mustAccept(ln *authListener) *authConn {
	l.t.Helper()
	c := l.accept(ln, 10*time.Second)
	if c == nil {
		l.t.Fatal("no connection was accepted")
	}
	return c
}

// noAccept checks that ln has no connection to accept.
func (l *authLink) noAccept(ln *authListener) {
	l.t.Helper()
	if c := l.accept(ln, 10*time.Millisecond); c != nil {
		l.t.Errorf("stack accepted a connection from %v", c.RemoteAddr())
	}
}

// transfer sends n bytes each way over a connection and checks that they
// arrive.
func transfer(t *testing.T, a, b net.Conn, n int) {
	t.Helper()
	var wg sync.WaitGroup
	for _, dir := range [][2]net.Conn{{a, b}, {b, a}} {
		data := make([]byte, n)
		for i := range data {
			data[i] = byte(i * 7)
		}
		want := sha256.Sum256(data)
		wg.Add(2)
		go func() {
			defer wg.Done()
			dir[0].SetWriteDeadline(time.Now().Add(20 * time.Second))
			if _, err := dir[0].Write(data); err != nil {
				t.Errorf("Write: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			got := make([]byte, n)
			dir[1].SetReadDeadline(time.Now().Add(20 * time.Second))
			if _, err := io.ReadFull(dir[1], got); err != nil {
				t.Errorf("Read: %v", err)
				return
			}
			if sha256.Sum256(got) != want {
				t.Errorf("the %d bytes that arrived are not the ones sent", n)
			}
		}()
	}
	wg.Wait()
}

// rawSegment is a segment that the test makes itself.
type rawSegment struct {
	src, dst tcpip.FullAddress
	seq, ack uint32
	flags    header.TCPFlags
	// opts is the options, without the option of a signature.
	opts    []byte
	payload []byte
}

// packet returns the IP packet of the segment. If key is not nil, the segment
// has the TCP MD5 signature of key.
func (r rawSegment) packet(key []byte) []byte {
	var opts []byte
	if key != nil {
		opts = append([]byte{header.TCPOptionNOP, header.TCPOptionNOP, header.TCPOptionMD5, header.TCPOptionMD5Length}, make([]byte, md5.Size)...)
	}
	opts = append(opts, r.opts...)
	for len(opts)%4 != 0 {
		opts = append(opts, header.TCPOptionNOP)
	}
	tcpLen := header.TCPMinimumSize + len(opts) + len(r.payload)
	var b []byte
	if r.src.Addr.Len() == header.IPv6AddressSize {
		b = make([]byte, header.IPv6MinimumSize+tcpLen)
		header.IPv6(b).Encode(&header.IPv6Fields{
			PayloadLength:     uint16(tcpLen),
			TransportProtocol: header.TCPProtocolNumber,
			HopLimit:          64,
			SrcAddr:           r.src.Addr,
			DstAddr:           r.dst.Addr,
		})
	} else {
		b = make([]byte, header.IPv4MinimumSize+tcpLen)
		ip := header.IPv4(b)
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(b)),
			TTL:         64,
			Protocol:    uint8(header.TCPProtocolNumber),
			SrcAddr:     r.src.Addr,
			DstAddr:     r.dst.Addr,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
	}
	h := header.TCP(b[len(b)-tcpLen:])
	h.Encode(&header.TCPFields{
		SrcPort:    r.src.Port,
		DstPort:    r.dst.Port,
		SeqNum:     r.seq,
		AckNum:     r.ack,
		DataOffset: uint8(header.TCPMinimumSize + len(opts)),
		Flags:      r.flags,
		WindowSize: 30000,
	})
	copy(h[header.TCPMinimumSize:], opts)
	copy(h[header.TCPMinimumSize+len(opts):], r.payload)
	if key != nil {
		copy(h[header.TCPMinimumSize+4:], md5Digest(key, r.src.Addr, r.dst.Addr, h, r.payload))
	}
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, r.src.Addr, r.dst.Addr, uint16(tcpLen))
	xsum = checksum.Checksum(r.payload, xsum)
	h.SetChecksum(^h.CalculateChecksum(xsum))
	return b
}

// rawFrom returns a segment with the addresses, ports, sequence numbers and
// flags of a segment seen on the link, and no options.
func rawFrom(seg authSegment) rawSegment {
	return rawSegment{
		src:   tcpip.FullAddress{Addr: seg.src, Port: seg.tcp.SourcePort()},
		dst:   tcpip.FullAddress{Addr: seg.dst, Port: seg.tcp.DestinationPort()},
		seq:   seg.tcp.SequenceNumber(),
		ack:   seg.tcp.AckNumber(),
		flags: seg.tcp.Flags(),
	}
}

// forge returns a copy of a segment seen on the link with the given flags and
// payload. The copy has the options of the segment, and so the signature of
// another segment, or no options if strip is set.
func forge(seg authSegment, flags header.TCPFlags, payload []byte, strip bool) []byte {
	r := rawFrom(seg)
	r.flags, r.payload = flags, payload
	if !strip {
		r.opts = seg.tcp.Options()
	}
	return r.packet(nil)
}

// md5Digest returns the TCP MD5 signature of a segment, per RFC 2385 section
// 2.0. It is the test's own implementation.
func md5Digest(key []byte, src, dst tcpip.Address, tcpHdr header.TCP, payload []byte) []byte {
	h := md5.New()
	h.Write(src.AsSlice())
	h.Write(dst.AsSlice())
	length := len(tcpHdr[:tcpHdr.DataOffset()]) + len(payload)
	if src.Len() == header.IPv4AddressSize {
		h.Write([]byte{0, uint8(header.TCPProtocolNumber)})
		h.Write(binary.BigEndian.AppendUint16(nil, uint16(length)))
	} else {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(length)))
		h.Write([]byte{0, 0, 0, uint8(header.TCPProtocolNumber)})
	}
	fixed := bytes.Clone(tcpHdr[:header.TCPMinimumSize])
	fixed[header.TCPChecksumOffset], fixed[header.TCPChecksumOffset+1] = 0, 0
	h.Write(fixed)
	h.Write(payload)
	h.Write(key)
	return h.Sum(nil)
}

// md5Signed returns a function that reports whether a segment seen on the
// link has the TCP MD5 signature of key.
func md5Signed(key string) func(authSegment) bool {
	return func(seg authSegment) bool {
		if seg.auth.Kind != header.TCPOptionMD5 {
			return false
		}
		got := seg.tcp.Options()[seg.auth.Offset+2:][:md5.Size]
		return bytes.Equal(got, md5Digest([]byte(key), seg.src, seg.dst, seg.tcp, seg.payload))
	}
}

// hasEOL reports whether options have an end-of-list option, or are not
// valid. The stack pads options with no-operation options, and so a zero is a
// byte that it did not write.
func hasEOL(opts []byte) bool {
	for i := 0; i < len(opts); {
		switch opts[i] {
		case header.TCPOptionEOL:
			return true
		case header.TCPOptionNOP:
			i++
		default:
			if i+1 >= len(opts) || opts[i+1] < 2 {
				return true
			}
			i += int(opts[i+1])
		}
	}
	return false
}

const md5Key = "secret"

func md5Opt(addr tcpip.Address, bits int, key string) *tcpip.TCPMD5SigOption {
	return &tcpip.TCPMD5SigOption{Prefix: tcpip.AddressWithPrefix{Address: addr, PrefixLen: bits}, Key: []byte(key)}
}

// md5Keys returns the socket options that give stack i a TCP MD5 key for the
// other stack.
func md5Keys(i int) sockOpts {
	return sockOpts{md5Opt(authAddr4[1-i], 32, md5Key)}
}

// md5Dropped returns the number of segments that a stack dropped for the TCP
// MD5 option.
func md5Dropped(s tcpip.TCPStats) uint64 {
	return s.MD5Failure.Value() + s.MD5NotFound.Value()
}

func md5NotFound(s tcpip.TCPStats) *tcpip.StatCounter { return s.MD5NotFound }
func md5Failure(s tcpip.TCPStats) *tcpip.StatCounter  { return s.MD5Failure }

// authConnectTest is a kind of key for testAuthConnect.
type authConnectTest struct {
	name string
	// kind is the kind of the option that each segment has.
	kind uint8
	// optLen is the value of the length field of the option.
	optLen int
	// keys returns the socket options that give stack i the key for peer.
	keys func(i int, peer tcpip.Address) sockOpts
	// signed reports whether a segment has a correct signature. It is nil if
	// the test has no implementation of the signature.
	signed func(authSegment) bool
	// dropped returns the number of segments that a stack dropped for their
	// signature.
	dropped func(tcpip.TCPStats) uint64
}

// testAuthConnect opens a connection with each kind of key, and sends data
// both ways over a link that loses segments.
func testAuthConnect(t *testing.T, tests []authConnectTest) {
	for _, test := range tests {
		for _, link := range []struct {
			name string
			// v6 is true if the stacks use IPv6.
			v6 bool
			// cookies is true if stack 1 answers a SYN with a SYN cookie,
			// which it does not do for a peer that has a key.
			cookies bool
			// dualStack is true if stack 1 accepts the IPv4 connection on
			// an IPv6 endpoint.
			dualStack bool
			// gso is true if the interfaces segment for the stack.
			gso bool
			// noSACK is true if the stacks do not use SACK.
			noSACK bool
		}{
			{name: "IPv4"},
			{name: "IPv6", v6: true},
			{name: "IPv4/SynCookies", cookies: true},
			{name: "IPv6/SynCookies", v6: true, cookies: true},
			{name: "DualStack", dualStack: true},
			{name: "HostGSO", gso: true},
			{name: "NoSACK", noSACK: true},
		} {
			t.Run(test.name+"/"+link.name, func(t *testing.T) {
				t.Parallel()
				var nicOpts []func(*channel.Endpoint)
				if link.gso {
					nicOpts = append(nicOpts, func(nic *channel.Endpoint) { nic.SupportedGSOKind = stack.HostGSOSupported })
				}
				l := newAuthLink(t, nicOpts...)
				if link.cookies {
					l.setSynCookies(1)
				}
				if link.noSACK {
					for _, s := range l.stacks {
						sack := tcpip.TCPSACKEnabled(false)
						if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
							t.Fatalf("SetTransportProtocolOption(%T): %v", sack, err)
						}
					}
				}
				listenerKeys := test.keys(1, l.addr(0, link.v6))
				if link.dualStack {
					// An IPv6 endpoint has the peer as an IPv4-mapped
					// address.
					mapped := tcpip.AddrFrom16([16]byte{10: 0xff, 11: 0xff})
					b := mapped.As16()
					copy(b[12:], authAddr4[0].AsSlice())
					listenerKeys = test.keys(1, tcpip.AddrFrom16(b))
				}
				ln := l.listen(1, link.v6 || link.dualStack, listenerKeys)
				c := l.dial(0, link.v6, test.keys(0, l.addr(1, link.v6)))
				s := l.mustAccept(ln)

				// Lose one data segment in 23, each way, the first time
				// that it is sent.
				var n [2]int
				sent := [2]map[uint32]bool{{}, {}}
				l.setFilter(func(seg authSegment) bool {
					seq := seg.tcp.SequenceNumber()
					if len(seg.payload) == 0 || sent[seg.from][seq] {
						return true
					}
					sent[seg.from][seq] = true
					n[seg.from]++
					return n[seg.from]%23 != 0
				})
				transfer(t, c, s, 300<<10)
				l.setFilter(nil)
				c.Close()
				s.Close()

				segs := l.segments()
				var sacks int
				for _, seg := range segs {
					if seg.auth.Kind != test.kind {
						t.Fatalf("segment without the option of kind %d: %v", test.kind, seg)
					}
					if seg.auth.Length != test.optLen {
						t.Fatalf("segment with an option of length %d, want %d: %v", seg.auth.Length, test.optLen, seg)
					}
					if test.signed != nil && !test.signed(seg) {
						t.Fatalf("segment with a wrong signature: %v", seg)
					}
					if hasEOL(seg.tcp.Options()) {
						t.Fatalf("segment with options that the stack did not write: %v", seg)
					}
					if len(seg.payload) > authMTU {
						t.Fatalf("segment that is larger than the MTU: %v", seg)
					}
					if len(seg.tcp.ParsedOptions().SACKBlocks) != 0 {
						sacks++
					}
				}
				// A SYN with a signature asks for SACK and not for
				// timestamps, or for timestamps if the stack does not use
				// SACK.
				synOpts := header.ParseSynOptions(segs[0].tcp.Options(), false)
				if synOpts.TS != link.noSACK || synOpts.SACKPermitted == link.noSACK {
					t.Errorf("SYN has timestamp %t and SACK permitted %t, want %t and %t: %v", synOpts.TS, synOpts.SACKPermitted, link.noSACK, !link.noSACK, segs[0])
				}
				var retransmits uint64
				for i := range l.stacks {
					st := l.stats(i)
					retransmits += st.Retransmits.Value()
					if v := test.dropped(st); v != 0 {
						t.Errorf("stack %d dropped %d segments for their signature", i, v)
					}
				}
				if retransmits == 0 {
					t.Errorf("no segment was retransmitted, so the test did not cover loss")
				}
				if (sacks == 0) != link.noSACK {
					t.Errorf("%d segments had SACK blocks, want none: %t", sacks, link.noSACK)
				}
				if got := l.stats(1).ListenOverflowSynCookieSent.Value(); got != 0 {
					t.Errorf("stack 1 sent %d SYN cookies to a peer that has a key", got)
				}
			})
		}
	}
}

func TestMD5Connect(t *testing.T) {
	testAuthConnect(t, []authConnectTest{
		{
			name:   "HostKey",
			kind:   header.TCPOptionMD5,
			optLen: header.TCPOptionMD5Length,
			keys: func(_ int, peer tcpip.Address) sockOpts {
				return sockOpts{md5Opt(peer, authAddress(peer).BitLen(), md5Key)}
			},
			signed:  md5Signed(md5Key),
			dropped: md5Dropped,
		},
		{
			// The key of the longest prefix applies.
			name:   "PrefixKeys",
			kind:   header.TCPOptionMD5,
			optLen: header.TCPOptionMD5Length,
			keys: func(_ int, peer tcpip.Address) sockOpts {
				return sockOpts{md5Opt(peer, 0, "another secret"), md5Opt(peer, 24, md5Key)}
			},
			signed:  md5Signed(md5Key),
			dropped: md5Dropped,
		},
	})
}

// authAddress returns addr, or the IPv4 address that it maps.
func authAddress(addr tcpip.Address) tcpip.Address {
	if a4 := addr.To4(); a4.Len() != 0 {
		return a4
	}
	return addr
}

// authMismatchTest is a pair of keys with which testAuthMismatch expects no
// connection.
type authMismatchTest struct {
	name string
	// dialer and listener are the socket options of stack 0, which opens the
	// connection, and of stack 1.
	dialer, listener sockOpts
	// counter returns the counter that counts the segment that a stack
	// drops: the SYN at stack 1, or the SYN-ACK at stack 0.
	counter func(l *authLink) *tcpip.StatCounter
	// answered is true if stack 1 answers the SYN. It does if it has no key
	// for stack 0.
	answered bool
}

// testAuthMismatch checks that stack 0 does not open a connection to stack
// 1, with and without SYN cookies.
func testAuthMismatch(t *testing.T, tests []authMismatchTest) {
	for _, test := range tests {
		for _, cookies := range []bool{false, true} {
			name := test.name
			if cookies {
				name += "/SynCookies"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				l := newAuthLink(t)
				if cookies {
					l.setSynCookies(1)
				}
				ln := l.listen(1, false, test.listener)
				ep, _, done := l.connect(0, false, test.dialer, tcpip.FullAddress{Addr: authAddr4[1], Port: authPort})
				defer ep.Abort()
				waitFor(t, "a stack to drop a segment", func() bool { return test.counter(l).Value() != 0 })
				select {
				case <-done:
					t.Errorf("the handshake of stack 0 ended: %v", ep.LastError())
				default:
				}
				l.noAccept(ln)
				for _, seg := range l.segments() {
					if seg.from == 1 && !test.answered {
						t.Errorf("stack 1 sent %v", seg)
					}
				}
			})
		}
	}
}

func TestMD5Mismatch(t *testing.T) {
	atListener := func(c func(tcpip.TCPStats) *tcpip.StatCounter) func(*authLink) *tcpip.StatCounter {
		return func(l *authLink) *tcpip.StatCounter { return c(l.stats(1)) }
	}
	atDialer := func(c func(tcpip.TCPStats) *tcpip.StatCounter) func(*authLink) *tcpip.StatCounter {
		return func(l *authLink) *tcpip.StatCounter { return c(l.stats(0)) }
	}
	testAuthMismatch(t, []authMismatchTest{
		{
			name:     "WrongKey",
			dialer:   sockOpts{md5Opt(authAddr4[1], 32, md5Key)},
			listener: sockOpts{md5Opt(authAddr4[0], 32, "another secret")},
			counter:  atListener(md5Failure),
		},
		{
			name:     "NoSignature",
			listener: sockOpts{md5Opt(authAddr4[0], 32, md5Key)},
			counter:  atListener(md5NotFound),
		},
		{
			// An endpoint without a key for the peer ignores the option.
			// The peer drops the answer, which has no signature.
			name:     "NoKey",
			dialer:   sockOpts{md5Opt(authAddr4[1], 32, md5Key)},
			counter:  atDialer(md5NotFound),
			answered: true,
		},
		{
			name:     "KeyForAnotherPeer",
			dialer:   sockOpts{md5Opt(authAddr4[1], 32, md5Key)},
			listener: sockOpts{md5Opt(authPeer4, 32, md5Key)},
			counter:  atDialer(md5NotFound),
			answered: true,
		},
	})
}

// authForgeTest is a kind of key for testAuthForgedSegments.
type authForgeTest struct {
	// keys returns the socket options that give stack i the key for the
	// other stack.
	keys func(i int) sockOpts
	// unsigned and tampered return the numbers of segments that a stack
	// dropped: segments without the option, and segments with a wrong
	// signature.
	unsigned, tampered func(tcpip.TCPStats) uint64
}

// authDrops is the numbers of segments that a stack dropped: segments without
// the option, and segments with a wrong signature.
type authDrops struct {
	unsigned, tampered uint64
}

// drops returns the numbers of segments that stack i dropped.
func (test *authForgeTest) drops(l *authLink, i int) authDrops {
	st := l.stats(i)
	return authDrops{unsigned: test.unsigned(st), tampered: test.tampered(st)}
}

// expectDrops waits until stack i has dropped want more segments than before,
// and checks that it has dropped no other segments.
func (test *authForgeTest) expectDrops(l *authLink, i int, before, want authDrops) {
	l.t.Helper()
	var got authDrops
	waitFor(l.t, "a stack to drop segments", func() bool {
		now := test.drops(l, i)
		got = authDrops{unsigned: now.unsigned - before.unsigned, tampered: now.tampered - before.tampered}
		return got.unsigned >= want.unsigned && got.tampered >= want.tampered
	})
	if got != want {
		l.t.Errorf("stack %d dropped %+v, want %+v", i, got, want)
	}
}

// testAuthForgedSegments checks that segments without the key have no effect
// on an endpoint, when they have the addresses, ports and sequence numbers of
// its connection.
func testAuthForgedSegments(t *testing.T, test authForgeTest) {
	remote := tcpip.FullAddress{Addr: authAddr4[1], Port: authPort}

	t.Run("Established", func(t *testing.T) {
		l := newAuthLink(t)
		ln := l.listen(1, false, test.keys(1))
		c := l.dial(0, false, test.keys(0))
		s := l.mustAccept(ln)
		transfer(t, c, s, 1000)

		// The last segment from stack 0 has the sequence numbers of its
		// next segment.
		last := l.last(0)
		before := test.drops(l, 1)
		// A reset and data without the option, then with the signature of
		// another segment.
		l.inject(1, forge(last, header.TCPFlagRst|header.TCPFlagAck, nil, true))
		l.inject(1, forge(last, header.TCPFlagAck|header.TCPFlagPsh, []byte("forged"), true))
		l.inject(1, forge(last, header.TCPFlagRst|header.TCPFlagAck, nil, false))
		l.inject(1, forge(last, header.TCPFlagAck|header.TCPFlagPsh, []byte("forged"), false))
		// A SYN, which an endpoint answers with a challenge ACK.
		l.inject(1, forge(last, header.TCPFlagSyn, nil, true))

		// The connection is open, and does not have the forged data.
		transfer(t, c, s, 1000)
		test.expectDrops(l, 1, before, authDrops{unsigned: 3, tampered: 2})
	})

	t.Run("SynSent", func(t *testing.T) {
		l := newAuthLink(t)
		ln := l.listen(1, false, test.keys(1))
		// The SYN does not reach stack 1.
		l.setFilter(func(authSegment) bool { return false })
		ep, wq, done := l.connect(0, false, test.keys(0), remote)
		c := l.newConn(ep, wq)
		syn := l.waitSegment(0, "a SYN", func(seg authSegment) bool { return seg.from == 0 && seg.tcp.Flags() == header.TCPFlagSyn })

		// A SYN-ACK and a reset that answer the SYN, without the option
		// and with the signature of the SYN.
		before := test.drops(l, 0)
		answer := rawSegment{
			src: tcpip.FullAddress{Addr: syn.dst, Port: syn.tcp.DestinationPort()},
			dst: tcpip.FullAddress{Addr: syn.src, Port: syn.tcp.SourcePort()},
			seq: 1000,
			ack: syn.tcp.SequenceNumber() + 1,
		}
		for _, flags := range []header.TCPFlags{header.TCPFlagSyn | header.TCPFlagAck, header.TCPFlagRst | header.TCPFlagAck} {
			answer.flags, answer.opts = flags, nil
			l.inject(0, answer.packet(nil))
			answer.opts = syn.tcp.Options()
			l.inject(0, answer.packet(nil))
		}
		test.expectDrops(l, 0, before, authDrops{unsigned: 2, tampered: 2})
		select {
		case <-done:
			t.Fatalf("the handshake ended: %v", ep.LastError())
		default:
		}
		if got := tcp.EndpointState(ep.State()); got != tcp.StateSynSent {
			t.Errorf("endpoint state is %v, want %v", got, tcp.StateSynSent)
		}

		// The SYN reaches stack 1, and the connection opens.
		l.setFilter(nil)
		l.inject(1, syn.raw)
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("the handshake did not end")
		}
		if err := ep.LastError(); err != nil {
			t.Fatalf("Connect: %v", err)
		}
		transfer(t, c, l.mustAccept(ln), 1000)
	})

	t.Run("SynRcvd", func(t *testing.T) {
		l := newAuthLink(t)
		ln := l.listen(1, false, test.keys(1))
		// Of the segments of stack 0, only the SYN reaches stack 1.
		l.setFilter(func(seg authSegment) bool { return seg.from == 1 || seg.tcp.Flags() == header.TCPFlagSyn })
		c := l.dial(0, false, test.keys(0))
		ack := l.waitSegment(0, "the ACK of the SYN-ACK", func(seg authSegment) bool { return seg.from == 0 && seg.tcp.Flags() == header.TCPFlagAck })

		// The ACK that completes the handshake, and a reset, without the
		// option. Then the ACK with data, with the signature of the ACK.
		before := test.drops(l, 1)
		l.inject(1, forge(ack, header.TCPFlagAck, nil, true))
		l.inject(1, forge(ack, header.TCPFlagRst, nil, true))
		l.inject(1, forge(ack, header.TCPFlagAck, []byte("forged"), false))
		test.expectDrops(l, 1, before, authDrops{unsigned: 2, tampered: 1})
		l.noAccept(ln)

		// The ACK reaches stack 1, and the connection opens.
		l.setFilter(nil)
		l.inject(1, ack.raw)
		transfer(t, c, l.mustAccept(ln), 1000)
	})

	t.Run("TimeWait", func(t *testing.T) {
		l := newAuthLink(t)
		timeWait := tcpip.TCPTimeWaitTimeoutOption(time.Minute)
		if err := l.stacks[0].SetTransportProtocolOption(tcp.ProtocolNumber, &timeWait); err != nil {
			t.Fatalf("SetTransportProtocolOption(%T): %v", timeWait, err)
		}
		ln := l.listen(1, false, test.keys(1))
		c := l.dial(0, false, test.keys(0))
		s := l.mustAccept(ln)
		transfer(t, c, s, 1000)

		// Stack 0 closes first.
		c.Close()
		waitFor(t, "the FIN of stack 0 to arrive", func() bool { return tcp.EndpointState(s.ep.State()) == tcp.StateCloseWait })
		s.Close()
		waitFor(t, "the TIME-WAIT state", func() bool { return tcp.EndpointState(c.ep.State()) == tcp.StateTimeWait })

		// A reset, and a SYN that starts a new connection, without the
		// option. The sequence number after the FIN of stack 1 is in the
		// window of stack 0.
		fin := l.waitSegment(0, "the FIN of stack 1", func(seg authSegment) bool {
			return seg.from == 1 && seg.tcp.Flags().Contains(header.TCPFlagFin)
		})
		next := rawFrom(fin)
		next.seq++
		before := test.drops(l, 0)
		next.flags = header.TCPFlagRst
		l.inject(0, next.packet(nil))
		next.flags, next.seq = header.TCPFlagSyn, next.seq+1000
		l.inject(0, next.packet(nil))
		test.expectDrops(l, 0, before, authDrops{unsigned: 2})
		if got := tcp.EndpointState(c.ep.State()); got != tcp.StateTimeWait {
			t.Errorf("endpoint state is %v, want %v", got, tcp.StateTimeWait)
		}
	})

	// A connection whose peer is silent ends by its keepalive timer, also
	// when segments without the key arrive.
	t.Run("Keepalive", func(t *testing.T) {
		l := newAuthLink(t)
		ln := l.listen(1, false, test.keys(1))
		c := l.dial(0, false, test.keys(0))
		s := l.mustAccept(ln)
		transfer(t, c, s, 1000)

		// The keepalive timer runs when the peer has acknowledged all data.
		l.waitQuiet()
		l.setFilter(func(authSegment) bool { return false })
		idle, interval := tcpip.KeepaliveIdleOption(100*time.Millisecond), tcpip.KeepaliveIntervalOption(100*time.Millisecond)
		for _, o := range []tcpip.SettableSocketOption{&idle, &interval} {
			if err := c.ep.SetSockOpt(o); err != nil {
				t.Fatalf("SetSockOpt(%T): %v", o, err)
			}
		}
		if err := c.ep.SetSockOptInt(tcpip.KeepaliveCountOption, 3); err != nil {
			t.Fatalf("SetSockOptInt(KeepaliveCountOption): %v", err)
		}
		c.ep.SocketOptions().SetKeepAlive(true)

		before := test.drops(l, 0)
		ack := forge(l.last(1), header.TCPFlagAck, nil, true)
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				case <-time.After(10 * time.Millisecond):
					l.inject(0, ack)
				}
			}
		}()
		defer func() {
			close(stop)
			wg.Wait()
		}()
		waitFor(t, "the connection to end", func() bool { return tcp.EndpointState(c.ep.State()) == tcp.StateError })
		if test.drops(l, 0).unsigned == before.unsigned {
			t.Errorf("stack 0 dropped no segment, so the test did not cover segments without the key")
		}
	})
}

func TestMD5ForgedSegments(t *testing.T) {
	testAuthForgedSegments(t, authForgeTest{
		keys:     md5Keys,
		unsigned: func(s tcpip.TCPStats) uint64 { return s.MD5NotFound.Value() },
		tampered: func(s tcpip.TCPStats) uint64 { return s.MD5Failure.Value() },
	})
}

// testAuthReplay checks that the segments of a connection that has ended do
// not make a connection when another party sends them again. keys returns
// the socket options of stack i.
func testAuthReplay(t *testing.T, keys func(i int) sockOpts) {
	for _, test := range []struct {
		name string
		// cookies is true if stack 1 answers a SYN with a SYN cookie. The
		// initial sequence number of a cookie follows from the SYN, and so
		// would be the one of the connection that ended.
		cookies bool
		// withSYN is true if the segments that are sent again have the SYN.
		withSYN bool
	}{
		{name: "WithSYN", withSYN: true},
		{name: "WithoutSYN"},
		{name: "SynCookies/WithSYN", cookies: true, withSYN: true},
		{name: "SynCookies/WithoutSYN", cookies: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			l := newAuthLink(t)
			if test.cookies {
				l.setSynCookies(1)
			}
			ln := l.listen(1, false, keys(1))
			c := l.dial(0, false, keys(0))
			s := l.mustAccept(ln)
			transfer(t, c, s, 1000)
			l.waitQuiet()
			recorded := l.segments()

			// Stack 0 closes first, and so stack 1 has no endpoint for the
			// connection when it has closed.
			c.Close()
			waitFor(t, "the FIN of stack 0 to arrive", func() bool { return tcp.EndpointState(s.ep.State()) == tcp.StateCloseWait })
			s.Close()
			waitFor(t, "the endpoint of stack 1 to close", func() bool { return tcp.EndpointState(s.ep.State()) == tcp.StateClose })

			// Stack 0 sees nothing of what follows. Stack 1 answers each
			// segment that is not a SYN with a reset, or drops it.
			l.setFilter(func(authSegment) bool { return false })
			refused := func() uint64 {
				return l.stats(1).ResetsSent.Value() + l.stacks[1].Stats().DroppedPackets.Value()
			}
			before := refused()
			var want uint64
			for _, seg := range recorded {
				syn := seg.tcp.Flags().Contains(header.TCPFlagSyn)
				if seg.from != 0 || seg.tcp.Flags().Contains(header.TCPFlagFin) || (syn && !test.withSYN) {
					continue
				}
				l.inject(1, seg.raw)
				if !syn {
					want++
				}
			}
			waitFor(t, "stack 1 to refuse the segments", func() bool { return refused()-before >= want })
			l.noAccept(ln)
		})
	}
}

func TestMD5Replay(t *testing.T) {
	testAuthReplay(t, md5Keys)
}

// testAuthSynFlood checks that a peer that has a key opens a connection, and
// gets no SYN cookie, when SYNs from other addresses have taken the places
// for handshakes of the listening endpoint. keys returns the socket options
// of stack i.
func testAuthSynFlood(t *testing.T, keys func(i int) sockOpts) {
	l := newAuthLink(t)
	ln := l.listen(1, false, keys(1))
	syn := rawSegment{
		src:   tcpip.FullAddress{Addr: authPeer4, Port: 5000},
		dst:   tcpip.FullAddress{Addr: authAddr4[1], Port: authPort},
		seq:   100,
		flags: header.TCPFlagSyn,
	}
	const flood = 16
	for range flood {
		syn.src.Port++
		l.inject(1, syn.packet(nil))
	}
	// Stack 1 has answered each of the SYNs, some of them with a SYN cookie.
	waitFor(t, "stack 1 to answer the SYNs", func() bool {
		answered := make(map[uint16]bool)
		for _, seg := range l.segments() {
			if seg.from == 1 && seg.dst == authPeer4 {
				answered[seg.tcp.DestinationPort()] = true
			}
		}
		return len(answered) == flood
	})
	cookiesSent := l.stats(1).ListenOverflowSynCookieSent
	before := cookiesSent.Value()
	if before == 0 {
		t.Fatalf("stack 1 sent no SYN cookie, so the SYNs did not take the places for handshakes")
	}

	c := l.dial(0, false, keys(0))
	s := l.mustAccept(ln)
	if got := cookiesSent.Value() - before; got != 0 {
		t.Errorf("stack 1 sent %d SYN cookies to a peer that has a key", got)
	}
	transfer(t, c, s, 1000)
}

func TestMD5SynFlood(t *testing.T) {
	testAuthSynFlood(t, md5Keys)
}

func isReset(err error) bool {
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Err.Error() == (&tcpip.ErrConnectionReset{}).String()
}

// testAuthReset checks that the peer accepts the reset of a connection that
// has signatures. keys returns the socket options of stack i.
func testAuthReset(t *testing.T, keys func(i int) sockOpts) {
	l := newAuthLink(t)
	ln := l.listen(1, false, keys(1))
	c := l.dial(0, false, keys(0))
	s := l.mustAccept(ln)
	transfer(t, c, s, 1000)
	c.ep.Abort()
	s.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := s.Read(make([]byte, 1)); !isReset(err) {
		t.Errorf("Read after the peer aborted: %v, want a connection reset", err)
	}
}

func TestMD5Reset(t *testing.T) {
	testAuthReset(t, md5Keys)
}

// authLostConnectionTest is a case for testAuthResetForLostConnection.
type authLostConnectionTest struct {
	name string
	// keys returns the socket options of the connection at stack i.
	keys func(i int) sockOpts
	// listener is the socket options of the endpoint with which stack 0
	// listens on the port.
	listener sockOpts
	// sent is true if stack 0 answers a segment of the connection with a
	// reset, and accepted is true if stack 1 accepts the reset.
	sent, accepted bool
}

// testAuthResetForLostConnection has stack 0 lose a connection that it opened,
// and checks whether it resets the connection when stack 1 sends data. Both
// stacks listen on the port.
func testAuthResetForLostConnection(t *testing.T, tests []authLostConnectionTest) {
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			l := newAuthLink(t)
			ln := l.listen(1, false, test.keys(1))
			l.listen(0, false, test.listener)
			c := l.dial(0, false, test.keys(0))
			s := l.mustAccept(ln)
			transfer(t, c, s, 1000)

			// Stack 0 has every segment of stack 1 before it aborts the
			// connection. It answers a segment that arrives later with a
			// reset that has the signature of the connection.
			l.waitQuiet()
			l.waitForwarded(1)

			// Stack 0 aborts the connection, and its reset does not
			// reach stack 1.
			isResetFrom0 := func(seg authSegment) bool { return seg.from == 0 && seg.tcp.Flags().Contains(header.TCPFlagRst) }
			l.setFilter(func(seg authSegment) bool { return !isResetFrom0(seg) })
			c.ep.Abort()
			l.waitForwarded(0)
			l.setFilter(nil)
			start := len(l.segments())
			resets := l.stats(0).ResetsSent.Value()
			dropped := l.stacks[1].Stats().DroppedPackets.Value()

			if _, err := s.Write([]byte("data")); err != nil {
				t.Fatalf("Write: %v", err)
			}
			// Stack 0 answers the segment before it returns from the
			// delivery.
			l.waitSegment(start, "stack 0 to take the data", func(seg authSegment) bool {
				return seg.from == 1 && len(seg.payload) != 0 && seg.delivered
			})
			if got := l.stats(0).ResetsSent.Value() - resets; (got != 0) != test.sent {
				t.Fatalf("stack 0 sent %d resets, want a reset: %t", got, test.sent)
			}
			if !test.sent {
				return
			}
			l.waitSegment(start, "stack 1 to take the reset", func(seg authSegment) bool {
				return isResetFrom0(seg) && seg.delivered
			})
			if test.accepted {
				s.SetReadDeadline(time.Now().Add(10 * time.Second))
				if _, err := s.Read(make([]byte, 1)); !isReset(err) {
					t.Errorf("Read at stack 1: %v, want a connection reset", err)
				}
			} else {
				waitFor(t, "stack 1 to drop the reset", func() bool { return l.stacks[1].Stats().DroppedPackets.Value() != dropped })
				if got := tcp.EndpointState(s.ep.State()); got != tcp.StateEstablished {
					t.Errorf("endpoint state at stack 1 is %v, want %v", got, tcp.StateEstablished)
				}
			}
		})
	}
}

// TestMD5ResetForLostConnection checks that a stack resets a connection that
// it opened and lost, with the TCP MD5 key that its listening endpoint has for
// the peer.
func TestMD5ResetForLostConnection(t *testing.T) {
	noKeys := func(int) sockOpts { return nil }
	testAuthResetForLostConnection(t, []authLostConnectionTest{
		{name: "Key", keys: md5Keys, listener: md5Keys(0), sent: true, accepted: true},
		{name: "NoKeys", keys: noKeys, sent: true, accepted: true},
		// The reset has no signature.
		{name: "ListenerWithoutKey", keys: md5Keys, sent: true},
		{name: "ListenerWithKeyForAnotherPeer", keys: md5Keys, listener: sockOpts{md5Opt(authPeer4, 32, md5Key)}, sent: true},
		// The segment does not have the signature of the key.
		{name: "ListenerWithAnotherKey", keys: md5Keys, listener: sockOpts{md5Opt(authAddr4[1], 32, "another secret")}},
		// A segment without the option gets a reset without a signature.
		{name: "ConnectionWithoutKey", keys: noKeys, listener: md5Keys(0), sent: true, accepted: true},
	})
}

// TestMD5Options checks the values and the endpoint states that
// tcpip.TCPMD5SigOption accepts.
func TestMD5Options(t *testing.T) {
	l := newAuthLink(t)
	peer := authAddr4[1]
	ep, _ := l.newEndpoint(0, false, nil)
	defer ep.Close()

	for _, test := range []struct {
		name    string
		opt     *tcpip.TCPMD5SigOption
		wantErr tcpip.Error
	}{
		{name: "a key", opt: md5Opt(peer, 32, md5Key)},
		{name: "a key that replaces a key", opt: md5Opt(peer, 32, "another secret")},
		{name: "a key for a prefix", opt: md5Opt(peer, 0, md5Key)},
		{name: "a key of the maximum length", opt: md5Opt(authAddr6[1], 64, string(make([]byte, tcpip.TCPMD5SigMaxKeyLen)))},
		{name: "a key that is too long", opt: md5Opt(peer, 32, string(make([]byte, tcpip.TCPMD5SigMaxKeyLen+1))), wantErr: &tcpip.ErrInvalidOptionValue{}},
		{name: "a prefix longer than the address", opt: md5Opt(peer, 33, md5Key), wantErr: &tcpip.ErrInvalidOptionValue{}},
		{name: "a negative prefix length", opt: md5Opt(peer, -1, md5Key), wantErr: &tcpip.ErrInvalidOptionValue{}},
		{name: "no address", opt: md5Opt(tcpip.Address{}, 0, md5Key), wantErr: &tcpip.ErrInvalidOptionValue{}},
		{name: "the removal of a key that is not set", opt: md5Opt(peer, 24, ""), wantErr: &tcpip.ErrNoSuchFile{}},
		{name: "the removal of a key", opt: md5Opt(peer, 32, "")},
		{name: "the removal of a key that was removed", opt: md5Opt(peer, 32, ""), wantErr: &tcpip.ErrNoSuchFile{}},
	} {
		if diff := cmp.Diff(test.wantErr, ep.SetSockOpt(test.opt)); diff != "" {
			t.Errorf("SetSockOpt with %s: unexpected error (-want +got):\n%s", test.name, diff)
		}
	}

	// A listening endpoint takes a key, and a connection does not.
	ln := l.listen(1, false, nil)
	if err := ln.ep.SetSockOpt(md5Opt(authPeer4, 32, md5Key)); err != nil {
		t.Errorf("SetSockOpt on a listening endpoint: %v", err)
	}
	c := l.dial(0, false, nil)
	s := l.mustAccept(ln)
	for _, ep := range []tcpip.Endpoint{c.ep, s.ep} {
		if diff := cmp.Diff(&tcpip.ErrInvalidEndpointState{}, ep.SetSockOpt(md5Opt(peer, 32, md5Key))); diff != "" {
			t.Errorf("SetSockOpt on a connection: unexpected error (-want +got):\n%s", diff)
		}
	}
}

// TestMD5KeyChange checks that a key that a listening endpoint gets applies
// to the connections that start after it.
func TestMD5KeyChange(t *testing.T) {
	t.Run("Replaced", func(t *testing.T) {
		l := newAuthLink(t)
		ln := l.listen(1, false, md5Keys(1))
		c := l.dial(0, false, md5Keys(0))
		s := l.mustAccept(ln)

		const newKey = "new secret"
		if err := ln.ep.SetSockOpt(md5Opt(authAddr4[0], 32, newKey)); err != nil {
			t.Fatalf("SetSockOpt: %v", err)
		}
		// The connection keeps its key.
		transfer(t, c, s, 1000)

		// A new connection needs the new key.
		ep, _, done := l.connect(0, false, md5Keys(0), tcpip.FullAddress{Addr: authAddr4[1], Port: authPort})
		waitFor(t, "stack 1 to drop the SYN", func() bool { return l.stats(1).MD5Failure.Value() != 0 })
		select {
		case <-done:
			t.Errorf("the handshake with the old key ended: %v", ep.LastError())
		default:
		}
		ep.Abort()
		c2 := l.dial(0, false, sockOpts{md5Opt(authAddr4[1], 32, newKey)})
		transfer(t, c2, l.mustAccept(ln), 1000)
	})

	// A connection whose handshake is in progress does not complete when
	// the listening endpoint gets a key for the peer: the peer did not sign
	// the SYN.
	t.Run("AddedDuringHandshake", func(t *testing.T) {
		l := newAuthLink(t)
		ln := l.listen(1, false, nil)
		peer := rawSegment{
			src:   tcpip.FullAddress{Addr: authPeer4, Port: 4321},
			dst:   tcpip.FullAddress{Addr: authAddr4[1], Port: authPort},
			seq:   100,
			flags: header.TCPFlagSyn,
		}
		l.inject(1, peer.packet(nil))
		synAck := l.waitSegment(0, "a SYN-ACK", func(seg authSegment) bool {
			return seg.from == 1 && seg.tcp.Flags() == header.TCPFlagSyn|header.TCPFlagAck
		})
		if err := ln.ep.SetSockOpt(md5Opt(authPeer4, 32, md5Key)); err != nil {
			t.Fatalf("SetSockOpt: %v", err)
		}

		// The ACK does not complete the handshake, with or without a
		// signature.
		peer.seq, peer.ack, peer.flags = peer.seq+1, synAck.tcp.SequenceNumber()+1, header.TCPFlagAck
		for i, key := range [][]byte{nil, []byte(md5Key)} {
			dropped := l.stacks[1].Stats().DroppedPackets.Value()
			l.inject(1, peer.packet(key))
			waitFor(t, "stack 1 to drop the ACK", func() bool { return l.stacks[1].Stats().DroppedPackets.Value() != dropped })
			if c := l.accept(ln, 10*time.Millisecond); c != nil {
				t.Fatalf("stack 1 accepted a connection after ACK %d", i)
			}
		}

		// A connection that the peer starts with the key opens.
		peer.src.Port++
		peer.seq, peer.ack, peer.flags = 200, 0, header.TCPFlagSyn
		start := len(l.segments())
		l.inject(1, peer.packet([]byte(md5Key)))
		synAck = l.waitSegment(start, "a SYN-ACK", func(seg authSegment) bool {
			return seg.from == 1 && seg.tcp.Flags() == header.TCPFlagSyn|header.TCPFlagAck && seg.tcp.DestinationPort() == peer.src.Port
		})
		peer.seq, peer.ack, peer.flags = peer.seq+1, synAck.tcp.SequenceNumber()+1, header.TCPFlagAck
		l.inject(1, peer.packet([]byte(md5Key)))
		l.mustAccept(ln)
	})

	// A SYN cookie that the peer got before the listening endpoint had a key
	// for it does not make a connection: the segments of a connection with a
	// key that starts with a cookie would have a valid signature when another
	// party sends them again.
	t.Run("AddedAfterSynCookie", func(t *testing.T) {
		l := newAuthLink(t)
		l.setSynCookies(1)
		ln := l.listen(1, false, nil)
		key := []byte(md5Key)
		signed := md5Signed(md5Key)
		isSynAck := func(seg authSegment) bool {
			return seg.from == 1 && seg.tcp.Flags() == header.TCPFlagSyn|header.TCPFlagAck
		}
		syn := rawSegment{
			src:   tcpip.FullAddress{Addr: authPeer4, Port: 4321},
			dst:   tcpip.FullAddress{Addr: authAddr4[1], Port: authPort},
			seq:   100,
			flags: header.TCPFlagSyn,
		}
		l.inject(1, syn.packet(nil))
		cookie := l.waitSegment(0, "a SYN-ACK", isSynAck)
		if err := ln.ep.SetSockOpt(md5Opt(authPeer4, 32, md5Key)); err != nil {
			t.Fatalf("SetSockOpt: %v", err)
		}

		// The listening endpoint answers the ACK of the cookie with a
		// reset.
		ack := syn
		ack.seq, ack.ack, ack.flags = syn.seq+1, cookie.tcp.SequenceNumber()+1, header.TCPFlagAck
		resets := l.stats(1).ResetsSent.Value()
		l.inject(1, ack.packet(key))
		waitFor(t, "stack 1 to answer the ACK of the cookie", func() bool { return l.stats(1).ResetsSent.Value() != resets })
		l.noAccept(ln)

		// So does the endpoint of the handshake that the SYN starts when
		// it has a signature.
		start := len(l.segments())
		l.inject(1, syn.packet(key))
		synAck := l.waitSegment(start, "a SYN-ACK with a signature", func(seg authSegment) bool { return isSynAck(seg) && signed(seg) })
		resets = l.stats(1).ResetsSent.Value()
		l.inject(1, ack.packet(key))
		waitFor(t, "stack 1 to answer the ACK of the cookie", func() bool { return l.stats(1).ResetsSent.Value() != resets })
		l.noAccept(ln)

		// The ACK of that SYN-ACK opens the connection.
		ack.ack = synAck.tcp.SequenceNumber() + 1
		l.inject(1, ack.packet(key))
		l.mustAccept(ln)
	})

	// When the listening endpoint gets another key for the peer during a
	// handshake, the handshake ends, and the peer can start again with the
	// new key from the same port.
	t.Run("ReplacedDuringHandshake", func(t *testing.T) {
		l := newAuthLink(t)
		ln := l.listen(1, false, sockOpts{md5Opt(authPeer4, 32, md5Key)})
		peer := rawSegment{
			src:   tcpip.FullAddress{Addr: authPeer4, Port: 4321},
			dst:   tcpip.FullAddress{Addr: authAddr4[1], Port: authPort},
			seq:   100,
			flags: header.TCPFlagSyn,
		}
		isSynAck := func(seg authSegment) bool {
			return seg.from == 1 && seg.tcp.Flags() == header.TCPFlagSyn|header.TCPFlagAck
		}
		l.inject(1, peer.packet([]byte(md5Key)))
		l.waitSegment(0, "a SYN-ACK", isSynAck)

		const newKey = "new secret"
		if err := ln.ep.SetSockOpt(md5Opt(authPeer4, 32, newKey)); err != nil {
			t.Fatalf("SetSockOpt: %v", err)
		}
		signed := md5Signed(newKey)
		start := len(l.segments())
		l.inject(1, peer.packet([]byte(newKey)))
		synAck := l.waitSegment(start, "a SYN-ACK with the new key", func(seg authSegment) bool { return isSynAck(seg) && signed(seg) })
		peer.seq, peer.ack, peer.flags = peer.seq+1, synAck.tcp.SequenceNumber()+1, header.TCPFlagAck
		l.inject(1, peer.packet([]byte(newKey)))
		l.mustAccept(ln)
	})
}

// md5SynOptions is the options of a SYN that asks for a timestamp and for
// SACK.
var md5SynOptions = []byte{
	header.TCPOptionMSS, header.TCPOptionMSSLength, 0x05, 0xb4,
	header.TCPOptionSACKPermitted, header.TCPOptionSackPermittedLength,
	header.TCPOptionTS, header.TCPOptionTSLength, 0, 0, 0, 1, 0, 0, 0, 0,
	header.TCPOptionNOP, header.TCPOptionWS, header.TCPOptionWSLength, 7,
}

// passiveOpen has a peer that the test implements open a connection to a
// stack and send data. cookies is true if the stack answers a SYN with a SYN
// cookie.
func passiveOpen(t *testing.T, cookies bool) {
	key := []byte(md5Key)
	signed := md5Signed(md5Key)
	synOpts := md5SynOptions
	l := newAuthLink(t)
	if cookies {
		l.setSynCookies(1)
	}
	ln := l.listen(1, false, sockOpts{md5Opt(authPeer4, 32, md5Key)})
	peer := rawSegment{
		src:   tcpip.FullAddress{Addr: authPeer4, Port: 4321},
		dst:   tcpip.FullAddress{Addr: authAddr4[1], Port: authPort},
		seq:   100,
		flags: header.TCPFlagSyn,
		opts:  synOpts,
	}
	l.inject(1, peer.packet(key))
	synAck := l.waitSegment(0, "a SYN-ACK", func(seg authSegment) bool {
		return seg.from == 1 && seg.tcp.Flags() == header.TCPFlagSyn|header.TCPFlagAck
	})
	if !signed(synAck) {
		t.Errorf("SYN-ACK with a wrong signature: %v", synAck)
	}
	// The stack grants SACK and not the timestamp.
	if got := header.ParseSynOptions(synAck.tcp.Options(), true); got.TS || !got.SACKPermitted {
		t.Errorf("SYN-ACK has timestamp %t and SACK permitted %t, want false and true: %v", got.TS, got.SACKPermitted, synAck)
	}

	peer.seq, peer.ack, peer.flags, peer.opts = peer.seq+1, synAck.tcp.SequenceNumber()+1, header.TCPFlagAck, nil
	l.inject(1, peer.packet(key))
	c := l.mustAccept(ln)

	// Data without a signature does not arrive. Data with a signature
	// at the same sequence number does.
	peer.flags, peer.payload = header.TCPFlagAck|header.TCPFlagPsh, []byte("forged")
	l.inject(1, peer.packet(nil))
	peer.payload = []byte("signed")
	start := len(l.segments())
	l.inject(1, peer.packet(key))
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	got := make([]byte, len(peer.payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(got) != string(peer.payload) {
		t.Errorf("read %q, want %q", got, peer.payload)
	}
	if got := l.stats(1).MD5NotFound.Value(); got != 1 {
		t.Errorf("stack 1 dropped %d segments without the option, want 1", got)
	}
	ack := l.waitSegment(start, "the ACK of the data", func(seg authSegment) bool {
		return seg.from == 1 && seg.tcp.AckNumber() == peer.seq+uint32(len(peer.payload))
	})
	if !signed(ack) {
		t.Errorf("ACK with a wrong signature: %v", ack)
	}
}

// TestMD5Peer checks the segments that a stack exchanges with a peer that the
// test implements, with its own implementation of the signature.
func TestMD5Peer(t *testing.T) {
	synOpts := md5SynOptions
	key := []byte(md5Key)
	signed := md5Signed(md5Key)

	// read reads the next bytes that the endpoint has.
	read := func(t *testing.T, ep tcpip.Endpoint, wq *waiter.Queue, n int) string {
		t.Helper()
		c := gonet.NewTCPConn(wq, ep)
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		b := make([]byte, n)
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatalf("Read: %v", err)
		}
		return string(b)
	}

	// The answer is the same when the stack answers a SYN with a SYN
	// cookie, because it does not do so for a peer that has a key.
	for _, cookies := range []bool{false, true} {
		name := "PassiveOpen"
		if cookies {
			name += "/SynCookies"
		}
		t.Run(name, func(t *testing.T) {
			passiveOpen(t, cookies)
		})
	}
	// The stack and the peer open the connection at the same time. The
	// stack does not ask for a timestamp, the peer does, and so the
	// connection has none.
	t.Run("SimultaneousOpen", func(t *testing.T) {
		l := newAuthLink(t)
		ep, wq, done := l.connect(0, false, sockOpts{md5Opt(authPeer4, 32, md5Key)}, tcpip.FullAddress{Addr: authPeer4, Port: authPort})
		defer ep.Close()
		syn := l.waitSegment(0, "a SYN", func(seg authSegment) bool { return seg.from == 0 && seg.tcp.Flags() == header.TCPFlagSyn })
		if !signed(syn) {
			t.Errorf("SYN with a wrong signature: %v", syn)
		}

		peer := rawSegment{
			src:   tcpip.FullAddress{Addr: authPeer4, Port: authPort},
			dst:   tcpip.FullAddress{Addr: authAddr4[0], Port: syn.tcp.SourcePort()},
			seq:   500,
			flags: header.TCPFlagSyn,
			opts:  synOpts,
		}
		l.inject(0, peer.packet(key))
		synAck := l.waitSegment(0, "a SYN-ACK", func(seg authSegment) bool {
			return seg.from == 0 && seg.tcp.Flags() == header.TCPFlagSyn|header.TCPFlagAck
		})
		if !signed(synAck) {
			t.Errorf("SYN-ACK with a wrong signature: %v", synAck)
		}
		if got := header.ParseSynOptions(synAck.tcp.Options(), true); got.TS {
			t.Errorf("SYN-ACK has a timestamp: %v", synAck)
		}

		// The SYN-ACK and the ACK of the peer have no timestamp, because
		// the SYN of the stack has none.
		peer.ack, peer.flags = syn.tcp.SequenceNumber()+1, header.TCPFlagSyn|header.TCPFlagAck
		peer.opts = synOpts[:4]
		l.inject(0, peer.packet(key))
		peer.seq, peer.flags, peer.opts = peer.seq+1, header.TCPFlagAck, nil
		l.inject(0, peer.packet(key))
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("the handshake did not end")
		}
		if err := ep.LastError(); err != nil {
			t.Fatalf("Connect: %v", err)
		}

		peer.flags, peer.payload = header.TCPFlagAck|header.TCPFlagPsh, []byte("signed")
		l.inject(0, peer.packet(key))
		if got, want := read(t, ep, wq, len(peer.payload)), string(peer.payload); got != want {
			t.Errorf("read %q, want %q", got, want)
		}
		for _, seg := range l.segments() {
			if seg.tcp.ParsedOptions().TS {
				t.Errorf("segment with a timestamp: %v", seg)
			}
		}
	})
}
