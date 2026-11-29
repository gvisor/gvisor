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
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

const aoKey = "a master key"

// aoOpt returns a TCP-AO key for stack i. The SendID and RecvID of the two
// stacks mirror each other: stack 0 sends with id, and stack 1 with id+100.
func aoOpt(i int, addr tcpip.Address, id uint8, alg tcpip.TCPAOAlgorithm, key string) *tcpip.TCPAOAddKeyOption {
	o := &tcpip.TCPAOAddKeyOption{
		Prefix:    tcpip.AddressWithPrefix{Address: addr, PrefixLen: authAddress(addr).BitLen()},
		SendID:    id,
		RecvID:    id + 100,
		Algorithm: alg,
		Key:       []byte(key),
	}
	if i == 1 {
		o.SendID, o.RecvID = o.RecvID, o.SendID
	}
	return o
}

// aoDel returns the option that removes the key that aoOpt adds.
func aoDel(i int, addr tcpip.Address, id uint8) *tcpip.TCPAODelKeyOption {
	o := aoOpt(i, addr, id, 0, "")
	return &tcpip.TCPAODelKeyOption{Prefix: o.Prefix, SendID: o.SendID, RecvID: o.RecvID}
}

// aoKeys returns the socket options that give stack i a TCP-AO key for the
// other stack.
func aoKeys(i int) sockOpts {
	return sockOpts{aoOpt(i, authAddr4[1-i], 1, tcpip.TCPAOHMACSHA1, aoKey)}
}

// aoTwoKeys returns the socket options that give stack i two TCP-AO keys for
// the other stack, with the IDs 1 and 2. The first one has the ID first.
func aoTwoKeys(i int, first uint8) sockOpts {
	keys := sockOpts{
		aoOpt(i, authAddr4[1-i], 1, tcpip.TCPAOHMACSHA1, aoKey),
		aoOpt(i, authAddr4[1-i], 2, tcpip.TCPAOAES128CMAC, "another master key"),
	}
	if first == 2 {
		keys[0], keys[1] = keys[1], keys[0]
	}
	return keys
}

// aoDropped returns the number of segments that a stack dropped for the TCP
// MD5 or the TCP-AO option.
func aoDropped(s tcpip.TCPStats) uint64 {
	return md5Dropped(s) + s.AOBad.Value() + s.AORequired.Value() + s.AOKeyNotFound.Value()
}

func aoRequired(s tcpip.TCPStats) *tcpip.StatCounter    { return s.AORequired }
func aoBad(s tcpip.TCPStats) *tcpip.StatCounter         { return s.AOBad }
func aoKeyNotFound(s tcpip.TCPStats) *tcpip.StatCounter { return s.AOKeyNotFound }

// aoKeyIDs returns the KeyID and the RNextKeyID of a segment seen on the link.
func aoKeyIDs(seg authSegment) (keyID, rNextKeyID uint8) {
	return seg.tcp.Options()[seg.auth.Offset+2], seg.tcp.Options()[seg.auth.Offset+3]
}

// aoCurrent returns the SendID of the key that the connection sends with, and
// the RecvID of the key that it asks the peer to send with.
func aoCurrent(t *testing.T, c *authConn) (current, rnext uint8) {
	t.Helper()
	var cur tcpip.TCPAOCurrentKeyOption
	if err := c.ep.GetSockOpt(&cur); err != nil {
		t.Fatalf("GetSockOpt(%T): %v", cur, err)
	}
	var next tcpip.TCPAORNextKeyOption
	if err := c.ep.GetSockOpt(&next); err != nil {
		t.Fatalf("GetSockOpt(%T): %v", next, err)
	}
	return uint8(cur), uint8(next)
}

func TestAOConnect(t *testing.T) {
	test := func(name string, optLen int, alg tcpip.TCPAOAlgorithm, macLen int, excludeOptions bool) authConnectTest {
		return authConnectTest{
			name:   name,
			kind:   header.TCPOptionAO,
			optLen: optLen,
			keys: func(i int, peer tcpip.Address) sockOpts {
				o := aoOpt(i, peer, 5, alg, aoKey)
				o.MACLen, o.ExcludeOptions = macLen, excludeOptions
				return sockOpts{o}
			},
			dropped: aoDropped,
		}
	}
	testAuthConnect(t, []authConnectTest{
		test("HMACSHA1", 16, tcpip.TCPAOHMACSHA1, 0, false),
		test("AES128CMAC", 16, tcpip.TCPAOAES128CMAC, 0, false),
		test("ExcludeOptions", 16, tcpip.TCPAOHMACSHA1, 0, true),
		test("LongMAC", 20, tcpip.TCPAOAES128CMAC, 16, false),
		test("ShortMAC", 10, tcpip.TCPAOHMACSHA1, 6, false),
	})
}

func TestAOMismatch(t *testing.T) {
	atListener := func(c func(tcpip.TCPStats) *tcpip.StatCounter) func(*authLink) *tcpip.StatCounter {
		return func(l *authLink) *tcpip.StatCounter { return c(l.stats(1)) }
	}
	atDialer := func(c func(tcpip.TCPStats) *tcpip.StatCounter) func(*authLink) *tcpip.StatCounter {
		return func(l *authLink) *tcpip.StatCounter { return c(l.stats(0)) }
	}
	// The listening stack has a key that the SYN is sent with, and no key
	// with the ID that the SYN asks for.
	otherSendID := aoOpt(1, authAddr4[0], 1, tcpip.TCPAOHMACSHA1, aoKey)
	otherSendID.SendID = 77
	testAuthMismatch(t, []authMismatchTest{
		{
			name:     "WrongKey",
			dialer:   aoKeys(0),
			listener: sockOpts{aoOpt(1, authAddr4[0], 1, tcpip.TCPAOHMACSHA1, "another master key")},
			counter:  atListener(aoBad),
		},
		{
			name:     "WrongAlgorithm",
			dialer:   aoKeys(0),
			listener: sockOpts{aoOpt(1, authAddr4[0], 1, tcpip.TCPAOAES128CMAC, aoKey)},
			counter:  atListener(aoBad),
		},
		{
			name:     "WrongKeyID",
			dialer:   aoKeys(0),
			listener: sockOpts{aoOpt(1, authAddr4[0], 2, tcpip.TCPAOHMACSHA1, aoKey)},
			counter:  atListener(aoKeyNotFound),
		},
		{
			name:     "NoKeyForRNextKeyID",
			dialer:   aoKeys(0),
			listener: sockOpts{otherSendID},
			counter:  atListener(aoKeyNotFound),
		},
		{
			name:     "NoOption",
			listener: aoKeys(1),
			counter:  atListener(aoRequired),
		},
		{
			// An endpoint without a key for the peer ignores the option.
			// The peer drops the answer, which has no option.
			name:     "NoKey",
			dialer:   aoKeys(0),
			counter:  atDialer(aoRequired),
			answered: true,
		},
		{
			name:     "MD5ForAOKey",
			dialer:   md5Keys(0),
			listener: aoKeys(1),
			counter:  atListener(aoRequired),
		},
		{
			name:     "AOForMD5Key",
			dialer:   aoKeys(0),
			listener: md5Keys(1),
			counter:  atListener(md5NotFound),
		},
	})
}

func TestAOForgedSegments(t *testing.T) {
	testAuthForgedSegments(t, authForgeTest{
		keys:     aoKeys,
		unsigned: func(s tcpip.TCPStats) uint64 { return s.AORequired.Value() },
		// A segment with the option of a segment that the endpoint sent has
		// a KeyID that the endpoint does not receive with.
		tampered: func(s tcpip.TCPStats) uint64 { return s.AOBad.Value() + s.AOKeyNotFound.Value() },
	})
}

func TestAOReset(t *testing.T) {
	testAuthReset(t, aoKeys)
}

func TestAOReplay(t *testing.T) {
	testAuthReplay(t, aoKeys)
}

func TestAOSynFlood(t *testing.T) {
	testAuthSynFlood(t, aoKeys)
}

// TestAOResetForLostConnection checks that a stack does not reset a TCP-AO
// connection that it lost: it does not have the traffic keys for the reset.
func TestAOResetForLostConnection(t *testing.T) {
	testAuthResetForLostConnection(t, []authLostConnectionTest{
		{name: "Key", keys: aoKeys, listener: aoKeys(0)},
		// The reset has no option.
		{name: "ListenerWithoutKey", keys: aoKeys, sent: true},
	})
}

// TestAOKeySelection checks that a connection that the peer opens starts with
// the keys that the peer selects.
func TestAOKeySelection(t *testing.T) {
	l := newAuthLink(t)
	// Each stack has the two keys, and starts with another one.
	ln := l.listen(1, false, aoTwoKeys(1, 1))
	c := l.dial(0, false, aoTwoKeys(0, 2))
	s := l.mustAccept(ln)
	transfer(t, c, s, 1000)

	if current, rnext := aoCurrent(t, c); current != 2 || rnext != 102 {
		t.Errorf("stack 0 sends with key %d and asks for key %d, want 2 and 102", current, rnext)
	}
	if current, rnext := aoCurrent(t, s); current != 102 || rnext != 2 {
		t.Errorf("stack 1 sends with key %d and asks for key %d, want 102 and 2", current, rnext)
	}
	for _, seg := range l.segments() {
		keyID, rnext := aoKeyIDs(seg)
		if want := [2]uint8{2, 102}; keyID != want[seg.from] || rnext != want[1-seg.from] {
			t.Errorf("segment with KeyID %d and RNextKeyID %d, want %d and %d: %v", keyID, rnext, want[seg.from], want[1-seg.from], seg)
		}
	}
	for i := range l.stacks {
		if v := aoDropped(l.stats(i)); v != 0 {
			t.Errorf("stack %d dropped %d segments for their signature", i, v)
		}
	}
}

// TestAOKeyChange checks what a change of the keys of a listening endpoint
// does to a handshake that is in progress.
func TestAOKeyChange(t *testing.T) {
	second := aoOpt(1, authAddr4[0], 2, tcpip.TCPAOAES128CMAC, "another master key")
	for _, test := range []struct {
		name string
		// dialer and listener are the socket options of stack 0 and of
		// stack 1 when the handshake starts.
		dialer, listener sockOpts
		// change is the options that the listening endpoint gets during
		// the handshake.
		change sockOpts
		// completes is true if the handshake then completes.
		completes bool
	}{
		{
			// A key that the listening endpoint gets is for the
			// connections that start later.
			name:      "KeyAdded",
			dialer:    aoKeys(0),
			listener:  aoKeys(1),
			change:    sockOpts{second},
			completes: true,
		},
		{
			name:     "KeyRemoved",
			dialer:   aoKeys(0),
			listener: aoKeys(1),
			change:   sockOpts{second, aoDel(1, authAddr4[0], 1)},
		},
		{
			// The peer did not sign the SYN.
			name:   "FirstKeyAdded",
			change: aoKeys(1),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			l := newAuthLink(t)
			ln := l.listen(1, false, test.listener)
			// Of the segments of stack 0, only the SYN reaches stack 1.
			l.setFilter(func(seg authSegment) bool { return seg.from == 1 || seg.tcp.Flags() == header.TCPFlagSyn })
			c := l.dial(0, false, test.dialer)
			ack := l.waitSegment(0, "the ACK of the SYN-ACK", func(seg authSegment) bool { return seg.from == 0 && seg.tcp.Flags() == header.TCPFlagAck })

			for _, o := range test.change {
				if err := ln.ep.SetSockOpt(o); err != nil {
					t.Fatalf("SetSockOpt(%T): %v", o, err)
				}
			}
			dropped := l.stacks[1].Stats().DroppedPackets.Value()
			l.setFilter(nil)
			l.inject(1, ack.raw)
			if test.completes {
				transfer(t, c, l.mustAccept(ln), 1000)
				return
			}
			waitFor(t, "stack 1 to drop the ACK", func() bool { return l.stacks[1].Stats().DroppedPackets.Value() != dropped })
			l.noAccept(ln)
		})
	}
}

// TestAOKeyRotation moves a connection from one key to another, per RFC 5925
// section 6.1.
func TestAOKeyRotation(t *testing.T) {
	l := newAuthLink(t)
	ln := l.listen(1, false, aoKeys(1))
	c := l.dial(0, false, aoKeys(0))
	s := l.mustAccept(ln)
	transfer(t, c, s, 1000)
	if current, rnext := aoCurrent(t, c); current != 1 || rnext != 101 {
		t.Errorf("stack 0 sends with key %d and asks for key %d, want 1 and 101", current, rnext)
	}

	// Each connection gets the new key.
	for i, c := range []*authConn{c, s} {
		if err := c.ep.SetSockOpt(aoOpt(i, authAddr4[1-i], 2, tcpip.TCPAOAES128CMAC, "another master key")); err != nil {
			t.Fatalf("stack %d: SetSockOpt(TCPAOAddKeyOption): %v", i, err)
		}
	}

	// Each end asks the other to send with the new key: which key a segment
	// is sent with is for its receiver to say.
	rnext := tcpip.TCPAORNextKeyOption(102)
	if err := c.ep.SetSockOpt(&rnext); err != nil {
		t.Fatalf("SetSockOpt(%T): %v", rnext, err)
	}
	start := len(l.segments())
	transfer(t, c, s, 100<<10)
	if current, rnext := aoCurrent(t, s); current != 102 || rnext != 1 {
		t.Errorf("stack 1 sends with key %d and asks for key %d after the request of stack 0, want 102 and 1", current, rnext)
	}
	// Stack 1 changes key once it has seen the request, and stack 0, which
	// was not asked to, does not.
	asked := false
	for _, seg := range l.segments()[start:] {
		keyID, rnext := aoKeyIDs(seg)
		switch {
		case seg.from == 0 && keyID != 1:
			t.Fatalf("stack 0 changed key unasked: %v", seg)
		case seg.from == 0 && rnext == 102:
			asked = true
		case seg.from == 0 && asked:
			// An ACK from before the request can still be on its way, but
			// not after a segment with the request.
			t.Fatalf("stack 0 sent RNextKeyID %d after 102: %v", rnext, seg)
		case seg.from == 1 && keyID == 102 && !asked:
			t.Fatalf("stack 1 changed key unasked: %v", seg)
		}
	}

	rnext = 2
	if err := s.ep.SetSockOpt(&rnext); err != nil {
		t.Fatalf("SetSockOpt(%T): %v", rnext, err)
	}
	transfer(t, c, s, 100<<10)
	for i, c := range []*authConn{c, s} {
		want := [2]uint8{2, 102}
		if current, rnext := aoCurrent(t, c); current != want[i] || rnext != want[1-i] {
			t.Errorf("stack %d sends with key %d and asks for key %d after both requests, want %d and %d", i, current, rnext, want[i], want[1-i])
		}
		if v := aoDropped(l.stats(i)); v != 0 {
			t.Errorf("stack %d dropped %d segments for their signature", i, v)
		}
	}

	// A connection keeps the key that it sends with or asks for, and the old
	// key can go.
	for i, c := range []*authConn{c, s} {
		if diff := cmp.Diff(&tcpip.ErrEndpointBusy{}, c.ep.SetSockOpt(aoDel(i, authAddr4[1-i], 2))); diff != "" {
			t.Errorf("stack %d: removal of the key in use: unexpected error (-want +got):\n%s", i, diff)
		}
		if err := c.ep.SetSockOpt(aoDel(i, authAddr4[1-i], 1)); err != nil {
			t.Errorf("stack %d: removal of the old key: %v", i, err)
		}
	}
	start = len(l.segments())
	transfer(t, c, s, 1000)
	for _, seg := range l.segments()[start:] {
		keyID, rnext := aoKeyIDs(seg)
		if want := [2]uint8{2, 102}; keyID != want[seg.from] || rnext != want[1-seg.from] {
			t.Errorf("segment with an old key: %v", seg)
		}
	}
}

// TestAORNextKeyIDReplay checks that a segment of the connection that another
// party sends again does not change the key that an endpoint sends with.
func TestAORNextKeyIDReplay(t *testing.T) {
	l := newAuthLink(t)
	ln := l.listen(1, false, aoTwoKeys(1, 1))
	c := l.dial(0, false, aoTwoKeys(0, 1))
	s := l.mustAccept(ln)
	transfer(t, c, s, 1000)

	// The SYN and a data segment of stack 0, which ask for key 101.
	segs := l.segments()
	syn := segs[0]
	var data authSegment
	for _, seg := range segs {
		if seg.from == 0 && len(seg.payload) != 0 {
			data = seg
			break
		}
	}
	if syn.tcp.Flags() != header.TCPFlagSyn || data.raw == nil {
		t.Fatalf("no SYN and data segment of stack 0 among %d segments", len(segs))
	}

	// Both ends move to the second key.
	for i, c := range []*authConn{c, s} {
		rnext := tcpip.TCPAORNextKeyOption([2]uint8{102, 2}[i])
		if err := c.ep.SetSockOpt(&rnext); err != nil {
			t.Fatalf("stack %d: SetSockOpt(%T): %v", i, rnext, err)
		}
	}
	transfer(t, c, s, 1000)
	if current, _ := aoCurrent(t, s); current != 102 {
		t.Fatalf("stack 1 sends with key %d, want 102", current)
	}
	l.waitQuiet()

	// Stack 1 answers each of the segments with an ACK, and then has
	// processed it.
	for _, replay := range []authSegment{syn, data} {
		start := len(l.segments())
		l.inject(1, replay.raw)
		l.waitSegment(start, "the answer of stack 1", func(seg authSegment) bool { return seg.from == 1 })
		if current, _ := aoCurrent(t, s); current != 102 {
			t.Errorf("stack 1 sends with key %d after it received again %v, want 102", current, replay)
		}
	}
	if v := aoDropped(l.stats(1)); v != 0 {
		t.Errorf("stack 1 dropped %d segments for their signature, and so the test did not cover segments with a correct MAC", v)
	}
	transfer(t, c, s, 1000)
}

// icmpPortUnreachable returns the ICMPv4 error that says that the destination
// of an IPv4 packet has no endpoint for it.
func icmpPortUnreachable(packet []byte) []byte {
	orig := header.IPv4(packet)
	quoted := packet[:int(orig.HeaderLength())+8]
	b := make([]byte, header.IPv4MinimumSize+header.ICMPv4MinimumSize+len(quoted))
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(b)),
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     orig.DestinationAddress(),
		DstAddr:     orig.SourceAddress(),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	icmp := header.ICMPv4(b[header.IPv4MinimumSize:])
	icmp.SetType(header.ICMPv4DstUnreachable)
	icmp.SetCode(header.ICMPv4PortUnreachable)
	copy(icmp.Payload(), quoted)
	icmp.SetChecksum(header.ICMPv4Checksum(icmp, 0))
	return b
}

// TestAOIgnoresICMP checks that an established TCP-AO connection ignores an
// ICMP error that another party can send, per RFC 5925 section 7.8.
func TestAOIgnoresICMP(t *testing.T) {
	for _, test := range []struct {
		name    string
		keys    func(i int) sockOpts
		ignored bool
	}{
		{name: "AO", keys: aoKeys, ignored: true},
		{name: "MD5", keys: md5Keys},
		{name: "NoKeys", keys: func(int) sockOpts { return nil }},
	} {
		t.Run(test.name, func(t *testing.T) {
			l := newAuthLink(t)
			ln := l.listen(1, false, test.keys(1))
			c := l.dial(0, false, test.keys(0))
			s := l.mustAccept(ln)
			transfer(t, c, s, 1000)

			// The stack handles the error before it returns from the
			// delivery.
			l.inject(0, icmpPortUnreachable(l.last(0).raw))
			var wantErr tcpip.Error
			var wantIgnored uint64
			if test.ignored {
				wantIgnored = 1
			} else {
				wantErr = &tcpip.ErrConnectionRefused{}
			}
			if got := l.stats(0).AODroppedICMP.Value(); got != wantIgnored {
				t.Errorf("stack 0 ignored %d ICMP errors, want %d", got, wantIgnored)
			}
			if diff := cmp.Diff(wantErr, c.ep.LastError()); diff != "" {
				t.Errorf("error of the endpoint after the ICMP error (-want +got):\n%s", diff)
			}
		})
	}
}

// TestAOSequenceNumberWrap sends data over a connection whose sequence
// numbers wrap, and loses the segments before the wrap once. The sequence
// number extension is part of what the MAC covers, per RFC 5925 section 6.2.
func TestAOSequenceNumberWrap(t *testing.T) {
	const (
		// The connection starts between minBefore and maxBefore bytes
		// before the wrap. One connection in 1,100 does.
		minBefore = 256 << 10
		maxBefore = 4 << 20
		// lossBefore is the number of bytes before the wrap that the link
		// loses once.
		lossBefore = 64 << 10
	)
	// beforeWrap returns the number of bytes from seq to the wrap.
	beforeWrap := func(seq uint32) uint32 { return -seq }
	inRange := func(isn uint32) bool { return beforeWrap(isn) >= minBefore && beforeWrap(isn) <= maxBefore }
	isSyn := func(seg authSegment) bool { return seg.from == 0 && seg.tcp.Flags() == header.TCPFlagSyn }

	l := newAuthLink(t)
	ln := l.listen(1, false, aoKeys(1))
	// Only a SYN with an initial sequence number in the range reaches stack
	// 1. The initial sequence number depends on the port of the endpoint.
	syns := make(chan uint32, 1)
	l.setFilter(func(seg authSegment) bool {
		if !isSyn(seg) {
			return true
		}
		// A SYN that is sent again finds the channel full, or the test
		// done with it.
		select {
		case syns <- seg.tcp.SequenceNumber():
		default:
		}
		return inRange(seg.tcp.SequenceNumber())
	})
	var (
		c   *authConn
		isn uint32
	)
	for try := 0; c == nil; try++ {
		if try == 50000 {
			t.Fatalf("no initial sequence number in the range in %d connections", try)
		}
		ep, wq, done := l.connect(0, false, aoKeys(0), tcpip.FullAddress{Addr: authAddr4[1], Port: authPort})
		select {
		case isn = <-syns:
		case <-time.After(10 * time.Second):
			t.Fatal("no SYN")
		}
		if !inRange(isn) {
			ep.Abort()
			continue
		}
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("the handshake did not end")
		}
		if err := ep.LastError(); err != nil {
			t.Fatalf("Connect: %v", err)
		}
		c = l.newConn(ep, wq)
	}
	s := l.mustAccept(ln)

	lost := make(map[uint32]bool)
	l.setFilter(func(seg authSegment) bool {
		seq := seg.tcp.SequenceNumber()
		if seg.from != 0 || len(seg.payload) == 0 || beforeWrap(seq) > lossBefore || lost[seq] {
			return true
		}
		lost[seq] = true
		return false
	})
	transfer(t, c, s, maxBefore+(1<<20))
	l.setFilter(nil)

	if got := l.last(0).tcp.SequenceNumber(); got >= isn {
		t.Errorf("the last sequence number of stack 0 is %d, and the first one %d, so the sequence numbers did not wrap", got, isn)
	}
	if len(lost) == 0 || l.stats(0).Retransmits.Value() == 0 {
		t.Errorf("the link lost %d segments and stack 0 retransmitted %d, so the test did not cover loss", len(lost), l.stats(0).Retransmits.Value())
	}
	for i := range l.stacks {
		if v := aoDropped(l.stats(i)); v != 0 {
			t.Errorf("stack %d dropped %d segments for their signature", i, v)
		}
	}
}

// TestAOOptions checks the values and the endpoint states that the TCP-AO
// socket options accept.
func TestAOOptions(t *testing.T) {
	l := newAuthLink(t)
	peer := authAddr4[1]
	ep, _ := l.newEndpoint(0, false, nil)
	defer ep.Close()
	key := func(addr tcpip.Address, bits int, send, recv uint8) *tcpip.TCPAOAddKeyOption {
		return &tcpip.TCPAOAddKeyOption{Prefix: tcpip.AddressWithPrefix{Address: addr, PrefixLen: bits}, SendID: send, RecvID: recv, Algorithm: tcpip.TCPAOHMACSHA1, Key: []byte("k")}
	}
	with := func(o *tcpip.TCPAOAddKeyOption, change func(*tcpip.TCPAOAddKeyOption)) *tcpip.TCPAOAddKeyOption {
		change(o)
		return o
	}
	rnext := tcpip.TCPAORNextKeyOption(2)

	for _, test := range []struct {
		name    string
		opt     tcpip.SettableSocketOption
		wantErr tcpip.Error
	}{
		{name: "a key", opt: key(peer, 24, 1, 2)},
		{name: "a key with other IDs", opt: key(peer, 24, 3, 4)},
		{name: "a key with the same IDs for other peers", opt: key(tcpip.AddrFrom4([4]byte{10, 9, 0, 0}), 16, 1, 2)},
		{name: "a second key with a SendID", opt: key(peer, 32, 1, 9), wantErr: &tcpip.ErrDuplicateAddress{}},
		{name: "a second key with a RecvID", opt: key(peer, 32, 9, 4), wantErr: &tcpip.ErrDuplicateAddress{}},
		{name: "a TCP MD5 key for a peer with a TCP-AO key", opt: md5Opt(peer, 32, md5Key), wantErr: &tcpip.ErrInvalidOptionValue{}},
		{name: "a key without an algorithm", opt: with(key(peer, 32, 7, 7), func(o *tcpip.TCPAOAddKeyOption) { o.Algorithm = 0 }), wantErr: &tcpip.ErrInvalidOptionValue{}},
		{name: "a key of zero bytes", opt: with(key(peer, 32, 7, 7), func(o *tcpip.TCPAOAddKeyOption) { o.Key = nil }), wantErr: &tcpip.ErrInvalidOptionValue{}},
		{name: "a key that is too long", opt: with(key(peer, 32, 7, 7), func(o *tcpip.TCPAOAddKeyOption) { o.Key = make([]byte, tcpip.TCPAOMaxKeyLen+1) }), wantErr: &tcpip.ErrInvalidOptionValue{}},
		{name: "a MAC of 3 bytes", opt: with(key(peer, 32, 7, 7), func(o *tcpip.TCPAOAddKeyOption) { o.MACLen = 3 }), wantErr: &tcpip.ErrInvalidOptionValue{}},
		{name: "a MAC of 20 bytes", opt: with(key(peer, 32, 7, 7), func(o *tcpip.TCPAOAddKeyOption) { o.MACLen = 20 }), wantErr: &tcpip.ErrInvalidOptionValue{}},
		{name: "a prefix longer than the address", opt: key(peer, 33, 7, 7), wantErr: &tcpip.ErrInvalidOptionValue{}},
		{name: "the removal of a key that is not set", opt: &tcpip.TCPAODelKeyOption{Prefix: tcpip.AddressWithPrefix{Address: peer, PrefixLen: 24}, SendID: 1, RecvID: 4}, wantErr: &tcpip.ErrNoSuchFile{}},
		{name: "the removal of a key", opt: &tcpip.TCPAODelKeyOption{Prefix: tcpip.AddressWithPrefix{Address: peer, PrefixLen: 24}, SendID: 1, RecvID: 2}},
		{name: "a key with the IDs of a removed key", opt: key(peer, 32, 1, 9)},
		{name: "TCPAORNextKeyOption on an endpoint with no connection", opt: &rnext, wantErr: &tcpip.ErrInvalidEndpointState{}},
	} {
		if diff := cmp.Diff(test.wantErr, ep.SetSockOpt(test.opt)); diff != "" {
			t.Errorf("SetSockOpt with %s: unexpected error (-want +got):\n%s", test.name, diff)
		}
	}
	for _, o := range []tcpip.GettableSocketOption{new(tcpip.TCPAOCurrentKeyOption), new(tcpip.TCPAORNextKeyOption)} {
		if diff := cmp.Diff(&tcpip.ErrInvalidEndpointState{}, ep.GetSockOpt(o)); diff != "" {
			t.Errorf("GetSockOpt(%T) on an endpoint with no connection: unexpected error (-want +got):\n%s", o, diff)
		}
	}

	// A TCP MD5 key and a TCP-AO key do not apply to the same peer.
	md5EP, _ := l.newEndpoint(0, false, md5Keys(0))
	defer md5EP.Close()
	if diff := cmp.Diff(&tcpip.ErrInvalidOptionValue{}, md5EP.SetSockOpt(key(peer, 24, 1, 1))); diff != "" {
		t.Errorf("SetSockOpt with a TCP-AO key for a peer with a TCP MD5 key: unexpected error (-want +got):\n%s", diff)
	}

	// A connection that does not use TCP-AO takes no key.
	ln := l.listen(1, false, nil)
	c := l.dial(0, false, nil)
	l.mustAccept(ln)
	if diff := cmp.Diff(&tcpip.ErrInvalidEndpointState{}, c.ep.SetSockOpt(key(peer, 32, 1, 1))); diff != "" {
		t.Errorf("SetSockOpt with a TCP-AO key on a connection without TCP-AO: unexpected error (-want +got):\n%s", diff)
	}

	// A connection that uses TCP-AO takes a key for its peer, if the option
	// of the key is not longer than the options of its first keys.
	l = newAuthLink(t)
	ln = l.listen(1, false, aoKeys(1))
	c = l.dial(0, false, aoKeys(0))
	l.mustAccept(ln)
	for _, test := range []struct {
		name    string
		opt     tcpip.SettableSocketOption
		wantErr tcpip.Error
	}{
		{name: "a key for the peer", opt: aoOpt(0, peer, 2, tcpip.TCPAOAES128CMAC, aoKey)},
		{name: "a key for another peer", opt: aoOpt(0, authPeer4, 3, tcpip.TCPAOHMACSHA1, aoKey), wantErr: &tcpip.ErrInvalidOptionValue{}},
		{name: "a key with a longer MAC", opt: with(aoOpt(0, peer, 3, tcpip.TCPAOHMACSHA1, aoKey), func(o *tcpip.TCPAOAddKeyOption) { o.MACLen = 16 }), wantErr: &tcpip.ErrInvalidOptionValue{}},
		{name: "a TCP MD5 key", opt: md5Opt(authPeer4, 32, md5Key), wantErr: &tcpip.ErrInvalidEndpointState{}},
		{name: "a key that the connection does not have", opt: new(tcpip.TCPAORNextKeyOption), wantErr: &tcpip.ErrNoSuchFile{}},
		{name: "the removal of the key in use", opt: aoDel(0, peer, 1), wantErr: &tcpip.ErrEndpointBusy{}},
		{name: "the removal of a key that is not in use", opt: aoDel(0, peer, 2)},
	} {
		if diff := cmp.Diff(test.wantErr, c.ep.SetSockOpt(test.opt)); diff != "" {
			t.Errorf("SetSockOpt on a connection with %s: unexpected error (-want +got):\n%s", test.name, diff)
		}
	}
}
