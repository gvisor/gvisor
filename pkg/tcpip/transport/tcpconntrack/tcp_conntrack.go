// Copyright 2018 The gVisor Authors.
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

// Package tcpconntrack implements a TCP connection tracking object. It allows
// users with access to a segment stream to figure out when a connection is
// established, reset, and closed (and in the last case, who closed first).
package tcpconntrack

import (
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
)

// Result is returned when the state of a TCB is updated in response to a
// segment.
type Result int

const (
	// ResultDrop indicates that the segment should be dropped.
	ResultDrop Result = iota

	// ResultConnecting indicates that the connection remains in a
	// connecting state.
	ResultConnecting

	// ResultAlive indicates that the connection remains alive (connected).
	ResultAlive

	// ResultReset indicates that the connection was reset.
	ResultReset

	// ResultClosedByResponder indicates that the connection was gracefully
	// closed, and the reply stream was closed first.
	ResultClosedByResponder

	// ResultClosedByOriginator indicates that the connection was gracefully
	// closed, and the original stream was closed first.
	ResultClosedByOriginator
)

// maxWindowShift is the maximum shift value of the per the windows scale
// option defined by RFC 1323.
const maxWindowShift = 14

// TCB is a TCP Control Block. It holds state necessary to keep track of a TCP
// connection and inform the caller when the connection has been closed.
//
// +stateify savable
type TCB struct {
	reply    stream
	original stream

	// State handlers. hdr is not guaranteed to contain bytes beyond the TCP
	// header itself, i.e. it may not contain the payload.
	// TODO(b/341946753): Restore them when netstack is savable.
	handlerReply    func(tcb *TCB, hdr header.TCP, dataLen int) Result `state:"nosave"`
	handlerOriginal func(tcb *TCB, hdr header.TCP, dataLen int) Result `state:"nosave"`

	// firstFin holds a pointer to the first stream to send a FIN.
	firstFin *stream

	// lastDirReply and lastRST identify the last accepted segment.
	lastDirReply bool
	lastRST      bool

	// lastSYN is true if the last segment accepted in the reset state was a bare
	// SYN in the original direction. That SYN is recorded in ignoredSyn.
	lastSYN bool

	// lastAckEnd is the end of the last ACK segment, not the stream's
	// high-water mark. A reset may immediately follow a retransmission.
	lastAckEnd seqnum.Value

	// ignoredSyn holds the fields of the SYN that lastSYN refers to.
	ignoredSyn synInfo

	// established requires acknowledgement of both SYNs and a valid non-SYN
	// ACK. ResultAlive alone also covers the SYN-RCVD interval.
	established bool

	// state is the current state of the stream.
	state Result
}

// synInfo holds the fields of a SYN that start a handshake.
//
// +stateify savable
type synInfo struct {
	iss      seqnum.Value
	length   seqnum.Size
	window   seqnum.Value
	shiftCnt int
}

// synInfoOf returns the fields of the SYN segment that Init and the reset
// resynchronization need.
func synInfoOf(syn header.TCP, dataLen int) synInfo {
	return synInfo{
		iss:    seqnum.Value(syn.SequenceNumber()),
		length: logicalLenSyn(syn, dataLen),
		// Even though "end" is a sequence number, we don't know the initial
		// receive sequence number yet, so the window size is stored until we
		// get a SYN from the server.
		window: seqnum.Value(syn.WindowSize()),
		// TODO(gvisor.dev/issue/6734): Cache TCP options instead of re-parsing them.
		shiftCnt: header.ParseSynOptions(syn.Options(), false /* isAck */).WS,
	}
}

// startHandshake resets the TCB to the SYN-SENT state of the handshake that
// the SYN starts.
func (t *TCB) startHandshake(syn synInfo) {
	*t = TCB{}
	t.handlerReply = synSentStateReply
	t.handlerOriginal = synSentStateOriginal
	t.original.syn = syn.iss
	t.original.una = syn.iss
	t.original.nxt = syn.iss.Add(syn.length)
	t.original.end = t.original.nxt
	// The SYN window is unscaled, even if later advertisements use scaling.
	t.original.maxWin = seqnum.Size(syn.window)
	// Because original and reply are streams, scale applies to the reply; it is
	// the receive window in the reply direction.
	t.reply.shiftCnt = syn.shiftCnt
	t.reply.una = 0
	t.reply.nxt = 0
	t.reply.end = syn.window
	t.state = ResultConnecting
}

// Init initializes the state of the TCB according to the initial SYN.
func (t *TCB) Init(initialSyn header.TCP, dataLen int) Result {
	t.startHandshake(synInfoOf(initialSyn, dataLen))
	return t.state
}

// noteSegment records the direction and flags of a segment that was accepted by
// the TCB. The reset rules of ReopensOnSYN and updateReset read them.
func (t *TCB) noteSegment(tcp header.TCP, dataLen int, replyDir bool) {
	flags := tcp.Flags()
	t.lastDirReply = replyDir
	t.lastRST = flags&header.TCPFlagRst != 0
	t.lastSYN = !replyDir && flags&(header.TCPFlagSyn|header.TCPFlagAck) == header.TCPFlagSyn
	if t.lastSYN {
		t.ignoredSyn = synInfoOf(tcp, dataLen)
	}
}

// answersIgnoredSYN reports whether tcp is a SYN-ACK that acknowledges the SYN
// the connection ignored last, that is, its ACK equals the saved SYN's sequence
// number plus its logical length (including payload and any FIN).
func (t *TCB) answersIgnoredSYN(tcp header.TCP) bool {
	const synAck = header.TCPFlagSyn | header.TCPFlagAck
	return t.lastSYN && tcp.Flags()&synAck == synAck &&
		seqnum.Value(tcp.AckNumber()) == t.ignoredSyn.iss.Add(t.ignoredSyn.length)
}

// updateReset records a segment seen by a connection in the ResultReset state.
// Like Linux, the connection stays in CLOSE: the segment neither revives it nor
// changes the recorded close. A SYN starts a new handshake with a new sequence
// number, so neither it nor a subsequent RST is checked against the old
// window. Other segments must be acceptable to be recorded.
func (t *TCB) updateReset(tcp header.TCP, dataLen int, replyDir bool) {
	flags := tcp.Flags()
	// Like Linux, a RST seen in CLOSE confirms the close and is recorded
	// even outside the old window, neither reviving the connection nor
	// changing the recorded close.
	if flags&header.TCPFlagRst != 0 {
		t.noteSegment(tcp, dataLen, replyDir)
		return
	}
	bareSYN := flags&(header.TCPFlagSyn|header.TCPFlagAck) == header.TCPFlagSyn
	// Linux ignores a reply-direction SYN in CLOSE since it starts no new
	// handshake, so it must not clear the recorded close.
	if bareSYN && replyDir {
		return
	}
	if !bareSYN {
		sender := &t.original
		opposite := &t.reply
		if replyDir {
			sender = &t.reply
			opposite = &t.original
		}
		if !sender.acceptable(seqnum.Value(tcp.SequenceNumber()), seqnum.Size(dataLen)) {
			return
		}
		// Like update, an acknowledgement of data the opposite stream has not
		// sent is ignored and leaves the recorded close unchanged. Per Linux
		// rules III and IV, an ACK older than the window is also ignored:
		// older ACKs predate the recorded close and must not replace it,
		// while ordinary duplicate ACKs stay within the window and are
		// still recorded.
		if tcp.Flags()&header.TCPFlagAck != 0 && !opposite.ackAcceptable(seqnum.Value(tcp.AckNumber()), sender.maxWin) {
			return
		}
	}
	t.noteSegment(tcp, dataLen, replyDir)
}

// UpdateStateReply updates the state of the TCB based on the supplied reply
// segment.
func (t *TCB) UpdateStateReply(tcp header.TCP, dataLen int) Result {
	if t.state == ResultReset {
		if !t.answersIgnoredSYN(tcp) {
			t.updateReset(tcp, dataLen, true /* replyDir */)
			return t.state
		}
		// The SYN-ACK answers the SYN that the reset connection ignored, so the
		// handshake restarts from that SYN as Linux resynchronizes CLOSE.
		t.startHandshake(t.ignoredSyn)
	}
	st := t.handlerReply(t, tcp, dataLen)
	if st != ResultDrop {
		t.state = st
	}
	if st == ResultReset {
		t.noteSegment(tcp, dataLen, true /* replyDir */)
	}
	return st
}

// UpdateStateOriginal updates the state of the TCB based on the supplied
// original segment.
func (t *TCB) UpdateStateOriginal(tcp header.TCP, dataLen int) Result {
	if t.state == ResultReset {
		t.updateReset(tcp, dataLen, false /* replyDir */)
		return t.state
	}
	st := t.handlerOriginal(t, tcp, dataLen)
	if st != ResultDrop {
		t.state = st
	}
	if st == ResultReset {
		t.noteSegment(tcp, dataLen, false /* replyDir */)
	}
	return st
}

// State returns the current state of the TCB.
func (t *TCB) State() Result {
	return t.state
}

// ResetPending reports whether an established connection is awaiting a
// possible challenge ACK after an in-window reset.
func (t *TCB) ResetPending() bool {
	return t.state == ResultAlive && t.lastRST
}

// ReopensOnSYN reports whether a bare SYN in direction replyDir expires this
// connection so that the SYN starts a new one, as Linux does in
// nf_conntrack_tcp_packet when a SYN arrives on a connection in TIME_WAIT or
// CLOSE.
func (t *TCB) ReopensOnSYN(replyDir bool) bool {
	switch t.state {
	case ResultClosedByOriginator, ResultClosedByResponder:
		// Both FINs were acknowledged, so the connection is in TIME_WAIT. A
		// FIN was seen, so Linux reopens it on a SYN in either direction.
		return true
	case ResultReset:
		// The connection is in CLOSE. Linux reopens it only on a SYN in the
		// original direction, and only when a FIN was seen or the last
		// segment was a RST in the SYN's direction.
		if replyDir {
			return false
		}
		// A refusal before establishment allows the next original SYN to
		// retire this entry and use the current NAT rules.
		if !t.established {
			return true
		}
		finSeen := t.original.finSeen || t.reply.finSeen
		return finSeen || (t.lastRST && !t.lastDirReply)
	}
	return false
}

// IsAlive returns true as long as the connection is established(Alive)
// or connecting state.
func (t *TCB) IsAlive() bool {
	return !t.reply.rstSeen && !t.original.rstSeen && (!t.reply.closed() || !t.original.closed())
}

// OriginalSendSequenceNumber returns the snd.NXT for the original stream.
func (t *TCB) OriginalSendSequenceNumber() seqnum.Value {
	return t.original.nxt
}

// ReplySendSequenceNumber returns the snd.NXT for the reply stream.
func (t *TCB) ReplySendSequenceNumber() seqnum.Value {
	return t.reply.nxt
}

// adapResult modifies the supplied "Result" according to the state of the TCB;
// if r is anything other than "Alive", or if one of the streams isn't closed
// yet, it is returned unmodified. Otherwise it's converted to either
// ClosedByOriginator or ClosedByResponder depending on which stream was closed
// first.
func (t *TCB) adaptResult(r Result) Result {
	// Check the unmodified case.
	if r != ResultAlive || !t.reply.closed() || !t.original.closed() {
		return r
	}

	// Find out which was closed first.
	if t.firstFin == &t.original {
		return ResultClosedByOriginator
	}

	return ResultClosedByResponder
}

// synSentStateReply is the state handler for reply segments when the
// connection is in SYN-SENT state.
func synSentStateReply(t *TCB, tcp header.TCP, dataLen int) Result {
	flags := tcp.Flags()
	ackPresent := flags&header.TCPFlagAck != 0
	ack := seqnum.Value(tcp.AckNumber())

	// Ignore segment if ack is present but not acceptable.
	if ackPresent && !(ack-1).InRange(t.original.una, t.original.nxt) {
		return ResultConnecting
	}

	// If reset is specified, we will let the packet through no matter what
	// but we will also destroy the connection if the ACK is present (and
	// implicitly acceptable).
	if flags&header.TCPFlagRst != 0 {
		if ackPresent {
			t.reply.rstSeen = true
			return ResultReset
		}
		return ResultConnecting
	}

	// Ignore segment if SYN is not set.
	if flags&header.TCPFlagSyn == 0 {
		return ResultConnecting
	}

	// TODO(gvisor.dev/issue/6734): Cache TCP options instead of re-parsing them.
	// Because original and reply are streams, scale applies to the reply; it is
	// the receive window in the original direction.
	t.original.shiftCnt = header.ParseSynOptions(tcp.Options(), ackPresent).WS

	// Window scaling works only when both ends use the scale option.
	if t.original.shiftCnt != -1 && t.reply.shiftCnt != -1 {
		// Per RFC 1323 section 2.3:
		//
		//  "If a Window Scale option is received with a shift.cnt value exceeding
		//  14, the TCP should log the error but use 14 instead of the specified
		//  value."
		if t.original.shiftCnt > maxWindowShift {
			t.original.shiftCnt = maxWindowShift
		}
		if t.reply.shiftCnt > maxWindowShift {
			t.reply.shiftCnt = maxWindowShift
		}
	} else {
		t.original.shiftCnt = 0
		t.reply.shiftCnt = 0
	}
	// Each SYN consumes one sequence number. Until the peer acknowledges
	// payload, the first sequence after the SYN is its only known receive
	// progress. Both SYN advertisements are unscaled.
	irs := seqnum.Value(tcp.SequenceNumber())
	replyWindow := seqnum.Size(t.reply.end)
	t.reply.syn = irs
	t.reply.una = irs.Add(1)
	t.reply.nxt = irs.Add(logicalLen(tcp, dataLen, replyWindow+1))
	t.reply.end = t.reply.una.Add(replyWindow)
	t.original.una = t.original.una.Add(1)
	t.original.synAcked = ackPresent
	if ackPresent && t.original.una.LessThan(ack) {
		t.original.una = ack
	}
	t.reply.maxWin = seqnum.Size(tcp.WindowSize())
	t.original.end = t.original.una.Add(t.reply.maxWin)

	// Update handlers so that new calls will be handled by new state.
	t.handlerReply = allOtherReply
	t.handlerOriginal = allOtherOriginal

	return ResultAlive
}

// synSentStateOriginal is the state handler for original segments when the
// connection is in SYN-SENT state.
func synSentStateOriginal(t *TCB, tcp header.TCP, _ int) Result {
	// Drop original segments that aren't retransmits of the original one.
	if tcp.Flags() != header.TCPFlagSyn || tcp.SequenceNumber() != uint32(t.original.una) {
		return ResultDrop
	}

	// Update the receive window. We only remember the largest value seen.
	if wnd := seqnum.Value(tcp.WindowSize()); wnd > t.reply.end {
		t.reply.end = wnd
	}

	return ResultConnecting
}

// update applies a segment sent by sender to the two streams.
func (t *TCB) update(tcp header.TCP, sender, receiver *stream, dataLen int) Result {
	s := seqnum.Value(tcp.SequenceNumber())
	flags := tcp.Flags()
	if flags&header.TCPFlagRst != 0 {
		// Once closing starts, Linux no longer trusts the old window.
		if t.firstFin == nil {
			if !sender.acceptable(s, 0) {
				return ResultAlive
			}
			ack := seqnum.Value(tcp.AckNumber())
			if flags&header.TCPFlagAck != 0 && ack != 0 && !receiver.ackAcceptable(ack, sender.maxWin) {
				return ResultAlive
			}

			// Linux accepts a reset at the last ACK or immediately after
			// a segment from the same sender. Other in-window resets
			// leave time for the peer to send a challenge ACK.
			replyDir := sender == &t.reply
			inTrain := !t.lastRST && t.lastDirReply == replyDir && s == t.lastAckEnd
			if t.established && s != sender.una && !inTrain {
				t.noteSegment(tcp, dataLen, replyDir)
				return ResultAlive
			}
		}
		sender.rstSeen = true
		return ResultReset
	}

	// During simultaneous open, a SYN-ACK can acknowledge the peer's SYN
	// without completing the handshake. It must match the sender's SYN.
	if flags&header.TCPFlagSyn != 0 {
		if !t.established && flags&header.TCPFlagAck != 0 && s == sender.syn {
			ack := seqnum.Value(tcp.AckNumber())
			if receiver.syn.LessThan(ack) && receiver.acceptsAck(ack) {
				receiver.synAcked = true
			}
		}
		return ResultAlive
	}

	if !sender.acceptable(s, seqnum.Size(dataLen)) {
		return ResultAlive
	}

	if flags&header.TCPFlagAck == 0 {
		return ResultAlive
	}

	// Ignore segments that acknowledge not yet sent data.
	ack := seqnum.Value(tcp.AckNumber())
	if !receiver.acceptsAck(ack) {
		return ResultAlive
	}

	if !t.established && receiver.syn.LessThan(ack) {
		receiver.synAcked = true
		t.established = sender.synAcked
	}

	// The advertised receive window belongs to the sender of this ACK.
	if w := receiver.windowSize(tcp); sender.maxWin < w {
		sender.maxWin = w
	}

	// Advance the "una" and "end" indices of the receiver stream.
	if receiver.una.LessThan(ack) {
		receiver.una = ack
	}

	if end := ack.Add(receiver.windowSize(tcp)); receiver.end.LessThan(end) {
		receiver.end = end
	}

	// Advance the "nxt" index of the sender stream.
	end := s.Add(logicalLen(tcp, dataLen, sender.rwndSize()))
	t.lastDirReply = sender == &t.reply
	t.lastRST = false
	t.lastAckEnd = end
	if sender.nxt.LessThan(end) {
		sender.nxt = end
	}

	// Note the index of the FIN segment. And stash away a pointer to the
	// first stream to see a FIN.
	if flags&header.TCPFlagFin != 0 && !sender.finSeen {
		sender.finSeen = true
		sender.fin = end - 1

		if t.firstFin == nil {
			t.firstFin = sender
		}
	}

	return ResultAlive
}

// allOtherReply is the state handler for reply segments in all states
// except SYN-SENT.
func allOtherReply(t *TCB, tcp header.TCP, dataLen int) Result {
	return t.adaptResult(t.update(tcp, &t.reply, &t.original, dataLen))
}

// allOtherOriginal is the state handler for original segments in all states
// except SYN-SENT.
func allOtherOriginal(t *TCB, tcp header.TCP, dataLen int) Result {
	return t.adaptResult(t.update(tcp, &t.original, &t.reply, dataLen))
}

// streams holds the state of a TCP unidirectional stream.
//
// +stateify savable
type stream struct {
	// The interval [una, end) is the allowed interval as defined by the
	// receiver, i.e., anything less than una has been acknowledged or is the
	// SYN that initialized the stream. Anything at or beyond end is outside
	// the receiver window. The interval [una, nxt) is the acknowledgeable range,
	// whose right edge indicates the sequence number of the next byte to be sent
	// by the sender, i.e., anything greater than or equal to nxt hasn't
	// been sent yet.
	una seqnum.Value
	nxt seqnum.Value
	end seqnum.Value

	// syn is the sequence number occupied by this stream's opening SYN.
	syn seqnum.Value

	// finSeen indicates if a FIN has already been sent on this stream.
	finSeen bool

	// fin is the sequence number of the FIN. It is only valid after finSeen
	// is set to true.
	fin seqnum.Value

	// rstSeen indicates if a RST has already been sent on this stream.
	rstSeen bool

	// synAcked indicates that the peer acknowledged the opening SYN.
	synAcked bool

	// shiftCnt is the shift of the window scale of the receiver of the stream,
	// i.e. in a stream from A to B it is B's receive window scale. It cannot be
	// greater than maxWindowScale.
	shiftCnt int

	// maxWin is the largest receive window this direction's sender has
	// advertised, mirroring Linux td_maxwin for the ACK window check.
	maxWin seqnum.Size
}

// acceptable determines if the segment with the given sequence number and data
// length is acceptable, i.e., if it's within the [una, end) window or, in case
// the window is zero, if it's a packet with no payload and sequence number
// equal to una.
func (s *stream) acceptable(segSeq seqnum.Value, segLen seqnum.Size) bool {
	return header.Acceptable(segSeq, segLen, s.una, s.end)
}

// acceptsAck reports whether ack acknowledges only data that s has sent, that is, whether ack is at most s.nxt.
func (s *stream) acceptsAck(ack seqnum.Value) bool { return !s.nxt.LessThan(ack) }

// maxAckWindowFloor is the minimum window used by the ACK window check,
// mirroring the Linux MAXACKWINCONST floor.
const maxAckWindowFloor = 66000

// ackAcceptable reports whether ack is acceptable for s, that is, whether it
// acknowledges only data that s has sent and is not older than the largest
// receive window advertised by the sender of the ACK, senderMaxWin, subject
// to the maxAckWindowFloor floor.
func (s *stream) ackAcceptable(ack seqnum.Value, senderMaxWin seqnum.Size) bool {
	if s.nxt.LessThan(ack) {
		return false
	}
	window := max(senderMaxWin, seqnum.Size(maxAckWindowFloor))
	return !ack.LessThan(s.nxt - seqnum.Value(window))
}

// closed determines if the stream has already been closed. This happens when
// a FIN has been set by the sender and acknowledged by the receiver.
func (s *stream) closed() bool {
	return s.finSeen && s.fin.LessThan(s.una)
}

// rwndSize returns the stream's receive window size.
func (s *stream) rwndSize() seqnum.Size {
	return s.una.Size(s.end)
}

// windowSize returns the stream's window size accounting for scale.
func (s *stream) windowSize(tcp header.TCP) seqnum.Size {
	return seqnum.Size(tcp.WindowSize()) << s.shiftCnt
}

// logicalLenSyn calculates the logical length of a SYN (without ACK) segment.
// It is similar to logicalLen, but does not impose a window size requirement
// because of the SYN.
func logicalLenSyn(tcp header.TCP, dataLen int) seqnum.Size {
	length := seqnum.Size(dataLen)
	flags := tcp.Flags()
	if flags&header.TCPFlagSyn != 0 {
		length++
	}
	if flags&header.TCPFlagFin != 0 {
		length++
	}
	return length
}

// logicalLen calculates the logical length of the TCP segment.
func logicalLen(tcp header.TCP, dataLen int, windowSize seqnum.Size) seqnum.Size {
	// If the segment is too large, TCP trims the payload per RFC 793 page 70.
	length := logicalLenSyn(tcp, dataLen)
	if length > windowSize {
		length = windowSize
	}
	return length
}

// IsEmpty returns true if tcb is not initialized.
func (t *TCB) IsEmpty() bool {
	if t.reply != (stream{}) || t.original != (stream{}) {
		return false
	}

	if t.firstFin != nil || t.state != ResultDrop {
		return false
	}

	return true
}
