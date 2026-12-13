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

package tcpconntrack_test

import (
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcpconntrack"
)

// TestRefusedHandshakeReopensOnSYN checks that a reset answering the initial
// SYN retires the entry: the handshake never completed, so a retry SYN in
// the original direction reopens the connection instead of pinning the old
// target, while a SYN in the reply direction still does not. A reset of an
// established connection keeps the old close rules instead.
func TestRefusedHandshakeReopensOnSYN(t *testing.T) {
	// Send SYN.
	tcp := make(header.TCP, header.TCPMinimumSize)
	tcp.Encode(&header.TCPFields{
		SeqNum:     1234,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn,
		WindowSize: 30000,
	})

	tcb := tcpconntrack.TCB{}
	tcb.Init(tcp, dataLen(tcp))

	// The closed port answers the initial SYN with RST+ACK.
	tcp.Encode(&header.TCPFields{
		SeqNum:     789,
		AckNum:     1235,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagRst | header.TCPFlagAck,
		WindowSize: 50000,
	})

	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultReset {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultReset)
	}

	// The retry SYN reopens the retired entry.
	if !tcb.ReopensOnSYN(false /* replyDir */) {
		t.Error("ReopensOnSYN(original) = false after a refused handshake, want true")
	}
	// A SYN in the reply direction still does not reopen it.
	if tcb.ReopensOnSYN(true /* replyDir */) {
		t.Error("ReopensOnSYN(reply) = true after a refused handshake, want false")
	}

	// A reset of an established connection keeps the old rules: the last
	// reset came from the responder, so a retry SYN does not reopen.
	est := connected(t, 1000, 5000, 30000, 30000)
	tcp.Encode(&header.TCPFields{
		SeqNum:     5001,
		AckNum:     1001,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagRst | header.TCPFlagAck,
		WindowSize: 30000,
	})
	if r := est.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultReset {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultReset)
	}
	if est.ReopensOnSYN(false /* replyDir */) {
		t.Error("ReopensOnSYN(original) = true after a responder reset of an established connection, want false")
	}
}

// An in-window RST ahead of the last ACK may elicit a challenge ACK.
// Conntrack keeps the binding until the reset is confirmed or times out.
func TestOutOfSequenceResetKeepsConnectionAlive(t *testing.T) {
	tcb := connected(t, 1000, 5000, 30000, 30000)

	// A RST one past the next expected sequence is still inside the window.
	tcp := make(header.TCP, header.TCPMinimumSize)
	tcp.Encode(&header.TCPFields{
		SeqNum:     1002,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagRst,
	})
	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}
	if got := tcb.State(); got != tcpconntrack.ResultAlive {
		t.Fatalf("State() = %v, want %v", got, tcpconntrack.ResultAlive)
	}
	if !tcb.ResetPending() {
		t.Fatal("in-window RST ahead of the last ACK did not shorten the connection lifetime")
	}
	if tcb.ReopensOnSYN(false /* replyDir */) {
		t.Error("ReopensOnSYN(original) = true while the connection is live, want false")
	}

	tcp.Encode(&header.TCPFields{
		SeqNum:     5001,
		AckNum:     1001,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 30000,
	})
	if got := tcb.UpdateStateReply(tcp, 0); got != tcpconntrack.ResultAlive || tcb.ResetPending() {
		t.Fatalf("challenge ACK: state = %v, reset pending = %t, want alive without pending reset", got, tcb.ResetPending())
	}

	// A RST at the receiver's next expected sequence still closes the flow.
	tcp.Encode(&header.TCPFields{
		SeqNum:     1001,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagRst,
	})
	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultReset {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultReset)
	}
}

// An immediate RST may follow the last segment even before its ACK arrives.
func TestResetAtEndOfSegmentTrain(t *testing.T) {
	tests := []struct {
		name       string
		retransmit int
		seq        uint32
		want       tcpconntrack.Result
	}{
		{"end of last segment", 0, 1009, tcpconntrack.ResultReset},
		{"inside last segment", 0, 1008, tcpconntrack.ResultAlive},
		{"beyond last segment", 0, 1010, tcpconntrack.ResultAlive},
		{"end of retransmission", 3, 1004, tcpconntrack.ResultReset},
		{"old send end after retransmission", 3, 1009, tcpconntrack.ResultAlive},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tcb := connected(t, 1000, 5000, 30000, 30000)

			tcp := make(header.TCP, header.TCPMinimumSize)
			tcp.Encode(&header.TCPFields{
				SeqNum:     1001,
				AckNum:     5001,
				DataOffset: header.TCPMinimumSize,
				Flags:      header.TCPFlagAck | header.TCPFlagPsh,
				WindowSize: 30000,
			})
			if got := tcb.UpdateStateOriginal(tcp, 8); got != tcpconntrack.ResultAlive {
				t.Fatalf("data segment update = %v, want %v", got, tcpconntrack.ResultAlive)
			}

			if tc.retransmit != 0 {
				if got := tcb.UpdateStateOriginal(tcp, tc.retransmit); got != tcpconntrack.ResultAlive {
					t.Fatalf("retransmission = %v, want established", got)
				}
			}

			tcp.Encode(&header.TCPFields{
				SeqNum:     tc.seq,
				DataOffset: header.TCPMinimumSize,
				Flags:      header.TCPFlagRst,
			})
			if got := tcb.UpdateStateOriginal(tcp, 0); got != tc.want {
				t.Fatalf("RST at sequence %d: got %v, want %v", tc.seq, got, tc.want)
			}
			if got, want := tcb.ReopensOnSYN(false /* replyDir */), tc.want == tcpconntrack.ResultReset; got != want {
				t.Errorf("ReopensOnSYN(original) after RST at %d = %v, want %v", tc.seq, got, want)
			}
		})
	}
}

// TestResetUsesAcknowledgedProgressWithDataInFlight checks that a RST is
// accepted at the receiver's acknowledged progress with data in flight. The
// intervening reply ACK breaks the segment train even though 1009 remains
// the send high-water mark.
func TestResetUsesAcknowledgedProgressWithDataInFlight(t *testing.T) {
	tcb := connected(t, 1000, 5000, 30000, 30000)

	tcp := make(header.TCP, header.TCPMinimumSize)
	tcp.Encode(&header.TCPFields{
		SeqNum:     1001,
		AckNum:     5001,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 30000,
	})
	if got := tcb.UpdateStateOriginal(tcp, 8); got != tcpconntrack.ResultAlive {
		t.Fatalf("data update = %v, want established", got)
	}
	tcp.Encode(&header.TCPFields{
		SeqNum:     5001,
		AckNum:     1004,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 30000,
	})
	if got := tcb.UpdateStateReply(tcp, 0); got != tcpconntrack.ResultAlive {
		t.Fatalf("partial ACK update = %v, want established", got)
	}

	for _, seq := range []uint32{1009, 1001, 1004} {
		tcp.Encode(&header.TCPFields{
			SeqNum:     seq,
			DataOffset: header.TCPMinimumSize,
			Flags:      header.TCPFlagRst,
		})
		want := tcpconntrack.ResultAlive
		if seq == 1004 {
			want = tcpconntrack.ResultReset
		}
		if got := tcb.UpdateStateOriginal(tcp, 0); got != want {
			t.Fatalf("RST at sequence %d with receiver ACK 1004 and send end 1009: got %v, want %v", seq, got, want)
		}
	}
	if !tcb.ReopensOnSYN(false /* replyDir */) {
		t.Error("the accepted originator reset did not make the connection reopenable")
	}
}

// TestUnscaledHandshakeMaxWin checks that the SYN and SYN-ACK window
// advertisements initialize the ACK-window maxima unscaled: with a window of
// 30000 and a scale of 7, an ACK 100000 bytes behind the send end is older
// than the negotiated window and must not replace the recorded reset, while
// a duplicate ACK within the window still does.
func TestUnscaledHandshakeMaxWin(t *testing.T) {
	const scale = 7
	const window = 30000
	const iss = 5000000
	const irs = 7000

	// SYN with a window scale option.
	syn := make(header.TCP, header.TCPMinimumSize+4)
	syn.Encode(&header.TCPFields{
		SeqNum:     iss,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize + 4,
		Flags:      header.TCPFlagSyn,
		WindowSize: window,
	})
	header.EncodeWSOption(scale, syn[header.TCPMinimumSize:])

	tcb := tcpconntrack.TCB{}
	tcb.Init(syn, dataLen(syn))

	// SYN-ACK with a window scale option.
	synAck := make(header.TCP, header.TCPMinimumSize+4)
	synAck.Encode(&header.TCPFields{
		SeqNum:     irs,
		AckNum:     iss + 1,
		DataOffset: header.TCPMinimumSize + 4,
		Flags:      header.TCPFlagSyn | header.TCPFlagAck,
		WindowSize: window,
	})
	header.EncodeWSOption(scale, synAck[header.TCPMinimumSize:])
	if r := tcb.UpdateStateReply(synAck, dataLen(synAck)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Final ACK of the handshake.
	ack := make(header.TCP, header.TCPMinimumSize)
	ack.Encode(&header.TCPFields{
		SeqNum:     iss + 1,
		AckNum:     irs + 1,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: window,
	})
	if r := tcb.UpdateStateOriginal(ack, dataLen(ack)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// RST from the originator at its next sequence number.
	rst := make(header.TCP, header.TCPMinimumSize)
	rst.Encode(&header.TCPFields{
		SeqNum:     iss + 1,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagRst,
	})
	if r := tcb.UpdateStateOriginal(rst, dataLen(rst)); r != tcpconntrack.ResultReset {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultReset)
	}

	// A reply ACK 100000 bytes behind the send end is older than the
	// unscaled window and must not replace the recorded reset.
	stale := make(header.TCP, header.TCPMinimumSize)
	stale.Encode(&header.TCPFields{
		SeqNum:     irs + 1,
		AckNum:     iss + 1 - 100000,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: window,
	})
	if r := tcb.UpdateStateReply(stale, dataLen(stale)); r != tcpconntrack.ResultReset {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultReset)
	}
	if !tcb.ReopensOnSYN(false /* replyDir */) {
		t.Error("ReopensOnSYN(original) = false after a stale reply ACK, want true")
	}

	// A duplicate reply ACK within the window is still recorded and
	// replaces the recorded reset.
	dup := make(header.TCP, header.TCPMinimumSize)
	dup.Encode(&header.TCPFields{
		SeqNum:     irs + 1,
		AckNum:     iss + 1,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: window,
	})
	if r := tcb.UpdateStateReply(dup, dataLen(dup)); r != tcpconntrack.ResultReset {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultReset)
	}
	if tcb.ReopensOnSYN(false /* replyDir */) {
		t.Error("ReopensOnSYN(original) = true after a duplicate reply ACK, want false")
	}
}

// TestResetCloseHistoryRules checks the CLOSE history rules: a bare SYN in
// the reply direction is ignored and must not clear the recorded close,
// while a RST is recorded even outside the old window.
func TestResetCloseHistoryRules(t *testing.T) {
	tcb := connected(t, 1000, 5000, 30000, 30000)

	// Reset from the originator, inside its window.
	tcp := make(header.TCP, header.TCPMinimumSize)
	tcp.Encode(&header.TCPFields{
		SeqNum:     1001,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagRst,
	})
	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultReset {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultReset)
	}

	// A bare SYN in the reply direction is ignored: the recorded originator
	// reset still reopens the connection.
	tcp.Encode(&header.TCPFields{
		SeqNum:     9000,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn,
		WindowSize: 30000,
	})
	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultReset {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultReset)
	}
	if !tcb.ReopensOnSYN(false /* replyDir */) {
		t.Error("ReopensOnSYN(original) = false after an ignored reply SYN, want true")
	}

	// Reset from the responder instead, then a client RST outside the old
	// window: the RST is still recorded, so the next client SYN reopens.
	tcb2 := connected(t, 1000, 5000, 30000, 30000)
	tcp.Encode(&header.TCPFields{
		SeqNum:     5001,
		AckNum:     1001,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagRst | header.TCPFlagAck,
		WindowSize: 30000,
	})
	if r := tcb2.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultReset {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultReset)
	}
	if tcb2.ReopensOnSYN(false /* replyDir */) {
		t.Error("ReopensOnSYN(original) = true after a responder reset, want false")
	}
	tcp.Encode(&header.TCPFields{
		SeqNum:     1001 + 2*30000,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagRst,
	})
	if r := tcb2.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultReset {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultReset)
	}
	if !tcb2.ReopensOnSYN(false /* replyDir */) {
		t.Error("ReopensOnSYN(original) = false after an out-of-window client RST, want true")
	}
}
