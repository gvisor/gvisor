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

// TestOutOfSequenceResetKeepsConnectionAlive checks that an in-window RST
// with the wrong sequence draws a challenge ACK, leaving the NAT binding
// intact. A RST at the receiver's next expected sequence closes the flow.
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
	if tcb.ReopensOnSYN(false /* replyDir */) {
		t.Error("ReopensOnSYN(original) = true while the connection is live, want false")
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

func TestResetImmediatelyAfterData(t *testing.T) {
	const rstAck = header.TCPFlagRst | header.TCPFlagAck
	peerNext := uint32(5001)
	for _, tc := range []struct {
		name  string
		seq   uint32
		flags header.TCPFlags
		ack   uint32
		want  tcpconntrack.Result
	}{
		{"at data end", 1009, header.TCPFlagRst, 0, tcpconntrack.ResultReset},
		{"inside data", 1008, header.TCPFlagRst, 0, tcpconntrack.ResultAlive},
		{"beyond data", 1010, header.TCPFlagRst, 0, tcpconntrack.ResultAlive},
		{"ACK at peer send end", 1009, rstAck, peerNext, tcpconntrack.ResultReset},
		{"ACK of unsent data", 1009, rstAck, peerNext + 1, tcpconntrack.ResultAlive},
		{"ACK at lower window edge", 1009, rstAck, peerNext - 66000, tcpconntrack.ResultReset},
		{"stale ACK", 1009, rstAck, peerNext - 66001, tcpconntrack.ResultAlive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tcb := connected(t, 1000, 5000, 30000, 30000)
			tcp := make(header.TCP, header.TCPMinimumSize)
			tcp.Encode(&header.TCPFields{
				SeqNum: 1001, AckNum: peerNext, DataOffset: header.TCPMinimumSize,
				Flags: header.TCPFlagAck, WindowSize: 30000,
			})
			if got := tcb.UpdateStateOriginal(tcp, 8); got != tcpconntrack.ResultAlive {
				t.Fatalf("data update = %v, want established", got)
			}
			tcp.Encode(&header.TCPFields{
				SeqNum: tc.seq, AckNum: tc.ack, DataOffset: header.TCPMinimumSize, Flags: tc.flags,
			})
			if got := tcb.UpdateStateOriginal(tcp, 0); got != tc.want {
				t.Fatalf("RST at %d after data ending at 1009: got %v, want %v", tc.seq, got, tc.want)
			}
			if got, want := tcb.ReopensOnSYN(false), tc.want == tcpconntrack.ResultReset; got != want {
				t.Errorf("ReopensOnSYN(original) = %t, want %t", got, want)
			}
		})
	}
}

func TestResetImmediatelyAfterOverlappingRetransmission(t *testing.T) {
	for _, tc := range []struct {
		name   string
		flags  header.TCPFlags
		window uint16
		rstSeq uint32
		want   tcpconntrack.Result
	}{
		{"inside retransmitted data", header.TCPFlagAck, 6, 1007, tcpconntrack.ResultAlive},
		{"at retransmitted data end", header.TCPFlagAck, 6, 1009, tcpconntrack.ResultReset},
		{"at FIN sequence", header.TCPFlagAck | header.TCPFlagFin, 6, 1009, tcpconntrack.ResultReset},
		{"after FIN", header.TCPFlagAck | header.TCPFlagFin, 6, 1010, tcpconntrack.ResultReset},
		{"after FIN outside window", header.TCPFlagAck | header.TCPFlagFin, 4, 1010, tcpconntrack.ResultReset},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tcb := connected(t, 1000, 5000, 8, 8)
			data := make(header.TCP, header.TCPMinimumSize)
			data.Encode(&header.TCPFields{
				SeqNum: 1001, AckNum: 5001, DataOffset: header.TCPMinimumSize,
				Flags: header.TCPFlagAck, WindowSize: 8,
			})
			if got := tcb.UpdateStateOriginal(data, 8); got != tcpconntrack.ResultAlive {
				t.Fatalf("data update = %v, want established", got)
			}
			tcp := make(header.TCP, header.TCPMinimumSize)
			tcp.Encode(&header.TCPFields{
				SeqNum: 5001, AckNum: 1005, DataOffset: header.TCPMinimumSize,
				Flags: header.TCPFlagAck, WindowSize: tc.window,
			})
			if got := tcb.UpdateStateReply(tcp, 0); got != tcpconntrack.ResultAlive {
				t.Fatalf("partial ACK update = %v, want established", got)
			}
			data.SetFlags(uint8(tc.flags))
			if got := tcb.UpdateStateOriginal(data, 8); got != tcpconntrack.ResultAlive {
				t.Fatalf("retransmission update = %v, want established", got)
			}
			tcp.Encode(&header.TCPFields{
				SeqNum: tc.rstSeq, DataOffset: header.TCPMinimumSize, Flags: header.TCPFlagRst,
			})
			if got := tcb.UpdateStateOriginal(tcp, 0); got != tc.want {
				t.Errorf("RST at %d after retransmitting [1001, 1009): got %v, want %v", tc.rstSeq, got, tc.want)
			}
		})
	}
}

func TestAcknowledgedProgressAfterOverlappingRetransmission(t *testing.T) {
	for _, tc := range []struct {
		name     string
		seq      uint32
		length   int
		wantNext uint32
	}{
		{"at window edge", 1001, 9, 1010},
		{"window wraps", 0xfffffff7, 8, 0xffffffff},
		{"segment wraps past window", 0xfffffff6, 10, 0xffffffff},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tcb := connected(t, tc.seq-1, 5000, 4, 4)
			data := make(header.TCP, header.TCPMinimumSize)
			data.Encode(&header.TCPFields{
				SeqNum: tc.seq, AckNum: 5001, DataOffset: header.TCPMinimumSize,
				Flags: header.TCPFlagAck, WindowSize: 4,
			})
			if got := tcb.UpdateStateOriginal(data, 4); got != tcpconntrack.ResultAlive {
				t.Fatalf("initial data = %v, want established", got)
			}
			ack := make(header.TCP, header.TCPMinimumSize)
			ack.Encode(&header.TCPFields{
				SeqNum: 5001, AckNum: tc.seq + 4, DataOffset: header.TCPMinimumSize,
				Flags: header.TCPFlagAck, WindowSize: 5,
			})
			if got := tcb.UpdateStateReply(ack, 0); got != tcpconntrack.ResultAlive {
				t.Fatalf("initial ACK = %v, want established", got)
			}
			if got := tcb.UpdateStateOriginal(data, tc.length); got != tcpconntrack.ResultAlive {
				t.Fatalf("overlapping data = %v, want established", got)
			}
			if got := uint32(tcb.OriginalSendSequenceNumber()); got != tc.wantNext {
				t.Errorf("send sequence = %d, want %d", got, tc.wantNext)
			}

			ack.SetAckNumber(tc.seq + 7)
			if got := tcb.UpdateStateReply(ack, 0); got != tcpconntrack.ResultAlive {
				t.Fatalf("partial ACK = %v, want established", got)
			}
			data.Encode(&header.TCPFields{
				SeqNum: tc.seq + uint32(tc.length), DataOffset: header.TCPMinimumSize, Flags: header.TCPFlagRst,
			})
			if got := tcb.UpdateStateOriginal(data, 0); got != tcpconntrack.ResultAlive {
				t.Errorf("RST at segment end after partial ACK = %v, want established", got)
			}
		})
	}
}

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
	for _, flags := range []header.TCPFlags{
		header.TCPFlagSyn | header.TCPFlagRst,
		header.TCPFlagFin | header.TCPFlagRst | header.TCPFlagAck,
	} {
		tcp.Encode(&header.TCPFields{
			SeqNum: 1001 + 10000000, DataOffset: header.TCPMinimumSize, Flags: flags,
		})
		tcb2.UpdateStateOriginal(tcp, 0)
		if tcb2.ReopensOnSYN(false) {
			t.Errorf("invalid flags %#x replaced the responder reset", uint8(flags))
		}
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
