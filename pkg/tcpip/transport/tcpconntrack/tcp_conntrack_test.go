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

package tcpconntrack_test

import (
	"os"
	"testing"

	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcpconntrack"
)

// connected creates a connection tracker TCB and sets it to a connected state
// by performing a 3-way handshake.
func connected(t *testing.T, iss, irs uint32, isw, irw uint16) *tcpconntrack.TCB {
	// Send SYN.
	tcp := make(header.TCP, header.TCPMinimumSize)
	tcp.Encode(&header.TCPFields{
		SeqNum:     iss,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn,
		WindowSize: irw,
	})

	tcb := tcpconntrack.TCB{}
	tcb.Init(tcp, dataLen(tcp))

	// Receive SYN-ACK.
	tcp.Encode(&header.TCPFields{
		SeqNum:     irs,
		AckNum:     iss + 1,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn | header.TCPFlagAck,
		WindowSize: isw,
	})

	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Send ACK.
	tcp.Encode(&header.TCPFields{
		SeqNum:     iss + 1,
		AckNum:     irs + 1,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: irw,
	})

	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	return &tcb
}

func TestConnectionRefused(t *testing.T) {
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

	// Receive RST.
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
}

func TestConnectionRefusedInSynRcvd(t *testing.T) {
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

	// Receive SYN.
	tcp.Encode(&header.TCPFields{
		SeqNum:     789,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn,
		WindowSize: 50000,
	})

	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Receive RST with no ACK.
	tcp.Encode(&header.TCPFields{
		SeqNum:     790,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagRst,
		WindowSize: 50000,
	})

	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultReset {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultReset)
	}
}

func TestConnectionResetInSynRcvd(t *testing.T) {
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

	// Receive SYN.
	tcp.Encode(&header.TCPFields{
		SeqNum:     789,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn,
		WindowSize: 50000,
	})

	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Send RST with no ACK.
	tcp.Encode(&header.TCPFields{
		SeqNum:     1235,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagRst,
	})

	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultReset {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultReset)
	}
}

func TestRetransmitOnSynSent(t *testing.T) {
	// Send initial SYN.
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

	// Retransmit the same SYN.
	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultConnecting {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultConnecting)
	}
}

func TestRetransmitOnSynRcvd(t *testing.T) {
	// Send initial SYN.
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

	// Receive SYN. This will cause the state to go to SYN-RCVD.
	tcp.Encode(&header.TCPFields{
		SeqNum:     789,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn,
		WindowSize: 50000,
	})

	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Retransmit the original SYN.
	tcp.Encode(&header.TCPFields{
		SeqNum:     1234,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn,
		WindowSize: 30000,
	})

	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Transmit a SYN-ACK.
	tcp.Encode(&header.TCPFields{
		SeqNum:     1234,
		AckNum:     790,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn | header.TCPFlagAck,
		WindowSize: 30000,
	})

	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}
}

func TestClosedByOriginator(t *testing.T) {
	tcb := connected(t, 1234, 789, 30000, 50000)

	// Send FIN.
	tcp := make(header.TCP, header.TCPMinimumSize)
	tcp.Encode(&header.TCPFields{
		SeqNum:     1235,
		AckNum:     790,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck | header.TCPFlagFin,
		WindowSize: 30000,
	})

	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Receive FIN/ACK.
	tcp.Encode(&header.TCPFields{
		SeqNum:     790,
		AckNum:     1236,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck | header.TCPFlagFin,
		WindowSize: 50000,
	})

	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Send ACK.
	tcp.Encode(&header.TCPFields{
		SeqNum:     1236,
		AckNum:     791,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 30000,
	})

	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultClosedByOriginator {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultClosedByOriginator)
	}
}

func TestClosedByResponder(t *testing.T) {
	tcb := connected(t, 1234, 789, 30000, 50000)

	// Receive FIN.
	tcp := make(header.TCP, header.TCPMinimumSize)
	tcp.Encode(&header.TCPFields{
		SeqNum:     790,
		AckNum:     1235,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck | header.TCPFlagFin,
		WindowSize: 50000,
	})

	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Send FIN/ACK.
	tcp.Encode(&header.TCPFields{
		SeqNum:     1235,
		AckNum:     791,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck | header.TCPFlagFin,
		WindowSize: 30000,
	})

	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Receive ACK.
	tcp.Encode(&header.TCPFields{
		SeqNum:     791,
		AckNum:     1236,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 50000,
	})

	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultClosedByResponder {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultClosedByResponder)
	}
}

func TestSendAndReceiveDataClosedByOriginator(t *testing.T) {
	sseq := uint32(1234)
	rseq := uint32(789)
	tcb := connected(t, sseq, rseq, 30000, 50000)
	sseq++
	rseq++

	// Send some data.
	tcp := make(header.TCP, header.TCPMinimumSize+1024)

	for i := uint32(0); i < 10; i++ {
		// Send some data.
		tcp.Encode(&header.TCPFields{
			SeqNum:     sseq,
			AckNum:     rseq,
			DataOffset: header.TCPMinimumSize,
			Flags:      header.TCPFlagAck,
			WindowSize: 30000,
		})
		sseq += uint32(dataLen(tcp)) - header.TCPMinimumSize

		if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
			t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
		}

		// Receive ack for data.
		tcp.Encode(&header.TCPFields{
			SeqNum:     rseq,
			AckNum:     sseq,
			DataOffset: header.TCPMinimumSize,
			Flags:      header.TCPFlagAck,
			WindowSize: 50000,
		})

		if r := tcb.UpdateStateReply(tcp[:header.TCPMinimumSize], dataLen(tcp)); r != tcpconntrack.ResultAlive {
			t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
		}
	}

	for i := uint32(0); i < 10; i++ {
		// Receive some data.
		tcp.Encode(&header.TCPFields{
			SeqNum:     rseq,
			AckNum:     sseq,
			DataOffset: header.TCPMinimumSize,
			Flags:      header.TCPFlagAck,
			WindowSize: 50000,
		})
		rseq += uint32(dataLen(tcp))

		if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
			t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
		}

		// Send ack for data.
		tcp.Encode(&header.TCPFields{
			SeqNum:     sseq,
			AckNum:     rseq,
			DataOffset: header.TCPMinimumSize,
			Flags:      header.TCPFlagAck,
			WindowSize: 30000,
		})

		if r := tcb.UpdateStateOriginal(tcp[:header.TCPMinimumSize], dataLen(tcp)); r != tcpconntrack.ResultAlive {
			t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
		}
	}

	// Send FIN.
	tcp = tcp[:header.TCPMinimumSize]
	tcp.Encode(&header.TCPFields{
		SeqNum:     sseq,
		AckNum:     rseq,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck | header.TCPFlagFin,
		WindowSize: 30000,
	})
	sseq++

	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Receive FIN/ACK.
	tcp.Encode(&header.TCPFields{
		SeqNum:     rseq,
		AckNum:     sseq,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck | header.TCPFlagFin,
		WindowSize: 50000,
	})
	rseq++

	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Send ACK.
	tcp.Encode(&header.TCPFields{
		SeqNum:     sseq,
		AckNum:     rseq,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 30000,
	})

	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultClosedByOriginator {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultClosedByOriginator)
	}
}

func TestIgnoreBadResetOnSynSent(t *testing.T) {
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

	// Receive a RST with a bad ACK, it should not cause the connection to
	// be reset.
	acks := []uint32{1234, 1236, 1000, 5000}
	flags := []header.TCPFlags{header.TCPFlagRst, header.TCPFlagRst | header.TCPFlagAck}
	for _, a := range acks {
		for _, f := range flags {
			tcp.Encode(&header.TCPFields{
				SeqNum:     789,
				AckNum:     a,
				DataOffset: header.TCPMinimumSize,
				Flags:      f,
				WindowSize: 50000,
			})

			if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultConnecting {
				t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
			}
		}
	}

	// Complete the handshake.
	// Receive SYN-ACK.
	tcp.Encode(&header.TCPFields{
		SeqNum:     789,
		AckNum:     1235,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn | header.TCPFlagAck,
		WindowSize: 50000,
	})

	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Send ACK.
	tcp.Encode(&header.TCPFields{
		SeqNum:     1235,
		AckNum:     790,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 30000,
	})

	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}
}

// dataLen returns the length of the TCP payload assuming that both the header
// and payload are in tcp.
func dataLen(tcp header.TCP) int {
	return len(tcp) - int(tcp.DataOffset())
}

func TestWindowScaling(t *testing.T) {
	// Send SYN with WS option (scale 2).
	opts := make([]byte, 4)
	_ = header.EncodeWSOption(2, opts)
	_ = header.EncodeNOP(opts[3:])

	tcp := make(header.TCP, header.TCPMinimumSize+len(opts))
	tcp.Encode(&header.TCPFields{
		SeqNum:     1234,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize + uint8(len(opts)),
		Flags:      header.TCPFlagSyn,
		WindowSize: 10000,
	})
	copy(tcp[header.TCPMinimumSize:], opts)

	tcb := tcpconntrack.TCB{}
	tcb.Init(tcp, dataLen(tcp))

	// Receive SYN-ACK with WS option (scale 3).
	_ = header.EncodeWSOption(3, opts)
	_ = header.EncodeNOP(opts[3:])

	tcp.Encode(&header.TCPFields{
		SeqNum:     789,
		AckNum:     1235,
		DataOffset: header.TCPMinimumSize + uint8(len(opts)),
		Flags:      header.TCPFlagSyn | header.TCPFlagAck,
		WindowSize: 20000,
	})
	copy(tcp[header.TCPMinimumSize:], opts)

	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Send another packet from reply to update window with scaling.
	tcp = make(header.TCP, header.TCPMinimumSize)
	tcp.Encode(&header.TCPFields{
		SeqNum:     790,
		AckNum:     1235,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 20000,
	})
	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Now connection is established.
	// Original window size advertised by reply was 20000 << 3 = 160000.
	// So reply can accept sequence numbers up to 1235 + 160000 = 161235.

	// Send data from original with sequence number within that range.
	// Let's send a packet at seq 100000.
	tcp.Encode(&header.TCPFields{
		SeqNum:     100000,
		AckNum:     790,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 10000,
	})

	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Send FIN from original at seq 100000.
	tcp.Encode(&header.TCPFields{
		SeqNum:     100000,
		AckNum:     790,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck | header.TCPFlagFin,
		WindowSize: 10000,
	})
	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Receive ACK for FIN (ack 100001).
	tcp.Encode(&header.TCPFields{
		SeqNum:     790,
		AckNum:     100001,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 10000,
	})
	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Receive FIN from reply.
	tcp.Encode(&header.TCPFields{
		SeqNum:     790,
		AckNum:     100001,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck | header.TCPFlagFin,
		WindowSize: 10000,
	})
	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Send ACK from original.
	tcp.Encode(&header.TCPFields{
		SeqNum:     100001,
		AckNum:     791,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 10000,
	})
	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultClosedByOriginator {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultClosedByOriginator)
	}
}

func TestWindowScalingDisabled(t *testing.T) {
	tests := []struct {
		name        string
		synScale    int
		synAckScale int
	}{
		{name: "neither", synScale: -1, synAckScale: -1},
		{name: "syn_only", synScale: 3, synAckScale: -1},
		{name: "syn_ack_only", synScale: -1, synAckScale: 3},
	}

	makeHandshakeTCB := func(t *testing.T, synScale, synAckScale int) tcpconntrack.TCB {
		t.Helper()
		makeSyn := func(seq, ack uint32, flags header.TCPFlags, window uint16, scale int) header.TCP {
			if scale < 0 {
				tcp := make(header.TCP, header.TCPMinimumSize)
				tcp.Encode(&header.TCPFields{
					SeqNum:     seq,
					AckNum:     ack,
					DataOffset: header.TCPMinimumSize,
					Flags:      flags,
					WindowSize: window,
				})
				return tcp
			}
			opts := make([]byte, 4)
			_ = header.EncodeWSOption(scale, opts)
			_ = header.EncodeNOP(opts[3:])
			tcp := make(header.TCP, header.TCPMinimumSize+len(opts))
			tcp.Encode(&header.TCPFields{
				SeqNum:     seq,
				AckNum:     ack,
				DataOffset: header.TCPMinimumSize + uint8(len(opts)),
				Flags:      flags,
				WindowSize: window,
			})
			copy(tcp[header.TCPMinimumSize:], opts)
			return tcp
		}

		tcb := tcpconntrack.TCB{}
		syn := makeSyn(1234, 0, header.TCPFlagSyn, 10000, synScale)
		tcb.Init(syn, dataLen(syn))

		synAck := makeSyn(789, 1235, header.TCPFlagSyn|header.TCPFlagAck, 20000, synAckScale)
		if r := tcb.UpdateStateReply(synAck, dataLen(synAck)); r != tcpconntrack.ResultAlive {
			t.Fatalf("SYN-ACK result: got %v, want %v", r, tcpconntrack.ResultAlive)
		}

		// Send post-handshake ACKs in both directions so that if window scaling
		// were wrongly enabled on either side, the windows would expand to
		// 10000<<3 (80000) or 20000<<3 (160000).
		tcp := make(header.TCP, header.TCPMinimumSize)
		tcp.Encode(&header.TCPFields{
			SeqNum:     1235,
			AckNum:     790,
			DataOffset: header.TCPMinimumSize,
			Flags:      header.TCPFlagAck,
			WindowSize: 10000,
		})
		if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
			t.Fatalf("original ACK result: got %v, want %v", r, tcpconntrack.ResultAlive)
		}

		tcp.Encode(&header.TCPFields{
			SeqNum:     790,
			AckNum:     1235,
			DataOffset: header.TCPMinimumSize,
			Flags:      header.TCPFlagAck,
			WindowSize: 20000,
		})
		if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
			t.Fatalf("reply ACK result: got %v, want %v", r, tcpconntrack.ResultAlive)
		}
		return tcb
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// 1. Original direction: unscaled window is [1235, 21235).
			// A FIN at seq 100000 would be inside a scaled window (20000<<3 = 160000)
			// but must be ignored because window scaling was not negotiated.
			tcb := makeHandshakeTCB(t, tc.synScale, tc.synAckScale)
			tcp := make(header.TCP, header.TCPMinimumSize)
			tcp.Encode(&header.TCPFields{
				SeqNum:     100000,
				AckNum:     790,
				DataOffset: header.TCPMinimumSize,
				Flags:      header.TCPFlagAck | header.TCPFlagFin,
				WindowSize: 10000,
			})
			if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
				t.Fatalf("original out-of-window FIN: got %v, want %v", r, tcpconntrack.ResultAlive)
			}
			tcp.Encode(&header.TCPFields{
				SeqNum:     790,
				AckNum:     100001,
				DataOffset: header.TCPMinimumSize,
				Flags:      header.TCPFlagAck | header.TCPFlagFin,
				WindowSize: 20000,
			})
			if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
				t.Fatalf("reply FIN-ACK: got %v, want %v", r, tcpconntrack.ResultAlive)
			}
			tcp.Encode(&header.TCPFields{
				SeqNum:     100001,
				AckNum:     791,
				DataOffset: header.TCPMinimumSize,
				Flags:      header.TCPFlagAck,
				WindowSize: 10000,
			})
			if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
				t.Fatalf("final ACK after ignored original FIN: got %v, want %v", r, tcpconntrack.ResultAlive)
			}

			// 2. Reply direction: unscaled window is [790, 10790).
			// A FIN at seq 50000 would be inside a scaled window (10000<<3 = 80000)
			// but must be ignored because window scaling was not negotiated.
			tcbReply := makeHandshakeTCB(t, tc.synScale, tc.synAckScale)
			tcp.Encode(&header.TCPFields{
				SeqNum:     50000,
				AckNum:     1235,
				DataOffset: header.TCPMinimumSize,
				Flags:      header.TCPFlagAck | header.TCPFlagFin,
				WindowSize: 20000,
			})
			if r := tcbReply.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
				t.Fatalf("reply out-of-window FIN: got %v, want %v", r, tcpconntrack.ResultAlive)
			}
			tcp.Encode(&header.TCPFields{
				SeqNum:     1235,
				AckNum:     50001,
				DataOffset: header.TCPMinimumSize,
				Flags:      header.TCPFlagAck | header.TCPFlagFin,
				WindowSize: 10000,
			})
			if r := tcbReply.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
				t.Fatalf("original FIN-ACK: got %v, want %v", r, tcpconntrack.ResultAlive)
			}
			tcp.Encode(&header.TCPFields{
				SeqNum:     50001,
				AckNum:     1236,
				DataOffset: header.TCPMinimumSize,
				Flags:      header.TCPFlagAck,
				WindowSize: 20000,
			})
			if r := tcbReply.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
				t.Fatalf("final ACK after ignored reply FIN: got %v, want %v", r, tcpconntrack.ResultAlive)
			}

			// 3. In-window boundary: original FIN at seq 21234 (inside [1235, 21235))
			// is accepted and closes the connection.
			tcbBoundary := makeHandshakeTCB(t, tc.synScale, tc.synAckScale)
			tcp.Encode(&header.TCPFields{
				SeqNum:     21234,
				AckNum:     790,
				DataOffset: header.TCPMinimumSize,
				Flags:      header.TCPFlagAck | header.TCPFlagFin,
				WindowSize: 10000,
			})
			if r := tcbBoundary.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
				t.Fatalf("original in-window FIN: got %v, want %v", r, tcpconntrack.ResultAlive)
			}
			tcp.Encode(&header.TCPFields{
				SeqNum:     790,
				AckNum:     21235,
				DataOffset: header.TCPMinimumSize,
				Flags:      header.TCPFlagAck | header.TCPFlagFin,
				WindowSize: 20000,
			})
			if r := tcbBoundary.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
				t.Fatalf("reply FIN-ACK for in-window FIN: got %v, want %v", r, tcpconntrack.ResultAlive)
			}
			tcp.Encode(&header.TCPFields{
				SeqNum:     21235,
				AckNum:     791,
				DataOffset: header.TCPMinimumSize,
				Flags:      header.TCPFlagAck,
				WindowSize: 10000,
			})
			if r := tcbBoundary.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultClosedByOriginator {
				t.Fatalf("final ACK for in-window FIN: got %v, want %v", r, tcpconntrack.ResultClosedByOriginator)
			}
		})
	}
}

func TestWindowScalingMaxShiftCapped(t *testing.T) {
	// Send SYN with WS option (scale 15).
	opts := make([]byte, 4)
	_ = header.EncodeWSOption(15, opts)
	_ = header.EncodeNOP(opts[3:])

	tcp := make(header.TCP, header.TCPMinimumSize+len(opts))
	tcp.Encode(&header.TCPFields{
		SeqNum:     1234,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize + uint8(len(opts)),
		Flags:      header.TCPFlagSyn,
		WindowSize: 10000,
	})
	copy(tcp[header.TCPMinimumSize:], opts)

	tcb := tcpconntrack.TCB{}
	tcb.Init(tcp, dataLen(tcp))

	// Receive SYN-ACK with WS option (scale 15) and window 1000.
	// Both sides use 15, so both should cap at 14.
	_ = header.EncodeWSOption(15, opts)
	_ = header.EncodeNOP(opts[3:])

	tcp.Encode(&header.TCPFields{
		SeqNum:     789,
		AckNum:     1235,
		DataOffset: header.TCPMinimumSize + uint8(len(opts)),
		Flags:      header.TCPFlagSyn | header.TCPFlagAck,
		WindowSize: 1000,
	})
	copy(tcp[header.TCPMinimumSize:], opts)

	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Send another packet from reply to update window with scaling.
	// Window 1000. Effective window should be 1000 << 14 = 16384000.
	// If not capped (15), it would be 1000 << 15 = 32768000.
	tcp = make(header.TCP, header.TCPMinimumSize)
	tcp.Encode(&header.TCPFields{
		SeqNum:     790,
		AckNum:     1235,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 1000,
	})
	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Send data from original with seq 20,000,000 (out of capped window, in
	// uncapped window).
	tcp.Encode(&header.TCPFields{
		SeqNum:     1235 + 20000000,
		AckNum:     790,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 10000,
	})

	// It should be IGNORED because it is out of window.
	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}
	if got := tcb.OriginalSendSequenceNumber(); got != 1235 {
		t.Fatalf("tcb.OriginalSendSequenceNumber() = %v, want %v", got, 1235)
	}

	// Verify it was ignored by trying to close connection with advanced seq.
	// If it was accepted, FIN at 1235 + 20000100 would be accepted.
	// If it was ignored, FIN at 1235 + 20000100 is out of window and ignored.
	tcp.Encode(&header.TCPFields{
		SeqNum:     1235 + 20000100,
		AckNum:     790,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck | header.TCPFlagFin,
		WindowSize: 10000,
	})
	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Receive FIN/ACK from reply.
	tcp.Encode(&header.TCPFields{
		SeqNum:     790,
		AckNum:     1235 + 20000101,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck | header.TCPFlagFin,
		WindowSize: 10000,
	})
	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Send ACK from original.
	tcp.Encode(&header.TCPFields{
		SeqNum:     1235 + 20000101,
		AckNum:     791,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 10000,
	})

	// Should NOT be closed because FIN was ignored!
	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Send an ACK from original to update reply's window with scaling.
	// Effective window should be 1000 << 14 = 16384000, not
	// 1000 << 15 = 32768000.
	tcp.Encode(&header.TCPFields{
		SeqNum:     1235,
		AckNum:     790,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 1000,
	})
	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("tcb.UpdateStateOriginal(seq=1235) = %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Send data from reply outside the capped window (16384000) but inside the
	// uncapped window (32768000).  It should be ignored.
	tcp = make(header.TCP, header.TCPMinimumSize+1)
	tcp.Encode(&header.TCPFields{
		SeqNum:     790 + 20000000,
		AckNum:     1235,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 1000,
	})
	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("tcb.UpdateStateReply(seq=%d) = %v, want %v", 790+20000000, r, tcpconntrack.ResultAlive)
	}
	if got := tcb.ReplySendSequenceNumber(); got != 790 {
		t.Fatalf("tcb.ReplySendSequenceNumber() = %v, want %v", got, 790)
	}

	// Send data from reply within the capped window to verify scaling is active.
	tcp.Encode(&header.TCPFields{
		SeqNum:     790 + 16384000,
		AckNum:     1235,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 1000,
	})
	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("tcb.UpdateStateReply(seq=%d) = %v, want %v", 790+16384000, r, tcpconntrack.ResultAlive)
	}
	if got := tcb.ReplySendSequenceNumber(); got != 790+16384001 {
		t.Fatalf("tcb.ReplySendSequenceNumber() = %v, want %v", got, 790+16384001)
	}
}

func TestWindowScalingSynAckNotScaled(t *testing.T) {
	// Send SYN with WS option (scale 3).
	opts := make([]byte, 4)
	_ = header.EncodeWSOption(3, opts)
	_ = header.EncodeNOP(opts[3:])

	tcp := make(header.TCP, header.TCPMinimumSize+len(opts))
	tcp.Encode(&header.TCPFields{
		SeqNum:     1234,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize + uint8(len(opts)),
		Flags:      header.TCPFlagSyn,
		WindowSize: 10000,
	})
	copy(tcp[header.TCPMinimumSize:], opts)

	tcb := tcpconntrack.TCB{}
	tcb.Init(tcp, dataLen(tcp))

	// Receive SYN-ACK with WS option (scale 3) and window 1000.
	_ = header.EncodeWSOption(3, opts)
	_ = header.EncodeNOP(opts[3:])

	tcp.Encode(&header.TCPFields{
		SeqNum:     789,
		AckNum:     1235,
		DataOffset: header.TCPMinimumSize + uint8(len(opts)),
		Flags:      header.TCPFlagSyn | header.TCPFlagAck,
		WindowSize: 1000,
	})
	copy(tcp[header.TCPMinimumSize:], opts)

	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Now connection is established.
	// Window in SYN-ACK should NOT be scaled. So window is 1000.
	// Data at 1235 + 500 should be ACCEPTED.
	tcp = make(header.TCP, header.TCPMinimumSize+100)
	tcp.Encode(&header.TCPFields{
		SeqNum:     1235 + 500,
		AckNum:     790,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 10000,
	})

	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Data at 1235 + 1500 should be IGNORED (out of window 1000).
	tcp.Encode(&header.TCPFields{
		SeqNum:     1235 + 1500,
		AckNum:     790,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 10000,
	})

	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Verify that 1235 + 1500 was ignored by sending ACK for it.
	// If it was accepted, ACK would be accepted.
	// If it was ignored, ACK is ahead of nxt and ignored.
	tcp = make(header.TCP, header.TCPMinimumSize)
	tcp.Encode(&header.TCPFields{
		SeqNum:     790,
		AckNum:     1235 + 1500,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 10000,
	})

	// Should not affect state.
	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Try to close connection using seq based on 1235 + 500 + 100 = 1235 + 600.
	// If 1235 + 1500 was ignored, this should work.
	tcp.Encode(&header.TCPFields{
		SeqNum:     1235 + 600,
		AckNum:     790,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck | header.TCPFlagFin,
		WindowSize: 10000,
	})
	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Receive FIN/ACK from reply.
	tcp.Encode(&header.TCPFields{
		SeqNum:     790,
		AckNum:     1235 + 601,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck | header.TCPFlagFin,
		WindowSize: 10000,
	})
	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Send ACK from original.
	tcp.Encode(&header.TCPFields{
		SeqNum:     1235 + 601,
		AckNum:     791,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 10000,
	})

	// Connection should CLOSE successfully!
	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultClosedByOriginator {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultClosedByOriginator)
	}
}

func TestWindowScalingSynAckBoundary(t *testing.T) {
	// Send SYN with WS option (scale 3).
	opts := make([]byte, 4)
	_ = header.EncodeWSOption(3, opts)
	_ = header.EncodeNOP(opts[3:])

	tcp := make(header.TCP, header.TCPMinimumSize+len(opts))
	tcp.Encode(&header.TCPFields{
		SeqNum:     1234,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize + uint8(len(opts)),
		Flags:      header.TCPFlagSyn,
		WindowSize: 10000,
	})
	copy(tcp[header.TCPMinimumSize:], opts)

	tcb := tcpconntrack.TCB{}
	tcb.Init(tcp, dataLen(tcp))

	// Receive SYN-ACK with WS option (scale 3) and window 1000.
	_ = header.EncodeWSOption(3, opts)
	_ = header.EncodeNOP(opts[3:])

	tcp.Encode(&header.TCPFields{
		SeqNum:     789,
		AckNum:     1235,
		DataOffset: header.TCPMinimumSize + uint8(len(opts)),
		Flags:      header.TCPFlagSyn | header.TCPFlagAck,
		WindowSize: 1000,
	})
	copy(tcp[header.TCPMinimumSize:], opts)

	if r := tcb.UpdateStateReply(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("Bad result: got %v, want %v", r, tcpconntrack.ResultAlive)
	}

	// Now connection is established.
	// Window in SYN-ACK should NOT be scaled, so the window is [1235, 2235].
	// header.Acceptable uses inclusive segSeq <= rcvAcc to match Linux.

	// Send data from original at the inclusive upper boundary:
	// 1235 + 1000 = 2235.
	// This should be accepted.
	tcp = make(header.TCP, header.TCPMinimumSize+1)
	tcp.Encode(&header.TCPFields{
		SeqNum:     2235,
		AckNum:     790,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 10000,
	})

	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("tcb.UpdateStateOriginal(seq=2235) = %v, want %v", r, tcpconntrack.ResultAlive)
	}
	if got := tcb.OriginalSendSequenceNumber(); got != 2236 {
		t.Fatalf("tcb.OriginalSendSequenceNumber() = %v, want %v", got, 2236)
	}

	// Send data from original past the boundary: 1235 + 1000 + 1 = 2236.
	// This should be ignored.
	tcp.Encode(&header.TCPFields{
		SeqNum:     2236,
		AckNum:     790,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 10000,
	})

	if r := tcb.UpdateStateOriginal(tcp, dataLen(tcp)); r != tcpconntrack.ResultAlive {
		t.Fatalf("tcb.UpdateStateOriginal(seq=2236) = %v, want %v", r, tcpconntrack.ResultAlive)
	}
	if got := tcb.OriginalSendSequenceNumber(); got != 2236 {
		t.Fatalf("tcb.OriginalSendSequenceNumber() = %v, want %v", got, 2236)
	}
}

func TestMain(m *testing.M) {
	refs.SetLeakMode(refs.LeaksPanic)
	code := m.Run()
	refs.DoLeakCheck()
	os.Exit(code)
}
