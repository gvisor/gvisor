// Copyright 2020 The gVisor Authors.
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

package tcp_rcv_buf_space_test

import (
	"context"
	"flag"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/test/packetimpact/testbench"
)

func init() {
	testbench.Initialize(flag.CommandLine)
}

// TestReduceRecvBuf verifies that shrinking the buffer below the amount of
// queued data can make the receiver drop a segment inside its advertised window.
func TestReduceRecvBuf(t *testing.T) {
	dut := testbench.NewDUT(t)
	listenFd, remotePort := dut.CreateListener(t, unix.SOCK_STREAM, unix.IPPROTO_TCP, 1)
	defer dut.Close(t, listenFd)
	conn := dut.Net.NewTCPIPv4(t, testbench.TCP{DstPort: &remotePort}, testbench.TCP{SrcPort: &remotePort})
	defer conn.Close(t)

	conn.Connect(t)
	acceptFd, _ := dut.Accept(t, listenFd)
	defer dut.Close(t, acceptFd)

	// Fill the socket at its original receive buffer size. Keep the data
	// queued when reducing the receive buffer.
	const pktSize = 1400
	const fillSize = 12 * pktSize
	data := testbench.GenerateRandomPayload(t, fillSize+pktSize)
	for off := 0; off < fillSize; off += pktSize {
		conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck)}, &testbench.Payload{Bytes: data[off : off+pktSize]})
	}
	ack, err := conn.Expect(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck)}, 3*time.Second)
	if err != nil {
		t.Fatalf("waiting for ACK of the initial %d bytes: %v", fillSize, err)
	}
	if *ack.WindowSize < pktSize {
		t.Fatalf("DUT advertised a %d-byte window, want room for a %d-byte segment", *ack.WindowSize, pktSize)
	}

	dut.SetSockOptInt(t, acceptFd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4096)
	if size := dut.GetSockOptInt(t, acceptFd, unix.SOL_SOCKET, unix.SO_RCVBUF); size >= fillSize {
		t.Fatalf("DUT receive buffer is %d bytes, want less than %d queued bytes", size, fillSize)
	}
	conn.Drain(t)
	conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck)}, &testbench.Payload{Bytes: data[fillSize:]})

	// A full receive buffer can silently drop data. Send an empty probe
	// one byte before the next expected sequence to elicit an ACK.
	conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), SeqNum: testbench.Uint32(*ack.AckNum - 1)})
	if _, err := conn.Expect(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: ack.AckNum}, 3*time.Second); err != nil {
		t.Fatalf("waiting for an unchanged ACK after reducing the receive buffer: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if n, _, err := dut.RecvWithErrno(ctx, t, acceptFd, fillSize, unix.MSG_WAITALL); n != fillSize {
		t.Fatalf("recv returned %d bytes, want %d: %v", n, fillSize, err)
	}
	if n, _, err := dut.RecvWithErrno(ctx, t, acceptFd, 1, unix.MSG_DONTWAIT); n != -1 || err != unix.EAGAIN {
		t.Fatalf("recv after draining the buffer = %d, %v; want -1, EAGAIN", n, err)
	}
}
