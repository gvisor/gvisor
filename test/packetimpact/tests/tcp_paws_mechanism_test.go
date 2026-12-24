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

package tcp_paws_mechanism_test

import (
	"encoding/hex"
	"flag"
	"math"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/test/packetimpact/testbench"
)

func init() {
	testbench.Initialize(flag.CommandLine)
}

// connect opens a connection whose handshake uses tsVal. It returns the DUT's
// end of the connection and the timestamp to echo.
func connect(
	t *testing.T,
	dut *testbench.DUT,
	conn *testbench.TCPIPv4,
	listenFD int32,
	tsVal uint32,
) (int32, uint32) {
	t.Helper()
	conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagSyn), Options: timestamp(tsVal, 0)})
	synAck, err := conn.Expect(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagSyn | header.TCPFlagAck)}, time.Second)
	if err != nil {
		t.Fatalf("expected a SYN-ACK: %s", err)
	}
	synOpts := header.ParseSynOptions(synAck.Options, true /* isAck */)
	if !synOpts.TS {
		t.Fatalf("expected a timestamp in the SYN-ACK, got options:\n%s", hex.Dump(synAck.Options))
	}
	conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), Options: timestamp(tsVal, synOpts.TSVal)})
	acceptFD, _ := dut.Accept(t, listenFD)
	return acceptFD, synOpts.TSVal
}

func timestamp(tsVal, tsEcr uint32) []byte {
	options := make([]byte, header.TCPOptionTSLength)
	header.EncodeTSOption(tsVal, tsEcr, options)
	return options
}

const recentTSVal = 1 << 30

func TestPAWSData(t *testing.T) {
	for _, tc := range []struct {
		name string
		// handshake is the timestamp of the segments before the data.
		handshake uint32
		tsVal     uint32
		accepted  bool
		tsEcr     uint32
	}{
		{name: "Equal", handshake: recentTSVal, tsVal: recentTSVal, accepted: true, tsEcr: recentTSVal},
		{name: "OneTickOld", handshake: recentTSVal, tsVal: recentTSVal - 1, accepted: true, tsEcr: recentTSVal},
		{name: "TwoTicksOld", handshake: recentTSVal, tsVal: recentTSVal - 2, tsEcr: recentTSVal},
		{name: "OldAcrossZero", handshake: 1, tsVal: math.MaxUint32, tsEcr: 1},
		{name: "ZeroInHandshake", handshake: 0, tsVal: math.MaxUint32, accepted: true, tsEcr: math.MaxUint32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dut := testbench.NewDUT(t)
			listenFD, remotePort := dut.CreateListener(t, unix.SOCK_STREAM, unix.IPPROTO_TCP, 1 /* backlog */)
			defer dut.Close(t, listenFD)
			conn := dut.Net.NewTCPIPv4(t, testbench.TCP{DstPort: &remotePort}, testbench.TCP{SrcPort: &remotePort})
			defer conn.Close(t)
			acceptFD, tsEcr := connect(t, &dut, &conn, listenFD, tc.handshake)
			defer dut.Close(t, acceptFD)

			ackNum := uint32(*conn.LocalSeqNum(t))
			conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), Options: timestamp(tc.tsVal, tsEcr)}, &testbench.Payload{Bytes: []byte("Sample Data")})
			if tc.accepted {
				ackNum = uint32(*conn.LocalSeqNum(t))
			}
			got, err := conn.Expect(t, testbench.TCP{AckNum: &ackNum, Flags: testbench.TCPFlags(header.TCPFlagAck)}, time.Second)
			if err != nil {
				t.Fatalf("expected an ACK with AckNum %d: %s", ackNum, err)
			}
			if opts := header.ParseTCPOptions(got.Options); !opts.TS || opts.TSEcr != tc.tsEcr {
				t.Errorf("got TS = %t, TSEcr = %d, want TSEcr = %d", opts.TS, opts.TSEcr, tc.tsEcr)
			}
		})
	}
}

// TestPAWSDuplicateACK checks that the DUT accepts a duplicate ACK that is
// slightly old, because the network can change the order of two duplicate ACKs.
// It must reject other old segments.
func TestPAWSDuplicateACK(t *testing.T) {
	for _, tc := range []struct {
		name     string
		age      uint32
		flags    header.TCPFlags
		newACK   bool
		accepted bool
	}{
		{name: "Reordered", age: 50, accepted: true},
		{name: "Old", age: 1 << 20},
		{name: "FIN", age: 50, flags: header.TCPFlagFin},
		{name: "NewACKNumber", age: 50, newACK: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dut := testbench.NewDUT(t)
			listenFD, remotePort := dut.CreateListener(t, unix.SOCK_STREAM, unix.IPPROTO_TCP, 1 /* backlog */)
			defer dut.Close(t, listenFD)
			conn := dut.Net.NewTCPIPv4(t, testbench.TCP{DstPort: &remotePort}, testbench.TCP{SrcPort: &remotePort})
			defer conn.Close(t)
			acceptFD, tsEcr := connect(t, &dut, &conn, listenFD, recentTSVal)
			defer dut.Close(t, acceptFD)

			// Leave data of the DUT without an ACK.
			sampleData := []byte("Sample Data")
			unacked := uint32(*conn.RemoteSeqNum(t))
			dut.Send(t, acceptFD, sampleData, 0)
			if _, err := conn.ExpectData(t, &testbench.TCP{}, &testbench.Payload{Bytes: sampleData}, time.Second); err != nil {
				t.Fatalf("expected data: %s", err)
			}

			// The DUT answers a segment that it rejects, and repeats its ACK
			// number. Retransmitted data has the PSH flag, so it does not look
			// like an answer.
			ackNum := unacked
			if tc.newACK {
				ackNum = uint32(*conn.RemoteSeqNum(t))
			}
			rcvNxt := uint32(*conn.LocalSeqNum(t))
			conn.Send(t, testbench.TCP{AckNum: &ackNum, Flags: testbench.TCPFlags(header.TCPFlagAck | tc.flags), Options: timestamp(recentTSVal-tc.age, tsEcr)})
			_, err := conn.Expect(t, testbench.TCP{AckNum: &rcvNxt, Flags: testbench.TCPFlags(header.TCPFlagAck)}, time.Second)
			if accepted := err != nil; accepted != tc.accepted {
				t.Errorf("got accepted = %t, want %t", accepted, tc.accepted)
			}
		})
	}
}

// TestPAWSForgedTimestamp checks that a segment with a future timestamp and an
// ACK number that the peer cannot send does not make the DUT reject the next
// segment of the peer.
func TestPAWSForgedTimestamp(t *testing.T) {
	dut := testbench.NewDUT(t)
	listenFD, remotePort := dut.CreateListener(t, unix.SOCK_STREAM, unix.IPPROTO_TCP, 1 /* backlog */)
	defer dut.Close(t, listenFD)
	conn := dut.Net.NewTCPIPv4(t, testbench.TCP{DstPort: &remotePort}, testbench.TCP{SrcPort: &remotePort})
	defer conn.Close(t)
	acceptFD, tsEcr := connect(t, &dut, &conn, listenFD, recentTSVal)
	defer dut.Close(t, acceptFD)

	forgedAck := uint32(*conn.RemoteSeqNum(t)) + 1
	conn.Send(t, testbench.TCP{AckNum: &forgedAck, Flags: testbench.TCPFlags(header.TCPFlagAck), Options: timestamp(recentTSVal+math.MaxInt32, tsEcr)})

	conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), Options: timestamp(recentTSVal+1, tsEcr)}, &testbench.Payload{Bytes: []byte("Sample Data")})
	got, err := conn.Expect(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck)}, time.Second)
	if err != nil {
		t.Fatalf("expected an ACK for the data: %s", err)
	}
	if opts := header.ParseTCPOptions(got.Options); !opts.TS || opts.TSEcr != recentTSVal+1 {
		t.Errorf("got TS = %t, TSEcr = %d, want TSEcr = %d", opts.TS, opts.TSEcr, recentTSVal+1)
	}
}
