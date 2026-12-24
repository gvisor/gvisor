// Copyright 2021 The gVisor Authors.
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

package tcp_syncookie_test

import (
	"bytes"
	"flag"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/test/packetimpact/testbench"
)

func init() {
	testbench.Initialize(flag.CommandLine)
}

// sendSACKSYN opens a connection with a SYN that offers SACK, and optionally
// timestamps. It returns the connection, which stays open until the end of the
// test, and the SYN-ACK.
func sendSACKSYN(
	t *testing.T,
	dut *testbench.DUT,
	port uint16,
	timestamps bool,
) (*testbench.TCPIPv4, *testbench.TCP) {
	t.Helper()
	conn := dut.Net.NewTCPIPv4(t, testbench.TCP{DstPort: &port}, testbench.TCP{SrcPort: &port})
	t.Cleanup(func() { conn.Close(t) })
	var opts [header.TCPOptionsMaximumSize]byte
	n := header.EncodeSACKPermittedOption(opts[:])
	if timestamps {
		n += header.EncodeTSOption(1 /* tsVal */, 0 /* tsEcr */, opts[n:])
	}
	n += header.AddTCPOptionPadding(opts[:], n)
	conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagSyn), Options: opts[:n]})
	synACK, err := conn.Expect(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagSyn | header.TCPFlagAck)}, time.Second)
	if err != nil {
		t.Fatalf("expected SYNACK, but got %s", err)
	}
	return &conn, synACK
}

// usesSYNCookie reports whether synACK, the reply to a SYN that offered SACK
// but not timestamps, carries a SYN cookie. With a cookie, the listener keeps no
// state and records SACK support in the timestamp that it sends. Without
// timestamps it cannot record this, so it does not offer SACK.
func usesSYNCookie(synACK *testbench.TCP) bool {
	return !header.ParseSynOptions(synACK.Options, true /* isAck */).SACKPermitted
}

// fillSYNQueue opens connections until the listener uses SYN cookies. It
// returns the first connection, which does not use a cookie, and the last one,
// which does. The connections without a cookie stay in SYNRCVD state, so that
// the listener continues to use cookies.
func fillSYNQueue(
	t *testing.T,
	dut *testbench.DUT,
	port uint16,
) (withoutCookie, withCookie *testbench.TCPIPv4) {
	t.Helper()
	withoutCookie, synACK := sendSACKSYN(t, dut, port, false /* timestamps */)
	if usesSYNCookie(synACK) {
		t.Fatal("listener used a SYN cookie for the first connection")
	}
	// Linux and gVisor accept different numbers of connections in SYNRCVD
	// state for the same listen backlog.
	for range 16 {
		conn, synACK := sendSACKSYN(t, dut, port, false /* timestamps */)
		if usesSYNCookie(synACK) {
			return withoutCookie, conn
		}
	}
	t.Fatal("listener did not start to use SYN cookies")
	return nil, nil
}

// TestTCPSynCookie tests for ACK handling for connections in SYNRCVD state
// with and without syncookies. It verifies if the passive open connection is
// indeed using syncookies before proceeding.
func TestTCPSynCookie(t *testing.T) {
	dut := testbench.NewDUT(t)
	for _, tt := range []struct {
		accept bool
		flags  header.TCPFlags
	}{
		{accept: true, flags: header.TCPFlagAck},
		{accept: true, flags: header.TCPFlagAck | header.TCPFlagPsh},
		{accept: false, flags: header.TCPFlagAck | header.TCPFlagSyn},
		{accept: true, flags: header.TCPFlagAck | header.TCPFlagFin},
		{accept: false, flags: header.TCPFlagAck | header.TCPFlagRst},
		{accept: false, flags: header.TCPFlagRst},
	} {
		t.Run(fmt.Sprintf("flags=%s", tt.flags), func(t *testing.T) {
			// Make a copy before parallelizing the test and refer to that
			// within the test. Otherwise, the test reference could be pointing
			// to an incorrect variant based on how it is scheduled.
			test := tt

			t.Parallel()

			// Listener starts using syncookies when it sees a new SYN and has
			// too many connections in SYNRCVD state for its backlog. Keep the
			// listen backlog 1, so that a few connections are sufficient.
			listenFD, remotePort := dut.CreateListener(t, unix.SOCK_STREAM, unix.IPPROTO_TCP, 1 /*backlog*/)
			defer dut.Close(t, listenFD)

			// Verify that only the connection with a cookie is indeed using
			// syncookies by checking for absence of SYNACK retransmits.
			withoutSynCookieConn, withSynCookieConn := fillSYNQueue(t, &dut, remotePort)
			for _, c := range []struct {
				desc             string
				conn             *testbench.TCPIPv4
				expectRetransmit bool
			}{
				{desc: "without syncookies", conn: withoutSynCookieConn, expectRetransmit: true},
				{desc: "with syncookies", conn: withSynCookieConn, expectRetransmit: false},
			} {
				t.Run(c.desc, func(t *testing.T) {
					// If the DUT listener is using syn cookies, it will not retransmit SYNACK.
					got, err := c.conn.ExpectData(t, &testbench.TCP{SeqNum: testbench.Uint32(uint32(*c.conn.RemoteSeqNum(t) - 1)), Flags: testbench.TCPFlags(header.TCPFlagSyn | header.TCPFlagAck)}, nil, 2*time.Second)
					if c.expectRetransmit && err != nil {
						t.Fatalf("expected retransmitted SYNACK, but got %s", err)
					}
					if !c.expectRetransmit && err == nil {
						t.Fatalf("expected no retransmitted SYNACK, but got %s", got)
					}
				})
			}

			// Check whether ACKs with the given flags completes the handshake.
			for _, c := range []struct {
				desc string
				conn *testbench.TCPIPv4
			}{
				{desc: "with syncookies", conn: withSynCookieConn},
				{desc: "without syncookies", conn: withoutSynCookieConn},
			} {
				t.Run(c.desc, func(t *testing.T) {
					pfds := dut.Poll(t, []unix.PollFd{{Fd: listenFD, Events: math.MaxInt16}}, 0 /*timeout*/)
					if got, want := len(pfds), 0; got != want {
						t.Fatalf("dut.Poll(...) = %d, want = %d", got, want)
					}

					sampleData := []byte("Sample Data")
					samplePayload := &testbench.Payload{Bytes: sampleData}

					c.conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(test.flags)}, samplePayload)
					pfds = dut.Poll(t, []unix.PollFd{{Fd: listenFD, Events: unix.POLLIN}}, time.Second)
					want := 0
					if test.accept {
						want = 1
					}
					if got := len(pfds); got != want {
						t.Fatalf("got dut.Poll(...) = %d, want = %d", got, want)
					}
					// Accept the connection to enable poll on any subsequent connection.
					if test.accept {
						fd, _ := dut.Accept(t, listenFD)
						if test.flags.Contains(header.TCPFlagFin) {
							dut.PollOne(t, fd, unix.POLLIN|unix.POLLRDHUP, time.Second)
						}
						got := dut.Recv(t, fd, int32(len(sampleData)), 0)
						if diff := cmp.Diff(got, sampleData); diff != "" {
							t.Fatalf("dut.Recv: data mismatch (-want +got):\n%s", diff)
						}
						dut.Close(t, fd)
					}
				})
			}
		})
	}
}

// TestSynCookieSACK checks that a connection made with a SYN cookie uses SACK if
// the peer also offered timestamps.
func TestSynCookieSACK(t *testing.T) {
	dut := testbench.NewDUT(t)
	listenFD, port := dut.CreateListener(t, unix.SOCK_STREAM, unix.IPPROTO_TCP, 1 /*backlog*/)
	defer dut.Close(t, listenFD)

	fillSYNQueue(t, &dut, port)
	// The SYN queue is still full, so the listener uses a cookie here too.
	conn, synACK := sendSACKSYN(t, &dut, port, true /* timestamps */)
	synOpts := header.ParseSynOptions(synACK.Options, true /* isAck */)
	if !synOpts.TS || !synOpts.SACKPermitted {
		t.Fatalf("got SYNACK options %+v, want timestamps and SACK", synOpts)
	}

	// The timestamp echo tells the listener that the peer supports SACK.
	var opts [header.TCPOptionsMaximumSize]byte
	n := header.EncodeTSOption(2 /* tsVal */, synOpts.TSVal, opts[:])
	n += header.AddTCPOptionPadding(opts[:], n)
	ack := testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), Options: opts[:n]}
	conn.Send(t, ack)
	dut.PollOne(t, listenFD, unix.POLLIN, time.Second)
	fd, _ := dut.Accept(t, listenFD)
	defer dut.Close(t, fd)

	// The SYNACK shows only that the listener offers SACK, not that the accepted
	// socket uses it. Leave a hole of one byte, so that the socket must send a
	// SACK block.
	hole := *conn.LocalSeqNum(t)
	ack.SeqNum = testbench.Uint32(uint32(hole + 1))
	conn.Send(t, ack, &testbench.Payload{Bytes: []byte{1}})
	reply, err := conn.Expect(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(uint32(hole))}, time.Second)
	if err != nil {
		t.Fatalf("expected an ACK of the out-of-order data, but got %s", err)
	}
	want := []header.SACKBlock{{Start: hole + 1, End: hole + 2}}
	if diff := cmp.Diff(want, header.ParseTCPOptions(reply.Options).SACKBlocks); diff != "" {
		t.Errorf("SACK blocks mismatch (-want +got):\n%s", diff)
	}
}

// TestListenerReusesReceiveBuffer sends data on the final ACK to a listener
// with a small receive buffer. A completed connection must relinquish its
// listener charge so that later connections can complete the same handshake.
func TestListenerReusesReceiveBuffer(t *testing.T) {
	dut := testbench.NewDUT(t)
	payload := testbench.GenerateRandomPayload(t, 512)
	for _, cookie := range []bool{false, true} {
		t.Run(fmt.Sprintf("cookie=%t", cookie), func(t *testing.T) {
			listener, port := dut.CreateListener(t, unix.SOCK_STREAM, unix.IPPROTO_TCP, 1)
			defer dut.Close(t, listener)
			dut.SetSockOptInt(t, listener, unix.SOL_SOCKET, unix.SO_RCVBUF, 1)

			if cookie {
				fillSYNQueue(t, &dut, port)
			}
			for i := range 8 {
				if !t.Run(fmt.Sprintf("connection%d", i), func(t *testing.T) {
					conn, synACK := sendSACKSYN(t, &dut, port, false /* timestamps */)
					if got := usesSYNCookie(synACK); got != cookie {
						t.Fatalf("SYN-ACK cookie = %t, want %t", got, cookie)
					}
					if int(*synACK.WindowSize) < len(payload) {
						t.Fatalf("SYN-ACK window %d is too small for %d bytes", *synACK.WindowSize, len(payload))
					}
					conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck)}, &testbench.Payload{Bytes: payload})
					pfds := dut.Poll(t, []unix.PollFd{{Fd: listener, Events: unix.POLLIN}}, time.Second)
					if len(pfds) != 1 || pfds[0].Revents&unix.POLLIN == 0 {
						t.Fatalf("listener did not accept data-bearing ACK: poll returned %+v", pfds)
					}
					fd, _ := dut.Accept(t, listener)
					defer dut.Close(t, fd)
					dut.PollOne(t, fd, unix.POLLIN, time.Second)
					if data := dut.Recv(t, fd, int32(len(payload)), unix.MSG_DONTWAIT); !bytes.Equal(data, payload) {
						t.Fatalf("received %d bytes, want the %d-byte handshake payload", len(data), len(payload))
					}
				}) {
					break
				}
			}
		})
	}
}
