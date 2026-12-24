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

package tcp_user_timeout_test

import (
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

func sendPayload(t *testing.T, conn *testbench.TCPIPv4, dut *testbench.DUT, fd int32) {
	sampleData := make([]byte, 100)
	for i := range sampleData {
		sampleData[i] = uint8(i)
	}
	conn.Drain(t)
	dut.Send(t, fd, sampleData, 0)
	if _, err := conn.ExpectData(t, &testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck | header.TCPFlagPsh)}, &testbench.Payload{Bytes: sampleData}, time.Second); err != nil {
		t.Fatalf("expected data but got none: %w", err)
	}
}

func sendFIN(t *testing.T, conn *testbench.TCPIPv4, dut *testbench.DUT, fd int32) {
	dut.Close(t, fd)
}

func TestKeepaliveReenable(t *testing.T) {
	dut := testbench.NewDUT(t)
	listener, port := dut.CreateListener(t, unix.SOCK_STREAM, unix.IPPROTO_TCP, 1)
	defer dut.Close(t, listener)
	conn := dut.Net.NewTCPIPv4(t, testbench.TCP{DstPort: &port}, testbench.TCP{SrcPort: &port})
	defer conn.Close(t)
	conn.Connect(t)
	fd, _ := dut.Accept(t, listener)
	defer dut.Close(t, fd)

	probe := testbench.TCP{
		Flags:  testbench.TCPFlags(header.TCPFlagAck),
		SeqNum: testbench.Uint32(uint32(*conn.RemoteSeqNum(t) - 1)),
		AckNum: testbench.Uint32(uint32(*conn.LocalSeqNum(t))),
	}
	dut.SetSockOptInt(t, fd, unix.SOL_TCP, unix.TCP_KEEPIDLE, 1)
	dut.SetSockOptInt(t, fd, unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1)
	dut.SetSockOptInt(t, fd, unix.SOL_SOCKET, unix.SO_KEEPALIVE, 0)
	// Leave the connection idle and disabled past the original probe deadline.
	conn.Drain(t)
	if got, err := conn.Expect(t, probe, 3*time.Second); err == nil {
		t.Fatalf("keepalive probe while disabled: %s", got)
	}
	dut.SetSockOptInt(t, fd, unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1)
	if _, err := conn.ExpectData(t, &probe, &testbench.Payload{Bytes: []byte{}}, 4*time.Second); err != nil {
		t.Fatalf("keepalive probe after re-enable: %v", err)
	}
}

func TestTCPUserTimeout(t *testing.T) {
	for _, tt := range []struct {
		description string
		userTimeout time.Duration
		sendDelay   time.Duration
	}{
		{"NoUserTimeout", 0, 3 * time.Second},
		{"ACKBeforeUserTimeout", 5 * time.Second, 4 * time.Second},
		{"ACKAfterUserTimeout", 5 * time.Second, 7 * time.Second},
	} {
		for _, ttf := range []struct {
			description string
			f           func(_ *testing.T, _ *testbench.TCPIPv4, _ *testbench.DUT, fd int32)
		}{
			{"AfterPayload", sendPayload},
			{"AfterFIN", sendFIN},
		} {
			t.Run(tt.description+ttf.description, func(t *testing.T) {
				// Create a socket, listen, TCP handshake, and accept.
				dut := testbench.NewDUT(t)
				listenFD, remotePort := dut.CreateListener(t, unix.SOCK_STREAM, unix.IPPROTO_TCP, 1)
				defer dut.Close(t, listenFD)
				conn := dut.Net.NewTCPIPv4(t, testbench.TCP{DstPort: &remotePort}, testbench.TCP{SrcPort: &remotePort})
				defer conn.Close(t)
				conn.Connect(t)
				acceptFD, _ := dut.Accept(t, listenFD)

				if tt.userTimeout != 0 {
					dut.SetSockOptInt(t, acceptFD, unix.SOL_TCP, unix.TCP_USER_TIMEOUT, int32(tt.userTimeout.Milliseconds()))
				}

				ttf.f(t, &conn, &dut, acceptFD)

				time.Sleep(tt.sendDelay)
				conn.Drain(t)
				conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck)})

				// If TCP_USER_TIMEOUT was set and the above delay was longer than the
				// TCP_USER_TIMEOUT then the DUT should send a RST in response to the
				// testbench's packet.
				expectRST := tt.userTimeout != 0 && tt.sendDelay > tt.userTimeout
				expectTimeout := 5 * time.Second
				got, err := conn.Expect(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagRst)}, expectTimeout)
				if expectRST && err != nil {
					t.Errorf("expected RST packet within %s but got none: %s", expectTimeout, err)
				}
				if !expectRST && got != nil {
					t.Errorf("expected no RST packet within %s but got one: %s", expectTimeout, got)
				}
			})
		}
	}
}

// TestKeepaliveUserTimeout checks that TCP_USER_TIMEOUT replaces the limit of
// TCP_KEEPCNT unanswered keepalive probes.
func TestKeepaliveUserTimeout(t *testing.T) {
	for _, tt := range []struct {
		name        string
		userTimeout time.Duration
		wantProbes  int
	}{
		{name: "ProbeCount", wantProbes: 1},
		// Without the user timeout, TCP_KEEPCNT would allow only one probe.
		{name: "UserTimeout", userTimeout: 6 * time.Second, wantProbes: 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dut := testbench.NewDUT(t)
			listener, port := dut.CreateListener(t, unix.SOCK_STREAM, unix.IPPROTO_TCP, 1)
			defer dut.Close(t, listener)
			conn := dut.Net.NewTCPIPv4(t, testbench.TCP{DstPort: &port}, testbench.TCP{SrcPort: &port})
			defer conn.Close(t)
			conn.Connect(t)
			fd, _ := dut.Accept(t, listener)
			defer dut.Close(t, fd)

			dut.SetSockOptInt(t, fd, unix.SOL_TCP, unix.TCP_KEEPIDLE, 1)
			dut.SetSockOptInt(t, fd, unix.SOL_TCP, unix.TCP_KEEPINTVL, 1)
			dut.SetSockOptInt(t, fd, unix.SOL_TCP, unix.TCP_KEEPCNT, 1)
			dut.SetSockOptInt(t, fd, unix.SOL_TCP, unix.TCP_USER_TIMEOUT, int32(tt.userTimeout.Milliseconds()))
			dut.SetSockOptInt(t, fd, unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1)

			probe := testbench.TCP{
				Flags:  testbench.TCPFlags(header.TCPFlagAck),
				SeqNum: testbench.Uint32(uint32(*conn.RemoteSeqNum(t) - 1)),
			}
			for i := range tt.wantProbes {
				if _, err := conn.Expect(t, probe, 4*time.Second); err != nil {
					t.Fatalf("keepalive probe %d: %s", i, err)
				}
			}
			dut.PollOne(t, fd, unix.POLLERR, tt.userTimeout+4*time.Second)
			if got, want := unix.Errno(dut.GetSockOptInt(t, fd, unix.SOL_SOCKET, unix.SO_ERROR)), unix.ETIMEDOUT; got != want {
				t.Errorf("SO_ERROR = %v, want %v", got, want)
			}
			if tt.userTimeout == 0 {
				// The connection has ended, so all its probes were sent.
				if got, err := conn.Expect(t, probe, time.Second); err == nil {
					t.Errorf("more than TCP_KEEPCNT probes: %s", got)
				}
			}
		})
	}
}

// TestUserTimeoutAfterProgress checks that a retransmission that the peer has
// acknowledged does not count toward a later TCP_USER_TIMEOUT, although the
// sender had data in flight all the time.
func TestUserTimeoutAfterProgress(t *testing.T) {
	dut := testbench.NewDUT(t)
	listener, port := dut.CreateListener(t, unix.SOCK_STREAM, unix.IPPROTO_TCP, 1)
	defer dut.Close(t, listener)
	conn := dut.Net.NewTCPIPv4(t, testbench.TCP{DstPort: &port}, testbench.TCP{SrcPort: &port})
	defer conn.Close(t)
	conn.Connect(t)
	fd, _ := dut.Accept(t, listener)
	defer dut.Close(t, fd)
	const userTimeout = 3 * time.Second
	dut.SetSockOptInt(t, fd, unix.SOL_TCP, unix.TCP_USER_TIMEOUT, int32(userTimeout.Milliseconds()))
	dut.SetSockOptInt(t, fd, unix.SOL_TCP, unix.TCP_NODELAY, 1)

	first := uint32(*conn.RemoteSeqNum(t))
	payload := []byte("x")
	// A retransmission can carry more than one byte.
	expect := func(n uint32) {
		t.Helper()
		if _, err := conn.Expect(t, testbench.TCP{SeqNum: testbench.Uint32(first + n)}, userTimeout); err != nil {
			t.Fatalf("waiting for byte %d: %s", n, err)
		}
	}
	dut.Send(t, fd, payload, 0)
	expect(0)
	dut.Send(t, fd, payload, 0)
	expect(1)
	// Wait for the retransmission timer.
	expect(0)
	retransmitted := time.Now()

	// Acknowledge each byte only after the next one arrives.
	last := uint32(1)
	for time.Since(retransmitted) < userTimeout {
		conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(first + last)})
		last++
		dut.Send(t, fd, payload, 0)
		expect(last)
		time.Sleep(50 * time.Millisecond)
	}

	// The next loss must lead to a retransmission, not to a timeout.
	expect(last - 1)
	if got := unix.Errno(dut.GetSockOptInt(t, fd, unix.SOL_SOCKET, unix.SO_ERROR)); got != 0 {
		t.Errorf("SO_ERROR = %v, want 0", got)
	}
}

// TestUserTimeoutShorterThanRTO checks that TCP_USER_TIMEOUT runs from the
// first retransmission or window probe. The connection must not time out before
// the peer can answer it.
func TestUserTimeoutShorterThanRTO(t *testing.T) {
	for _, tt := range []struct {
		name       string
		zeroWindow bool
	}{
		{name: "Retransmission"},
		{name: "WindowProbe", zeroWindow: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dut := testbench.NewDUT(t)
			listener, port := dut.CreateListener(t, unix.SOCK_STREAM, unix.IPPROTO_TCP, 1)
			defer dut.Close(t, listener)
			conn := dut.Net.NewTCPIPv4(t, testbench.TCP{DstPort: &port}, testbench.TCP{SrcPort: &port})
			defer conn.Close(t)
			conn.Connect(t)
			fd, _ := dut.Accept(t, listener)
			defer dut.Close(t, fd)
			// The RTO is at least 200 ms.
			dut.SetSockOptInt(t, fd, unix.SOL_TCP, unix.TCP_USER_TIMEOUT, 100)

			payload := []byte("x")
			first := uint32(*conn.RemoteSeqNum(t))
			resent := first
			if tt.zeroWindow {
				// Some Linux versions ignore a window that shrinks, unless the
				// segment follows earlier data. When the DUT has read the last
				// data, it also knows the window.
				for _, window := range []uint16{65535, 0} {
					conn.Send(t, testbench.TCP{
						Flags:      testbench.TCPFlags(header.TCPFlagAck | header.TCPFlagPsh),
						WindowSize: testbench.Uint16(window),
					}, &testbench.Payload{Bytes: payload})
				}
				dut.Recv(t, fd, int32(2*len(payload)), unix.MSG_WAITALL)
				resent = first - 1
			}
			dut.Send(t, fd, payload, 0)
			if !tt.zeroWindow {
				if _, err := conn.Expect(t, testbench.TCP{SeqNum: testbench.Uint32(first)}, time.Second); err != nil {
					t.Fatalf("waiting for the data: %s", err)
				}
			}
			if _, err := conn.Expect(t, testbench.TCP{SeqNum: testbench.Uint32(resent)}, 4*time.Second); err != nil {
				t.Fatalf("waiting for the retransmission or window probe: %s", err)
			}
			dut.PollOne(t, fd, unix.POLLERR, 4*time.Second)
			if got, want := unix.Errno(dut.GetSockOptInt(t, fd, unix.SOL_SOCKET, unix.SO_ERROR)), unix.ETIMEDOUT; got != want {
				t.Errorf("SO_ERROR = %v, want %v", got, want)
			}
		})
	}
}
