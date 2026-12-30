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

package netparity_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Regular expressions for the known failures of transfers that stop halfway. How much
// arrived before is different each time. Wrong data does not match.
const (
	someBytes = `(all )?\d+ bytes, then .+`
	stopped   = `(all )?\d+ bytes, then .*timeout`
)

// caseTimeout limits how long one side of a case can wait for the other one.
const caseTimeout = 10 * time.Second

// side is what one side of a case knows.
type side struct {
	// addr is the address of the server.
	addr netip.AddrPort
	// peer is the address of the other side.
	peer netip.Addr
	// ready must be called when the server can accept clients.
	ready func()
}

// packets are the packets that the kernel sends to end or refuse a connection.
type packets struct {
	Resets, ICMPErrors bool
}

// udpNetwork returns the network for a socket without an address.
func (s side) udpNetwork() string {
	if s.addr.Addr().Is6() {
		return "udp6"
	}
	return "udp4"
}

// testCase is a small client and server. Each returns a short text that reports how it
// went for the application, for example "2 connections" or "timeout". An error means
// that the case itself did not work.
type testCase struct {
	name string
	// server is nil if nothing listens on the address.
	server func(side) (string, error)
	client func(side) (string, error)
	// assert is what both sides must return, as on Linux.
	assert result
	// known are the results that are still wrong in gVisor. All cases pass on Linux, both
	// on the host and in a network namespace like that of a container: the test runs them
	// there too, and does not allow a failure.
	//
	// TODO(gvisor.dev/issue/13337): Fix the ones that are only in netgofer.
	known []knownFailure
	// onlyClient is true if the server must be on Linux.
	onlyClient bool
	// onlyServer is true if the client must be on Linux.
	onlyServer bool
	// allNICs is true if clients use all NICs of the server. Other cases skip the
	// server with netgofer, because it does not accept connections. But it only
	// handles the first NIC, and the server can be reached on the others.
	allNICs bool
	// oneShot is true if the tested side exits right after the case, like a command and
	// not like a daemon. In gVisor, this ends the sandbox, so the case has its own one.
	oneShot bool
	// serverSends and clientSends are what the network stack of that side must send.
	// The test checks this with its counters, so that a case does not pass only because
	// nothing happened.
	serverSends, clientSends packets
}

// Reasons of more than one known failure.
const (
	noResets     = "netgofer ends the connection normally after a reset"
	otherPort    = "by design: netgofer opens a connection of its own, which has another port"
	noICMPError  = "netgofer does not forward ICMP errors"
	slowTransfer = "large transfers through netgofer can stall for several seconds"
	otherError   = "netgofer refuses a connection if its own connection fails for any reason"
	passtPort    = "by design: passt opens a connection of its own, which has another port"
	passtError   = "passt refuses a connection if its own connection fails for any reason"
	noServer     = "netgofer does not accept connections for the application, only the other NICs work"
	oneNIC       = "runsc only uses netgofer for the first NIC"
	noMetric     = "runsc does not copy the metric of a route, and netstack uses the first route that it has"
	samePeer     = "netstack cannot connect two UDP sockets to the same peer"
	lostAtExit   = "the sandbox ends with the application, and data that is not sent yet is lost"
	noWakeup     = "netstack does not wake up an application that only waits for POLLRDHUP"
	connectLoss  = "netstack loses datagrams while a UDP socket connects again"
	noIptables   = "with --network=host, gVisor does not support iptables"
	readShutdown = "netstack drops UDP datagrams after shutdown(SHUT_RD)"
)

// testCases are the cases of all environments. Some of them use the idea of a test of
// another project, which the comment names. The code is not from there.
var testCases = []testCase{
	{
		name: "tcp/server closes first",
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			return errString(writeData(c, 1<<20))
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			got := readAll(c)
			return got + ", then " + pollString(c)
		}),
		assert: result{server: "ok", client: "all 1048576 bytes, then EOF, then IN OUT RDHUP"},
	},
	{
		// The server only answers after the client ended its side.
		name: "tcp/half close",
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			got := readAll(c)
			if err := writeData(c, 1<<20); err != nil {
				return "write: " + errString(err)
			}
			return got
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			if err := errors.Join(writeData(c, 1000), c.CloseWrite()); err != nil {
				return "write: " + errString(err)
			}
			return readAll(c)
		}),
		assert: result{server: "all 1000 bytes, then EOF", client: "all 1048576 bytes, then EOF"},
	},
	{
		// The client sends after the server ended its side.
		// Inspired by test_host_half_close of vpnkit.
		name: "tcp/server half close",
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			if err := c.CloseWrite(); err != nil {
				return "CloseWrite: " + errString(err)
			}
			return readAll(c)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			got := readAll(c)
			if err := writeData(c, 1<<20); err != nil {
				return "write: " + errString(err)
			}
			return got
		}),
		assert: result{server: "all 1048576 bytes, then EOF", client: "all 0 bytes, then EOF"},
	},
	{
		// Inspired by mptcp_connect.sh of the Linux selftests.
		name: "tcp/both directions at once",
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			return exchange(c, 16<<20)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			return exchange(c, 16<<20)
		}),
		assert: result{
			server: "all 16777216 bytes, then EOF",
			client: "all 16777216 bytes, then EOF",
		},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{server: stopped, client: someBytes},
				flaky:    true,
				reason:   slowTransfer,
			},
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{server: someBytes, client: stopped},
				flaky:    true,
				reason:   slowTransfer,
			},
		},
	},
	{
		// The data does not fit in the buffers, and the client is already gone when
		// the server reads it.
		name: "tcp/slow reader",
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			time.Sleep(500 * time.Millisecond)
			return readAll(c)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			return errString(writeData(c, 16<<20))
		}),
		assert: result{server: "all 16777216 bytes, then EOF", client: "ok"},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{server: stopped},
				flaky:    true,
				reason:   slowTransfer,
			},
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{server: someBytes, client: "timeout"},
				flaky:    true,
				reason:   slowTransfer,
			},
		},
	},
	{
		name:        "tcp/server resets",
		serverSends: packets{Resets: true},
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			got := readN(c, 1)
			reset(c)
			return got
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			if err := writeData(c, 1); err != nil {
				return "write: " + errString(err)
			}
			waitFor(c, unix.POLLIN, caseTimeout)
			events := pollString(c)
			return events + ", then " + readAll(c)
		}),
		assert: result{
			server: "1 bytes",
			client: "IN OUT RDHUP ERR HUP, then 0 bytes, then connection reset by peer",
		},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{client: "IN OUT RDHUP, then all 0 bytes, then EOF"},
				reason:   noResets,
			},
		},
	},
	{
		name:        "tcp/client resets",
		clientSends: packets{Resets: true},
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			if err := writeData(c, 1); err != nil {
				return "write: " + errString(err)
			}
			return readAll(c)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			got := readN(c, 1)
			reset(c)
			return got
		}),
		assert: result{server: "0 bytes, then connection reset by peer", client: "1 bytes"},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{server: "all 0 bytes, then EOF"},
				reason:   noResets,
			},
		},
	},
	{
		// Inspired by tcp_close_reset_client_after_shutdown of libuv.
		name:        "tcp/client resets after half close",
		clientSends: packets{Resets: true},
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			got := readAll(c)
			if err := writeData(c, 1); err != nil {
				return "write: " + errString(err)
			}
			if !waitFor(c, unix.POLLHUP, 3*time.Second) {
				return got + ", then poll did not return, now it has " + pollString(c)
			}
			return got + ", then " + pollString(c)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			if err := c.CloseWrite(); err != nil {
				return "CloseWrite: " + errString(err)
			}
			got := readN(c, 1)
			reset(c)
			return got
		}),
		assert: result{
			server: "all 0 bytes, then EOF, then IN OUT RDHUP ERR HUP",
			client: "1 bytes",
		},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{
					server: "all 0 bytes, then EOF, then poll did not return, now it has IN OUT RDHUP",
				},
				reason: noResets,
			},
		},
	},
	{
		// The first write after the server closed the connection works, and a later
		// one fails.
		// Inspired by tcp_write_to_half_open_connection of libuv.
		name:        "tcp/write after the server closed",
		serverSends: packets{Resets: true},
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			return "closed"
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			got := readAll(c)
			if err := writeData(c, 1); err != nil {
				return "write: " + errString(err)
			}
			return got + ", then " + writeUntilError(c)
		}),
		assert: result{server: "closed", client: "all 0 bytes, then EOF, then broken pipe"},
	},
	{
		// The server never accepts the connection.
		// Inspired by the syscall test TCPListenClose.
		name:        "tcp/listener closes",
		serverSends: packets{Resets: true},
		server: func(s side) (string, error) {
			l, err := listenTCP(s.addr)
			if err != nil {
				return "", err
			}
			s.ready()
			if !waitFor(l, unix.POLLIN, caseTimeout) {
				return "no connection", l.Close()
			}
			// The connection exists here a moment before the client knows it.
			time.Sleep(pause)
			return "closed", l.Close()
		},
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			return readAll(c)
		}),
		assert: result{server: "closed", client: "0 bytes, then connection reset by peer"},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{client: "all 0 bytes, then EOF"},
				reason:   noResets,
			},
		},
	}, {
		// The server stops listening but keeps its socket, and listens again.
		name:        "tcp/listener shuts down",
		serverSends: packets{Resets: true},
		server: func(s side) (string, error) {
			l, err := listenTCP(s.addr)
			if err != nil {
				return "", err
			}
			defer l.Close()
			l.SetDeadline(time.Now().Add(caseTimeout))
			raw, err := l.SyscallConn()
			if err != nil {
				return "", err
			}
			s.ready()
			c, err := l.AcceptTCP()
			if err != nil {
				return "", err
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(caseTimeout))
			for _, step := range []func(fd int) error{
				func(fd int) error { return unix.Shutdown(fd, unix.SHUT_RD) },
				func(fd int) error { return unix.Listen(fd, 1) },
			} {
				if err := control(raw, step); err != nil {
					return "", err
				}
				if _, err := c.Write([]byte("x")); err != nil {
					return "", err
				}
				// The client answers when it has tried to connect.
				if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
					return "", err
				}
			}
			second, err := l.AcceptTCP()
			if err != nil {
				return "accept: " + errString(err), nil
			}
			return "second connection", second.Close()
		},
		client: tcpClient(func(s side, c *net.TCPConn) string {
			c.SetDeadline(time.Now().Add(caseTimeout))
			var got []string
			for range 2 {
				if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
					return "read: " + errString(err)
				}
				second, err := net.DialTimeout("tcp", s.addr.String(), caseTimeout)
				if err == nil {
					defer second.Close()
				}
				got = append(got, errString(err))
				if _, err := c.Write([]byte("x")); err != nil {
					return "write: " + errString(err)
				}
			}
			return strings.Join(got, ", then ")
		}),
		assert: result{server: "second connection", client: "connection refused, then ok"},
	},

	{
		// Closing a socket with data that nobody read resets the connection.
		name:        "tcp/server closes with unread data",
		serverSends: packets{Resets: true},
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			return readN(c, 1)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			if err := writeData(c, 1000); err != nil {
				return "write: " + errString(err)
			}
			return readAll(c)
		}),
		assert: result{server: "1 bytes", client: "0 bytes, then connection reset by peer"},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{client: "all 0 bytes, then EOF"},
				reason:   noResets,
			},
		},
	},
	{
		name:        "tcp/server closes while the client sends",
		serverSends: packets{Resets: true},
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			return readN(c, 1000)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			// The error depends on when the reset arrives.
			if err := writeData(c, 64<<20); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				return "write: " + errString(err)
			}
			return "write failed"
		}),
		assert: result{server: "1000 bytes", client: "write failed"},
	},
	{
		// The client still gets the data that arrived before the reset.
		name:        "tcp/server resets after data",
		serverSends: packets{Resets: true},
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			err := writeData(c, 1000)
			time.Sleep(pause)
			reset(c)
			return errString(err)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			// Not in one call, because "tcp/wait for the end" tests that.
			for start := time.Now(); !waitFor(c, unix.POLLRDHUP, 10*time.Millisecond) && time.Since(start) < caseTimeout; {
			}
			return readAll(c)
		}),
		assert: result{server: "ok", client: "1000 bytes, then connection reset by peer"},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{client: "all 1000 bytes, then EOF"},
				reason:   noResets,
			},
		},
	},
	{
		// Inspired by tcp_close_reset_accepted_after_shutdown of libuv.
		name:        "tcp/server resets after the client half closed",
		serverSends: packets{Resets: true},
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			got := readAll(c)
			reset(c)
			return got
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			if err := errors.Join(writeData(c, 1000), c.CloseWrite()); err != nil {
				return "write: " + errString(err)
			}
			return readAll(c)
		}),
		assert: result{
			server: "all 1000 bytes, then EOF",
			client: "0 bytes, then connection reset by peer",
		},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{client: "all 0 bytes, then EOF"},
				reason:   noResets,
			},
		},
	},
	{
		// The client is already gone when the server accepts the connection.
		// Inspired by AcceptAfterReset of Fuchsia.
		name:        "tcp/client resets before accept",
		clientSends: packets{Resets: true},
		server: func(s side) (string, error) {
			l, err := listenTCP(s.addr)
			if err != nil {
				return "", err
			}
			defer l.Close()
			s.ready()
			if !waitFor(l, unix.POLLIN, caseTimeout) {
				return "no connection", nil
			}
			time.Sleep(pause)
			l.SetDeadline(time.Now().Add(2 * time.Second))
			c, err := l.AcceptTCP()
			if err != nil {
				return "accept: " + errString(err), nil
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			return readAll(c), nil
		},
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			reset(c)
			return "reset"
		}),
		assert: result{server: "0 bytes, then connection reset by peer", client: "reset"},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{server: "all 0 bytes, then EOF"},
				reason:   noResets,
			},
		},
	},
	{
		// Ending the own side is not a reset, also if there is unread data.
		// Inspired by the syscall test FINSentOnShutdownWrWithUnreadData.
		name: "tcp/half close with unread data",
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			if err := writeData(c, 1000); err != nil {
				return "write: " + errString(err)
			}
			return readAll(c)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			waitFor(c, unix.POLLIN, caseTimeout)
			if err := c.CloseWrite(); err != nil {
				return "CloseWrite: " + errString(err)
			}
			time.Sleep(pause)
			return readAll(c)
		}),
		assert: result{server: "all 0 bytes, then EOF", client: "all 1000 bytes, then EOF"},
	},
	{
		// SHUT_RD does not affect the other direction.
		// Inspired by gtests/net/tcp/shutdown/shutdown-rd-close.pkt of packetdrill.
		name: "tcp/client stops reading",
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			return readAll(c)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			if err := c.CloseRead(); err != nil {
				return "CloseRead: " + errString(err)
			}
			got := readAll(c)
			if err := writeData(c, 1000); err != nil {
				return "write: " + errString(err)
			}
			return got
		}),
		assert: result{server: "all 1000 bytes, then EOF", client: "all 0 bytes, then EOF"},
	},
	{
		// The client can only send a limited amount while the server does not read,
		// and no data is lost.
		// Inspired by the syscall test NonblockingLargeSend.
		name: "tcp/server does not read",
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			time.Sleep(3 * time.Second)
			b, err := io.ReadAll(c)
			if err != nil {
				return "read: " + errString(err)
			}
			// The client sends the amount last.
			n := len(b) - 8
			if n < 0 || binary.BigEndian.Uint64(b[n:]) != uint64(n) {
				return "data is missing"
			}
			if err := checkData(b[:n]); err != nil {
				return err.Error()
			}
			return "all data"
		}),
		client: func(s side) (string, error) {
			// This takes a moment, so do it before the server starts to wait.
			data := testData(256 << 20)
			return tcpClient(func(_ side, c *net.TCPConn) string {
				c.SetWriteDeadline(time.Now().Add(2 * time.Second))
				n, err := c.Write(data)
				if n == 0 {
					return "nothing sent: " + errString(err)
				}
				c.SetWriteDeadline(time.Now().Add(caseTimeout))
				if _, err := c.Write(binary.BigEndian.AppendUint64(nil, uint64(n))); err != nil {
					return "second write: " + errString(err)
				}
				return errString(err)
			})(s)
		},
		assert: result{server: "all data", client: "timeout"},
	},
	{
		// The client has connected, or it sees the reset. It must not look as if
		// nothing listens on the port.
		name:        "tcp/server resets right after accept",
		serverSends: packets{Resets: true},
		server: func(s side) (string, error) {
			l, err := listenTCP(s.addr)
			if err != nil {
				return "", err
			}
			defer l.Close()
			s.ready()
			l.SetDeadline(time.Now().Add(caseTimeout))
			for i := range resetConns {
				c, err := l.AcceptTCP()
				if i > 0 && errors.Is(err, os.ErrDeadlineExceeded) {
					// The client reports the connections that did not work.
					break
				}
				if err != nil {
					return fmt.Sprintf("connection %d: %s", i+1, errString(err)), nil
				}
				reset(c)
			}
			return "ok", nil
		},
		client: func(s side) (string, error) {
			result := "ok"
			for range resetConns {
				c, err := dialTCP(s)
				if err == nil {
					c.Close()
				} else if !errors.Is(err, unix.ECONNRESET) {
					result = "connect: " + errString(err)
				}
			}
			return result, nil
		},
		assert: result{server: "ok", client: "ok"},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{client: "connect: connection refused"},
				flaky:    true,
				reason:   "netgofer refuses a connection if the server resets it right after accept",
			},
			{
				inGVisor: client,
				mode:     passt,
				tolerate: result{client: "connect: connection refused"},
				flaky:    true,
				reason:   "passt refuses a connection if the server resets it right after accept",
			},
		},
	},
	{
		// The client only waits for the end of the connection, not for data.
		name: "tcp/wait for the end",
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			got := readN(c, 1)
			// The client must already wait when the connection ends.
			time.Sleep(pause)
			if err := c.CloseWrite(); err != nil {
				return "CloseWrite: " + errString(err)
			}
			return got + ", then " + readAll(c)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			if err := writeData(c, 1); err != nil {
				return "write: " + errString(err)
			}
			if !waitFor(c, unix.POLLRDHUP, 3*time.Second) {
				return "poll did not return, now it has " + pollString(c)
			}
			return pollString(c)
		}),
		assert: result{server: "1 bytes, then all 0 bytes, then EOF", client: "IN OUT RDHUP"},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netstack,
				tolerate: result{client: "poll did not return, now it has IN OUT RDHUP"},
				reason:   noWakeup,
			},
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{client: "poll did not return, now it has IN OUT RDHUP"},
				reason:   noWakeup,
			},
			{
				inGVisor: client,
				mode:     passt,
				tolerate: result{client: "poll did not return, now it has IN OUT RDHUP"},
				reason:   noWakeup,
			},
		},
	},
	{
		// The server closes first, so its side stays in TIME-WAIT. A new connection from
		// the same port still works. Inspired by test_session_outlives_time_wait of
		// hev-socks5-tunnel.
		name: "tcp/connect again from the same port",
		server: func(s side) (string, error) {
			l, err := listenTCP(s.addr)
			if err != nil {
				return "", err
			}
			defer l.Close()
			s.ready()
			l.SetDeadline(time.Now().Add(5 * time.Second))
			for i := range 2 {
				c, err := l.AcceptTCP()
				if err != nil {
					return fmt.Sprintf("connection %d: %s", i+1, errString(err)), nil
				}
				c.Close()
			}
			return "2 connections", nil
		},
		client: func(s side) (string, error) {
			d := net.Dialer{Timeout: 3 * time.Second, Control: func(_, _ string, c syscall.RawConn) error {
				return control(c, func(fd int) error {
					return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
				})
			}}
			for i := range 2 {
				c, err := d.Dial("tcp", s.addr.String())
				if err != nil {
					return fmt.Sprintf("connection %d: %s", i+1, errString(err)), nil
				}
				c.SetDeadline(time.Now().Add(caseTimeout))
				got := readAll(c.(*net.TCPConn))
				d.LocalAddr = c.LocalAddr()
				c.Close()
				if got != "all 0 bytes, then EOF" {
					return got, nil
				}
				time.Sleep(pause)
			}
			return "2 connections", nil
		},
		assert: result{server: "2 connections", client: "2 connections"},
		known: []knownFailure{
			// TODO(gvisor.dev/issues/15013): Remove this when gvisor.dev/pr/17844 is merged.
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{server: "connection 2: timeout", client: "connection 2: timeout"},
				reason:   "netgofer ignores a new connection if the server closed the last one from this port first",
			},
		},
	},
	{
		// The first packet of the client is lost, and the client stops before it sends
		// it again. Inspired by test_close_before_upstream_ready of hev-socks5-tunnel.
		name: "tcp/client gives up while connecting",
		server: func(s side) (string, error) {
			l, err := listenTCP(s.addr)
			if err != nil {
				return "", err
			}
			defer l.Close()
			if err := firewall("-A", "INPUT", s.addr, "DROP"); err != nil {
				return "", err
			}
			s.ready()
			time.Sleep(2 * pause)
			if err := firewall("-D", "INPUT", s.addr, "DROP"); err != nil {
				return "", err
			}
			l.SetDeadline(time.Now().Add(3 * time.Second))
			c, err := l.AcceptTCP()
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return "no connection", nil
			}
			if err != nil {
				return "accept: " + errString(err), nil
			}
			c.Close()
			return "a connection that nobody wants", nil
		},
		client: func(s side) (string, error) {
			c, err := net.DialTimeout("tcp", s.addr.String(), 200*time.Millisecond)
			if err == nil {
				c.Close()
			}
			return errString(err), nil
		},
		assert:     result{server: "no connection", client: "timeout"},
		onlyClient: true,
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{server: "a connection that nobody wants"},
				reason:   "netgofer still connects if the application gave up",
			},
			{
				inGVisor: client,
				mode:     passt,
				tolerate: result{server: "a connection that nobody wants"},
				reason:   "passt still connects if the application gave up",
			},
		},
	},
	{
		// Each exchange uses a new socket, like DNS queries. Closed sockets must not
		// affect new connections. This has its own sandbox, because it can use up the
		// connections of netgofer. Inspired by test_new_released of hev-socks5-tunnel.
		name:    "udp/many exchanges, then tcp",
		oneShot: true,
		server: func(s side) (string, error) {
			l, err := listenTCP(s.addr)
			if err != nil {
				return "", err
			}
			defer l.Close()
			u, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(s.addr))
			if err != nil {
				return "", err
			}
			l.SetDeadline(time.Now().Add(caseTimeout))
			go func() {
				for b := make([]byte, 100); ; {
					n, client, err := u.ReadFromUDPAddrPort(b)
					if err != nil {
						return
					}
					// All exchanges together can take longer on a slow machine.
					l.SetDeadline(time.Now().Add(caseTimeout))
					u.WriteToUDPAddrPort(b[:n], client)
				}
			}()
			defer u.Close()
			s.ready()
			c, err := l.AcceptTCP()
			if err != nil {
				return "accept: " + errString(err), nil
			}
			return "connection", c.Close()
		},
		client: func(s side) (string, error) {
			// Linux can lose the first datagram on a new network, so repeat that one. The
			// socket stays open, because the answer can also just be late.
			first, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(s.addr))
			if err != nil {
				return "", err
			}
			defer first.Close()
			for deadline := time.Now().Add(caseTimeout / 2); ; {
				first.SetDeadline(time.Now().Add(time.Second))
				if _, err := ask(first, false); err == nil {
					break
				} else if time.Now().After(deadline) {
					return "first answer: " + errString(err), nil
				}
			}
			result := "all answers"
			for i := range 5000 {
				c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(s.addr))
				if err != nil {
					return "", err
				}
				c.SetDeadline(time.Now().Add(caseTimeout / 2))
				_, err = ask(c, false)
				c.Close()
				if err != nil {
					result = "UDP: " + errString(err)
					if errors.Is(err, os.ErrDeadlineExceeded) {
						result += fmt.Sprintf(" after %d answers", i)
					}
					break
				}
			}
			c, err := dialTCP(s)
			if err == nil {
				c.Close()
			}
			return result + ", then TCP: " + errString(err), nil
		},
		assert:     result{server: "connection", client: "all answers, then TCP: ok"},
		onlyClient: true,
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{
					server: "accept: timeout",
					client: "UDP: connection refused, then TCP: connection refused",
				},
				reason: "netgofer keeps closed UDP sockets for 30 seconds, and refuses everything when it has 4096 connections",
			},
		},
	},
	{
		// The last program in the sandbox exits when it has sent its data.
		name:    "tcp/client exits after sending",
		oneShot: true,
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			return allOrMissing(c)
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			return errString(writeData(c, exitData))
		}),
		assert:     result{server: "all data", client: "ok"},
		onlyClient: true,
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netstack,
				tolerate: result{server: "data is missing"},
				flaky:    true,
				reason:   lostAtExit,
			},
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{server: "data is missing"},
				flaky:    true,
				reason:   lostAtExit,
			},
			{
				inGVisor: client,
				mode:     passt,
				tolerate: result{server: "data is missing"},
				flaky:    true,
				reason:   lostAtExit,
			},
		},
	},
	{
		name:    "tcp/server exits after sending",
		oneShot: true,
		server: tcpServer(func(_ side, c *net.TCPConn) string {
			return errString(writeData(c, exitData))
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			return allOrMissing(c)
		}),
		assert:     result{server: "ok", client: "all data"},
		onlyServer: true,
		known: []knownFailure{
			{
				inGVisor: server,
				mode:     netstack,
				tolerate: result{client: "data is missing"},
				flaky:    true,
				reason:   lostAtExit,
			},
		},
	},
	{
		// A firewall rule next to the server drops the packets of the client.
		name:       "tcp/server drops connections",
		onlyServer: true,
		server:     firewallServer(dropTimeout, "DROP"),
		client:     connectOrFail,
		assert:     result{server: "no connection", client: "timeout"},
		known: []knownFailure{
			{
				inGVisor: server,
				mode:     hostnet,
				tolerate: result{server: "no firewall: .*", client: "connection refused"},
				reason:   noIptables,
			},
		},
	},
	{
		// The rule answers with an ICMP error. With IPv6, Linux only reports it after a second.
		name:       "tcp/server rejects connections",
		onlyServer: true,
		server:     firewallServer(rejectTimeout, "REJECT"),
		client:     connectOrFail,
		assert:     result{server: "no connection", client: "connection refused"},
		known: []knownFailure{
			{
				inGVisor: server,
				mode:     hostnet,
				tolerate: result{server: "no firewall: .*", client: "connection refused"},
				reason:   noIptables,
			},
		},
	},
	{
		// The same rule, but it answers like a port without a listener.
		name:       "tcp/server rejects connections with a reset",
		onlyServer: true,
		server:     firewallServer(rejectTimeout, "REJECT", "--reject-with", "tcp-reset"),
		client:     connectOrFail,
		assert:     result{server: "no connection", client: "connection refused"},
		known: []knownFailure{
			{
				inGVisor: server,
				mode:     hostnet,
				tolerate: result{server: "no firewall: .*", client: "connection refused"},
				reason:   noIptables,
			},
		},
	},
	{
		// A firewall rule next to the client drops its own packets.
		name:       "tcp/client drops its packets",
		onlyClient: true,
		server:     acceptNone(dropTimeout),
		client:     firewallClient("DROP"),
		assert:     result{server: "no connection", client: "timeout"},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     hostnet,
				tolerate: result{client: "no firewall: .*"},
				reason:   noIptables,
			},
		},
	},
	{
		name:        "tcp/no listener",
		serverSends: packets{Resets: true},
		client: func(s side) (string, error) {
			c, err := net.DialTimeout("tcp", s.addr.String(), caseTimeout)
			if err == nil {
				defer c.Close()
				return "connected, then " + readAll(c.(*net.TCPConn)), nil
			}
			return errString(err), nil
		},
		assert: result{client: "connection refused"},
	},
	{
		// Nobody has the address.
		name: "tcp/no such host",
		client: func(s side) (string, error) {
			b := s.addr.Addr().AsSlice()
			b[len(b)-1] = 13 // In the network of the first NIC, but not used.
			addr, _ := netip.AddrFromSlice(b)
			c, err := net.DialTimeout("tcp", netip.AddrPortFrom(addr, s.addr.Port()).String(), caseTimeout)
			if err == nil {
				c.Close()
			}
			return errString(err), nil
		},
		assert:     result{client: "no route to host"},
		onlyClient: true,
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{client: "connection refused"},
				reason:   otherError,
			},
			{
				inGVisor: client,
				mode:     passt,
				tolerate: result{client: "connection refused"},
				reason:   passtError,
			},
		},
	},
	{
		// A firewall on the way rejects the connection.
		// Inspired by fcnal-test.sh of the Linux selftests.
		name: "tcp/host unreachable",
		client: func(s side) (string, error) {
			c, err := net.DialTimeout("tcp", netip.AddrPortFrom(s.addr.Addr(), rejectedPort).String(), caseTimeout)
			if err == nil {
				c.Close()
			}
			return errString(err), nil
		},
		assert:      result{client: "no route to host"},
		onlyClient:  true,
		serverSends: packets{ICMPErrors: true},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netstack,
				only:     ipv6,
				tolerate: result{client: "timeout"},
				reason:   "netstack ignores the ICMPv6 error for an unreachable address",
			},
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{client: "connection refused"},
				reason:   otherError,
			},
			{
				inGVisor: client,
				mode:     passt,
				tolerate: result{client: "connection refused"},
				reason:   passtError,
			},
		},
	},
	{
		// The server is gone without a FIN or a reset.
		name: "tcp/server vanishes",
		server: tcpServer(func(s side, c *net.TCPConn) string {
			got := readN(c, 1)
			if err := firewall("-A", "INPUT", s.addr, "DROP"); err != nil {
				return err.Error()
			}
			if err := writeData(c, 1); err != nil {
				return "write: " + errString(err)
			}
			// Do not send a FIN before the client has a result.
			time.Sleep(5 * time.Second)
			return got
		}),
		client: tcpClient(func(_ side, c *net.TCPConn) string {
			raw, err := c.SyscallConn()
			if err != nil {
				return errString(err)
			}
			if err := control(raw, func(fd int) error {
				return unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, 1000)
			}); err != nil {
				return errString(err)
			}
			if err := writeData(c, 1); err != nil {
				return "write: " + errString(err)
			}
			if got := readN(c, 1); got != "1 bytes" {
				return got
			}
			if err := writeData(c, 1); err != nil {
				return "second write: " + errString(err)
			}
			c.SetReadDeadline(time.Now().Add(4 * time.Second))
			return readAll(c)
		}),
		assert:     result{server: "1 bytes", client: "0 bytes, then connection timed out"},
		onlyClient: true,
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{client: "0 bytes, then timeout"},
				reason:   "TCP_USER_TIMEOUT only has an effect on the connection to netgofer",
			},
			{
				inGVisor: client,
				mode:     passt,
				tolerate: result{client: "0 bytes, then timeout"},
				reason:   "TCP_USER_TIMEOUT only has an effect on the connection to passt",
			},
		},
	},
	{
		name: "tcp/addresses",
		server: tcpServer(func(s side, c *net.TCPConn) string {
			// Tell the client which address it has here.
			remote := c.RemoteAddr().(*net.TCPAddr).AddrPort()
			if _, err := c.Write([]byte(remote.String())); err != nil {
				return "write: " + errString(err)
			}
			return addrString(remote.Addr(), s.peer)
		}),
		client: tcpClient(func(s side, c *net.TCPConn) string {
			b, err := io.ReadAll(c)
			if err != nil {
				return "read: " + errString(err)
			}
			port := "the server sees another port"
			if samePort(string(b), c.LocalAddr()) {
				port = "the server sees the same port"
			}
			return addrString(c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr(), s.peer) + ", " + port
		}),
		assert: result{
			server: "the address of the peer",
			client: "the address of the peer, the server sees the same port",
		},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{client: "the address of the peer, the server sees another port"},
				reason:   otherPort,
			},
			{
				inGVisor: client,
				mode:     passt,
				tolerate: result{client: "the address of the peer, the server sees another port"},
				reason:   passtPort,
			},
		},
	},
	{
		// Each connection gets its own data back.
		name:   "tcp/many connections",
		server: manyServer,
		client: manyClient,
		assert: result{server: "100 connections", client: "100 of 100 connections ok"},
	},
	{
		// The server is only on the last NIC.
		// Inspired by the syscall test BindToDevice.
		name:    "tcp/server on one NIC",
		allNICs: true,
		server: func(s side) (string, error) {
			return serveNICs(s, "tcp", 1, true)
		},
		client: func(s side) (string, error) {
			return askNICs(s, "tcp"), nil
		},
		assert: result{
			server: "NIC 8",
			client: "connection refused from NIC 1 2 3 4 5 6 7, hello from NIC 8",
		},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{notViaNetgofer: "1 of 1 connections"},
				reason:   oneNIC,
			},
		},
	},
	{
		// All NICs are in use at the same time. Each connection gets data of its own.
		name:    "tcp/server on all NICs",
		allNICs: true,
		server: func(s side) (string, error) {
			return sendOnNICs(s)
		},
		client: func(s side) (string, error) {
			return receiveOnNICs(s), nil
		},
		assert: result{server: "NIC 1 2 3 4 5 6 7 8", client: "its data from NIC 1 2 3 4 5 6 7 8"},
		known: []knownFailure{
			{
				inGVisor: server,
				mode:     netgofer,
				tolerate: result{
					server: "NIC 2 3 4 5 6 7 8, timeout",
					client: "connection refused from NIC 1, its data from NIC 2 3 4 5 6 7 8",
				},
				reason: noServer,
			},
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{notViaNetgofer: "7 of 8 connections"},
				reason:   oneNIC,
			},
		},
	},
	{
		name:    "udp/server on one NIC",
		allNICs: true,
		server: func(s side) (string, error) {
			return serveNICs(s, "udp", 1, true)
		},
		client: func(s side) (string, error) {
			return askNICs(s, "udp"), nil
		},
		assert: result{
			server: "NIC 8",
			client: "connection refused from NIC 1 2 3 4 5 6 7, hello from NIC 8",
		},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{
					client: "timeout from NIC 1, connection refused from NIC 2 3 4 5 6 7, hello from NIC 8",
				},
				reason: noICMPError,
			},
		},
	},
	{
		// All NICs are in use at the same time, with one socket on each side. The answers
		// come from the addresses that the client asked.
		name:    "udp/server on all NICs",
		allNICs: true,
		server: func(s side) (string, error) {
			return answerOnNICs(s)
		},
		client: func(s side) (string, error) {
			return askNICsAtOnce(s)
		},
		assert: result{
			server: "NIC 1 2 3 4 5 6 7 8",
			client: "all answers from NIC 1 2 3 4 5 6 7 8",
		},
		known: []knownFailure{
			{
				inGVisor: server,
				mode:     netgofer,
				tolerate: result{
					server: "NIC 2 3 4 5 6 7 8, timeout",
					client: "0 answers from NIC 1, all answers from NIC 2 3 4 5 6 7 8",
				},
				reason: noServer,
			},
		},
	},
	{
		// The only route to the server leads through the second NIC.
		name:       "tcp/route through the second NIC",
		onlyClient: true,
		server: func(s side) (string, error) {
			return serveNICs(s, "tcp", 1, false)
		},
		client: func(s side) (string, error) {
			return askAddr("tcp", netip.AddrPortFrom(networkOf(s.addr.Addr()).far.Addr(), s.addr.Port())), nil
		},
		assert: result{server: "NIC 2", client: "hello"},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{notViaNetgofer: "1 of 1 connections"},
				reason:   oneNIC,
			},
		},
	},
	{
		// Two routes lead to the server. The one through the second NIC has the lower
		// metric.
		name:       "tcp/route with the lower metric",
		onlyClient: true,
		server: func(s side) (string, error) {
			return serveNICs(s, "tcp", 1, false)
		},
		client: func(s side) (string, error) {
			return askAddr("tcp", netip.AddrPortFrom(networkOf(s.addr.Addr()).metric.Addr(), s.addr.Port())), nil
		},
		assert: result{server: "NIC 2", client: "hello"},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netstack,
				tolerate: result{server: "NIC 1"},
				reason:   noMetric,
			},
			{
				inGVisor: client,
				mode:     netgofer,
				only:     ipv4,
				tolerate: result{server: "NIC 1"},
				reason:   noMetric,
			},
			{
				inGVisor: client,
				mode:     netgofer,
				only:     ipv6,
				tolerate: result{server: "NIC, timeout", client: "connection refused"},
				reason:   "runsc leaves the IPv6 routes of the second NIC on the host, and the connection of netgofer follows them",
			},
		},
	},
	{
		name: "udp/addresses",
		server: udpServer(func(s side, c *net.UDPConn, first []byte, client netip.AddrPort) string {
			if _, err := c.WriteToUDPAddrPort([]byte(client.String()), client); err != nil {
				return "write: " + errString(err)
			}
			return addrString(client.Addr(), s.peer)
		}),
		client: udpClient(func(_ side, c *net.UDPConn, answer []byte) string {
			if samePort(string(answer), c.LocalAddr()) {
				return "the server sees the same port"
			}
			return "the server sees another port"
		}),
		assert: result{server: "the address of the peer", client: "the server sees the same port"},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{client: "the server sees another port"},
				reason:   otherPort,
			},
		},
	},
	{
		// Datagrams keep their sizes and their order.
		name: "udp/sizes",
		server: udpServer(func(_ side, c *net.UDPConn, _ []byte, client netip.AddrPort) string {
			for _, n := range udpSizes {
				if _, err := c.WriteToUDPAddrPort(testData(n), client); err != nil {
					return "write: " + errString(err)
				}
			}
			var got []int
			for range udpSizes {
				b := make([]byte, 2000)
				n, _, err := c.ReadFromUDPAddrPort(b)
				if err != nil {
					return fmt.Sprintf("%v, then %s", got, errString(err))
				}
				if err := checkData(b[:n]); err != nil {
					return err.Error()
				}
				got = append(got, n)
			}
			return fmt.Sprint(got)
		}),
		client: udpClient(func(_ side, c *net.UDPConn, answer []byte) string {
			got := []int{len(answer)}
			for range udpSizes[1:] {
				b := make([]byte, 2000)
				n, err := c.Read(b)
				if err != nil {
					return fmt.Sprintf("%v, then %s", got, errString(err))
				}
				if err := checkData(b[:n]); err != nil {
					return err.Error()
				}
				got = append(got, n)
			}
			for _, n := range udpSizes {
				if _, err := c.Write(testData(n)); err != nil {
					return "write: " + errString(err)
				}
			}
			return fmt.Sprint(got)
		}),
		assert: result{server: "[1 0 1400 2]", client: "[1 0 1400 2]"},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     hostnet,
				tolerate: result{server: `\[1 1400 2\], then timeout`},
				reason:   "with --network=host, gVisor does not send an empty datagram with write()",
			},
		},
	},
	{
		// The client keeps its socket while the server starts again.
		// Inspired by TestUDPWriteError of docker-proxy.
		name: "udp/server restarts",
		server: func(s side) (string, error) {
			var clients [2]netip.AddrPort
			for i := range clients {
				c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(s.addr))
				if err != nil {
					return "", err
				}
				c.SetDeadline(time.Now().Add(caseTimeout))
				if i == 0 {
					s.ready()
				}
				if _, clients[i], err = c.ReadFromUDPAddrPort(make([]byte, 100)); err == nil {
					_, err = c.WriteToUDPAddrPort([]byte("answer"), clients[i])
				}
				c.Close()
				if err != nil {
					return fmt.Sprintf("start %d: %s", i+1, errString(err)), nil
				}
			}
			return portString(clients[0], clients[1]), nil
		},
		client: udpClient(func(_ side, c *net.UDPConn, answer []byte) string {
			// The first server can still get a datagram before it closes its socket, so
			// send until there is an answer.
			for deadline := time.Now().Add(caseTimeout); ; {
				c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				second, err := ask(c, true)
				if err == nil {
					return string(answer) + ", " + string(second)
				}
				if time.Now().After(deadline) {
					return "second answer: " + errString(err)
				}
			}
		}),
		assert: result{server: "same client port", client: "answer, answer"},
	},
	{
		// The client talks to two servers with one socket.
		// Inspired by the syscall test SendToAddressOtherThanConnected.
		name: "udp/two servers",
		server: func(s side) (string, error) {
			var conns [2]*net.UDPConn
			for i := range conns {
				var err error
				if conns[i], err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(secondAddr(s.addr, i))); err != nil {
					return "", err
				}
				defer conns[i].Close()
				conns[i].SetDeadline(time.Now().Add(caseTimeout))
			}
			s.ready()
			var clients [2]netip.AddrPort
			for i, c := range conns {
				var err error
				if _, clients[i], err = c.ReadFromUDPAddrPort(make([]byte, 100)); err != nil {
					return fmt.Sprintf("server %d: %s", i+1, errString(err)), nil
				}
				if _, err := c.WriteToUDPAddrPort([]byte{byte('1' + i)}, clients[i]); err != nil {
					return "write: " + errString(err), nil
				}
			}
			return portString(clients[0], clients[1]), nil
		},
		client: func(s side) (string, error) {
			c, err := net.ListenUDP(s.udpNetwork(), nil)
			if err != nil {
				return "", err
			}
			defer c.Close()
			var got []string
			for i := range 2 {
				server, b := secondAddr(s.addr, i), make([]byte, 100)
				if _, err := c.WriteToUDPAddrPort([]byte("hello"), server); err != nil {
					return "write: " + errString(err), nil
				}
				c.SetReadDeadline(time.Now().Add(caseTimeout))
				n, from, err := c.ReadFromUDPAddrPort(b)
				if err != nil {
					return fmt.Sprintf("server %d: %s", i+1, errString(err)), nil
				}
				if netip.AddrPortFrom(from.Addr().Unmap(), from.Port()) != server {
					return "answer from another address", nil
				}
				got = append(got, string(b[:n]))
			}
			return fmt.Sprint(got), nil
		},
		assert: result{server: "same client port", client: "[1 2]"},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{server: "different client ports"},
				reason:   otherPort,
			},
			{
				inGVisor: client,
				mode:     passt,
				tolerate: result{server: "different client ports"},
				reason:   passtPort,
			},
		},
	},
	{
		// The first answer arrives after the client closed its socket. A new socket with
		// the same port still works.
		name: "udp/same port after a late answer",
		server: func(s side) (string, error) {
			u, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(s.addr))
			if err != nil {
				return "", err
			}
			defer u.Close()
			s.ready()
			u.SetDeadline(time.Now().Add(caseTimeout / 2))
			for i := range 2 {
				b := make([]byte, 100)
				n, client, err := u.ReadFromUDPAddrPort(b)
				if err != nil {
					return fmt.Sprintf("question %d: %s", i+1, errString(err)), nil
				}
				if i == 0 {
					time.Sleep(pause)
				}
				if _, err := u.WriteToUDPAddrPort(b[:n], client); err != nil {
					return "write: " + errString(err), nil
				}
			}
			return "2 questions", nil
		},
		client: func(s side) (string, error) {
			d := net.Dialer{}
			c, err := d.Dial("udp", s.addr.String())
			if err != nil {
				return "", err
			}
			d.LocalAddr = c.LocalAddr()
			_, err = c.Write([]byte("hello"))
			c.Close()
			if err != nil {
				return "", err
			}
			time.Sleep(3 * pause)
			if c, err = d.Dial("udp", s.addr.String()); err != nil {
				return "", err
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(caseTimeout / 2))
			if _, err := ask(c.(*net.UDPConn), false); err != nil {
				return errString(err), nil
			}
			return "answer", nil
		},
		assert: result{server: "2 questions", client: "answer"},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{server: "question 2: timeout", client: "timeout"},
				reason:   "netgofer drops a datagram if an earlier answer to the same port came after the socket was closed",
			},
		},
	},
	{
		// The error is reported once, and the socket still works.
		name:        "udp/no listener",
		serverSends: packets{ICMPErrors: true},
		client: func(s side) (string, error) {
			c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(s.addr))
			if err != nil {
				return "", err
			}
			defer c.Close()
			var got []string
			if _, err := c.Write([]byte("x")); err != nil {
				return "", err
			}
			for range 2 {
				c.SetReadDeadline(time.Now().Add(time.Second))
				_, err := c.Read(make([]byte, 1))
				got = append(got, errString(err))
			}
			return strings.Join(got, ", "), nil
		},
		assert: result{client: "connection refused, timeout"},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{client: "timeout, timeout"},
				reason:   noICMPError,
			},
		},
	},
	{
		// Two sockets with SO_REUSEPORT have the same address, port and peer. Which of
		// them gets a datagram is not defined, but none is lost.
		name: "udp/two sockets with the same peer",
		server: udpServer(func(_ side, c *net.UDPConn, _ []byte, client netip.AddrPort) string {
			for i := range byte(10) {
				if _, err := c.WriteToUDPAddrPort([]byte{i}, client); err != nil {
					return "write: " + errString(err)
				}
			}
			return "ok"
		}),
		client: func(s side) (string, error) {
			var conns []*net.UDPConn
			var local *net.UDPAddr
			for i := range 2 {
				d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
					return control(c, func(fd int) error {
						return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
					})
				}}
				if local != nil {
					d.LocalAddr = local
				}
				c, err := d.Dial("udp", s.addr.String())
				if err != nil {
					if i > 0 {
						// The server still waits for a datagram.
						conns[0].Write([]byte("hello"))
					}
					return fmt.Sprintf("socket %d: %s", i+1, errString(err)), nil
				}
				defer c.Close()
				conns = append(conns, c.(*net.UDPConn))
				local = c.LocalAddr().(*net.UDPAddr)
			}
			if _, err := conns[0].Write([]byte("hello")); err != nil {
				return "write: " + errString(err), nil
			}
			got := 0
			for deadline := time.Now().Add(3 * time.Second); got < 10 && time.Now().Before(deadline); {
				for _, c := range conns {
					c.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
					if _, err := c.Read(make([]byte, 1)); err == nil {
						got++
					}
				}
			}
			return fmt.Sprintf("%d datagrams", got), nil
		},
		assert: result{server: "ok", client: "10 datagrams"},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netstack,
				tolerate: result{client: "socket 2: address already in use"},
				reason:   samePeer,
			},
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{client: "socket 2: address already in use"},
				reason:   samePeer,
			},
			{
				inGVisor: client,
				mode:     passt,
				tolerate: result{client: "socket 2: address already in use"},
				reason:   samePeer,
			},
		},
	},
	{
		// The socket connects to the same peer again and again, and must not lose a
		// datagram.
		name: "udp/receive while connecting again",
		server: udpServer(func(_ side, c *net.UDPConn, first []byte, client netip.AddrPort) string {
			for b := first; string(b) != "end"; {
				if _, err := c.WriteToUDPAddrPort(b, client); err != nil {
					return "write: " + errString(err)
				}
				b = make([]byte, 100)
				c.SetDeadline(time.Now().Add(caseTimeout))
				n, _, err := c.ReadFromUDPAddrPort(b)
				if err != nil {
					return "read: " + errString(err)
				}
				b = b[:n]
			}
			return "ok"
		}),
		client: udpClient(func(s side, c *net.UDPConn, _ []byte) string {
			raw, err := c.SyscallConn()
			if err != nil {
				return errString(err)
			}
			stop, stopped := make(chan struct{}), make(chan error, 1)
			go func() {
				for {
					select {
					case <-stop:
						stopped <- nil
						return
					default:
					}
					if err := control(raw, func(fd int) error { return unix.Connect(fd, sockaddr(s.addr)) }); err != nil {
						stopped <- err
						return
					}
				}
			}()
			result := "all answers"
			for i := range uint32(5000) {
				sent, b := binary.BigEndian.AppendUint32(nil, i), make([]byte, 100)
				c.SetDeadline(time.Now().Add(time.Second))
				_, err := c.Write(sent)
				if err != nil {
					result = "write: " + errString(err)
					break
				}
				n, err := c.Read(b)
				if errors.Is(err, os.ErrDeadlineExceeded) {
					result = "an answer is lost"
					break
				}
				if err != nil || !bytes.Equal(b[:n], sent) {
					result = "wrong answer: " + errString(err)
					break
				}
			}
			close(stop)
			if err := <-stopped; err != nil {
				return "connect: " + errString(err)
			}
			c.SetDeadline(time.Now().Add(time.Second))
			if _, err := c.Write([]byte("end")); err != nil {
				return "write: " + errString(err)
			}
			return result
		}),
		assert: result{server: "ok", client: "all answers"},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netstack,
				tolerate: result{client: "an answer is lost"},
				flaky:    true,
				reason:   connectLoss,
			},
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{server: "read: timeout", client: "an answer is lost"},
				flaky:    true,
				reason:   connectLoss,
			},
			{
				inGVisor: client,
				mode:     passt,
				tolerate: result{client: "an answer is lost"},
				flaky:    true,
				reason:   connectLoss,
			},
		},
	}, {
		// Linux still delivers datagrams after shutdown(SHUT_RD), and only does not wait
		// for them anymore.
		name: "udp/client shuts down reading",
		server: udpServer(func(_ side, c *net.UDPConn, first []byte, client netip.AddrPort) string {
			for _, b := range [][]byte{first, nil} {
				if b == nil {
					b = make([]byte, 100)
					n, _, err := c.ReadFromUDPAddrPort(b)
					if err != nil {
						return "read: " + errString(err)
					}
					b = b[:n]
				}
				if _, err := c.WriteToUDPAddrPort(b, client); err != nil {
					return "write: " + errString(err)
				}
			}
			return "ok"
		}),
		client: udpClient(func(_ side, c *net.UDPConn, _ []byte) string {
			if err := shutdownRead(c); err != nil {
				return "shutdown: " + errString(err)
			}
			if _, err := c.Write([]byte("again")); err != nil {
				return "write: " + errString(err)
			}
			return readAfterShutdown(c)
		}),
		assert: result{server: "ok", client: "again"},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netstack,
				tolerate: result{client: "read: timeout"},
				reason:   readShutdown,
			},
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{client: "read: timeout"},
				reason:   readShutdown,
			},
			{
				inGVisor: client,
				mode:     passt,
				tolerate: result{client: "read: timeout"},
				reason:   readShutdown,
			},
		},
	},
	{
		name: "udp/server shuts down reading",
		server: udpServer(func(_ side, c *net.UDPConn, first []byte, client netip.AddrPort) string {
			// The socket is not connected, but shutdown works anyway.
			got := "shutdown: " + errString(shutdownRead(c))
			if _, err := c.WriteToUDPAddrPort(first, client); err != nil {
				return "write: " + errString(err)
			}
			return got + ", " + readAfterShutdown(c)
		}),
		client: udpClient(func(_ side, c *net.UDPConn, _ []byte) string {
			_, err := c.Write([]byte("again"))
			return errString(err)
		}),
		assert: result{server: "shutdown: transport endpoint is not connected, again", client: "ok"},
		known: []knownFailure{
			{
				inGVisor: server,
				mode:     netstack,
				tolerate: result{server: "shutdown: transport endpoint is not connected, read: timeout"},
				reason:   readShutdown,
			},
		},
	},

	{
		// A connected socket only gets datagrams of its peer.
		name: "udp/answer from another port",
		server: udpServer(func(s side, c *net.UDPConn, _ []byte, client netip.AddrPort) string {
			other, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(secondAddr(s.addr, 1)))
			if err != nil {
				return errString(err)
			}
			defer other.Close()
			_, err = other.WriteToUDPAddrPort([]byte("wrong"), client)
			time.Sleep(pause)
			_, err2 := c.WriteToUDPAddrPort([]byte("right"), client)
			return errString(errors.Join(err, err2))
		}),
		client: udpClient(func(_ side, _ *net.UDPConn, answer []byte) string {
			return string(answer)
		}),
		assert: result{server: "ok", client: "right"},
	},
	{
		// A socket that is not connected gets datagrams of everybody. Protocols such as
		// TFTP answer from a new port. Inspired by TestGoKernelPacketMapping of sing-tun.
		name: "udp/answer from another port, not connected",
		server: udpServer(func(s side, _ *net.UDPConn, _ []byte, client netip.AddrPort) string {
			other, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(secondAddr(s.addr, 1)))
			if err != nil {
				return errString(err)
			}
			defer other.Close()
			_, err = other.WriteToUDPAddrPort([]byte("answer"), client)
			return errString(err)
		}),
		client: func(s side) (string, error) {
			c, err := net.ListenUDP(s.udpNetwork(), nil)
			if err != nil {
				return "", err
			}
			defer c.Close()
			if _, err := c.WriteToUDPAddrPort([]byte("hello"), s.addr); err != nil {
				return "write: " + errString(err), nil
			}
			c.SetReadDeadline(time.Now().Add(time.Second))
			b := make([]byte, 100)
			n, from, err := c.ReadFromUDPAddrPort(b)
			if err != nil {
				return errString(err), nil
			}
			if from.Port() != secondAddr(s.addr, 1).Port() {
				return "wrong port", nil
			}
			return string(b[:n]), nil
		},
		assert: result{server: "ok", client: "answer"},
		known: []knownFailure{
			{
				inGVisor: client,
				mode:     netgofer,
				tolerate: result{client: "timeout"},
				reason:   "netgofer only forwards datagrams of the address to which the application sent one",
			},
			{
				inGVisor: client,
				mode:     passt,
				tolerate: result{client: "timeout"},
				reason:   "passt only forwards datagrams of the address to which the application sent one",
			},
		},
	},
}

// rejectedPort is a port for which the Linux side answers with an ICMP error.
const rejectedPort = 9

// firewall adds a rule for the packets to addr to the network namespace of the agent if
// action is "-A", and removes it if it is "-D".
func firewall(action, chain string, addr netip.AddrPort, target ...string) error {
	name := "iptables"
	if addr.Addr().Is6() {
		name = "ip6tables"
	}
	args := append([]string{action, chain, "-p", "tcp", "-d", addr.Addr().String(), "--dport", fmt.Sprint(addr.Port()), "-j"}, target...)
	var errs []error
	// The default can be the version for nftables, which does not work in gVisor.
	for _, cmd := range []string{name, name + "-legacy"} {
		out, err := exec.Command(cmd, args...).CombinedOutput()
		if err == nil {
			return nil
		}
		errs = append(errs, fmt.Errorf("%s: %v: %s", cmd, err, out))
	}
	return errors.Join(errs...)
}

// noFirewall is the result of a side that cannot add its rule.
func noFirewall(err error) string {
	return "no firewall: " + strings.Join(strings.Fields(err.Error()), " ")
}

const (
	// dropTimeout is how long a server waits for a client that gets no answer. The
	// client gives up before that.
	dropTimeout = connectTimeout + time.Second
	// rejectTimeout is how long a server waits for a client that gets an error.
	rejectTimeout  = 1500 * time.Millisecond
	connectTimeout = 2 * time.Second
)

// acceptNone returns a server that expects no connection for the given time.
func acceptNone(timeout time.Duration) func(side) (string, error) {
	return func(s side) (string, error) {
		l, err := listenTCP(s.addr)
		if err != nil {
			return "", err
		}
		defer l.Close()
		s.ready()
		l.SetDeadline(time.Now().Add(timeout))
		if c, err := l.AcceptTCP(); err == nil {
			return "connection", c.Close()
		}
		return "no connection", nil
	}
}

// firewallServer returns a server with a rule for the packets that it gets.
func firewallServer(timeout time.Duration, target ...string) func(side) (string, error) {
	return func(s side) (string, error) {
		// Without its listener, the server refuses the client when the rule is gone.
		if err := firewall("-A", "INPUT", s.addr, target...); err != nil {
			s.ready()
			return noFirewall(err), nil
		}
		defer firewall("-D", "INPUT", s.addr, target...)
		return acceptNone(timeout)(s)
	}
}

// firewallClient returns a client with a rule for the packets that it sends.
func firewallClient(target ...string) func(side) (string, error) {
	return func(s side) (string, error) {
		if err := firewall("-A", "OUTPUT", s.addr, target...); err != nil {
			return noFirewall(err), nil
		}
		defer firewall("-D", "OUTPUT", s.addr, target...)
		return connectOrFail(s)
	}
}

// connectOrFail returns the error of a connection, or how it ends.
func connectOrFail(s side) (string, error) {
	c, err := net.DialTimeout("tcp", s.addr.String(), connectTimeout)
	if err != nil {
		return errString(err), nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(caseTimeout))
	_, err = c.Read(make([]byte, 1))
	return "connected, then " + errString(err), nil
}

// pause is long enough for a packet to arrive at the other side.
const pause = 300 * time.Millisecond

// udpSizes are the sizes of the datagrams that both sides send.
var udpSizes = []int{1, 0, 1400, 2}

// tcpServer returns a server that calls f for one connection and then closes it.
func tcpServer(f func(side, *net.TCPConn) string) func(side) (string, error) {
	return func(s side) (string, error) {
		l, err := listenTCP(s.addr)
		if err != nil {
			return "", err
		}
		defer l.Close()
		s.ready()
		l.SetDeadline(time.Now().Add(caseTimeout))
		c, err := l.AcceptTCP()
		if err != nil {
			return "", err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(caseTimeout))
		return f(s, c), nil
	}
}

// tcpClient returns a client that calls f for one connection and then closes it.
func tcpClient(f func(side, *net.TCPConn) string) func(side) (string, error) {
	return func(s side) (string, error) {
		c, err := dialTCP(s)
		if err != nil {
			return "", err
		}
		defer c.Close()
		return f(s, c), nil
	}
}

func listenTCP(addr netip.AddrPort) (*net.TCPListener, error) {
	// Go uses MPTCP for listeners by default. gVisor does not have it.
	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	l, err := lc.Listen(context.Background(), "tcp", addr.String())
	if err != nil {
		return nil, err
	}
	return l.(*net.TCPListener), nil
}

func dialTCP(s side) (*net.TCPConn, error) {
	deadline := time.Now().Add(caseTimeout)
	c, err := net.DialTimeout("tcp", s.addr.String(), caseTimeout)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(deadline)
	return c.(*net.TCPConn), nil
}

// control calls f with the file descriptor of c.
func control(c syscall.RawConn, f func(fd int) error) error {
	var ferr error
	if err := c.Control(func(fd uintptr) { ferr = f(int(fd)) }); err != nil {
		return err
	}
	return ferr
}

// sockaddr returns the argument of the connect system call for a.
func sockaddr(a netip.AddrPort) unix.Sockaddr {
	if a.Addr().Is4() {
		return &unix.SockaddrInet4{Port: int(a.Port()), Addr: a.Addr().As4()}
	}
	return &unix.SockaddrInet6{Port: int(a.Port()), Addr: a.Addr().As16()}
}

// resetConns is the number of connections in the case with resets right after
// accept. The result of a single one depends on timing.
const resetConns = 200

const manyConns = 100

func manyServer(s side) (string, error) {
	l, err := listenTCP(s.addr)
	if err != nil {
		return "", err
	}
	defer l.Close()
	s.ready()
	l.SetDeadline(time.Now().Add(caseTimeout))
	var wg sync.WaitGroup
	defer wg.Wait()
	for i := range manyConns {
		c, err := l.AcceptTCP()
		if err != nil {
			return fmt.Sprintf("%d connections, then %s", i, errString(err)), nil
		}
		c.SetDeadline(time.Now().Add(caseTimeout))
		wg.Go(func() {
			defer c.Close()
			io.Copy(c, c)
		})
	}
	return fmt.Sprintf("%d connections", manyConns), nil
}

func manyClient(s side) (string, error) {
	results := make([]error, manyConns)
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() {
			c, err := dialTCP(s)
			if err != nil {
				results[i] = err
				return
			}
			defer c.Close()
			sent := bytes.Repeat([]byte{byte(i)}, 10000)
			_, werr := c.Write(sent)
			got, rerr := []byte(nil), c.CloseWrite()
			if rerr == nil {
				got, rerr = io.ReadAll(c)
			}
			results[i] = errors.Join(werr, rerr)
			if results[i] == nil && !bytes.Equal(got, sent) {
				results[i] = errors.New("wrong data")
			}
		})
	}
	wg.Wait()
	failed := slices.DeleteFunc(results, func(err error) bool { return err == nil })
	result := fmt.Sprintf("%d of %d connections ok", manyConns-len(failed), manyConns)
	if len(failed) > 0 {
		result += ", first error: " + errString(failed[0])
	}
	return result, nil
}

// shutdownRead calls shutdown(SHUT_RD) for c.
func shutdownRead(c *net.UDPConn) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	return control(raw, func(fd int) error { return unix.Shutdown(fd, unix.SHUT_RD) })
}

// readAfterShutdown returns the next datagram. A read returns nothing if there is none,
// because it does not wait after shutdown(SHUT_RD).
func readAfterShutdown(c *net.UDPConn) string {
	b := make([]byte, 100)
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		n, _, err := c.ReadFromUDPAddrPort(b)
		if err != nil {
			return "read: " + errString(err)
		}
		if n != 0 {
			return string(b[:n])
		}
	}
	return "no datagram"
}

// udpServer returns a server that calls f with the first datagram and its sender.
func udpServer(f func(s side, c *net.UDPConn, first []byte, client netip.AddrPort) string) func(side) (string, error) {
	return func(s side) (string, error) {
		c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(s.addr))
		if err != nil {
			return "", err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(caseTimeout))
		s.ready()
		b := make([]byte, 2000)
		n, client, err := c.ReadFromUDPAddrPort(b)
		if err != nil {
			return "", err
		}
		return f(s, c, b[:n], netip.AddrPortFrom(client.Addr().Unmap(), client.Port())), nil
	}
}

// udpClient returns a client that calls f with the first answer of the server.
func udpClient(f func(s side, c *net.UDPConn, answer []byte) string) func(side) (string, error) {
	return func(s side) (string, error) {
		c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(s.addr))
		if err != nil {
			return "", err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(caseTimeout))
		answer, err := ask(c, false)
		if err != nil {
			return "", err
		}
		return f(s, c, answer), nil
	}
}

// ask sends a datagram and returns the answer. If retry is true, it sends the
// datagram again if it is refused.
func ask(c *net.UDPConn, retry bool) ([]byte, error) {
	b := make([]byte, 2000)
	for {
		_, err := c.Write([]byte("hello"))
		if err == nil {
			var n int
			if n, err = c.Read(b); err == nil {
				return b[:n], nil
			}
		}
		if !retry || !errors.Is(err, unix.ECONNREFUSED) {
			return nil, err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// testData returns the first n bytes of the data that all cases send. It does not
// repeat, so that lost and swapped blocks are found.
func testData(n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{}).Read(b)
	return b
}

// checkData returns an error if b is not the start of the test data.
func checkData(b []byte) error {
	want := testData(len(b))
	if bytes.Equal(b, want) {
		return nil
	}
	for i := range b {
		if b[i] != want[i] {
			return fmt.Errorf("wrong data at %d", i)
		}
	}
	return nil
}

func writeData(w io.Writer, n int) error {
	_, err := w.Write(testData(n))
	return err
}

// exitData is more than what fits in the buffers on the way.
const exitData = 1 << 20

// allOrMissing is readAll for data of which any part can be missing.
func allOrMissing(c *net.TCPConn) string {
	got := readAll(c)
	if got == fmt.Sprintf("all %d bytes, then EOF", exitData) {
		return "all data"
	}
	for _, end := range []string{"EOF", "connection reset by peer", "timeout"} {
		if strings.HasSuffix(got, " bytes, then "+end) {
			return "data is missing"
		}
	}
	return got
}

// readAll reads what writeData wrote until the connection ends.
func readAll(c *net.TCPConn) string {
	b, err := io.ReadAll(c)
	if err := checkData(b); err != nil {
		return err.Error()
	}
	if err != nil {
		return fmt.Sprintf("%d bytes, then %s", len(b), errString(err))
	}
	return fmt.Sprintf("all %d bytes, then EOF", len(b))
}

// reset closes c with a reset.
func reset(c *net.TCPConn) {
	if err := errors.Join(c.SetLinger(0), c.Close()); err != nil {
		panic(fmt.Sprintf("resetting a connection: %v", err))
	}
}

// waitFor waits in a single system call until one of events occurs, and returns false
// if it did not return in time. Applications that do not use Go wait like this.
func waitFor(c syscall.Conn, events int16, timeout time.Duration) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		panic(err)
	}
	for deadline := time.Now().Add(timeout); ; {
		fds := []unix.PollFd{{Events: events}}
		var n int
		err := control(raw, func(fd int) (err error) {
			fds[0].Fd = int32(fd)
			n, err = unix.Poll(fds, max(0, int(time.Until(deadline).Milliseconds())))
			return err
		})
		if err == nil {
			return n > 0
		}
		// The Go runtime interrupts system calls with signals.
		if !errors.Is(err, unix.EINTR) {
			panic(err)
		}
	}
}

func readN(c *net.TCPConn, n int) string {
	if _, err := io.ReadFull(c, make([]byte, n)); err != nil {
		return "read: " + errString(err)
	}
	return fmt.Sprintf("%d bytes", n)
}

// exchange writes and reads n bytes at the same time.
func exchange(c *net.TCPConn, n int) string {
	written := make(chan error, 1)
	go func() { written <- errors.Join(writeData(c, n), c.CloseWrite()) }()
	got := readAll(c)
	if err := <-written; err != nil {
		return got + ", write: " + errString(err)
	}
	return got
}

// pollString returns the events of c.
func pollString(c *net.TCPConn) string {
	names := []struct {
		event int16
		name  string
	}{
		{unix.POLLIN, "IN"}, {unix.POLLOUT, "OUT"}, {unix.POLLRDHUP, "RDHUP"}, {unix.POLLERR, "ERR"}, {unix.POLLHUP, "HUP"},
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return errString(err)
	}
	var got []string
	if err := raw.Control(func(fd uintptr) {
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN | unix.POLLOUT | unix.POLLRDHUP}}
		if _, err := unix.Poll(fds, 0); err != nil {
			got = append(got, errString(err))
		}
		for _, n := range names {
			if fds[0].Revents&n.event != 0 {
				got = append(got, n.name)
			}
		}
	}); err != nil {
		return errString(err)
	}
	return strings.Join(got, " ")
}

// writeUntilError writes until the peer has reset the connection.
func writeUntilError(c *net.TCPConn) string {
	for {
		if _, err := c.Write([]byte("x")); err != nil {
			return errString(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// secondAddr returns the address of server i in a case with two servers.
func secondAddr(addr netip.AddrPort, i int) netip.AddrPort {
	return netip.AddrPortFrom(addr.Addr(), addr.Port()+uint16(i)*10000)
}

// onAllNICs returns the address to listen on all NICs with the port of a, and its IP
// version for the network argument of package net. Without it, Go only uses IPv4 for [::]
// if loopback is down.
func onAllNICs(a netip.AddrPort) (version, addr string) {
	if a.Addr().Is4() {
		return "4", netip.AddrPortFrom(netip.IPv4Unspecified(), a.Port()).String()
	}
	return "6", netip.AddrPortFrom(netip.IPv6Unspecified(), a.Port()).String()
}

// serveNICs answers n clients on all addresses, or only on the last NIC. It returns
// the NIC to whose network each client belongs.
func serveNICs(s side, network string, n int, onlyLast bool) (string, error) {
	version, addr := onAllNICs(s.addr)
	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	if onlyLast {
		device, err := deviceOf(onNIC(s.addr.Addr(), nics))
		if err != nil {
			return "", err
		}
		lc.Control = func(_, _ string, c syscall.RawConn) error {
			return control(c, func(fd int) error { return unix.BindToDevice(fd, device) })
		}
	}
	// Shorter than the timeout of the other side, which waits for this one.
	deadline := time.Now().Add(caseTimeout / 2)
	// next answers one client and returns its address.
	var next func() (net.Addr, error)
	if network == "tcp" {
		l, err := lc.Listen(context.Background(), network+version, addr)
		if err != nil {
			return "", err
		}
		defer l.Close()
		l.(*net.TCPListener).SetDeadline(deadline)
		next = func() (net.Addr, error) {
			c, err := l.Accept()
			if err != nil {
				return nil, err
			}
			defer c.Close()
			_, err = c.Write([]byte("hello"))
			return c.RemoteAddr(), err
		}
	} else {
		c, err := lc.ListenPacket(context.Background(), network+version, addr)
		if err != nil {
			return "", err
		}
		defer c.Close()
		c.SetDeadline(deadline)
		next = func() (net.Addr, error) {
			_, client, err := c.ReadFrom(make([]byte, 100))
			if err != nil {
				return nil, err
			}
			_, err = c.WriteTo([]byte("hello"), client)
			return client, err
		}
	}
	s.ready()
	got := "NIC"
	for range n {
		client, err := next()
		if err != nil {
			return got + ", " + errString(err), nil
		}
		a, err := netip.ParseAddrPort(client.String())
		if err != nil {
			return "", err
		}
		nic := nicOf(s.peer, a.Addr())
		if nic == 0 {
			return "", fmt.Errorf("the client has the address %v", a)
		}
		got += fmt.Sprintf(" %d", nic)
	}
	return got, nil
}

// askNICs asks the server on each of its NICs, one after the other, and returns which
// ones gave which answer.
func askNICs(s side, network string) string {
	var answers [nics]string
	for i := range answers {
		answers[i] = askAddr(network, netip.AddrPortFrom(onNIC(s.addr.Addr(), i+1), s.addr.Port()))
	}
	return byAnswer(answers)
}

// byAnswer returns the answers of all NICs, and names the NICs with the same answer
// together.
func byAnswer(answers [nics]string) string {
	var all []string
	from := map[string]string{}
	for i, a := range answers {
		if from[a] == "" {
			all = append(all, a)
		}
		from[a] += fmt.Sprintf(" %d", i+1)
	}
	for i, a := range all {
		all[i] = a + " from NIC" + from[a]
	}
	return strings.Join(all, ", ")
}

// nicOf returns the NIC with the address a on the side that has the address first on
// its first NIC, or 0 if it has none.
func nicOf(first, a netip.Addr) int {
	for nic := 1; nic <= nics; nic++ {
		if a.Unmap() == onNIC(first, nic) {
			return nic
		}
	}
	return 0
}

// nicData is the number of bytes that the server sends on each NIC.
const nicData = 256 << 10

// sendOnNICs accepts a connection on each NIC. When the client asks for it, it sends
// data that only contains the number of the NIC. It returns the NICs of the clients.
func sendOnNICs(s side) (string, error) {
	version, addr := onAllNICs(s.addr)
	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	l, err := lc.Listen(context.Background(), "tcp"+version, addr)
	if err != nil {
		return "", err
	}
	defer l.Close()
	l.(*net.TCPListener).SetDeadline(time.Now().Add(caseTimeout / 2))
	s.ready()
	var got [nics + 1]bool
	var wg sync.WaitGroup
	defer wg.Wait()
	for range nics {
		c, err := l.Accept()
		if err != nil {
			return seenNICs(got) + ", " + errString(err), nil
		}
		nic := nicOf(s.peer, c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr())
		got[nic] = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer c.Close()
			c.SetDeadline(time.Now().Add(caseTimeout / 2))
			if _, err := c.Read(make([]byte, 1)); err == nil {
				c.Write(bytes.Repeat([]byte{byte(nic)}, nicData))
			}
		}()
	}
	return seenNICs(got), nil
}

// receiveOnNICs opens a connection to each NIC of the server, and then receives on all of
// them at the same time.
func receiveOnNICs(s side) string {
	var answers [nics]string
	var opened, done sync.WaitGroup
	opened.Add(nics)
	for i := range answers {
		done.Add(1)
		go func() {
			defer done.Done()
			c, err := net.DialTimeout("tcp", netip.AddrPortFrom(onNIC(s.addr.Addr(), i+1), s.addr.Port()).String(), caseTimeout/5)
			opened.Done()
			if err != nil {
				answers[i] = errString(err)
				return
			}
			defer c.Close()
			opened.Wait()
			c.SetDeadline(time.Now().Add(caseTimeout / 5))
			if _, err := c.Write([]byte("x")); err != nil {
				answers[i] = "write: " + errString(err)
				return
			}
			b, err := io.ReadAll(c)
			switch {
			case err != nil:
				answers[i] = errString(err)
			case !bytes.Equal(b, bytes.Repeat([]byte{byte(i + 1)}, nicData)):
				answers[i] = "wrong data"
			default:
				answers[i] = "its data"
			}
		}()
	}
	done.Wait()
	return byAnswer(answers)
}

// nicQuestions is the number of datagrams that the client sends to each NIC.
const nicQuestions = 10

// answerOnNICs answers all datagrams with one socket. It returns the NICs of the clients.
func answerOnNICs(s side) (string, error) {
	version, addr := onAllNICs(s.addr)
	pc, err := net.ListenPacket("udp"+version, addr)
	if err != nil {
		return "", err
	}
	defer pc.Close()
	c := pc.(*net.UDPConn)
	c.SetDeadline(time.Now().Add(caseTimeout / 2))
	s.ready()
	var got [nics + 1]bool
	b := make([]byte, 100)
	for range nics * nicQuestions {
		n, client, err := c.ReadFromUDPAddrPort(b)
		if err != nil {
			return seenNICs(got) + ", " + errString(err), nil
		}
		got[nicOf(s.peer, client.Addr())] = true
		if _, err := c.WriteToUDPAddrPort(b[:n], client); err != nil {
			return "", err
		}
	}
	return seenNICs(got), nil
}

// askNICsAtOnce uses one socket to send datagrams to all NICs of the server, and checks
// that each answer comes from the address that was asked.
func askNICsAtOnce(s side) (string, error) {
	version, _ := onAllNICs(s.addr)
	c, err := net.ListenUDP("udp"+version, nil)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(caseTimeout / 5))
	for q := range nicQuestions {
		for nic := 1; nic <= nics; nic++ {
			to := netip.AddrPortFrom(onNIC(s.addr.Addr(), nic), s.addr.Port())
			if _, err := c.WriteToUDPAddrPort([]byte{byte(nic), byte(q)}, to); err != nil {
				return "", err
			}
		}
	}
	var got [nics]int
	var answers [nics]string
	b := make([]byte, 100)
	for range nics * nicQuestions {
		_, from, err := c.ReadFromUDPAddrPort(b)
		if err != nil {
			break
		}
		if nic := nicOf(s.addr.Addr(), from.Addr()); nic != int(b[0]) {
			return fmt.Sprintf("NIC %d answered for NIC %d", nic, b[0]), nil
		}
		got[b[0]-1]++
	}
	for i, n := range got {
		answers[i] = fmt.Sprintf("%d answers", n)
		if n == nicQuestions {
			answers[i] = "all answers"
		}
	}
	return byAnswer(answers), nil
}

// seenNICs returns the numbers of the NICs in got. 0 is an address of no NIC.
func seenNICs(got [nics + 1]bool) string {
	s := "NIC"
	for nic, ok := range got {
		if ok {
			s += fmt.Sprintf(" %d", nic)
		}
	}
	return s
}

// askAddr returns the answer of the server at the address addr.
func askAddr(network string, addr netip.AddrPort) string {
	c, err := net.DialTimeout(network, addr.String(), caseTimeout)
	if err != nil {
		return errString(err)
	}
	defer c.Close()
	// The server must still be there for the next question if this one times out.
	c.SetDeadline(time.Now().Add(caseTimeout / 5))
	if network == "udp" {
		if _, err := c.Write([]byte("question")); err != nil {
			return "write: " + errString(err)
		}
	}
	b := make([]byte, 100)
	n, err := c.Read(b)
	if err != nil {
		return errString(err)
	}
	return string(b[:n])
}

// deviceOf returns the name of the NIC with the address a.
func deviceOf(a netip.Addr) (string, error) {
	nics, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, nic := range nics {
		as, err := nic.Addrs()
		if err != nil {
			return "", err
		}
		for _, got := range as {
			if p, err := netip.ParsePrefix(got.String()); err == nil && p.Addr().Unmap() == a {
				return nic.Name, nil
			}
		}
	}
	return "", fmt.Errorf("no NIC has the address %v", a)
}

func portString(a, b netip.AddrPort) string {
	if a.Port() == b.Port() {
		return "same client port"
	}
	return "different client ports"
}

// samePort returns true if seen, the address of the client that the server sees, has the
// port of local. The addresses can differ: with passt, the sandbox has another one.
func samePort(seen string, local net.Addr) bool {
	a, err := netip.ParseAddrPort(seen)
	b, localErr := netip.ParseAddrPort(local.String())
	return err == nil && localErr == nil && a.Port() == b.Port()
}

func addrString(got, want netip.Addr) string {
	if got.Unmap() == want {
		return "the address of the peer"
	}
	return "another address"
}

// errString returns a string that does not depend on ports or on timing.
func errString(err error) string {
	var errno unix.Errno
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.As(err, &errno):
		return errno.Error()
	}
	return err.Error()
}

// TestCheckData checks that the cases find wrong data.
func TestCheckData(t *testing.T) {
	const block = 32 << 10
	for name, change := range map[string]func(b []byte) []byte{
		"changed byte": func(b []byte) []byte { b[len(b)-1]++; return b },
		"swapped blocks": func(b []byte) []byte {
			first := bytes.Clone(b[:block])
			copy(b, b[len(b)-block:])
			copy(b[len(b)-block:], first)
			return b
		},
		"lost block": func(b []byte) []byte { return append(b[:block], b[2*block:]...) },
	} {
		if err := checkData(change(testData(16 << 20))); err == nil {
			t.Errorf("%s: not found", name)
		}
	}
	if err := checkData(testData(16 << 20)); err != nil {
		t.Errorf("correct data: %v", err)
	}
}
