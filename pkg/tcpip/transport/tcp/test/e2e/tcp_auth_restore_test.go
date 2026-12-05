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
	"bytes"
	"context"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// saveRestore saves stack i, and puts a new stack that has its state on the
// link in its place.
func (l *authLink) saveRestore(i int) *stack.Stack {
	l.t.Helper()
	// As for a checkpoint, the stack is paused when it is saved, and gets
	// no packets.
	l.setFilter(func(authSegment) bool { return false })
	l.waitForwarded(0)
	l.waitForwarded(1)
	old := l.stacks[i]
	old.SetAllowLiveTCPMigration(true)
	old.SetRemoveConf(true)
	old.Pause()
	var buf bytes.Buffer
	if _, err := state.Save(context.Background(), &buf, old); err != nil {
		l.t.Fatalf("state.Save: %v", err)
	}
	l.detach[i]()
	old.Resume()
	old.Destroy()

	restored := newAuthStack(l.t)
	restored.SetAllowLiveTCPMigration(true)
	if _, err := state.Load(context.Background(), bytes.NewReader(buf.Bytes()), restored); err != nil {
		l.t.Fatalf("state.Load: %v", err)
	}
	l.attach(i, restored, l.addNIC(restored, i))
	restored.Restore()
	l.setFilter(nil)
	return restored
}

// epWrite writes data to an endpoint that has no waiter queue for the test.
func epWrite(t *testing.T, ep tcpip.Endpoint, data string) {
	t.Helper()
	r := bytes.NewReader([]byte(data))
	waitFor(t, "the endpoint to take the data", func() bool {
		if _, err := ep.Write(r, tcpip.WriteOptions{}); err != nil {
			if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
				t.Fatalf("Write: %v", err)
			}
		}
		return r.Len() == 0
	})
}

// epRead reads n bytes from an endpoint that has no waiter queue for the
// test.
func epRead(t *testing.T, ep tcpip.Endpoint, n int) string {
	t.Helper()
	var b bytes.Buffer
	waitFor(t, "the endpoint to have the data", func() bool {
		if _, err := ep.Read(&b, tcpip.ReadOptions{}); err != nil {
			if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
				t.Fatalf("Read: %v", err)
			}
		}
		return b.Len() >= n
	})
	return b.String()
}

// authRestoreTest is a kind of key for testAuthSaveRestore.
type authRestoreTest struct {
	// keys returns the socket options that give stack i the key for the
	// other stack.
	keys func(i int) sockOpts
	// check checks a segment that a stack sent after the restore.
	check func(t *testing.T, seg authSegment)
	// dropped returns the number of segments that a stack dropped for their
	// signature, and unsigned the number of those that had no option.
	dropped, unsigned func(tcpip.TCPStats) uint64
}

// testAuthSaveRestore checks that a connection that has signatures sends and
// receives data after its stack is saved and restored, and that a listening
// endpoint has its keys.
func testAuthSaveRestore(t *testing.T, test authRestoreTest) {
	for _, tc := range []struct {
		name string
		// saved is the stack that is saved and restored.
		saved int
	}{
		{name: "Dialer", saved: 0},
		{name: "Acceptor", saved: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newAuthLink(t)
			ln := l.listen(1, false, test.keys(1))

			// The endpoints have no waiter entry when the stack is saved.
			ep, wq := l.newEndpoint(0, false, test.keys(0))
			if err := ep.Bind(tcpip.FullAddress{Addr: authAddr4[0]}); err != nil {
				t.Fatalf("Bind: %v", err)
			}
			entry, done := waiter.NewChannelEntry(waiter.WritableEvents)
			wq.EventRegister(&entry)
			if err := ep.Connect(tcpip.FullAddress{Addr: authAddr4[1], Port: authPort}); err != nil {
				if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
					t.Fatalf("Connect: %v", err)
				}
			}
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("the handshake did not end")
			}
			wq.EventUnregister(&entry)
			if err := ep.LastError(); err != nil {
				t.Fatalf("Connect: %v", err)
			}
			conns := [2]*authConn{l.newConn(ep, wq), l.mustAccept(ln)}
			transfer(t, conns[0], conns[1], 1000)
			l.waitQuiet()

			local, err := conns[tc.saved].ep.GetLocalAddress()
			if err != nil {
				t.Fatalf("GetLocalAddress: %v", err)
			}
			remote, err := conns[tc.saved].ep.GetRemoteAddress()
			if err != nil {
				t.Fatalf("GetRemoteAddress: %v", err)
			}
			id := stack.TransportEndpointID{LocalPort: local.Port, LocalAddress: local.Addr, RemotePort: remote.Port, RemoteAddress: remote.Addr}
			peer := conns[1-tc.saved]

			start := len(l.segments())
			restored := l.saveRestore(tc.saved)
			var rep tcpip.Endpoint
			waitFor(t, "the restored endpoint", func() bool {
				rep, _ = restored.FindTransportEndpoint(ipv4.ProtocolNumber, tcp.ProtocolNumber, id, authNIC).(tcpip.Endpoint)
				return rep != nil
			})
			defer rep.Close()
			if got := tcp.EndpointState(rep.State()); got != tcp.StateEstablished {
				t.Fatalf("restored endpoint state is %v, want %v", got, tcp.StateEstablished)
			}

			const fromRestored, fromPeer = "from the restored stack", "from the peer"
			epWrite(t, rep, fromRestored)
			if got := epRead(t, peer.ep, len(fromRestored)); got != fromRestored {
				t.Errorf("the peer read %q, want %q", got, fromRestored)
			}
			epWrite(t, peer.ep, fromPeer)
			if got := epRead(t, rep, len(fromPeer)); got != fromPeer {
				t.Errorf("the restored endpoint read %q, want %q", got, fromPeer)
			}

			segs := l.segments()[start:]
			var sent [2]int
			for _, seg := range segs {
				sent[seg.from]++
				test.check(t, seg)
			}
			if sent[0] == 0 || sent[1] == 0 {
				t.Errorf("the stacks sent %d and %d segments after the restore, want some from each", sent[0], sent[1])
			}
			for i := range l.stacks {
				if v := test.dropped(l.stats(i)); v != 0 {
					t.Errorf("stack %d dropped %d segments for their signature", i, v)
				}
			}

			// The restored listening endpoint has its key for stack 0: it
			// drops a SYN that has no option.
			if tc.saved == 1 {
				syn := rawSegment{
					src:   tcpip.FullAddress{Addr: authAddr4[0], Port: 4321},
					dst:   tcpip.FullAddress{Addr: authAddr4[1], Port: authPort},
					seq:   100,
					flags: header.TCPFlagSyn,
				}
				l.inject(1, syn.packet(nil))
				waitFor(t, "the restored listening endpoint to drop a SYN", func() bool { return test.unsigned(l.stats(1)) != 0 })
			}
		})
	}
}

func TestMD5SaveRestore(t *testing.T) {
	signed := md5Signed(md5Key)
	testAuthSaveRestore(t, authRestoreTest{
		keys: md5Keys,
		check: func(t *testing.T, seg authSegment) {
			t.Helper()
			if seg.auth.Kind != header.TCPOptionMD5 || !signed(seg) {
				t.Errorf("segment without a correct TCP MD5 signature: %v", seg)
			}
		},
		dropped:  md5Dropped,
		unsigned: func(s tcpip.TCPStats) uint64 { return s.MD5NotFound.Value() },
	})
}

// TestAOSaveRestore also checks that the connection keeps the keys that the
// SYN of the dialing stack selected, which are not the first keys of the
// accepting stack.
func TestAOSaveRestore(t *testing.T) {
	testAuthSaveRestore(t, authRestoreTest{
		keys: func(i int) sockOpts { return aoTwoKeys(i, uint8(2-i)) },
		check: func(t *testing.T, seg authSegment) {
			t.Helper()
			if seg.auth.Kind != header.TCPOptionAO {
				t.Errorf("segment without a TCP-AO option: %v", seg)
				return
			}
			keyID, rnext := aoKeyIDs(seg)
			if want := [2]uint8{2, 102}; keyID != want[seg.from] || rnext != want[1-seg.from] {
				t.Errorf("segment with KeyID %d and RNextKeyID %d, want %d and %d: %v", keyID, rnext, want[seg.from], want[1-seg.from], seg)
			}
		},
		dropped:  aoDropped,
		unsigned: func(s tcpip.TCPStats) uint64 { return s.AORequired.Value() },
	})
}
