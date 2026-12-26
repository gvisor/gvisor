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

package tcp

import (
	"bytes"
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

var (
	localAddr = netip.AddrFrom4([4]byte{10, 0, 0, 1})
	peerAddr  = netip.AddrFrom4([4]byte{10, 0, 0, 2})
)

func addNIC(t *testing.T, s *stack.Stack, addr netip.Addr) *channel.Endpoint {
	t.Helper()
	link := channel.New(64, 1500, "")
	if err := s.CreateNIC(1, link); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(addr, 24),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	return link
}

func newStack() *stack.Stack {
	return stack.New(stack.Options{
		NetworkProtocols:      []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols:    []stack.TransportProtocolFactory{NewProtocol},
		AllowLiveTCPMigration: true,
	})
}

// forward delivers what from sends to to, until cut is set. It counts what
// from sends after that.
func forward(ctx context.Context, from, to *channel.Endpoint, cut *atomic.Bool, after *atomic.Int32) {
	for {
		pkt := from.ReadContext(ctx)
		if pkt == nil {
			return
		}
		if cut.Load() {
			after.Add(1)
		} else {
			in := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: pkt.ToBuffer()})
			to.InjectInbound(ipv4.ProtocolNumber, in)
			in.DecRef()
		}
		pkt.DecRef()
	}
}

// TestRestoreKeepalive checks that a connection with SO_KEEPALIVE set
// times out once its peer is gone, with and without a save and restore in
// between. The save happens after two of the three allowed probes have
// gone unanswered, so only one probe of budget remains afterwards. Idle
// (2s) and interval (1s) differ, and the remaining probe count is
// asserted, so a restore that dropped the saved unacked-probe count --
// rearming the idle delay and sending a full set of three more probes --
// fails this test instead of passing it.
func TestRestoreKeepalive(t *testing.T) {
	for _, restore := range []bool{false, true} {
		name := "NoRestore"
		if restore {
			name = "Restore"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			local, peer := newStack(), newStack()
			defer local.Destroy()
			defer peer.Destroy()
			localLink, peerLink := addNIC(t, local, localAddr), addNIC(t, peer, peerAddr)
			var cut atomic.Bool
			var sent, ignored atomic.Int32
			go forward(ctx, localLink, peerLink, &cut, &sent)
			go forward(ctx, peerLink, localLink, &cut, &ignored)

			var peerWQ waiter.Queue
			ln, terr := peer.NewEndpoint(ProtocolNumber, ipv4.ProtocolNumber, &peerWQ)
			if terr != nil {
				t.Fatalf("NewEndpoint (listener): %v", terr)
			}
			defer ln.Close()
			if err := ln.Bind(tcpip.FullAddress{Addr: peerAddr, Port: 80}); err != nil {
				t.Fatalf("Bind: %v", err)
			}
			if err := ln.Listen(1); err != nil {
				t.Fatalf("Listen: %v", err)
			}
			go func() {
				entry, notify := waiter.NewChannelEntry(waiter.ReadableEvents)
				peerWQ.EventRegister(&entry)
				defer peerWQ.EventUnregister(&entry)
				for {
					acc, _, err := ln.Accept(nil)
					if err == nil {
						defer acc.Close()
						<-ctx.Done()
						return
					}
					if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
						return
					}
					select {
					case <-ctx.Done():
						return
					case <-notify:
					}
				}
			}()

			var wq waiter.Queue
			ep, terr := local.NewEndpoint(ProtocolNumber, ipv4.ProtocolNumber, &wq)
			if terr != nil {
				t.Fatalf("NewEndpoint: %v", terr)
			}
			defer ep.Close()
			if err := ep.Connect(tcpip.FullAddress{Addr: peerAddr, Port: 80}); err != nil {
				if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
					t.Fatalf("Connect: %v", err)
				}
			}
			for i := 0; EndpointState(ep.State()) != StateEstablished; i++ {
				if i == 200 {
					t.Fatalf("not established, state %v", EndpointState(ep.State()))
				}
				time.Sleep(10 * time.Millisecond)
			}

			idle, interval := tcpip.KeepaliveIdleOption(2*time.Second), tcpip.KeepaliveIntervalOption(time.Second)
			if err := ep.SetSockOpt(&idle); err != nil {
				t.Fatal(err)
			}
			if err := ep.SetSockOpt(&interval); err != nil {
				t.Fatal(err)
			}
			if err := ep.SetSockOptInt(tcpip.KeepaliveCountOption, 3); err != nil {
				t.Fatal(err)
			}
			// After the handshake, so that https://github.com/gvisor/gvisor/issues/18617 plays no part.
			ep.SocketOptions().SetKeepAlive(true)

			// The peer goes away.
			cut.Store(true)

			unackedProbes := func(e *Endpoint) int {
				e.keepalive.Lock()
				defer e.keepalive.Unlock()
				return e.keepalive.unacked
			}

			// Wait until two of the three allowed probes have gone
			// unanswered: the first after the 2s idle delay, the second
			// one 1s interval later. Checkpointing only now means the
			// restore has an outstanding probe count to preserve.
			for deadline := time.Now().Add(10 * time.Second); sent.Load() < 2; {
				if time.Now().After(deadline) {
					t.Fatalf("only %d probes sent in 10s, want 2", sent.Load())
				}
				time.Sleep(10 * time.Millisecond)
			}
			if got := sent.Load(); got != 2 {
				t.Fatalf("%d probes sent before the checkpoint point, want exactly 2", got)
			}
			if got := unackedProbes(ep.(*Endpoint)); got != 2 {
				t.Fatalf("unacked probes = %d before the checkpoint point, want 2", got)
			}

			// postProbes counts probes sent from the checkpoint point
			// on. The restored stack gets its own counter so that the
			// original stack, whose endpoint is still probing on its
			// own link, cannot pollute it.
			var restoredSent atomic.Int32
			baseline := sent.Load()
			postProbes := func() int32 { return sent.Load() - baseline }

			s := local
			if restore {
				local.SetRemoveConf(true)
				var image bytes.Buffer
				if _, err := state.Save(ctx, &image, local); err != nil {
					t.Fatalf("Save: %v", err)
				}
				s = stack.New(stack.Options{AllowLiveTCPMigration: true})
				defer s.Destroy()
				if _, err := state.Load(ctx, &image, s); err != nil {
					t.Fatalf("Load: %v", err)
				}
				link := addNIC(t, s, localAddr)
				go forward(ctx, link, peerLink, &cut, &restoredSent)
				postProbes = restoredSent.Load
				s.Restore()
			}
			id := ep.(*Endpoint).TransportEndpointInfo.ID
			e, ok := s.FindTransportEndpoint(ipv4.ProtocolNumber, ProtocolNumber, id, 1).(*Endpoint)
			if !ok || e.EndpointState() != StateEstablished {
				t.Fatal("not established at the checkpoint point")
			}
			if got := unackedProbes(e); got != 2 {
				t.Fatalf("unacked probes = %d after restore, want the saved count of 2 preserved", got)
			}

			// One probe of budget remains: it goes out one interval
			// after the checkpoint point, and the next expiry must
			// time the connection out with ErrTimeout.
			start := time.Now()
			for time.Since(start) < 15*time.Second {
				if e.EndpointState() != StateEstablished {
					if got := postProbes(); got != 1 {
						t.Errorf("%d probes sent after the checkpoint point, want exactly 1 (the remaining budget)", got)
					}
					if err := e.LastError(); err == nil {
						t.Errorf("LastError = nil after keepalive timeout, want ErrTimeout")
					} else if _, ok := err.(*tcpip.ErrTimeout); !ok {
						t.Errorf("LastError = %v after keepalive timeout, want ErrTimeout", err)
					}
					t.Logf("timed out after %v, %d probes sent after the checkpoint point", time.Since(start).Round(100*time.Millisecond), postProbes())
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Errorf("still established after %v, %d probes sent after the checkpoint point, want ErrTimeout after about 2s", time.Since(start).Round(time.Second), postProbes())
		})
	}
}
