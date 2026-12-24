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

// TestRestoreKeepalive checks that an idle connection with SO_KEEPALIVE set
// (idle 1s, interval 1s, count 3) times out once its peer is gone, with and
// without a save and restore in between.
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

			idle, interval := tcpip.KeepaliveIdleOption(time.Second), tcpip.KeepaliveIntervalOption(time.Second)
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
				sent.Store(0)
				go forward(ctx, link, peerLink, &cut, &sent)
				s.Restore()
			}
			id := ep.(*Endpoint).TransportEndpointInfo.ID
			established := func() bool {
				e, ok := s.FindTransportEndpoint(ipv4.ProtocolNumber, ProtocolNumber, id, 1).(*Endpoint)
				return ok && e.EndpointState() == StateEstablished
			}
			if !established() {
				t.Fatal("not established at the start")
			}

			start := time.Now()
			for time.Since(start) < 15*time.Second {
				if !established() {
					t.Logf("timed out after %v, %d packets sent", time.Since(start).Round(100*time.Millisecond), sent.Load())
					return
				}
				time.Sleep(50 * time.Millisecond)
			}
			t.Errorf("still established after %v, %d packets sent, want a timeout after about 4s", time.Since(start).Round(time.Second), sent.Load())
		})
	}
}
