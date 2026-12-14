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

package stack_test

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// newTunEndpoint returns a link endpoint that supports save and restore. The
// stack preserves the NIC across save and restore if the caller also creates
// it with Kind "tun".
func newTunEndpoint() *channel.Endpoint {
	ep := channel.New(4 /* size */, defaultMTU, "" /* linkAddr */)
	ep.LinkEPCapabilities |= stack.CapabilitySaveRestore
	return ep
}

// saveStack saves s and objs, closes the saved endpoints in objs, destroys s,
// and returns the saved state.
func saveStack(t *testing.T, s *stack.Stack, objs ...any) []byte {
	t.Helper()
	s.SetRemoveConf(true)
	s.Pause()
	saved := append([]any{s}, objs...)
	var buf bytes.Buffer
	if _, err := state.Save(context.Background(), &buf, &saved); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	// Destroy waits for the protocol workers, which Pause stopped.
	s.Resume()
	for _, obj := range objs {
		if ep, ok := obj.(tcpip.Endpoint); ok {
			ep.Close()
		}
	}
	s.Destroy()
	return buf.Bytes()
}

// loadStack loads the state that saveStack returned. It returns the loaded
// stack and the loaded objects that followed it.
func loadStack(t *testing.T, saved []byte) (*stack.Stack, []any) {
	t.Helper()
	var loaded []any
	if _, err := state.Load(context.Background(), bytes.NewReader(saved), &loaded); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	s := loaded[0].(*stack.Stack)
	t.Cleanup(s.Destroy)
	return s, loaded[1:]
}

// newConnectedUDPEndpoint returns a UDP endpoint connected to remote.
func newConnectedUDPEndpoint(t *testing.T, s *stack.Stack, proto tcpip.NetworkProtocolNumber, remote netip.Addr) (tcpip.Endpoint, *waiter.Queue) {
	t.Helper()
	var wq waiter.Queue
	ep, err := s.NewEndpoint(udp.ProtocolNumber, proto, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint: %s", err)
	}
	if err := ep.Connect(tcpip.FullAddress{Addr: remote, Port: 1234}); err != nil {
		t.Fatalf("Connect(%s): %s", remote, err)
	}
	return ep, &wq
}

// TestSaveRestorePausedExternalNetworking checks that the restore
// configuration, not the saved stack, decides whether external networking is
// paused after restore, also for preserved NICs, and that connected endpoints
// on preserved NICs survive the restore.
func TestSaveRestorePausedExternalNetworking(t *testing.T) {
	const (
		loNICID        = 1
		tunNICID       = 2
		ethNICID       = 3
		downTunNICID   = 4
		pausedTunNICID = 5
	)
	var (
		tunV4Addr   = netip.MustParsePrefix("10.0.0.1/24")
		tunV6Addr   = netip.MustParsePrefix("2001:db8::1/64")
		tunV4Remote = netip.MustParseAddr("10.0.0.2")
		tunV6Remote = netip.MustParseAddr("2001:db8::2")
	)
	checkNIC := func(t *testing.T, s *stack.Stack, id tcpip.NICID, wantUp, wantRunning bool) {
		t.Helper()
		info, ok := s.SingleNICInfo(id)
		if !ok {
			t.Fatalf("SingleNICInfo(%d) returned ok=false, want true", id)
		}
		if info.Flags.Up != wantUp || info.Flags.Running != wantRunning {
			t.Errorf("NIC %d (%q) flags = (Up:%t, Running:%t), want (Up:%t, Running:%t)", id, info.Name, info.Flags.Up, info.Flags.Running, wantUp, wantRunning)
		}
		if got := s.CheckNIC(id); got != wantRunning {
			t.Errorf("CheckNIC(%d) = %t, want %t", id, got, wantRunning)
		}
	}
	checkConnected := func(t *testing.T, eps []any) {
		t.Helper()
		for _, obj := range eps {
			ep, ok := obj.(tcpip.Endpoint)
			if !ok {
				continue
			}
			if addr, err := ep.GetRemoteAddress(); err != nil {
				t.Errorf("GetRemoteAddress() = %s, want the address of a connected endpoint", err)
			} else if addr.Addr != tunV4Remote && addr.Addr != tunV6Remote {
				t.Errorf("GetRemoteAddress() = %s, want %s or %s", addr.Addr, tunV4Remote, tunV6Remote)
			}
		}
	}
	// save saves a stack with loopback, a tun NIC with addresses and
	// connected endpoints, a host NIC, and an administratively down tun NIC.
	// If pause is true, it pauses external networking and then creates
	// another tun NIC, which does not run while external networking is
	// paused.
	save := func(t *testing.T, pause bool) []byte {
		t.Helper()
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
		})
		if err := s.CreateNICWithOptions(loNICID, loopback.New(), stack.NICOptions{Name: "lo"}); err != nil {
			t.Fatalf("CreateNICWithOptions(lo): %s", err)
		}
		if err := s.CreateNICWithOptions(tunNICID, newTunEndpoint(), stack.NICOptions{Name: "tun0", Kind: "tun"}); err != nil {
			t.Fatalf("CreateNICWithOptions(tun0): %s", err)
		}
		for _, addr := range []tcpip.ProtocolAddress{
			{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tunV4Addr},
			{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: tunV6Addr},
		} {
			if err := s.AddProtocolAddress(tunNICID, addr, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress(%s): %s", addr.AddressWithPrefix, err)
			}
		}
		s.SetRouteTable([]tcpip.Route{
			{Destination: tunV4Addr.Masked(), NIC: tunNICID},
			{Destination: tunV6Addr.Masked(), NIC: tunNICID},
		})
		if err := s.CreateNICWithOptions(ethNICID, channel.New(4, defaultMTU, ""), stack.NICOptions{Name: "eth0"}); err != nil {
			t.Fatalf("CreateNICWithOptions(eth0): %s", err)
		}
		if err := s.CreateNICWithOptions(downTunNICID, newTunEndpoint(), stack.NICOptions{Name: "tun2", Kind: "tun", Disabled: true}); err != nil {
			t.Fatalf("CreateNICWithOptions(tun2): %s", err)
		}
		v4EP, v4WQ := newConnectedUDPEndpoint(t, s, ipv4.ProtocolNumber, tunV4Remote)
		v6EP, v6WQ := newConnectedUDPEndpoint(t, s, ipv6.ProtocolNumber, tunV6Remote)
		if pause {
			s.DisableAllNonLoopbackNICs()
		}
		if err := s.CreateNICWithOptions(pausedTunNICID, newTunEndpoint(), stack.NICOptions{Name: "tun1", Kind: "tun"}); err != nil {
			t.Fatalf("CreateNICWithOptions(tun1): %s", err)
		}
		checkNIC(t, s, loNICID, true, true)
		checkNIC(t, s, downTunNICID, false, false)
		for _, id := range []tcpip.NICID{tunNICID, ethNICID, pausedTunNICID} {
			checkNIC(t, s, id, true, !pause)
		}
		return saveStack(t, s, v4EP, v4WQ, v6EP, v6WQ)
	}
	// restore does with the loaded stack what the kernel does on restore: it
	// resets the configuration, creates the NICs of the restore
	// configuration, pauses external networking if the restore
	// configuration says so, and restores the stack.
	restore := func(t *testing.T, s *stack.Stack, pause bool) {
		t.Helper()
		s.ResetConfig()
		if err := s.CreateNICWithOptions(loNICID, loopback.New(), stack.NICOptions{Name: "lo"}); err != nil {
			t.Fatalf("CreateNICWithOptions(lo): %s", err)
		}
		if err := s.CreateNICWithOptions(ethNICID, channel.New(4, defaultMTU, ""), stack.NICOptions{Name: "eth0"}); err != nil {
			t.Fatalf("CreateNICWithOptions(eth0): %s", err)
		}
		if pause {
			s.DisableAllNonLoopbackNICs()
		}
		s.Restore()
	}

	for _, savePaused := range []bool{false, true} {
		saved := save(t, savePaused)
		for _, restorePaused := range []bool{false, true} {
			t.Run(fmt.Sprintf("SavePaused=%t/RestorePaused=%t", savePaused, restorePaused), func(t *testing.T) {
				s, eps := loadStack(t, saved)
				restore(t, s, restorePaused)
				checkNIC(t, s, loNICID, true, true)
				checkNIC(t, s, downTunNICID, false, false)
				for _, id := range []tcpip.NICID{tunNICID, ethNICID, pausedTunNICID} {
					checkNIC(t, s, id, true, !restorePaused)
				}
				checkConnected(t, eps)

				if restorePaused {
					// An administratively down NIC stays down when
					// external networking resumes.
					s.EnableAllNonLoopbackNICs()
					checkNIC(t, s, downTunNICID, false, false)
					for _, id := range []tcpip.NICID{tunNICID, ethNICID, pausedTunNICID} {
						checkNIC(t, s, id, true, true)
					}
					checkConnected(t, eps)
					return
				}
				// The pause of the saved stack is gone, so a NIC that is
				// brought up runs.
				if err := s.DisableNIC(tunNICID); err != nil {
					t.Fatalf("DisableNIC(%d): %s", tunNICID, err)
				}
				if err := s.EnableNIC(tunNICID); err != nil {
					t.Fatalf("EnableNIC(%d): %s", tunNICID, err)
				}
				checkNIC(t, s, tunNICID, true, true)
			})
		}
	}
}

// TestCreateNICWhileExternalNetworkingPaused checks that a loopback NIC
// created while external networking is paused runs, and that a non-loopback
// NIC does not run until external networking resumes.
func TestCreateNICWhileExternalNetworkingPaused(t *testing.T) {
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}})
	defer s.Destroy()
	s.DisableAllNonLoopbackNICs()
	if err := s.CreateNICWithOptions(1, loopback.New(), stack.NICOptions{Name: "lo"}); err != nil {
		t.Fatalf("CreateNICWithOptions(lo): %s", err)
	}
	if err := s.CreateNICWithOptions(2, channel.New(1, defaultMTU, ""), stack.NICOptions{Name: "eth0"}); err != nil {
		t.Fatalf("CreateNICWithOptions(eth0): %s", err)
	}
	if !s.CheckNIC(1) {
		t.Error("CheckNIC(1) = false for the loopback NIC, want true")
	}
	if s.CheckNIC(2) {
		t.Error("CheckNIC(2) = true for a non-loopback NIC while external networking is paused, want false")
	}
	s.EnableAllNonLoopbackNICs()
	if !s.CheckNIC(2) {
		t.Error("CheckNIC(2) = false after EnableAllNonLoopbackNICs, want true")
	}
}

// TestSaveRestoreAddressRefsOnPreservedNIC checks that an address on a tun NIC
// can be removed after restore when a connected endpoint used the address at
// save time, also when the address was removed before save.
func TestSaveRestoreAddressRefsOnPreservedNIC(t *testing.T) {
	for _, tc := range []struct {
		name     string
		proto    tcpip.NetworkProtocolNumber
		factory  stack.NetworkProtocolFactory
		addr     netip.Prefix
		remote   netip.Addr
		newPfLen int
	}{
		{
			name:     "IPv4",
			proto:    ipv4.ProtocolNumber,
			factory:  ipv4.NewProtocol,
			addr:     netip.MustParsePrefix("10.0.0.1/24"),
			remote:   netip.MustParseAddr("10.0.0.2"),
			newPfLen: 16,
		},
		{
			name:     "IPv6",
			proto:    ipv6.ProtocolNumber,
			factory:  ipv6.NewProtocol,
			addr:     netip.MustParsePrefix("2001:db8::1/64"),
			remote:   netip.MustParseAddr("2001:db8::2"),
			newPfLen: 48,
		},
	} {
		for _, removeBeforeSave := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/RemoveBeforeSave=%t", tc.name, removeBeforeSave), func(t *testing.T) {
				const nicID = 1
				s := stack.New(stack.Options{
					NetworkProtocols:   []stack.NetworkProtocolFactory{tc.factory},
					TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
				})
				if err := s.CreateNICWithOptions(nicID, newTunEndpoint(), stack.NICOptions{Name: "tun0", Kind: "tun"}); err != nil {
					t.Fatalf("CreateNICWithOptions: %s", err)
				}
				if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{Protocol: tc.proto, AddressWithPrefix: tc.addr}, stack.AddressProperties{}); err != nil {
					t.Fatalf("AddProtocolAddress: %s", err)
				}
				s.SetRouteTable([]tcpip.Route{{Destination: tc.addr.Masked(), NIC: nicID}})
				ep, wq := newConnectedUDPEndpoint(t, s, tc.proto, tc.remote)
				if removeBeforeSave {
					// The connected endpoint keeps the removed address
					// alive until it closes.
					if err := s.RemoveAddress(nicID, tc.addr.Addr()); err != nil {
						t.Fatalf("RemoveAddress before save: %s", err)
					}
				}

				restored, eps := loadStack(t, saveStack(t, s, ep, wq))
				restored.ResetConfig()
				restored.Restore()
				eps[0].(tcpip.Endpoint).Close()

				if !removeBeforeSave {
					if err := restored.RemoveAddress(nicID, tc.addr.Addr()); err != nil {
						t.Fatalf("RemoveAddress: %s", err)
					}
				}
				// If the address were still referenced, adding it again
				// would reuse the old address with its old prefix.
				newAddr := netip.PrefixFrom(tc.addr.Addr(), tc.newPfLen)
				if err := restored.AddProtocolAddress(nicID, tcpip.ProtocolAddress{Protocol: tc.proto, AddressWithPrefix: newAddr}, stack.AddressProperties{}); err != nil {
					t.Fatalf("AddProtocolAddress after RemoveAddress: %s", err)
				}
				got, err := restored.GetMainNICAddress(nicID, tc.proto)
				if err != nil {
					t.Fatalf("GetMainNICAddress: %s", err)
				}
				if got != newAddr {
					t.Errorf("GetMainNICAddress() = %s, want %s", got, newAddr)
				}
			})
		}
	}
}

// TestSaveRestoreTCPAddressRefsOnPreservedNIC checks that a connected TCP
// endpoint on a tun NIC takes its address reference again on restore: the
// restored connection carries data, and after it closes, the address can be
// removed.
func TestSaveRestoreTCPAddressRefsOnPreservedNIC(t *testing.T) {
	const (
		nicID = 1
		port  = 8080
	)
	addr := netip.MustParsePrefix("10.0.0.1/24")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		HandleLocal:        true,
	})
	if err := s.CreateNICWithOptions(nicID, newTunEndpoint(), stack.NICOptions{Name: "tun0", Kind: "tun"}); err != nil {
		t.Fatalf("CreateNICWithOptions: %s", err)
	}
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: addr}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %s", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: addr.Masked(), NIC: nicID}})

	// Connect a client to a listener on the address of the tun NIC.
	// HandleLocal delivers the packets within the stack.
	var listenWQ, clientWQ waiter.Queue
	listener, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &listenWQ)
	if err != nil {
		t.Fatalf("NewEndpoint(listener): %s", err)
	}
	if err := listener.Bind(tcpip.FullAddress{Addr: addr.Addr(), Port: port}); err != nil {
		t.Fatalf("Bind: %s", err)
	}
	if err := listener.Listen(1); err != nil {
		t.Fatalf("Listen: %s", err)
	}
	acceptEntry, acceptCh := waiter.NewChannelEntry(waiter.ReadableEvents)
	listenWQ.EventRegister(&acceptEntry)
	client, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &clientWQ)
	if err != nil {
		t.Fatalf("NewEndpoint(client): %s", err)
	}
	if err := client.Connect(tcpip.FullAddress{Addr: addr.Addr(), Port: port}); err != nil {
		if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
			t.Fatalf("Connect: %s", err)
		}
	}
	<-acceptCh
	// The saved queue must not hold the test's waiter entry.
	listenWQ.EventUnregister(&acceptEntry)
	server, serverWQ, err := listener.Accept(nil)
	if err != nil {
		t.Fatalf("Accept: %s", err)
	}

	restored, eps := loadStack(t, saveStack(t, s, listener, &listenWQ, client, &clientWQ, server, serverWQ))
	// Tables are not saved.
	restored.SetIPTables(stack.DefaultTables(restored.Clock(), restored.InsecureRNG()))
	restored.ResetConfig()
	restored.Restore()
	restoredListener := eps[0].(tcpip.Endpoint)
	restoredClient := eps[2].(tcpip.Endpoint)
	restoredServer := eps[4].(tcpip.Endpoint)
	restoredServerWQ := eps[5].(*waiter.Queue)

	if got, want := tcp.EndpointState(restoredClient.State()), tcp.StateEstablished; got != want {
		t.Fatalf("restored client state = %s, want %s", got, want)
	}
	readEntry, readCh := waiter.NewChannelEntry(waiter.ReadableEvents)
	restoredServerWQ.EventRegister(&readEntry)
	defer restoredServerWQ.EventUnregister(&readEntry)
	var r bytes.Reader
	r.Reset([]byte("data"))
	if _, err := restoredClient.Write(&r, tcpip.WriteOptions{}); err != nil {
		t.Fatalf("Write after restore: %s", err)
	}
	<-readCh
	var got bytes.Buffer
	if _, err := restoredServer.Read(&got, tcpip.ReadOptions{}); err != nil {
		t.Fatalf("Read after restore: %s", err)
	}
	if got.String() != "data" {
		t.Fatalf("Read after restore = %q, want %q", got.String(), "data")
	}
	// Closing the connection releases the references that it took on
	// restore. A reference that restore dropped once too often panics when
	// the connection or the stack releases it.
	restoredClient.Abort()
	restoredServer.Abort()
	restoredListener.Close()

	if err := restored.RemoveAddress(nicID, addr.Addr()); err != nil {
		t.Fatalf("RemoveAddress: %s", err)
	}
	// If the address were still referenced, adding it again would reuse the
	// old address with its old prefix.
	newAddr := netip.PrefixFrom(addr.Addr(), 16)
	if err := restored.AddProtocolAddress(nicID, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: newAddr}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress after RemoveAddress: %s", err)
	}
	if got, err := restored.GetMainNICAddress(nicID, ipv4.ProtocolNumber); err != nil || got != newAddr {
		t.Errorf("GetMainNICAddress() = (%s, %v), want (%s, nil)", got, err, newAddr)
	}
}

// TestSaveRestoreMulticastMembership checks that a restored UDP endpoint keeps
// its multicast memberships, both on a tun NIC that the stack preserves and on
// a NIC that restore creates again, and that the NICs leave the group when the
// endpoint closes.
func TestSaveRestoreMulticastMembership(t *testing.T) {
	const (
		tunNICID = 1
		ethNICID = 2
	)
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	if err := s.CreateNICWithOptions(tunNICID, newTunEndpoint(), stack.NICOptions{Name: "tun0", Kind: "tun"}); err != nil {
		t.Fatalf("CreateNICWithOptions(tun0): %s", err)
	}
	if err := s.CreateNICWithOptions(ethNICID, channel.New(4, defaultMTU, ""), stack.NICOptions{Name: "eth0"}); err != nil {
		t.Fatalf("CreateNICWithOptions(eth0): %s", err)
	}
	mcastAddr := netip.MustParseAddr("224.0.0.251")
	var wq waiter.Queue
	ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint: %s", err)
	}
	for _, nicID := range []tcpip.NICID{tunNICID, ethNICID} {
		if err := ep.SetSockOpt(&tcpip.AddMembershipOption{NIC: nicID, MulticastAddr: mcastAddr}); err != nil {
			t.Fatalf("SetSockOpt(AddMembershipOption{NIC: %d}): %s", nicID, err)
		}
	}

	restored, eps := loadStack(t, saveStack(t, s, ep, &wq))
	restored.ResetConfig()
	if err := restored.CreateNICWithOptions(ethNICID, channel.New(4, defaultMTU, ""), stack.NICOptions{Name: "eth0"}); err != nil {
		t.Fatalf("CreateNICWithOptions(eth0) on restore: %s", err)
	}
	restored.Restore()

	for _, nicID := range []tcpip.NICID{tunNICID, ethNICID} {
		if inGroup, err := restored.IsInGroup(nicID, mcastAddr); err != nil || !inGroup {
			t.Errorf("IsInGroup(%d) after restore = (%t, %v), want (true, nil)", nicID, inGroup, err)
		}
	}
	eps[0].(tcpip.Endpoint).Close()
	for _, nicID := range []tcpip.NICID{tunNICID, ethNICID} {
		if inGroup, err := restored.IsInGroup(nicID, mcastAddr); err != nil || inGroup {
			t.Errorf("IsInGroup(%d) after Close = (%t, %v), want (false, nil)", nicID, inGroup, err)
		}
	}
}
