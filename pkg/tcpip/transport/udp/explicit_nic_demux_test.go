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

package udp_test

import (
	"bytes"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestExplicitDifferentNICRejectsInconsistentSource(t *testing.T) {
	for _, test := range []struct {
		name          string
		netProto      tcpip.NetworkProtocolNumber
		factory       stack.NetworkProtocolFactory
		firstLocal    tcpip.Address
		secondLocal   tcpip.Address
		remoteAddress tcpip.Address
	}{
		{
			name:          "IPv4",
			netProto:      ipv4.ProtocolNumber,
			factory:       ipv4.NewProtocol,
			firstLocal:    tcpip.AddrFrom4([4]byte{192, 0, 2, 1}),
			secondLocal:   tcpip.AddrFrom4([4]byte{198, 51, 100, 1}),
			remoteAddress: tcpip.AddrFrom4([4]byte{203, 0, 113, 2}),
		},
		{
			name:          "IPv6",
			netProto:      ipv6.ProtocolNumber,
			factory:       ipv6.NewProtocol,
			firstLocal:    tcpip.AddrFrom16([16]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}),
			secondLocal:   tcpip.AddrFrom16([16]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1}),
			remoteAddress: tcpip.AddrFrom16([16]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			const firstNIC, secondNIC = 1, 2
			s := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{test.factory},
				TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
			})
			defer s.Destroy()
			firstLink := channel.New(1, 1500, "")
			secondLink := channel.New(1, 1500, "")
			for _, nic := range []struct {
				id      tcpip.NICID
				address tcpip.Address
				link    *channel.Endpoint
			}{
				{id: firstNIC, address: test.firstLocal, link: firstLink},
				{id: secondNIC, address: test.secondLocal, link: secondLink},
			} {
				if err := s.CreateNIC(nic.id, nic.link); err != nil {
					t.Fatalf("CreateNIC(%d): %v", nic.id, err)
				}
				if err := s.AddProtocolAddress(nic.id, tcpip.ProtocolAddress{Protocol: test.netProto, AddressWithPrefix: nic.address.WithPrefix()}, stack.AddressProperties{}); err != nil {
					t.Fatalf("AddProtocolAddress(%d): %v", nic.id, err)
				}
			}
			remote := tcpip.FullAddress{Addr: test.remoteAddress, Port: 4242}
			s.SetRouteTable([]tcpip.Route{
				{Destination: remote.Addr.WithPrefix().Subnet(), NIC: firstNIC, MTU: 1500},
				{Destination: remote.Addr.WithPrefix().Subnet(), NIC: secondNIC, MTU: 1500},
			})
			ep, err := s.NewEndpoint(udp.ProtocolNumber, test.netProto, &waiter.Queue{})
			if err != nil {
				t.Fatalf("NewEndpoint: %v", err)
			}
			defer ep.Close()
			if err := ep.Connect(remote); err != nil {
				t.Fatalf("Connect: %v", err)
			}
			local, err := ep.GetLocalAddress()
			if err != nil {
				t.Fatalf("GetLocalAddress: %v", err)
			}
			if local.Addr != test.firstLocal {
				t.Fatalf("connected local address = %v, want %v", local.Addr, test.firstLocal)
			}
			to := remote
			to.NIC = secondNIC
			n, err := ep.Write(bytes.NewReader([]byte{'x'}), tcpip.WriteOptions{To: &to})
			if _, ok := err.(*tcpip.ErrNetworkUnreachable); !ok || n != 0 {
				t.Fatalf("Write through second NIC = (%d, %T %v), want (0, ErrNetworkUnreachable)", n, err, err)
			}
			if pkt := secondLink.Read(); pkt != nil {
				pkt.DecRef()
				t.Fatal("rejected explicit-NIC write emitted a packet")
			}
			id := stack.TransportEndpointID{LocalAddress: test.firstLocal, LocalPort: local.Port, RemoteAddress: remote.Addr, RemotePort: remote.Port}
			if got := s.FindTransportEndpoint(test.netProto, udp.ProtocolNumber, id, firstNIC); got == nil {
				t.Errorf("original reply demux lookup for %v and NIC %d = nil, want connected endpoint", test.firstLocal, firstNIC)
			}
		})
	}
}
