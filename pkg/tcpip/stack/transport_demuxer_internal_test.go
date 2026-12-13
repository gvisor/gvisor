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

package stack

import (
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/ports"
)

func TestUDPRegistrationDoesNotAllocateListenerIndex(t *testing.T) {
	s := New(Options{})
	defer s.Destroy()
	eps := &transportEndpoints{endpoints: make(map[TransportEndpointID]*endpointsByNIC)}
	s.demux.protocol[protocolIDs{header.IPv4ProtocolNumber, header.UDPProtocolNumber}] = eps
	networks := []tcpip.NetworkProtocolNumber{header.IPv4ProtocolNumber}
	id := TransportEndpointID{Local: netip.AddrPortFrom(netip.Addr{}, 8080)}
	if err := s.RegisterTransportEndpoint(networks, header.UDPProtocolNumber, id, nil, ports.Flags{}, 0); err != nil {
		t.Fatal(err)
	}
	defer s.UnregisterTransportEndpoint(networks, header.UDPProtocolNumber, id, nil, ports.Flags{}, 0)
	eps.mu.Lock()
	if eps.boundByPort != nil {
		t.Error("UDP registration allocated a TCP listener index")
	}
	eps.boundByPort = nil
	eps.mu.Unlock()
	s.Restore()
	eps.mu.RLock()
	defer eps.mu.RUnlock()
	if eps.boundByPort != nil {
		t.Error("restore allocated a TCP listener index for UDP")
	}
}
