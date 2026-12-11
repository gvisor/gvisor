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

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// ProxyARPReply reports whether the NIC answers an ARP request from sender for
// target with its own link address, as arp_process() of Linux does for
// proxy_arp. The NIC must have the policy and forward packets. The routing
// rules and tables must send a packet for the target through another NIC, and
// the route must not be a reject route. Calico relies on this: a workload asks
// for the gateway 169.254.1.1, and the host answers because the default route
// leads out of another NIC.
func (s *Stack) ProxyARPReply(nicID tcpip.NICID, sender, target netip.Addr) bool {
	// arp_process() answers a probe from the address 0.0.0.0 (RFC 5227
	// duplicate address detection) only for a local address, and it drops a
	// request for a broadcast, unspecified, multicast or loopback address
	// before it asks the route table. So none of them gets a proxy reply.
	if !sender.IsValid() || sender.IsUnspecified() || target.IsUnspecified() || target == header.IPv4Broadcast || header.IsV4MulticastAddress(target) || header.IsV4LoopbackAddress(target) {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	nic, ok := s.nics[nicID]
	if !ok || !nic.Enabled() || !isNICForwarding(nic, header.IPv4ProtocolNumber) || !(s.ipv4AllDevices[IPv4ProxyARP] != 0 || nic.ipv4Device[IPv4ProxyARP] != 0) {
		return false
	}
	for _, n := range s.nics {
		if n.Enabled() && n.hasAddress(header.IPv4ProtocolNumber, target) {
			return false
		}
	}
	rt, err := s.lookupRouteRLocked(RouteFlow{InputNIC: nicID, Source: sender}, 0, netip.Addr{}, target, header.IPv4ProtocolNumber)
	return err == nil && rt.NIC != nicID && rt.RouteType() == tcpip.RouteTypeUnicast
}

// FallbackARPSource returns the primary IPv4 address of the first NIC, other
// than exclude and the loopback NIC, that has one. An ARP request leaves a NIC
// that has no IPv4 address with this address as its sender. Linux does the
// same in inet_select_addr(): the host side of a Calico veth has no address, and
// the host still resolves the address of the pod through it.
func (s *Stack) FallbackARPSource(exclude tcpip.NICID) (netip.Addr, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, n := range s.sourceNICOrderRLocked() {
		if n.id == exclude || !n.Enabled() || n.IsLoopback() {
			continue
		}
		if addr, err := n.PrimaryAddress(header.IPv4ProtocolNumber); err == nil && addr.Addr().IsValid() {
			return addr.Addr(), true
		}
	}
	return netip.Addr{}, false
}
