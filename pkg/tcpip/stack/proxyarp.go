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

func (n *nic) arpTargetType(target netip.Addr) tcpip.RouteType {
	ep, ok := n.getNetworkEndpoint(header.IPv4ProtocolNumber).(AddressableEndpoint)
	if !ok {
		return 0
	}
	addr := ep.AcquireAssignedAddress(target, false, NeverPrimaryEndpoint, true)
	if addr == nil || addr.GetKind() != Permanent {
		return 0
	}
	if header.IsIPv4SubnetBroadcast(addr.Subnet(), target) {
		return tcpip.RouteTypeBroadcast
	}
	return tcpip.RouteTypeLocal
}

// ShouldReplyToARP reports whether the receiving NIC should answer for target.
// Local IPv4 addresses belong to the host. Only replies on behalf of a remote
// host require forwarding and proxy_arp.
func (s *Stack) ShouldReplyToARP(nicID tcpip.NICID, sender, target netip.Addr) bool {
	if !sender.Is4() || !target.Is4() || target.IsUnspecified() || target == header.IPv4Broadcast || target.IsMulticast() || target.IsLoopback() {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	nic := s.nics[nicID]
	if nic == nil || !nic.Enabled() {
		return false
	}
	if nic.Spoofing() {
		return true
	}
	typ := nic.arpTargetType(target)
	if typ == tcpip.RouteTypeLocal {
		return true
	}
	broadcast := typ == tcpip.RouteTypeBroadcast
	for _, n := range s.nics {
		if n == nic || !n.Enabled() {
			continue
		}
		switch n.arpTargetType(target) {
		case tcpip.RouteTypeLocal:
			return true
		case tcpip.RouteTypeBroadcast:
			broadcast = true
		}
	}
	if broadcast || sender.IsUnspecified() || !isNICForwarding(nic, header.IPv4ProtocolNumber) {
		return false
	}
	if s.ipv4AllDevices[IPv4ProxyARP] == 0 && nic.ipv4Device[IPv4ProxyARP] == 0 {
		return false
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
