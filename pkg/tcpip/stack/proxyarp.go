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

// ProxyARPEntry is a published IPv4 neighbor. NIC zero publishes on every
// interface in the namespace.
type ProxyARPEntry struct {
	NIC      tcpip.NICID
	Address  netip.Addr
	Flags    uint8
	Protocol uint8
}

// +stateify savable
type proxyARPAttrs struct {
	flags    uint8
	protocol uint8
}

type proxyARPTable = map[netip.Addr]proxyARPAttrs

// +checklocksread:s.mu
func (s *Stack) proxyARPTableRLocked(id tcpip.NICID) (*proxyARPTable, tcpip.Error) {
	if id == 0 {
		return &s.proxyARP, nil
	}
	n := s.nics[id]
	if n == nil {
		return nil, &tcpip.ErrUnknownNICID{}
	}
	return &n.proxyARP, nil
}

// AddProxyARPEntry publishes a neighbor or updates its attributes.
func (s *Stack) AddProxyARPEntry(entry ProxyARPEntry) tcpip.Error {
	if !entry.Address.Is4() {
		return &tcpip.ErrAddressFamilyNotSupported{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	table, err := s.proxyARPTableRLocked(entry.NIC)
	if err != nil {
		return err
	}
	if _, ok := s.proxyARP[entry.Address]; ok {
		table = &s.proxyARP
	}
	if *table == nil {
		*table = make(proxyARPTable)
	}
	if entry.Protocol == 0 {
		entry.Protocol = (*table)[entry.Address].protocol
	}
	(*table)[entry.Address] = proxyARPAttrs{flags: entry.Flags, protocol: entry.Protocol}
	return nil
}

// RemoveProxyARPEntry removes only the publication for the specified NIC.
func (s *Stack) RemoveProxyARPEntry(id tcpip.NICID, addr netip.Addr) tcpip.Error {
	s.mu.Lock()
	defer s.mu.Unlock()
	table, err := s.proxyARPTableRLocked(id)
	if err != nil {
		return err
	}
	if _, ok := (*table)[addr]; !ok {
		return &tcpip.ErrNoSuchFile{}
	}
	delete(*table, addr)
	return nil
}

// ProxyARPEntry looks up a publication, including unbound neighbors.
func (s *Stack) ProxyARPEntry(id tcpip.NICID, addr netip.Addr) (ProxyARPEntry, tcpip.Error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	table, err := s.proxyARPTableRLocked(id)
	if err != nil {
		return ProxyARPEntry{}, err
	}
	attrs, found := (*table)[addr]
	if !found {
		id = 0
		attrs, found = s.proxyARP[addr]
	}
	if !found {
		return ProxyARPEntry{}, &tcpip.ErrNoSuchFile{}
	}
	return ProxyARPEntry{NIC: id, Address: addr, Flags: attrs.flags, Protocol: attrs.protocol}, nil
}

// ProxyARPEntries lists published neighbors matching the specified NIC and
// controlling interface. Zero leaves a filter unset; master -1 selects
// entries with no controlling interface.
func (s *Stack) ProxyARPEntries(id, master tcpip.NICID) []ProxyARPEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var entries []ProxyARPEntry
	appendTable := func(nicID tcpip.NICID, primary *nic, table proxyARPTable) {
		if master != 0 {
			controller := tcpip.NICID(-1)
			if primary != nil {
				controller = primary.id
			}
			if controller != master {
				return
			}
		}
		for addr, attrs := range table {
			entries = append(entries, ProxyARPEntry{NIC: nicID, Address: addr, Flags: attrs.flags, Protocol: attrs.protocol})
		}
	}
	if id != 0 {
		if n := s.nics[id]; n != nil {
			appendTable(id, n.Primary, n.proxyARP)
		}
		return entries
	}
	appendTable(0, nil, s.proxyARP)
	for nicID, n := range s.nics {
		appendTable(nicID, n.Primary, n.proxyARP)
	}
	return entries
}

type arpReplyKind uint8

const (
	arpNoReply arpReplyKind = iota
	arpLocalReply
	arpProxyReply
)

// ShouldReplyToARP reports whether the NIC should answer a local or proxy ARP request.
func (s *Stack) ShouldReplyToARP(nicID tcpip.NICID, sender, target netip.Addr, mark uint32) bool {
	return s.arpReply(nicID, sender, target, mark) != arpNoReply
}

// ProxyARPReply reports whether the NIC answers an ARP request from sender for
// target with its own link address, as arp_process() of Linux does for
// proxy_arp. Forwarding and either automatic proxy ARP or an explicit
// publication for the target are required. The routing
// rules and tables must send a packet for the target through another NIC, and
// the route must not be a reject route. Calico relies on this: a workload asks
// for the gateway 169.254.1.1, and the host answers because the default route
// leads out of another NIC.
func (s *Stack) ProxyARPReply(nicID tcpip.NICID, sender, target netip.Addr) bool {
	return s.arpReply(nicID, sender, target, 0) == arpProxyReply
}

func (s *Stack) arpReply(nicID tcpip.NICID, sender, target netip.Addr, mark uint32) arpReplyKind {
	reply := s.arpReplyForTarget(nicID, sender, target)
	if reply != arpNoReply && !sender.IsUnspecified() && !s.SourceAddressValid(nicID, sender, target, RouteFlow{Mark: mark}, 0) {
		return arpNoReply
	}
	return reply
}

func (s *Stack) arpReplyForTarget(nicID tcpip.NICID, sender, target netip.Addr) arpReplyKind {
	s.mu.RLock()
	defer s.mu.RUnlock()
	nic, ok := s.nics[nicID]
	if !ok || !nic.Enabled() || !sender.IsValid() {
		return arpNoReply
	}
	if nic.CheckLocalAddress(header.IPv4ProtocolNumber, target) {
		return arpLocalReply
	}
	// arp_process() answers a probe from the address 0.0.0.0 (RFC 5227
	// duplicate address detection) only for a local address, and it drops a
	// request for a broadcast, unspecified, multicast or loopback address
	// before it asks the route table. So none of them gets a proxy reply.
	if target.IsUnspecified() || target == header.IPv4Broadcast || header.IsV4MulticastAddress(target) || header.IsV4LoopbackAddress(target) {
		return arpNoReply
	}
	var broadcast bool
	for _, n := range s.nics {
		if !n.ownsAddress(header.IPv4ProtocolNumber, target) {
			continue
		}
		if !isSubnetBroadcastOnNIC(n, header.IPv4ProtocolNumber, target) {
			return arpLocalReply
		}
		broadcast = true
	}
	if broadcast || sender.IsUnspecified() || !isNICForwarding(nic, header.IPv4ProtocolNumber) {
		return arpNoReply
	}
	if s.ipv4AllDevices.values[IPv4ProxyARP] == 0 && nic.ipv4Device.values[IPv4ProxyARP] == 0 {
		_, published := nic.proxyARP[target]
		_, unbound := s.proxyARP[target]
		if !published && !unbound {
			return arpNoReply
		}
	}
	rt, err := s.lookupRouteRLocked(RouteFlow{InputNIC: nicID, Source: sender}, 0, netip.Addr{}, target, header.IPv4ProtocolNumber)
	if err == nil && rt.NIC != nicID && rt.RouteType() == tcpip.RouteTypeUnicast {
		return arpProxyReply
	}
	return arpNoReply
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
