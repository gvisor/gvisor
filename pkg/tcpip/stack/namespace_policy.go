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
	"slices"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// NamespacePolicy contains settings that do not require an existing NIC.
// It survives reconstruction of a network namespace on restore.
//
// +stateify savable
type NamespacePolicy struct {
	rules                        fibRules
	routes                       []tcpip.Route
	allDevices, defaultDevice    ipv4DeviceConfig
	gc4, gc6                     [3]int32
	keepalive                    tcpip.TCPKeepaliveDefaultsOption
	portStart, portLow, portHigh uint16
}

// SaveNamespacePolicy captures namespace settings independent of NIC state.
func (s *Stack) SaveNamespacePolicy() *NamespacePolicy {
	p := &NamespacePolicy{}
	s.mu.RLock()
	p.allDevices, p.defaultDevice = s.ipv4AllDevices, s.ipv4DefaultDevice
	s.mu.RUnlock()
	s.routeMu.RLock()
	p.rules.rules4 = slices.Clone(s.fibRules.rules4)
	p.rules.rules6 = slices.Clone(s.fibRules.rules6)
	p.rules.custom4, p.rules.custom6 = s.fibRules.custom4, s.fibRules.custom6
	for r := s.routeTable.Front(); r != nil; r = r.Next() {
		if r.NIC == 0 || r.RouteType().IsReject() || r.RouteType() == tcpip.RouteTypeThrow {
			route := *r
			route.NIC = 0
			route.RouteEntry = tcpip.RouteEntry{}
			p.routes = append(p.routes, route)
		}
	}
	s.routeMu.RUnlock()
	for i := range p.gc4 {
		p.gc4[i], _ = s.NeighborGCThreshold(header.IPv4ProtocolNumber, i)
		p.gc6[i], _ = s.NeighborGCThreshold(header.IPv6ProtocolNumber, i)
	}
	if err := s.TransportProtocolOption(header.TCPProtocolNumber, &p.keepalive); err != nil {
		p.keepalive = tcpip.TCPKeepaliveDefaultsOption{}
	}
	p.portStart = s.PortManager.UnprivilegedPortStart()
	p.portLow, p.portHigh = s.PortRange()
	return p
}

// RestoreNamespacePolicy applies saved settings to a newly constructed stack.
func (s *Stack) RestoreNamespacePolicy(p *NamespacePolicy) tcpip.Error {
	s.mu.Lock()
	s.ipv4AllDevices, s.ipv4DefaultDevice = p.allDevices, p.defaultDevice
	s.reversePathConfigured.Store(p.allDevices[IPv4RPFilter] != 0 || p.defaultDevice[IPv4RPFilter] != 0)
	s.mu.Unlock()
	s.routeMu.Lock()
	s.fibRules.rules4 = slices.Clone(p.rules.rules4)
	s.fibRules.rules6 = slices.Clone(p.rules.rules6)
	s.fibRules.custom4, s.fibRules.custom6 = p.rules.custom4, p.rules.custom6
	for _, r := range p.routes {
		s.insertRouteLocked(&r, false)
	}
	s.routeMu.Unlock()
	for i := range p.gc4 {
		if err := s.SetNeighborGCThreshold(header.IPv4ProtocolNumber, i, p.gc4[i]); err != nil {
			return err
		}
		if err := s.SetNeighborGCThreshold(header.IPv6ProtocolNumber, i, p.gc6[i]); err != nil {
			return err
		}
	}
	if p.keepalive.Count != 0 {
		if err := s.SetTransportProtocolOption(header.TCPProtocolNumber, &p.keepalive); err != nil {
			return err
		}
	}
	// Lowering the bound first also handles a saved ephemeral range below
	// the newly-created stack's default privileged-port bound.
	if p.portStart < s.PortManager.UnprivilegedPortStart() {
		if err := s.PortManager.SetUnprivilegedPortStart(p.portStart); err != nil {
			return err
		}
	}
	if err := s.SetPortRange(p.portLow, p.portHigh); err != nil {
		return err
	}
	return s.PortManager.SetUnprivilegedPortStart(p.portStart)
}
