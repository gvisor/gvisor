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

// IPv4DeviceSetting identifies a setting under net.ipv4.conf.
//
// +stateify savable
type IPv4DeviceSetting uint8

const (
	IPv4RPFilter IPv4DeviceSetting = iota
	IPv4SourceValidMark
	IPv4ProxyARP
	ipv4DeviceSettingCount
)

// +stateify savable
type ipv4DeviceConfig struct {
	values  [ipv4DeviceSettingCount]int32
	written [ipv4DeviceSettingCount]bool
}

// IPv4DeviceRegistration identifies one registration of an IPv4 sysctl
// directory. Renaming a device unregisters the directory, even if the same
// name and index subsequently reappear.
//
// +stateify savable
type IPv4DeviceRegistration struct {
	id   tcpip.NICID
	name string
}

// OpenIPv4Device binds a sysctl file to the currently registered device.
func (s *Stack) OpenIPv4Device(name string) (*IPv4DeviceRegistration, tcpip.Error) {
	if name == "all" || name == "default" {
		return &IPv4DeviceRegistration{name: name}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range s.nics {
		if n.Name() != name {
			continue
		}
		if n.ipv4Registration == nil {
			n.ipv4Registration = &IPv4DeviceRegistration{id: n.id}
		}
		return n.ipv4Registration, nil
	}
	return nil, &tcpip.ErrUnknownDevice{}
}

// IPv4DeviceSetting returns a setting for all devices, the default,
// or the named device.
func (s *Stack) IPv4DeviceSetting(name string, setting IPv4DeviceSetting) (int32, tcpip.Error) {
	return (&IPv4DeviceRegistration{name: name}).Read(s, setting)
}

// Valid reports whether the sysctl directory is still registered.
func (r *IPv4DeviceRegistration) Valid(s *Stack) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, err := r.configRLocked(s)
	return err == nil
}

// Read returns the setting while its registration is live.
func (r *IPv4DeviceRegistration) Read(s *Stack, setting IPv4DeviceSetting) (int32, tcpip.Error) {
	if setting >= ipv4DeviceSettingCount {
		return 0, &tcpip.ErrInvalidOptionValue{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	config, err := r.configRLocked(s)
	if err != nil {
		return 0, err
	}
	return config.values[setting], nil
}

// SetIPv4DeviceSetting sets a device value. Changes to the default also
// update devices on which the setting has not been written.
func (s *Stack) SetIPv4DeviceSetting(name string, setting IPv4DeviceSetting, value int32) tcpip.Error {
	return (&IPv4DeviceRegistration{name: name}).Write(s, setting, value)
}

// Write updates the setting only if the original registration is live.
func (r *IPv4DeviceRegistration) Write(s *Stack, setting IPv4DeviceSetting, value int32) tcpip.Error {
	if setting >= ipv4DeviceSettingCount || value < 0 || (setting == IPv4RPFilter && value > 2) {
		return &tcpip.ErrInvalidOptionValue{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	config, err := r.configRLocked(s)
	if err != nil {
		return err
	}
	config.values[setting] = value
	config.written[setting] = true
	if config == &s.ipv4DefaultDevice {
		for _, n := range s.nics {
			if !n.ipv4Device.written[setting] {
				n.ipv4Device.values[setting] = value
			}
		}
	}
	return nil
}

// +checklocksread:s.mu
func (r *IPv4DeviceRegistration) configRLocked(s *Stack) (*ipv4DeviceConfig, tcpip.Error) {
	if r.id != 0 {
		n := s.nics[r.id]
		if n == nil || n.ipv4Registration != r {
			return nil, &tcpip.ErrNoSuchFile{}
		}
		return &n.ipv4Device, nil
	}
	switch r.name {
	case "all":
		return &s.ipv4AllDevices, nil
	case "default":
		return &s.ipv4DefaultDevice, nil
	}
	for _, n := range s.nics {
		if n.Name() == r.name {
			return &n.ipv4Device, nil
		}
	}
	return nil, &tcpip.ErrUnknownDevice{}
}

// SourceAddressValid rejects local IPv4 sources and applies reverse-path
// filtering after prerouting.
func (s *Stack) SourceAddressValid(nicID tcpip.NICID, src, dst netip.Addr, flow RouteFlow, transport tcpip.TransportProtocolNumber) bool {
	s.mu.RLock()
	nic := s.nics[nicID]
	mode := s.ipv4AllDevices.values[IPv4RPFilter]
	if nic != nil {
		mode = max(mode, nic.ipv4Device.values[IPv4RPFilter])
	}
	if mode == 0 {
		defer s.mu.RUnlock()
		for _, n := range s.nics {
			// With HandleLocal off, traffic to the sender itself can loop
			// back through its own link.
			if nic != nil && n == nic && !s.handleLocal && src == dst {
				continue
			}
			ep, ok := n.getNetworkEndpoint(header.IPv4ProtocolNumber).(AddressableEndpoint)
			if !ok {
				continue
			}
			// A loopback subnet match is not an assigned source address.
			addr := ep.AcquireAssignedAddress(src, false, NeverPrimaryEndpoint, true)
			if addr != nil && addr.AddressWithPrefix().Addr() == src && addr.GetKind() == Permanent {
				return false
			}
		}
		return true
	}
	if nic == nil {
		s.mu.RUnlock()
		return false
	}
	useMark := s.ipv4AllDevices.values[IPv4SourceValidMark] != 0 || nic.ipv4Device.values[IPv4SourceValidMark] != 0
	s.mu.RUnlock()
	if !src.IsValid() {
		return false
	}
	if src.IsUnspecified() {
		return dst == header.IPv4Broadcast || (header.IsV4MulticastAddress(dst) &&
			(header.IsV4LinkLocalMulticastAddress(dst) || transport == header.IGMPProtocolNumber))
	}
	if !useMark {
		flow.Mark = 0
	}
	rpMode := ReversePathStrict
	if mode == 2 {
		if addr, err := nic.PrimaryAddress(header.IPv4ProtocolNumber); err == nil && addr.Addr().IsValid() {
			rpMode = ReversePathLoose
		}
	}
	return s.ReversePathValid(nicID, src, dst, flow, header.IPv4ProtocolNumber, rpMode, false /* acceptLocal */)
}
