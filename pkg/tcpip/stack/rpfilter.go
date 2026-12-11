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
type ipv4DeviceConfig [ipv4DeviceSettingCount]int32

// IPv4DeviceSetting returns a setting for all devices, new devices (default),
// or the named device.
func (s *Stack) IPv4DeviceSetting(name string, setting IPv4DeviceSetting) (int32, tcpip.Error) {
	if setting >= ipv4DeviceSettingCount {
		return 0, &tcpip.ErrInvalidOptionValue{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	config := s.ipv4DeviceConfigRLocked(name)
	if config == nil {
		return 0, &tcpip.ErrUnknownDevice{}
	}
	return config[setting], nil
}

// SetIPv4DeviceSetting sets a device value. The default is copied into new
// devices; changing it does not affect existing devices.
func (s *Stack) SetIPv4DeviceSetting(name string, setting IPv4DeviceSetting, value int32) tcpip.Error {
	if setting >= ipv4DeviceSettingCount || value < 0 || (setting == IPv4RPFilter && value > 2) {
		return &tcpip.ErrInvalidOptionValue{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	config := s.ipv4DeviceConfigRLocked(name)
	if config == nil {
		return &tcpip.ErrUnknownDevice{}
	}
	config[setting] = value
	if setting == IPv4RPFilter && value != 0 {
		s.reversePathConfigured.Store(true)
	}
	return nil
}

// +checklocksread:s.mu
func (s *Stack) ipv4DeviceConfigRLocked(name string) *ipv4DeviceConfig {
	switch name {
	case "all":
		return &s.ipv4AllDevices
	case "default":
		return &s.ipv4DefaultDevice
	}
	for _, n := range s.nics {
		if n.Name() == name {
			return &n.ipv4Device
		}
	}
	return nil
}

// SourceAddressValid applies IPv4 reverse-path filtering after prerouting.
func (s *Stack) SourceAddressValid(nicID tcpip.NICID, src, dst netip.Addr, flow RouteFlow, transport tcpip.TransportProtocolNumber) bool {
	if !s.reversePathConfigured.Load() {
		return true
	}
	s.mu.RLock()
	nic := s.nics[nicID]
	if nic == nil {
		s.mu.RUnlock()
		return false
	}
	mode := max(s.ipv4AllDevices[IPv4RPFilter], nic.ipv4Device[IPv4RPFilter])
	useMark := s.ipv4AllDevices[IPv4SourceValidMark] != 0 || nic.ipv4Device[IPv4SourceValidMark] != 0
	s.mu.RUnlock()
	if mode == 0 {
		return true
	}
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
		rpMode = ReversePathLoose
	}
	return s.ReversePathValid(nicID, src, dst, flow, header.IPv4ProtocolNumber, rpMode, false /* acceptLocal */)
}
