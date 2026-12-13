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
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const mtuTestNIC = tcpip.NICID(1)

var (
	mtuTestIPv6 = tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}), 128),
	}
	mtuTestIPv4 = tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 32),
	}
)

// newMTUTestStack returns a stack with one MTU-bounded NIC that generates an IPv6 link-local address.
func newMTUTestStack(t *testing.T, mtu uint32, minMTU uint32) *stack.Stack {
	t.Helper()
	return newMTUTestStackWithBounds(t, mtu, minMTU, 65535)
}

// newMTUTestStackWithBounds returns a stack with one NIC with the given MTU
// bounds. See newMTUTestStack.
func newMTUTestStackWithBounds(t *testing.T, mtu, minMTU, maxMTU uint32) *stack.Stack {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocolWithOptions(ipv6.Options{AutoGenLinkLocal: true})},
	})
	t.Cleanup(func() { s.Close() })
	ep := channel.New(8, mtu, "\x02\x01\x02\x03\x04\x05")
	if err := s.CreateNICWithOptions(mtuTestNIC, ep, stack.NICOptions{Name: "eth0", MinMTU: minMTU, MaxMTU: maxMTU}); err != nil {
		t.Fatalf("CreateNICWithOptions: %v", err)
	}
	return s
}

// ipv6Addresses returns the permanent IPv6 unicast addresses of the test NIC.
func ipv6Addresses(s *stack.Stack) []netip.Addr {
	var got []netip.Addr
	for _, a := range s.AllAddresses()[mtuTestNIC] {
		if a.Protocol == ipv6.ProtocolNumber && header.IsV6UnicastAddress(a.AddressWithPrefix.Addr()) {
			got = append(got, a.AddressWithPrefix.Addr())
		}
	}
	return got
}

func hasLinkLocal(addrs []netip.Addr) bool {
	for _, a := range addrs {
		if header.IsV6LinkLocalUnicastAddress(a) {
			return true
		}
	}
	return false
}

func TestSetNICMTUBelow1280StopsIPv6UntilTheMTUReturns(t *testing.T) {
	t.Run("bounded", func(t *testing.T) {
		testIPv6MTUChange(t, newMTUTestStack(t, 1500, header.IPv4MinimumMTU))
	})
	t.Run("unbounded", func(t *testing.T) {
		testIPv6MTUChange(t, newMTUTestStackWithBounds(t, 1500, 0, 0))
	})
}

func testIPv6MTUChange(t *testing.T, s *stack.Stack) {
	t.Helper()
	if err := s.AddProtocolAddress(mtuTestNIC, mtuTestIPv6, stack.AddressProperties{}); err != nil {
		t.Fatalf("add the IPv6 address: %v", err)
	}
	if err := s.AddProtocolAddress(mtuTestNIC, mtuTestIPv4, stack.AddressProperties{}); err != nil {
		t.Fatalf("add the IPv4 address: %v", err)
	}
	if err := s.EnableNIC(mtuTestNIC); err != nil {
		t.Fatalf("EnableNIC: %v", err)
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: mtuTestNIC})
	if got := ipv6Addresses(s); len(got) != 2 || !hasLinkLocal(got) {
		t.Fatalf("IPv6 addresses before the change = %v, want the global and the link-local address", got)
	}

	removed, err := s.SetNICMTU(mtuTestNIC, header.IPv6MinimumMTU-1)
	if err != nil {
		t.Fatalf("SetNICMTU(1279): %v", err)
	}
	if len(removed.RemovedAddresses) != 2 {
		t.Errorf("RemovedAddresses at MTU 1279 = %v, want the removed global and link-local addresses", removed.RemovedAddresses)
	}
	if len(removed.RemovedRoutes) == 0 {
		t.Error("RemovedRoutes at MTU 1279 is empty, want the removed subnet route")
	}
	if got := ipv6Addresses(s); len(got) != 0 {
		t.Errorf("IPv6 addresses at MTU 1279 = %v, want none", got)
	}
	for _, r := range s.GetRouteTable() {
		if r.NIC == mtuTestNIC && r.Destination.Addr().Is6() {
			t.Errorf("IPv6 route %v stays at MTU 1279", r)
		}
	}
	if err := s.AddProtocolAddress(mtuTestNIC, mtuTestIPv6, stack.AddressProperties{}); err == nil {
		t.Error("AddProtocolAddress accepted an IPv6 address at MTU 1279")
	}
	var v4 bool
	for _, a := range s.AllAddresses()[mtuTestNIC] {
		v4 = v4 || a.Protocol == ipv4.ProtocolNumber && a.AddressWithPrefix == mtuTestIPv4.AddressWithPrefix
	}
	if !v4 {
		t.Error("the IPv4 address left with the IPv6 addresses")
	}

	if err := s.DisableNIC(mtuTestNIC); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableNIC(mtuTestNIC); err != nil {
		t.Fatal(err)
	}
	if got := ipv6Addresses(s); len(got) != 0 {
		t.Errorf("IPv6 addresses after a NIC down and up at MTU 1279 = %v, want none", got)
	}

	if _, err := s.SetNICMTU(mtuTestNIC, header.IPv6MinimumMTU); err != nil {
		t.Fatalf("SetNICMTU(1280): %v", err)
	}
	if got := ipv6Addresses(s); len(got) != 1 || !hasLinkLocal(got) {
		t.Errorf("IPv6 addresses at MTU 1280 = %v, want only the generated link-local address", got)
	}
	if err := s.AddProtocolAddress(mtuTestNIC, mtuTestIPv6, stack.AddressProperties{}); err != nil {
		t.Errorf("AddProtocolAddress at MTU 1280: %v", err)
	}
}

func TestIPv6PrivacyAddressStaysExpiredAfterMTURestored(t *testing.T) {
	s := newMTUTestStack(t, 1500, header.IPv4MinimumMTU)
	ep, err := s.GetNetworkEndpoint(mtuTestNIC, ipv6.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	// Keep a reference across both MTU changes, as an existing route would.
	addr := mtuTestIPv6.AddressWithPrefix
	held, err := ep.(stack.AddressableEndpoint).AddAndAcquirePermanentAddress(addr, stack.AddressProperties{Temporary: true})
	if err != nil {
		t.Fatal(err)
	}
	defer held.DecRef()
	if got := s.CheckLocalAddress(mtuTestNIC, ipv6.ProtocolNumber, addr.Addr()); got != mtuTestNIC {
		t.Fatalf("CheckLocalAddress(%s) before MTU change = %d, want %d", addr, got, mtuTestNIC)
	}

	if _, err := s.SetNICMTU(mtuTestNIC, header.IPv6MinimumMTU-1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetNICMTU(mtuTestNIC, header.IPv6MinimumMTU); err != nil {
		t.Fatal(err)
	}
	if held.IsAssigned(false) {
		t.Errorf("held address %s became usable again after MTU restoration", addr)
	}
	if got := s.CheckLocalAddress(mtuTestNIC, ipv6.ProtocolNumber, addr.Addr()); got != 0 {
		t.Errorf("CheckLocalAddress(%s) after MTU restoration = %d, want 0", addr, got)
	}
}

func TestNICCreatedBelow1280HasNoIPv6(t *testing.T) {
	s := newMTUTestStack(t, 1000, header.IPv4MinimumMTU)
	if err := s.EnableNIC(mtuTestNIC); err != nil {
		t.Fatalf("EnableNIC: %v", err)
	}
	if got := ipv6Addresses(s); len(got) != 0 {
		t.Errorf("IPv6 addresses of a NIC with MTU 1000 = %v, want none", got)
	}
	if _, err := s.SetNICMTU(mtuTestNIC, 1500); err != nil {
		t.Fatal(err)
	}
	if got := ipv6Addresses(s); !hasLinkLocal(got) {
		t.Errorf("IPv6 addresses after the MTU rises to 1500 = %v, want a link-local address", got)
	}
}

func TestNICWithMaxMTUOnlyStopsIPv6BelowMinimum(t *testing.T) {
	s := newMTUTestStackWithBounds(t, 1500, 0, 1500)
	if err := s.EnableNIC(mtuTestNIC); err != nil {
		t.Fatalf("EnableNIC: %v", err)
	}
	if got := ipv6Addresses(s); !hasLinkLocal(got) {
		t.Fatalf("IPv6 addresses before the change = %v, want a link-local address", got)
	}
	if _, err := s.SetNICMTU(mtuTestNIC, header.IPv6MinimumMTU-1); err != nil {
		t.Fatalf("SetNICMTU(1279): %v", err)
	}
	if got := ipv6Addresses(s); len(got) != 0 {
		t.Errorf("IPv6 addresses at MTU 1279 = %v, want none", got)
	}
	if _, err := s.SetNICMTU(mtuTestNIC, header.IPv6MinimumMTU); err != nil {
		t.Fatalf("SetNICMTU(1280): %v", err)
	}
	if got := ipv6Addresses(s); !hasLinkLocal(got) {
		t.Errorf("IPv6 addresses at MTU 1280 = %v, want a link-local address", got)
	}
	if _, err := s.SetNICMTU(mtuTestNIC, 1501); err == nil {
		t.Error("SetNICMTU(1501) succeeded, want *tcpip.ErrInvalidOptionValue")
	} else if _, ok := err.(*tcpip.ErrInvalidOptionValue); !ok {
		t.Errorf("SetNICMTU(1501) error = %T %v, want *tcpip.ErrInvalidOptionValue", err, err)
	}
	if got := s.NICInfo()[mtuTestNIC].MTU; got != header.IPv6MinimumMTU {
		t.Errorf("NIC MTU after failed SetNICMTU(1501) = %d, want %d", got, header.IPv6MinimumMTU)
	}
	if got := ipv6Addresses(s); !hasLinkLocal(got) {
		t.Errorf("IPv6 addresses after failed SetNICMTU(1501) = %v, want a link-local address", got)
	}
}

func TestRaisingMTUDoesNotReenableDisabledIPv6(t *testing.T) {
	s := newMTUTestStack(t, 1500, header.IPv4MinimumMTU)
	if err := s.EnableNIC(mtuTestNIC); err != nil {
		t.Fatalf("EnableNIC: %v", err)
	}
	if got := ipv6Addresses(s); !hasLinkLocal(got) {
		t.Fatalf("IPv6 addresses before disabling IPv6 = %v, want a link-local address", got)
	}
	if err := s.SetNICNetworkProtocolEnabled(mtuTestNIC, ipv6.ProtocolNumber, false); err != nil {
		t.Fatalf("SetNICNetworkProtocolEnabled(false): %v", err)
	}
	if _, err := s.SetNICMTU(mtuTestNIC, header.IPv6MinimumMTU-1); err != nil {
		t.Fatalf("SetNICMTU(1279): %v", err)
	}
	if _, err := s.SetNICMTU(mtuTestNIC, header.IPv6MinimumMTU); err != nil {
		t.Fatalf("SetNICMTU(1280): %v", err)
	}
	if got := ipv6Addresses(s); len(got) != 0 {
		t.Errorf("IPv6 addresses after raising the MTU to 1280 = %v, want none", got)
	}
}

func TestEnablingIPv6Below1280DoesNotBypassMTUBlock(t *testing.T) {
	s := newMTUTestStack(t, header.IPv6MinimumMTU-1, header.IPv4MinimumMTU)
	if err := s.EnableNIC(mtuTestNIC); err != nil {
		t.Fatalf("EnableNIC: %v", err)
	}
	if err := s.SetNICNetworkProtocolEnabled(mtuTestNIC, ipv6.ProtocolNumber, false); err != nil {
		t.Fatalf("SetNICNetworkProtocolEnabled(false): %v", err)
	}
	if err := s.SetNICNetworkProtocolEnabled(mtuTestNIC, ipv6.ProtocolNumber, true); err != nil {
		t.Fatalf("SetNICNetworkProtocolEnabled(true): %v", err)
	}
	if got := ipv6Addresses(s); len(got) != 0 {
		t.Errorf("IPv6 addresses at MTU 1279 after enabling IPv6 = %v, want none", got)
	}
	if _, err := s.SetNICMTU(mtuTestNIC, header.IPv6MinimumMTU); err != nil {
		t.Fatalf("SetNICMTU(1280): %v", err)
	}
	if got := ipv6Addresses(s); !hasLinkLocal(got) {
		t.Errorf("IPv6 addresses after the MTU rises to 1280 = %v, want a link-local address", got)
	}
}
