// Copyright 2020 The gVisor Authors.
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

	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// TestAddressableEndpointStateCleanup tests that cleaning up an addressable
// endpoint state removes permanent addresses and leaves groups.
func TestAddressableEndpointStateCleanup(t *testing.T) {
	var ep fakeNetworkEndpoint
	if err := ep.Enable(); err != nil {
		t.Fatalf("ep.Enable(): %s", err)
	}

	var s stack.AddressableEndpointState
	s.Init(&ep, stack.AddressableEndpointStateOptions{HiddenWhileDisabled: false})

	addr := netip.MustParsePrefix("1.0.0.0/32")

	{
		properties := stack.AddressProperties{PEB: stack.NeverPrimaryEndpoint}
		ep, err := s.AddAndAcquirePermanentAddress(addr, properties)
		if err != nil {
			t.Fatalf("s.AddAndAcquirePermanentAddress(%s, %+v): %s", addr, properties, err)
		}
		// We don't need the address endpoint.
		ep.DecRef()
	}
	{
		ep := s.AcquireAssignedAddress(addr.Addr(), false /* allowTemp */, stack.NeverPrimaryEndpoint, true /* readOnly */)
		if ep == nil {
			t.Fatalf("got s.AcquireAssignedAddress(%s, false, NeverPrimaryEndpoint) = nil, want = non-nil", addr.Addr())
		}
	}

	s.Cleanup()
	if ep := s.AcquireAssignedAddress(addr.Addr(), false /* allowTemp */, stack.NeverPrimaryEndpoint, true /* readOnly */); ep != nil {
		t.Fatalf("got s.AcquireAssignedAddress(%s, false, NeverPrimaryEndpoint) = %s, want = nil", addr.Addr(), ep.AddressWithPrefix())
	}
}

func TestAddressDispatcherExpiredToAssigned(t *testing.T) {
	var networkEp fakeNetworkEndpoint
	if err := networkEp.Enable(); err != nil {
		t.Fatalf("ep.Enable(): %s", err)
	}

	var s stack.AddressableEndpointState
	s.Init(&networkEp, stack.AddressableEndpointStateOptions{HiddenWhileDisabled: false})

	addr := netip.MustParsePrefix("1.0.0.0/32")

	ep, err := s.AddAndAcquirePermanentAddress(addr, stack.AddressProperties{})
	if err != nil {
		t.Fatalf("s.AddAndAcquirePermanentAddress(%s, {}): %s", addr, err)
	}
	defer ep.DecRef()
	if !ep.TryIncRef() {
		t.Fatalf("failed to increase ref count of address endpoint")
	}

	if err := s.RemovePermanentEndpoint(ep, stack.AddressRemovalManualAction); err != nil {
		ep.DecRef()
		t.Fatalf("s.RemovePermanentEndpoint(ep, stack.AddressRemovalManualAction): %s", err)
	}

	addrDisp := &addressDispatcher{
		changedCh: make(chan addressChangedEvent, 1),
		removedCh: make(chan stack.AddressRemovalReason, 1),
		addr:      addr,
	}
	properties := stack.AddressProperties{Disp: addrDisp}
	readdedEp, err := s.AddAndAcquirePermanentAddress(addr, properties)
	if err != nil {
		t.Fatalf("s.AddAndAcquirePermanentAddress(%s, %+v): %s", addr, properties, err)
	}
	defer readdedEp.DecRef()
	if err := addrDisp.expectChanged(stack.AddressLifetimes{}, stack.AddressAssigned); err != nil {
		t.Fatalf("expect to observe address added: %s", err)
	}
}

// TestAddressableEndpointStateDisabled tests address acquisition while the
// network endpoint is disabled.
func TestAddressableEndpointStateDisabled(t *testing.T) {
	addr := netip.MustParsePrefix("1.0.0.0/32")

	for _, tc := range []struct {
		name                string
		hiddenWhileDisabled bool
	}{
		{
			name: "acquiresPermanentAddrWhenVisible",
		},
		{
			name:                "hidesPermanentAddrWhenHidden",
			hiddenWhileDisabled: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var networkEp fakeNetworkEndpoint
			var s stack.AddressableEndpointState
			s.Init(&networkEp, stack.AddressableEndpointStateOptions{
				HiddenWhileDisabled: tc.hiddenWhileDisabled,
			})
			defer s.Cleanup()

			// Temporary addresses should never be created on a disabled endpoint.
			if got := s.AcquireAssignedAddress(addr.Addr(), true /* allowTemp */, stack.NeverPrimaryEndpoint, true /* readOnly */); got != nil {
				t.Errorf("s.AcquireAssignedAddress(%s, true, ...) = %v while disabled, want = nil", addr.Addr(), got)
			}

			ep, err := s.AddAndAcquirePermanentAddress(addr, stack.AddressProperties{PEB: stack.CanBePrimaryEndpoint})
			if err != nil {
				t.Fatalf("s.AddAndAcquirePermanentAddress(%s, ...): %s", addr, err)
			}
			ep.DecRef()

			wantAddress := !tc.hiddenWhileDisabled
			if got := s.AcquireAssignedAddress(addr.Addr(), tc.hiddenWhileDisabled /* allowTemp */, stack.NeverPrimaryEndpoint, true /* readOnly */); (got != nil) != wantAddress {
				t.Errorf("s.AcquireAssignedAddress(%s, %t, ...) = %v while disabled, wantAddress=%t", addr.Addr(), tc.hiddenWhileDisabled, got, wantAddress)
			}

			got := s.AcquireOutgoingPrimaryAddress(addr.Addr(), netip.Addr{} /* srcHint */, true /* allowExpired */)
			if got != nil {
				got.DecRef()
			}
			if (got != nil) != wantAddress {
				t.Errorf("s.AcquireOutgoingPrimaryAddress(%s, '', true) = %v while disabled, wantAddress=%t", addr.Addr(), got, wantAddress)
			}
		})
	}
}

func TestAddressableEndpointStateRestore(t *testing.T) {
	var networkEP fakeNetworkEndpoint
	if err := networkEP.Enable(); err != nil {
		t.Fatalf("networkEP.Enable(): %s", err)
	}
	var s stack.AddressableEndpointState
	s.Init(&networkEP, stack.AddressableEndpointStateOptions{})
	defer s.Cleanup()

	routeAddr := netip.PrefixFrom(netip.AddrFrom4([4]byte{1, 0, 0, 1}), 32)
	heldAddr := netip.PrefixFrom(netip.AddrFrom4([4]byte{1, 0, 0, 2}), 32)
	tempAddr := netip.AddrFrom4([4]byte{1, 0, 0, 3})
	expiredAddr := netip.PrefixFrom(netip.AddrFrom4([4]byte{1, 0, 0, 4}), 32)
	acquire := func(addr netip.Addr) stack.AddressEndpoint {
		return s.AcquireAssignedAddress(addr, true /* allowTemp */, stack.NeverPrimaryEndpoint, false /* readOnly */)
	}

	// Only the reference on heldAddr has a holder after restore.
	if _, err := s.AddAndAcquirePermanentAddress(routeAddr, stack.AddressProperties{}); err != nil {
		t.Fatalf("s.AddAndAcquirePermanentAddress(%s, {}): %s", routeAddr, err)
	}
	held, err := s.AddAndAcquirePermanentAddress(heldAddr, stack.AddressProperties{})
	if err != nil {
		t.Fatalf("s.AddAndAcquirePermanentAddress(%s, {}): %s", heldAddr, err)
	}
	if acquire(tempAddr) == nil {
		t.Fatalf("failed to acquire temporary address %s", tempAddr)
	}
	if _, err := s.AddAndAcquirePermanentAddress(expiredAddr, stack.AddressProperties{}); err != nil {
		t.Fatalf("s.AddAndAcquirePermanentAddress(%s, {}): %s", expiredAddr, err)
	}
	if err := s.RemovePermanentAddress(expiredAddr.Addr()); err != nil {
		t.Fatalf("s.RemovePermanentAddress(%s): %s", expiredAddr.Addr(), err)
	}

	s.Restore([]stack.AddressEndpoint{held})

	ep := acquire(expiredAddr.Addr())
	if got, want := ep.GetKind(), stack.Temporary; got != want {
		t.Errorf("got kind %d for expired address %s, want %d", got, expiredAddr.Addr(), want)
	}
	ep.DecRef()
	if ep := s.AcquireAssignedAddress(tempAddr, false /* allowTemp */, stack.NeverPrimaryEndpoint, true /* readOnly */); ep != nil {
		t.Errorf("temporary address %s still exists after restore", tempAddr)
	}
	for _, tc := range []struct {
		addr netip.Addr
		// want is the kind of the address that is acquired after a removal. It
		// is PermanentExpired if a reference kept the removed address.
		want stack.AddressKind
	}{
		{addr: routeAddr.Addr(), want: stack.Temporary},
		{addr: heldAddr.Addr(), want: stack.PermanentExpired},
	} {
		if err := s.RemovePermanentAddress(tc.addr); err != nil {
			t.Fatalf("s.RemovePermanentAddress(%s): %s", tc.addr, err)
		}
		ep := acquire(tc.addr)
		if got := ep.GetKind(); got != tc.want {
			t.Errorf("got kind %d for removed address %s, want %d", got, tc.addr, tc.want)
		}
		ep.DecRef()
	}
	held.DecRef()
}
