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

package ports

import (
	"math"
	"net/netip"
	"testing"

	cryptorand "gvisor.dev/gvisor/pkg/rand"
	"gvisor.dev/gvisor/pkg/tcpip"
)

// TestDefaultPortRange pins the default ephemeral port range and checks that
// picked ports stay within it. The range was deliberately widened to
// 16000-65535 in 2021; narrowing it to Linux's 32768-60999 default would cut
// the port pool by ~43%. See gvisor.dev/issue/18102.
func TestDefaultPortRange(t *testing.T) {
	const (
		wantStart = 16000
		wantEnd   = math.MaxUint16
	)
	pm := NewPortManager()
	if start, end := pm.PortRange(); start != wantStart || end != wantEnd {
		t.Fatalf("NewPortManager().PortRange() = (%d, %d), want (%d, %d)", start, end, wantStart, wantEnd)
	}

	rng := cryptorand.RNGFrom(cryptorand.Reader)
	for i := 0; i < 1000; i++ {
		res := Reservation{
			Networks:  []tcpip.NetworkProtocolNumber{fakeNetworkNumber},
			Transport: fakeTransNumber,
			Local:     netip.AddrPortFrom(fakeIPAddress, 0),
		}
		port, err := pm.ReservePort(rng, res, nil /* testPort */)
		if err != nil {
			t.Fatalf("ReservePort(_, %+v, nil) = %s", res, err)
		}
		if port < wantStart || port > wantEnd {
			t.Fatalf("ReservePort(_, %+v, nil) picked port %d, want in [%d, %d]", res, port, wantStart, wantEnd)
		}
		res.Local = netip.AddrPortFrom(fakeIPAddress, port)
		pm.ReleasePort(res)
	}
}
