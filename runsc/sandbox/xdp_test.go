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

//go:build xdp
// +build xdp

package sandbox

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/config"
)

func TestPrepareRedirectInterfaceArgs_DefaultRoutes(t *testing.T) {
	requireRoot(t)
	const name = "testveth0"
	setupVethInterface(t, name, netip.MustParsePrefix("10.0.0.2/24"))

	any := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	worse := sentryapi.Route{Destination: any, Gateway: netip.MustParseAddr("10.0.0.1")}
	best := sentryapi.Route{Destination: any, Gateway: netip.MustParseAddr("10.0.0.3")}
	for _, r := range []struct {
		route  sentryapi.Route
		metric int
	}{{worse, 200}, {best, 100}} {
		if err := netlink.RouteAdd(&netlink.Route{
			Dst:      prefixIPNet(any),
			Gw:       r.route.Gateway.AsSlice(),
			Priority: r.metric,
		}); err != nil {
			t.Fatal(err)
		}
	}

	conf := &config.Config{XDP: config.XDP{Mode: config.XDPModeRedirect, IfaceName: name}}
	args, iface, err := prepareRedirectInterfaceArgs(sentryapi.BindRunsc, conf, false)
	if err != nil {
		t.Fatalf("prepareRedirectInterfaceArgs failed: %v", err)
	}
	if iface.Name != name {
		t.Errorf("got interface %q, want %q", iface.Name, name)
	}
	if want := (sentryapi.DefaultRoute{Name: name, Route: best}); args.Defaultv4Gateway != want {
		t.Errorf("got default route %+v, want %+v", args.Defaultv4Gateway, want)
	}
	wantRoutes := []sentryapi.Route{{Destination: netip.MustParsePrefix("10.0.0.0/24")}, worse}
	if got := args.XDPLinks[0].Routes; !slices.Equal(got, wantRoutes) {
		t.Errorf("got link routes %+v, want %+v", got, wantRoutes)
	}
}
