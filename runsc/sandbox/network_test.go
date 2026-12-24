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

package sandbox

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/config"
)

func ipv4LoopbackPrefix(last byte) netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{127, 0, 0, last}), 8)
}

func TestPrefixFromIPNetMappedAddress(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1").As16()
	t.Run("IPv4", func(t *testing.T) {
		got, err := prefixFromIPNet(&net.IPNet{IP: ip[:], Mask: net.CIDRMask(24, 32)})
		want := netip.MustParsePrefix("192.0.2.1/24")
		if err != nil || got != want {
			t.Fatalf("prefixFromIPNet = (%v, %v), want (%v, nil)", got, err, want)
		}
	})
	t.Run("IPv6", func(t *testing.T) {
		if got, err := prefixFromIPNet(&net.IPNet{IP: ip[:], Mask: net.CIDRMask(96, 128)}); err == nil {
			t.Fatalf("prefixFromIPNet = (%v, nil), want an error for an IPv6 mapped prefix", got)
		}
	})
}

func fdbasedLinkEqual(a, b sentryapi.FDBasedLink) bool {
	if a.Name != b.Name {
		return false
	}
	if a.MTU != b.MTU {
		return false
	}
	if a.Multicast != b.Multicast {
		return false
	}
	if a.QDisc != b.QDisc {
		return false
	}
	if !bytes.Equal(a.LinkAddress, b.LinkAddress) {
		return false
	}
	if !slices.Equal(a.Addresses, b.Addresses) {
		return false
	}
	if !slices.Equal(a.Routes, b.Routes) {
		return false
	}
	if len(a.Neighbors) != len(b.Neighbors) {
		return false
	}
	for i := range a.Neighbors {
		if a.Neighbors[i].IP != b.Neighbors[i].IP {
			return false
		}
		if !bytes.Equal(a.Neighbors[i].HardwareAddr, b.Neighbors[i].HardwareAddr) {
			return false
		}
	}
	return true
}

func fdbasedLinksEqual(a, b []sentryapi.FDBasedLink) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !fdbasedLinkEqual(a[i], b[i]) {
			return false
		}
	}
	return true
}

func loopbackLinksEqual(a, b []sentryapi.LoopbackLink) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name {
			return false
		}
		if a[i].Multicast != b[i].Multicast {
			return false
		}
		if !slices.Equal(a[i].Addresses, b[i].Addresses) {
			return false
		}
		if !slices.Equal(a[i].Routes, b[i].Routes) {
			return false
		}
	}
	return true
}

func addRoute(t *testing.T, dst netip.Prefix, gw netip.Addr) {
	t.Helper()
	route := &netlink.Route{Dst: prefixIPNet(dst.Masked()), Gw: gw.AsSlice()}
	if err := netlink.RouteAdd(route); err != nil {
		t.Fatalf("Failed to add route (dst=%v, gw=%v): %v", dst, gw, err)
	}
}

func addNeighbor(t *testing.T, link netlink.Link, ip netip.Addr, hwAddr string) {
	t.Helper()
	hw, err := net.ParseMAC(hwAddr)
	if err != nil {
		t.Fatalf("Failed to parse MAC %s: %v", hwAddr, err)
	}
	neigh := &netlink.Neigh{
		LinkIndex:    link.Attrs().Index,
		IP:           ip.AsSlice(),
		HardwareAddr: hw,
		State:        netlink.NUD_PERMANENT,
	}
	if err := netlink.NeighAdd(neigh); err != nil {
		t.Fatalf("Failed to add neighbor: %v", err)
	}
}

func setupLoopback(t *testing.T) {
	t.Helper()
	loLink, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("Failed to get lo link: %v", err)
	}
	if err := netlink.LinkSetUp(loLink); err != nil {
		t.Fatalf("Failed to bring up lo: %v", err)
	}
	err = netlink.AddrAdd(loLink, &netlink.Addr{
		IPNet: prefixIPNet(netip.MustParsePrefix("127.0.0.1/8")),
	})
	if err != nil && err != unix.EEXIST {
		t.Fatalf("Failed to add address to lo: %v", err)
	}
}

// defaultLoopbackLinks returns the expected loopback links for a standard
// loopback interface with 127.0.0.1/8 and ::1/128.
func defaultLoopbackLinks() []sentryapi.LoopbackLink {
	return []sentryapi.LoopbackLink{
		{
			Name: "lo",
			Addresses: []netip.Prefix{
				ipv4LoopbackPrefix(1),
				netip.MustParsePrefix("::1/128"),
			},
			Routes: []sentryapi.Route{
				{
					Destination: ipv4LoopbackPrefix(0),
				},
				{
					Destination: netip.MustParsePrefix("::1/128"),
				},
			},
		},
	}
}

func TestCollectLinksAndRoutes_Multicast(t *testing.T) {
	requireRoot(t)
	for _, test := range []struct {
		name      string
		multicast bool
	}{
		{name: "disabled", multicast: false},
		{name: "enabled", multicast: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			veth := setupVethInterface(t, "testveth0", netip.MustParsePrefix("10.0.0.1/24"))
			setupLoopback(t)
			lo, err := netlink.LinkByName("lo")
			if err != nil {
				t.Fatalf("LinkByName(lo): %v", err)
			}
			for _, link := range []netlink.Link{veth, lo} {
				setMulticast := netlink.LinkSetMulticastOff
				if test.multicast {
					setMulticast = netlink.LinkSetMulticastOn
				}
				if err := setMulticast(link); err != nil {
					t.Fatalf("setting multicast=%t on %s: %v", test.multicast, link.Attrs().Name, err)
				}
			}
			for _, xdp := range []config.XDP{{Mode: config.XDPModeOff}, {Mode: config.XDPModeNS}} {
				args, err := collectLinksAndRoutes(&config.Config{XDP: xdp}, false, false)
				if err != nil {
					t.Fatalf("collectLinksAndRoutes(%+v): %v", xdp, err)
				}
				if got, want := len(args.LoopbackLinks), 1; got != want {
					t.Fatalf("len(LoopbackLinks) = %d, want %d; links = %+v", got, want, args.LoopbackLinks)
				}
				if got := args.LoopbackLinks[0].Multicast; got != test.multicast {
					t.Errorf("loopback Multicast = %t, want %t", got, test.multicast)
				}
				if xdp.Mode == config.XDPModeOff {
					if got, want := len(args.FDBasedLinks), 1; got != want {
						t.Fatalf("len(FDBasedLinks) = %d, want %d; links = %+v", got, want, args.FDBasedLinks)
					}
					if got := args.FDBasedLinks[0].Multicast; got != test.multicast {
						t.Errorf("FD-based Multicast = %t, want %t", got, test.multicast)
					}
				} else {
					if got, want := len(args.XDPLinks), 1; got != want {
						t.Fatalf("len(XDPLinks) = %d, want %d; links = %+v", got, want, args.XDPLinks)
					}
					if got := args.XDPLinks[0].Multicast; got != test.multicast {
						t.Errorf("XDP Multicast = %t, want %t", got, test.multicast)
					}
				}
			}
		})
	}
}

func TestCollectLinksAndRoutes_SingleInterface(t *testing.T) {
	requireRoot(t)
	link := setupVethInterface(t, "testveth0", netip.MustParsePrefix("10.0.0.1/24"))
	setupLoopback(t)
	addRoute(t, netip.Prefix{}, netip.MustParseAddr("10.0.0.254"))
	addRoute(t, netip.MustParsePrefix("192.168.1.0/24"), netip.MustParseAddr("10.0.0.2"))
	addNeighbor(t, link, netip.MustParseAddr("10.0.0.2"), "00:11:22:33:44:55")

	conf := &config.Config{
		XDP: config.XDP{Mode: config.XDPModeOff},
	}

	args, err := collectLinksAndRoutes(conf, false, false)
	if err != nil {
		t.Fatalf("collectLinksAndRoutes failed: %v", err)
	}

	wantFDLinks := []sentryapi.FDBasedLink{
		{
			Name:        "testveth0",
			Multicast:   true,
			MTU:         1500,
			LinkAddress: link.Attrs().HardwareAddr,
			QDisc:       config.QDiscNone,
			Addresses: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.1/24"),
			},
			Routes: []sentryapi.Route{
				{
					Destination: netip.MustParsePrefix("10.0.0.0/24"),
				},
				{
					Destination: netip.MustParsePrefix("192.168.1.0/24"),
					Gateway:     netip.AddrFrom4([4]byte{10, 0, 0, 2}),
				},
			},
			Neighbors: []sentryapi.Neighbor{
				{IP: netip.AddrFrom4([4]byte{10, 0, 0, 2}), HardwareAddr: mustParseMAC("00:11:22:33:44:55")},
			},
		},
	}

	if !fdbasedLinksEqual(args.FDBasedLinks, wantFDLinks) {
		t.Errorf("FDBasedLinks mismatch:\ngot  %+v\nwant %+v", args.FDBasedLinks, wantFDLinks)
	}

	wantGW := sentryapi.DefaultRoute{
		Name: "testveth0",
		Route: sentryapi.Route{
			Destination: netip.MustParsePrefix("0.0.0.0/0"),
			Gateway:     netip.AddrFrom4([4]byte{10, 0, 0, 254}),
		},
	}
	if args.Defaultv4Gateway != wantGW {
		t.Errorf("Defaultv4Gateway mismatch:\ngot  %+v\nwant %+v", args.Defaultv4Gateway, wantGW)
	}

	if !loopbackLinksEqual(args.LoopbackLinks, defaultLoopbackLinks()) {
		t.Errorf("LoopbackLinks mismatch:\ngot  %+v\nwant %+v", args.LoopbackLinks, defaultLoopbackLinks())
	}
}

func TestCollectLinksAndRoutes_RDMAExclusion(t *testing.T) {
	requireRoot(t)
	setupTestNamespace(t)

	interfaces := []struct {
		name string
		ipv4 netip.Prefix
		ipv6 netip.Prefix
	}{
		{"testveth0", netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("2001:db8:1::1/64")},
		{"rdmatest0", netip.MustParsePrefix("198.51.100.1/24"), netip.MustParsePrefix("2001:db8:2::1/64")},
	}
	for _, iface := range interfaces {
		link := createVethPair(t, iface.name)
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatalf("bringing up %s: %v", iface.name, err)
		}
		for _, cidr := range []netip.Prefix{iface.ipv4, iface.ipv6} {
			addr := &netlink.Addr{IPNet: prefixIPNet(cidr), Flags: unix.IFA_F_NODAD}
			if err := netlink.AddrAdd(link, addr); err != nil {
				t.Fatalf("adding %s to %s: %v", cidr, iface.name, err)
			}
		}
	}

	rdmaDevice := fmt.Sprintf("rxe_%x", time.Now().UnixNano())
	if err := netlink.RdmaLinkAdd(rdmaDevice, "rxe", "rdmatest0"); err != nil {
		if errors.Is(err, unix.EPROTONOSUPPORT) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOENT) {
			t.Skipf("RXE is unavailable: %v", err)
		}
		if errors.Is(err, unix.EINVAL) {
			if _, statErr := os.Stat("/sys/module/rdma_rxe"); os.IsNotExist(statErr) {
				t.Skipf("RXE is unavailable: %v", err)
			}
		}
		t.Fatalf("creating RXE device: %v", err)
	}
	t.Cleanup(func() {
		if err := netlink.RdmaLinkDel(rdmaDevice); err != nil {
			t.Errorf("deleting RXE device: %v", err)
		}
	})

	rdmaLinks, err := rdmaNetdevs()
	if err != nil {
		t.Fatalf("discovering RDMA interfaces: %v", err)
	}
	if !rdmaLinks["rdmatest0"] || rdmaLinks["testveth0"] {
		t.Fatalf("RDMA interfaces = %v, want rdmatest0 and not testveth0", rdmaLinks)
	}

	// Add default routes through rdmatest0 to check that excluding
	// the interface also excludes its default routes.
	for _, gateway := range []netip.Addr{netip.MustParseAddr("198.51.100.254"), netip.MustParseAddr("2001:db8:2::ffff")} {
		addRoute(t, netip.Prefix{}, gateway)
	}
	conf := &config.Config{XDP: config.XDP{Mode: config.XDPModeOff}}

	args, err := collectLinksAndRoutes(conf, false, true)
	if err != nil {
		t.Fatalf("collecting with RDMA exclusion: %v", err)
	}
	if len(args.FDBasedLinks) != 1 || args.FDBasedLinks[0].Name != "testveth0" {
		t.Errorf("FDBasedLinks = %+v, want only testveth0", args.FDBasedLinks)
	}
	if !args.Defaultv4Gateway.Route.Empty() || !args.Defaultv6Gateway.Route.Empty() {
		t.Errorf("RDMA default routes were included: IPv4=%+v, IPv6=%+v", args.Defaultv4Gateway, args.Defaultv6Gateway)
	}
}

func mustParseMAC(s string) net.HardwareAddr {
	hw, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return hw
}

func TestCollectLinksAndRoutes_LoopbackOnly(t *testing.T) {
	requireRoot(t)
	setupTestNamespace(t)
	setupLoopback(t)

	conf := &config.Config{
		XDP: config.XDP{Mode: config.XDPModeOff},
	}

	args, err := collectLinksAndRoutes(conf, false, false)
	if err != nil {
		t.Fatalf("collectLinksAndRoutes failed: %v", err)
	}

	wantLoopbackLinks := []sentryapi.LoopbackLink{
		{
			Name: "lo",
			Addresses: []netip.Prefix{
				ipv4LoopbackPrefix(1),
				netip.MustParsePrefix("::1/128"),
			},
			Routes: []sentryapi.Route{
				{
					Destination: ipv4LoopbackPrefix(0),
				},
				{
					Destination: netip.MustParsePrefix("::1/128"),
				},
			},
		},
	}
	if !loopbackLinksEqual(args.LoopbackLinks, wantLoopbackLinks) {
		t.Errorf("LoopbackLinks mismatch:\ngot  %+v\nwant %+v", args.LoopbackLinks, wantLoopbackLinks)
	}

	if !fdbasedLinksEqual(args.FDBasedLinks, nil) {
		t.Errorf("FDBasedLinks mismatch:\ngot  %+v\nwant nil", args.FDBasedLinks)
	}
}

func TestCollectLinksAndRoutes_MultipleInterfaces(t *testing.T) {
	requireRoot(t)
	setupTestNamespace(t)
	setupLoopback(t)

	veth0Link := createVethPair(t, "testveth0")
	veth1Link := createVethPair(t, "testveth1")
	if err := netlink.LinkSetUp(veth0Link); err != nil {
		t.Fatalf("Failed to bring up interface: %v", err)
	}
	if err := netlink.LinkSetUp(veth1Link); err != nil {
		t.Fatalf("Failed to bring up interface: %v", err)
	}
	if err := netlink.AddrAdd(veth0Link, &netlink.Addr{
		IPNet: prefixIPNet(netip.MustParsePrefix("10.0.0.1/24")),
	}); err != nil {
		t.Fatalf("Failed to add address: %v", err)
	}
	if err := netlink.AddrAdd(veth1Link, &netlink.Addr{
		IPNet: prefixIPNet(netip.MustParsePrefix("192.168.1.1/24")),
	}); err != nil {
		t.Fatalf("Failed to add address: %v", err)
	}

	addRoute(t, netip.Prefix{}, netip.MustParseAddr("10.0.0.254"))

	conf := &config.Config{
		XDP: config.XDP{Mode: config.XDPModeOff},
	}

	args, err := collectLinksAndRoutes(conf, false, false)
	if err != nil {
		t.Fatalf("collectLinksAndRoutes failed: %v", err)
	}

	wantFDLinks := []sentryapi.FDBasedLink{
		{
			Name:        "testveth0",
			Multicast:   true,
			MTU:         1500,
			LinkAddress: veth0Link.Attrs().HardwareAddr,
			QDisc:       config.QDiscNone,
			Addresses: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.1/24"),
			},
			Routes: []sentryapi.Route{
				{
					Destination: netip.MustParsePrefix("10.0.0.0/24"),
				},
			},
		},
		{
			Name:        "testveth1",
			Multicast:   true,
			MTU:         1500,
			LinkAddress: veth1Link.Attrs().HardwareAddr,
			QDisc:       config.QDiscNone,
			Addresses: []netip.Prefix{
				netip.MustParsePrefix("192.168.1.1/24"),
			},
			Routes: []sentryapi.Route{
				{
					Destination: netip.MustParsePrefix("192.168.1.0/24"),
				},
			},
		},
	}
	if !fdbasedLinksEqual(args.FDBasedLinks, wantFDLinks) {
		t.Errorf("FDBasedLinks mismatch:\ngot  %+v\nwant %+v", args.FDBasedLinks, wantFDLinks)
	}

	wantGW := sentryapi.DefaultRoute{
		Name: "testveth0",
		Route: sentryapi.Route{
			Destination: netip.MustParsePrefix("0.0.0.0/0"),
			Gateway:     netip.AddrFrom4([4]byte{10, 0, 0, 254}),
		},
	}
	if args.Defaultv4Gateway != wantGW {
		t.Errorf("Defaultv4Gateway mismatch:\ngot  %+v\nwant %+v", args.Defaultv4Gateway, wantGW)
	}

	if !loopbackLinksEqual(args.LoopbackLinks, defaultLoopbackLinks()) {
		t.Errorf("LoopbackLinks mismatch:\ngot  %+v\nwant %+v", args.LoopbackLinks, defaultLoopbackLinks())
	}

	if got, err := primaryInterface(&args); err != nil || got != wantGW.Name {
		t.Errorf("primaryInterface() = (%q, %v), want (%q, nil)", got, err, wantGW.Name)
	}
}

func TestCollectLinksAndRoutes_DefaultRoutes(t *testing.T) {
	requireRoot(t)
	const lo, eth0, eth1 = "lo", "testveth0", "testveth1"
	type route struct {
		link string
		// host is the last byte of the gateway address, or 0 for no gateway.
		host   byte
		metric int
	}
	for _, tc := range []struct {
		name string
		// routes are in the order in which they are added.
		routes []route
		want   route
		// wantOthers are the default routes that remain in the links.
		wantOthers []route
	}{
		{
			name:   "no gateway",
			routes: []route{{link: eth1, metric: 100}},
			want:   route{link: eth1},
		},
		{
			// Netavark gives the default route of each network metric 100.
			name:       "same metric on two links",
			routes:     []route{{link: eth0, host: 1, metric: 100}, {link: eth1, host: 1, metric: 100}},
			want:       route{link: eth0, host: 1},
			wantOthers: []route{{link: eth1, host: 1}},
		},
		{
			name:       "lower metric on the second link",
			routes:     []route{{link: eth0, host: 1, metric: 200}, {link: eth1, host: 1, metric: 100}},
			want:       route{link: eth1, host: 1},
			wantOthers: []route{{link: eth0, host: 1}},
		},
		{
			name:       "different metrics on one link",
			routes:     []route{{link: eth0, host: 1, metric: 300}, {link: eth0, host: 3, metric: 100}, {link: eth0, host: 4, metric: 200}},
			want:       route{link: eth0, host: 3},
			wantOthers: []route{{link: eth0, host: 4}, {link: eth0, host: 1}},
		},
		{
			name:       "gateway before no gateway",
			routes:     []route{{link: eth0, metric: 200}, {link: eth1, host: 1, metric: 100}},
			want:       route{link: eth1, host: 1},
			wantOthers: []route{{link: eth0}},
		},
		{
			name:       "no gateway before gateway",
			routes:     []route{{link: eth0, host: 1, metric: 200}, {link: eth1, metric: 100}},
			want:       route{link: eth1},
			wantOthers: []route{{link: eth0, host: 1}},
		},
		{
			name:       "loopback",
			routes:     []route{{link: lo, metric: 200}, {link: eth0, host: 1, metric: 100}},
			want:       route{link: eth0, host: 1},
			wantOthers: []route{{link: lo}},
		},
	} {
		for _, family := range []struct {
			name     string
			any      netip.Prefix
			prefixes map[string]netip.Prefix
		}{
			{
				name: "IPv4",
				any:  netip.PrefixFrom(netip.IPv4Unspecified(), 0),
				prefixes: map[string]netip.Prefix{
					eth0: netip.MustParsePrefix("10.0.0.2/24"),
					eth1: netip.MustParsePrefix("10.0.1.2/24"),
				},
			},
			{
				name: "IPv6",
				any:  netip.PrefixFrom(netip.IPv6Unspecified(), 0),
				prefixes: map[string]netip.Prefix{
					eth0: netip.MustParsePrefix("fd00::2/64"),
					eth1: netip.MustParsePrefix("fd01::2/64"),
				},
			},
		} {
			toDefaultRoute := func(r route) sentryapi.DefaultRoute {
				d := sentryapi.DefaultRoute{Name: r.link, Route: sentryapi.Route{Destination: family.any}}
				if r.host != 0 {
					addr := family.prefixes[r.link].Addr().AsSlice()
					addr[len(addr)-1] = r.host
					d.Route.Gateway, _ = netip.AddrFromSlice(addr)
				}
				return d
			}
			t.Run(tc.name+"/"+family.name, func(t *testing.T) {
				setupTestNamespace(t)
				setupLoopback(t)
				loIface, err := net.InterfaceByName(lo)
				if err != nil {
					t.Fatal(err)
				}
				indexes := map[string]int{lo: loIface.Index}
				for _, name := range []string{eth0, eth1} {
					link := createVethPair(t, name)
					indexes[name] = link.Attrs().Index
					peer, err := netlink.LinkByName(name + "-peer")
					if err != nil {
						t.Fatal(err)
					}
					for _, l := range []netlink.Link{link, peer} {
						if err := netlink.LinkSetUp(l); err != nil {
							t.Fatal(err)
						}
					}
					if err := netlink.AddrAdd(link, &netlink.Addr{
						IPNet: prefixIPNet(family.prefixes[name]),
						Flags: unix.IFA_F_NODAD,
					}); err != nil {
						t.Fatal(err)
					}
				}
				for _, r := range tc.routes {
					hostRoute := &netlink.Route{
						LinkIndex: indexes[r.link],
						Dst:       prefixIPNet(family.any),
						Priority:  r.metric,
					}
					if gw := toDefaultRoute(r).Route.Gateway; gw.IsValid() {
						hostRoute.Gw = gw.AsSlice()
					} else {
						hostRoute.Scope = netlink.SCOPE_LINK
					}
					// Unlike RouteAdd, this accepts more than one route with the
					// same metric. Linux combines such IPv6 routes into one route
					// with many next hops.
					if err := netlink.RouteAddEcmp(hostRoute); err != nil {
						t.Fatalf("adding %+v: %v", hostRoute, err)
					}
				}

				for _, mode := range []config.XDPMode{config.XDPModeOff, config.XDPModeNS} {
					args, err := collectLinksAndRoutes(&config.Config{XDP: config.XDP{Mode: mode}}, false, false)
					if err != nil {
						t.Fatalf("collectLinksAndRoutes failed: %v", err)
					}
					got, other := args.Defaultv4Gateway, args.Defaultv6Gateway
					if family.any.Addr().Is6() {
						got, other = other, got
					}
					if want := toDefaultRoute(tc.want); got != want {
						t.Errorf("XDP mode %v: got default route %+v, want %+v", mode, got, want)
					}
					if !other.Route.Empty() {
						t.Errorf("XDP mode %v: got default route %+v for the other IP version", mode, other)
					}
					var gotOthers, wantOthers []sentryapi.DefaultRoute
					addOthers := func(name string, routes []sentryapi.Route) {
						for _, r := range routes {
							if r.Destination.Bits() == 0 {
								gotOthers = append(gotOthers, sentryapi.DefaultRoute{Name: name, Route: r})
							}
						}
					}
					for _, l := range args.LoopbackLinks {
						addOthers(l.Name, l.Routes)
					}
					for _, l := range args.FDBasedLinks {
						addOthers(l.Name, l.Routes)
					}
					for _, l := range args.XDPLinks {
						addOthers(l.Name, l.Routes)
					}
					for _, r := range tc.wantOthers {
						wantOthers = append(wantOthers, toDefaultRoute(r))
					}
					if !slices.Equal(gotOthers, wantOthers) {
						t.Errorf("XDP mode %v: got default routes %+v in the links, want %+v", mode, gotOthers, wantOthers)
					}
					if mode == config.XDPModeOff {
						if got, err := primaryInterface(&args); err != nil || got != tc.want.link {
							t.Errorf("primaryInterface() = (%q, %v), want (%q, nil)", got, err, tc.want.link)
						}
					}
				}
			})
		}
	}
}

func TestCollectLinksAndRoutes_IPv6Disabled(t *testing.T) {
	requireRoot(t)
	setupTestNamespace(t)
	setupLoopback(t)

	veth0Link := createVethPair(t, "testveth0")
	if err := netlink.LinkSetUp(veth0Link); err != nil {
		t.Fatalf("Failed to bring up interface: %v", err)
	}
	if err := netlink.AddrAdd(veth0Link, &netlink.Addr{
		IPNet: prefixIPNet(netip.MustParsePrefix("10.0.0.1/24")),
	}); err != nil {
		t.Fatalf("Failed to add address: %v", err)
	}
	if err := netlink.AddrAdd(veth0Link, &netlink.Addr{
		IPNet: prefixIPNet(netip.MustParsePrefix("2001:db8::1/64")),
	}); err != nil {
		t.Fatalf("Failed to add address: %v", err)
	}

	addRoute(t, netip.Prefix{}, netip.MustParseAddr("10.0.0.254"))
	addRoute(t, netip.Prefix{}, netip.MustParseAddr("2001:db8::ffff"))

	conf := &config.Config{
		XDP: config.XDP{Mode: config.XDPModeOff},
	}

	args, err := collectLinksAndRoutes(conf, true, false)
	if err != nil {
		t.Fatalf("collectLinksAndRoutes failed: %v", err)
	}

	wantFDLinks := []sentryapi.FDBasedLink{
		{
			Name:        "testveth0",
			Multicast:   true,
			MTU:         1500,
			LinkAddress: veth0Link.Attrs().HardwareAddr,
			QDisc:       config.QDiscNone,
			Addresses: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.1/24"),
			},
			Routes: []sentryapi.Route{
				{
					Destination: netip.MustParsePrefix("10.0.0.0/24"),
				},
			},
		},
	}

	if !fdbasedLinksEqual(args.FDBasedLinks, wantFDLinks) {
		t.Errorf("FDBasedLinks mismatch:\ngot  %+v\nwant %+v", args.FDBasedLinks, wantFDLinks)
	}

	if !args.Defaultv6Gateway.Route.Empty() {
		t.Errorf("Defaultv6Gateway.Route should be empty, got %+v", args.Defaultv6Gateway.Route)
	}

	wantLoopbackLinks := []sentryapi.LoopbackLink{
		{
			Name: "lo",
			Addresses: []netip.Prefix{
				ipv4LoopbackPrefix(1),
			},
			Routes: []sentryapi.Route{
				{
					Destination: ipv4LoopbackPrefix(0),
				},
			},
		},
	}
	if !loopbackLinksEqual(args.LoopbackLinks, wantLoopbackLinks) {
		t.Errorf("LoopbackLinks mismatch:\ngot  %+v\nwant %+v", args.LoopbackLinks, wantLoopbackLinks)
	}
}

func TestCollectLinksAndRoutes_DownInterface(t *testing.T) {
	requireRoot(t)
	setupTestNamespace(t)

	createVethPair(t, "testveth0")

	conf := &config.Config{
		XDP: config.XDP{Mode: config.XDPModeOff},
	}

	args, err := collectLinksAndRoutes(conf, false, false)
	if err != nil {
		t.Fatalf("collectLinksAndRoutes failed: %v", err)
	}

	if !fdbasedLinksEqual(args.FDBasedLinks, nil) {
		t.Errorf("FDBasedLinks mismatch:\ngot  %+v\nwant nil", args.FDBasedLinks)
	}

	if !loopbackLinksEqual(args.LoopbackLinks, nil) {
		t.Errorf("LoopbackLinks mismatch:\ngot  %+v\nwant nil", args.LoopbackLinks)
	}
}

func TestCollectLinksAndRoutes_NoUsableAddresses(t *testing.T) {
	requireRoot(t)
	setupTestNamespace(t)

	veth0Link := createVethPair(t, "testveth0")
	if err := netlink.LinkSetUp(veth0Link); err != nil {
		t.Fatalf("Failed to bring up interface: %v", err)
	}
	if err := netlink.AddrAdd(veth0Link, &netlink.Addr{
		IPNet: prefixIPNet(netip.MustParsePrefix("2001:db8::1/64")),
	}); err != nil {
		t.Fatalf("Failed to add address: %v", err)
	}

	conf := &config.Config{
		XDP: config.XDP{Mode: config.XDPModeOff},
	}

	args, err := collectLinksAndRoutes(conf, true, false)
	if err != nil {
		t.Fatalf("collectLinksAndRoutes failed: %v", err)
	}

	if !fdbasedLinksEqual(args.FDBasedLinks, nil) {
		t.Errorf("FDBasedLinks mismatch:\ngot  %+v\nwant nil", args.FDBasedLinks)
	}

	if !loopbackLinksEqual(args.LoopbackLinks, nil) {
		t.Errorf("LoopbackLinks mismatch:\ngot  %+v\nwant nil", args.LoopbackLinks)
	}
}

func TestCollectLinksAndRoutes_LoopbackExtraRoutes(t *testing.T) {
	requireRoot(t)
	setupTestNamespace(t)
	setupLoopback(t)

	vethLink := createVethPair(t, "testveth0")
	if err := netlink.LinkSetUp(vethLink); err != nil {
		t.Fatalf("Failed to bring up interface: %v", err)
	}
	if err := netlink.AddrAdd(vethLink, &netlink.Addr{
		IPNet: prefixIPNet(netip.MustParsePrefix("10.0.0.1/24")),
	}); err != nil {
		t.Fatalf("Failed to add address: %v", err)
	}

	// Add a custom route pointing to the loopback interface.
	// This simulates routes added by e.g. podman-network-create --route.
	loLink, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("Failed to get lo link: %v", err)
	}
	if err := netlink.RouteAdd(&netlink.Route{
		Dst:       prefixIPNet(netip.MustParsePrefix("10.88.0.0/16")),
		LinkIndex: loLink.Attrs().Index,
	}); err != nil {
		t.Fatalf("Failed to add route to lo: %v", err)
	}

	conf := &config.Config{
		XDP: config.XDP{Mode: config.XDPModeOff},
	}

	args, err := collectLinksAndRoutes(conf, false, false)
	if err != nil {
		t.Fatalf("collectLinksAndRoutes failed: %v", err)
	}

	wantLoopbackLinks := []sentryapi.LoopbackLink{
		{
			Name: "lo",
			Addresses: []netip.Prefix{
				ipv4LoopbackPrefix(1),
				netip.MustParsePrefix("::1/128"),
			},
			Routes: []sentryapi.Route{
				{
					Destination: ipv4LoopbackPrefix(0),
				},
				{
					Destination: netip.MustParsePrefix("::1/128"),
				},
				{
					Destination: netip.MustParsePrefix("10.88.0.0/16"),
				},
			},
		},
	}

	if !loopbackLinksEqual(args.LoopbackLinks, wantLoopbackLinks) {
		t.Errorf("LoopbackLinks mismatch:\ngot  %+v\nwant %+v", args.LoopbackLinks, wantLoopbackLinks)
	}

	wantFDLinks := []sentryapi.FDBasedLink{
		{
			Name:        "testveth0",
			Multicast:   true,
			MTU:         1500,
			LinkAddress: vethLink.Attrs().HardwareAddr,
			QDisc:       config.QDiscNone,
			Addresses: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.1/24"),
			},
			Routes: []sentryapi.Route{
				{
					Destination: netip.MustParsePrefix("10.0.0.0/24"),
				},
			},
		},
	}
	if !fdbasedLinksEqual(args.FDBasedLinks, wantFDLinks) {
		t.Errorf("FDBasedLinks mismatch:\ngot  %+v\nwant %+v", args.FDBasedLinks, wantFDLinks)
	}
}

func TestStopNetgoferNonChildRecycledPID(t *testing.T) {
	s := &Sandbox{
		ID:              "test-sandbox-id",
		netgoferIsChild: false,
	}
	// Set NetgoferPid to the current test process's PID (simulating a recycled PID
	// from a deserialized state.json whose process is not runsc-netgofer).
	s.NetgoferPid.Store(os.Getpid())

	s.stopNetgofer()

	if got := s.NetgoferPid.Load(); got != 0 {
		t.Errorf("s.NetgoferPid.Load() = %d, want 0", got)
	}
}

// startFakeNetgofer starts a child process standing in for netgofer and wires
// up the Sandbox bookkeeping exactly as startProxy() does.
func startFakeNetgofer(t *testing.T, s *Sandbox, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(args[0], args[1:]...)
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting fake netgofer %v: %v", args, err)
	}
	stopped := make(chan struct{})
	s.netgoferMu.Lock()
	s.NetgoferPid.Store(cmd.Process.Pid)
	s.netgoferIsChild = true
	s.netgoferStopped = stopped
	s.netgoferMu.Unlock()
	s.reapNetgoferBackground(cmd.Process.Pid, stopped)
	return cmd
}

func TestStopNetgoferChildExitsWithinGracePeriod(t *testing.T) {
	s := &Sandbox{ID: "test-sandbox-id"}
	// Hold stdin open so the child stays alive until stopNetgofer() is
	// waiting on <-stopped, then close stdin to simulate netgofer observing its
	// UDS peer closing and exiting on its own.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe(): %v", err)
	}
	defer r.Close()
	defer w.Close()

	cmd := exec.Command("/bin/cat")
	cmd.Stdin = r
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting fake netgofer: %v", err)
	}
	_ = r.Close()
	pid := cmd.Process.Pid

	stopped := make(chan struct{})
	s.netgoferMu.Lock()
	s.NetgoferPid.Store(pid)
	s.netgoferIsChild = true
	s.netgoferStopped = stopped
	s.netgoferMu.Unlock()
	s.reapNetgoferBackground(pid, stopped)

	// Close the pipe shortly after stopNetgofer() starts waiting, well within
	// netgoferGracePeriod (100ms), so stopNetgofer() deterministically enters
	// the `select { case <-stopped: ... }` block while NetgoferPid != 0.
	go func() {
		time.Sleep(10 * time.Millisecond)
		_ = w.Close()
	}()
	s.stopNetgofer()

	if got := s.NetgoferPid.Load(); got != 0 {
		t.Errorf("s.NetgoferPid.Load() = %d, want 0", got)
	}
	if err := unix.Kill(pid, 0); err != unix.ESRCH {
		t.Errorf("unix.Kill(%d, 0) = %v, want ESRCH (process should be reaped)", pid, err)
	}
}

func TestStopNetgoferChildKilledAfterGracePeriod(t *testing.T) {
	s := &Sandbox{ID: "test-sandbox-id"}
	// A netgofer that never exits on its own must be SIGKILLed.
	cmd := startFakeNetgofer(t, s, "/bin/sleep", "600")
	pid := cmd.Process.Pid

	s.stopNetgofer()

	if got := s.NetgoferPid.Load(); got != 0 {
		t.Errorf("s.NetgoferPid.Load() = %d, want 0", got)
	}
	if err := unix.Kill(pid, 0); err != unix.ESRCH {
		t.Errorf("unix.Kill(%d, 0) = %v, want ESRCH (process should have been killed and reaped)", pid, err)
	}
}

func TestDialExternalUDS(t *testing.T) {
	// The peer listens on SOCK_SEQPACKET, as an external network proxy must.
	dir := t.TempDir()
	path := filepath.Join(dir, "netproxy.sock")
	ln, err := net.Listen("unixpacket", path)
	if err != nil {
		t.Fatalf(`net.Listen("unixpacket", %q) failed: %v`, path, err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			accepted <- nil
			return
		}
		accepted <- conn
	}()

	f, err := dialExternalUDS(path)
	if err != nil {
		t.Fatalf("dialExternalUDS(%q) failed: %v", path, err)
	}
	defer f.Close()

	for _, opt := range []int{unix.SO_RCVBUF, unix.SO_SNDBUF} {
		sz, err := unix.GetsockoptInt(int(f.Fd()), unix.SOL_SOCKET, opt)
		if err != nil {
			t.Fatalf("GetsockoptInt(%d) failed: %v", opt, err)
		}
		if sz <= 0 {
			t.Errorf("GetsockoptInt(%d) = %d, want > 0", opt, sz)
		}
	}

	peer := <-accepted
	if peer == nil {
		t.Fatal("ln.Accept() failed")
	}
	defer peer.Close()

	// Message boundaries must be preserved in both directions: the sentry and
	// the external proxy exchange one IP packet per datagram.
	wantOutbound := []byte("outbound-packet")
	if _, err := f.Write(wantOutbound); err != nil {
		t.Fatalf("f.Write(%q) failed: %v", wantOutbound, err)
	}
	got := make([]byte, 64)
	n, err := peer.Read(got)
	if err != nil {
		t.Fatalf("peer.Read() failed: %v", err)
	}
	if !bytes.Equal(got[:n], wantOutbound) {
		t.Errorf("peer.Read() = %q, want %q", got[:n], wantOutbound)
	}

	wantInbound := []byte("inbound-packet")
	if _, err := peer.Write(wantInbound); err != nil {
		t.Fatalf("peer.Write(%q) failed: %v", wantInbound, err)
	}
	n, err = f.Read(got)
	if err != nil {
		t.Fatalf("f.Read() failed: %v", err)
	}
	if !bytes.Equal(got[:n], wantInbound) {
		t.Errorf("f.Read() = %q, want %q", got[:n], wantInbound)
	}
}

func TestConfigureProxyLink(t *testing.T) {
	link := sentryapi.FDBasedLink{
		Name:              "eth0",
		NumChannels:       4,
		TXChecksumOffload: true,
		RXChecksumOffload: false,
	}
	configureProxyLink(&link)
	if !link.IsProxy {
		t.Errorf("configureProxyLink() IsProxy = false, want true")
	}
	if link.NumChannels != 1 {
		t.Errorf("configureProxyLink() NumChannels = %d, want 1", link.NumChannels)
	}
	if !link.RXChecksumOffload {
		t.Errorf("configureProxyLink() RXChecksumOffload = false, want true")
	}
}

func TestDialExternalUDSRejectsStreamPeer(t *testing.T) {
	// A SOCK_STREAM peer provides no message boundaries and must be rejected by
	// the kernel with EPROTOTYPE.
	dir := t.TempDir()
	path := filepath.Join(dir, "stream.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf(`net.Listen("unix", %q) failed: %v`, path, err)
	}
	defer ln.Close()

	f, err := dialExternalUDS(path)
	if err == nil {
		_ = f.Close()
		t.Fatalf("dialExternalUDS(%q) succeeded against a SOCK_STREAM listener, want error", path)
	}
	if !errors.Is(err, unix.EPROTOTYPE) {
		t.Errorf("dialExternalUDS(%q) = %v, want EPROTOTYPE", path, err)
	}
}

func TestDialExternalUDSMissingPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "does-not-exist.sock")
	f, err := dialExternalUDS(path)
	if err == nil {
		_ = f.Close()
		t.Fatalf("dialExternalUDS(%q) succeeded for a nonexistent socket, want error", path)
	}
	if !errors.Is(err, unix.ENOENT) {
		t.Errorf("dialExternalUDS(%q) = %v, want ENOENT", path, err)
	}
}

func TestPrimaryInterface(t *testing.T) {
	testCases := []struct {
		name    string
		args    *sentryapi.CreateLinksAndRoutesArgs
		want    string
		wantErr bool
	}{
		{
			name:    "nil args",
			args:    nil,
			wantErr: true,
		},
		{
			name: "v4 gateway in fdbased",
			args: &sentryapi.CreateLinksAndRoutesArgs{
				Defaultv4Gateway: sentryapi.DefaultRoute{Name: "eth1"},
				FDBasedLinks:     []sentryapi.FDBasedLink{{Name: "eth0"}, {Name: "eth1"}},
			},
			want: "eth1",
		},
		{
			name: "v4 gateway not in fdbased rejects eth0 fallback",
			args: &sentryapi.CreateLinksAndRoutesArgs{
				Defaultv4Gateway: sentryapi.DefaultRoute{Name: "other0"},
				FDBasedLinks:     []sentryapi.FDBasedLink{{Name: "eth0"}, {Name: "eth1"}},
			},
			wantErr: true,
		},
		{
			name: "v6 gateway in fdbased",
			args: &sentryapi.CreateLinksAndRoutesArgs{
				Defaultv6Gateway: sentryapi.DefaultRoute{Name: "eth2"},
				FDBasedLinks:     []sentryapi.FDBasedLink{{Name: "eth1"}, {Name: "eth2"}},
			},
			want: "eth2",
		},
		{
			name: "v6 gateway not in fdbased rejects single link fallback",
			args: &sentryapi.CreateLinksAndRoutesArgs{
				Defaultv6Gateway: sentryapi.DefaultRoute{Name: "other0"},
				FDBasedLinks:     []sentryapi.FDBasedLink{{Name: "myif0"}},
			},
			wantErr: true,
		},
		{
			name: "v4 and v6 gateways match same fdbased link",
			args: &sentryapi.CreateLinksAndRoutesArgs{
				Defaultv4Gateway: sentryapi.DefaultRoute{Name: "eth1"},
				Defaultv6Gateway: sentryapi.DefaultRoute{Name: "eth1"},
				FDBasedLinks:     []sentryapi.FDBasedLink{{Name: "eth0"}, {Name: "eth1"}},
			},
			want: "eth1",
		},
		{
			name: "v4 and v6 gateways differ",
			args: &sentryapi.CreateLinksAndRoutesArgs{
				Defaultv4Gateway: sentryapi.DefaultRoute{Name: "eth0"},
				Defaultv6Gateway: sentryapi.DefaultRoute{Name: "eth1"},
				FDBasedLinks:     []sentryapi.FDBasedLink{{Name: "eth0"}, {Name: "eth1"}},
			},
			wantErr: true,
		},
		{
			name: "default route on a loopback link",
			args: &sentryapi.CreateLinksAndRoutesArgs{
				Defaultv4Gateway: sentryapi.DefaultRoute{Name: "lo"},
				Defaultv6Gateway: sentryapi.DefaultRoute{Name: "eth1"},
				LoopbackLinks:    []sentryapi.LoopbackLink{{Name: "lo"}},
				FDBasedLinks:     []sentryapi.FDBasedLink{{Name: "eth0"}, {Name: "eth1"}},
			},
			want: "eth1",
		},
		{
			name: "no gateway with eth0 fallback",
			args: &sentryapi.CreateLinksAndRoutesArgs{
				FDBasedLinks: []sentryapi.FDBasedLink{{Name: "eth0"}, {Name: "eth1"}},
			},
			want: "eth0",
		},
		{
			name: "single link in fdbased",
			args: &sentryapi.CreateLinksAndRoutesArgs{
				FDBasedLinks: []sentryapi.FDBasedLink{{Name: "tap0"}},
			},
			want: "tap0",
		},
		{
			name: "multiple links with no gateway and no eth0",
			args: &sentryapi.CreateLinksAndRoutesArgs{
				FDBasedLinks: []sentryapi.FDBasedLink{{Name: "tap0"}, {Name: "tap1"}},
			},
			wantErr: true,
		},
		{
			// The gateway resolves to an XDP link, which cannot be proxied over
			// UDS. primaryInterface() must reject it rather than falling back or
			// returning a name that has no corresponding FDBasedLink.
			name: "v4 gateway matches an XDP link only",
			args: &sentryapi.CreateLinksAndRoutesArgs{
				Defaultv4Gateway: sentryapi.DefaultRoute{Name: "xdp0"},
				XDPLinks:         []sentryapi.XDPLink{{Name: "xdp0"}},
				FDBasedLinks:     []sentryapi.FDBasedLink{{Name: "tap0"}, {Name: "tap1"}},
			},
			wantErr: true,
		},
		{
			// Even when eth0 is present in FDBasedLinks, a default gateway on an
			// XDP link must fail rather than silently routing default traffic
			// around the UDS proxy.
			name: "v4 gateway matches an XDP link rejects eth0 fallback",
			args: &sentryapi.CreateLinksAndRoutesArgs{
				Defaultv4Gateway: sentryapi.DefaultRoute{Name: "xdp0"},
				XDPLinks:         []sentryapi.XDPLink{{Name: "xdp0"}},
				FDBasedLinks:     []sentryapi.FDBasedLink{{Name: "eth0"}, {Name: "eth1"}},
			},
			wantErr: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := primaryInterface(tc.args)
			if (err != nil) != tc.wantErr {
				t.Fatalf("primaryInterface(%+v) error = %v, wantErr %v", tc.args, err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("primaryInterface(%+v) = %q, want %q", tc.args, got, tc.want)
			}
		})
	}
}

func TestLoopbackLinkNetgoferProxyLoopback(t *testing.T) {
	loIface, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatalf("net.InterfaceByName(\"lo\") failed: %v", err)
	}
	addrs := []net.Addr{
		prefixIPNet(netip.MustParsePrefix("127.0.0.1/8")),
		prefixIPNet(netip.MustParsePrefix("::1/128")),
	}

	baseLink, _, err := loopbackLink(&config.Config{Netgofer: config.NetgoferModeProxy}, *loIface, addrs, false)
	if err != nil {
		t.Fatalf("loopbackLink(NetgoferModeProxy) failed: %v", err)
	}
	got, _, err := loopbackLink(&config.Config{Netgofer: config.NetgoferModeProxyLoopback}, *loIface, addrs, false)
	if err != nil {
		t.Fatalf("loopbackLink(NetgoferModeProxyLoopback) failed: %v", err)
	}

	want := baseLink
	want.Addresses = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.1/32"),
		netip.MustParsePrefix("::1/128"),
	}
	want.Routes = append([]sentryapi.Route{
		{Destination: netip.MustParsePrefix("127.0.0.1/32")},
	}, baseLink.Routes[1:]...)

	if !loopbackLinksEqual([]sentryapi.LoopbackLink{got}, []sentryapi.LoopbackLink{want}) {
		t.Errorf("loopbackLink(NetgoferModeProxyLoopback) =\n%+v\nwant\n%+v", got, want)
	}
}
