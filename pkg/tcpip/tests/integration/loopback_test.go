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

package loopback_test

import (
	"bytes"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checker"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/tests/utils"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

var _ ipv6.NDPDispatcher = (*ndpDispatcher)(nil)

type ndpDispatcher struct{}

func (*ndpDispatcher) OnDuplicateAddressDetectionResult(tcpip.NICID, netip.Addr, stack.DADResult) {
}

func (*ndpDispatcher) OnOffLinkRouteUpdated(tcpip.NICID, netip.Prefix, netip.Addr, header.NDPRoutePreference) {
}

func (*ndpDispatcher) OnOffLinkRouteInvalidated(tcpip.NICID, netip.Prefix, netip.Addr) {}

func (*ndpDispatcher) OnOnLinkPrefixDiscovered(tcpip.NICID, netip.Prefix) {
}

func (*ndpDispatcher) OnOnLinkPrefixInvalidated(tcpip.NICID, netip.Prefix) {}

func (*ndpDispatcher) OnAutoGenAddress(tcpip.NICID, netip.Prefix) stack.AddressDispatcher {
	return nil
}

func (*ndpDispatcher) OnAutoGenAddressDeprecated(tcpip.NICID, netip.Prefix) {}

func (*ndpDispatcher) OnAutoGenAddressInvalidated(tcpip.NICID, netip.Prefix) {}

func (*ndpDispatcher) OnRecursiveDNSServerOption(tcpip.NICID, []netip.Addr, time.Duration) {}

func (*ndpDispatcher) OnDNSSearchListOption(tcpip.NICID, []string, time.Duration) {}

func (*ndpDispatcher) OnDHCPv6Configuration(tcpip.NICID, ipv6.DHCPv6ConfigurationFromNDPRA) {}

// TestInitialLoopbackAddresses tests that the loopback interface does not
// auto-generate a link-local address when it is brought up.
func TestInitialLoopbackAddresses(t *testing.T) {
	const nicID = 1

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocolWithOptions(ipv6.Options{
			NDPDisp:          &ndpDispatcher{},
			AutoGenLinkLocal: true,
			OpaqueIIDOpts: ipv6.OpaqueInterfaceIdentifierOptions{
				NICNameFromID: func(nicID tcpip.NICID, nicName string) string {
					t.Fatalf("should not attempt to get name for NIC with ID = %d; nicName = %s", nicID, nicName)
					return ""
				},
			},
		})},
	})
	defer s.Destroy()

	if err := s.CreateNIC(nicID, loopback.New()); err != nil {
		t.Fatalf("CreateNIC(%d, _): %s", nicID, err)
	}

	nicsInfo := s.NICInfo()
	if nicInfo, ok := nicsInfo[nicID]; !ok {
		t.Fatalf("did not find NIC with ID = %d in s.NICInfo() = %#v", nicID, nicsInfo)
	} else if got := len(nicInfo.ProtocolAddresses); got != 0 {
		t.Fatalf("got len(nicInfo.ProtocolAddresses) = %d, want = 0; nicInfo.ProtocolAddresses = %#v", got, nicInfo.ProtocolAddresses)
	}
}

// TestLoopbackAcceptAllInSubnetUDP tests that a loopback interface considers
// itself bound to all addresses in the subnet of an assigned address and UDP
// traffic is sent/received correctly.
func TestLoopbackAcceptAllInSubnetUDP(t *testing.T) {
	const (
		nicID     = 1
		localPort = 80
	)

	data := []byte{1, 2, 3, 4}

	ipv4ProtocolAddress := tcpip.ProtocolAddress{
		Protocol:          header.IPv4ProtocolNumber,
		AddressWithPrefix: utils.Ipv4Addr,
	}
	addrCopy := ipv4ProtocolAddress.AddressWithPrefix.Addr()
	ipv4Bytes := addrCopy.AsSlice()
	ipv4Bytes[len(ipv4Bytes)-1]++
	otherIPv4Address := netip.AddrFrom4([4]byte(ipv4Bytes))

	ipv6ProtocolAddress := tcpip.ProtocolAddress{
		Protocol:          header.IPv6ProtocolNumber,
		AddressWithPrefix: utils.Ipv6Addr,
	}
	addrCopy = utils.Ipv6Addr.Addr()
	ipv6Bytes := addrCopy.AsSlice()
	ipv6Bytes[len(ipv6Bytes)-1]++
	otherIPv6Address := netip.AddrFrom16([16]byte(ipv6Bytes))

	tests := []struct {
		name       string
		addAddress tcpip.ProtocolAddress
		bindAddr   netip.Addr
		dstAddr    netip.Addr
		expectRx   bool
	}{
		{
			name:       "IPv4 bind to wildcard and send to assigned address",
			addAddress: ipv4ProtocolAddress,
			dstAddr:    ipv4ProtocolAddress.AddressWithPrefix.Addr(),
			expectRx:   true,
		},
		{
			name:       "IPv4 bind to wildcard and send to other subnet-local address",
			addAddress: ipv4ProtocolAddress,
			dstAddr:    otherIPv4Address,
			expectRx:   true,
		},
		{
			name:       "IPv4 bind to wildcard send to other address",
			addAddress: ipv4ProtocolAddress,
			dstAddr:    utils.RemoteIPv4Addr,
			expectRx:   false,
		},
		{
			name:       "IPv4 bind to other subnet-local address and send to assigned address",
			addAddress: ipv4ProtocolAddress,
			bindAddr:   otherIPv4Address,
			dstAddr:    ipv4ProtocolAddress.AddressWithPrefix.Addr(),
			expectRx:   false,
		},
		{
			name:       "IPv4 bind and send to other subnet-local address",
			addAddress: ipv4ProtocolAddress,
			bindAddr:   otherIPv4Address,
			dstAddr:    otherIPv4Address,
			expectRx:   true,
		},
		{
			name:       "IPv4 bind to assigned address and send to other subnet-local address",
			addAddress: ipv4ProtocolAddress,
			bindAddr:   ipv4ProtocolAddress.AddressWithPrefix.Addr(),
			dstAddr:    otherIPv4Address,
			expectRx:   false,
		},

		{
			name:       "IPv6 bind and send to assigned address",
			addAddress: ipv6ProtocolAddress,
			bindAddr:   utils.Ipv6Addr.Addr(),
			dstAddr:    utils.Ipv6Addr.Addr(),
			expectRx:   true,
		},
		{
			name:       "IPv6 bind to wildcard and send to other subnet-local address",
			addAddress: ipv6ProtocolAddress,
			dstAddr:    otherIPv6Address,
			expectRx:   false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
			})
			defer s.Destroy()
			if err := s.CreateNIC(nicID, loopback.New()); err != nil {
				t.Fatalf("CreateNIC(%d, _): %s", nicID, err)
			}
			if err := s.AddProtocolAddress(nicID, test.addAddress, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress(%d, %+v, {}): %s", nicID, test.addAddress, err)
			}
			s.SetRouteTable([]tcpip.Route{
				{
					Destination: header.IPv4EmptySubnet,
					NIC:         nicID,
				},
				{
					Destination: header.IPv6EmptySubnet,
					NIC:         nicID,
				},
			})

			var wq waiter.Queue
			rep, err := s.NewEndpoint(udp.ProtocolNumber, test.addAddress.Protocol, &wq)
			if err != nil {
				t.Fatalf("NewEndpoint(%d, %d, _): %s", udp.ProtocolNumber, test.addAddress.Protocol, err)
			}
			defer rep.Close()

			bindAddr := tcpip.FullAddress{Addr: test.bindAddr, Port: localPort}
			if err := rep.Bind(bindAddr); err != nil {
				t.Fatalf("rep.Bind(%+v): %s", bindAddr, err)
			}

			sep, err := s.NewEndpoint(udp.ProtocolNumber, test.addAddress.Protocol, &wq)
			if err != nil {
				t.Fatalf("NewEndpoint(%d, %d, _): %s", udp.ProtocolNumber, test.addAddress.Protocol, err)
			}
			defer sep.Close()

			wopts := tcpip.WriteOptions{
				To: &tcpip.FullAddress{
					Addr: test.dstAddr,
					Port: localPort,
				},
			}
			var r bytes.Reader
			r.Reset(data)
			n, err := sep.Write(&r, wopts)
			if err != nil {
				t.Fatalf("sep.Write(_, _): %s", err)
			}
			if want := int64(len(data)); n != want {
				t.Fatalf("got sep.Write(_, _) = (%d, nil), want = (%d, nil)", n, want)
			}

			var buf bytes.Buffer
			opts := tcpip.ReadOptions{NeedRemoteAddr: true}
			if res, err := rep.Read(&buf, opts); test.expectRx {
				if err != nil {
					t.Fatalf("rep.Read(_, %#v): %s", opts, err)
				}
				if diff := cmp.Diff(tcpip.ReadResult{
					Count: buf.Len(),
					Total: buf.Len(),
					RemoteAddr: tcpip.FullAddress{
						Addr: test.addAddress.AddressWithPrefix.Addr(),
					},
				}, res,
					checker.IgnoreCmpPath("ControlMessages", "RemoteAddr.NIC", "RemoteAddr.Port"),
					cmpopts.EquateComparable(netip.Addr{}),
				); diff != "" {
					t.Errorf("rep.Read: unexpected result (-want +got):\n%s", diff)
				}
				if diff := cmp.Diff(data, buf.Bytes()); diff != "" {
					t.Errorf("got UDP payload mismatch (-want +got):\n%s", diff)
				}
			} else if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
				t.Fatalf("got rep.Read = (%v, %s) [with data %x], want = (_, %s)", res, err, buf.Bytes(), &tcpip.ErrWouldBlock{})
			}
		})
	}
}

// TestLoopbackSubnetLifetimeBoundToAddr tests that the lifetime of an address
// in a loopback interface's associated subnet is bound to the permanently bound
// address.
func TestLoopbackSubnetLifetimeBoundToAddr(t *testing.T) {
	const nicID = 1

	protoAddr := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: utils.Ipv4Addr,
	}
	addrCopy := utils.Ipv4Addr.Addr()
	addrBytes := addrCopy.AsSlice()
	addrBytes[len(addrBytes)-1]++
	otherAddr := netip.AddrFrom4([4]byte(addrBytes))

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol},
	})
	defer s.Destroy()
	if err := s.CreateNIC(nicID, loopback.New()); err != nil {
		t.Fatalf("s.CreateNIC(%d, _): %s", nicID, err)
	}
	if err := s.AddProtocolAddress(nicID, protoAddr, stack.AddressProperties{}); err != nil {
		t.Fatalf("s.AddProtocolAddress(%d, %+v, {}): %s", nicID, protoAddr, err)
	}
	s.SetRouteTable([]tcpip.Route{
		{
			Destination: header.IPv4EmptySubnet,
			NIC:         nicID,
		},
	})

	r, err := s.FindRoute(nicID, otherAddr, utils.RemoteIPv4Addr, ipv4.ProtocolNumber, false /* multicastLoop */)
	if err != nil {
		t.Fatalf("s.FindRoute(%d, %s, %s, %d, false): %s", nicID, otherAddr, utils.RemoteIPv4Addr, ipv4.ProtocolNumber, err)
	}
	defer r.Release()

	params := stack.NetworkHeaderParams{
		Protocol: 111,
		TTL:      64,
		TOS:      stack.DefaultTOS,
	}
	data := []byte{1, 2, 3, 4}
	if err := r.WritePacket(params, stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: int(r.MaxHeaderLength()),
		Payload:            buffer.MakeWithData(data),
	})); err != nil {
		t.Fatalf("r.WritePacket(%#v, _): %s", params, err)
	}

	// Removing the address should make the endpoint invalid.
	if err := s.RemoveAddress(nicID, protoAddr.AddressWithPrefix.Addr()); err != nil {
		t.Fatalf("s.RemoveAddress(%d, %s): %s", nicID, protoAddr.AddressWithPrefix.Addr(), err)
	}
	{
		err := r.WritePacket(params, stack.NewPacketBuffer(stack.PacketBufferOptions{
			ReserveHeaderBytes: int(r.MaxHeaderLength()),
			Payload:            buffer.MakeWithData(data),
		}))
		if _, ok := err.(*tcpip.ErrInvalidEndpointState); !ok {
			t.Fatalf("got r.WritePacket(%#v, _) = %s, want = %s", params, err, &tcpip.ErrInvalidEndpointState{})
		}
	}
}

// TestLoopbackAcceptAllInSubnetTCP tests that a loopback interface considers
// itself bound to all addresses in the subnet of an assigned address and TCP
// traffic is sent/received correctly.
func TestLoopbackAcceptAllInSubnetTCP(t *testing.T) {
	const (
		nicID     = 1
		localPort = 80
	)

	ipv4ProtocolAddress := tcpip.ProtocolAddress{
		Protocol:          header.IPv4ProtocolNumber,
		AddressWithPrefix: utils.Ipv4Addr,
	}
	ipv4ProtocolAddress.AddressWithPrefix = netip.PrefixFrom(ipv4ProtocolAddress.AddressWithPrefix.Addr(), 8)
	addrCopy := ipv4ProtocolAddress.AddressWithPrefix.Addr()
	ipv4Bytes := addrCopy.AsSlice()
	ipv4Bytes[len(ipv4Bytes)-1]++
	otherIPv4Address := netip.AddrFrom4([4]byte(ipv4Bytes))

	ipv6ProtocolAddress := tcpip.ProtocolAddress{
		Protocol:          header.IPv6ProtocolNumber,
		AddressWithPrefix: utils.Ipv6Addr,
	}
	addrCopy = utils.Ipv6Addr.Addr()
	ipv6Bytes := addrCopy.AsSlice()
	ipv6Bytes[len(ipv6Bytes)-1]++
	otherIPv6Address := netip.AddrFrom16([16]byte(ipv6Bytes))

	tests := []struct {
		name         string
		addAddress   tcpip.ProtocolAddress
		bindAddr     netip.Addr
		dstAddr      netip.Addr
		expectAccept bool
	}{
		{
			name:         "IPv4 bind to wildcard and send to assigned address",
			addAddress:   ipv4ProtocolAddress,
			dstAddr:      ipv4ProtocolAddress.AddressWithPrefix.Addr(),
			expectAccept: true,
		},
		{
			name:         "IPv4 bind to wildcard and send to other subnet-local address",
			addAddress:   ipv4ProtocolAddress,
			dstAddr:      otherIPv4Address,
			expectAccept: true,
		},
		{
			name:         "IPv4 bind to wildcard send to other address",
			addAddress:   ipv4ProtocolAddress,
			dstAddr:      utils.RemoteIPv4Addr,
			expectAccept: false,
		},
		{
			name:         "IPv4 bind to other subnet-local address and send to assigned address",
			addAddress:   ipv4ProtocolAddress,
			bindAddr:     otherIPv4Address,
			dstAddr:      ipv4ProtocolAddress.AddressWithPrefix.Addr(),
			expectAccept: false,
		},
		{
			name:         "IPv4 bind and send to other subnet-local address",
			addAddress:   ipv4ProtocolAddress,
			bindAddr:     otherIPv4Address,
			dstAddr:      otherIPv4Address,
			expectAccept: true,
		},
		{
			name:         "IPv4 bind to assigned address and send to other subnet-local address",
			addAddress:   ipv4ProtocolAddress,
			bindAddr:     ipv4ProtocolAddress.AddressWithPrefix.Addr(),
			dstAddr:      otherIPv4Address,
			expectAccept: false,
		},

		{
			name:         "IPv6 bind and send to assigned address",
			addAddress:   ipv6ProtocolAddress,
			bindAddr:     utils.Ipv6Addr.Addr(),
			dstAddr:      utils.Ipv6Addr.Addr(),
			expectAccept: true,
		},
		{
			name:         "IPv6 bind to wildcard and send to other subnet-local address",
			addAddress:   ipv6ProtocolAddress,
			dstAddr:      otherIPv6Address,
			expectAccept: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
			})
			defer s.Destroy()
			if err := s.CreateNIC(nicID, loopback.New()); err != nil {
				t.Fatalf("CreateNIC(%d, _): %s", nicID, err)
			}
			if err := s.AddProtocolAddress(nicID, test.addAddress, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress(%d, %+v, {}): %s", nicID, test.addAddress, err)
			}
			s.SetRouteTable([]tcpip.Route{
				{
					Destination: header.IPv4EmptySubnet,
					NIC:         nicID,
				},
				{
					Destination: header.IPv6EmptySubnet,
					NIC:         nicID,
				},
			})

			var wq waiter.Queue
			we, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
			wq.EventRegister(&we)
			defer wq.EventUnregister(&we)
			listeningEndpoint, err := s.NewEndpoint(tcp.ProtocolNumber, test.addAddress.Protocol, &wq)
			if err != nil {
				t.Fatalf("NewEndpoint(%d, %d, _): %s", tcp.ProtocolNumber, test.addAddress.Protocol, err)
			}
			defer listeningEndpoint.Close()

			bindAddr := tcpip.FullAddress{Addr: test.bindAddr, Port: localPort}
			if err := listeningEndpoint.Bind(bindAddr); err != nil {
				t.Fatalf("listeningEndpoint.Bind(%#v): %s", bindAddr, err)
			}

			if err := listeningEndpoint.Listen(1); err != nil {
				t.Fatalf("listeningEndpoint.Listen(1): %s", err)
			}

			connectingEndpoint, err := s.NewEndpoint(tcp.ProtocolNumber, test.addAddress.Protocol, &wq)
			if err != nil {
				t.Fatalf("s.NewEndpoint(%d, %d, _): %s", tcp.ProtocolNumber, test.addAddress.Protocol, err)
			}
			defer connectingEndpoint.Close()

			connectAddr := tcpip.FullAddress{
				Addr: test.dstAddr,
				Port: localPort,
			}
			{
				err := connectingEndpoint.Connect(connectAddr)
				if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
					t.Fatalf("connectingEndpoint.Connect(%#v): %s", connectAddr, err)
				}
			}

			if !test.expectAccept {
				_, _, err := listeningEndpoint.Accept(nil)
				if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
					t.Fatalf("got listeningEndpoint.Accept(nil) = %s, want = %s", err, &tcpip.ErrWouldBlock{})
				}
				return
			}

			// Wait for the listening endpoint to be "readable". That is, wait for a
			// new connection.
			<-ch
			var addr tcpip.FullAddress
			if _, _, err := listeningEndpoint.Accept(&addr); err != nil {
				t.Fatalf("listeningEndpoint.Accept(nil): %s", err)
			}
			if addr.Addr != test.addAddress.AddressWithPrefix.Addr() {
				t.Errorf("got addr.Addr = %s, want = %s", addr.Addr, test.addAddress.AddressWithPrefix.Addr())
			}
		})
	}
}

func TestExternalLoopbackTraffic(t *testing.T) {
	const (
		nicID1 = 1
		nicID2 = 2

		numPackets = 1
		ttl        = 64
	)
	ipv4Loopback := netip.AddrFrom4([4]byte{127, 0, 0, 1})

	loopbackSourcedICMPv4 := func(e *channel.Endpoint) {
		utils.RxICMPv4EchoRequest(e, ipv4Loopback, utils.Ipv4Addr.Addr(), ttl)
	}

	loopbackSourcedICMPv6 := func(e *channel.Endpoint) {
		utils.RxICMPv6EchoRequest(e, header.IPv6Loopback, utils.Ipv6Addr.Addr(), ttl)
	}

	loopbackDestinedICMPv4 := func(e *channel.Endpoint) {
		utils.RxICMPv4EchoRequest(e, utils.RemoteIPv4Addr, ipv4Loopback, ttl)
	}

	loopbackDestinedICMPv6 := func(e *channel.Endpoint) {
		utils.RxICMPv6EchoRequest(e, utils.RemoteIPv6Addr, header.IPv6Loopback, ttl)
	}

	invalidSrcAddrStat := func(s tcpip.IPStats) *tcpip.StatCounter {
		return s.InvalidSourceAddressesReceived
	}

	invalidDestAddrStat := func(s tcpip.IPStats) *tcpip.StatCounter {
		return s.InvalidDestinationAddressesReceived
	}

	tests := []struct {
		name                  string
		allowExternalLoopback bool
		forwarding            bool
		rxICMP                func(*channel.Endpoint)
		invalidAddressStat    func(tcpip.IPStats) *tcpip.StatCounter
		shouldAccept          bool
	}{
		{
			name:                  "IPv4 external loopback sourced traffic without forwarding and drop external loopback disabled",
			allowExternalLoopback: true,
			forwarding:            false,
			rxICMP:                loopbackSourcedICMPv4,
			invalidAddressStat:    invalidSrcAddrStat,
			shouldAccept:          true,
		},
		{
			name:                  "IPv4 external loopback sourced traffic without forwarding and drop external loopback enabled",
			allowExternalLoopback: false,
			forwarding:            false,
			rxICMP:                loopbackSourcedICMPv4,
			invalidAddressStat:    invalidSrcAddrStat,
			shouldAccept:          false,
		},
		{
			name:                  "IPv4 external loopback sourced traffic with forwarding and drop external loopback disabled",
			allowExternalLoopback: true,
			forwarding:            true,
			rxICMP:                loopbackSourcedICMPv4,
			invalidAddressStat:    invalidSrcAddrStat,
			shouldAccept:          true,
		},
		{
			name:                  "IPv4 external loopback sourced traffic with forwarding and drop external loopback enabled",
			allowExternalLoopback: false,
			forwarding:            true,
			rxICMP:                loopbackSourcedICMPv4,
			invalidAddressStat:    invalidSrcAddrStat,
			shouldAccept:          false,
		},
		{
			name:                  "IPv4 external loopback destined traffic without forwarding and drop external loopback disabled",
			allowExternalLoopback: true,
			forwarding:            false,
			rxICMP:                loopbackDestinedICMPv4,
			invalidAddressStat:    invalidDestAddrStat,
			shouldAccept:          false,
		},
		{
			name:                  "IPv4 external loopback destined traffic without forwarding and drop external loopback enabled",
			allowExternalLoopback: false,
			forwarding:            false,
			rxICMP:                loopbackDestinedICMPv4,
			invalidAddressStat:    invalidDestAddrStat,
			shouldAccept:          false,
		},
		{
			name:                  "IPv4 external loopback destined traffic with forwarding and drop external loopback disabled",
			allowExternalLoopback: true,
			forwarding:            true,
			rxICMP:                loopbackDestinedICMPv4,
			invalidAddressStat:    invalidDestAddrStat,
			shouldAccept:          true,
		},
		{
			name:                  "IPv4 external loopback destined traffic with forwarding and drop external loopback enabled",
			allowExternalLoopback: false,
			forwarding:            true,
			rxICMP:                loopbackDestinedICMPv4,
			invalidAddressStat:    invalidDestAddrStat,
			shouldAccept:          false,
		},

		{
			name:                  "IPv6 external loopback sourced traffic without forwarding and drop external loopback disabled",
			allowExternalLoopback: true,
			forwarding:            false,
			rxICMP:                loopbackSourcedICMPv6,
			invalidAddressStat:    invalidSrcAddrStat,
			shouldAccept:          true,
		},
		{
			name:                  "IPv6 external loopback sourced traffic without forwarding and drop external loopback enabled",
			allowExternalLoopback: false,
			forwarding:            false,
			rxICMP:                loopbackSourcedICMPv6,
			invalidAddressStat:    invalidSrcAddrStat,
			shouldAccept:          false,
		},
		{
			name:                  "IPv6 external loopback sourced traffic with forwarding and drop external loopback disabled",
			allowExternalLoopback: true,
			forwarding:            true,
			rxICMP:                loopbackSourcedICMPv6,
			invalidAddressStat:    invalidSrcAddrStat,
			shouldAccept:          true,
		},
		{
			name:                  "IPv6 external loopback sourced traffic with forwarding and drop external loopback enabled",
			allowExternalLoopback: false,
			forwarding:            true,
			rxICMP:                loopbackSourcedICMPv6,
			invalidAddressStat:    invalidSrcAddrStat,
			shouldAccept:          false,
		},
		{
			name:                  "IPv6 external loopback destined traffic without forwarding and drop external loopback disabled",
			allowExternalLoopback: true,
			forwarding:            false,
			rxICMP:                loopbackDestinedICMPv6,
			invalidAddressStat:    invalidDestAddrStat,
			shouldAccept:          false,
		},
		{
			name:                  "IPv6 external loopback destined traffic without forwarding and drop external loopback enabled",
			allowExternalLoopback: false,
			forwarding:            false,
			rxICMP:                loopbackDestinedICMPv6,
			invalidAddressStat:    invalidDestAddrStat,
			shouldAccept:          false,
		},
		{
			name:                  "IPv6 external loopback destined traffic with forwarding and drop external loopback disabled",
			allowExternalLoopback: true,
			forwarding:            true,
			rxICMP:                loopbackDestinedICMPv6,
			invalidAddressStat:    invalidDestAddrStat,
			shouldAccept:          true,
		},
		{
			name:                  "IPv6 external loopback destined traffic with forwarding and drop external loopback enabled",
			allowExternalLoopback: false,
			forwarding:            true,
			rxICMP:                loopbackDestinedICMPv6,
			invalidAddressStat:    invalidDestAddrStat,
			shouldAccept:          false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s := stack.New(stack.Options{
				NetworkProtocols: []stack.NetworkProtocolFactory{
					ipv4.NewProtocolWithOptions(ipv4.Options{
						AllowExternalLoopbackTraffic: test.allowExternalLoopback,
					}),
					ipv6.NewProtocolWithOptions(ipv6.Options{
						AllowExternalLoopbackTraffic: test.allowExternalLoopback,
					}),
				},
				TransportProtocols: []stack.TransportProtocolFactory{icmp.NewProtocol4, icmp.NewProtocol6},
			})
			defer s.Destroy()
			e := channel.New(1, header.IPv6MinimumMTU, "")
			if err := s.CreateNIC(nicID1, e); err != nil {
				t.Fatalf("CreateNIC(%d, _): %s", nicID1, err)
			}
			v4Addr := tcpip.ProtocolAddress{
				Protocol:          ipv4.ProtocolNumber,
				AddressWithPrefix: utils.Ipv4Addr,
			}
			if err := s.AddProtocolAddress(nicID1, v4Addr, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress(%d, %+v, {}): %s", nicID1, v4Addr, err)
			}
			v6Addr := tcpip.ProtocolAddress{
				Protocol:          ipv6.ProtocolNumber,
				AddressWithPrefix: utils.Ipv6Addr,
			}
			if err := s.AddProtocolAddress(nicID1, v6Addr, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress(%d, %+v, {}): %s", nicID1, v6Addr, err)
			}

			if err := s.CreateNIC(nicID2, loopback.New()); err != nil {
				t.Fatalf("CreateNIC(%d, _): %s", nicID2, err)
			}
			protocolAddrV4 := tcpip.ProtocolAddress{
				Protocol:          ipv4.ProtocolNumber,
				AddressWithPrefix: netip.PrefixFrom(ipv4Loopback, 8),
			}
			if err := s.AddProtocolAddress(nicID2, protocolAddrV4, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress(%d, %+v, {}): %s", nicID2, protocolAddrV4, err)
			}
			protocolAddrV6 := tcpip.ProtocolAddress{
				Protocol:          ipv6.ProtocolNumber,
				AddressWithPrefix: tcpip.FullPrefix(header.IPv6Loopback),
			}
			if err := s.AddProtocolAddress(nicID2, protocolAddrV6, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress(%d, %+v, {}): %s", nicID2, protocolAddrV6, err)
			}

			if test.forwarding {
				if err := s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true); err != nil {
					t.Fatalf("SetForwardingDefaultAndAllNICs(%d, true): %s", ipv4.ProtocolNumber, err)
				}
				if err := s.SetForwardingDefaultAndAllNICs(ipv6.ProtocolNumber, true); err != nil {
					t.Fatalf("SetForwardingDefaultAndAllNICs(%d, true): %s", ipv6.ProtocolNumber, err)
				}
			}

			s.SetRouteTable([]tcpip.Route{
				{
					Destination: header.IPv4EmptySubnet,
					NIC:         nicID1,
				},
				{
					Destination: header.IPv6EmptySubnet,
					NIC:         nicID1,
				},
				{
					Destination: tcpip.FullPrefix(ipv4Loopback).Masked(),
					NIC:         nicID2,
				},
				{
					Destination: tcpip.FullPrefix(header.IPv6Loopback).Masked(),
					NIC:         nicID2,
				},
			})

			stats := s.Stats().IP
			invalidAddressStat := test.invalidAddressStat(stats)
			deliveredPacketsStat := stats.PacketsDelivered
			if got := invalidAddressStat.Value(); got != 0 {
				t.Fatalf("got invalidAddressStat.Value() = %d, want = 0", got)
			}
			if got := deliveredPacketsStat.Value(); got != 0 {
				t.Fatalf("got deliveredPacketsStat.Value() = %d, want = 0", got)
			}
			test.rxICMP(e)
			var expectedInvalidPackets uint64
			if !test.shouldAccept {
				expectedInvalidPackets = numPackets
			}
			if got := invalidAddressStat.Value(); got != expectedInvalidPackets {
				t.Fatalf("got invalidAddressStat.Value() = %d, want = %d", got, expectedInvalidPackets)
			}
			if got, want := deliveredPacketsStat.Value(), numPackets-expectedInvalidPackets; got != want {
				t.Fatalf("got deliveredPacketsStat.Value() = %d, want = %d", got, want)
			}
		})
	}
}

// TestExternalLoopbackTrafficRuntimeToggle verifies that flipping the
// AllowExternalLoopbackTraffic option at runtime (the path exercised by the
// /proc/sys/net/ipv4/conf/all/route_localnet sysctl, as opposed to setting it
// once at protocol construction) actually changes whether martian
// loopback-sourced packets are accepted on a non-loopback NIC. This mirrors
// Linux, where writing net.ipv4.conf.all.route_localnet takes effect on
// subsequently received packets without restarting the stack.
func TestExternalLoopbackTrafficRuntimeToggle(t *testing.T) {
	const (
		nicID1 = 1
		nicID2 = 2
		ttl    = 64
	)
	ipv4Loopback := netip.AddrFrom4([4]byte{127, 0, 0, 1})

	// Start with the option disabled (Linux's default route_localnet=0).
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocolWithOptions(ipv4.Options{AllowExternalLoopbackTraffic: false}),
		},
		TransportProtocols: []stack.TransportProtocolFactory{icmp.NewProtocol4},
	})
	defer s.Destroy()

	e := channel.New(1, header.IPv6MinimumMTU, "")
	if err := s.CreateNIC(nicID1, e); err != nil {
		t.Fatalf("CreateNIC(%d, _): %s", nicID1, err)
	}
	v4Addr := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: utils.Ipv4Addr}
	if err := s.AddProtocolAddress(nicID1, v4Addr, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress(%d, %+v, {}): %s", nicID1, v4Addr, err)
	}
	if err := s.CreateNIC(nicID2, loopback.New()); err != nil {
		t.Fatalf("CreateNIC(%d, _): %s", nicID2, err)
	}
	loopbackAddr := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(ipv4Loopback, 8),
	}
	if err := s.AddProtocolAddress(nicID2, loopbackAddr, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress(%d, %+v, {}): %s", nicID2, loopbackAddr, err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID1},
		{Destination: tcpip.FullPrefix(ipv4Loopback).Masked(), NIC: nicID2},
	})

	stats := s.Stats().IP
	invalidSrc := stats.InvalidSourceAddressesReceived
	delivered := stats.PacketsDelivered

	rxMartian := func() {
		utils.RxICMPv4EchoRequest(e, ipv4Loopback, utils.Ipv4Addr.Addr(), ttl)
	}
	setOption := func(enable bool) {
		opt := tcpip.AllowExternalLoopbackTrafficOption(enable)
		if err := s.SetNetworkProtocolOption(ipv4.ProtocolNumber, &opt); err != nil {
			t.Fatalf("SetNetworkProtocolOption(ipv4, AllowExternalLoopbackTraffic=%t): %s", enable, err)
		}
	}

	// Disabled: the martian loopback-sourced packet is dropped.
	rxMartian()
	if got, want := invalidSrc.Value(), uint64(1); got != want {
		t.Errorf("with option disabled: InvalidSourceAddressesReceived = %d, want %d", got, want)
	}
	if got, want := delivered.Value(), uint64(0); got != want {
		t.Errorf("with option disabled: PacketsDelivered = %d, want %d", got, want)
	}

	// Enable at runtime (the sysctl path): the next packet is accepted.
	setOption(true)
	rxMartian()
	if got, want := invalidSrc.Value(), uint64(1); got != want {
		t.Errorf("after enabling: InvalidSourceAddressesReceived = %d, want %d (unchanged)", got, want)
	}
	if got, want := delivered.Value(), uint64(1); got != want {
		t.Errorf("after enabling: PacketsDelivered = %d, want %d", got, want)
	}

	// Disable again at runtime: subsequent packets are dropped once more.
	setOption(false)
	rxMartian()
	if got, want := invalidSrc.Value(), uint64(2); got != want {
		t.Errorf("after re-disabling: InvalidSourceAddressesReceived = %d, want %d", got, want)
	}
	if got, want := delivered.Value(), uint64(1); got != want {
		t.Errorf("after re-disabling: PacketsDelivered = %d, want %d (unchanged)", got, want)
	}
}

func setupIPv6LoopbackStack(externalNICID, loopbackNICID tcpip.NICID) (*stack.Stack, *channel.Endpoint, error) {
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv6.NewProtocolWithOptions(ipv6.Options{AllowExternalLoopbackTraffic: true}),
		},
		TransportProtocols: []stack.TransportProtocolFactory{icmp.NewProtocol6},
	})
	succeeded := false
	defer func() {
		if !succeeded {
			s.Destroy()
		}
	}()

	ep := channel.New(1 /* size */, header.IPv6MinimumMTU /* mtu */, "" /* linkAddr */)
	if err := s.CreateNIC(externalNICID, ep); err != nil {
		return nil, nil, fmt.Errorf("CreateNIC(%d, _): %s", externalNICID, err)
	}
	extAddr := tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: utils.Ipv6Addr}
	if err := s.AddProtocolAddress(externalNICID, extAddr, stack.AddressProperties{} /* properties */); err != nil {
		return nil, nil, fmt.Errorf("AddProtocolAddress(%d, %+v, {}): %s", externalNICID, extAddr, err)
	}
	if _, err := s.SetNICForwarding(externalNICID, ipv6.ProtocolNumber /* protocol */, true /* enabled */); err != nil {
		return nil, nil, fmt.Errorf("SetNICForwarding(%d, ipv6, true): %s", externalNICID, err)
	}

	if err := s.CreateNIC(loopbackNICID, loopback.New() /* ep */); err != nil {
		return nil, nil, fmt.Errorf("CreateNIC(%d, _): %s", loopbackNICID, err)
	}
	loAddr := tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: tcpip.FullPrefix(header.IPv6Loopback)}
	if err := s.AddProtocolAddress(loopbackNICID, loAddr, stack.AddressProperties{} /* properties */); err != nil {
		return nil, nil, fmt.Errorf("AddProtocolAddress(%d, %+v, {}): %s", loopbackNICID, loAddr, err)
	}

	s.SetRouteTable([]tcpip.Route{
		{Destination: utils.Ipv6Addr.Masked(), NIC: externalNICID},
		{Destination: tcpip.FullPrefix(header.IPv6Loopback), NIC: loopbackNICID},
	})
	succeeded = true
	return s, ep, nil
}

func verifyIPv6LoopbackTraffic(s *stack.Stack, loopbackNICID tcpip.NICID, e *channel.Endpoint, wantReachable bool) error {
	const ttl = 64
	delivered := s.Stats().IP.PacketsDelivered
	unrouteable := s.Stats().IP.Forwarding.Unrouteable
	beforeDelivered := delivered.Value()
	beforeUnrouteable := unrouteable.Value()

	// Send an ICMPv6 Echo Request to the loopback address.
	utils.RxICMPv6EchoRequest(e, utils.RemoteIPv6Addr /* src */, header.IPv6Loopback /* dst */, ttl)

	// Verify that the packet was delivered or not, as expected.
	gotDelivered := delivered.Value() - beforeDelivered
	gotUnrouteable := unrouteable.Value() - beforeUnrouteable

	r, routeErr := s.FindRoute(loopbackNICID, header.IPv6Loopback /* localAddr */, header.IPv6Loopback /* remoteAddr */, ipv6.ProtocolNumber /* netProto */, false /* multicastLoop */)
	if routeErr == nil {
		r.Release()
	}

	if !wantReachable {
		if _, ok := routeErr.(*tcpip.ErrBadLocalAddress); !ok {
			return fmt.Errorf("FindRoute = %v, want %s", routeErr, &tcpip.ErrBadLocalAddress{})
		}
		if gotDelivered != 0 || gotUnrouteable != 1 {
			return fmt.Errorf("forwarding: got (delivered=%d, unrouteable=%d), want (0, 1)", gotDelivered, gotUnrouteable)
		}
		return nil
	}

	// Want reachable.
	if routeErr != nil {
		return fmt.Errorf("FindRoute = %v, want nil", routeErr)
	}
	if gotDelivered != 1 || gotUnrouteable != 0 {
		return fmt.Errorf("forwarding: got (delivered=%d, unrouteable=%d), want (1, 0)", gotDelivered, gotUnrouteable)
	}
	return nil
}

func TestIPv6DisabledLoopback(t *testing.T) {
	const (
		externalNICID = 1
		loopbackNICID = 2
	)

	tests := []struct {
		name    string
		disable func(*stack.Stack, tcpip.NICID) tcpip.Error
		enable  func(*stack.Stack, tcpip.NICID) tcpip.Error
	}{
		{
			name:    "NIC disabled",
			disable: (*stack.Stack).DisableNIC,
			enable:  (*stack.Stack).EnableNIC,
		},
		{
			name: "IPv6 protocol disabled",
			disable: func(s *stack.Stack, id tcpip.NICID) tcpip.Error {
				return s.SetNICNetworkProtocolEnabled(id, ipv6.ProtocolNumber, false /* enabled */)
			},
			enable: func(s *stack.Stack, id tcpip.NICID) tcpip.Error {
				return s.SetNICNetworkProtocolEnabled(id, ipv6.ProtocolNumber, true /* enabled */)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, e, err := setupIPv6LoopbackStack(externalNICID, loopbackNICID)
			if err != nil {
				t.Fatalf("setupIPv6LoopbackStack(%d, %d): %v", externalNICID, loopbackNICID, err)
			}
			defer s.Destroy()

			if err := tc.enable(s, loopbackNICID); err != nil {
				t.Fatalf("enable(%d): %s", loopbackNICID, err)
			}
			if err := verifyIPv6LoopbackTraffic(s, loopbackNICID, e, true /* wantReachable */); err != nil {
				t.Errorf("verifyIPv6LoopbackTraffic(enabled): %v", err)
			}

			if err := tc.disable(s, loopbackNICID); err != nil {
				t.Fatalf("disable(%d): %s", loopbackNICID, err)
			}
			if err := verifyIPv6LoopbackTraffic(s, loopbackNICID, e, false /* wantReachable */); err != nil {
				t.Errorf("verifyIPv6LoopbackTraffic(disabled): %v", err)
			}

			if err := tc.enable(s, loopbackNICID); err != nil {
				t.Fatalf("enable(%d): %s", loopbackNICID, err)
			}
			if err := verifyIPv6LoopbackTraffic(s, loopbackNICID, e, true /* wantReachable */); err != nil {
				t.Errorf("verifyIPv6LoopbackTraffic(re-enabled): %v", err)
			}
		})
	}
}

func TestPerNICExternalIPv4LoopbackTraffic(t *testing.T) {
	const (
		proxyNICID    = 1
		regularNICID  = 2
		loopbackNICID = 3

		ttl = 64
	)
	ipv4Loopback := netip.AddrFrom4([4]byte{127, 0, 0, 1})

	for _, tc := range []struct {
		name       string
		forwarding bool
	}{
		{
			name:       "without forwarding",
			forwarding: false,
		},
		{
			name:       "with forwarding",
			forwarding: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{icmp.NewProtocol4, icmp.NewProtocol6},
			})
			defer s.Destroy()

			epProxy := channel.New(1, header.IPv6MinimumMTU, "")
			if err := s.CreateNICWithOptions(proxyNICID, epProxy, stack.NICOptions{
				AllowExternalIPv4LoopbackTraffic: true,
			}); err != nil {
				t.Fatalf("CreateNICWithOptions(%d): %s", proxyNICID, err)
			}
			for _, addr := range []tcpip.ProtocolAddress{
				{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: utils.Ipv4Addr},
				{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: utils.Ipv6Addr},
			} {
				if err := s.AddProtocolAddress(proxyNICID, addr, stack.AddressProperties{}); err != nil {
					t.Fatalf("AddProtocolAddress(%d, %+v): %s", proxyNICID, addr, err)
				}
			}

			epRegular := channel.New(1, header.IPv6MinimumMTU, "")
			if err := s.CreateNIC(regularNICID, epRegular); err != nil {
				t.Fatalf("CreateNIC(%d): %s", regularNICID, err)
			}
			if err := s.AddProtocolAddress(regularNICID, utils.Ipv4Addr1, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress(%d, %+v): %s", regularNICID, utils.Ipv4Addr1, err)
			}

			if err := s.CreateNIC(loopbackNICID, loopback.New()); err != nil {
				t.Fatalf("CreateNIC(%d): %s", loopbackNICID, err)
			}
			for _, addr := range []tcpip.ProtocolAddress{
				{
					Protocol:          ipv4.ProtocolNumber,
					AddressWithPrefix: netip.PrefixFrom(ipv4Loopback, 8),
				},
				{
					Protocol:          ipv6.ProtocolNumber,
					AddressWithPrefix: tcpip.FullPrefix(header.IPv6Loopback),
				},
			} {
				if err := s.AddProtocolAddress(loopbackNICID, addr, stack.AddressProperties{}); err != nil {
					t.Fatalf("AddProtocolAddress(%d, %+v): %s", loopbackNICID, addr, err)
				}
			}

			if tc.forwarding {
				if err := s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true); err != nil {
					t.Fatalf("SetForwardingDefaultAndAllNICs(ipv4, true): %s", err)
				}
			}

			s.SetRouteTable([]tcpip.Route{
				{Destination: utils.Ipv4Addr.Masked(), NIC: proxyNICID},
				{Destination: utils.Ipv6Addr.Masked(), NIC: proxyNICID},
				{Destination: utils.Ipv4Addr1.AddressWithPrefix.Masked(), NIC: regularNICID},
				{Destination: tcpip.FullPrefix(ipv4Loopback), NIC: loopbackNICID},
				{Destination: tcpip.FullPrefix(header.IPv6Loopback), NIC: loopbackNICID},
			})

			invalidSrc := s.Stats().IP.InvalidSourceAddressesReceived
			invalidDst := s.Stats().IP.InvalidDestinationAddressesReceived
			delivered := s.Stats().IP.PacketsDelivered

			// IPv4 loopback-sourced packet on NIC with AllowExternalIPv4LoopbackTraffic is accepted.
			beforeDelivered := delivered.Value()
			beforeInvalidSrc := invalidSrc.Value()
			utils.RxICMPv4EchoRequest(epProxy, ipv4Loopback, utils.Ipv4Addr.Addr(), ttl)
			if got, want := invalidSrc.Value()-beforeInvalidSrc, uint64(0); got != want {
				t.Errorf("proxy NIC IPv4 loopback src InvalidSourceAddressesReceived delta = %d, want %d", got, want)
			}
			if got, want := delivered.Value()-beforeDelivered, uint64(1); got != want {
				t.Errorf("proxy NIC IPv4 loopback src PacketsDelivered delta = %d, want %d", got, want)
			}

			// IPv4 loopback-destined packet on NIC with AllowExternalIPv4LoopbackTraffic bypasses martian check (delivered when forwarding is enabled).
			beforeDelivered = delivered.Value()
			beforeInvalidDst := invalidDst.Value()
			utils.RxICMPv4EchoRequest(epProxy, utils.RemoteIPv4Addr, ipv4Loopback, ttl)
			if tc.forwarding {
				if got, want := invalidDst.Value()-beforeInvalidDst, uint64(0); got != want {
					t.Errorf("proxy NIC IPv4 loopback dst (forwarding) InvalidDestinationAddressesReceived delta = %d, want %d", got, want)
				}
				if got, want := delivered.Value()-beforeDelivered, uint64(1); got != want {
					t.Errorf("proxy NIC IPv4 loopback dst (forwarding) PacketsDelivered delta = %d, want %d", got, want)
				}
			} else {
				if got, want := invalidDst.Value()-beforeInvalidDst, uint64(1); got != want {
					t.Errorf("proxy NIC IPv4 loopback dst (no forwarding) InvalidDestinationAddressesReceived delta = %d, want %d", got, want)
				}
				if got, want := delivered.Value()-beforeDelivered, uint64(0); got != want {
					t.Errorf("proxy NIC IPv4 loopback dst (no forwarding) PacketsDelivered delta = %d, want %d", got, want)
				}
			}

			// IPv6 loopback-sourced packet on the same proxy NIC is still rejected.
			beforeDelivered = delivered.Value()
			beforeInvalidSrc = invalidSrc.Value()
			utils.RxICMPv6EchoRequest(epProxy, header.IPv6Loopback, utils.Ipv6Addr.Addr(), ttl)
			if got, want := invalidSrc.Value()-beforeInvalidSrc, uint64(1); got != want {
				t.Errorf("proxy NIC IPv6 loopback src InvalidSourceAddressesReceived delta = %d, want %d", got, want)
			}
			if got, want := delivered.Value()-beforeDelivered, uint64(0); got != want {
				t.Errorf("proxy NIC IPv6 loopback src PacketsDelivered delta = %d, want %d", got, want)
			}

			// IPv4 loopback-sourced packet on a different NIC on the same stack is still rejected.
			beforeDelivered = delivered.Value()
			beforeInvalidSrc = invalidSrc.Value()
			utils.RxICMPv4EchoRequest(epRegular, ipv4Loopback, utils.Ipv4Addr1.AddressWithPrefix.Addr(), ttl)
			if got, want := invalidSrc.Value()-beforeInvalidSrc, uint64(1); got != want {
				t.Errorf("regular NIC IPv4 loopback src InvalidSourceAddressesReceived delta = %d, want %d", got, want)
			}
			if got, want := delivered.Value()-beforeDelivered, uint64(0); got != want {
				t.Errorf("regular NIC IPv4 loopback src PacketsDelivered delta = %d, want %d", got, want)
			}

			// IPv4 loopback-destined packet on a different NIC is still rejected even when forwarding is enabled.
			beforeDelivered = delivered.Value()
			beforeInvalidDst = invalidDst.Value()
			utils.RxICMPv4EchoRequest(epRegular, utils.RemoteIPv4Addr, ipv4Loopback, ttl)
			if got, want := invalidDst.Value()-beforeInvalidDst, uint64(1); got != want {
				t.Errorf("regular NIC IPv4 loopback dst InvalidDestinationAddressesReceived delta = %d, want %d", got, want)
			}
			if got, want := delivered.Value()-beforeDelivered, uint64(0); got != want {
				t.Errorf("regular NIC IPv4 loopback dst PacketsDelivered delta = %d, want %d", got, want)
			}
		})
	}
}

// newStackWithLoopbackAndEth returns a stack with a loopback NIC and an
// ethernet NIC that owns ethAddr/24, which routes everything else.
func newStackWithLoopbackAndEth(t *testing.T, ethAddr netip.Addr) *stack.Stack {
	t.Helper()
	s, _ := newStackWithLoopbackAndEthLink(t, ethAddr)
	return s
}

// newStackWithLoopbackAndEthLink is newStackWithLoopbackAndEth, and also
// returns the link endpoint of the NIC with ethAddr.
func newStackWithLoopbackAndEthLink(t *testing.T, ethAddr netip.Addr) (*stack.Stack, *channel.Endpoint) {
	t.Helper()
	const (
		loopbackNICID = 1
		ethNICID      = 2
	)
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		HandleLocal:        true,
	})
	if err := s.CreateNIC(loopbackNICID, loopback.New()); err != nil {
		t.Fatalf("CreateNIC(%d, _): %s", loopbackNICID, err)
	}
	eth := channel.New(1, header.IPv4MinimumMTU, "")
	if err := s.CreateNIC(ethNICID, eth); err != nil {
		t.Fatalf("CreateNIC(%d, _): %s", ethNICID, err)
	}
	for _, a := range []struct {
		nicID tcpip.NICID
		addr  netip.Prefix
	}{
		{loopbackNICID, netip.PrefixFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 8)},
		{ethNICID, netip.PrefixFrom(ethAddr, 24)},
	} {
		protocolAddr := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: a.addr}
		if err := s.AddProtocolAddress(a.nicID, protocolAddr, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress(%d, %+v, {}): %s", a.nicID, protocolAddr, err)
		}
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4LoopbackSubnet, NIC: loopbackNICID},
		{Destination: header.IPv4EmptySubnet, NIC: ethNICID},
	})
	return s, eth
}

// TestTransparentSocketBindsNonLocalAddress checks that only a socket with
// IP_TRANSPARENT may bind to an address that the stack does not own, as on
// Linux.
func TestTransparentSocketBindsNonLocalAddress(t *testing.T) {
	clientAddr := tcpip.FullAddress{Addr: netip.AddrFrom4([4]byte{10, 77, 0, 9}), Port: 15008}
	for _, transProto := range []tcpip.TransportProtocolNumber{tcp.ProtocolNumber, udp.ProtocolNumber} {
		t.Run(fmt.Sprintf("TransportProtocol=%d", transProto), func(t *testing.T) {
			s := newStackWithLoopbackAndEth(t, netip.AddrFrom4([4]byte{10, 0, 0, 1}))
			defer s.Destroy()
			ep, err := s.NewEndpoint(transProto, ipv4.ProtocolNumber, &waiter.Queue{})
			if err != nil {
				t.Fatalf("NewEndpoint(%d, %d, _): %s", transProto, ipv4.ProtocolNumber, err)
			}
			defer ep.Close()

			{
				err := ep.Bind(clientAddr)
				if _, ok := err.(*tcpip.ErrBadLocalAddress); !ok {
					t.Fatalf("ep.Bind(%+v) without IP_TRANSPARENT = %v, want %s", clientAddr, err, &tcpip.ErrBadLocalAddress{})
				}
			}
			ep.SocketOptions().SetTransparent(true)
			if err := ep.Bind(clientAddr); err != nil {
				t.Fatalf("ep.Bind(%+v) with IP_TRANSPARENT: %s", clientAddr, err)
			}
			if got, err := ep.GetLocalAddress(); err != nil || got.Addr != clientAddr.Addr || got.Port != clientAddr.Port {
				t.Errorf("got ep.GetLocalAddress() = (%+v, %v), want %+v", got, err, clientAddr)
			}
		})
	}
}

// TestTransparentListenerPassesTransparencyOn checks that a TCP socket that a
// transparent listener accepts is transparent too, as on Linux.
func TestTransparentListenerPassesTransparencyOn(t *testing.T) {
	serverAddr := tcpip.FullAddress{Addr: netip.AddrFrom4([4]byte{10, 0, 0, 1}), Port: 8080}
	s := newStackWithLoopbackAndEth(t, serverAddr.Addr)
	defer s.Destroy()

	var wq waiter.Queue
	we, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
	wq.EventRegister(&we)
	defer wq.EventUnregister(&we)
	listener, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint(%d, %d, _): %s", tcp.ProtocolNumber, ipv4.ProtocolNumber, err)
	}
	defer listener.Close()
	listener.SocketOptions().SetTransparent(true)
	if err := listener.Bind(serverAddr); err != nil {
		t.Fatalf("listener.Bind(%+v): %s", serverAddr, err)
	}
	if err := listener.Listen(1); err != nil {
		t.Fatalf("listener.Listen(1): %s", err)
	}

	client, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &waiter.Queue{})
	if err != nil {
		t.Fatalf("NewEndpoint(%d, %d, _): %s", tcp.ProtocolNumber, ipv4.ProtocolNumber, err)
	}
	defer client.Close()
	{
		err := client.Connect(serverAddr)
		if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
			t.Fatalf("client.Connect(%+v) = %v, want %s", serverAddr, err, &tcpip.ErrConnectStarted{})
		}
	}

	for {
		accepted, _, err := listener.Accept(nil)
		if _, ok := err.(*tcpip.ErrWouldBlock); ok {
			select {
			case <-ch:
				continue
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for the connection")
			}
		}
		if err != nil {
			t.Fatalf("listener.Accept(nil): %s", err)
		}
		defer accepted.Close()
		if !accepted.SocketOptions().GetTransparent() {
			t.Error("got accepted.SocketOptions().GetTransparent() = false, want true")
		}
		return
	}
}

// TestTransparentSocketSendsFromNonLocalAddress checks that a socket with
// IP_TRANSPARENT that is bound to the address of another host reaches a local
// socket from that address, as Istio ambient's ztunnel does to send to an
// application from the address of the original client.
func TestTransparentSocketSendsFromNonLocalAddress(t *testing.T) {
	serverAddr := tcpip.FullAddress{Addr: netip.AddrFrom4([4]byte{10, 0, 0, 1}), Port: 8080}
	clientAddr := tcpip.FullAddress{Addr: netip.AddrFrom4([4]byte{10, 77, 0, 9}), Port: 15008}
	s := newStackWithLoopbackAndEth(t, serverAddr.Addr)
	defer s.Destroy()

	var wq waiter.Queue
	we, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
	wq.EventRegister(&we)
	defer wq.EventUnregister(&we)
	server, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint(%d, %d, _): %s", udp.ProtocolNumber, ipv4.ProtocolNumber, err)
	}
	defer server.Close()
	if err := server.Bind(serverAddr); err != nil {
		t.Fatalf("server.Bind(%+v): %s", serverAddr, err)
	}

	client, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &waiter.Queue{})
	if err != nil {
		t.Fatalf("NewEndpoint(%d, %d, _): %s", udp.ProtocolNumber, ipv4.ProtocolNumber, err)
	}
	defer client.Close()
	client.SocketOptions().SetTransparent(true)
	if err := client.Bind(clientAddr); err != nil {
		t.Fatalf("client.Bind(%+v): %s", clientAddr, err)
	}
	var r bytes.Reader
	r.Reset([]byte{1, 2, 3, 4})
	if _, err := client.Write(&r, tcpip.WriteOptions{To: &serverAddr}); err != nil {
		t.Fatalf("client.Write(_, {To: %+v}): %s", serverAddr, err)
	}

	var buf bytes.Buffer
	for {
		res, err := server.Read(&buf, tcpip.ReadOptions{NeedRemoteAddr: true})
		if _, ok := err.(*tcpip.ErrWouldBlock); ok {
			select {
			case <-ch:
				continue
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for the datagram")
			}
		}
		if err != nil {
			t.Fatalf("server.Read(_, _): %s", err)
		}
		if res.RemoteAddr.Addr != clientAddr.Addr || res.RemoteAddr.Port != clientAddr.Port {
			t.Errorf("got the datagram from %+v, want %+v", res.RemoteAddr, clientAddr)
		}
		return
	}
}

// TestTransparentSourceStaysRemote checks that, while a transparent socket uses
// the address of another host as its source, a packet that another socket sends
// to that host still leaves through the NIC.
func TestTransparentSourceStaysRemote(t *testing.T) {
	serverAddr := tcpip.FullAddress{Addr: netip.AddrFrom4([4]byte{10, 0, 0, 1}), Port: 8080}
	clientAddr := tcpip.FullAddress{Addr: netip.AddrFrom4([4]byte{10, 77, 0, 9}), Port: 15008}
	s, eth := newStackWithLoopbackAndEthLink(t, serverAddr.Addr)
	defer s.Destroy()

	// A connected UDP socket keeps its route, which uses clientAddr as its
	// local address.
	transparent, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &waiter.Queue{})
	if err != nil {
		t.Fatalf("NewEndpoint(%d, %d, _): %s", udp.ProtocolNumber, ipv4.ProtocolNumber, err)
	}
	defer transparent.Close()
	transparent.SocketOptions().SetTransparent(true)
	if err := transparent.Bind(clientAddr); err != nil {
		t.Fatalf("transparent.Bind(%+v): %s", clientAddr, err)
	}
	if err := transparent.Connect(serverAddr); err != nil {
		t.Fatalf("transparent.Connect(%+v): %s", serverAddr, err)
	}

	for _, transProto := range []tcpip.TransportProtocolNumber{tcp.ProtocolNumber, udp.ProtocolNumber} {
		ordinary, err := s.NewEndpoint(transProto, ipv4.ProtocolNumber, &waiter.Queue{})
		if err != nil {
			t.Fatalf("NewEndpoint(%d, %d, _): %s", transProto, ipv4.ProtocolNumber, err)
		}
		err = ordinary.Bind(clientAddr)
		ordinary.Close()
		if _, ok := err.(*tcpip.ErrBadLocalAddress); !ok {
			t.Errorf("ordinary Bind(%+v) with a temporary source endpoint = %v, want %s", clientAddr, err, &tcpip.ErrBadLocalAddress{})
		}
	}

	other, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &waiter.Queue{})
	if err != nil {
		t.Fatalf("NewEndpoint(%d, %d, _): %s", udp.ProtocolNumber, ipv4.ProtocolNumber, err)
	}
	defer other.Close()
	to := tcpip.FullAddress{Addr: clientAddr.Addr, Port: 9999}
	var r bytes.Reader
	r.Reset([]byte{1, 2, 3, 4, 5, 6})
	if n, err := other.Write(&r, tcpip.WriteOptions{To: &to}); err != nil || n != 6 {
		t.Fatalf("other.Write(_, {To: %+v}) = %d, %v, want 6, nil", to, n, err)
	}

	pkt := eth.Read()
	if pkt == nil {
		t.Fatalf("no packet to %s left through the NIC", to.Addr)
	}
	defer pkt.DecRef()
	if got := header.IPv4(pkt.NetworkHeader().Slice()).DestinationAddress(); got != to.Addr {
		t.Errorf("got a packet to %s, want %s", got, to.Addr)
	}

	// The temporary endpoint for clientAddr must not make it a local source
	// address. A packet from the real client to another local port must still
	// be delivered while the transparent socket holds its route.
	inboundAddr := tcpip.FullAddress{Addr: serverAddr.Addr, Port: 9999}
	var inboundWQ waiter.Queue
	inboundEntry, inboundCh := waiter.NewChannelEntry(waiter.ReadableEvents)
	inboundWQ.EventRegister(&inboundEntry)
	defer inboundWQ.EventUnregister(&inboundEntry)
	inbound, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &inboundWQ)
	if err != nil {
		t.Fatalf("NewEndpoint(%d, %d, _): %s", udp.ProtocolNumber, ipv4.ProtocolNumber, err)
	}
	defer inbound.Close()
	if err := inbound.Bind(inboundAddr); err != nil {
		t.Fatalf("inbound.Bind(%+v): %s", inboundAddr, err)
	}

	const data = "inbound"
	udpSize := header.UDPMinimumSize + len(data)
	pktBytes := make([]byte, header.IPv4MinimumSize+udpSize)
	ipHdr := header.IPv4(pktBytes[:header.IPv4MinimumSize])
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(pktBytes)),
		Protocol:    uint8(udp.ProtocolNumber),
		TTL:         64,
		SrcAddr:     clientAddr.Addr,
		DstAddr:     serverAddr.Addr,
	})
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	udpHdr := header.UDP(pktBytes[header.IPv4MinimumSize : header.IPv4MinimumSize+udpSize])
	udpHdr.Encode(&header.UDPFields{
		SrcPort: clientAddr.Port,
		DstPort: inboundAddr.Port,
		Length:  uint16(udpSize),
	})
	copy(pktBytes[header.IPv4MinimumSize+header.UDPMinimumSize:], data)
	// A zero IPv4 UDP checksum is valid.
	udpHdr.SetChecksum(0)
	inboundPacket := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(pktBytes),
	})
	eth.InjectInbound(ipv4.ProtocolNumber, inboundPacket)
	inboundPacket.DecRef()

	var inboundBuf bytes.Buffer
	for {
		res, err := inbound.Read(&inboundBuf, tcpip.ReadOptions{NeedRemoteAddr: true})
		if _, ok := err.(*tcpip.ErrWouldBlock); ok {
			select {
			case <-inboundCh:
				continue
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for inbound datagram from the transparent source")
			}
		}
		if err != nil {
			t.Fatalf("inbound.Read(_, _): %s", err)
		}
		if res.RemoteAddr.Addr != clientAddr.Addr || res.RemoteAddr.Port != clientAddr.Port {
			t.Errorf("got inbound datagram from %+v, want %+v", res.RemoteAddr, clientAddr)
		}
		if got := inboundBuf.String(); got != data {
			t.Errorf("got inbound datagram %q, want %q", got, data)
		}
		return
	}
}
