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

package boot

import (
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/sentry/socket/netstack"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
)

type testUniqueIDProvider struct {
	next atomicbitops.Uint64
}

func (p *testUniqueIDProvider) UniqueID() uint64 {
	return p.next.Add(1)
}

func buildICMPv4EchoPacket(src, dst netip.Addr) []byte {
	totalLen := header.IPv4MinimumSize + header.ICMPv4MinimumSize
	buf := make([]byte, totalLen)
	icmpPkt := header.ICMPv4(buf[header.IPv4MinimumSize:])
	icmpPkt.SetType(header.ICMPv4Echo)
	icmpPkt.SetCode(header.ICMPv4UnusedCode)
	icmpPkt.SetChecksum(0)
	icmpPkt.SetChecksum(^checksum.Checksum(icmpPkt, 0))
	ip := header.IPv4(buf[:header.IPv4MinimumSize])
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		Protocol:    uint8(icmp.ProtocolNumber4),
		TTL:         64,
		SrcAddr:     src,
		DstAddr:     dst,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	return buf
}

func buildICMPv6EchoPacket(src, dst netip.Addr) []byte {
	totalLen := header.IPv6MinimumSize + header.ICMPv6MinimumSize
	buf := make([]byte, totalLen)
	icmpPkt := header.ICMPv6(buf[header.IPv6MinimumSize:])
	icmpPkt.SetType(header.ICMPv6EchoRequest)
	icmpPkt.SetCode(header.ICMPv6UnusedCode)
	icmpPkt.SetChecksum(0)
	icmpPkt.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header: icmpPkt,
		Src:    src,
		Dst:    dst,
	}))
	ip := header.IPv6(buf[:header.IPv6MinimumSize])
	ip.Encode(&header.IPv6Fields{
		PayloadLength:     header.ICMPv6MinimumSize,
		TransportProtocol: icmp.ProtocolNumber6,
		HopLimit:          64,
		SrcAddr:           src,
		DstAddr:           dst,
	})
	return buf
}

func wrapEthernetFrame(dstMAC, srcMAC tcpip.LinkAddress, proto tcpip.NetworkProtocolNumber, payload []byte) []byte {
	frame := make([]byte, header.EthernetMinimumSize+len(payload))
	header.Ethernet(frame[:header.EthernetMinimumSize]).Encode(&header.EthernetFields{
		SrcAddr: srcMAC,
		DstAddr: dstMAC,
		Type:    proto,
	})
	copy(frame[header.EthernetMinimumSize:], payload)
	return frame
}

// checkPacket writes packet to w and checks that the stack delivers it, or
// rejects its source address.
func checkPacket(
	t *testing.T,
	stats *tcpip.IPStats,
	w io.Writer,
	packet []byte,
	wantDelivered bool,
) {
	t.Helper()
	delivered, invalidSrc := stats.PacketsDelivered, stats.InvalidSourceAddressesReceived
	beforeDelivered, beforeInvalidSrc := delivered.Value(), invalidSrc.Value()
	if _, err := w.Write(packet); err != nil {
		t.Fatalf("Write: %v", err)
	}
	for delivered.Value() == beforeDelivered && invalidSrc.Value() == beforeInvalidSrc {
		time.Sleep(5 * time.Millisecond)
	}
	wantDeliveredDelta, wantInvalidSrcDelta := uint64(0), uint64(1)
	if wantDelivered {
		wantDeliveredDelta, wantInvalidSrcDelta = 1, 0
	}
	if got := delivered.Value() - beforeDelivered; got != wantDeliveredDelta {
		t.Errorf("PacketsDelivered delta = %d, want %d", got, wantDeliveredDelta)
	}
	if got := invalidSrc.Value() - beforeInvalidSrc; got != wantInvalidSrcDelta {
		t.Errorf("InvalidSourceAddressesReceived delta = %d, want %d", got, wantInvalidSrcDelta)
	}
}

func TestReceiveBufferLimitFollowsMemory(t *testing.T) {
	defer func(mem uint64) { usage.MaximumTotalMemoryBytes = mem }(usage.MaximumTotalMemoryBytes)
	for _, tc := range []struct {
		mem  uint64
		want int
	}{
		{mem: 0, want: tcp.MaxReceiveBufferSize},
		{mem: 256 << 20, want: tcp.MaxBufferSize},
		{mem: 1 << 30, want: 8 << 20},
		{mem: 64 << 30, want: tcp.MaxReceiveBufferSize},
	} {
		usage.MaximumTotalMemoryBytes = tc.mem
		creator := &sandboxNetstackCreator{
			clock: tcpip.NewStdClock(),
			uid:   &testUniqueIDProvider{},
		}
		inetStack, err := creator.CreateStack()
		if err != nil {
			t.Fatalf("CreateStack(): %v", err)
		}
		s := inetStack.(*netstack.Stack).Stack
		var opt tcpip.TCPReceiveBufferSizeRangeOption
		if err := s.TransportProtocolOption(tcp.ProtocolNumber, &opt); err != nil {
			t.Fatalf("TransportProtocolOption(%d, &%T): %s", tcp.ProtocolNumber, opt, err)
		}
		s.Destroy()
		if opt.Max != tc.want {
			t.Errorf("with %d bytes of memory, receive buffer limit = %d, want %d", tc.mem, opt.Max, tc.want)
		}
	}
}

func TestCreateLinksAndRoutesExternalLoopback(t *testing.T) {
	proxyIPv4 := netip.AddrFrom4([4]byte{10, 0, 0, 2})
	proxyIPv6 := netip.AddrFrom16([16]byte{0: 0xfd, 15: 0x2})
	ethIPv4 := netip.AddrFrom4([4]byte{192, 168, 1, 2})
	loopbackIPv4 := netip.AddrFrom4([4]byte{127, 0, 0, 11})
	ethMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	peerMAC := tcpip.LinkAddress([]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02})

	for _, tc := range []struct {
		name                         string
		allowExternalLoopbackTraffic bool
	}{
		{
			name:                         "enabled",
			allowExternalLoopbackTraffic: true,
		},
		{
			name:                         "disabled",
			allowExternalLoopbackTraffic: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			creator := &sandboxNetstackCreator{
				clock: tcpip.NewStdClock(),
				uid:   &testUniqueIDProvider{},
			}
			inetStack, err := creator.CreateStack()
			if err != nil {
				t.Fatalf("CreateStack(): %v", err)
			}
			s := inetStack.(*netstack.Stack).Stack
			defer s.Destroy()

			proxyFDs, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
			if err != nil {
				t.Fatalf("Socketpair(proxy): %v", err)
			}
			proxyEPFile := os.NewFile(uintptr(proxyFDs[0]), "proxy-ep")
			proxyPeerFile := os.NewFile(uintptr(proxyFDs[1]), "proxy-peer")
			defer proxyEPFile.Close()
			defer proxyPeerFile.Close()

			ethFDs, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
			if err != nil {
				t.Fatalf("Socketpair(eth0): %v", err)
			}
			ethEPFile := os.NewFile(uintptr(ethFDs[0]), "eth0-ep")
			ethPeerFile := os.NewFile(uintptr(ethFDs[1]), "eth0-peer")
			defer ethEPFile.Close()
			defer ethPeerFile.Close()

			n := &Network{Stack: s}
			args := &sentryapi.CreateLinksAndRoutesArgs{
				FilePayload: urpc.FilePayload{
					Files: []*os.File{proxyEPFile, ethEPFile},
				},
				FDBasedLinks: []sentryapi.FDBasedLink{
					{
						Name: "proxy",
						MTU:  1500,
						Addresses: []netip.Prefix{
							netip.PrefixFrom(proxyIPv4, 24),
							netip.PrefixFrom(proxyIPv6, 64),
						},
						NumChannels:   1,
						IsPacket:      []bool{false},
						PreConfigured: true,
						IsProxy:       true,
					},
					{
						Name:        "eth0",
						MTU:         1500,
						LinkAddress: ethMAC,
						Addresses: []netip.Prefix{
							netip.PrefixFrom(ethIPv4, 24),
						},
						NumChannels:   1,
						IsPacket:      []bool{false},
						PreConfigured: true,
						IsProxy:       false,
					},
				},
				AllowExternalLoopbackTraffic: tc.allowExternalLoopbackTraffic,
			}
			if err := n.CreateLinksAndRoutes(args, nil); err != nil {
				t.Fatalf("CreateLinksAndRoutes(): %v", err)
			}

			// Stack-wide IPv4 AllowExternalLoopbackTrafficOption must remain false
			// even when AllowExternalLoopbackTraffic is enabled for the UDS proxy.
			var opt tcpip.AllowExternalLoopbackTrafficOption
			if err := s.NetworkProtocolOption(ipv4.ProtocolNumber, &opt); err != nil {
				t.Fatalf("NetworkProtocolOption(ipv4, AllowExternalLoopbackTrafficOption): %v", err)
			}
			if bool(opt) {
				t.Errorf("stack-wide IPv4 AllowExternalLoopbackTrafficOption = true, want false")
			}

			stats := s.Stats().IP
			// The option decides about an IPv4 loopback source on the proxy link.
			checkPacket(t, &stats, proxyPeerFile, buildICMPv4EchoPacket(loopbackIPv4, proxyIPv4), tc.allowExternalLoopbackTraffic)
			// An IPv6 loopback source is always rejected.
			checkPacket(t, &stats, proxyPeerFile, buildICMPv6EchoPacket(header.IPv6Loopback, proxyIPv6), false /* wantDelivered */)
			// So is an IPv4 loopback source on another link.
			checkPacket(t, &stats, ethPeerFile, wrapEthernetFrame(
				tcpip.LinkAddress(ethMAC),
				peerMAC,
				header.IPv4ProtocolNumber,
				buildICMPv4EchoPacket(loopbackIPv4, ethIPv4),
			), false /* wantDelivered */)
		})
	}
}
