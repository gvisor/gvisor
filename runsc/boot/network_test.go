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
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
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
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/config"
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

func waitForStatIncrement(t *testing.T, name string, stat *tcpip.StatCounter, baseline uint64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if stat.Value() >= baseline+1 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s to increment from %d (got %d)", name, baseline, stat.Value())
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

			invalidSrc := s.Stats().IP.InvalidSourceAddressesReceived
			delivered := s.Stats().IP.PacketsDelivered

			// 1. IPv4 loopback-sourced packet on the proxy link.
			beforeDelivered := delivered.Value()
			beforeInvalidSrc := invalidSrc.Value()
			v4ProxyPkt := buildICMPv4EchoPacket(loopbackIPv4, proxyIPv4)
			if _, err := proxyPeerFile.Write(v4ProxyPkt); err != nil {
				t.Fatalf("proxyPeerFile.Write(v4): %v", err)
			}
			if tc.allowExternalLoopbackTraffic {
				waitForStatIncrement(t, "PacketsDelivered", delivered, beforeDelivered)
				if got := invalidSrc.Value() - beforeInvalidSrc; got != 0 {
					t.Errorf("proxy IPv4 loopback src InvalidSourceAddressesReceived delta = %d, want 0", got)
				}
			} else {
				waitForStatIncrement(t, "InvalidSourceAddressesReceived", invalidSrc, beforeInvalidSrc)
				if got := delivered.Value() - beforeDelivered; got != 0 {
					t.Errorf("proxy IPv4 loopback src PacketsDelivered delta = %d, want 0", got)
				}
			}

			// 2. IPv6 loopback-sourced packet on the proxy link must always be rejected.
			beforeDelivered = delivered.Value()
			beforeInvalidSrc = invalidSrc.Value()
			v6ProxyPkt := buildICMPv6EchoPacket(header.IPv6Loopback, proxyIPv6)
			if _, err := proxyPeerFile.Write(v6ProxyPkt); err != nil {
				t.Fatalf("proxyPeerFile.Write(v6): %v", err)
			}
			waitForStatIncrement(t, "InvalidSourceAddressesReceived", invalidSrc, beforeInvalidSrc)
			if got := delivered.Value() - beforeDelivered; got != 0 {
				t.Errorf("proxy IPv6 loopback src PacketsDelivered delta = %d, want 0", got)
			}

			// 3. IPv4 loopback-sourced packet on an extra non-proxy link must always be rejected.
			beforeDelivered = delivered.Value()
			beforeInvalidSrc = invalidSrc.Value()
			v4EthFrame := wrapEthernetFrame(
				tcpip.LinkAddress(ethMAC),
				peerMAC,
				header.IPv4ProtocolNumber,
				buildICMPv4EchoPacket(loopbackIPv4, ethIPv4),
			)
			if _, err := ethPeerFile.Write(v4EthFrame); err != nil {
				t.Fatalf("ethPeerFile.Write(v4): %v", err)
			}
			waitForStatIncrement(t, "InvalidSourceAddressesReceived", invalidSrc, beforeInvalidSrc)
			if got := delivered.Value() - beforeDelivered; got != 0 {
				t.Errorf("eth0 IPv4 loopback src PacketsDelivered delta = %d, want 0", got)
			}
		})
	}
}

func closeFile(t *testing.T, f *os.File) {
	t.Helper()
	if err := f.Close(); err != nil {
		t.Errorf("closing %s: %v", f.Name(), err)
	}
}

// TestPCAPClosedOnQDiscError checks that a link closes its PCAP file if its
// queueing discipline cannot be created.
func TestPCAPClosedOnQDiscError(t *testing.T) {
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

	pcapReader, pcapWriter, err := os.Pipe()
	if err != nil {
		t.Fatalf("Pipe(): %v", err)
	}
	defer closeFile(t, pcapReader)
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		closeFile(t, pcapWriter)
		t.Fatalf("Socketpair(): %v", err)
	}
	ep := os.NewFile(uintptr(fds[0]), "eth0")
	defer closeFile(t, ep)
	peer := os.NewFile(uintptr(fds[1]), "eth0-peer")
	defer closeFile(t, peer)

	args := &sentryapi.CreateLinksAndRoutesArgs{
		PCAP: true,
		FDBasedLinks: []sentryapi.FDBasedLink{{
			Name:        "eth0",
			MTU:         1500,
			LinkAddress: net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x01},
			NumChannels: 1,
			QDisc:       config.QDiscTBF,
			TBFRate:     1,
			// Too small for a packet.
			TBFBurst: 1,
		}},
		FilePayload: urpc.FilePayload{Files: []*os.File{ep, pcapWriter}},
	}
	n := &Network{Stack: s}
	createErr := n.CreateLinksAndRoutes(args, nil)
	closeFile(t, pcapWriter)
	if createErr == nil {
		t.Fatal("CreateLinksAndRoutes() succeeded, want an error")
	}
	// The link was never attached to the stack, so nothing can still write.
	pfds := []unix.PollFd{{Fd: int32(pcapReader.Fd())}}
	if _, err := unix.Poll(pfds, 0); err != nil {
		t.Fatalf("Poll(): %v", err)
	}
	if got, want := pfds[0].Revents, int16(unix.POLLHUP); got != want {
		t.Errorf("events of the PCAP pipe = %#x, want %#x: the PCAP file is still open", got, want)
	}
}

// TestPCAPMultipleLinks checks that all links write to the PCAP file that
// follows their FDs, that the file has a single header, and that the links close
// it when the stack is destroyed.
func TestPCAPMultipleLinks(t *testing.T) {
	// The file header starts with the magic number, a record header with the
	// time in seconds.
	const (
		pcapMagic            = 0xa1b2c3d4
		pcapHeaderSize       = 24
		pcapRecordHeaderSize = 16
		pcapRecordLenOffset  = 8
	)

	creator := &sandboxNetstackCreator{
		clock: tcpip.NewStdClock(),
		uid:   &testUniqueIDProvider{},
	}
	inetStack, err := creator.CreateStack()
	if err != nil {
		t.Fatalf("CreateStack(): %v", err)
	}
	s := inetStack.(*netstack.Stack).Stack

	// A pipe lets the test block until a record arrives.
	pcapReader, pcapWriter, err := os.Pipe()
	if err != nil {
		t.Fatalf("Pipe(): %v", err)
	}
	defer closeFile(t, pcapReader)
	var linkEPs []stack.LinkEndpoint
	func() {
		defer closeFile(t, pcapWriter)
		// The links write to the pipe until the stack is destroyed.
		defer s.Destroy()

		args := &sentryapi.CreateLinksAndRoutesArgs{PCAP: true}
		type testLink struct {
			name   string
			peer   *os.File
			packet []byte
		}
		var links []testLink
		// Three links, so that counting one FD too many for each link runs past the
		// end of the FDs.
		for i, name := range []string{"eth0", "eth1", "eth2"} {
			fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
			if err != nil {
				t.Fatalf("Socketpair(%s): %v", name, err)
			}
			ep := os.NewFile(uintptr(fds[0]), name)
			defer closeFile(t, ep)
			peer := os.NewFile(uintptr(fds[1]), name+"-peer")
			defer closeFile(t, peer)

			subnet := byte(i + 1)
			addr := netip.AddrFrom4([4]byte{192, 168, subnet, 1})
			peerAddr := netip.AddrFrom4([4]byte{192, 168, subnet, 2})
			mac := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, subnet, 0x01}
			peerMAC := tcpip.LinkAddress([]byte{0x02, 0x00, 0x00, 0x00, subnet, 0x02})
			args.FilePayload.Files = append(args.FilePayload.Files, ep)
			args.FDBasedLinks = append(args.FDBasedLinks, sentryapi.FDBasedLink{
				Name:        name,
				MTU:         1500,
				LinkAddress: mac,
				Addresses:   []netip.Prefix{netip.PrefixFrom(addr, 24)},
				NumChannels: 1,
			})
			links = append(links, testLink{
				name:   name,
				peer:   peer,
				packet: wrapEthernetFrame(tcpip.LinkAddress(mac), peerMAC, header.IPv4ProtocolNumber, buildICMPv4EchoPacket(peerAddr, addr)),
			})
		}
		args.FilePayload.Files = append(args.FilePayload.Files, pcapWriter)

		cm := &containerManager{l: &Loader{}}
		if err := cm.SetNetworkArgs(args, nil); err != nil {
			t.Fatalf("SetNetworkArgs(): %v", err)
		}
		var networkArgs sentryapi.CreateLinksAndRoutesArgs
		if err := cm.GetNetworkConfig(nil, &networkArgs); err != nil {
			t.Fatalf("GetNetworkConfig(): %v", err)
		}
		for _, f := range networkArgs.FilePayload.Files {
			defer closeFile(t, f)
		}
		n := &Network{Stack: s}
		if err := n.CreateLinksAndRoutes(&networkArgs, nil); err != nil {
			t.Fatalf("CreateLinksAndRoutes(): %v", err)
		}
		for _, link := range links {
			linkEPs = append(linkEPs, s.GetLinkEndpointByName(link.name))
		}

		var pcapHeader [pcapHeaderSize]byte
		if _, err := io.ReadFull(pcapReader, pcapHeader[:]); err != nil {
			t.Fatalf("reading the PCAP header: %v", err)
		}
		if got := binary.LittleEndian.Uint32(pcapHeader[:]); got != pcapMagic {
			t.Fatalf("PCAP magic number = %#x, want %#x", got, pcapMagic)
		}
		for _, link := range links {
			if _, err := link.peer.Write(link.packet); err != nil {
				t.Fatalf("writing to the peer of %s: %v", link.name, err)
			}
			// The stack also sends packets of its own, such as echo replies.
			for {
				var recordHeader [pcapRecordHeaderSize]byte
				if _, err := io.ReadFull(pcapReader, recordHeader[:]); err != nil {
					t.Fatalf("reading a PCAP record header for %s: %v", link.name, err)
				}
				if binary.LittleEndian.Uint32(recordHeader[:]) == pcapMagic {
					t.Fatal("the PCAP file has a second header")
				}
				record := make([]byte, binary.LittleEndian.Uint32(recordHeader[pcapRecordLenOffset:]))
				if _, err := io.ReadFull(pcapReader, record); err != nil {
					t.Fatalf("reading a PCAP record for %s: %v", link.name, err)
				}
				if bytes.Equal(record, link.packet[header.EthernetMinimumSize:]) {
					break
				}
			}
		}
	}()

	// The end of the pipe is reached only if nothing holds the capture open. Wait
	// for it: Destroy does not wait for neighbor probes that are being sent.
	if _, err := io.Copy(io.Discard, pcapReader); err != nil {
		t.Errorf("reading the PCAP file to its end: %v", err)
	}
	// The garbage collector must not close a file that a link left open.
	runtime.KeepAlive(linkEPs)
}
