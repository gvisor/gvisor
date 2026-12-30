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

package fragmentation_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	nicID = 1
	port  = 80
	mtu   = header.IPv6MinimumMTU

	// payloadSize is larger than mtu so that a datagram has two fragments.
	payloadSize = 2000
)

var ipVersions = []struct {
	name         string
	proto        tcpip.NetworkProtocolNumber
	senderAddr   netip.Addr
	receiverAddr netip.Addr
}{
	{
		name:         "IPv4",
		proto:        header.IPv4ProtocolNumber,
		senderAddr:   netip.MustParseAddr("192.0.2.1"),
		receiverAddr: netip.MustParseAddr("192.0.2.2"),
	},
	{
		name:         "IPv6",
		proto:        header.IPv6ProtocolNumber,
		senderAddr:   netip.MustParseAddr("2001:db8::1"),
		receiverAddr: netip.MustParseAddr("2001:db8::2"),
	},
}

// host is a stack with one NIC and one UDP endpoint. The test moves the packets
// between the NICs of two hosts.
type host struct {
	proto tcpip.NetworkProtocolNumber
	stack *stack.Stack
	link  *channel.Endpoint
	udp   tcpip.Endpoint
}

// newHost returns a host with the address addr. caps are the checksum offloads of
// its NIC.
func newHost(t *testing.T, proto tcpip.NetworkProtocolNumber, addr netip.Addr, caps stack.LinkEndpointCapabilities) *host {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	t.Cleanup(s.Destroy)

	link := channel.New(2 /* size */, mtu, "" /* linkAddr */)
	link.LinkEPCapabilities = caps
	if err := s.CreateNIC(nicID, link); err != nil {
		t.Fatalf("CreateNIC(%d, _): %s", nicID, err)
	}
	protocolAddr := tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: tcpip.FullPrefix(addr)}
	if err := s.AddProtocolAddress(nicID, protocolAddr, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress(%d, %+v, {}): %s", nicID, protocolAddr, err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	var wq waiter.Queue
	ep, err := s.NewEndpoint(udp.ProtocolNumber, proto, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint(%d, %d, _): %s", udp.ProtocolNumber, proto, err)
	}
	t.Cleanup(ep.Close)
	if err := ep.Bind(tcpip.FullAddress{Port: port}); err != nil {
		t.Fatalf("Bind(port %d): %s", port, err)
	}
	return &host{proto: proto, stack: s, link: link, udp: ep}
}

// send sends payload to addr and returns the two fragments.
func (h *host) send(t *testing.T, addr netip.Addr, payload []byte) (first, last []byte) {
	t.Helper()
	to := tcpip.FullAddress{Addr: addr, Port: port}
	if _, err := h.udp.Write(bytes.NewReader(payload), tcpip.WriteOptions{To: &to}); err != nil {
		t.Fatalf("Write(%d bytes): %s", len(payload), err)
	}

	fragments := readPackets(h.link)
	if len(fragments) != 2 {
		t.Fatalf("got %d fragments, want 2", len(fragments))
	}
	return fragments[0], fragments[1]
}

// readPackets returns the packets that a stack sent on link.
func readPackets(link *channel.Endpoint) [][]byte {
	var packets [][]byte
	for pkt := link.Read(); pkt != nil; pkt = link.Read() {
		view := pkt.ToView()
		packets = append(packets, bytes.Clone(view.AsSlice()))
		view.Release()
		pkt.DecRef()
	}
	return packets
}

// setFragmentID replaces the ID in fragments so that a test controls which
// datagrams have the same one.
func setFragmentID(proto tcpip.NetworkProtocolNumber, id uint16, fragments ...[]byte) {
	for _, fragment := range fragments {
		switch proto {
		case header.IPv4ProtocolNumber:
			ip := header.IPv4(fragment)
			ip.SetID(id)
			ip.SetChecksum(0)
			ip.SetChecksum(^ip.CalculateChecksum())
		case header.IPv6ProtocolNumber:
			// The ID is in the last 4 bytes of the fragment extension header, which
			// follows the fixed header.
			binary.BigEndian.PutUint32(fragment[header.IPv6MinimumSize+4:], uint32(id))
		}
	}
}

// receive delivers packets to the NIC of h.
func (h *host) receive(packets ...[]byte) {
	for _, p := range packets {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
		h.link.InjectInbound(h.proto, pkt)
		pkt.DecRef()
	}
}

// read returns the next datagram that the UDP endpoint received, or nil if there
// is none.
func (h *host) read(t *testing.T) []byte {
	t.Helper()
	var payload bytes.Buffer
	if _, err := h.udp.Read(&payload, tcpip.ReadOptions{}); err != nil {
		if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
			t.Fatalf("Read(): %s", err)
		}
		return nil
	}
	return payload.Bytes()
}

// TestReassembledDatagramChecksum checks that a stack verifies the checksum of a
// datagram after reassembly, even if its NIC has RX checksum offload.
//
// Two datagrams have the same fragment ID, and each of them loses one fragment.
// The two other fragments fit together, but the checksum of the result is wrong.
func TestReassembledDatagramChecksum(t *testing.T) {
	for _, ip := range ipVersions {
		t.Run(ip.name, func(t *testing.T) {
			sender := newHost(t, ip.proto, ip.senderAddr, 0 /* caps */)
			receiver := newHost(t, ip.proto, ip.receiverAddr, stack.CapabilityRXChecksumOffload)

			payloadA := bytes.Repeat([]byte("A"), payloadSize)
			payloadB := bytes.Repeat([]byte("B"), payloadSize)
			firstA, _ := sender.send(t, ip.receiverAddr, payloadA)
			firstB, lastB := sender.send(t, ip.receiverAddr, payloadB)
			setFragmentID(ip.proto, 1, firstA, firstB, lastB)

			// The start of A and the end of B: a datagram that nobody sent.
			receiver.receive(firstA, lastB)
			if got := receiver.read(t); got != nil {
				t.Errorf("received a datagram with %d bytes of A and %d bytes of B, want no datagram", bytes.Count(got, []byte("A")), bytes.Count(got, []byte("B")))
			}
			if got := receiver.stack.Stats().UDP.ChecksumErrors.Value(); got != 1 {
				t.Errorf("got UDP.ChecksumErrors = %d, want 1", got)
			}

			// Both fragments of B, with the same ID as before: a valid datagram.
			receiver.receive(firstB, lastB)
			if got := receiver.read(t); !bytes.Equal(got, payloadB) {
				t.Errorf("received %d bytes that are not equal to the %d bytes of B", len(got), len(payloadB))
			}
		})
	}
}

// TestFragmentedDatagramChecksum checks that a stack calculates the checksum of a
// datagram that it sends in fragments, even if its NIC has TX checksum offload.
// The fragments must be the same as without the offload.
func TestFragmentedDatagramChecksum(t *testing.T) {
	for _, ip := range ipVersions {
		t.Run(ip.name, func(t *testing.T) {
			payload := bytes.Repeat([]byte("A"), payloadSize)

			sender := newHost(t, ip.proto, ip.senderAddr, 0 /* caps */)
			wantFirst, wantLast := sender.send(t, ip.receiverAddr, payload)

			offloadSender := newHost(t, ip.proto, ip.senderAddr, stack.CapabilityTXChecksumOffload)
			gotFirst, gotLast := offloadSender.send(t, ip.receiverAddr, payload)
			setFragmentID(ip.proto, 1, wantFirst, wantLast, gotFirst, gotLast)

			if !bytes.Equal(gotFirst, wantFirst) {
				t.Errorf("first fragment with TX checksum offload is different:\ngot  %x\nwant %x", gotFirst[:64], wantFirst[:64])
			}
			if !bytes.Equal(gotLast, wantLast) {
				t.Errorf("last fragment with TX checksum offload is different")
			}
		})
	}
}

// TestFragmentedDatagramID checks that the fragments of an IPv4 datagram have the
// same ID, and that it is not the same for all datagrams. If it is, a receiver
// cannot tell the fragments of different datagrams apart.
//
// IPv4 packets with DF have the ID 0 if they are not sent in fragments, and the
// endpoint sets DF by default.
func TestFragmentedDatagramID(t *testing.T) {
	sender := newHost(t, header.IPv4ProtocolNumber, netip.MustParseAddr("192.0.2.1"), 0 /* caps */)

	// IDs are random, so two datagrams can have the same one. It is very unlikely
	// that all of these datagrams have the same one.
	const datagrams = 10
	ids := make(map[uint16]struct{})
	for i := 0; i < datagrams; i++ {
		first, last := sender.send(t, netip.MustParseAddr("192.0.2.2"), make([]byte, payloadSize))
		firstID, lastID := header.IPv4(first).ID(), header.IPv4(last).ID()
		if firstID != lastID {
			t.Errorf("datagram %d: the fragments have the IDs %d and %d, want equal IDs", i, firstID, lastID)
		}
		ids[firstID] = struct{}{}
	}
	if len(ids) == 1 {
		for id := range ids {
			t.Errorf("all %d datagrams have the ID %d, want different IDs", datagrams, id)
		}
	}
}

// TestFragmentedRawDatagramChecksum checks that a stack does not change the
// checksum of a datagram from a raw socket when it sends the datagram in
// fragments. The application can write a wrong checksum on purpose.
func TestFragmentedRawDatagramChecksum(t *testing.T) {
	const wrongChecksum = 0xdead
	for _, ip := range ipVersions {
		for _, headerIncluded := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/headerIncluded=%t", ip.name, headerIncluded), func(t *testing.T) {
				sender := newHost(t, ip.proto, ip.senderAddr, stack.CapabilityTXChecksumOffload)
				r, err := sender.stack.FindRoute(nicID, ip.senderAddr, ip.receiverAddr, ip.proto, false /* multicastLoop */)
				if err != nil {
					t.Fatalf("FindRoute(): %s", err)
				}
				defer r.Release()

				datagram := make([]byte, header.UDPMinimumSize+payloadSize)
				header.UDP(datagram).Encode(&header.UDPFields{
					SrcPort:  port,
					DstPort:  port,
					Length:   uint16(len(datagram)),
					Checksum: wrongChecksum,
				})
				packet := datagram
				if headerIncluded {
					packet = append(ipHeader(ip.proto, ip.senderAddr, ip.receiverAddr, len(datagram)), datagram...)
				}
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
					ReserveHeaderBytes: int(r.MaxHeaderLength()),
					Payload:            buffer.MakeWithData(packet),
				})
				defer pkt.DecRef()
				if headerIncluded {
					err = r.WriteHeaderIncludedPacket(pkt)
				} else {
					err = r.WritePacket(stack.NetworkHeaderParams{Protocol: udp.ProtocolNumber, TTL: 64}, pkt)
				}
				if err != nil {
					t.Fatalf("writing the packet: %s", err)
				}

				fragments := readPackets(sender.link)
				if len(fragments) != 2 {
					t.Fatalf("got %d fragments, want 2", len(fragments))
				}
				if got := header.UDP(ipPayload(ip.proto, fragments[0])).Checksum(); got != wrongChecksum {
					t.Errorf("got checksum %#x, want %#x", got, wrongChecksum)
				}
			})
		}
	}
}

// TestForwardedDatagramChecksum checks that a datagram without a valid checksum
// gets one when a stack forwards it in fragments. A link endpoint with TX
// checksum offload on the same host can send such a datagram. Only IPv4 routers
// fragment packets.
func TestForwardedDatagramChecksum(t *testing.T) {
	const outNICID = 2
	src, dst := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1")
	router := newHost(t, header.IPv4ProtocolNumber, netip.MustParseAddr("192.0.2.2"), stack.CapabilityRXChecksumOffload)
	out := channel.New(2 /* size */, mtu, "" /* linkAddr */)
	out.LinkEPCapabilities = stack.CapabilityTXChecksumOffload
	if err := router.stack.CreateNIC(outNICID, out); err != nil {
		t.Fatalf("CreateNIC(%d, _): %s", outNICID, err)
	}
	outAddr := tcpip.ProtocolAddress{Protocol: header.IPv4ProtocolNumber, AddressWithPrefix: netip.MustParsePrefix("198.51.100.2/24")}
	if err := router.stack.AddProtocolAddress(outNICID, outAddr, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress(%d, %+v, {}): %s", outNICID, outAddr, err)
	}
	router.stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: outNICID}})
	if err := router.stack.SetForwardingDefaultAndAllNICs(header.IPv4ProtocolNumber, true); err != nil {
		t.Fatalf("SetForwardingDefaultAndAllNICs(): %s", err)
	}

	datagram := bytes.Repeat([]byte("A"), header.UDPMinimumSize+payloadSize)
	header.UDP(datagram).Encode(&header.UDPFields{SrcPort: port, DstPort: port, Length: uint16(len(datagram))})
	router.receive(append(ipHeader(header.IPv4ProtocolNumber, src, dst, len(datagram)), datagram...))

	fragments := readPackets(out)
	if len(fragments) != 2 {
		t.Fatalf("got %d fragments, want 2", len(fragments))
	}
	got := append(ipPayload(header.IPv4ProtocolNumber, fragments[0]), ipPayload(header.IPv4ProtocolNumber, fragments[1])...)
	udpHdr := header.UDP(got[:header.UDPMinimumSize])
	if udpHdr.Checksum() == 0 || !udpHdr.IsChecksumValid(src, dst, checksum.Checksum(got[header.UDPMinimumSize:], 0)) {
		t.Errorf("got checksum %#x, want a valid one", udpHdr.Checksum())
	}
}

// ipHeader returns the IP header of a UDP datagram with size bytes.
func ipHeader(proto tcpip.NetworkProtocolNumber, src, dst netip.Addr, size int) []byte {
	if proto == header.IPv6ProtocolNumber {
		h := make(header.IPv6, header.IPv6MinimumSize)
		h.Encode(&header.IPv6Fields{
			PayloadLength:     uint16(size),
			TransportProtocol: udp.ProtocolNumber,
			HopLimit:          64,
			SrcAddr:           src,
			DstAddr:           dst,
		})
		return h
	}
	h := make(header.IPv4, header.IPv4MinimumSize)
	h.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(h) + size),
		ID:          1,
		TTL:         64,
		Protocol:    uint8(udp.ProtocolNumber),
		SrcAddr:     src,
		DstAddr:     dst,
	})
	h.SetChecksum(^h.CalculateChecksum())
	return h
}

// ipPayload returns the data of a fragment.
func ipPayload(proto tcpip.NetworkProtocolNumber, fragment []byte) []byte {
	if proto == header.IPv6ProtocolNumber {
		return fragment[header.IPv6MinimumSize+header.IPv6FragmentHeaderSize:]
	}
	return fragment[header.IPv4(fragment).HeaderLength():]
}
