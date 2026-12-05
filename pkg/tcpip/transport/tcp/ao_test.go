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

package tcp

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

// splitPacket returns the addresses, the TCP header and the TCP payload of an
// IP packet without options or extension headers.
func splitPacket(t *testing.T, b []byte) (src, dst tcpip.Address, hdr header.TCP, payload []byte) {
	t.Helper()
	var seg []byte
	switch b[0] >> 4 {
	case 4:
		src, dst, seg = tcpip.AddrFrom4Slice(b[12:16]), tcpip.AddrFrom4Slice(b[16:20]), b[header.IPv4MinimumSize:]
	case 6:
		src, dst, seg = tcpip.AddrFrom16Slice(b[8:24]), tcpip.AddrFrom16Slice(b[24:40]), b[header.IPv6MinimumSize:]
	default:
		t.Fatalf("not an IP packet: % x", b[:1])
	}
	hdr = header.TCP(seg)
	return src, dst, hdr[:hdr.DataOffset()], hdr.Payload()
}

// rfc9235Key returns the key of the client in a section of RFC 9235.
func rfc9235Key(section string) tcpip.TCPAOAddKeyOption {
	o := tcpip.TCPAOAddKeyOption{
		Prefix:         tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{})},
		SendID:         61,
		RecvID:         84,
		Algorithm:      tcpip.TCPAOHMACSHA1,
		Key:            []byte("testvector"),
		ExcludeOptions: section[2] == '2',
	}
	if section[0] == '5' || section[0] == '7' {
		o.Algorithm = tcpip.TCPAOAES128CMAC
	}
	return o
}

func TestAORFC9235(t *testing.T) {
	for _, v := range rfc9235Vectors {
		t.Run(v.section, func(t *testing.T) {
			o := rfc9235Key(v.section)
			k := newAOKey(&o)
			if k == nil {
				t.Fatalf("newAOKey(%+v) = nil", o)
			}

			src, dst, hdr, payload := splitPacket(t, mustHex(t, v.packet))
			// A checksum does not change the MAC: the vectors have one.
			if hdr.Checksum() == 0 {
				t.Fatalf("the packet has no checksum")
			}
			// The client's SYN, the server's SYN-ACK, then a segment each way.
			var sisn, disn seqnum.Value
			switch v.section[4] {
			case '1':
				sisn = seqnum.Value(v.clientISN)
			case '2', '4':
				sisn, disn = seqnum.Value(v.serverISN), seqnum.Value(v.clientISN)
			case '3':
				sisn, disn = seqnum.Value(v.clientISN), seqnum.Value(v.serverISN)
			}
			key := k.trafficKey(src, dst, hdr.SourcePort(), hdr.DestinationPort(), sisn, disn)
			if want := mustHex(t, v.trafficKey); !bytes.Equal(key, want) {
				t.Fatalf("traffic key = %x, want %x", key, want)
			}

			opt, ok := header.ParseTCPAuthOption(hdr.Options())
			if !ok || opt.Kind != header.TCPOptionAO {
				t.Fatalf("ParseTCPAuthOption = %+v, %t, want a TCP-AO option", opt, ok)
			}
			macOff := header.TCPMinimumSize + opt.Offset + header.TCPOptionAOMinimumLength
			data, release := packetData(payload)
			defer release()
			var buf [aoBufLen]byte
			mac := bytes.Clone(k.mac(k.newMAC(key), 0 /* sne */, src, dst, hdr, macOff, data, &buf))
			if want := mustHex(t, v.mac); !bytes.Equal(mac, want) {
				t.Errorf("MAC = %x, want %x", mac, want)
			}
			if !bytes.Equal(mac, hdr[macOff:][:k.macLen]) {
				t.Errorf("MAC = %x, the packet has %x", mac, hdr[macOff:][:k.macLen])
			}
		})
	}
}

// TestAORFC9235Listener checks that a listening endpoint accepts the SYNs of
// RFC 9235, and answers them with the keys that they ask for.
func TestAORFC9235Listener(t *testing.T) {
	for _, v := range rfc9235Vectors {
		// The first vector of a section is the SYN of the client.
		if v.section[4] != '1' {
			continue
		}
		t.Run(v.section, func(t *testing.T) {
			packet := mustHex(t, v.packet)
			src, dst, syn, payload := splitPacket(t, packet)
			// The IPv4 packets of the RFC do not have a valid TCP checksum.
			// The MAC does not cover the checksum.
			syn.SetChecksum(0)
			xsum := header.PseudoHeaderChecksum(ProtocolNumber, src, dst, uint16(len(syn)+len(payload)))
			syn.SetChecksum(^syn.CalculateChecksum(checksum.Checksum(payload, xsum)))
			netProto := ipv4.ProtocolNumber
			if dst.Len() == header.IPv6AddressSize {
				netProto = ipv6.ProtocolNumber
			}
			s := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
			})
			defer s.Destroy()
			nic := channel.New(1, 1500, "")
			if err := s.CreateNIC(1, nic); err != nil {
				t.Fatalf("CreateNIC: %v", err)
			}
			if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: netProto, AddressWithPrefix: dst.WithPrefix()}, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress: %v", err)
			}
			s.SetRouteTable([]tcpip.Route{
				{Destination: header.IPv4EmptySubnet, NIC: 1},
				{Destination: header.IPv6EmptySubnet, NIC: 1},
			})

			// The server has the key of the client, with the IDs the other
			// way round.
			o := rfc9235Key(v.section)
			o.Prefix = src.WithPrefix()
			o.SendID, o.RecvID = o.RecvID, o.SendID
			var wq waiter.Queue
			ep, err := s.NewEndpoint(ProtocolNumber, netProto, &wq)
			if err != nil {
				t.Fatalf("NewEndpoint: %v", err)
			}
			defer ep.Close()
			if err := ep.SetSockOpt(&o); err != nil {
				t.Fatalf("SetSockOpt(%+v): %v", o, err)
			}
			if err := ep.Bind(tcpip.FullAddress{Port: syn.DestinationPort()}); err != nil {
				t.Fatalf("Bind: %v", err)
			}
			if err := ep.Listen(1); err != nil {
				t.Fatalf("Listen: %v", err)
			}

			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
			nic.InjectInbound(netProto, pkt)
			pkt.DecRef()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			reply := nic.ReadContext(ctx)
			if reply == nil {
				st := s.Stats().TCP
				t.Fatalf("no answer to the SYN: AORequired=%d AOKeyNotFound=%d AOBad=%d", st.AORequired.Value(), st.AOKeyNotFound.Value(), st.AOBad.Value())
			}
			view := reply.ToView()
			b := bytes.Clone(view.AsSlice())
			view.Release()
			reply.DecRef()

			_, _, synAck, _ := splitPacket(t, b)
			if got, want := synAck.Flags(), header.TCPFlagSyn|header.TCPFlagAck; got != want {
				t.Fatalf("answer has flags %v, want %v", got, want)
			}
			if got, want := synAck.AckNumber(), v.clientISN+1; got != want {
				t.Errorf("answer has acknowledgment number %d, want %d", got, want)
			}
			opt, ok := header.ParseTCPAuthOption(synAck.Options())
			if !ok || opt.Kind != header.TCPOptionAO {
				t.Fatalf("ParseTCPAuthOption(% x) = %+v, %t, want a TCP-AO option", synAck.Options(), opt, ok)
			}
			if keyID, rnext := synAck.Options()[opt.Offset+2], synAck.Options()[opt.Offset+3]; keyID != o.SendID || rnext != o.RecvID {
				t.Errorf("answer has KeyID %d and RNextKeyID %d, want %d and %d", keyID, rnext, o.SendID, o.RecvID)
			}
		})
	}
}

func TestAOSignDoesNotAllocate(t *testing.T) {
	src, dst := tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), tcpip.AddrFrom4([4]byte{10, 0, 0, 2})
	for _, test := range []struct {
		name string
		alg  tcpip.TCPAOAlgorithm
	}{
		{"HMACSHA1", tcpip.TCPAOHMACSHA1},
		{"AES128CMAC", tcpip.TCPAOAES128CMAC},
	} {
		t.Run(test.name, func(t *testing.T) {
			k := newAOKey(&tcpip.TCPAOAddKeyOption{Prefix: dst.WithPrefix(), SendID: 1, RecvID: 2, Algorithm: test.alg, Key: []byte("a key")})
			s := &aoSigner{key: k, mac: k.trafficMAC(src, dst, 1234, 40000, 1, 2), rNextKeyID: 2}
			if allocs := signAllocs(s); allocs != 0 {
				t.Errorf("a signature allocated %v objects, want 0", allocs)
			}
		})
	}
}

func TestSubnetsOverlap(t *testing.T) {
	subnet := func(a, b, c, d byte, bits int) tcpip.Subnet {
		return tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{a, b, c, d}), PrefixLen: bits}.Subnet()
	}
	for _, test := range []struct {
		a, b tcpip.Subnet
		want bool
	}{
		{subnet(10, 1, 0, 0, 16), subnet(10, 1, 2, 3, 32), true},
		{subnet(10, 1, 2, 3, 32), subnet(10, 1, 0, 0, 16), true},
		{subnet(10, 1, 0, 0, 16), subnet(10, 2, 0, 0, 16), false},
		{subnet(0, 0, 0, 0, 0), subnet(10, 2, 0, 0, 16), true},
		{subnet(10, 1, 0, 0, 16), tcpip.AddressWithPrefix{Address: tcpip.AddrFrom16([16]byte{0: 10, 1: 1})}.Subnet(), false},
	} {
		if got := subnetsOverlap(test.a, test.b); got != test.want {
			t.Errorf("subnetsOverlap(%v, %v) = %t, want %t", test.a, test.b, got, test.want)
		}
	}
}

func TestSNE(t *testing.T) {
	// A connection whose sequence numbers wrap three times.
	s := sneState{seq: 0xffffff00}
	var ext uint64 = 0xffffff00
	for range 3 << 12 {
		ext += 1 << 20
		s.advance(seqnum.Value(ext))
		if want := uint32(ext >> 32); s.sne != want {
			t.Fatalf("at %#x: sne = %d, want %d", ext, s.sne, want)
		}
		// Segments on either side of the state's sequence number.
		for _, d := range []int64{-(1 << 30), -1, 0, 1, 1 << 30} {
			e := uint64(int64(ext) + d)
			if got, want := s.of(seqnum.Value(e)), uint32(e>>32); got != want {
				t.Fatalf("at %#x: sne of %#x = %d, want %d", ext, e, got, want)
			}
		}
	}
}

// TestAONoZeroChecksum checks that buildTCPHdr does not make a TCP-AO segment
// with a checksum of zero.
func TestAONoZeroChecksum(t *testing.T) {
	local, remote := tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), tcpip.AddrFrom4([4]byte{10, 0, 0, 2})
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	defer s.Destroy()
	if err := s.CreateNIC(1, channel.New(1, 1500, "")); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: local.WithPrefix()}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	r, err := s.FindRoute(1, local, remote, ipv4.ProtocolNumber, false /* multicastLoop */)
	if err != nil {
		t.Fatalf("FindRoute: %v", err)
	}
	defer r.Release()

	k := newAOKey(&tcpip.TCPAOAddKeyOption{Prefix: remote.WithPrefix(), SendID: 1, RecvID: 2, Algorithm: tcpip.TCPAOHMACSHA1, Key: []byte("a key")})
	mac := k.trafficMAC(local, remote, 1000, 1234, 1, 2)
	build := func(tf tcpFields, payload []byte) (header.TCP, func()) {
		tf.auth = &aoSigner{key: k, mac: mac, rNextKeyID: 2}
		opts := make([]byte, tf.auth.optionLen())
		tf.auth.encode(opts)
		tf.opts = opts
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			ReserveHeaderBytes: header.TCPMinimumSize + len(opts),
			Payload:            buffer.MakeWithData(payload),
		})
		buildTCPHdr(r, tf, pkt, stack.GSO{})
		return header.TCP(pkt.TransportHeader().Slice()), pkt.DecRef
	}
	valid := func(hdr header.TCP, payload []byte) bool {
		data, release := packetData(payload)
		defer release()
		if !hdr.IsChecksumValid(local, remote, data.Checksum(), uint16(len(payload))) {
			return false
		}
		var buf [aoBufLen]byte
		want := k.mac(mac, 0, local, remote, hdr, authDigestOffset, data, &buf)
		return bytes.Equal(want, hdr[authDigestOffset:][:k.macLen])
	}

	for _, test := range []struct {
		name    string
		flags   header.TCPFlags
		payload int
	}{
		{"data", header.TCPFlagAck, 8},
		{"data with PSH", header.TCPFlagAck | header.TCPFlagPsh, 8},
		{"ACK", header.TCPFlagAck, 0},
		{"SYN", header.TCPFlagSyn, 0},
		{"SYN-ACK", header.TCPFlagSyn | header.TCPFlagAck, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			// Look for a segment that would have a checksum of zero: the same
			// segment with the flag or the window changed back has one.
			payload := make([]byte, test.payload)
			for i := uint32(0); ; i++ {
				if i == 1<<24 {
					t.Fatal("found no segment whose checksum would be zero")
				}
				tf := tcpFields{
					id:     stack.TransportEndpointID{LocalPort: 1000, LocalAddress: local, RemotePort: 1234, RemoteAddress: remote},
					flags:  test.flags,
					seq:    seqnum.Value(i),
					ack:    7,
					rcvWnd: 1000,
				}
				if test.payload != 0 {
					binary.BigEndian.PutUint32(payload, i)
				}
				built, release := build(tf, payload)
				hdr := header.TCP(bytes.Clone(built))
				release()
				if hdr.Checksum() == 0 || !valid(hdr, payload) {
					t.Fatalf("segment %d has checksum %#04x, or is not valid: % x", i, hdr.Checksum(), hdr)
				}
				if hdr.Flags() == test.flags && hdr.WindowSize() == 1000 {
					continue
				}
				// A SYN has a smaller window, and never a larger one.
				// Another segment has the PSH flag changed.
				wantFlags, wantWindow := test.flags^header.TCPFlagPsh, uint16(1000)
				if test.flags.Contains(header.TCPFlagSyn) {
					wantFlags, wantWindow = test.flags, 999
				}
				if hdr.Flags() != wantFlags || hdr.WindowSize() != wantWindow {
					t.Errorf("segment has flags %v and window %d, want %v and %d", hdr.Flags(), hdr.WindowSize(), wantFlags, wantWindow)
				}
				// As it would have been sent, it has a checksum of zero.
				orig := header.TCP(bytes.Clone(hdr))
				orig.SetFlags(uint8(test.flags))
				orig.SetWindowSize(1000)
				orig.SetChecksum(0)
				data, releaseData := packetData(payload)
				(&aoSigner{key: k, mac: mac, rNextKeyID: 2}).sign(local, remote, orig, data)
				xsum := header.PseudoHeaderChecksum(ProtocolNumber, local, remote, uint16(len(orig)+len(payload)))
				if got := ^orig.CalculateChecksum(checksum.Combine(xsum, data.Checksum())); got != 0 {
					t.Errorf("the segment was changed though its checksum would have been %#04x", got)
				}
				releaseData()
				return
			}
		})
	}
}
