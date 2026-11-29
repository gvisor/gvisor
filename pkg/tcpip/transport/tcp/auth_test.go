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
	"crypto/md5"
	"encoding/hex"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func packetData(payload []byte) (stack.PacketData, func()) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(payload)})
	return pkt.Data(), pkt.DecRef
}

// TestMD5Signature checks what the signature covers, per RFC 2385 section
// 2.0: the pseudo-header, the header without options and with a checksum of
// zero, the data, and the key.
func TestMD5Signature(t *testing.T) {
	key := []byte("a key")
	payload := []byte("some data")
	for _, test := range []struct {
		name     string
		src, dst tcpip.Address
		pseudo   string
	}{
		{
			name:   "IPv4",
			src:    tcpip.AddrFrom4([4]byte{10, 0, 0, 1}),
			dst:    tcpip.AddrFrom4([4]byte{10, 0, 0, 2}),
			pseudo: "0a000001" + "0a000002" + "0006" + "0031",
		},
		{
			name:   "IPv6",
			src:    tcpip.AddrFrom16([16]byte{0: 0xfd, 15: 1}),
			dst:    tcpip.AddrFrom16([16]byte{0: 0xfd, 15: 2}),
			pseudo: "fd000000000000000000000000000001" + "fd000000000000000000000000000002" + "00000031" + "00000006",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			m := &md5Signer{key: key}
			hdr := make(header.TCP, header.TCPMinimumSize+m.optionLen())
			hdr.Encode(&header.TCPFields{
				SrcPort:    1234,
				DstPort:    40000,
				SeqNum:     1,
				AckNum:     2,
				DataOffset: uint8(len(hdr)),
				Flags:      header.TCPFlagAck | header.TCPFlagPsh,
				WindowSize: 1000,
			})
			m.encode(hdr[header.TCPMinimumSize:])
			data, release := packetData(payload)
			defer release()

			h := md5.New()
			h.Write(mustHex(t, test.pseudo))
			h.Write(hdr[:header.TCPMinimumSize])
			h.Write(payload)
			h.Write(key)
			want := h.Sum(nil)

			// The signer gives the same signature each time, and a
			// checksum in the header does not change it.
			for _, xsum := range []uint16{0, 0x1234, 0} {
				hdr.SetChecksum(xsum)
				m.sign(test.src, test.dst, hdr, data)
				opt, ok := header.ParseTCPAuthOption(hdr.Options())
				if !ok || opt.Kind != header.TCPOptionMD5 {
					t.Fatalf("ParseTCPAuthOption(% x) = %+v, %t, want a TCP MD5 option", hdr.Options(), opt, ok)
				}
				if got := hdr.Options()[opt.Offset+2:][:md5.Size]; !bytes.Equal(got, want) {
					t.Errorf("signature with checksum %#x = %x, want %x", xsum, got, want)
				}
			}
		})
	}
}

// signAllocs returns the number of allocations for each signature of a
// segment with 1448 bytes of data.
func signAllocs(s segmentSigner) float64 {
	src, dst := tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), tcpip.AddrFrom4([4]byte{10, 0, 0, 2})
	hdr := make(header.TCP, header.TCPMinimumSize+s.optionLen())
	hdr.Encode(&header.TCPFields{
		SrcPort:    1234,
		DstPort:    40000,
		SeqNum:     1,
		AckNum:     2,
		DataOffset: uint8(len(hdr)),
		Flags:      header.TCPFlagAck,
		WindowSize: 1000,
	})
	s.encode(hdr[header.TCPMinimumSize:])
	data, release := packetData(make([]byte, 1448))
	defer release()
	// The first signature makes the digest of the signer.
	s.sign(src, dst, hdr, data)
	return testing.AllocsPerRun(1000, func() { s.sign(src, dst, hdr, data) })
}

func TestMD5SignDoesNotAllocate(t *testing.T) {
	if allocs := signAllocs(&md5Signer{key: []byte("a key")}); allocs != 0 {
		t.Errorf("a signature allocated %v objects, want 0", allocs)
	}
}

func TestAuthKeys(t *testing.T) {
	addr := func(a, b, c, d byte) tcpip.Address { return tcpip.AddrFrom4([4]byte{a, b, c, d}) }
	prefix := func(a tcpip.Address, bits int) tcpip.Subnet {
		p, ok := authSubnet(tcpip.AddressWithPrefix{Address: a, PrefixLen: bits})
		if !ok {
			t.Fatalf("authSubnet(%v/%d) failed", a, bits)
		}
		return p
	}
	keys := &authKeys{md5: []md5SigKey{
		{prefix(addr(10, 0, 0, 0), 8), []byte("eight")},
		{prefix(addr(10, 1, 2, 3), 24), []byte("twentyfour")},
		{prefix(addr(10, 1, 2, 3), 32), []byte("host")},
	}}
	mapped := tcpip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: 10, 13: 1, 14: 2, 15: 9})
	for _, test := range []struct {
		peer tcpip.Address
		want string
	}{
		{addr(10, 1, 2, 3), "host"},
		{addr(10, 1, 2, 4), "twentyfour"},
		{addr(10, 1, 3, 4), "eight"},
		{addr(11, 1, 2, 3), ""},
		{mapped, "twentyfour"},
		{tcpip.AddrFrom16([16]byte{0: 10}), ""},
	} {
		if got := string(keys.md5For(test.peer)); got != test.want {
			t.Errorf("md5For(%v) = %q, want %q", test.peer, got, test.want)
		}
	}
	if got := (*authKeys)(nil).md5For(addr(10, 1, 2, 3)); got != nil {
		t.Errorf("md5For with no keys = %q, want nil", got)
	}
	if p, q := prefix(addr(10, 1, 2, 3), 24), prefix(addr(10, 1, 2, 200), 24); p != q {
		t.Errorf("%v != %v, want them equal", p, q)
	}
	if p, q := prefix(mapped, 24), prefix(addr(10, 1, 2, 0), 24); p != q {
		t.Errorf("%v != %v, want them equal", p, q)
	}
	for _, p := range []tcpip.AddressWithPrefix{
		{Address: addr(10, 0, 0, 0), PrefixLen: 33},
		{Address: mapped, PrefixLen: 33},
		{Address: addr(10, 0, 0, 0), PrefixLen: -1},
		{PrefixLen: 0},
	} {
		if s, ok := authSubnet(p); ok {
			t.Errorf("authSubnet(%v) = %v, want no subnet", p, s)
		}
	}
}

// TestSignedOptionSpace checks that the options of a segment fit after the
// option of a signature, for each length of that option.
func TestSignedOptionSpace(t *testing.T) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	defer s.Destroy()
	var wq waiter.Queue
	tep, err := s.NewEndpoint(ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	defer tep.Close()
	e := tep.(*Endpoint)
	blocks := make([]header.SACKBlock, header.TCPMaxSACKBlocks)
	for authLen := 0; authLen <= md5OptionLen; authLen += 4 {
		for _, ts := range []bool{false, true} {
			for n := range len(blocks) + 1 {
				e.LockUser()
				e.SendTSOk, e.SACKPermitted = ts, true
				opts := e.makeOptions(blocks[:n], authLen)
				e.UnlockUser()

				if len(opts) > header.TCPOptionsMaximumSize || len(opts)%4 != 0 {
					t.Errorf("signature of %d bytes, timestamp %t, %d SACK blocks: options of %d bytes", authLen, ts, n, len(opts))
				}
				got := header.ParseTCPOptions(opts[authLen:])
				if got.TS != ts {
					t.Errorf("signature of %d bytes, timestamp %t, %d SACK blocks: options have timestamp %t", authLen, ts, n, got.TS)
				}
				// The blocks for which there is room, with their padding
				// and option header of 4 bytes.
				room := header.TCPOptionsMaximumSize - authLen
				if ts {
					room -= 12
				}
				if want := max(0, min(n, (room-4)/8)); len(got.SACKBlocks) != want {
					t.Errorf("signature of %d bytes, timestamp %t, %d SACK blocks: options have %d blocks, want %d", authLen, ts, n, len(got.SACKBlocks), want)
				}
				putOptions(opts)
			}
		}
	}
}
