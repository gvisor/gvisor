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

package tun

import (
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestTAPOtherHostDrops(t *testing.T) {
	ctx := context.Background()
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}})
	defer s.Destroy()
	var d Device
	if err := d.SetIff(ctx, s, "tap0", Flags{TAP: true, NoPacketInfo: true}); err != nil {
		t.Fatalf("SetIff: %v", err)
	}
	defer d.Release(ctx)
	local := s.NICInfo()[1].LinkAddress
	if !header.IsValidUnicastEthernetAddress(local) {
		t.Errorf("TAP link address = %s, want a unicast MAC", local)
	}

	v4 := make(header.IPv4, header.IPv4MinimumSize)
	v4.Encode(&header.IPv4Fields{
		TotalLength: header.IPv4MinimumSize,
		TTL:         64,
		SrcAddr:     netip.MustParseAddr("192.0.2.1"),
		DstAddr:     netip.MustParseAddr("192.0.2.2"),
	})
	v4.SetChecksum(^v4.CalculateChecksum())
	v6 := make(header.IPv6, header.IPv6MinimumSize)
	v6.Encode(&header.IPv6Fields{
		TransportProtocol: tcpip.TransportProtocolNumber(header.IPv6NoNextHeaderIdentifier),
		HopLimit:          64,
		SrcAddr:           netip.MustParseAddr("2001:db8::1"),
		DstAddr:           netip.MustParseAddr("2001:db8::2"),
	})

	const other = tcpip.LinkAddress("\x00\x11\x22\x33\x44\x55")
	for i, tc := range []struct {
		proto tcpip.NetworkProtocolNumber
		ip    []byte
	}{
		{header.IPv4ProtocolNumber, v4},
		{header.IPv6ProtocolNumber, v6},
	} {
		for _, dst := range []tcpip.LinkAddress{other, local, header.EthernetBroadcastAddress, "\x33\x33\x00\x00\x00\x01"} {
			frame := make([]byte, header.EthernetMinimumSize+len(tc.ip))
			header.Ethernet(frame).Encode(&header.EthernetFields{
				SrcAddr: "\x02\x00\x00\x00\x00\x01",
				DstAddr: dst,
				Type:    tc.proto,
			})
			copy(frame[header.EthernetMinimumSize:], tc.ip)
			if n, err := d.Write(buffer.MakeWithData(frame)); n != int64(len(frame)) || err != nil {
				t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(frame))
			}
			if got := s.NICInfo()[1]; got.RxOtherHostDropped != uint64(i+1) || got.RxDropped != 0 {
				t.Errorf("%#x to %s: other-host/ordinary drops = %d/%d, want %d/0", tc.proto, dst, got.RxOtherHostDropped, got.RxDropped, i+1)
			}
		}
	}
	if got := s.Stats().IP.PacketsReceived.Value(); got != 6 {
		t.Errorf("IP packets received = %d, want only the six local and group frames", got)
	}
}
