// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package udp

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/nftables"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

func newConntrackDatagram(src, dst netip.AddrPort) *stack.PacketBuffer {
	const payload = "datagram"
	const udpLen = uint16(header.UDPMinimumSize + len(payload))
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: header.IPv4MinimumSize + header.UDPMinimumSize,
		Payload:            buffer.MakeWithData([]byte(payload)),
	})
	pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
	pkt.TransportProtocolNumber = header.UDPProtocolNumber
	header.UDP(pkt.TransportHeader().Push(header.UDPMinimumSize)).Encode(&header.UDPFields{
		SrcPort: src.Port(), DstPort: dst.Port(), Length: udpLen,
	})
	ip := header.IPv4(pkt.NetworkHeader().Push(header.IPv4MinimumSize))
	ip.Encode(&header.IPv4Fields{
		TotalLength: header.IPv4MinimumSize + udpLen,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     src.Addr(),
		DstAddr:     dst.Addr(),
		TTL:         64,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	return pkt
}

func queueTrackedDatagram(t *testing.T, ep *endpoint, id stack.TransportEndpointID) {
	t.Helper()
	it := ep.stack.IPTables()
	nft := ep.stack.NFTablesForPacket()
	pkt := newConntrackDatagram(id.Remote, id.Local)
	defer pkt.DecRef()
	if !it.CheckPrerouting(pkt, nil, "eth0", nft) || !pkt.IsConnTrackConfigured() {
		t.Fatal("PREROUTING failed to track the datagram")
	}
	if !it.CheckInput(pkt, "eth0", nft) {
		t.Fatal("INPUT dropped the datagram")
	}
	ep.HandlePacket(id, pkt)
}

func TestQueuedDatagramCheckpoint(t *testing.T) {
	nftables.EnableNFTables()
	for _, tc := range []struct {
		name   string
		nft    bool
		legacy bool
	}{
		{name: "nftables only", nft: true},
		{name: "iptables only", legacy: true},
		{name: "mixed", nft: true, legacy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
				Clock:              faketime.NewManualClock(),
			})
			defer s.Destroy()
			it := s.IPTables()
			if tc.legacy {
				it.ReplaceTable(stack.RawID, stack.Table{Rules: []stack.Rule{{Target: &stack.CTTarget{NetworkProtocol: header.IPv4ProtocolNumber}}}}, false)
			}
			if tc.nft {
				nf := nftables.NewNFTables(s, s.Clock(), s.SecureRNG())
				tab, err := nf.AddTable(stack.IP, "filter", true)
				if err != nil {
					t.Fatalf("AddTable: %v", err)
				}
				chain, err := nf.AddChainToTable(tab, "input", &nftables.BaseChainInfo{Hook: stack.NFInput, BcType: nftables.BaseChainTypeFilter}, "", true, 0, nil, linux.NF_ACCEPT)
				if err != nil {
					t.Fatalf("AddChainToTable: %v", err)
				}
				var attrs []byte
				for _, attr := range [...]struct {
					kind uint16
					val  uint32
				}{{linux.NFTA_CT_KEY, linux.NFT_CT_STATE}, {linux.NFTA_CT_DREG, linux.NFT_REG_1}} {
					attrs = binary.NativeEndian.AppendUint16(attrs, linux.NetlinkAttrHeaderSize+4)
					attrs = binary.NativeEndian.AppendUint16(attrs, attr.kind)
					attrs = binary.BigEndian.AppendUint32(attrs, attr.val)
				}
				rule := &nftables.Rule{}
				if err := rule.AddOpFromExprInfo(tab, nftables.ExprInfo{ExprName: "ct", ExprData: attrs}); err != nil {
					t.Fatalf("adding ct state expression: %v", err)
				}
				if err := chain.RegisterRule(rule, -1); err != nil {
					t.Fatalf("RegisterRule: %v", err)
				}
				s.SetNFTables(nf)
			}
			nft := s.NFTablesForPacket()
			id := stack.TransportEndpointID{
				Local:  netip.MustParseAddrPort("192.0.2.1:4321"),
				Remote: netip.MustParseAddrPort("192.0.2.2:1234"),
			}
			ep := newEndpoint(s, header.IPv4ProtocolNumber, &waiter.Queue{})
			defer ep.Close()
			if err := ep.Bind(tcpip.FullAddress{Port: id.Local.Port()}); err != nil {
				t.Fatalf("Bind: %v", err)
			}
			queueTrackedDatagram(t, ep, id)
			reply := newConntrackDatagram(id.Local, id.Remote)
			defer reply.DecRef()
			if !it.CheckOutput(reply, nil, "eth0", nft) || !reply.IsReplyPacket() {
				t.Fatal("reply did not match the confirmed connection")
			}
			if !it.CheckPostrouting(reply, nil, nil, "eth0", nft) || reply.IsConnTrackConfigured() {
				t.Error("POSTROUTING failed to accept and release the reply")
			}

			checkDatagramCheckpoint(t, ep)
		})
	}
}

func checkDatagramCheckpoint(t *testing.T, ep *endpoint) {
	t.Helper()
	ep.rcvMu.Lock()
	defer ep.rcvMu.Unlock()
	if queued := ep.rcvList.Front(); queued == nil || queued.pkt.IsConnTrackConfigured() {
		t.Fatal("expected a queued datagram detached from conntrack")
	}
	var encoded bytes.Buffer
	if _, err := state.Save(t.Context(), &encoded, &ep.rcvList); err != nil {
		t.Fatalf("saving receive queue: %v", err)
	}
	var restored udpPacketList
	if _, err := state.Load(t.Context(), &encoded, &restored); err != nil {
		t.Fatalf("restoring receive queue: %v", err)
	}
	defer releaseCodecQueue(&restored)
	if restored.Empty() || restored.Front().pkt.IsConnTrackConfigured() {
		t.Fatal("expected a restored datagram detached from conntrack")
	}
	var payload bytes.Buffer
	if _, err := restored.Front().pkt.Data().ReadTo(&payload, true); err != nil || payload.String() != "datagram" {
		t.Fatalf("restored payload = %q, err = %v", payload.String(), err)
	}
}
