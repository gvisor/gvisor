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

package nftables

import (
	"encoding/binary"
	"math"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/rand"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

func newHookStack(t *testing.T) *stack.Stack {
	t.Helper()
	enabled := IsNFTablesEnabled()
	EnableNFTables()
	t.Cleanup(func() { enableNFTables.Store(enabled) })
	st := stack.New(stack.Options{Clock: faketime.NewManualClock()})
	t.Cleanup(st.Destroy)
	st.SetNFTables(NewNFTables(st, st.Clock(), rand.RNGFrom(&fixedReader{})))
	return st
}

func addHookChain(t *testing.T, nf *NFTables, family stack.AddressFamily, name string, info *BaseChainInfo) *Chain {
	t.Helper()
	tab, err := nf.AddTable(family, name, true)
	if err != nil {
		t.Fatalf("adding table %s: %v", name, err)
	}
	chain, err := nf.AddChainToTable(tab, name, info, "", true, 0, nil, linux.NF_ACCEPT)
	if err != nil {
		t.Fatalf("adding chain %s: %v", name, err)
	}
	return chain
}

func registerCTState(t *testing.T, c *Chain) {
	t.Helper()
	if err := c.RegisterRule(&Rule{ops: []operation{&ctGet{key: linux.NFT_CT_STATE, len: 4}}}, -1); err != nil {
		t.Fatalf("registering ct state: %v", err)
	}
}

func checkUDPOutput(t *testing.T, st *stack.Stack, wantPort uint16, wantAccept, wantTracked bool) {
	t.Helper()
	pkt := makeUDPv4Packet(oifClient, oifRemote, arbitraryPort, oifRemotePort)
	defer pkt.DecRef()
	nft := st.NFTablesForPacket()
	ok := st.IPTables().CheckOutput(pkt, nil, "eth0", nft)
	got := header.UDP(pkt.TransportHeader().Slice()).DestinationPort()
	if ok != wantAccept || got != wantPort || pkt.IsConnTrackConfigured() != wantTracked {
		t.Fatalf("OUTPUT accept=%t port=%d tracked=%t, want %t %d %t", ok, got, pkt.IsConnTrackConfigured(), wantAccept, wantPort, wantTracked)
	}
	if ok && !st.IPTables().CheckPostrouting(pkt, nil, nil, "eth0", nft) {
		t.Fatal("POSTROUTING failed to confirm packet")
	}
}

func TestNATRegistrationLifetime(t *testing.T) {
	st := newHookStack(t)
	installOutputDNAT(t, st, -100, 1053)
	nf := st.NFTables().(*NFTables).DeepCopy()
	registerCTState(t, addHookChain(t, nf, stack.IP, "ct", nil))
	addHookChain(t, nf, stack.IP6, "nat6", &BaseChainInfo{BcType: BaseChainTypeNat, Hook: stack.NFOutput})
	st.SetNFTables(nf)
	checkUDPOutput(t, st, 1053, true, true)

	nf = nf.DeepCopy()
	chain, err := nf.GetChain(stack.IP, "test", "output")
	if err != nil {
		t.Fatalf("GetChain: %v", err)
	}
	chain.DeleteAllRules()
	st.SetNFTables(nf)
	checkUDPOutput(t, st, 1053, true, true)
	for _, dormant := range []bool{true, false} {
		nf = nf.DeepCopy()
		tab, err := nf.GetTable(stack.IP, "test", 0)
		if err != nil {
			t.Fatalf("GetTable: %v", err)
		}
		tab.SetDormant(dormant)
		st.SetNFTables(nf)
		if dormant {
			checkUDPOutput(t, st, oifRemotePort, true, true)
		} else {
			checkUDPOutput(t, st, 1053, true, true)
		}
	}
	nf = nf.DeepCopy()
	if _, err := nf.DeleteTable(stack.IP, "test"); err != nil {
		t.Fatalf("DeleteTable: %v", err)
	}
	st.SetNFTables(nf)
	checkUDPOutput(t, st, oifRemotePort, true, true)
}

func TestConnTrackUsersByFamily(t *testing.T) {
	st := newHookStack(t)
	nf := st.NFTables().(*NFTables).DeepCopy()
	registerCTState(t, addHookChain(t, nf, stack.IP6, "ct6", nil))
	addHookChain(t, nf, stack.IP, "empty", &BaseChainInfo{BcType: BaseChainTypeNat, Hook: stack.NFOutput})
	st.SetNFTables(nf)
	checkUDPOutput(t, st, oifRemotePort, true, false)
	ip, tcp := arbitraryIPv6Fields(), arbitraryTCPFields()
	ip.PayloadLength = header.TCPMinimumSize
	tcp.Flags = header.TCPFlagSyn
	pkt := makeIPv6TCPPacket(header.IPv6MinimumSize+header.TCPMinimumSize, ip, tcp)
	defer pkt.DecRef()
	if !st.IPTables().CheckOutput(pkt, nil, "eth0", nf) || !pkt.IsConnTrackConfigured() || pkt.NATDone(stack.DNAT) {
		t.Fatal("IPv6 must track the flow without running IPv4 NAT")
	}

	nf = nf.DeepCopy()
	if err := nf.FlushAddressFamily(stack.IP); err != nil {
		t.Fatalf("FlushAddressFamily: %v", err)
	}
	ct, err := nf.GetChain(stack.IP6, "ct6", "ct6")
	if err != nil {
		t.Fatalf("GetChain: %v", err)
	}
	if _, err := ct.UnregisterRuleByIndex(0); err != nil {
		t.Fatalf("UnregisterRuleByIndex: %v", err)
	}
	st.SetNFTables(nf)
	if st.NFTablesForPacket() != nil {
		t.Fatal("removing the last ct expression left packet hooks active")
	}
	it := st.IPTables()
	it.ForceReplaceTable(stack.FilterID, it.GetTable(stack.FilterID, false), false)
	it.ReplaceTable(stack.RawID, stack.Table{Rules: []stack.Rule{{Target: &stack.CTTarget{NetworkProtocol: header.IPv6ProtocolNumber}}}}, true)
	checkUDPOutput(t, st, oifRemotePort, true, false)
	installOutputDNAT(t, st, -100, 1053)
	checkUDPOutput(t, st, 1053, true, true)
}

func TestOuterHookRegistrationOrder(t *testing.T) {
	for _, priority := range []int{linux.NF_IP_PRI_CONNTRACK, linux.NF_IP_PRI_NAT_DST} {
		for _, filterFirst := range []bool{true, false} {
			st := newHookStack(t)
			nf := st.NFTables().(*NFTables).DeepCopy()
			addFilter := func() {
				c := addHookChain(t, nf, stack.IP, "filter", &BaseChainInfo{BcType: BaseChainTypeFilter, Hook: stack.NFOutput, Priority: NewIntPriority(priority)})
				var ops []operation
				if priority == linux.NF_IP_PRI_NAT_DST {
					ops = append(ops, mustCreatePayloadLoad(t, linux.NFT_PAYLOAD_TRANSPORT_HEADER, 2, 2, linux.NFT_REG_1), mustCreateComparison(t, linux.NFT_REG_1, linux.NFT_CMP_EQ, numToBE(1053, 2)))
				}
				ops = append(ops, mustCreateImmediate(t, linux.NFT_REG_VERDICT, nil, Verdict{Code: VC(linux.NF_DROP)}))
				if err := c.RegisterRule(&Rule{ops: ops}, -1); err != nil {
					t.Fatalf("filter: %v", err)
				}
			}
			if filterFirst {
				addFilter()
			}
			c := addHookChain(t, nf, stack.IP, "nat", &BaseChainInfo{BcType: BaseChainTypeNat, Hook: stack.NFOutput, Priority: NewIntPriority(-100)})
			dnat := &compatNATTarget{info: natTargetInfo{netProto: header.IPv4ProtocolNumber, natType: stack.DNAT, portsOrIdents: stack.PortOrIdentRange{Start: 1053, Size: 1}, changePort: true}}
			if err := c.RegisterRule(&Rule{ops: []operation{dnat}}, -1); err != nil {
				t.Fatalf("DNAT: %v", err)
			}
			if !filterFirst {
				addFilter()
			}
			st.SetNFTables(nf.DeepCopy())
			t.Logf("priority=%d filterFirst=%t", priority, filterFirst)
			if priority == linux.NF_IP_PRI_CONNTRACK {
				checkUDPOutput(t, st, oifRemotePort, false, filterFirst)
			} else {
				checkUDPOutput(t, st, 1053, !filterFirst, true)
			}
		}
	}
}

func TestSharedConnTrackRegistrationSurvivesHandoff(t *testing.T) {
	st := newHookStack(t)
	nf := st.NFTables().(*NFTables).DeepCopy()
	registerCTState(t, addHookChain(t, nf, stack.IP, "ct", nil))
	filter := addHookChain(t, nf, stack.IP, "filter", &BaseChainInfo{BcType: BaseChainTypeFilter, Hook: stack.NFOutput, Priority: NewIntPriority(linux.NF_IP_PRI_CONNTRACK)})
	if err := filter.SetPolicy(linux.NF_DROP); err != nil {
		t.Fatalf("SetPolicy: %v", err)
	}
	st.SetNFTables(nf)
	it := st.IPTables()
	raw := it.GetTable(stack.RawID, false)
	ct := stack.Table{Rules: []stack.Rule{{Target: &stack.CTTarget{NetworkProtocol: header.IPv4ProtocolNumber}}}}
	it.ReplaceTable(stack.RawID, ct, false)
	nf = nf.DeepCopy()
	if _, err := nf.DeleteTable(stack.IP, "ct"); err != nil {
		t.Fatalf("DeleteTable: %v", err)
	}
	st.SetNFTables(nf)
	checkUDPOutput(t, st, oifRemotePort, false, false)
	it.ReplaceTable(stack.RawID, raw, false)
	it.ReplaceTable(stack.RawID, ct, false)
	checkUDPOutput(t, st, oifRemotePort, false, true)
}

func TestLegacyNATReadPrecedesFirstReplace(t *testing.T) {
	st := newHookStack(t)
	st.IPTables().GetTable(stack.NATID, false)
	installOutputDNAT(t, st, linux.NF_IP_PRI_NAT_DST, 1053)
	installLegacyOutputDNAT(st.IPTables(), 2053)
	checkUDPOutput(t, st, 1053, true, true)
}

func TestConfirmedNewFlowStillRunsNATLookups(t *testing.T) {
	st := newHookStack(t)
	nf := st.NFTables().(*NFTables).DeepCopy()
	registerCTState(t, addHookChain(t, nf, stack.Inet, "ct", nil))
	st.SetNFTables(nf)
	checkUDPOutput(t, st, oifRemotePort, true, true)
	installOutputDNAT(t, st, -100, 1053)
	checkUDPOutput(t, st, oifRemotePort, true, true)
	nf = st.NFTables().(*NFTables).DeepCopy()
	c, err := nf.GetChain(stack.IP, "test", "output")
	if err != nil {
		t.Fatalf("GetChain: %v", err)
	}
	c.DeleteAllRules()
	registerCTState(t, c)
	if err := c.SetPolicy(linux.NF_DROP); err != nil {
		t.Fatalf("SetPolicy: %v", err)
	}
	st.SetNFTables(nf)
	checkUDPOutput(t, st, oifRemotePort, false, true)
}

func TestNFTablesOriginalDst(t *testing.T) {
	for _, redirected := range []bool{false, true} {
		st := newHookStack(t)
		port := uint16(arbitraryPort2)
		if redirected {
			port = 1053
			installOutputDNAT(t, st, -100, port)
		} else {
			nf := st.NFTables().(*NFTables).DeepCopy()
			registerCTState(t, addHookChain(t, nf, stack.IP, "ct", nil))
			st.SetNFTables(nf)
		}
		ip, tcp := arbitraryIPv4Fields(), arbitraryTCPFields()
		ip.TotalLength += header.TCPMinimumSize
		tcp.Flags = header.TCPFlagSyn
		pkt := makeIPv4TCPPacket(int(ip.TotalLength), ip, tcp)
		defer pkt.DecRef()
		it, nft := st.IPTables(), st.NFTablesForPacket()
		if !it.CheckOutput(pkt, nil, "eth0", nft) || !it.CheckPostrouting(pkt, nil, nil, "eth0", nft) {
			t.Fatal("failed to confirm TCP flow")
		}
		id := stack.TransportEndpointID{Local: netip.AddrPortFrom(ip.DstAddr, port), Remote: netip.AddrPortFrom(ip.SrcAddr, tcp.SrcPort)}
		addr, got, err := it.OriginalDst(id, header.IPv4ProtocolNumber, header.TCPProtocolNumber)
		if err != nil || addr != ip.DstAddr || got != tcp.DstPort {
			t.Fatalf("OriginalDst(%v) = %v:%d, %v; want %v:%d", id, addr, got, err, ip.DstAddr, tcp.DstPort)
		}
	}
}

func TestUntrackedEchoReplyBypassesNAT(t *testing.T) {
	st := newHookStack(t)
	installLegacyOutputDNAT(st.IPTables(), 2053)
	for _, mixed := range []bool{false, true} {
		if mixed {
			installOutputDNAT(t, st, -100, 1053)
		}
		ip := arbitraryIPv4Fields()
		ip.Protocol = uint8(header.ICMPv4ProtocolNumber)
		ip.TotalLength += header.ICMPv4MinimumSize
		pkt := makeIPv4Packet(int(ip.TotalLength), ip)
		defer pkt.DecRef()
		pkt.TransportProtocolNumber = header.ICMPv4ProtocolNumber
		header.ICMPv4(pkt.TransportHeader().Push(header.ICMPv4MinimumSize)).SetType(header.ICMPv4EchoReply)
		if !st.IPTables().CheckOutput(pkt, nil, "eth0", st.NFTablesForPacket()) || pkt.IsConnTrackConfigured() || pkt.NATDone(stack.DNAT) {
			t.Fatalf("mixed=%t: unsolicited echo reply did not bypass NAT", mixed)
		}
	}
}

func TestLoopbackInputConnTrack(t *testing.T) {
	enabled := IsNFTablesEnabled()
	EnableNFTables()
	t.Cleanup(func() { enableNFTables.Store(enabled) })
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		Clock:              faketime.NewManualClock(),
	})
	t.Cleanup(st.Destroy)
	var received header.TCPFlags
	st.SetTransportProtocolHandler(header.TCPProtocolNumber, func(_ stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
		if pkt.IsConnTrackConfigured() {
			t.Error("INPUT delivered a packet still attached to conntrack")
		}
		received = header.TCP(pkt.TransportHeader().Slice()).Flags()
		return true
	})
	const nicID = 1
	if err := st.CreateNIC(nicID, loopback.New()); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	nf := NewNFTables(st, st.Clock(), rand.RNGFrom(&fixedReader{}))
	input := addHookChain(t, nf, stack.Inet, "input", &BaseChainInfo{BcType: BaseChainTypeFilter, Hook: stack.NFInput})
	if err := input.SetPolicy(linux.NF_DROP); err != nil {
		t.Fatalf("SetPolicy: %v", err)
	}
	for _, rule := range []*Rule{
		{ops: []operation{
			mustCreatePayloadLoad(t, linux.NFT_PAYLOAD_TRANSPORT_HEADER, header.TCPFlagsOffset, 1, linux.NFT_REG_1),
			mustCreateComparison(t, linux.NFT_REG_1, linux.NFT_CMP_EQ, []byte{byte(header.TCPFlagSyn)}),
			mustCreateImmediate(t, linux.NFT_REG_VERDICT, nil, Verdict{Code: VC(linux.NF_ACCEPT)}),
		}},
		{ops: []operation{
			&ctGet{key: linux.NFT_CT_STATE, dir: linux.IP_CT_DIR_MAX, len: 4},
			mustCreateComparison(t, linux.NFT_REG_1, linux.NFT_CMP_EQ, binary.NativeEndian.AppendUint32(nil, 1<<(linux.IP_CT_ESTABLISHED+1))),
			mustCreateImmediate(t, linux.NFT_REG_VERDICT, nil, Verdict{Code: VC(linux.NF_ACCEPT)}),
		}},
	} {
		if err := input.RegisterRule(rule, -1); err != nil {
			t.Fatalf("RegisterRule: %v", err)
		}
	}
	st.SetNFTables(nf)

	for _, addr := range []tcpip.ProtocolAddress{
		{Protocol: header.IPv4ProtocolNumber, AddressWithPrefix: tcpip.FullPrefix(header.IPv4Loopback)},
		{Protocol: header.IPv6ProtocolNumber, AddressWithPrefix: tcpip.FullPrefix(header.IPv6Loopback)},
	} {
		ip := addr.AddressWithPrefix.Addr()
		t.Run(ip.String(), func(t *testing.T) {
			if err := st.AddProtocolAddress(nicID, addr, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress: %v", err)
			}
			r, err := st.FindRoute(nicID, ip, ip, addr.Protocol, false)
			if err != nil {
				t.Fatalf("FindRoute: %v", err)
			}
			defer r.Release()
			for _, seg := range []header.TCPFields{
				{SrcPort: arbitraryPort, DstPort: arbitraryPort2, Flags: header.TCPFlagSyn},
				{SrcPort: arbitraryPort2, DstPort: arbitraryPort, Flags: header.TCPFlagSyn | header.TCPFlagAck, AckNum: 1},
				{SrcPort: arbitraryPort, DstPort: arbitraryPort2, Flags: header.TCPFlagAck, SeqNum: 1, AckNum: 1},
			} {
				received = 0
				seg.DataOffset = header.TCPMinimumSize
				seg.WindowSize = tcpWinSize
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: int(r.MaxHeaderLength()) + header.TCPMinimumSize})
				addTCPHeader(pkt, &seg)
				err := r.WritePacket(stack.NetworkHeaderParams{Protocol: header.TCPProtocolNumber, TTL: 64}, pkt)
				if pkt.IsConnTrackConfigured() {
					t.Errorf("loopback retained conntrack on outbound %v", seg.Flags)
				}
				pkt.DecRef()
				if err != nil {
					t.Fatalf("WritePacket(%v): %v", seg.Flags, err)
				}
				if received != seg.Flags {
					t.Fatalf("received TCP flags %v, want %v; INPUT drops = %d", received, seg.Flags, st.Stats().IP.IPTablesInputDropped.Value())
				}
			}
		})
	}
}

func TestIPv6InputConfirmationBeforeLastPriority(t *testing.T) {
	st := newHookStack(t)
	nf := st.NFTables().(*NFTables).DeepCopy()
	registerCTState(t, addHookChain(t, nf, stack.Inet, "ct", nil))
	last := addHookChain(t, nf, stack.IP6, "last", &BaseChainInfo{BcType: BaseChainTypeFilter, Hook: stack.NFInput, Priority: NewIntPriority(math.MaxInt32)})
	if err := last.SetPolicy(linux.NF_DROP); err != nil {
		t.Fatalf("SetPolicy: %v", err)
	}
	st.SetNFTables(nf)
	ip, tcp := arbitraryIPv6Fields(), arbitraryTCPFields()
	ip.PayloadLength = header.TCPMinimumSize
	tcp.Flags = header.TCPFlagSyn
	pkt := makeIPv6TCPPacket(header.IPv6MinimumSize+header.TCPMinimumSize, ip, tcp)
	defer pkt.DecRef()
	pkt.RXChecksumValidated = true
	it := st.IPTables()
	if !it.CheckPrerouting(pkt, nil, "eth0", nf) || it.CheckInput(pkt, "eth0", nf) {
		t.Fatal("expected last INPUT chain to drop the packet")
	}
	id := stack.TransportEndpointID{Local: netip.AddrPortFrom(ip.DstAddr, tcp.DstPort), Remote: netip.AddrPortFrom(ip.SrcAddr, tcp.SrcPort)}
	if _, _, err := it.OriginalDst(id, header.IPv6ProtocolNumber, header.TCPProtocolNumber); err != nil {
		t.Fatalf("last INPUT chain prevented IPv6 confirmation: %v", err)
	}
}
