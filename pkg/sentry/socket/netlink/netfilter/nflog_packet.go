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

package netfilter

import (
	"bytes"
	"encoding/binary"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	_ = iota
	nfulaPacketHeader
	nfulaMark
	nfulaTimestamp
	nfulaInDev
	nfulaOutDev
	_ // NFULA_IFINDEX_PHYSINDEV
	_ // NFULA_IFINDEX_PHYSOUTDEV
	nfulaHWAddr
	nfulaPayload
	nfulaPrefix
	nfulaUID
	nfulaSeq
	nfulaSeqGlobal
	nfulaGID
	nfulaHWType
	nfulaHWHeader
	nfulaHWLength
	nfulaCT
	nfulaCTInfo
)

func (r *ulogRegistry) putPacketMetadata(m *nlmsg.Message, g *ulogGroup, pkt *stack.PacketBuffer, ctx stack.TargetContext, rule *stack.PacketLogRule) {
	m.Put(&linux.NetFilterGenMsg{
		Family:     familyOf(pkt.NetworkProtocolNumber),
		ResourceID: nlmsg.HostToNetU16(rule.Group),
	})
	var h [4]byte
	binary.BigEndian.PutUint16(h[:2], uint16(pkt.NetworkProtocolNumber))
	h[2] = byte(ctx.Hook)
	m.PutAttr(nfulaPacketHeader, primitive.AsByteSlice(h[:]))
	end := bytes.IndexByte(rule.Prefix[:], 0) + 1
	m.PutAttr(nfulaPrefix, primitive.AsByteSlice(rule.Prefix[:end]))
	if ctx.InNIC != nil {
		m.PutAttr(nfulaInDev, nlmsg.PutU32(uint32(ctx.InNIC.ID())))
		putIncomingLink(m, pkt, ctx)
	}
	if ctx.OutNIC != 0 {
		m.PutAttr(nfulaOutDev, nlmsg.PutU32(uint32(ctx.OutNIC)))
	}
	if pkt.Mark != 0 {
		m.PutAttr(nfulaMark, nlmsg.PutU32(pkt.Mark))
	}
	if ctx.Hook <= stack.Forward {
		now := r.clock.Now()
		var ts [16]byte
		binary.BigEndian.PutUint64(ts[:8], uint64(now.Unix()))
		binary.BigEndian.PutUint64(ts[8:], uint64(now.Nanosecond()/1000))
		m.PutAttr(nfulaTimestamp, primitive.AsByteSlice(ts[:]))
	}
	if uid, gid, ok := pkt.FileCredentials.IDs(); ok {
		m.PutAttr(nfulaUID, nlmsg.PutU32(uint32(g.userNS.MapFromKUID(auth.KUID(uid)).OrOverflow())))
		m.PutAttr(nfulaGID, nlmsg.PutU32(uint32(g.userNS.MapFromKGID(auth.KGID(gid)).OrOverflow())))
	}
	if g.flags&nfulnlSeq != 0 {
		m.PutAttr(nfulaSeq, nlmsg.PutU32(g.seq))
	}
	if g.flags&nfulnlSeqGlobal != 0 {
		m.PutAttr(nfulaSeqGlobal, nlmsg.PutU32(r.globalSeq+1))
	}
	if g.flags&nfulnlConntrack != 0 {
		putPacketConntrack(m, pkt, ctx.Table)
	}
}

func putIncomingLink(m *nlmsg.Message, pkt *stack.PacketBuffer, ctx stack.TargetContext) {
	link, kind := ctx.PacketLogLink(pkt)
	var hwType uint16
	switch kind {
	case header.ARPHardwareNone:
		hwType = linux.ARPHRD_NONE
		link = nil
	case header.ARPHardwareEther, header.ARPHardwareLoopback:
		hwType = linux.ARPHRD_ETHER
		if kind == header.ARPHardwareLoopback {
			hwType = linux.ARPHRD_LOOPBACK
		}
		if len(link) == 0 && ctx.InNIC.ARPHardwareType() == header.ARPHardwareLoopback {
			var lo [header.EthernetMinimumSize]byte
			addr := ctx.InNIC.LinkAddress()
			header.Ethernet(lo[:]).Encode(&header.EthernetFields{
				SrcAddr: addr,
				DstAddr: addr,
				Type:    pkt.NetworkProtocolNumber,
			})
			link = lo[:]
		}
		if len(link) >= header.EthernetMinimumSize {
			link = link[:header.EthernetMinimumSize]
			var addr [12]byte
			binary.BigEndian.PutUint16(addr[:2], header.EthernetAddressSize)
			copy(addr[4:], header.Ethernet(link).SourceAddress())
			m.PutAttr(nfulaHWAddr, primitive.AsByteSlice(addr[:]))
		} else if ctx.InNIC.ARPHardwareType() == header.ARPHardwareNone {
			// A TUN packet's MAC and network headers start at the same offset.
			link = pkt.NetworkHeader().Slice()[:header.EthernetMinimumSize]
		} else {
			return
		}
	default:
		return
	}
	m.PutAttr(nfulaHWType, nlmsg.PutU16(hwType))
	m.PutAttr(nfulaHWLength, nlmsg.PutU16(uint16(len(link))))
	m.PutAttr(nfulaHWHeader, primitive.AsByteSlice(link))
}

func putPacketConntrack(m *nlmsg.Message, pkt *stack.PacketBuffer, table stack.TableID) {
	e, info, ok := pkt.PacketConntrack(table)
	if !ok {
		return
	}
	var storage [288]byte
	ct := nlmsg.NewMessageIn(storage[:], linux.NetlinkMessageHeader{})
	putConntrackAttrs(&ct, e)
	if e.Mark != 0 {
		ct.PutAttr(ctaMark, nlmsg.PutU32(e.Mark))
	}
	putConntrackCounters(&ct, e.Counters)
	m.PutNestedAttr(nfulaCT|linux.NLA_F_NESTED, ct.Buffer()[linux.NetlinkMessageHeaderSize:])
	m.PutAttr(nfulaCTInfo, nlmsg.PutU32(info))
}
