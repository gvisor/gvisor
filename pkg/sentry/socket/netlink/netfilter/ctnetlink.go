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
	"encoding/binary"
	"net/netip"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	ipctnlMsgCtNew        = 0
	ipctnlMsgCtGet        = 1
	ipctnlMsgCtDelete     = 2
	ipctnlMsgCtGetCtrZero = 3
	ipctnlMsgExpGet       = 1

	ctnetlinkNewMsgType = linux.NFNL_SUBSYS_CTNETLINK<<8 | ipctnlMsgCtNew
)

const (
	ctaTupleOrig     = 1
	ctaTupleReply    = 2
	ctaStatus        = 3
	ctaProtoInfo     = 4
	ctaTimeout       = 7
	ctaMark          = 8
	ctaCountersOrig  = 9
	ctaCountersReply = 10
	ctaUse           = 11
	ctaID            = 12
	ctaMarkMask      = 21

	ctaCountersPackets = 1
	ctaCountersBytes   = 2

	ctaTupleIP    = 1
	ctaTupleProto = 2

	ctaIPv4Src = 1
	ctaIPv4Dst = 2
	ctaIPv6Src = 3
	ctaIPv6Dst = 4

	ctaProtoNum        = 1
	ctaProtoSrcPort    = 2
	ctaProtoDstPort    = 3
	ctaProtoICMPID     = 4
	ctaProtoICMPType   = 5
	ctaProtoICMPCode   = 6
	ctaProtoICMPv6ID   = 7
	ctaProtoICMPv6Type = 8
	ctaProtoICMPv6Code = 9

	ctaProtoInfoTCP      = 1
	ctaProtoInfoTCPState = 1
)

// processExpect answers only an enumeration request. The stack does not track
// expectations, so there are no entries to return.
func processExpect(msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	hdr := msg.Header()
	if hdr.Flags&linux.NLM_F_REQUEST == 0 {
		return nil
	}
	if hdr.NetFilterMsgType() != ipctnlMsgExpGet || hdr.Flags&linux.NLM_F_DUMP != linux.NLM_F_DUMP {
		return syserr.ErrInvalidArgument
	}
	var gen linux.NetFilterGenMsg
	attrs, ok := msg.GetData(&gen)
	if !ok || gen.Version != linux.NFNETLINK_V0 || len(attrs) != 0 {
		return syserr.ErrInvalidArgument
	}
	ms.Multi = true
	return nil
}

func processConntrack(ctx context.Context, s *netlink.Socket, st *stack.Stack, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	hdr := msg.Header()
	if hdr.Flags&linux.NLM_F_REQUEST == 0 {
		return nil
	}
	var gen linux.NetFilterGenMsg
	view, ok := msg.GetData(&gen)
	if !ok || gen.Version != linux.NFNETLINK_V0 {
		return syserr.ErrInvalidArgument
	}
	cmd := uint8(hdr.NetFilterMsgType())
	filter, err := parseConntrackFilter(cmd, gen.Family, view)
	if err != nil {
		return err
	}

	table := st.IPTables().ConnTrack()
	if (cmd == ipctnlMsgCtGet || cmd == ipctnlMsgCtGetCtrZero) && hdr.Flags&linux.NLM_F_DUMP == linux.NLM_F_DUMP {
		d := &conntrackDump{scan: table.Scanner(), filter: filter, zero: cmd == ipctnlMsgCtGetCtrZero}
		return s.StartDump(ctx, ms, d)
	}
	if filter.flush {
		scan := table.Scanner()
		var entries []stack.ConntrackEntry
		for more := true; more; {
			entries, more = scan(entries[:0])
			for _, e := range entries {
				if filter.matches(e) {
					e.Delete()
				}
			}
		}
		return nil
	}
	switch cmd {
	case ipctnlMsgCtNew:
		if !filter.hasMark || hdr.Flags&(linux.NLM_F_CREATE|linux.NLM_F_EXCL) != 0 {
			return syserr.ErrNotSupported
		}
	case ipctnlMsgCtGet, ipctnlMsgCtGetCtrZero, ipctnlMsgCtDelete:
	default:
		return syserr.ErrNotSupported
	}
	tuple, ok := filter.fullTuple()
	if !ok {
		return syserr.ErrInvalidArgument
	}
	e, ok := table.Lookup(tuple)
	if !ok {
		return syserr.ErrNoFileOrDir
	}
	if cmd == ipctnlMsgCtNew {
		filter.hasMark = false
	}
	if !filter.matches(e) {
		return syserr.ErrNoFileOrDir
	}
	switch cmd {
	case ipctnlMsgCtNew:
		if !e.SetMark(filter.mark, filter.markMask) {
			return syserr.ErrNoFileOrDir
		}
	case ipctnlMsgCtDelete:
		if !e.Delete() {
			return syserr.ErrNoFileOrDir
		}
	default:
		m := ms.AddMessage(linux.NetlinkMessageHeader{Type: ctnetlinkNewMsgType})
		putConntrackEntry(m, e)
		if cmd == ipctnlMsgCtGetCtrZero {
			e.Counters = e.TakeCounters()
		}
		putConntrackCounters(m, e.Counters)
	}
	return nil
}

type conntrackTupleFilter struct {
	tuple                  stack.ConntrackTuple
	missingICMPFields      bool
	hasProto               bool
	hasSrcPort, hasDstPort bool
}

func (t conntrackTupleFilter) full() bool {
	return t.tuple.Src.IsValid() && t.tuple.Dst.IsValid() && t.hasProto && t.hasSrcPort && t.hasDstPort && !t.missingICMPFields
}

func (t conntrackTupleFilter) matches(tuple stack.ConntrackTuple) bool {
	return (t.tuple.NetProto == 0 || t.tuple.NetProto == tuple.NetProto) &&
		(!t.hasProto || t.tuple.TransProto == tuple.TransProto) &&
		(!t.tuple.Src.IsValid() || t.tuple.Src == tuple.Src) &&
		(!t.tuple.Dst.IsValid() || t.tuple.Dst == tuple.Dst) &&
		(!t.hasSrcPort || t.tuple.SrcPort == tuple.SrcPort) &&
		(!t.hasDstPort || t.tuple.DstPort == tuple.DstPort)
}

func parseConntrackTuple(v nlmsg.AttrsView, reply bool) (conntrackTupleFilter, *syserr.Error) {
	var t conntrackTupleFilter
	var present uint8
	for !v.Empty() {
		hdr, data, rest, ok := v.ParseFirst()
		if !ok {
			return t, syserr.ErrInvalidArgument
		}
		v = rest
		typ := hdr.Type & linux.NLA_TYPE_MASK
		if typ != ctaTupleIP && typ != ctaTupleProto {
			return t, syserr.ErrNotSupported
		}
		bit := uint8(1) << typ
		if present&bit != 0 {
			return t, syserr.ErrInvalidArgument
		}
		present |= bit
		var err *syserr.Error
		if typ == ctaTupleIP {
			err = t.parseIPs(nlmsg.AttrsView(data))
		} else {
			err = t.parseL4(nlmsg.AttrsView(data), reply)
		}
		if err != nil {
			return t, err
		}
	}
	if present == 0 || (t.tuple.TransProto == header.ICMPv4ProtocolNumber && t.tuple.NetProto == header.IPv6ProtocolNumber) ||
		(t.tuple.TransProto == header.ICMPv6ProtocolNumber && t.tuple.NetProto == header.IPv4ProtocolNumber) {
		return t, syserr.ErrInvalidArgument
	}
	return t, nil
}

func (t *conntrackTupleFilter) parseIPs(v nlmsg.AttrsView) *syserr.Error {
	if v.Empty() {
		return syserr.ErrInvalidArgument
	}
	for !v.Empty() {
		hdr, data, rest, ok := v.ParseFirst()
		if !ok {
			return syserr.ErrInvalidArgument
		}
		v = rest
		typ := hdr.Type & linux.NLA_TYPE_MASK
		var proto tcpip.NetworkProtocolNumber
		var wantLen int
		switch typ {
		case ctaIPv4Src, ctaIPv4Dst:
			proto, wantLen = header.IPv4ProtocolNumber, header.IPv4AddressSize
		case ctaIPv6Src, ctaIPv6Dst:
			proto, wantLen = header.IPv6ProtocolNumber, header.IPv6AddressSize
		default:
			return syserr.ErrNotSupported
		}
		if len(data) != wantLen || (t.tuple.NetProto != 0 && t.tuple.NetProto != proto) {
			return syserr.ErrInvalidArgument
		}
		addr := &t.tuple.Dst
		if typ == ctaIPv4Src || typ == ctaIPv6Src {
			addr = &t.tuple.Src
		}
		if addr.IsValid() {
			return syserr.ErrInvalidArgument
		}
		*addr, _ = netip.AddrFromSlice(data)
		t.tuple.NetProto = proto
	}
	return nil
}

func (t *conntrackTupleFilter) parseL4(v nlmsg.AttrsView, reply bool) *syserr.Error {
	var data [ctaProtoICMPv6Code + 1][]byte
	var found bool
	for !v.Empty() {
		hdr, value, rest, ok := v.ParseFirst()
		if !ok {
			return syserr.ErrInvalidArgument
		}
		v = rest
		typ := hdr.Type & linux.NLA_TYPE_MASK
		if typ == 0 || typ >= uint16(len(data)) {
			return syserr.ErrNotSupported
		}
		wantLen := 1
		switch typ {
		case ctaProtoSrcPort, ctaProtoDstPort, ctaProtoICMPID, ctaProtoICMPv6ID:
			wantLen = 2
		}
		if len(value) != wantLen || data[typ] != nil {
			return syserr.ErrInvalidArgument
		}
		data[typ], found = value, true
	}
	if !found {
		return syserr.ErrInvalidArgument
	}
	if p := data[ctaProtoNum]; p != nil {
		t.tuple.TransProto, t.hasProto = tcpip.TransportProtocolNumber(p[0]), true
	}
	id, typ, code, expected := echoFields(t.tuple.TransProto, reply)
	if id != 0 {
		t.missingICMPFields = data[typ] == nil || data[code] == nil
		if data[ctaProtoSrcPort] != nil || data[ctaProtoDstPort] != nil {
			return syserr.ErrInvalidArgument
		}
		if p := data[id]; p != nil {
			if reply {
				t.tuple.DstPort = binary.BigEndian.Uint16(p)
			} else {
				t.tuple.SrcPort = binary.BigEndian.Uint16(p)
			}
			t.hasSrcPort, t.hasDstPort = true, true
		}
		if p := data[typ]; p != nil && p[0] != expected {
			return syserr.ErrInvalidArgument
		}
		if p := data[code]; p != nil && p[0] != 0 {
			return syserr.ErrInvalidArgument
		}
	}
	for n := ctaProtoICMPID; n < len(data); n++ {
		if n != int(id) && n != int(typ) && n != int(code) && data[n] != nil {
			return syserr.ErrInvalidArgument
		}
	}
	if p := data[ctaProtoSrcPort]; p != nil {
		t.tuple.SrcPort, t.hasSrcPort = binary.BigEndian.Uint16(p), true
	}
	if p := data[ctaProtoDstPort]; p != nil {
		t.tuple.DstPort, t.hasDstPort = binary.BigEndian.Uint16(p), true
	}
	return nil
}

type conntrackFilter struct {
	orig, reply    conntrackTupleFilter
	family         uint8
	flush          bool
	hasMark, hasID bool
	mark, markMask uint32
	id             uint32
}

func parseConntrackFilter(cmd, family uint8, v nlmsg.AttrsView) (conntrackFilter, *syserr.Error) {
	f := conntrackFilter{family: family, markMask: ^uint32(0)}
	var present uint32
	var tuples [ctaTupleReply + 1]nlmsg.AttrsView
	for !v.Empty() {
		hdr, data, rest, ok := v.ParseFirst()
		if !ok {
			return f, syserr.ErrInvalidArgument
		}
		v = rest
		typ := hdr.Type & linux.NLA_TYPE_MASK
		bit := uint32(1) << typ
		if present&bit != 0 {
			return f, syserr.ErrInvalidArgument
		}
		present |= bit
		switch typ {
		case ctaTupleOrig, ctaTupleReply:
			if len(data) != 0 && len(data) < linux.NetlinkAttrHeaderSize {
				return f, syserr.ErrRange
			}
			tuples[typ] = data
		case ctaMark, ctaMarkMask, ctaID:
			if len(data) < 4 {
				return f, syserr.ErrRange
			}
			if len(data) > 4 {
				return f, syserr.ErrInvalidArgument
			}
			value := binary.BigEndian.Uint32(data)
			switch typ {
			case ctaMark:
				f.mark, f.hasMark = value, true
			case ctaMarkMask:
				f.markMask = value
			case ctaID:
				f.id, f.hasID = value, true
			}
		default:
			return f, syserr.ErrNotSupported
		}
	}
	if present&(1<<ctaMarkMask) != 0 && !f.hasMark {
		return f, syserr.ErrInvalidArgument
	}
	if cmd == ipctnlMsgCtDelete && present&(1<<ctaTupleOrig|1<<ctaTupleReply) == 0 {
		f.flush = true
		f.family = linux.AF_UNSPEC
		f.hasID = false
		return f, nil
	}
	if family != linux.AF_INET && family != linux.AF_INET6 {
		if cmd == ipctnlMsgCtDelete {
			return f, syserr.ErrNotSupported
		}
		if family != linux.AF_UNSPEC {
			return f, syserr.ErrAddressFamilyNotSupported
		}
	}
	for _, typ := range [...]uint16{ctaTupleOrig, ctaTupleReply} {
		if present&(1<<typ) == 0 {
			continue
		}
		reply := typ == ctaTupleReply
		t, err := parseConntrackTuple(tuples[typ], reply)
		if err != nil {
			return f, err
		}
		if t.tuple.NetProto != 0 && family != linux.AF_UNSPEC && familyOf(t.tuple.NetProto) != family {
			return f, syserr.ErrInvalidArgument
		}
		if reply {
			f.reply = t
		} else {
			f.orig = t
		}
		if cmd == ipctnlMsgCtDelete {
			break
		}
	}
	return f, nil
}

func (f conntrackFilter) matches(e stack.ConntrackEntry) bool {
	return (f.family == linux.AF_UNSPEC || f.family == familyOf(e.Original.NetProto)) &&
		f.orig.matches(e.Original) && f.reply.matches(e.Reply) &&
		(!f.hasMark || e.Mark&f.markMask == f.mark) &&
		(!f.hasID || f.id == e.ID)
}

func (f conntrackFilter) fullTuple() (stack.ConntrackTuple, bool) {
	if f.orig.full() {
		return f.orig.tuple, true
	}
	return f.reply.tuple, f.reply.full()
}

type conntrackDump struct {
	scan    stack.ConntrackScan
	filter  conntrackFilter
	entries []stack.ConntrackEntry
	next    int
	zero    bool
	done    bool
}

func (d *conntrackDump) DumpChunk(_ context.Context, chunk *nlmsg.MessageSet, limit int) (bool, *syserr.Error) {
	size := 0
	for {
		for d.next < len(d.entries) {
			e := d.entries[d.next]
			if !d.filter.matches(e) {
				d.next++
				continue
			}
			m := chunk.AddMessage(linux.NetlinkMessageHeader{Type: ctnetlinkNewMsgType})
			putConntrackEntry(m, e)
			const countersSize = 2 * (linux.NetlinkAttrHeaderSize + 2*(linux.NetlinkAttrHeaderSize+8))
			size += netlink.MessageSize(m) + countersSize
			if size > limit && len(chunk.Messages) > 1 {
				chunk.Messages[len(chunk.Messages)-1] = nil
				chunk.Messages = chunk.Messages[:len(chunk.Messages)-1]
				return true, nil
			}
			if d.zero {
				e.Counters = e.TakeCounters()
			}
			putConntrackCounters(m, e.Counters)
			d.next++
			if size >= limit {
				return true, nil
			}
		}
		if d.done {
			return false, nil
		}
		clear(d.entries)
		var more bool
		d.entries, more = d.scan(d.entries[:0])
		d.done = !more
		d.next = 0
	}
}

func (d *conntrackDump) DumpDone() {
	d.entries = nil
	d.scan = nil
}

func putConntrackEntry(m *nlmsg.Message, e stack.ConntrackEntry) {
	m.Put(&linux.NetFilterGenMsg{Family: familyOf(e.Original.NetProto), Version: linux.NFNETLINK_V0})
	m.PutNestedAttr(ctaTupleOrig|linux.NLA_F_NESTED, tupleAttrs(e.Original, false))
	m.PutNestedAttr(ctaTupleReply|linux.NLA_F_NESTED, tupleAttrs(e.Reply, true))
	m.PutAttr(ctaStatus, nlmsg.PutU32(e.Status))
	m.PutAttr(ctaTimeout, nlmsg.PutU32(uint32(e.Timeout/time.Second)))
	if e.Original.TransProto == header.TCPProtocolNumber {
		var tcp nlmsg.NestedAttr
		tcp.PutAttr(ctaProtoInfoTCPState, nlmsg.PutU8(e.TCPState))
		var info nlmsg.NestedAttr
		info.PutAttr(ctaProtoInfoTCP|linux.NLA_F_NESTED, primitive.AsByteSlice(tcp))
		m.PutNestedAttr(ctaProtoInfo|linux.NLA_F_NESTED, info)
	}
	m.PutAttr(ctaMark, nlmsg.PutU32(e.Mark))
	m.PutAttr(ctaID, nlmsg.PutU32(e.ID))
	m.PutAttr(ctaUse, nlmsg.PutU32(1))
}

func putConntrackCounters(m *nlmsg.Message, counters [2]stack.ConntrackCounters) {
	for i, attr := range [2]uint16{ctaCountersOrig, ctaCountersReply} {
		var nested nlmsg.NestedAttr
		nested.PutAttr(ctaCountersPackets, nlmsg.PutU64(counters[i].Packets))
		nested.PutAttr(ctaCountersBytes, nlmsg.PutU64(counters[i].Bytes))
		m.PutNestedAttr(attr|linux.NLA_F_NESTED, nested)
	}
}

func familyOf(proto tcpip.NetworkProtocolNumber) uint8 {
	if proto == header.IPv6ProtocolNumber {
		return linux.AF_INET6
	}
	return linux.AF_INET
}

func echoFields(proto tcpip.TransportProtocolNumber, reply bool) (id, typ, code uint16, value uint8) {
	switch proto {
	case header.ICMPv4ProtocolNumber:
		value = uint8(header.ICMPv4Echo)
		if reply {
			value = uint8(header.ICMPv4EchoReply)
		}
		return ctaProtoICMPID, ctaProtoICMPType, ctaProtoICMPCode, value
	case header.ICMPv6ProtocolNumber:
		value = uint8(header.ICMPv6EchoRequest)
		if reply {
			value = uint8(header.ICMPv6EchoReply)
		}
		return ctaProtoICMPv6ID, ctaProtoICMPv6Type, ctaProtoICMPv6Code, value
	}
	return 0, 0, 0, 0
}

func tupleAttrs(t stack.ConntrackTuple, reply bool) nlmsg.NestedAttr {
	var ip nlmsg.NestedAttr
	src, dst := uint16(ctaIPv4Src), uint16(ctaIPv4Dst)
	if t.NetProto == header.IPv6ProtocolNumber {
		src, dst = ctaIPv6Src, ctaIPv6Dst
	}
	ip.PutAttr(src, primitive.AsByteSlice(t.Src.AsSlice()))
	ip.PutAttr(dst, primitive.AsByteSlice(t.Dst.AsSlice()))

	var proto nlmsg.NestedAttr
	proto.PutAttr(ctaProtoNum, nlmsg.PutU8(uint8(t.TransProto)))
	if idAttr, typeAttr, codeAttr, typ := echoFields(t.TransProto, reply); idAttr != 0 {
		id := t.SrcPort
		if reply {
			id = t.DstPort
		}
		proto.PutAttr(idAttr, nlmsg.PutU16(id))
		proto.PutAttr(typeAttr, nlmsg.PutU8(typ))
		proto.PutAttr(codeAttr, nlmsg.PutU8(0))
	} else {
		proto.PutAttr(ctaProtoSrcPort, nlmsg.PutU16(t.SrcPort))
		proto.PutAttr(ctaProtoDstPort, nlmsg.PutU16(t.DstPort))
	}

	var out nlmsg.NestedAttr
	out.PutAttr(ctaTupleIP|linux.NLA_F_NESTED, primitive.AsByteSlice(ip))
	out.PutAttr(ctaTupleProto|linux.NLA_F_NESTED, primitive.AsByteSlice(proto))
	return out
}
