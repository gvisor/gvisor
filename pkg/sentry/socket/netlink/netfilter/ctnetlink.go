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
	ctaFilter        = 25

	ctaFilterOrigFlags  = 1
	ctaFilterReplyFlags = 2

	ctaCountersPackets = 1
	ctaCountersBytes   = 2

	ctaTupleIP    = 1
	ctaTupleProto = 2
	ctaTupleZone  = 3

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

const (
	ctFilterSrcIP uint32 = 1 << iota
	ctFilterDstIP
	ctFilterZone
	ctFilterProto
	ctFilterSrcPort
	ctFilterDstPort
	ctFilterICMPType
	ctFilterICMPCode
	ctFilterICMPID
	ctFilterICMPv6Type
	ctFilterICMPv6Code
	ctFilterICMPv6ID
	ctFilterAll = 1<<iota - 1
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
	cmd := uint8(hdr.NetFilterMsgType())
	if !ok || (cmd != ipctnlMsgCtDelete && gen.Version != linux.NFNETLINK_V0) {
		return syserr.ErrInvalidArgument
	}
	attrs, err := parseConntrackAttrs(cmd, view)
	if err != nil {
		return err
	}
	table := st.IPTables().ConnTrack()
	if cmd == ipctnlMsgCtDelete {
		return attrs.deleteConntrack(table, gen)
	}
	filter, err := attrs.parseFilter(cmd, gen)
	if err != nil {
		return err
	}
	if (cmd == ipctnlMsgCtGet || cmd == ipctnlMsgCtGetCtrZero) && hdr.Flags&linux.NLM_F_DUMP == linux.NLM_F_DUMP {
		d := &conntrackDump{scan: table.Scanner(), filter: filter, zero: cmd == ipctnlMsgCtGetCtrZero}
		return s.StartDump(ctx, ms, d)
	}
	switch cmd {
	case ipctnlMsgCtNew:
		if !filter.hasMark || hdr.Flags&(linux.NLM_F_CREATE|linux.NLM_F_EXCL) != 0 {
			return syserr.ErrNotSupported
		}
		filter.hasMark = false
	case ipctnlMsgCtGet, ipctnlMsgCtGetCtrZero:
	default:
		return syserr.ErrNotSupported
	}
	tuple, ok := filter.fullTuple()
	if !ok {
		return syserr.ErrInvalidArgument
	}
	e, ok := table.Lookup(tuple)
	if !ok || !filter.matches(e) {
		return syserr.ErrNoFileOrDir
	}
	if cmd == ipctnlMsgCtNew {
		if !e.SetMark(filter.mark, filter.markMask) {
			return syserr.ErrNoFileOrDir
		}
		return nil
	}
	m := ms.AddMessage(linux.NetlinkMessageHeader{Type: ctnetlinkNewMsgType})
	putConntrackEntry(m, e)
	if cmd == ipctnlMsgCtGetCtrZero {
		e.Counters = e.TakeCounters()
	}
	putConntrackCounters(m, e.Counters)
	return nil
}

func (a *conntrackAttrs) deleteConntrack(table *stack.ConnTrack, gen linux.NetFilterGenMsg) *syserr.Error {
	if a.filtered || (a.tuples[ctaTupleOrig] == nil && a.tuples[ctaTupleReply] == nil) {
		filter, err := a.parseFilter(ipctnlMsgCtDelete, gen)
		if err != nil {
			return err
		}
		filter.flushTable(table.Scanner())
		return nil
	}

	tuple := a.tuples[ctaTupleOrig]
	if tuple == nil {
		tuple = a.tuples[ctaTupleReply]
	}
	var zone uint16
	key, err := parseConntrackTuple(tuple, conntrackTupleSelector{zone: &zone, flags: ctFilterAll, family: gen.Family})
	if err != nil {
		return err
	}
	if zone != 0 || key.noMatch {
		return syserr.ErrNoFileOrDir
	}
	e, ok := table.Lookup(key.tuple)
	if !ok || (a.id != nil && binary.BigEndian.Uint32(a.id) != e.ID) {
		return syserr.ErrNoFileOrDir
	}
	if !e.Delete() {
		return syserr.ErrNoFileOrDir
	}
	return nil
}

func (f conntrackFilter) flushTable(scan stack.ConntrackScan) {
	var entries []stack.ConntrackEntry
	for more := true; more; {
		entries, more = scan(entries[:0])
		for _, e := range entries {
			if f.matchesTuples(e) {
				e.DeleteIfMark(f.mark, f.markMask)
			}
		}
	}
}

type conntrackTupleSelector struct {
	zone      *uint16
	flags     uint32
	direction uint16
	family    uint8
}

type conntrackTupleFilter struct {
	tuple                  stack.ConntrackTuple
	noMatch                bool
	missingICMPFields      bool
	hasProto               bool
	hasSrcPort, hasDstPort bool
}

func (t conntrackTupleFilter) full() bool {
	return t.tuple.Src.IsValid() && t.tuple.Dst.IsValid() && t.hasProto && t.hasSrcPort && t.hasDstPort && !t.missingICMPFields
}

func (t conntrackTupleFilter) matches(tuple stack.ConntrackTuple) bool {
	return !t.noMatch && (t.tuple.NetProto == 0 || t.tuple.NetProto == tuple.NetProto) &&
		(!t.hasProto || t.tuple.TransProto == tuple.TransProto) &&
		(!t.tuple.Src.IsValid() || t.tuple.Src == tuple.Src) &&
		(!t.tuple.Dst.IsValid() || t.tuple.Dst == tuple.Dst) &&
		(!t.hasSrcPort || t.tuple.SrcPort == tuple.SrcPort) &&
		(!t.hasDstPort || t.tuple.DstPort == tuple.DstPort)
}

func parseConntrackTuple(v nlmsg.AttrsView, sel conntrackTupleSelector) (conntrackTupleFilter, *syserr.Error) {
	var t conntrackTupleFilter
	var attrs [ctaTupleZone + 1]nlmsg.AttrsView
	for !v.Empty() {
		hdr, data, rest, ok := v.ParseFirst()
		if !ok {
			return t, syserr.ErrInvalidArgument
		}
		v = rest
		typ := hdr.Type & linux.NLA_TYPE_MASK
		switch typ {
		case ctaTupleIP, ctaTupleProto:
			if len(data) != 0 && len(data) < linux.NetlinkAttrHeaderSize {
				return t, syserr.ErrRange
			}
		case ctaTupleZone:
			if sel.flags == 0 {
				return t, syserr.ErrNotSupported
			}
			if len(data) < 2 {
				return t, syserr.ErrRange
			}
		default:
			return t, syserr.ErrNotSupported
		}
		if sel.flags == 0 && attrs[typ] != nil {
			return t, syserr.ErrInvalidArgument
		}
		attrs[typ] = data
	}
	if sel.flags != 0 && sel.family != linux.AF_INET && sel.family != linux.AF_INET6 {
		return t, syserr.ErrNotSupported
	}
	ip, proto := attrs[ctaTupleIP], attrs[ctaTupleProto]
	if sel.flags == 0 && ip == nil && proto == nil {
		return t, syserr.ErrInvalidArgument
	}
	if sel.flags&(ctFilterSrcIP|ctFilterDstIP) != 0 || (sel.flags == 0 && ip != nil) {
		if err := t.parseIPs(ip, sel); err != nil {
			return t, err
		}
	}
	if sel.flags&ctFilterProto != 0 || (sel.flags == 0 && proto != nil) {
		if err := t.parseL4(proto, sel); err != nil {
			return t, err
		}
	} else if sel.flags&^(ctFilterSrcIP|ctFilterDstIP|ctFilterZone) != 0 {
		return t, syserr.ErrInvalidArgument
	}
	if sel.flags&ctFilterZone != 0 && attrs[ctaTupleZone] != nil {
		if *sel.zone != 0 {
			return t, syserr.ErrInvalidArgument
		}
		*sel.zone = binary.BigEndian.Uint16(attrs[ctaTupleZone])
	}
	if (t.tuple.TransProto == header.ICMPv4ProtocolNumber && t.tuple.NetProto == header.IPv6ProtocolNumber) ||
		(t.tuple.TransProto == header.ICMPv6ProtocolNumber && t.tuple.NetProto == header.IPv4ProtocolNumber) {
		return t, syserr.ErrInvalidArgument
	}
	return t, nil
}

func (t *conntrackTupleFilter) parseIPs(v nlmsg.AttrsView, sel conntrackTupleSelector) *syserr.Error {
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
		if len(data) < wantLen {
			return syserr.ErrRange
		}
		addr, flag := &t.tuple.Dst, ctFilterDstIP
		if typ == ctaIPv4Src || typ == ctaIPv6Src {
			addr, flag = &t.tuple.Src, ctFilterSrcIP
		}
		if sel.flags != 0 {
			if sel.flags&flag == 0 || familyOf(proto) != sel.family {
				continue
			}
		} else if len(data) != wantLen || addr.IsValid() || (t.tuple.NetProto != 0 && t.tuple.NetProto != proto) {
			return syserr.ErrInvalidArgument
		}
		*addr, _ = netip.AddrFromSlice(data[:wantLen])
		t.tuple.NetProto = proto
	}
	if (sel.flags&ctFilterSrcIP != 0 && !t.tuple.Src.IsValid()) || (sel.flags&ctFilterDstIP != 0 && !t.tuple.Dst.IsValid()) {
		return syserr.ErrInvalidArgument
	}
	return nil
}

type conntrackProtoAttrs [ctaProtoICMPv6Code + 1][]byte

func (data *conntrackProtoAttrs) selectFields(proto tcpip.TransportProtocolNumber, flags uint32) *syserr.Error {
	var fields [ctaProtoICMPv6Code + 1]uint32
	switch proto {
	case header.TCPProtocolNumber, header.UDPProtocolNumber:
		fields[ctaProtoSrcPort], fields[ctaProtoDstPort] = ctFilterSrcPort, ctFilterDstPort
	case header.ICMPv4ProtocolNumber:
		fields[ctaProtoICMPType], fields[ctaProtoICMPCode], fields[ctaProtoICMPID] = ctFilterICMPType, ctFilterICMPCode, ctFilterICMPID
	case header.ICMPv6ProtocolNumber:
		fields[ctaProtoICMPv6Type], fields[ctaProtoICMPv6Code], fields[ctaProtoICMPv6ID] = ctFilterICMPv6Type, ctFilterICMPv6Code, ctFilterICMPv6ID
	}
	for typ, flag := range fields {
		if flags&flag == 0 {
			data[typ] = nil
		} else if data[typ] == nil {
			return syserr.ErrInvalidArgument
		}
	}
	return nil
}

func (t *conntrackTupleFilter) parseL4(v nlmsg.AttrsView, sel conntrackTupleSelector) *syserr.Error {
	var data conntrackProtoAttrs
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
		if len(value) < wantLen {
			return syserr.ErrRange
		}
		if sel.flags == 0 && (len(value) != wantLen || data[typ] != nil) {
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
	if sel.flags != 0 {
		if !t.hasProto {
			return syserr.ErrInvalidArgument
		}
		if err := data.selectFields(t.tuple.TransProto, sel.flags); err != nil {
			return err
		}
	}
	reply := sel.direction == ctaTupleReply
	id, typ, code, expected := echoFields(t.tuple.TransProto, reply)
	if id != 0 {
		if sel.direction == 0 && data[typ][0] != expected {
			reply = true
			_, _, _, expected = echoFields(t.tuple.TransProto, reply)
		}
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
			if sel.flags == 0 || !validConntrackICMPType(t.tuple.TransProto, p[0]) {
				return syserr.ErrInvalidArgument
			}
			t.noMatch = true
		}
		if p := data[code]; p != nil && p[0] != 0 {
			if sel.flags == 0 {
				return syserr.ErrInvalidArgument
			}
			t.noMatch = true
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

func validConntrackICMPType(proto tcpip.TransportProtocolNumber, typ uint8) bool {
	if proto == header.ICMPv4ProtocolNumber {
		return typ == uint8(header.ICMPv4Echo) || typ == uint8(header.ICMPv4EchoReply) || (typ >= 13 && typ <= 18)
	}
	return typ == uint8(header.ICMPv6EchoRequest) || typ == uint8(header.ICMPv6EchoReply) || typ == 139 || typ == 140
}

type conntrackFilter struct {
	orig, reply    conntrackTupleFilter
	family         uint8
	hasMark, hasID bool
	mark, markMask uint32
	id             uint32
}

type conntrackAttrs struct {
	tuples         [ctaTupleReply + 1]nlmsg.AttrsView
	flags          [ctaTupleReply + 1]uint32
	filtered       bool
	mark, mask, id []byte
}

func parseConntrackAttrs(cmd uint8, v nlmsg.AttrsView) (conntrackAttrs, *syserr.Error) {
	var a conntrackAttrs
	var present uint32
	var filter nlmsg.AttrsView
	var filterType uint16
	for !v.Empty() {
		hdr, data, rest, ok := v.ParseFirst()
		if !ok {
			return a, syserr.ErrInvalidArgument
		}
		v = rest
		typ := hdr.Type & linux.NLA_TYPE_MASK
		bit := uint32(1) << typ
		if cmd != ipctnlMsgCtDelete && present&bit != 0 {
			return a, syserr.ErrInvalidArgument
		}
		present |= bit
		switch typ {
		case ctaTupleOrig, ctaTupleReply, ctaFilter:
			if len(data) != 0 && len(data) < linux.NetlinkAttrHeaderSize {
				return a, syserr.ErrRange
			}
			if typ == ctaFilter {
				if cmd != ipctnlMsgCtDelete {
					return a, syserr.ErrNotSupported
				}
				filter, filterType = data, hdr.Type
			} else {
				a.tuples[typ] = data
			}
		case ctaMark, ctaMarkMask, ctaID:
			if len(data) < 4 {
				return a, syserr.ErrRange
			}
			if cmd != ipctnlMsgCtDelete && len(data) > 4 {
				return a, syserr.ErrInvalidArgument
			}
			switch typ {
			case ctaMark:
				a.mark = data
			case ctaMarkMask:
				a.mask = data
			case ctaID:
				a.id = data
			}
		default:
			return a, syserr.ErrNotSupported
		}
	}
	if filterType != 0 {
		if filterType&linux.NLA_F_NESTED == 0 {
			return a, syserr.ErrInvalidArgument
		}
		a.filtered = true
		if err := a.parseFlags(filter); err != nil {
			return a, err
		}
	}
	return a, nil
}

func (a *conntrackAttrs) parseFlags(v nlmsg.AttrsView) *syserr.Error {
	for !v.Empty() {
		hdr, data, rest, ok := v.ParseFirst()
		if !ok || len(data) != 4 || hdr.Type&linux.NLA_F_NESTED != 0 {
			return syserr.ErrInvalidArgument
		}
		v = rest
		switch hdr.Type & linux.NLA_TYPE_MASK {
		case ctaFilterOrigFlags:
			a.flags[ctaTupleOrig] = binary.NativeEndian.Uint32(data)
		case ctaFilterReplyFlags:
			a.flags[ctaTupleReply] = binary.NativeEndian.Uint32(data)
		default:
			return syserr.ErrInvalidArgument
		}
	}
	if (a.flags[ctaTupleOrig]|a.flags[ctaTupleReply])&^ctFilterAll != 0 {
		return syserr.ErrNotSupported
	}
	return nil
}

func (a *conntrackAttrs) parseFilter(cmd uint8, gen linux.NetFilterGenMsg) (conntrackFilter, *syserr.Error) {
	f := conntrackFilter{family: gen.Family}
	if a.mark != nil {
		f.mark, f.hasMark = binary.BigEndian.Uint32(a.mark), true
		f.markMask = ^uint32(0)
		if a.mask != nil {
			f.markMask = binary.BigEndian.Uint32(a.mask)
		}
	} else if a.mask != nil {
		return f, syserr.ErrInvalidArgument
	}
	flush := cmd == ipctnlMsgCtDelete
	if flush {
		if !a.filtered && gen.Version == linux.NFNETLINK_V0 {
			f.family = linux.AF_UNSPEC
		}
	} else {
		if gen.Family != linux.AF_UNSPEC && gen.Family != linux.AF_INET && gen.Family != linux.AF_INET6 {
			return f, syserr.ErrAddressFamilyNotSupported
		}
		if a.id != nil {
			f.id, f.hasID = binary.BigEndian.Uint32(a.id), true
		}
	}
	var zone uint16
	for _, typ := range [...]uint16{ctaTupleOrig, ctaTupleReply} {
		if flush && a.flags[typ] == 0 {
			continue
		}
		if a.tuples[typ] == nil {
			if a.flags[typ] != 0 {
				return f, syserr.ErrInvalidArgument
			}
			continue
		}
		sel := conntrackTupleSelector{zone: &zone, flags: a.flags[typ], family: gen.Family, direction: typ}
		t, err := parseConntrackTuple(a.tuples[typ], sel)
		if err != nil {
			return f, err
		}
		if t.tuple.NetProto != 0 && f.family != linux.AF_UNSPEC && familyOf(t.tuple.NetProto) != f.family {
			return f, syserr.ErrInvalidArgument
		}
		if typ == ctaTupleReply {
			f.reply = t
		} else {
			f.orig = t
		}
	}
	return f, nil
}

func (f conntrackFilter) matchesTuples(e stack.ConntrackEntry) bool {
	return (f.family == linux.AF_UNSPEC || f.family == familyOf(e.Original.NetProto)) &&
		f.orig.matches(e.Original) && f.reply.matches(e.Reply)
}

func (f conntrackFilter) matches(e stack.ConntrackEntry) bool {
	return f.matchesTuples(e) && (!f.hasMark || e.Mark&f.markMask == f.mark) &&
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
