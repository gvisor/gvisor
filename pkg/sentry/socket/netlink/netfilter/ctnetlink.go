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
	ipctnlMsgCtNew            = 0
	ipctnlMsgCtGet            = 1
	ipctnlMsgCtDelete         = 2
	ipctnlMsgCtGetCtrZero     = 3
	ipctnlMsgCtGetStatsCPU    = 4
	ipctnlMsgCtGetStats       = 5
	ipctnlMsgCtGetDying       = 6
	ipctnlMsgCtGetUnconfirmed = 7
	ipctnlMsgExpGet           = 1
	ipctnlMsgExpDelete        = 2

	ctnetlinkNewMsgType = linux.NFNL_SUBSYS_CTNETLINK<<8 | ipctnlMsgCtNew
	nlmFDumpFiltered    = 0x20
)

const (
	ctaTupleOrig      = 1
	ctaTupleReply     = 2
	ctaStatus         = 3
	ctaProtoInfo      = 4
	ctaHelp           = 5
	ctaNATSrc         = 6
	ctaTimeout        = 7
	ctaMark           = 8
	ctaCountersOrig   = 9
	ctaCountersReply  = 10
	ctaUse            = 11
	ctaID             = 12
	ctaNATDst         = 13
	ctaTupleMaster    = 14
	ctaSeqAdjOrig     = 15
	ctaSeqAdjReply    = 16
	ctaZone           = 18
	ctaMarkMask       = 21
	ctaLabels         = 22
	ctaLabelsMask     = 23
	ctaFilter         = 25
	ctaStatusMask     = 26
	ctaTimestampEvent = 27

	ctaFilterOrigFlags  = 1
	ctaFilterReplyFlags = 2
	ctaFilterZone       = 3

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

	ctaProtoInfoTCP           = 1
	ctaProtoInfoSCTP          = 3
	ctaProtoInfoTCPState      = 1
	ctaProtoInfoTCPWScaleOrig = 2
	ctaProtoInfoTCPWScaleResp = 3
	ctaProtoInfoTCPFlagsOrig  = 4
	ctaProtoInfoTCPFlagsResp  = 5

	ctaExpectMaster   = 1
	ctaExpectTuple    = 2
	ctaExpectMask     = 3
	ctaExpectTimeout  = 4
	ctaExpectID       = 5
	ctaExpectHelpName = 6
	ctaExpectZone     = 7
	ctaExpectFlags    = 8
	ctaExpectClass    = 9
	ctaExpectNAT      = 10
	ctaExpectFN       = 11

	// expectFlagsMask is NF_CT_EXPECT_MASK.
	expectFlagsMask = 0x7
	// helperNameLen is NF_CT_HELPER_NAME_LEN, which counts the terminator.
	helperNameLen = 16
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

// processExpect answers expectation requests. The stack does not track
// expectations: a dump returns no entries, a flush removes none and a lookup
// fails with ENOENT once its tuple parses.
func processExpect(msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	hdr := msg.Header()
	if hdr.Flags&linux.NLM_F_REQUEST == 0 {
		return nil
	}
	var gen linux.NetFilterGenMsg
	attrs, ok := msg.GetData(&gen)
	if !ok {
		return nil
	}
	cmd := hdr.NetFilterMsgType()
	if cmd == ipctnlMsgExpGet && hdr.Flags&linux.NLM_F_DUMP != 0 {
		if len(attrs) != 0 {
			return syserr.ErrInvalidArgument
		}
		ms.Multi = true
		return nil
	}
	if cmd != ipctnlMsgExpGet && cmd != ipctnlMsgExpDelete {
		return syserr.ErrInvalidArgument
	}
	tuples, err := parseExpectTuples(attrs)
	if err != nil {
		return err
	}
	tuple := tuples[ctaExpectTuple]
	if tuple == nil && cmd == ipctnlMsgExpGet {
		tuple = tuples[ctaExpectMaster]
	}
	if tuple == nil {
		if cmd == ipctnlMsgExpGet {
			return syserr.ErrInvalidArgument
		}
		return nil
	}
	if _, err := parseConntrackTuple(tuple, conntrackTupleSelector{flags: ctFilterAll, family: gen.Family}); err != nil {
		return err
	}
	return syserr.ErrNoFileOrDir
}

// parseExpectTuples applies exp_nla_policy to every attribute and returns the
// master and expected tuples.
func parseExpectTuples(v nlmsg.AttrsView) ([ctaExpectTuple + 1]nlmsg.AttrsView, *syserr.Error) {
	var tuples [ctaExpectTuple + 1]nlmsg.AttrsView
	for !v.Empty() {
		hdr, data, rest, ok := v.ParseFirst()
		if !ok {
			return tuples, syserr.ErrInvalidArgument
		}
		v = rest
		switch typ := hdr.Type & linux.NLA_TYPE_MASK; typ {
		case ctaExpectMaster, ctaExpectTuple, ctaExpectMask, ctaExpectNAT:
			if len(data) != 0 && len(data) < linux.NetlinkAttrHeaderSize {
				return tuples, syserr.ErrRange
			}
			if typ == ctaExpectMaster || typ == ctaExpectTuple {
				tuples[typ] = data
			}
		case ctaExpectTimeout, ctaExpectID, ctaExpectFlags, ctaExpectClass:
			if len(data) < 4 {
				return tuples, syserr.ErrRange
			}
			if typ == ctaExpectFlags && binary.BigEndian.Uint32(data)&^expectFlagsMask != 0 {
				return tuples, syserr.ErrInvalidArgument
			}
		case ctaExpectZone:
			if len(data) < 2 {
				return tuples, syserr.ErrRange
			}
		case ctaExpectHelpName:
			if bytes.IndexByte(data[:min(len(data), helperNameLen)], 0) < 0 {
				return tuples, syserr.ErrInvalidArgument
			}
			if len(bytes.TrimSuffix(data, []byte{0})) >= helperNameLen {
				return tuples, syserr.ErrRange
			}
		case ctaExpectFN:
			if bytes.IndexByte(data, 0) < 0 {
				return tuples, syserr.ErrInvalidArgument
			}
		}
	}
	return tuples, nil
}

func processConntrack(ctx context.Context, s *netlink.Socket, st *stack.Stack, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	hdr := msg.Header()
	if hdr.Flags&linux.NLM_F_REQUEST == 0 {
		return nil
	}
	var gen linux.NetFilterGenMsg
	view, ok := msg.GetData(&gen)
	if !ok {
		return nil
	}
	cmd := hdr.NetFilterMsgType()
	switch cmd {
	case ipctnlMsgCtNew, ipctnlMsgCtGet, ipctnlMsgCtGetCtrZero, ipctnlMsgCtDelete:
	case ipctnlMsgCtGetStatsCPU, ipctnlMsgCtGetStats, ipctnlMsgCtGetDying, ipctnlMsgCtGetUnconfirmed:
		return syserr.ErrNotSupported
	default:
		return syserr.ErrInvalidArgument
	}
	attrs, err := parseConntrackAttrs(view)
	if err != nil {
		return err
	}
	table := st.IPTables().ConnTrack()
	dump := (cmd == ipctnlMsgCtGet || cmd == ipctnlMsgCtGetCtrZero) && hdr.Flags&linux.NLM_F_DUMP != 0
	flush := cmd == ipctnlMsgCtDelete && (attrs.filter != nil || (attrs.tuples[ctaTupleOrig] == nil && attrs.tuples[ctaTupleReply] == nil))
	if dump || flush {
		if flush && attrs.filter == nil && gen.Version == linux.NFNETLINK_V0 {
			gen.Family = linux.AF_UNSPEC
		}
		filter, err := attrs.parseFilter(gen.Family)
		if err != nil {
			return err
		}
		if flush {
			filter.flushTable(table.Scanner())
			return nil
		}
		d := &conntrackDump{scan: table.Scanner(), filter: filter, zero: cmd == ipctnlMsgCtGetCtrZero}
		return s.StartDump(ctx, ms, d)
	}
	e, err := attrs.lookup(table, gen.Family, hdr)
	if err != nil {
		return err
	}
	switch cmd {
	case ipctnlMsgCtDelete:
		if (attrs.id != nil && binary.BigEndian.Uint32(attrs.id) != e.ID) || !e.Delete() {
			return syserr.ErrNoFileOrDir
		}
		return nil
	case ipctnlMsgCtNew:
		if hdr.Flags&linux.NLM_F_EXCL != 0 {
			return syserr.ErrExists
		}
		return attrs.update(e)
	}
	reply := linux.NetlinkMessageHeader{Type: ctnetlinkNewMsgType}
	if ms.PortID != 0 {
		reply.Flags = linux.NLM_F_MULTI
	}
	m := ms.AddMessage(reply)
	putConntrackEntry(m, e, 2)
	if cmd == ipctnlMsgCtGetCtrZero {
		e.Counters = e.TakeCounters()
	}
	putConntrackCounters(m, e.Counters)
	return nil
}

func (a *conntrackAttrs) lookup(table *stack.ConnTrack, family uint8, hdr linux.NetlinkMessageHeader) (stack.ConntrackEntry, *syserr.Error) {
	update := hdr.NetFilterMsgType() == ipctnlMsgCtNew
	zone := a.zone
	sel := conntrackTupleSelector{zone: &zone, flags: ctFilterAll, family: family}
	var keys [ctaTupleReply + 1]conntrackTupleFilter
	var zoneDirection int
	preferred := ctaTupleOrig
	if a.tuples[ctaTupleOrig] == nil {
		preferred = ctaTupleReply
	}
	for _, typ := range [...]int{ctaTupleOrig, ctaTupleReply} {
		if a.tuples[typ] == nil || (!update && typ != preferred) {
			continue
		}
		key, err := parseConntrackTuple(a.tuples[typ], sel)
		if err != nil {
			return stack.ConntrackEntry{}, err
		}
		keys[typ] = key
		if zone != 0 && a.zone == 0 && zoneDirection == 0 {
			zoneDirection = typ
		}
	}
	key := keys[preferred]
	if a.tuples[preferred] == nil && !update {
		return stack.ConntrackEntry{}, syserr.ErrInvalidArgument
	}
	if key.hasProto && !key.noMatch && a.zone == 0 {
		if e, ok := table.Lookup(key.tuple); ok {
			if (zoneDirection == 0 && key.echoDirection == 0) ||
				(zoneDirection != ctaTupleOrig && key.echoDirection != ctaTupleReply && key.tuple == e.Original) ||
				(zoneDirection != ctaTupleReply && key.echoDirection != ctaTupleOrig && key.tuple == e.Reply) {
				return e, nil
			}
		}
	}
	if update && hdr.Flags&linux.NLM_F_CREATE != 0 {
		if a.tuples[ctaTupleOrig] == nil || a.tuples[ctaTupleReply] == nil || keys[ctaTupleOrig].tuple.TransProto != keys[ctaTupleReply].tuple.TransProto || a.timeout == nil {
			return stack.ConntrackEntry{}, syserr.ErrInvalidArgument
		}
		return stack.ConntrackEntry{}, syserr.ErrNotSupported
	}
	return stack.ConntrackEntry{}, syserr.ErrNoFileOrDir
}

func (a *conntrackAttrs) update(e stack.ConntrackEntry) *syserr.Error {
	if a.unsupportedUpdate {
		return syserr.ErrNotSupported
	}
	var u stack.ConntrackUpdate
	if a.timeout != nil {
		// Linux caps conntrack timeouts at INT_MAX ticks. Use a 1 ms tick.
		const maxTimeout = (1<<31 - 1) * time.Millisecond
		timeout := time.Duration(binary.BigEndian.Uint32(a.timeout)) * time.Second
		u.Timeout = new(min(timeout, maxTimeout))
	}
	if a.status != nil {
		u.Status = new(binary.BigEndian.Uint32(a.status))
	}
	var protoErr *syserr.Error
	if a.protoInfo != nil {
		u.TCP, protoErr = parseConntrackProtoInfo(a.protoInfo, e.Original.TransProto)
	}
	if a.mark != nil && protoErr == nil {
		u.Mark, u.MarkMask = binary.BigEndian.Uint32(a.mark), a.markMask()
	}
	if err := e.Update(u); err != nil {
		return syserr.TranslateNetstackError(err)
	}
	if protoErr == nil && a.hasLabels {
		return syserr.ErrNotSupported
	}
	return protoErr
}

func parseConntrackProtoInfo(v nlmsg.AttrsView, proto tcpip.TransportProtocolNumber) (*stack.ConntrackTCPUpdate, *syserr.Error) {
	var tcp nlmsg.AttrsView
	for !v.Empty() {
		hdr, data, rest, ok := v.ParseFirst()
		if !ok {
			return nil, syserr.ErrInvalidArgument
		}
		v = rest
		typ := hdr.Type & linux.NLA_TYPE_MASK
		if typ != ctaProtoInfoTCP && typ != ctaProtoInfoSCTP {
			continue
		}
		if len(data) != 0 && len(data) < linux.NetlinkAttrHeaderSize {
			return nil, syserr.ErrRange
		}
		if typ == ctaProtoInfoTCP {
			tcp = data
		}
	}
	if proto != header.TCPProtocolNumber || tcp == nil {
		return nil, nil
	}
	var u stack.ConntrackTCPUpdate
	const tcpSynSent2 = 9
	const maxWindowScale = 14
	for !tcp.Empty() {
		hdr, data, rest, ok := tcp.ParseFirst()
		if !ok {
			return nil, syserr.ErrInvalidArgument
		}
		tcp = rest
		typ := hdr.Type & linux.NLA_TYPE_MASK
		switch typ {
		case ctaProtoInfoTCPState:
			if len(data) == 0 || data[0] > tcpSynSent2 {
				return nil, syserr.ErrRange
			}
			u.State = &data[0]
		case ctaProtoInfoTCPWScaleOrig, ctaProtoInfoTCPWScaleResp:
			if len(data) == 0 || data[0] > maxWindowScale {
				return nil, syserr.ErrRange
			}
			u.WindowScale[typ-ctaProtoInfoTCPWScaleOrig] = &data[0]
		case ctaProtoInfoTCPFlagsOrig, ctaProtoInfoTCPFlagsResp:
			if len(data) < 2 {
				return nil, syserr.ErrRange
			}
			i := typ - ctaProtoInfoTCPFlagsOrig
			u.Flags[i], u.FlagsMask[i] = data[0], data[1]
		}
	}
	return &u, nil
}

func (f conntrackFilter) flushTable(scan stack.ConntrackScan) {
	var entries []stack.ConntrackEntry
	for more := true; more; {
		entries, more = scan(entries[:0])
		for _, e := range entries {
			if f.matchesTuples(e) {
				e.DeleteIfMatch(f.match)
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
	echoDirection          uint8
	noMatch                bool
	hasProto               bool
	hasSrcPort, hasDstPort bool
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
			if len(data) < 2 {
				return t, syserr.ErrRange
			}
		default:
			continue
		}
		attrs[typ] = data
	}
	if sel.family != linux.AF_INET && sel.family != linux.AF_INET6 {
		return t, syserr.ErrNotSupported
	}
	if sel.flags&(ctFilterSrcIP|ctFilterDstIP) != 0 {
		if err := t.parseIPs(attrs[ctaTupleIP], sel); err != nil {
			return t, err
		}
	}
	if sel.flags&ctFilterProto != 0 {
		if err := t.parseL4(attrs[ctaTupleProto], sel); err != nil {
			return t, err
		}
	} else if sel.flags&^(ctFilterSrcIP|ctFilterDstIP|ctFilterZone) != 0 {
		return t, syserr.ErrInvalidArgument
	}
	if sel.flags&ctFilterZone != 0 && attrs[ctaTupleZone] != nil {
		// Expectation tuples have no zone of their own.
		if sel.zone == nil || *sel.zone != 0 {
			return t, syserr.ErrInvalidArgument
		}
		*sel.zone = binary.BigEndian.Uint16(attrs[ctaTupleZone])
	}
	return t, nil
}

func (t *conntrackTupleFilter) parseIPs(v nlmsg.AttrsView, sel conntrackTupleSelector) *syserr.Error {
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
			continue
		}
		if len(data) < wantLen {
			return syserr.ErrRange
		}
		addr, flag := &t.tuple.Dst, ctFilterDstIP
		if typ == ctaIPv4Src || typ == ctaIPv6Src {
			addr, flag = &t.tuple.Src, ctFilterSrcIP
		}
		if sel.flags&flag == 0 || familyOf(proto) != sel.family {
			continue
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

// conntrackProtoFields maps the attributes in the policy of a protocol to the
// filter flags that select them. Linux validates and reads no other attribute.
func conntrackProtoFields(proto tcpip.TransportProtocolNumber) [ctaProtoICMPv6Code + 1]uint32 {
	// GRE and SCTP use nf_ct_port_nla_policy too.
	const (
		greProtocolNumber  = 47
		sctpProtocolNumber = 132
	)
	var fields [ctaProtoICMPv6Code + 1]uint32
	switch proto {
	case header.TCPProtocolNumber, header.UDPProtocolNumber, greProtocolNumber, sctpProtocolNumber:
		fields[ctaProtoSrcPort], fields[ctaProtoDstPort] = ctFilterSrcPort, ctFilterDstPort
	case header.ICMPv4ProtocolNumber:
		fields[ctaProtoICMPType], fields[ctaProtoICMPCode], fields[ctaProtoICMPID] = ctFilterICMPType, ctFilterICMPCode, ctFilterICMPID
	case header.ICMPv6ProtocolNumber:
		fields[ctaProtoICMPv6Type], fields[ctaProtoICMPv6Code], fields[ctaProtoICMPv6ID] = ctFilterICMPv6Type, ctFilterICMPv6Code, ctFilterICMPv6ID
	}
	return fields
}

func (t *conntrackTupleFilter) parseL4(v nlmsg.AttrsView, sel conntrackTupleSelector) *syserr.Error {
	var data conntrackProtoAttrs
	// Linux validates every occurrence of an attribute and reads the last.
	var short [len(data)]bool
	for !v.Empty() {
		hdr, value, rest, ok := v.ParseFirst()
		if !ok {
			return syserr.ErrInvalidArgument
		}
		v = rest
		typ := hdr.Type & linux.NLA_TYPE_MASK
		if typ == 0 || typ >= uint16(len(data)) {
			continue
		}
		wantLen := 1
		switch typ {
		case ctaProtoSrcPort, ctaProtoDstPort, ctaProtoICMPID, ctaProtoICMPv6ID:
			wantLen = 2
		}
		short[typ] = short[typ] || len(value) < wantLen
		data[typ] = value
	}
	if short[ctaProtoNum] {
		return syserr.ErrRange
	}
	if data[ctaProtoNum] == nil {
		return syserr.ErrInvalidArgument
	}
	t.tuple.TransProto, t.hasProto = tcpip.TransportProtocolNumber(data[ctaProtoNum][0]), true
	fields := conntrackProtoFields(t.tuple.TransProto)
	for typ, flag := range fields {
		if flag != 0 && short[typ] {
			return syserr.ErrRange
		}
	}
	for typ, flag := range fields {
		if sel.flags&flag == 0 {
			data[typ] = nil
		} else if data[typ] == nil {
			return syserr.ErrInvalidArgument
		}
	}
	reply := sel.direction == ctaTupleReply
	id, typ, code, expected := echoFields(t.tuple.TransProto, reply)
	if id != 0 {
		if sel.direction == 0 {
			// A zero identifier occupies neither port, so the point key
			// must retain the direction implied by the echo type.
			t.echoDirection = ctaTupleOrig
			if data[typ][0] != expected {
				reply = true
				t.echoDirection = ctaTupleReply
				_, _, _, expected = echoFields(t.tuple.TransProto, reply)
			}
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
			if !validConntrackICMPType(t.tuple.TransProto, p[0]) {
				return syserr.ErrInvalidArgument
			}
			t.noMatch = true
		}
		if p := data[code]; p != nil && p[0] != 0 {
			t.noMatch = true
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
	orig, reply conntrackTupleFilter
	family      uint8
	filtered    bool
	zone        uint16
	match       stack.ConntrackMatch
}

type conntrackAttrs struct {
	tuples             [ctaTupleReply + 1]nlmsg.AttrsView
	filter             nlmsg.AttrsView
	filterNested       bool
	mark, mask, id     []byte
	status, statusMask []byte
	timeout            []byte
	protoInfo          nlmsg.AttrsView
	zone               uint16
	hasZone            bool
	unsupportedUpdate  bool
	hasLabels          bool
}

// nfnetlink applies ct_nla_policy to each occurrence before dispatch. Attributes
// without a policy, including use and counter fields, do not constrain requests.
func parseConntrackAttrs(v nlmsg.AttrsView) (conntrackAttrs, *syserr.Error) {
	var a conntrackAttrs
	for !v.Empty() {
		hdr, data, rest, ok := v.ParseFirst()
		if !ok {
			return a, syserr.ErrInvalidArgument
		}
		v = rest
		typ := hdr.Type & linux.NLA_TYPE_MASK
		switch typ {
		case ctaTupleOrig, ctaTupleReply, ctaFilter, ctaProtoInfo, ctaHelp, ctaNATSrc, ctaNATDst, ctaTupleMaster, ctaSeqAdjOrig, ctaSeqAdjReply:
			if len(data) != 0 && len(data) < linux.NetlinkAttrHeaderSize {
				return a, syserr.ErrRange
			}
			switch typ {
			case ctaTupleOrig, ctaTupleReply:
				a.tuples[typ] = data
			case ctaFilter:
				a.filter, a.filterNested = data, hdr.Type&linux.NLA_F_NESTED != 0
			case ctaProtoInfo:
				a.protoInfo = data
			case ctaSeqAdjOrig, ctaSeqAdjReply:
				// Linux ignores sequence adjustments on flows without the extension.
				continue
			default:
				a.unsupportedUpdate = true
			}
		case ctaMark, ctaMarkMask, ctaID, ctaStatus, ctaStatusMask, ctaTimeout:
			if len(data) < 4 {
				return a, syserr.ErrRange
			}
			switch typ {
			case ctaMark:
				a.mark = data
			case ctaMarkMask:
				a.mask = data
			case ctaID:
				a.id = data
			case ctaStatus:
				a.status = data
			case ctaStatusMask:
				a.statusMask = data
			case ctaTimeout:
				a.timeout = data
			}
		case ctaZone:
			if len(data) < 2 {
				return a, syserr.ErrRange
			}
			a.zone, a.hasZone = binary.BigEndian.Uint16(data), true
		case ctaLabels, ctaLabelsMask:
			if len(data) > 16 {
				return a, syserr.ErrRange
			}
			if typ == ctaLabels {
				a.hasLabels = true
			}
		case ctaTimestampEvent:
			return a, syserr.ErrInvalidArgument
		}
	}
	return a, nil
}

func (a *conntrackAttrs) markMask() uint32 {
	if a.mask == nil {
		return ^uint32(0)
	}
	return binary.BigEndian.Uint32(a.mask)
}

func (a *conntrackAttrs) parseFlags() ([ctaTupleReply + 1]uint32, *syserr.Error) {
	var flags [ctaTupleReply + 1]uint32
	for v := a.filter; !v.Empty(); {
		hdr, data, rest, ok := v.ParseFirst()
		if !ok || hdr.Type&linux.NLA_F_NESTED != 0 {
			return flags, syserr.ErrInvalidArgument
		}
		v = rest
		if hdr.Type&linux.NLA_TYPE_MASK == ctaFilterZone {
			if len(data) != 0 {
				return flags, syserr.ErrRange
			}
			if !a.hasZone {
				return flags, syserr.ErrInvalidArgument
			}
			continue
		}
		if len(data) != 4 {
			return flags, syserr.ErrInvalidArgument
		}
		bits := binary.NativeEndian.Uint32(data)
		if bits&^ctFilterAll != 0 {
			return flags, syserr.ErrInvalidArgument
		}
		switch hdr.Type & linux.NLA_TYPE_MASK {
		case ctaFilterOrigFlags:
			flags[ctaTupleOrig] = bits
		case ctaFilterReplyFlags:
			flags[ctaTupleReply] = bits
		default:
			return flags, syserr.ErrInvalidArgument
		}
	}
	return flags, nil
}

func (a *conntrackAttrs) parseFilter(family uint8) (conntrackFilter, *syserr.Error) {
	f := conntrackFilter{family: family, zone: a.zone}
	f.filtered = family != linux.AF_UNSPEC || a.mark != nil || a.status != nil || a.hasZone || a.filter != nil
	if !f.filtered {
		return f, nil
	}
	if a.mark != nil {
		f.match.Mark, f.match.MarkMask = binary.BigEndian.Uint32(a.mark), a.markMask()
	} else if a.mask != nil {
		return f, syserr.ErrInvalidArgument
	}
	if a.status != nil {
		f.match.Status = binary.BigEndian.Uint32(a.status)
		f.match.StatusMask = f.match.Status
		if a.statusMask != nil {
			f.match.StatusMask = binary.BigEndian.Uint32(a.statusMask)
		}
		if f.match.StatusMask == 0 {
			return f, syserr.ErrInvalidArgument
		}
	} else if a.statusMask != nil {
		return f, syserr.ErrInvalidArgument
	}
	if a.filter == nil {
		return f, nil
	}
	if !a.filterNested {
		return f, syserr.ErrInvalidArgument
	}
	flags, err := a.parseFlags()
	if err != nil {
		return f, err
	}
	zone := a.zone
	for _, typ := range [...]uint16{ctaTupleOrig, ctaTupleReply} {
		if flags[typ] == 0 {
			continue
		}
		if a.tuples[typ] == nil {
			return f, syserr.ErrInvalidArgument
		}
		sel := conntrackTupleSelector{zone: &zone, flags: flags[typ], family: family, direction: typ}
		t, err := parseConntrackTuple(a.tuples[typ], sel)
		if err != nil {
			return f, err
		}
		if typ == ctaTupleReply {
			f.reply = t
		} else {
			f.orig = t
		}
	}
	if a.hasZone {
		f.zone = zone
	}
	return f, nil
}

func (f conntrackFilter) matchesTuples(e stack.ConntrackEntry) bool {
	return f.zone == 0 && (f.family == linux.AF_UNSPEC || f.family == familyOf(e.Original.NetProto)) &&
		f.orig.matches(e.Original) && f.reply.matches(e.Reply)
}

func (f conntrackFilter) matches(e stack.ConntrackEntry) bool {
	return f.matchesTuples(e) && f.match.Matches(e.Mark, e.Status)
}

type conntrackDump struct {
	scan    stack.ConntrackScan
	filter  conntrackFilter
	entries []stack.ConntrackEntry
	next    int
	zero    bool
	done    bool
}

var _ netlink.AnswerFlagsDumper = (*conntrackDump)(nil)

// AnswerFlags implements netlink.AnswerFlagsDumper.AnswerFlags.
func (d *conntrackDump) AnswerFlags() uint16 {
	if d.filter.filtered {
		return nlmFDumpFiltered
	}
	return 0
}

func (d *conntrackDump) DumpChunk(_ context.Context, chunk *nlmsg.MessageSet, limit int) (bool, *syserr.Error) {
	size := 0
	hdr := linux.NetlinkMessageHeader{Type: ctnetlinkNewMsgType, Flags: d.AnswerFlags()}
	for {
		for d.next < len(d.entries) {
			e := d.entries[d.next]
			if !d.filter.matches(e) {
				d.next++
				continue
			}
			m := chunk.AddMessage(hdr)
			putConntrackEntry(m, e, 1)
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

func putConntrackEntry(m *nlmsg.Message, e stack.ConntrackEntry, references uint32) {
	m.Put(&linux.NetFilterGenMsg{Family: familyOf(e.Original.NetProto), Version: linux.NFNETLINK_V0})
	m.PutNestedAttr(ctaTupleOrig|linux.NLA_F_NESTED, tupleAttrs(e.Original, false))
	m.PutNestedAttr(ctaTupleReply|linux.NLA_F_NESTED, tupleAttrs(e.Reply, true))
	m.PutAttr(ctaStatus, nlmsg.PutU32(e.Status))
	m.PutAttr(ctaTimeout, nlmsg.PutU32(uint32(e.Timeout/time.Second)))
	if e.Original.TransProto == header.TCPProtocolNumber {
		var tcp nlmsg.NestedAttr
		tcp.PutAttr(ctaProtoInfoTCPState, nlmsg.PutU8(e.TCP.State))
		for i, scale := range e.TCP.WindowScale {
			tcp.PutAttr(ctaProtoInfoTCPWScaleOrig+uint16(i), nlmsg.PutU8(scale))
		}
		for i, flags := range e.TCP.Flags {
			tcp.PutAttr(ctaProtoInfoTCPFlagsOrig+uint16(i), primitive.AsByteSlice([]byte{flags, 0}))
		}
		var info nlmsg.NestedAttr
		info.PutAttr(ctaProtoInfoTCP|linux.NLA_F_NESTED, primitive.AsByteSlice(tcp))
		m.PutNestedAttr(ctaProtoInfo|linux.NLA_F_NESTED, info)
	}
	m.PutAttr(ctaMark, nlmsg.PutU32(e.Mark))
	m.PutAttr(ctaID, nlmsg.PutU32(e.ID))
	m.PutAttr(ctaUse, nlmsg.PutU32(references))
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
