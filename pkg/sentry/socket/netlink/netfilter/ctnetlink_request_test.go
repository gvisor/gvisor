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
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func conntrackRequest(cmd, flags uint16, family uint8) *nlmsg.Message {
	msg := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: linux.NFNL_SUBSYS_CTNETLINK<<8 | cmd, Flags: linux.NLM_F_REQUEST | flags})
	msg.Put(&linux.NetFilterGenMsg{Family: family, Version: 1})
	return msg
}

func TestConntrackNewLooksUpBeforeChanging(t *testing.T) {
	for _, tc := range []struct {
		name   string
		flags  uint16
		attr   uint16
		want   *syserr.Error
		marked bool
	}{
		{"no changes", 0, 0, nil, false},
		{"create updates", linux.NLM_F_CREATE, ctaMark, nil, true},
		{"exclusive", linux.NLM_F_EXCL, ctaMark, syserr.ErrExists, false},
		{"exclusive create", linux.NLM_F_CREATE | linux.NLM_F_EXCL, ctaTimeout, syserr.ErrExists, false},
		{"NAT source change", 0, ctaNATSrc, syserr.ErrNotSupported, false},
		{"NAT destination change", 0, ctaNATDst, syserr.ErrNotSupported, false},
		{"timeout change", 0, ctaTimeout, nil, false},
		{"status change", 0, ctaStatus, nil, false},
		{"protoinfo change", 0, ctaProtoInfo, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := stack.New(stack.Options{})
			t.Cleanup(st.Destroy)
			ct := st.IPTables().EnableConnTrack()
			entry := addUDPFlow(t, ct, linux.AF_INET)
			msg := conntrackRequest(ipctnlMsgCtNew, tc.flags, linux.AF_INET)
			orig := tupleAttrs(entry.Reply, true)
			orig.PutAttr(ctaTupleZone, nlmsg.PutU16(0))
			msg.PutNestedAttr(ctaTupleOrig|linux.NLA_F_NESTED, orig)
			other := entry.Original
			other.SrcPort++
			msg.PutNestedAttr(ctaTupleReply|linux.NLA_F_NESTED, tupleAttrs(other, false))
			msg.PutAttr(ctaID, nlmsg.PutU32(entry.ID^1))
			switch tc.attr {
			case 0:
			case ctaNATSrc, ctaNATDst, ctaProtoInfo:
				msg.PutNestedAttr(tc.attr|linux.NLA_F_NESTED, nil)
			case ctaMark:
				msg.PutAttr(ctaMark, nlmsg.PutU32(0x100))
				msg.PutAttr(ctaMarkMask, nlmsg.PutU32(0xff))
			default:
				msg.PutAttr(tc.attr, nlmsg.PutU32(30))
			}
			if err := processConntrack(context.Background(), nil, st, msg, nil); err != tc.want {
				t.Fatalf("CT_NEW: got %v, want %v", err, tc.want)
			}
			var wantMark uint32
			if tc.marked {
				wantMark = 0x100
			}
			if got, ok := ct.Lookup(entry.Original); !ok || got.Mark != wantMark {
				t.Errorf("live = %t, mark = %#x, want live with mark %#x", ok, got.Mark, wantMark)
			}
		})
	}
}

func TestConntrackMissingUpdateAndCreate(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	ct := st.IPTables().EnableConnTrack()
	entry := addUDPFlow(t, ct, linux.AF_INET)
	if !entry.Delete() {
		t.Fatal("failed to remove UDP flow")
	}
	for _, tc := range []struct {
		name    string
		flags   uint16
		reply   bool
		timeout bool
		want    *syserr.Error
	}{
		{"absent", 0, false, false, syserr.ErrNoFileOrDir},
		{"exclusive absent", linux.NLM_F_EXCL, true, false, syserr.ErrNoFileOrDir},
		{"create missing reply", linux.NLM_F_CREATE, false, true, syserr.ErrInvalidArgument},
		{"create missing timeout", linux.NLM_F_CREATE, true, false, syserr.ErrInvalidArgument},
		{"insertion unsupported", linux.NLM_F_CREATE, true, true, syserr.ErrNotSupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := conntrackRequest(ipctnlMsgCtNew, tc.flags, linux.AF_INET)
			msg.PutNestedAttr(ctaTupleOrig|linux.NLA_F_NESTED, tupleAttrs(entry.Original, false))
			if tc.reply {
				msg.PutNestedAttr(ctaTupleReply|linux.NLA_F_NESTED, tupleAttrs(entry.Reply, true))
			}
			if tc.timeout {
				msg.PutAttr(ctaTimeout, nlmsg.PutU32(30))
			}
			if err := processConntrack(context.Background(), nil, st, msg, nil); err != tc.want {
				t.Errorf("CT_NEW: got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestConntrackPointKeyAndCounterReset(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	ct := st.IPTables().EnableConnTrack()
	entry := addUDPFlow(t, ct, linux.AF_INET)
	for _, cmd := range []uint16{ipctnlMsgCtGet, ipctnlMsgCtGetCtrZero, ipctnlMsgCtDelete} {
		msg := conntrackRequest(cmd, 0, linux.AF_INET)
		key := tupleAttrs(entry.Reply, true)
		key.PutAttr(ctaTupleZone, nlmsg.PutU16(8))
		msg.PutNestedAttr(ctaTupleOrig|linux.NLA_F_NESTED, key)
		msg.PutNestedAttr(ctaTupleReply|linux.NLA_F_NESTED, udpTupleWithoutPorts(entry.Original))
		msg.PutAttr(ctaZone, nlmsg.PutU16(0))
		msg.PutAttr(ctaMark, nlmsg.PutU32(42))
		if cmd != ipctnlMsgCtDelete {
			msg.PutAttr(ctaID, nlmsg.PutU32(entry.ID^1))
		}
		msg.PutNestedAttr(ctaNATSrc|linux.NLA_F_NESTED, nil)
		msg.PutNestedAttr(ctaNATDst|linux.NLA_F_NESTED, nil)
		ms := nlmsg.NewMessageSet(42, 1)
		if err := processConntrack(context.Background(), nil, st, msg, ms); err != nil {
			t.Fatalf("point command %d: %v", cmd, err)
		}
		got, live := ct.Lookup(entry.Original)
		if cmd == ipctnlMsgCtDelete {
			if live {
				t.Error("point DELETE left the flow live")
			}
			continue
		}
		if !live || (got.Counters[0].Packets == 0) != (cmd == ipctnlMsgCtGetCtrZero) {
			t.Errorf("command %d: live = %t, packets = %d", cmd, live, got.Counters[0].Packets)
		}
		if len(ms.Messages) != 1 || ms.Messages[0].Header().Flags != linux.NLM_F_MULTI || ms.Multi {
			t.Fatalf("command %d: want one MULTI row without a multipart terminator", cmd)
		}
		checkConntrackUse(t, ms.Messages[0], 2)
	}
}

func TestConntrackPointValidation(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	ct := st.IPTables().EnableConnTrack()
	entry := addUDPFlow(t, ct, linux.AF_INET)
	zoned := tupleAttrs(entry.Original, false)
	zoned.PutAttr(ctaTupleZone, nlmsg.PutU16(0))
	for _, tc := range []struct {
		name        string
		cmd         uint16
		family      uint8
		orig, reply nlmsg.NestedAttr
		zone        uint16
		want        *syserr.Error
	}{
		{"unspecified family", ipctnlMsgCtGet, linux.AF_UNSPEC, tupleAttrs(entry.Original, false), nil, 0, syserr.ErrNotSupported},
		{"missing original ports", ipctnlMsgCtGet, linux.AF_INET, udpTupleWithoutPorts(entry.Original), tupleAttrs(entry.Reply, true), 0, syserr.ErrInvalidArgument},
		{"new parses second tuple", ipctnlMsgCtNew, linux.AF_INET, tupleAttrs(entry.Original, false), udpTupleWithoutPorts(entry.Reply), 0, syserr.ErrInvalidArgument},
		{"nondefault zone", ipctnlMsgCtGet, linux.AF_INET, tupleAttrs(entry.Original, false), nil, 8, syserr.ErrNoFileOrDir},
		{"conflicting zones", ipctnlMsgCtDelete, linux.AF_INET, zoned, nil, 8, syserr.ErrInvalidArgument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := conntrackRequest(tc.cmd, 0, tc.family)
			msg.PutNestedAttr(ctaTupleOrig|linux.NLA_F_NESTED, tc.orig)
			if tc.reply != nil {
				msg.PutNestedAttr(ctaTupleReply|linux.NLA_F_NESTED, tc.reply)
			}
			msg.PutAttr(ctaZone, nlmsg.PutU16(tc.zone))
			if err := processConntrack(context.Background(), nil, st, msg, nlmsg.NewMessageSet(0, 0)); err != tc.want {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestConntrackPointICMPFields(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	for _, tc := range []struct {
		typ, code uint8
		want      *syserr.Error
	}{
		{3, 0, syserr.ErrInvalidArgument},
		{8, 1, syserr.ErrNoFileOrDir},
	} {
		var ip, proto, tuple nlmsg.NestedAttr
		ip.PutAttr(ctaIPv4Src, nlmsg.PutU32(0xc0000201))
		ip.PutAttr(ctaIPv4Dst, nlmsg.PutU32(0xc0000202))
		ip.PutAttr(100, nlmsg.PutU32(0))
		proto.PutAttr(ctaProtoNum, nlmsg.PutU8(uint8(header.ICMPv4ProtocolNumber)))
		proto.PutAttr(ctaProtoICMPID, nlmsg.PutU16(1))
		proto.PutAttr(ctaProtoICMPType, nlmsg.PutU8(8))
		proto.PutAttr(ctaProtoICMPType, nlmsg.PutU8(tc.typ))
		proto.PutAttr(100, nlmsg.PutU8(0))
		proto.PutAttr(ctaProtoICMPCode, nlmsg.PutU8(tc.code))
		tuple.PutAttr(ctaTupleIP|linux.NLA_F_NESTED, primitive.AsByteSlice(ip))
		tuple.PutAttr(ctaTupleProto|linux.NLA_F_NESTED, primitive.AsByteSlice(proto))
		tuple.PutAttr(100, nlmsg.PutU32(0))
		msg := conntrackRequest(ipctnlMsgCtGet, 0, linux.AF_INET)
		msg.PutNestedAttr(ctaTupleOrig|linux.NLA_F_NESTED, tuple)
		if err := processConntrack(context.Background(), nil, st, msg, nil); err != tc.want {
			t.Errorf("ICMP type %d, code %d: got %v, want %v", tc.typ, tc.code, err, tc.want)
		}
	}
}

func TestConntrackPointCrossFamilyICMP(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	for _, tc := range []struct {
		family uint8
		key    stack.ConntrackTuple
	}{
		{linux.AF_INET6, stack.ConntrackTuple{
			NetProto:   header.IPv6ProtocolNumber,
			TransProto: header.ICMPv4ProtocolNumber,
			Src:        netip.MustParseAddr("2001:db8::1"),
			Dst:        netip.MustParseAddr("2001:db8::2"),
			SrcPort:    1,
		}},
		{linux.AF_INET, stack.ConntrackTuple{
			NetProto:   header.IPv4ProtocolNumber,
			TransProto: header.ICMPv6ProtocolNumber,
			Src:        netip.MustParseAddr("192.0.2.1"),
			Dst:        netip.MustParseAddr("192.0.2.2"),
			SrcPort:    1,
		}},
	} {
		msg := conntrackRequest(ipctnlMsgCtGet, 0, tc.family)
		msg.PutNestedAttr(ctaTupleOrig|linux.NLA_F_NESTED, tupleAttrs(tc.key, false))
		if err := processConntrack(context.Background(), nil, st, msg, nil); err != syserr.ErrNoFileOrDir {
			t.Errorf("family %d, protocol %d: got %v, want ENOENT", tc.family, tc.key.TransProto, err)
		}
	}
}

func TestConntrackProtoAttrsFollowProtocolPolicy(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	ct := st.IPTables().EnableConnTrack()
	udp := addUDPFlow(t, ct, linux.AF_INET).Original
	icmp := stack.ConntrackTuple{NetProto: udp.NetProto, TransProto: header.ICMPv4ProtocolNumber, Src: udp.Src, Dst: udp.Dst, SrcPort: 1}
	for _, tc := range []struct {
		name  string
		key   stack.ConntrackTuple
		attr  uint16
		value []byte
		want  *syserr.Error
	}{
		{"empty ICMP ID with UDP", udp, ctaProtoICMPID, []byte{}, nil},
		{"short earlier port with UDP", udp, ctaProtoSrcPort, []byte{1}, syserr.ErrRange},
		{"short port with ICMP", icmp, ctaProtoSrcPort, []byte{1}, syserr.ErrNoFileOrDir},
		{"short earlier ID with ICMP", icmp, ctaProtoICMPID, []byte{1}, syserr.ErrRange},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ip, proto, tuple nlmsg.NestedAttr
			ip.PutAttr(ctaIPv4Src, primitive.AsByteSlice(tc.key.Src.AsSlice()))
			ip.PutAttr(ctaIPv4Dst, primitive.AsByteSlice(tc.key.Dst.AsSlice()))
			proto.PutAttr(ctaProtoNum, nlmsg.PutU8(uint8(tc.key.TransProto)))
			proto.PutAttr(tc.attr, primitive.AsByteSlice(tc.value))
			if tc.key.TransProto == header.UDPProtocolNumber {
				proto.PutAttr(ctaProtoSrcPort, nlmsg.PutU16(tc.key.SrcPort))
				proto.PutAttr(ctaProtoDstPort, nlmsg.PutU16(tc.key.DstPort))
			} else {
				proto.PutAttr(ctaProtoICMPID, nlmsg.PutU16(tc.key.SrcPort))
				proto.PutAttr(ctaProtoICMPType, nlmsg.PutU8(uint8(header.ICMPv4Echo)))
				proto.PutAttr(ctaProtoICMPCode, nlmsg.PutU8(0))
			}
			tuple.PutAttr(ctaTupleIP|linux.NLA_F_NESTED, primitive.AsByteSlice(ip))
			tuple.PutAttr(ctaTupleProto|linux.NLA_F_NESTED, primitive.AsByteSlice(proto))
			msg := conntrackRequest(ipctnlMsgCtGet, 0, linux.AF_INET)
			msg.PutNestedAttr(ctaTupleOrig|linux.NLA_F_NESTED, tuple)
			if err := processConntrack(context.Background(), nil, st, msg, nlmsg.NewMessageSet(0, 0)); err != tc.want {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestConntrackDumpSelectors(t *testing.T) {
	for _, tc := range []struct {
		name       string
		family     uint8
		flags      uint32
		zone       uint16
		status     uint32
		wantRows   int
		unfiltered bool
	}{
		{"bare tuple and ID ignored", linux.AF_UNSPEC, 0, 0, 0, 1, true},
		{"source selected", linux.AF_INET, ctFilterSrcIP, 0, 0, 1, false},
		{"destination selected", linux.AF_INET, ctFilterDstIP, 0, 0, 0, false},
		{"other zone", linux.AF_INET, 0, 1, 0, 0, false},
		{"confirmed", linux.AF_INET, 0, 0, 1 << 3, 1, false},
		{"not assured", linux.AF_INET, 0, 0, 1 << 2, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := stack.New(stack.Options{})
			t.Cleanup(st.Destroy)
			ct := st.IPTables().EnableConnTrack()
			entry := addUDPFlow(t, ct, linux.AF_INET)
			msg := conntrackRequest(ipctnlMsgCtGetCtrZero, linux.NLM_F_DUMP, tc.family)
			key := entry.Original
			key.Dst = key.Src
			msg.PutNestedAttr(ctaTupleOrig|linux.NLA_F_NESTED, udpTupleWithoutPorts(key))
			msg.PutAttr(ctaID, nlmsg.PutU32(entry.ID^1))
			if !tc.unfiltered {
				msg.PutAttr(ctaZone, nlmsg.PutU16(tc.zone))
				msg.PutAttr(ctaMark, nlmsg.PutU32(9))
				msg.PutAttr(ctaMark, primitive.AsByteSlice([]byte{0, 0, 0, 0, 1}))
				msg.PutAttr(100, nlmsg.PutU32(1))
			}
			if tc.status != 0 {
				msg.PutAttr(ctaStatus, nlmsg.PutU32(tc.status))
			}
			if tc.flags != 0 {
				var flags nlmsg.NestedAttr
				flags.PutAttr(ctaFilterOrigFlags, primitive.AllocateUint32(tc.flags))
				msg.PutNestedAttr(ctaFilter|linux.NLA_F_NESTED, flags)
			}
			var gen linux.NetFilterGenMsg
			view, ok := msg.GetData(&gen)
			if !ok {
				t.Fatal("missing dump header")
			}
			attrs, err := parseConntrackAttrs(view)
			if err != nil {
				t.Fatalf("dump attributes: %v", err)
			}
			filter, err := attrs.parseFilter(gen.Family)
			if err != nil {
				t.Fatalf("dump filter: %v", err)
			}
			d := conntrackDump{scan: ct.Scanner(), filter: filter, zero: true}
			ms := nlmsg.NewMessageSet(10, 1)
			ms.Multi = true
			if more, err := d.DumpChunk(context.Background(), ms, 4096); more || err != nil {
				t.Fatalf("DumpChunk: more = %t, error = %v", more, err)
			}
			if len(ms.Messages) != tc.wantRows {
				t.Fatalf("got %d rows, want %d", len(ms.Messages), tc.wantRows)
			}
			if (d.AnswerFlags() == 0) != tc.unfiltered {
				t.Errorf("answer flags = %#x, want filtered = %t", d.AnswerFlags(), !tc.unfiltered)
			}
			if tc.wantRows != 0 && (ms.Messages[0].Header().Flags&0x20 != 0) == tc.unfiltered {
				t.Error("incorrect NLM_F_DUMP_FILTERED bit")
			}
			if tc.wantRows != 0 {
				checkConntrackUse(t, ms.Messages[0], 1)
			}
			if got, ok := ct.Lookup(entry.Original); !ok || got.Counters[0].Packets != uint64(1-tc.wantRows) {
				t.Errorf("after dump: live = %t, packets = %d, want %d", ok, got.Counters[0].Packets, 1-tc.wantRows)
			}
		})
	}
}

func TestConntrackStatusAndZoneFlush(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	ct := st.IPTables().EnableConnTrack()
	entry := addUDPFlow(t, ct, linux.AF_INET)
	for _, tc := range []struct {
		zone         uint16
		status, mask uint32
		wantLive     bool
	}{
		{1, 0, 4, true},
		{0, 4, 4, true},
		{0, 0, 4, false},
	} {
		msg := conntrackDeleteMessage(linux.AF_INET, linux.NLM_F_REQUEST)
		msg.PutAttr(ctaZone, nlmsg.PutU16(tc.zone))
		msg.PutAttr(ctaStatus, nlmsg.PutU32(tc.status))
		msg.PutAttr(ctaStatusMask, nlmsg.PutU32(tc.mask))
		if err := processConntrack(context.Background(), nil, st, msg, nil); err != nil {
			t.Fatalf("flush %+v: %v", tc, err)
		}
		if _, live := ct.Lookup(entry.Original); live != tc.wantLive {
			t.Fatalf("after flush %+v: live = %t", tc, live)
		}
	}
}

func TestConntrackFilterValidationOrder(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	for _, tc := range []struct {
		cmd, flags, attr uint16
		value            uint32
		want             *syserr.Error
	}{
		{ipctnlMsgCtGet, linux.NLM_F_ROOT, ctaMark, 0, syserr.ErrInvalidArgument},
		{ipctnlMsgCtGetCtrZero, linux.NLM_F_MATCH, ctaMark, 0, syserr.ErrInvalidArgument},
		{ipctnlMsgCtDelete, 0, ctaMarkMask, 1, syserr.ErrInvalidArgument},
		{ipctnlMsgCtDelete, 0, ctaStatusMask, 1, syserr.ErrInvalidArgument},
		{ipctnlMsgCtDelete, 0, ctaStatus, 0, syserr.ErrInvalidArgument},
	} {
		msg := conntrackRequest(tc.cmd, tc.flags, linux.AF_INET)
		msg.PutAttr(tc.attr, nlmsg.PutU32(tc.value))
		if tc.cmd != ipctnlMsgCtDelete {
			var filter nlmsg.NestedAttr
			filter.PutAttr(ctaFilterOrigFlags, primitive.AllocateUint32(1<<12))
			filter.PutAttr(ctaFilterOrigFlags, primitive.AllocateUint32(0))
			msg.PutNestedAttr(ctaFilter|linux.NLA_F_NESTED, filter)
		}
		if err := processConntrack(context.Background(), nil, st, msg, nil); err != tc.want {
			t.Errorf("request %+v: got %v, want %v", tc, err, tc.want)
		}
	}
	ct := st.IPTables().EnableConnTrack()
	entry := addUDPFlow(t, ct, linux.AF_INET)
	msg := conntrackDeleteMessage(linux.AF_INET, linux.NLM_F_REQUEST)
	msg.PutAttr(ctaMarkMask, nlmsg.PutU32(1))
	if err := processConntrack(context.Background(), nil, st, msg, nil); err != nil {
		t.Fatalf("standalone mask on legacy flush: %v", err)
	}
	if _, ok := ct.Lookup(entry.Original); ok {
		t.Error("legacy flush did not clear the table")
	}
}

func checkConntrackUse(t *testing.T, msg *nlmsg.Message, want uint32) {
	t.Helper()
	var gen linux.NetFilterGenMsg
	view, ok := msg.GetData(&gen)
	if !ok {
		t.Fatal("missing nfgenmsg")
	}
	attrs, ok := view.Parse()
	if !ok {
		t.Fatal("malformed conntrack reply")
	}
	use := attrs[ctaUse]
	wire, ok := use.Uint32()
	if got := nlmsg.NetToHostU32(wire); !ok || got != want {
		t.Errorf("CTA_USE = %d, valid = %t, want %d", got, ok, want)
	}
}

func TestConntrackRequestHeader(t *testing.T) {
	msg := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: ctnetlinkNewMsgType, Flags: linux.NLM_F_REQUEST})
	if err := processConntrack(context.Background(), nil, nil, msg, nil); err != nil {
		t.Errorf("short request: got %v, want ignored", err)
	}
	if err := processConntrack(context.Background(), nil, nil, conntrackRequest(255, 0, linux.AF_INET), nil); err != syserr.ErrInvalidArgument {
		t.Errorf("unknown command: got %v, want EINVAL", err)
	}

}
