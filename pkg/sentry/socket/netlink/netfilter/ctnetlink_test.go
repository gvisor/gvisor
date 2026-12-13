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

func addUDPFlow(t *testing.T, ct *stack.ConnTrack, family uint8) stack.ConntrackEntry {
	t.Helper()
	key := stack.ConntrackTuple{
		TransProto: header.UDPProtocolNumber,
		SrcPort:    1234,
		DstPort:    4321,
	}
	var ipSize int
	switch family {
	case linux.AF_INET:
		ipSize = header.IPv4MinimumSize
		key.NetProto = header.IPv4ProtocolNumber
		key.Src = netip.MustParseAddr("192.0.2.1")
		key.Dst = netip.MustParseAddr("192.0.2.2")
	case linux.AF_INET6:
		ipSize = header.IPv6MinimumSize
		key.NetProto = header.IPv6ProtocolNumber
		key.Src = netip.MustParseAddr("2001:db8::1")
		key.Dst = netip.MustParseAddr("2001:db8::2")
	default:
		t.Fatalf("unsupported UDP address family %d", family)
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: ipSize + header.UDPMinimumSize})
	defer pkt.DecRef()
	pkt.NetworkProtocolNumber, pkt.TransportProtocolNumber = key.NetProto, key.TransProto
	header.UDP(pkt.TransportHeader().Push(header.UDPMinimumSize)).Encode(&header.UDPFields{
		SrcPort: key.SrcPort, DstPort: key.DstPort, Length: header.UDPMinimumSize,
	})
	ip := pkt.NetworkHeader().Push(ipSize)
	if family == linux.AF_INET {
		header.IPv4(ip).Encode(&header.IPv4Fields{
			SrcAddr:     key.Src,
			DstAddr:     key.Dst,
			Protocol:    uint8(key.TransProto),
			TotalLength: uint16(pkt.Size()),
		})
	} else {
		header.IPv6(ip).Encode(&header.IPv6Fields{
			SrcAddr:           key.Src,
			DstAddr:           key.Dst,
			TransportProtocol: key.TransProto,
			PayloadLength:     header.UDPMinimumSize,
		})
	}
	ct.GetConnAndUpdatePkt(pkt, true)
	if !pkt.FinalizeConnTrack() {
		t.Fatal("failed to confirm UDP connection")
	}
	entry, ok := ct.Lookup(key)
	if !ok {
		t.Fatal("missing confirmed UDP connection")
	}
	return entry
}

func conntrackDeleteMessage(family uint8, flags uint16) *nlmsg.Message {
	msg := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: linux.NFNL_SUBSYS_CTNETLINK<<8 | ipctnlMsgCtDelete, Flags: flags})
	msg.Put(&linux.NetFilterGenMsg{Family: family, Version: linux.NFNETLINK_V0})
	return msg
}

func udpTupleWithoutPorts(flow stack.ConntrackTuple) nlmsg.NestedAttr {
	var ip, proto, tuple nlmsg.NestedAttr
	ip.PutAttr(ctaIPv4Src, primitive.AsByteSlice(flow.Src.AsSlice()))
	ip.PutAttr(ctaIPv4Dst, primitive.AsByteSlice(flow.Dst.AsSlice()))
	proto.PutAttr(ctaProtoNum, nlmsg.PutU8(uint8(flow.TransProto)))
	tuple.PutAttr(ctaTupleIP|linux.NLA_F_NESTED, primitive.AsByteSlice(ip))
	tuple.PutAttr(ctaTupleProto|linux.NLA_F_NESTED, primitive.AsByteSlice(proto))
	return tuple
}

func TestConntrackDeleteRequiresCompleteTupleOrFlushRequest(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	ct := st.IPTables().EnableConnTrack()
	entry := addUDPFlow(t, ct, linux.AF_INET)
	key := entry.Original
	for _, tc := range []struct {
		name        string
		orig, reply nlmsg.NestedAttr
	}{
		{"original", udpTupleWithoutPorts(entry.Original), nil},
		{"reply", nil, udpTupleWithoutPorts(entry.Reply)},
		{"incomplete original with complete reply", udpTupleWithoutPorts(entry.Original), tupleAttrs(entry.Reply, true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := conntrackDeleteMessage(linux.AF_INET, linux.NLM_F_REQUEST)
			if tc.reply != nil {
				msg.PutNestedAttr(ctaTupleReply|linux.NLA_F_NESTED, tc.reply)
			}
			if tc.orig != nil {
				msg.PutNestedAttr(ctaTupleOrig|linux.NLA_F_NESTED, tc.orig)
			}
			if err := processConntrack(context.Background(), nil, st, msg, nil); err != syserr.ErrInvalidArgument {
				t.Errorf("delete without ports: got %v, want EINVAL", err)
			}
			if _, ok := ct.Lookup(key); !ok {
				t.Error("incomplete tuple flushed the UDP connection")
			}
		})
	}
	if err := processConntrack(context.Background(), nil, st, conntrackDeleteMessage(linux.AF_INET, 0), nil); err != nil {
		t.Fatalf("non-request delete: %v", err)
	}
	if _, ok := ct.Lookup(key); !ok {
		t.Fatal("delete without NLM_F_REQUEST flushed the UDP connection")
	}
	if err := processConntrack(context.Background(), nil, st, conntrackDeleteMessage(linux.AF_INET, linux.NLM_F_REQUEST), nil); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if _, ok := ct.Lookup(key); ok {
		t.Error("tuple-free flush left the UDP connection in the table")
	}
}

func TestConntrackPointDeleteUsesEitherTupleHash(t *testing.T) {
	for _, tc := range []struct {
		name     string
		attr     uint16
		replyKey bool
		extra    uint16
		want     *syserr.Error
	}{
		{"reply key as original", ctaTupleOrig, true, 0, nil},
		{"original key as reply", ctaTupleReply, false, 0, nil},
		{"nonmatching mark", ctaTupleOrig, false, ctaMark, nil},
		{"mask without mark", ctaTupleOrig, false, ctaMarkMask, nil},
		{"stale ID", ctaTupleReply, true, ctaID, syserr.ErrNoFileOrDir},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := stack.New(stack.Options{})
			t.Cleanup(st.Destroy)
			ct := st.IPTables().EnableConnTrack()
			entry := addUDPFlow(t, ct, linux.AF_INET)
			key := entry.Original
			if tc.replyKey {
				key = entry.Reply
			}
			msg := conntrackDeleteMessage(linux.AF_INET, linux.NLM_F_REQUEST)
			msg.PutNestedAttr(tc.attr|linux.NLA_F_NESTED, tupleAttrs(key, tc.replyKey))
			id := entry.ID
			switch tc.extra {
			case ctaID:
				id ^= 1
			case ctaMark, ctaMarkMask:
				msg.PutAttr(tc.extra, nlmsg.PutU32(1))
			}
			msg.PutAttr(ctaID, nlmsg.PutU32(id))
			if err := processConntrack(context.Background(), nil, st, msg, nil); err != tc.want {
				t.Errorf("point delete: got %v, want %v", err, tc.want)
			}
			for _, tuple := range []stack.ConntrackTuple{entry.Original, entry.Reply} {
				if _, live := ct.Lookup(tuple); live != (tc.want != nil) {
					t.Errorf("Lookup(%v): live = %t, want %t", tuple, live, tc.want != nil)
				}
			}
		})
	}
}

func TestConntrackZeroIDEchoLookup(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	ct := st.IPTables().EnableConnTrack()
	entry := addEchoFlow(t, ct, 0)
	hdr := linux.NetlinkMessageHeader{Type: linux.NFNL_SUBSYS_CTNETLINK<<8 | ipctnlMsgCtGetCtrZero}
	for _, tc := range []struct {
		key   stack.ConntrackTuple
		reply bool
		want  *syserr.Error
	}{
		{entry.Original, false, nil},
		{entry.Original, true, syserr.ErrNoFileOrDir},
		{entry.Reply, false, syserr.ErrNoFileOrDir},
		{entry.Reply, true, nil},
	} {
		var attrs conntrackAttrs
		attrs.tuples[ctaTupleOrig] = nlmsg.AttrsView(tupleAttrs(tc.key, tc.reply))
		got, err := attrs.lookup(ct, linux.AF_INET, hdr)
		if err != tc.want || (err == nil && got.ID != entry.ID) {
			t.Errorf("lookup %v, echo reply = %t: got ID %d, error %v, want error %v", tc.key, tc.reply, got.ID, err, tc.want)
		}
	}
}

func addEchoFlow(t *testing.T, ct *stack.ConnTrack, ident uint16) stack.ConntrackEntry {
	t.Helper()
	key := stack.ConntrackTuple{
		NetProto:   header.IPv4ProtocolNumber,
		TransProto: header.ICMPv4ProtocolNumber,
		Src:        netip.MustParseAddr("192.0.2.1"),
		Dst:        netip.MustParseAddr("192.0.2.2"),
		SrcPort:    ident,
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: header.IPv4MinimumSize + header.ICMPv4MinimumSize})
	defer pkt.DecRef()
	pkt.NetworkProtocolNumber, pkt.TransportProtocolNumber = key.NetProto, key.TransProto
	echo := header.ICMPv4(pkt.TransportHeader().Push(header.ICMPv4MinimumSize))
	echo.SetType(header.ICMPv4Echo)
	echo.SetIdent(key.SrcPort)
	header.IPv4(pkt.NetworkHeader().Push(header.IPv4MinimumSize)).Encode(&header.IPv4Fields{
		SrcAddr:     key.Src,
		DstAddr:     key.Dst,
		Protocol:    uint8(key.TransProto),
		TotalLength: uint16(pkt.Size()),
	})
	ct.GetConnAndUpdatePkt(pkt, true)
	if !pkt.FinalizeConnTrack() {
		t.Fatal("failed to confirm ICMP connection")
	}
	entry, ok := ct.Lookup(key)
	if !ok {
		t.Fatal("missing ICMP connection")
	}
	return entry
}

func TestConntrackPointDeleteEchoReplyAsOriginal(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	ct := st.IPTables().EnableConnTrack()
	entry := addEchoFlow(t, ct, 1234)
	msg := conntrackDeleteMessage(linux.AF_INET, linux.NLM_F_REQUEST)
	msg.PutNestedAttr(ctaTupleOrig|linux.NLA_F_NESTED, tupleAttrs(entry.Reply, true))
	if err := processConntrack(context.Background(), nil, st, msg, nil); err != nil {
		t.Fatalf("delete by echo reply: %v", err)
	}
	if _, ok := ct.Lookup(entry.Original); ok {
		t.Error("delete by echo reply left the connection in the table")
	}
}

func TestConntrackPointDeleteRequiresIPFamily(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	ct := st.IPTables().EnableConnTrack()
	entry := addUDPFlow(t, ct, linux.AF_INET)
	for _, family := range []uint8{linux.AF_UNSPEC, linux.AF_UNIX} {
		msg := conntrackDeleteMessage(family, linux.NLM_F_REQUEST)
		msg.PutNestedAttr(ctaTupleOrig|linux.NLA_F_NESTED, tupleAttrs(entry.Original, false))
		msg.PutNestedAttr(ctaTupleReply|linux.NLA_F_NESTED, nil)
		if err := processConntrack(context.Background(), nil, st, msg, nil); err != syserr.ErrNotSupported {
			t.Errorf("point delete with family %d: got %v, want EOPNOTSUPP", family, err)
		}
		if _, ok := ct.Lookup(entry.Original); !ok {
			t.Fatalf("point delete with family %d removed the connection", family)
		}
	}
}

func TestConntrackDeleteRejectsShortReply(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	ct := st.IPTables().EnableConnTrack()
	entry := addUDPFlow(t, ct, linux.AF_INET)
	for size := 1; size < linux.NetlinkAttrHeaderSize; size++ {
		msg := conntrackDeleteMessage(linux.AF_INET, linux.NLM_F_REQUEST)
		msg.PutNestedAttr(ctaTupleOrig|linux.NLA_F_NESTED, tupleAttrs(entry.Original, false))
		msg.PutNestedAttr(ctaTupleReply|linux.NLA_F_NESTED, make(nlmsg.NestedAttr, size))
		if err := processConntrack(context.Background(), nil, st, msg, nil); err != syserr.ErrRange {
			t.Errorf("delete with %d-byte reply: got %v, want ERANGE", size, err)
		}
		if _, ok := ct.Lookup(entry.Original); !ok {
			t.Fatalf("delete with %d-byte reply removed the connection", size)
		}
	}
}

func TestConntrackDeletePrefersOriginal(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply func(stack.ConntrackTuple) nlmsg.NestedAttr
	}{
		{"missing reply ports", udpTupleWithoutPorts},
		{"mismatched reply", func(reply stack.ConntrackTuple) nlmsg.NestedAttr {
			reply.SrcPort++
			return tupleAttrs(reply, true)
		}},
		{"empty reply", func(stack.ConntrackTuple) nlmsg.NestedAttr { return nil }},
		{"invalid inner reply", func(stack.ConntrackTuple) nlmsg.NestedAttr {
			return make(nlmsg.NestedAttr, linux.NetlinkAttrHeaderSize)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := stack.New(stack.Options{})
			t.Cleanup(st.Destroy)
			ct := st.IPTables().EnableConnTrack()
			entry := addUDPFlow(t, ct, linux.AF_INET)
			msg := conntrackDeleteMessage(linux.AF_INET, linux.NLM_F_REQUEST)
			msg.PutNestedAttr(ctaTupleReply|linux.NLA_F_NESTED, tc.reply(entry.Reply))
			msg.PutNestedAttr(ctaTupleOrig|linux.NLA_F_NESTED, tupleAttrs(entry.Original, false))
			if err := processConntrack(context.Background(), nil, st, msg, nil); err != nil {
				t.Fatalf("delete preferring original: %v", err)
			}
			if _, ok := ct.Lookup(entry.Original); ok {
				t.Error("delete preferring original left the UDP connection in the table")
			}
		})
	}
}

func TestConntrackVersionZeroFlushIgnoresFamilyAndID(t *testing.T) {
	for _, tc := range []struct {
		name   string
		family uint8
		withID bool
	}{
		{"IPv4 header", linux.AF_INET, false},
		{"non-IP header", linux.AF_UNIX, false},
		{"ID only", linux.AF_UNSPEC, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := stack.New(stack.Options{})
			t.Cleanup(st.Destroy)
			ct := st.IPTables().EnableConnTrack()
			v4 := addUDPFlow(t, ct, linux.AF_INET)
			v6 := addUDPFlow(t, ct, linux.AF_INET6)
			msg := conntrackDeleteMessage(tc.family, linux.NLM_F_REQUEST)
			if tc.withID {
				msg.PutAttr(ctaID, nlmsg.PutU32(v4.ID))
			}
			if err := processConntrack(context.Background(), nil, st, msg, nil); err != nil {
				t.Fatalf("flush: %v", err)
			}
			if _, ok := ct.Lookup(v4.Original); ok {
				t.Error("flush left the IPv4 flow in the table")
			}
			if _, ok := ct.Lookup(v6.Original); ok {
				t.Error("flush left the IPv6 flow in the table")
			}
		})
	}
}

const ctaFilterWire = 25

func TestConntrackFlushFamilySelection(t *testing.T) {
	for _, tc := range []struct {
		name     string
		version  uint8
		filtered bool
	}{
		{"empty filter", linux.NFNETLINK_V0, true},
		{"nonzero version", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := stack.New(stack.Options{})
			t.Cleanup(st.Destroy)
			ct := st.IPTables().EnableConnTrack()
			v4 := addUDPFlow(t, ct, linux.AF_INET)
			v6 := addUDPFlow(t, ct, linux.AF_INET6)
			msg := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: linux.NFNL_SUBSYS_CTNETLINK<<8 | ipctnlMsgCtDelete, Flags: linux.NLM_F_REQUEST})
			msg.Put(&linux.NetFilterGenMsg{Family: linux.AF_INET, Version: tc.version})
			if tc.filtered {
				msg.PutNestedAttr(ctaFilterWire|linux.NLA_F_NESTED, nil)
			}
			msg.PutAttr(ctaID, nlmsg.PutU32(v6.ID))
			if err := processConntrack(context.Background(), nil, st, msg, nil); err != nil {
				t.Fatalf("flush: %v", err)
			}
			if _, ok := ct.Lookup(v4.Original); ok {
				t.Error("flush left the IPv4 flow in the table")
			}
			if _, ok := ct.Lookup(v6.Original); !ok {
				t.Error("IPv4 flush deleted the IPv6 flow")
			}
		})
	}
}

func TestConntrackFilteredFlushTupleFlags(t *testing.T) {
	const (
		srcIP   = 1 << 0
		proto   = 1 << 3
		dstPort = 1 << 5
	)
	for _, tc := range []struct {
		name                  string
		origFlags, replyFlags uint32
		matchSrc, matchPort   bool
		wantDeleted           bool
	}{
		{"source only", srcIP, 0, true, false, true},
		{"wrong source", srcIP, 0, false, true, false},
		{"reply port only", 0, proto | dstPort, false, true, true},
		{"wrong reply port", 0, proto | dstPort, true, false, false},
		{"both directions", srcIP, proto | dstPort, true, true, true},
		{"only original matches", srcIP, proto | dstPort, true, false, false},
		{"unselected tuples", 0, 0, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := stack.New(stack.Options{})
			t.Cleanup(st.Destroy)
			ct := st.IPTables().EnableConnTrack()
			entry := addUDPFlow(t, ct, linux.AF_INET)
			src := entry.Original.Src
			if !tc.matchSrc {
				src = entry.Original.Dst
			}
			var ip, orig, filter nlmsg.NestedAttr
			ip.PutAttr(ctaIPv4Src, primitive.AsByteSlice(src.AsSlice()))
			orig.PutAttr(ctaTupleIP|linux.NLA_F_NESTED, primitive.AsByteSlice(ip))
			reply := entry.Reply
			reply.SrcPort++
			if !tc.matchPort {
				reply.DstPort++
			}
			filter.PutAttr(1, primitive.AllocateUint32(tc.origFlags))
			filter.PutAttr(2, primitive.AllocateUint32(tc.replyFlags))
			msg := conntrackDeleteMessage(linux.AF_INET, linux.NLM_F_REQUEST)
			msg.PutNestedAttr(ctaTupleOrig|linux.NLA_F_NESTED, orig)
			msg.PutNestedAttr(ctaFilterWire|linux.NLA_F_NESTED, filter)
			msg.PutNestedAttr(ctaTupleReply|linux.NLA_F_NESTED, tupleAttrs(reply, true))
			if err := processConntrack(context.Background(), nil, st, msg, nil); err != nil {
				t.Fatalf("filtered flush: %v", err)
			}
			_, live := ct.Lookup(entry.Original)
			if deleted := !live; deleted != tc.wantDeleted {
				t.Errorf("flow deleted = %t, want %t", deleted, tc.wantDeleted)
			}
		})
	}
}

func TestConntrackFilteredFlushValidation(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	ct := st.IPTables().EnableConnTrack()
	entry := addUDPFlow(t, ct, linux.AF_INET)
	for _, tc := range []struct {
		name   string
		family uint8
		attr   uint16
		flags  uint32
		want   *syserr.Error
	}{
		{"unknown attribute", linux.AF_INET, 4, 0, syserr.ErrInvalidArgument},
		{"nonempty zone flag", linux.AF_INET, 3, 0, syserr.ErrRange},
		{"nested scalar", linux.AF_INET, 1 | linux.NLA_F_NESTED, 1, syserr.ErrInvalidArgument},
		{"unknown original flags", linux.AF_INET, 1, 1 << 12, syserr.ErrInvalidArgument},
		{"unknown reply flags", linux.AF_INET, 2, 1 << 31, syserr.ErrInvalidArgument},
		{"missing reply", linux.AF_INET, 2, 1, syserr.ErrInvalidArgument},
		{"missing selected port", linux.AF_INET, 1, 1<<3 | 1<<4, syserr.ErrInvalidArgument},
		{"port without protocol flag", linux.AF_INET, 1, 1 << 4, syserr.ErrInvalidArgument},
		{"unspecified tuple family", linux.AF_UNSPEC, 1, 1, syserr.ErrNotSupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var filter nlmsg.NestedAttr
			filter.PutAttr(tc.attr, primitive.AllocateUint32(tc.flags))
			msg := conntrackDeleteMessage(tc.family, linux.NLM_F_REQUEST)
			msg.PutNestedAttr(ctaFilterWire|linux.NLA_F_NESTED, filter)
			msg.PutNestedAttr(ctaTupleOrig|linux.NLA_F_NESTED, udpTupleWithoutPorts(entry.Original))
			if err := processConntrack(context.Background(), nil, st, msg, nil); err != tc.want {
				t.Errorf("filtered flush: got %v, want %v", err, tc.want)
			}
			if _, ok := ct.Lookup(entry.Original); !ok {
				t.Fatal("invalid filter removed the connection")
			}
		})
	}
}

func TestConntrackUpdateFieldOrder(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	ct := st.IPTables().EnableConnTrack()
	flow := addUDPFlow(t, ct, linux.AF_INET)
	for _, tc := range []struct {
		attr     uint16
		mark     uint32
		wantMark uint32
		wantErr  *syserr.Error
	}{
		{ctaNATSrc, 41, 0, syserr.ErrNotSupported},
		{ctaLabels, 42, 42, syserr.ErrNotSupported},
		{ctaSeqAdjOrig, 43, 43, nil},
	} {
		msg := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: ctnetlinkNewMsgType, Flags: linux.NLM_F_REQUEST})
		msg.Put(&linux.NetFilterGenMsg{Family: linux.AF_INET})
		msg.PutNestedAttr(ctaTupleOrig|linux.NLA_F_NESTED, tupleAttrs(flow.Original, false))
		msg.PutNestedAttr(tc.attr|linux.NLA_F_NESTED, nil)
		msg.PutAttr(ctaMark, nlmsg.PutU32(tc.mark))
		if err := processConntrack(context.Background(), nil, st, msg, nil); err != tc.wantErr {
			t.Fatalf("attribute %d: got %v, want %v", tc.attr, err, tc.wantErr)
		}
		if got, ok := ct.Lookup(flow.Original); !ok || got.Mark != tc.wantMark {
			t.Fatalf("attribute %d: mark = %d, found = %t, want %d", tc.attr, got.Mark, ok, tc.wantMark)
		}
	}
}

func TestConntrackFlushStatusAndZone(t *testing.T) {
	const assured = 1 << 2
	const confirmed = 1 << 3
	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	ct := st.IPTables().EnableConnTrack()
	v4 := addUDPFlow(t, ct, linux.AF_INET)
	v6 := addUDPFlow(t, ct, linux.AF_INET6)
	update := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: ctnetlinkNewMsgType, Flags: linux.NLM_F_REQUEST})
	update.Put(&linux.NetFilterGenMsg{Family: linux.AF_INET})
	update.PutNestedAttr(ctaTupleOrig|linux.NLA_F_NESTED, tupleAttrs(v4.Original, false))
	update.PutAttr(ctaStatus, nlmsg.PutU32(confirmed|assured))
	if err := processConntrack(context.Background(), nil, st, update, nil); err != nil {
		t.Fatalf("setting assured status: %v", err)
	}
	for _, tc := range []struct {
		zone uint16
		mask uint32
		want *syserr.Error
	}{
		{0, 0, syserr.ErrInvalidArgument},
		{1, assured, nil},
		{0, assured, nil},
	} {
		msg := conntrackDeleteMessage(linux.AF_INET, linux.NLM_F_REQUEST)
		msg.PutAttr(ctaZone, nlmsg.PutU16(tc.zone))
		msg.PutAttr(ctaStatus, nlmsg.PutU32(0))
		msg.PutAttr(ctaStatusMask, nlmsg.PutU32(tc.mask))
		if err := processConntrack(context.Background(), nil, st, msg, nil); err != tc.want {
			t.Fatalf("flush in zone %d with mask %#x: %v, want %v", tc.zone, tc.mask, err, tc.want)
		}
		if _, ok := ct.Lookup(v4.Original); !ok {
			t.Fatal("status-filtered flush removed the assured flow")
		}
		if _, ok := ct.Lookup(v6.Original); ok != (tc.zone != 0 || tc.want != nil) {
			t.Fatalf("unassured flow present = %t after flush in zone %d with mask %#x", ok, tc.zone, tc.mask)
		}
	}
}

func TestConntrackTCPInfoPolicy(t *testing.T) {
	var tcp, info nlmsg.NestedAttr
	tcp.PutAttr(ctaProtoInfoTCPState, nlmsg.PutU8(3))
	tcp.PutAttr(ctaProtoInfoTCPWScaleOrig, nlmsg.PutU8(14))
	tcp.PutAttr(ctaProtoInfoTCPFlagsResp, primitive.AsByteSlice([]byte{0x12, 0x17}))
	info.PutAttr(ctaProtoInfoTCP|linux.NLA_F_NESTED, primitive.AsByteSlice(tcp))
	u, err := parseConntrackProtoInfo(nlmsg.AttrsView(info), header.TCPProtocolNumber)
	if err != nil || u == nil || u.State == nil || *u.State != 3 ||
		u.WindowScale[0] == nil || *u.WindowScale[0] != 14 ||
		u.Flags[1] != 0x12 || u.FlagsMask[1] != 0x17 {
		t.Fatalf("TCP update = %+v, error = %v", u, err)
	}
	tcp.PutAttr(ctaProtoInfoTCPState, nlmsg.PutU8(10))
	info.PutAttr(ctaProtoInfoTCP|linux.NLA_F_NESTED, primitive.AsByteSlice(tcp))
	if _, err := parseConntrackProtoInfo(nlmsg.AttrsView(info), header.TCPProtocolNumber); err != syserr.ErrRange {
		t.Errorf("TCP state past SYN_SENT2: %v, want ERANGE", err)
	}
	if _, err := parseConntrackProtoInfo(nlmsg.AttrsView(info), header.UDPProtocolNumber); err != nil {
		t.Errorf("irrelevant TCP state prevented UDP update: %v", err)
	}
}

func TestConntrackFlushMarkOutsideMask(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	ct := st.IPTables().EnableConnTrack()
	v4 := addUDPFlow(t, ct, linux.AF_INET)
	v6 := addUDPFlow(t, ct, linux.AF_INET6)
	if err := v6.Update(stack.ConntrackUpdate{Mark: 1, MarkMask: ^uint32(0)}); err != nil {
		t.Fatalf("failed to mark the IPv6 flow: %v", err)
	}
	msg := conntrackDeleteMessage(linux.AF_INET, linux.NLM_F_REQUEST)
	msg.PutAttr(ctaMark, nlmsg.PutU32(1))
	msg.PutAttr(ctaMarkMask, nlmsg.PutU32(0))
	if err := processConntrack(context.Background(), nil, st, msg, nil); err != nil {
		t.Fatalf("flush by mark: %v", err)
	}
	for _, flow := range []stack.ConntrackEntry{v4, v6} {
		if _, ok := ct.Lookup(flow.Original); !ok {
			t.Errorf("mark 1 with mask 0 deleted %v", flow.Original)
		}
	}
}

func TestConntrackFlushRechecksMarkAfterScan(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	ct := st.IPTables().EnableConnTrack()
	entry := addUDPFlow(t, ct, linux.AF_INET6)
	if err := entry.Update(stack.ConntrackUpdate{Mark: 1, MarkMask: ^uint32(0)}); err != nil {
		t.Fatalf("failed to mark the IPv6 flow: %v", err)
	}
	msg := conntrackDeleteMessage(linux.AF_INET, linux.NLM_F_REQUEST)
	msg.PutAttr(ctaMark, nlmsg.PutU32(1))
	var gen linux.NetFilterGenMsg
	view, ok := msg.GetData(&gen)
	if !ok {
		t.Fatal("missing flush header")
	}
	attrs, err := parseConntrackAttrs(view)
	if err != nil {
		t.Fatalf("flush attributes: %v", err)
	}
	filter, err := attrs.parseFilter(linux.AF_UNSPEC)
	if err != nil {
		t.Fatalf("flush filter: %v", err)
	}
	update := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: ctnetlinkNewMsgType, Flags: linux.NLM_F_REQUEST})
	update.Put(&linux.NetFilterGenMsg{Family: linux.AF_INET6, Version: linux.NFNETLINK_V0})
	update.PutNestedAttr(ctaTupleOrig|linux.NLA_F_NESTED, tupleAttrs(entry.Original, false))
	update.PutAttr(ctaMark, nlmsg.PutU32(2))
	scan := ct.Scanner()
	filter.flushTable(func(dst []stack.ConntrackEntry) ([]stack.ConntrackEntry, bool) {
		entries, more := scan(dst)
		if len(entries) != 0 {
			if entries[0].Mark != 1 {
				t.Fatalf("scanned mark = %d, want 1", entries[0].Mark)
			}
			if err := processConntrack(context.Background(), nil, st, update, nil); err != nil {
				t.Fatalf("update between scan and deletion: %v", err)
			}
		}
		return entries, more
	})
	got, ok := ct.Lookup(entry.Original)
	if !ok || got.Mark != 2 {
		t.Fatalf("after flush: live = %t, mark = %d, want a live flow with mark 2", ok, got.Mark)
	}
}

func TestConntrackVersionZeroFlushPreservesMarkFilter(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	ct := st.IPTables().EnableConnTrack()
	v4 := addUDPFlow(t, ct, linux.AF_INET)
	v6 := addUDPFlow(t, ct, linux.AF_INET6)
	if err := v6.Update(stack.ConntrackUpdate{Mark: 1, MarkMask: ^uint32(0)}); err != nil {
		t.Fatalf("failed to mark the IPv6 flow: %v", err)
	}
	msg := conntrackDeleteMessage(linux.AF_INET, linux.NLM_F_REQUEST)
	msg.PutAttr(ctaID, nlmsg.PutU32(v4.ID))
	msg.PutAttr(ctaMark, nlmsg.PutU32(1))
	if err := processConntrack(context.Background(), nil, st, msg, nil); err != nil {
		t.Fatalf("flush by mark: %v", err)
	}
	if _, ok := ct.Lookup(v4.Original); !ok {
		t.Error("flush deleted the unmarked IPv4 flow")
	}
	if _, ok := ct.Lookup(v6.Original); ok {
		t.Error("flush left the marked IPv6 flow in the table")
	}
}

func TestExpectationDumpRequiresRequest(t *testing.T) {
	for _, flags := range []uint16{linux.NLM_F_DUMP, linux.NLM_F_DUMP | linux.NLM_F_REQUEST, linux.NLM_F_ROOT | linux.NLM_F_REQUEST, linux.NLM_F_MATCH | linux.NLM_F_REQUEST} {
		msg := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: linux.NFNL_SUBSYS_CTNETLINK_EXP<<8 | ipctnlMsgExpGet, Flags: flags})
		msg.Put(&linux.NetFilterGenMsg{Family: linux.AF_INET, Version: linux.NFNETLINK_V0})
		ms := nlmsg.NewMessageSet(0, 0)
		if err := processExpect(msg, ms); err != nil {
			t.Fatalf("expectation dump with flags %#x: %v", flags, err)
		}
		if want := flags&linux.NLM_F_REQUEST != 0; ms.Multi != want {
			t.Errorf("flags %#x: multipart reply = %t, want %t", flags, ms.Multi, want)
		}
	}
}

func TestExpectationRequests(t *testing.T) {
	key := stack.ConntrackTuple{
		NetProto:   header.IPv4ProtocolNumber,
		TransProto: header.TCPProtocolNumber,
		Src:        netip.MustParseAddr("192.0.2.1"),
		Dst:        netip.MustParseAddr("192.0.2.2"),
		SrcPort:    1234,
		DstPort:    21,
	}
	tuple := tupleAttrs(key, false)
	zoned := tupleAttrs(key, false)
	zoned.PutAttr(ctaTupleZone, nlmsg.PutU16(0))
	for _, tc := range []struct {
		name      string
		cmd       uint16
		tupleAttr uint16
		tuple     nlmsg.NestedAttr
		attr      uint16
		value     []byte
		want      *syserr.Error
	}{
		{"flush", ipctnlMsgExpDelete, 0, nil, 0, nil, nil},
		{"flush by helper", ipctnlMsgExpDelete, 0, nil, ctaExpectHelpName, []byte("ftp\x00"), nil},
		{"unterminated helper", ipctnlMsgExpDelete, 0, nil, ctaExpectHelpName, []byte("ftp"), syserr.ErrInvalidArgument},
		{"reserved flag", ipctnlMsgExpDelete, 0, nil, ctaExpectFlags, []byte{0, 0, 0, 8}, syserr.ErrInvalidArgument},
		{"delete by tuple", ipctnlMsgExpDelete, ctaExpectTuple, tuple, 0, nil, syserr.ErrNoFileOrDir},
		{"tuple with zone", ipctnlMsgExpDelete, ctaExpectTuple, zoned, 0, nil, syserr.ErrInvalidArgument},
		{"get by tuple", ipctnlMsgExpGet, ctaExpectTuple, tuple, 0, nil, syserr.ErrNoFileOrDir},
		{"get by master", ipctnlMsgExpGet, ctaExpectMaster, tuple, 0, nil, syserr.ErrNoFileOrDir},
		{"get without tuple", ipctnlMsgExpGet, 0, nil, 0, nil, syserr.ErrInvalidArgument},
		{"short zone", ipctnlMsgExpGet, ctaExpectTuple, tuple, ctaExpectZone, []byte{0}, syserr.ErrRange},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: linux.NFNL_SUBSYS_CTNETLINK_EXP<<8 | tc.cmd, Flags: linux.NLM_F_REQUEST | linux.NLM_F_ACK})
			msg.Put(&linux.NetFilterGenMsg{Family: linux.AF_INET, Version: linux.NFNETLINK_V0})
			if tc.tupleAttr != 0 {
				msg.PutNestedAttr(tc.tupleAttr|linux.NLA_F_NESTED, tc.tuple)
			}
			if tc.value != nil {
				msg.PutAttr(tc.attr, primitive.AsByteSlice(tc.value))
			}
			ms := nlmsg.NewMessageSet(0, 0)
			if err := processExpect(msg, ms); err != tc.want {
				t.Errorf("got %v, want %v", err, tc.want)
			}
			if ms.Multi {
				t.Error("a non-dump expectation request started a multipart reply")
			}
		})
	}
}
