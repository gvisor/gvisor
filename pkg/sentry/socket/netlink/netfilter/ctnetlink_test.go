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

func TestConntrackDeleteRequiresCompleteTupleOrFlushRequest(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Destroy)
	ct := st.IPTables().EnableConnTrack()
	key := stack.ConntrackTuple{
		NetProto:   header.IPv4ProtocolNumber,
		TransProto: header.UDPProtocolNumber,
		Src:        netip.MustParseAddr("192.0.2.1"),
		Dst:        netip.MustParseAddr("192.0.2.2"),
		SrcPort:    1234,
		DstPort:    4321,
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: header.IPv4MinimumSize + header.UDPMinimumSize})
	defer pkt.DecRef()
	pkt.NetworkProtocolNumber, pkt.TransportProtocolNumber = key.NetProto, key.TransProto
	header.UDP(pkt.TransportHeader().Push(header.UDPMinimumSize)).Encode(&header.UDPFields{
		SrcPort: key.SrcPort, DstPort: key.DstPort, Length: header.UDPMinimumSize,
	})
	header.IPv4(pkt.NetworkHeader().Push(header.IPv4MinimumSize)).Encode(&header.IPv4Fields{
		SrcAddr: key.Src, DstAddr: key.Dst, Protocol: uint8(key.TransProto), TotalLength: uint16(pkt.Size()),
	})
	ct.GetConnAndUpdatePkt(pkt, true)
	if !pkt.FinalizeConnTrack() {
		t.Fatal("failed to confirm UDP connection")
	}
	entry, ok := ct.Lookup(key)
	if !ok {
		t.Fatal("missing confirmed UDP connection")
	}
	deleteMessage := func(flags uint16) *nlmsg.Message {
		msg := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: linux.NFNL_SUBSYS_CTNETLINK<<8 | ipctnlMsgCtDelete, Flags: flags})
		msg.Put(&linux.NetFilterGenMsg{Family: linux.AF_INET, Version: linux.NFNETLINK_V0})
		return msg
	}
	for _, tc := range []struct {
		name string
		attr uint16
		flow stack.ConntrackTuple
	}{
		{"original", ctaTupleOrig, entry.Original},
		{"reply", ctaTupleReply, entry.Reply},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ip, proto, tuple nlmsg.NestedAttr
			ip.PutAttr(ctaIPv4Src, primitive.AsByteSlice(tc.flow.Src.AsSlice()))
			ip.PutAttr(ctaIPv4Dst, primitive.AsByteSlice(tc.flow.Dst.AsSlice()))
			proto.PutAttr(ctaProtoNum, nlmsg.PutU8(uint8(tc.flow.TransProto)))
			tuple.PutAttr(ctaTupleIP|linux.NLA_F_NESTED, primitive.AsByteSlice(ip))
			tuple.PutAttr(ctaTupleProto|linux.NLA_F_NESTED, primitive.AsByteSlice(proto))
			msg := deleteMessage(linux.NLM_F_REQUEST)
			msg.PutNestedAttr(tc.attr|linux.NLA_F_NESTED, tuple)
			if err := processConntrack(context.Background(), nil, st, msg, nil); err != syserr.ErrInvalidArgument {
				t.Errorf("delete without ports: got %v, want EINVAL", err)
			}
			if _, ok := ct.Lookup(key); !ok {
				t.Error("incomplete tuple flushed the UDP connection")
			}
		})
	}
	if err := processConntrack(context.Background(), nil, st, deleteMessage(0), nil); err != nil {
		t.Fatalf("non-request delete: %v", err)
	}
	if _, ok := ct.Lookup(key); !ok {
		t.Fatal("delete without NLM_F_REQUEST flushed the UDP connection")
	}
	if err := processConntrack(context.Background(), nil, st, deleteMessage(linux.NLM_F_REQUEST), nil); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if _, ok := ct.Lookup(key); ok {
		t.Error("tuple-free flush left the UDP connection in the table")
	}
}

func TestExpectationDumpRequiresRequest(t *testing.T) {
	for _, flags := range []uint16{linux.NLM_F_DUMP, linux.NLM_F_DUMP | linux.NLM_F_REQUEST} {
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
