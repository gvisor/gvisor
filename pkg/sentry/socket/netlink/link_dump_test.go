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

package netlink_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/route"
	"gvisor.dev/gvisor/pkg/sentry/socket/netstack"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

func linkDumpTestSocket(t *testing.T, stack inet.Stack) (*netlink.Socket, int64) {
	t.Helper()
	s, capacity, err := netlink.NewTestSocket(context.Background(), &route.Protocol{}, inet.NewRootNamespace(stack, nil, nil))
	if err != nil {
		t.Fatalf("netlink test socket: %v", err)
	}
	return s, capacity
}

func linkDumpRequest(seq uint32) []byte {
	m := nlmsg.NewMessage(linux.NetlinkMessageHeader{
		Type:  linux.RTM_GETLINK,
		Flags: linux.NLM_F_REQUEST | linux.NLM_F_DUMP | linux.NLM_F_ACK,
		Seq:   seq,
	})
	m.Put(&linux.InterfaceInfoMessage{Family: linux.AF_UNSPEC, Index: 7})
	return m.Finalize()
}

func TestLinkDumpLargerThanReceiveQueue(t *testing.T) {
	ctx := context.Background()
	stack := inet.NewTestStack()
	s, capacity := linkDumpTestSocket(t, stack)
	const seq = 41
	links := int32(capacity/200) + 1
	for i := int32(1); i <= links; i++ {
		stack.InterfacesMap[i] = inet.Interface{Stats: &inet.LinkStats{0: uint64(i)}}
	}
	if err := s.ProcessMessages(ctx, linkDumpRequest(seq)); err != nil {
		t.Fatalf("RTM_GETLINK: %v", err)
	}
	delete(stack.InterfacesMap, 1)
	delete(stack.InterfacesMap, links)
	stack.InterfacesMap[links+1] = inet.Interface{Stats: &inet.LinkStats{0: uint64(links + 1)}}
	var buf [8192]byte
	var lastIndex int32
	for chunk := 0; ; chunk++ {
		n, err := s.Read(ctx, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
		if err != nil || n == 0 {
			t.Fatalf("read after index %d = (%d, %v)", lastIndex, n, err)
		}
		for data := buf[:n]; len(data) > 0; {
			wantFlags := uint16(linux.NLM_F_MULTI)
			if chunk == 1 && len(data) == int(n) {
				wantFlags |= linux.NLM_F_DUMP_INTR
			}
			m, rest, ok := nlmsg.ParseMessage(data)
			if !ok || m.Header().Seq != seq || m.Header().Flags != wantFlags {
				t.Fatalf("invalid multipart message after index %d, want flags %#x: %x", lastIndex, wantFlags, data)
			}
			data = rest
			if m.Header().Type == linux.NLMSG_DONE {
				var status primitive.Int32
				if _, ok := m.GetData(&status); !ok || status != 0 || lastIndex != links+1 || len(rest) != 0 || s.Readiness(waiter.ReadableEvents) != 0 {
					t.Fatalf("terminal after index %d, want %d, status %d, valid %t, trailing bytes %d", lastIndex, links+1, status, ok, len(rest))
				}
				return
			}
			wantIndex := lastIndex + 1
			if wantIndex == links {
				wantIndex++
			}
			var info linux.InterfaceInfoMessage
			attrs, ok := m.GetData(&info)
			if !ok || m.Header().Type != linux.RTM_NEWLINK || info.Index != wantIndex {
				t.Fatalf("got type %d index %d, want RTM_NEWLINK index %d", m.Header().Type, info.Index, wantIndex)
			}
			values, ok := attrs.Parse()
			stats := values[linux.IFLA_STATS64]
			if !ok || len(stats) != 200 || binary.NativeEndian.Uint64(stats) != uint64(info.Index) {
				t.Fatalf("link %d: invalid statistics %x", info.Index, stats)
			}
			lastIndex = info.Index
		}
	}
}

// TestLinkDumpDetectsReusedIndex checks that re-registering the same NIC index interrupts the next chunk.
func TestLinkDumpDetectsReusedIndex(t *testing.T) {
	ctx := context.Background()
	ns := netstack.NewStack(stack.New(stack.Options{}), 1)
	defer ns.Stack.Destroy()
	for range 32 {
		id := ns.Stack.NextNICID()
		if err := ns.Stack.CreateNIC(id, channel.New(1, 1500, "")); err != nil {
			t.Fatalf("CreateNIC(%d): %v", id, err)
		}
	}
	s, _ := linkDumpTestSocket(t, ns)
	if err := s.ProcessMessages(ctx, linkDumpRequest(41)); err != nil {
		t.Fatalf("RTM_GETLINK: %v", err)
	}
	if err := ns.Stack.RemoveNIC(1); err != nil {
		t.Fatalf("RemoveNIC(1): %v", err)
	}
	if err := ns.Stack.CreateNIC(1, channel.New(1, 1500, "")); err != nil {
		t.Fatalf("recreate NIC 1: %v", err)
	}

	var buf [4096]byte
	for i, wantFlags := range []uint16{linux.NLM_F_MULTI, linux.NLM_F_MULTI | linux.NLM_F_DUMP_INTR, linux.NLM_F_MULTI} {
		n, err := s.Read(ctx, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
		if err != nil {
			t.Fatalf("read chunk %d: %v", i, err)
		}
		m, _, ok := nlmsg.ParseMessage(buf[:n])
		if !ok || m.Header().Type != linux.RTM_NEWLINK || m.Header().Flags != wantFlags {
			t.Fatalf("chunk %d: want RTM_NEWLINK flags %#x, got %x", i, wantFlags, buf[:n])
		}
	}
}

func TestLinkNotificationsCarryTrafficCounters(t *testing.T) {
	ctx := context.Background()
	ns := netstack.NewStack(stack.New(stack.Options{}), 1)
	defer ns.Stack.Destroy()
	if err := ns.Stack.CreateNICWithOptions(1, channel.New(2, 1500, ""), stack.NICOptions{Name: "eth0"}); err != nil {
		t.Fatalf("CreateNICWithOptions: %v", err)
	}
	s, _ := linkDumpTestSocket(t, ns)
	group := binary.NativeEndian.AppendUint32(nil, linux.RTNLGRP_LINK)
	if err := s.SetSockOpt(nil, linux.SOL_NETLINK, linux.NETLINK_ADD_MEMBERSHIP, group); err != nil {
		t.Fatalf("join RTNLGRP_LINK: %v", err)
	}
	if err := ns.Stack.WriteRawPacket(1, 0, buffer.MakeWithData(make([]byte, 64))); err != nil {
		t.Fatalf("first WriteRawPacket: %v", err)
	}
	change := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: linux.RTM_SETLINK})
	change.Put(&linux.InterfaceInfoMessage{Index: 1})
	change.PutAttr(linux.IFLA_MTU, primitive.AllocateUint32(1400))
	if err := ns.SetInterface(ctx, change); err != nil {
		t.Fatalf("change MTU: %v", err)
	}
	if err := ns.Stack.WriteRawPacket(1, 0, buffer.MakeWithData(make([]byte, 96))); err != nil {
		t.Fatalf("second WriteRawPacket: %v", err)
	}
	if err := ns.RemoveInterface(ctx, 1); err != nil {
		t.Fatalf("RemoveInterface: %v", err)
	}
	for _, want := range []struct {
		typ     uint16
		packets uint64
		bytes   uint64
	}{{linux.RTM_NEWLINK, 1, 64}, {linux.RTM_DELLINK, 2, 160}} {
		var buf [1024]byte
		n, err := s.Read(ctx, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
		if err != nil {
			t.Fatalf("read notification %d: %v", want.typ, err)
		}
		m, rest, ok := nlmsg.ParseMessage(buf[:n])
		if !ok || len(rest) != 0 || m.Header().Type != want.typ {
			t.Fatalf("received %x, want notification %d", buf[:n], want.typ)
		}
		var info linux.InterfaceInfoMessage
		view, ok := m.GetData(&info)
		if !ok || info.Index != 1 {
			t.Fatalf("notification %d: invalid link header %+v", want.typ, info)
		}
		attrs, ok := view.Parse()
		if !ok {
			t.Fatalf("notification %d: invalid attributes", want.typ)
		}
		stats := attrs[linux.IFLA_STATS64]
		if len(stats) < 32 || binary.NativeEndian.Uint64(stats[8:]) != want.packets || binary.NativeEndian.Uint64(stats[24:]) != want.bytes {
			t.Errorf("notification %d: IFLA_STATS64 = %x, want TX %d packets/%d bytes", want.typ, stats, want.packets, want.bytes)
		}
		legacy := attrs[linux.IFLA_STATS]
		if len(legacy) < 16 || binary.NativeEndian.Uint32(legacy[4:]) != uint32(want.packets) || binary.NativeEndian.Uint32(legacy[12:]) != uint32(want.bytes) {
			t.Errorf("notification %d: IFLA_STATS = %x, want TX %d packets/%d bytes", want.typ, legacy, want.packets, want.bytes)
		}
	}
}

func TestLinkDumpBusyIncludesRequestBeforeSplitDone(t *testing.T) {
	ctx := context.Background()
	stack := inet.NewTestStack()
	stack.InterfacesMap[1] = inet.Interface{Name: "lo", Stats: &inet.LinkStats{}}
	s, _ := linkDumpTestSocket(t, stack)
	second := linkDumpRequest(42)
	if err := s.ProcessMessages(ctx, append(linkDumpRequest(41), second...)); err != nil {
		t.Fatalf("RTM_GETLINK: %v", err)
	}
	for _, want := range []struct {
		typ uint16
		seq uint32
	}{{linux.RTM_NEWLINK, 41}, {linux.NLMSG_ERROR, 42}, {linux.NLMSG_DONE, 41}} {
		var buf [1024]byte
		n, err := s.Read(ctx, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
		if err != nil {
			t.Fatalf("read type %d: %v", want.typ, err)
		}
		m, rest, ok := nlmsg.ParseMessage(buf[:n])
		if !ok || len(rest) != 0 || m.Header().Type != want.typ || m.Header().Seq != want.seq {
			t.Fatalf("received %x, want type %d sequence %d", buf[:n], want.typ, want.seq)
		}
		if want.typ == linux.NLMSG_ERROR {
			var errno primitive.Int32
			request, ok := m.GetData(&errno)
			if !ok || int32(errno) != -int32(syserr.ErrBusy.ToLinux()) || !bytes.Equal(request, second) {
				t.Fatalf("received error %d request %x, want -EBUSY and %x", errno, request, second)
			}
		}
	}
	if s.Readiness(waiter.ReadableEvents) != 0 {
		t.Fatal("extra response after NLMSG_DONE")
	}
}
