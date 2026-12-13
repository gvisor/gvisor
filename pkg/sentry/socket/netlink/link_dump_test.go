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
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/route"
	"gvisor.dev/gvisor/pkg/sentry/socket/netstack"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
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
	delete(stack.InterfacesMap, links)
	stack.InterfacesMap[links-1] = inet.Interface{Stats: &inet.LinkStats{0: 9, 2: 576}}
	stack.InterfacesMap[links+1] = inet.Interface{Stats: &inet.LinkStats{0: uint64(links + 1)}}
	var buf [8192]byte
	var received int32
	for chunk := 0; ; chunk++ {
		n, err := s.Read(ctx, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
		if err != nil || n == 0 {
			t.Fatalf("read after %d links = (%d, %v)", received, n, err)
		}
		for data := buf[:n]; len(data) > 0; {
			m, rest, ok := nlmsg.ParseMessage(data)
			wantFlags := uint16(linux.NLM_F_MULTI)
			if chunk == 1 && len(data) == int(n) {
				wantFlags |= linux.NLM_F_DUMP_INTR
			}
			if !ok || m.Header().Seq != seq || m.Header().Flags != wantFlags {
				t.Fatalf("invalid multipart message after %d links, want flags %#x: %x", received, wantFlags, data)
			}
			data = rest
			if m.Header().Type == linux.NLMSG_DONE {
				var status primitive.Int32
				if _, ok := m.GetData(&status); !ok || status != 0 || received != links || len(rest) != 0 || s.Readiness(waiter.ReadableEvents) != 0 {
					t.Fatalf("terminal after %d/%d links, status %d, valid %t, trailing bytes %d", received, links, status, ok, len(rest))
				}
				return
			}
			wantIndex := received + 1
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
			wantPackets, wantBytes := uint64(info.Index), uint64(0)
			if info.Index == links-1 {
				wantPackets, wantBytes = 9, 576
			}
			if !ok || len(stats) != 200 || binary.NativeEndian.Uint64(stats) != wantPackets || binary.NativeEndian.Uint64(stats[16:]) != wantBytes {
				t.Fatalf("link %d: want %d packets/%d bytes, got statistics %x", info.Index, wantPackets, wantBytes, stats)
			}
			received++
		}
	}
}

func TestLinkDumpMembershipChanges(t *testing.T) {
	ctx := context.Background()
	ns := netstack.NewStack(stack.New(stack.Options{}), 1)
	defer ns.Stack.Destroy()
	const links = 32
	for id := tcpip.NICID(links); id > 0; id-- {
		if err := ns.Stack.CreateNIC(id, channel.New(1, 1500, "")); err != nil {
			t.Fatalf("CreateNIC(%d): %v", id, err)
		}
	}
	s, _ := linkDumpTestSocket(t, ns)
	if err := s.ProcessMessages(ctx, linkDumpRequest(41)); err != nil {
		t.Fatalf("RTM_GETLINK: %v", err)
	}
	readChunk := func(typ, flags uint16) {
		t.Helper()
		var buf [4096]byte
		n, err := s.Read(ctx, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
		if err != nil {
			t.Fatalf("read chunk: %v", err)
		}
		m, _, ok := nlmsg.ParseMessage(buf[:n])
		if !ok || m.Header().Type != typ || m.Header().Flags != flags {
			t.Fatalf("want type %d flags %#x, got %x", typ, flags, buf[:n])
		}
	}

	if err := ns.Stack.RemoveNIC(1); err != nil {
		t.Fatalf("RemoveNIC(1): %v", err)
	}
	if err := ns.Stack.CreateNIC(1, channel.New(1, 1500, "")); err != nil {
		t.Fatalf("recreate NIC 1: %v", err)
	}
	readChunk(linux.RTM_NEWLINK, linux.NLM_F_MULTI)

	for id := tcpip.NICID(1); id <= links; id++ {
		if err := ns.Stack.RemoveNIC(id); err != nil {
			t.Fatalf("RemoveNIC(%d): %v", id, err)
		}
	}
	readChunk(linux.RTM_NEWLINK, linux.NLM_F_MULTI|linux.NLM_F_DUMP_INTR)
	readChunk(linux.NLMSG_DONE, linux.NLM_F_MULTI|linux.NLM_F_DUMP_INTR)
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
