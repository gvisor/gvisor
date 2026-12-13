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

package route

import (
	"bytes"
	"fmt"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/sentry/socket/unix/transport"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

const dumpSeq = 101

func newDumpSocket(t *testing.T, stack *inet.TestStack) (*netlink.Socket, transport.Sender) {
	t.Helper()
	ctx := context.Background()
	ep := transport.NewConnectionless(ctx)
	t.Cleanup(func() { ep.Close(ctx) })
	if err := ep.Bind(transport.Address{Addr: "test"}); err != nil {
		t.Fatalf("bind transport: %v", err)
	}
	sender, err := ep.(transport.BoundEndpoint).UnidirectionalConnect(ctx)
	if err != nil {
		t.Fatalf("connect transport: %v", err)
	}
	t.Cleanup(func() { sender.Release(ctx) })
	s, cleanup := netlink.NewTestSocket(&Protocol{}, stack, ep, sender)
	t.Cleanup(cleanup)
	return s, sender
}

func requestDump(t *testing.T, s *netlink.Socket, typ uint16) {
	t.Helper()
	req := nlmsg.NewMessage(linux.NetlinkMessageHeader{
		Type:  typ,
		Flags: linux.NLM_F_REQUEST | linux.NLM_F_DUMP | linux.NLM_F_ACK,
		Seq:   dumpSeq,
	})
	req.Put(primitive.AllocateUint8(linux.AF_INET))
	if err := s.ProcessMessages(context.Background(), req.Finalize()); err != nil {
		t.Fatalf("request dump %d: %v", typ, err)
	}
}

func readDump(t *testing.T, s *netlink.Socket, typ uint16, check func(*nlmsg.Message)) {
	t.Helper()
	var buf [8192]byte
	for {
		n, err := s.Read(context.Background(), usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
		if err != nil || n == 0 {
			t.Fatalf("read dump before NLMSG_DONE: got %d bytes, %v", n, err)
		}
		for data := buf[:n]; len(data) != 0; {
			msg, rest, ok := nlmsg.ParseMessage(data)
			if !ok {
				t.Fatalf("truncated message in %d-byte datagram: %x", n, data)
			}
			hdr := msg.Header()
			if hdr.Seq != dumpSeq || hdr.Flags&(linux.NLM_F_MULTI|linux.NLM_F_DUMP_INTR) != linux.NLM_F_MULTI {
				t.Fatalf("unexpected dump header: %+v", hdr)
			}
			if hdr.Type == linux.NLMSG_DONE {
				var status primitive.Int32
				if _, ok := msg.GetData(&status); !ok || status != 0 || int64(hdr.Length) != n {
					t.Fatalf("want a standalone successful NLMSG_DONE, got %x", buf[:n])
				}
				if s.Readiness(waiter.ReadableEvents) != 0 {
					t.Fatal("unexpected datagram after NLMSG_DONE")
				}
				return
			}
			if hdr.Type != typ {
				t.Fatalf("got header %+v, want type %d", hdr, typ)
			}
			check(msg)
			data = rest
		}
	}
}

func TestLinkDumpUnderQueuePressure(t *testing.T) {
	// With 52 bytes free only the terminator would fit. With 16 neither fits.
	for _, free := range []int64{52, 16} {
		t.Run(fmt.Sprintf("free=%d", free), func(t *testing.T) {
			stack := inet.NewTestStack()
			stack.InterfacesMap[1] = inet.Interface{Name: "lo", Flags: linux.IFF_LOOPBACK}
			s, sender := newDumpSocket(t, stack)
			buf := make([]byte, sender.SendMaxQueueSize()-free)
			_, notify, err := sender.Send(context.Background(), [][]byte{buf}, transport.ControlMessages{}, transport.Address{Addr: "0"})
			if err != nil {
				t.Fatalf("fill receive queue: %v", err)
			}
			if notify {
				sender.NotifyDataReady()
			}
			requestDump(t, s, linux.RTM_GETLINK)
			var discard [1]byte
			if _, err := s.Read(context.Background(), usermem.BytesIOSequence(discard[:]), vfs.ReadOptions{}); err != nil {
				t.Fatalf("drain receive queue: %v", err)
			}
			links := 0
			readDump(t, s, linux.RTM_NEWLINK, func(msg *nlmsg.Message) {
				var link linux.InterfaceInfoMessage
				if _, ok := msg.GetData(&link); !ok || link.Index != 1 || link.Flags&linux.IFF_LOOPBACK == 0 {
					t.Fatalf("want loopback, got %+v", link)
				}
				links++
			})
			if links != 1 {
				t.Errorf("got %d links before NLMSG_DONE, want 1", links)
			}
		})
	}
}

func TestRouteDumpLargerThanReceiveQueue(t *testing.T) {
	stack := inet.NewTestStack()
	// At least 44 bytes per route, more than the 208 KiB queue in total.
	for i := range 5000 {
		stack.RouteList = append(stack.RouteList, inet.Route{
			Family:          linux.AF_INET,
			DstLen:          32,
			DstAddr:         []byte{192, 0, byte(i >> 8), byte(i)},
			OutputInterface: 1,
		})
	}
	s, _ := newDumpSocket(t, stack)
	requestDump(t, s, linux.RTM_GETROUTE)
	next := 0
	readDump(t, s, linux.RTM_NEWROUTE, func(msg *nlmsg.Message) {
		var rt linux.RouteMessage
		attrs, ok := msg.GetData(&rt)
		if !ok || rt.Family != linux.AF_INET || rt.DstLen != 32 || next >= len(stack.RouteList) {
			t.Fatalf("unexpected route %d: %+v", next, rt)
		}
		for !attrs.Empty() {
			hdr, value, rest, ok := attrs.ParseFirst()
			if !ok {
				t.Fatalf("malformed route %d: %x", next, attrs)
			}
			if hdr.Type == linux.RTA_DST {
				if want := stack.RouteList[next].DstAddr; !bytes.Equal(value, want) {
					t.Fatalf("route %d: destination %v, want %v", next, value, want)
				}
				next++
				return
			}
			attrs = rest
		}
		t.Fatalf("route %d missing RTA_DST", next)
	})
	if next != len(stack.RouteList) {
		t.Errorf("got %d routes before NLMSG_DONE, want %d", next, len(stack.RouteList))
	}
}
