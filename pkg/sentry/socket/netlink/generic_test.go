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
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/genetlink"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

const nlmFCapped = 0x100

func getFamilyRequest(name string, flags uint16) []byte {
	const (
		ctrlCmdGetFamily   = 3
		ctrlAttrFamilyName = 2
	)
	m := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: genetlink.ControllerID, Flags: flags, Seq: 42})
	m.Put(primitive.AsByteSlice([]byte{ctrlCmdGetFamily, 2, 0, 0}))
	m.PutAttrString(ctrlAttrFamilyName, name)
	return m.Finalize()
}

func readSingleReply(t *testing.T, s *netlink.Socket) *nlmsg.Message {
	t.Helper()
	var buf [512]byte
	n, err := s.Read(context.Background(), usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	msg, rest, ok := nlmsg.ParseMessage(buf[:n])
	if !ok || len(rest) != 0 || s.Readiness(waiter.EventIn) != 0 {
		t.Fatalf("expected a single reply, got datagram %x and readiness %v", buf[:n], s.Readiness(waiter.EventIn))
	}
	return msg
}

func TestGetFamilyWithoutRequestFlag(t *testing.T) {
	ctx := context.Background()
	p := &genetlink.Protocol{}
	s := netlink.NewTestSocket(t, p)
	if err := p.Receive(ctx, s, getFamilyRequest("nlctrl", 0)); err != nil {
		t.Fatalf("GETFAMILY: %v", err)
	}
	if s.Readiness(waiter.EventIn) != 0 {
		t.Fatal("GETFAMILY without NLM_F_REQUEST produced a reply")
	}
	req := getFamilyRequest("nlctrl", linux.NLM_F_ACK)
	if err := p.Receive(ctx, s, req); err != nil {
		t.Fatalf("GETFAMILY with NLM_F_ACK: %v", err)
	}
	checkSuccessAck(t, s, req)
}

func TestGetFamilyReplyBeforeAck(t *testing.T) {
	ctx := context.Background()
	p := &genetlink.Protocol{}
	s := netlink.NewTestSocket(t, p)
	req := getFamilyRequest("nlctrl", linux.NLM_F_REQUEST|linux.NLM_F_ACK)
	if err := p.Receive(ctx, s, req); err != nil {
		t.Fatalf("GETFAMILY with NLM_F_ACK: %v", err)
	}
	var buf [512]byte
	n, err := s.Read(ctx, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
	if err != nil {
		t.Fatalf("read family reply: %v", err)
	}
	msg, rest, ok := nlmsg.ParseMessage(buf[:n])
	hdr, _ := nlmsg.PeekHeader(req)
	if !ok || len(rest) != 0 || msg.Header().Type != genetlink.ControllerID || msg.Header().Seq != hdr.Seq {
		t.Fatalf("first datagram = %x, want only the family reply", buf[:n])
	}
	checkSuccessAck(t, s, req)
}

func checkSuccessAck(t *testing.T, s *netlink.Socket, req []byte) {
	t.Helper()
	msg := readSingleReply(t, s)
	if got := msg.Header().Flags; got != nlmFCapped {
		t.Errorf("success ACK flags = %#x, want NLM_F_CAPPED", got)
	}
	var ack linux.NetlinkErrorMessage
	payload, ok := msg.GetData(&ack)
	hdr, _ := nlmsg.PeekHeader(req)
	if !ok || msg.Header().Type != linux.NLMSG_ERROR || msg.Header().Seq != hdr.Seq || ack.Error != 0 || ack.Header != hdr || len(payload) != 0 {
		t.Errorf("got %x, want a success ACK for %+v", msg.Buffer(), hdr)
	}
}

func TestGetFamilyErrorPayload(t *testing.T) {
	want := getFamilyRequest("nosuch", linux.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(want, uint32(len(want)-1))
	req := bytes.Clone(want)
	req[len(req)-1] = 0xa5
	for _, tc := range []struct {
		name      string
		opt       []byte
		wantFlags uint16
		wantEcho  []byte
	}{
		{"default", nil, 0, want},
		{"capped", binary.NativeEndian.AppendUint32(nil, 7), nlmFCapped, want[:linux.NetlinkMessageHeaderSize]},
		{"uncapped", binary.NativeEndian.AppendUint32(nil, 0), 0, want},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &genetlink.Protocol{}
			s := netlink.NewTestSocket(t, p)
			if tc.opt != nil {
				if err := s.SetSockOpt(nil, linux.SOL_NETLINK, linux.NETLINK_CAP_ACK, tc.opt); err != nil {
					t.Fatalf("set NETLINK_CAP_ACK: %v", err)
				}
			}
			if err := p.Receive(context.Background(), s, req); err != nil {
				t.Fatalf("GETFAMILY: %v", err)
			}
			msg := readSingleReply(t, s)
			hdr := msg.Header()
			if hdr.Type != linux.NLMSG_ERROR || hdr.Flags != tc.wantFlags || hdr.Seq != 42 {
				t.Fatalf("got %+v, want NLMSG_ERROR with flags %#x and sequence 42", hdr, tc.wantFlags)
			}
			payload := msg.Buffer()[linux.NetlinkMessageHeaderSize:]
			if len(payload) < 4 || int32(binary.NativeEndian.Uint32(payload)) != -int32(syserr.ErrNoFileOrDir.ToLinux()) {
				t.Fatalf("error payload = %x, want -ENOENT", payload)
			}
			if !bytes.Equal(payload[4:], tc.wantEcho) {
				t.Errorf("echoed request = %x, want %x", payload[4:], tc.wantEcho)
			}
			opt, err := s.GetSockOpt(nil, linux.SOL_NETLINK, linux.NETLINK_CAP_ACK, 0, 4)
			if err != nil {
				t.Fatalf("get NETLINK_CAP_ACK: %v", err)
			}
			var value [4]byte
			opt.MarshalBytes(value[:])
			var wantCap uint32
			if tc.wantFlags == nlmFCapped {
				wantCap = 1
			}
			if got := binary.NativeEndian.Uint32(value[:]); got != wantCap {
				t.Errorf("NETLINK_CAP_ACK = %d, want %d", got, wantCap)
			}
		})
	}
}

func TestOversizedErrorEcho(t *testing.T) {
	ctx := context.Background()
	s := netlink.NewTestSocket(t, &genetlink.Protocol{})
	addr := linux.SockAddrNetlink{Family: linux.AF_NETLINK, PortID: 123}
	var sa [linux.SockAddrNetlinkSize]byte
	addr.MarshalBytes(sa[:])
	if err := s.Bind(nil, sa[:]); err != nil {
		t.Fatalf("bind: %v", err)
	}
	if err := s.SetSockOpt(nil, linux.SOL_SOCKET, linux.SO_SNDBUF, binary.NativeEndian.AppendUint32(nil, 256<<10)); err != nil {
		t.Fatalf("set SO_SNDBUF: %v", err)
	}
	req := bytes.Repeat([]byte{0xa5}, 208<<10)
	hdr := linux.NetlinkMessageHeader{Length: uint32(len(req)), Type: 0xffff, Flags: linux.NLM_F_REQUEST, Seq: 42}
	hdr.MarshalBytes(req)
	for range 2 {
		if n, err := s.Write(ctx, usermem.BytesIOSequence(req), vfs.WriteOptions{}); err != nil || n != int64(len(req)) {
			t.Fatalf("write = (%d, %v), want (%d, nil)", n, err, len(req))
		}
	}
	buf := make([]byte, linux.NetlinkMessageHeaderSize+4+len(req))
	n, err := s.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
	if err != nil || n != int64(len(buf)) {
		t.Fatalf("read = (%d, %v), want (%d, nil)", n, err, len(buf))
	}
	msg, rest, ok := nlmsg.ParseMessage(buf)
	if !ok || len(rest) != 0 || msg.Header().Type != linux.NLMSG_ERROR || msg.Header().Flags != 0 {
		t.Fatal("expected one uncapped NLMSG_ERROR")
	}
	payload := msg.Buffer()[linux.NetlinkMessageHeaderSize:]
	if int32(binary.NativeEndian.Uint32(payload)) != -int32(syserr.ErrNoFileOrDir.ToLinux()) || !bytes.Equal(payload[4:], req) {
		t.Error("expected -ENOENT and the entire original request")
	}
	if s.Readiness(waiter.EventIn) != 0 {
		t.Error("queued a second oversized echo on a full socket")
	}
}

func TestControllerNotifyMembership(t *testing.T) {
	s := netlink.NewTestSocket(t, &genetlink.Protocol{})
	const mask = 1 << (genetlink.ControllerID - 1)
	group := binary.NativeEndian.AppendUint32(nil, genetlink.ControllerID)
	check := func(want uint64) {
		t.Helper()
		opt, err := s.GetSockOpt(nil, linux.SOL_NETLINK, linux.NETLINK_LIST_MEMBERSHIPS, 0, 8)
		if err != nil || opt.SizeBytes() != 8 {
			t.Fatalf("list memberships = (%v, %v), want a 64-bit bitmap", opt, err)
		}
		var buf [8]byte
		opt.MarshalBytes(buf[:])
		if got := binary.NativeEndian.Uint64(buf[:]); got != want {
			t.Errorf("memberships = %#x, want %#x", got, want)
		}
		addr, _, err := s.GetSockName(nil)
		if err != nil || addr.(*linux.SockAddrNetlink).Groups != uint32(want) {
			t.Errorf("getsockname = (%+v, %v), want groups %#x", addr, err, want)
		}
	}
	opt, err := s.GetSockOpt(nil, linux.SOL_NETLINK, linux.NETLINK_LIST_MEMBERSHIPS, 0, 8)
	if err != nil || opt.SizeBytes() != 0 {
		t.Errorf("initial memberships = (%v, %v), want empty", opt, err)
	}
	for range 2 {
		if err := s.SetSockOpt(nil, linux.SOL_NETLINK, linux.NETLINK_ADD_MEMBERSHIP, group); err != nil {
			t.Fatalf("join notify: %v", err)
		}
		check(mask)
	}
	for _, id := range []uint32{0, 65} {
		opt := binary.NativeEndian.AppendUint32(nil, id)
		if err := s.SetSockOpt(nil, linux.SOL_NETLINK, linux.NETLINK_ADD_MEMBERSHIP, opt); err != syserr.ErrInvalidArgument {
			t.Fatalf("join group %d = %v, want EINVAL", id, err)
		}
		check(mask)
	}
	for range 2 {
		if err := s.SetSockOpt(nil, linux.SOL_NETLINK, linux.NETLINK_DROP_MEMBERSHIP, group); err != nil {
			t.Fatalf("drop notify: %v", err)
		}
		check(0)
	}

	const high = 1<<32 | 1<<63
	for _, id := range []uint32{2, 32, 33, 64} {
		opt := binary.NativeEndian.AppendUint32(nil, id)
		if err := s.SetSockOpt(nil, linux.SOL_NETLINK, linux.NETLINK_ADD_MEMBERSHIP, opt); err != nil {
			t.Fatalf("join group %d: %v", id, err)
		}
	}
	check(high | 1<<31 | 1<<1)
	addr := linux.SockAddrNetlink{Family: linux.AF_NETLINK, PortID: 123, Groups: mask | 1<<31}
	var sa [linux.SockAddrNetlinkSize]byte
	addr.MarshalBytes(sa[:])
	if err := s.Bind(nil, sa[:]); err != nil {
		t.Fatalf("bind notify: %v", err)
	}
	check(high | mask | 1<<31)
	addr.Groups = 0
	addr.PortID++
	addr.MarshalBytes(sa[:])
	if err := s.Bind(nil, sa[:]); err != syserr.ErrInvalidArgument {
		t.Fatalf("rebind with a different port = %v, want EINVAL", err)
	}
	check(high | mask | 1<<31)
	addr.PortID--
	addr.MarshalBytes(sa[:])
	if err := s.Bind(nil, sa[:]); err != nil {
		t.Fatalf("unbind notify: %v", err)
	}
	check(high)
	for _, id := range []uint32{33, 64} {
		opt := binary.NativeEndian.AppendUint32(nil, id)
		if err := s.SetSockOpt(nil, linux.SOL_NETLINK, linux.NETLINK_DROP_MEMBERSHIP, opt); err != nil {
			t.Fatalf("drop group %d: %v", id, err)
		}
	}
	check(0)
}
