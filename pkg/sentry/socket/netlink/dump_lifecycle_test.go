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

package netlink

import (
	"bytes"
	"encoding/binary"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/sentry/socket/unix/transport"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/usermem"
)

func restoreDumpTestSocket(t *testing.T, s *Socket) *Socket {
	t.Helper()
	ctx := context.Background()
	var checkpoint bytes.Buffer
	if _, err := state.Save(ctx, &checkpoint, &s); err != nil {
		t.Fatalf("save socket: %v", err)
	}
	var restored *Socket
	if _, err := state.Load(ctx, &checkpoint, &restored); err != nil {
		t.Fatalf("restore socket: %v", err)
	}
	t.Cleanup(func() {
		restored.cancelDump()
		restored.connection.Release(ctx)
		restored.ep.Close(ctx)
	})
	return restored
}

func fillDumpReceiveQueue(t *testing.T, s *Socket) {
	t.Helper()
	ctx := context.Background()
	buf := make([]byte, s.connection.SendMaxQueueSize())
	_, notify, err := s.connection.Send(ctx, [][]byte{buf}, transport.ControlMessages{}, transport.Address{Addr: "0"})
	if err != nil {
		t.Fatalf("fill receive queue: %v", err)
	}
	if notify {
		s.connection.NotifyDataReady()
	}
}

func TestDumpRestorePreservesCompletedSequence(t *testing.T) {
	s := dumpTestSocket(t)
	ctx := context.Background()
	const portID, seq = 72, 44
	if err := s.StartDump(ctx, nlmsg.NewMessageSet(portID, seq), &numberedDump{next: 1, end: 2}); err != nil {
		t.Fatalf("start dump: %v", err)
	}
	restored := restoreDumpTestSocket(t, s)
	want := linux.NetlinkMessageHeader{Type: linux.NLMSG_MIN_TYPE, Flags: linux.NLM_F_MULTI, Seq: seq, PortID: portID}
	receiveDumpMessage(t, restored, false, want, 1)
	want.Type = linux.NLMSG_DONE
	receiveDumpMessage(t, restored, false, want, 0)
}

func TestDumpRestorePreservesBlockedTerminalError(t *testing.T) {
	s := dumpTestSocket(t)
	ctx := context.Background()
	const portID, seq = 72, 44
	if err := s.StartDump(ctx, nlmsg.NewMessageSet(portID, seq), &numberedDump{next: 1, end: 3, failAt: 2}); err != nil {
		t.Fatalf("start dump: %v", err)
	}
	want := linux.NetlinkMessageHeader{Type: linux.NLMSG_MIN_TYPE, Flags: linux.NLM_F_MULTI, Seq: seq, PortID: portID}
	receiveDumpMessage(t, s, false, want, 1)
	fillDumpReceiveQueue(t, s)
	s.dumpAfterRecv(ctx, 512, false)

	restored := restoreDumpTestSocket(t, s)
	var discard [1]byte
	if _, err := restored.Read(ctx, usermem.BytesIOSequence(discard[:]), vfs.ReadOptions{}); err != nil {
		t.Fatalf("drain restored receive queue: %v", err)
	}
	want.Type = linux.NLMSG_DONE
	receiveDumpMessage(t, restored, false, want, -int32(syserr.ErrInvalidArgument.ToLinux()))
}

func TestDumpRestoreMarksUnqueuedFinalDataInterrupted(t *testing.T) {
	s := dumpTestSocket(t)
	ctx := context.Background()
	const portID, seq = 72, 44
	fillDumpReceiveQueue(t, s)
	if err := s.StartDump(ctx, nlmsg.NewMessageSet(portID, seq), &numberedDump{next: 1, end: 2}); err != nil {
		t.Fatalf("start dump: %v", err)
	}
	restored := restoreDumpTestSocket(t, s)
	var discard [1]byte
	if _, err := restored.Read(ctx, usermem.BytesIOSequence(discard[:]), vfs.ReadOptions{}); err != nil {
		t.Fatalf("drain restored receive queue: %v", err)
	}
	want := linux.NetlinkMessageHeader{Type: linux.NLMSG_DONE, Flags: linux.NLM_F_MULTI | linux.NLM_F_DUMP_INTR, Seq: seq, PortID: portID}
	receiveDumpMessage(t, restored, false, want, 0)
}

type eagerReplyProtocol struct{ replyErr *syserr.Error }

func (eagerReplyProtocol) Protocol() int { return linux.NETLINK_NETFILTER }

func (eagerReplyProtocol) CanSend() bool { return true }

func (eagerReplyProtocol) Receive(ctx context.Context, s *Socket, buf []byte) *syserr.Error {
	return s.ProcessMessages(ctx, buf)
}

func (p eagerReplyProtocol) ProcessMessage(_ context.Context, _ *Socket, req *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	hdr := req.Header()
	ms.Multi = hdr.Flags&linux.NLM_F_DUMP == linux.NLM_F_DUMP
	m := ms.AddMessage(linux.NetlinkMessageHeader{Type: hdr.Type})
	m.Put(primitive.AllocateInt32(55))
	return p.replyErr
}

func TestEagerDumpRetriesBlockedTerminator(t *testing.T) {
	s := dumpTestSocket(t)
	ctx := context.Background()
	ms := nlmsg.NewMessageSet(72, 44)
	ms.Multi = true
	m := ms.AddMessage(linux.NetlinkMessageHeader{Type: linux.NLMSG_MIN_TYPE})
	m.Put(primitive.AsByteSlice(make([]byte, s.connection.SendMaxQueueSize())))
	if err := s.SendResponse(ctx, ms); err != nil {
		t.Fatalf("send oversized dump: %v", err)
	}
	if err := s.SendResponse(ctx, ms); err != syserr.ErrBusy {
		t.Fatalf("send while terminator blocked = %v, want EBUSY", err)
	}
	var buf [linux.NetlinkMessageHeaderSize]byte
	n, err := s.Read(ctx, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
	if err != nil {
		t.Fatalf("read oversized datagram: %v", err)
	}
	hdr, ok := nlmsg.PeekHeader(buf[:n])
	if !ok || hdr.Type != linux.NLMSG_MIN_TYPE || hdr.Seq != ms.Seq || hdr.Flags != linux.NLM_F_MULTI || int(hdr.Length) != len(m.Buffer()) {
		t.Fatalf("oversized dump header = %+v, want multipart data for sequence %d", hdr, ms.Seq)
	}
	want := linux.NetlinkMessageHeader{Type: linux.NLMSG_DONE, Flags: linux.NLM_F_MULTI, Seq: ms.Seq, PortID: uint32(ms.PortID)}
	receiveDumpMessage(t, s, false, want, 0)
}

func TestEagerDumpRetriesBlockedDataBeforeTerminator(t *testing.T) {
	s := dumpTestSocket(t)
	ctx := context.Background()
	fillDumpReceiveQueue(t, s)
	ms := nlmsg.NewMessageSet(72, 44)
	ms.Multi = true
	ms.AddMessage(linux.NetlinkMessageHeader{Type: linux.NLMSG_MIN_TYPE}).Put(primitive.AllocateInt32(55))
	if err := s.SendResponse(ctx, ms); err != nil {
		t.Fatalf("send dump to full queue: %v", err)
	}
	var discard [1]byte
	if _, err := s.Read(ctx, usermem.BytesIOSequence(discard[:]), vfs.ReadOptions{}); err != nil {
		t.Fatalf("drain receive queue: %v", err)
	}
	want := linux.NetlinkMessageHeader{Type: linux.NLMSG_MIN_TYPE, Flags: linux.NLM_F_MULTI, Seq: ms.Seq, PortID: uint32(ms.PortID)}
	receiveDumpMessage(t, s, false, want, 55)
	want.Type = linux.NLMSG_DONE
	receiveDumpMessage(t, s, false, want, 0)
}

func TestActiveDumpRejectsEagerMultipartButNotSingleReply(t *testing.T) {
	s := dumpTestSocket(t)
	ctx := context.Background()
	s.protocol = eagerReplyProtocol{}
	const (
		dumpSeq   = 44
		eagerSeq  = 45
		singleSeq = 46
	)
	if err := s.StartDump(ctx, nlmsg.NewMessageSet(0, dumpSeq), &numberedDump{next: 1, end: 3}); err != nil {
		t.Fatalf("start dump: %v", err)
	}
	for _, hdr := range []linux.NetlinkMessageHeader{
		{Type: linux.NLMSG_MIN_TYPE, Seq: eagerSeq, Flags: linux.NLM_F_REQUEST | linux.NLM_F_DUMP | linux.NLM_F_ACK},
		{Type: linux.NLMSG_MIN_TYPE, Seq: singleSeq, Flags: linux.NLM_F_REQUEST},
	} {
		if err := s.protocol.Receive(ctx, s, nlmsg.NewMessage(hdr).Finalize()); err != nil {
			t.Fatalf("process request %d: %v", hdr.Seq, err)
		}
	}

	want := []struct {
		seq   uint32
		typ   uint16
		flags uint16
		value int32
	}{
		{dumpSeq, linux.NLMSG_MIN_TYPE, linux.NLM_F_MULTI, 1},
		{eagerSeq, linux.NLMSG_ERROR, 0, -int32(syserr.ErrBusy.ToLinux())},
		{singleSeq, linux.NLMSG_MIN_TYPE, 0, 55},
		{dumpSeq, linux.NLMSG_MIN_TYPE, linux.NLM_F_MULTI, 2},
		{dumpSeq, linux.NLMSG_DONE, linux.NLM_F_MULTI, 0},
	}
	for _, expected := range want {
		var buf [512]byte
		n, err := s.Read(ctx, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
		if err != nil {
			t.Fatalf("read response for sequence %d: %v", expected.seq, err)
		}
		msg, rest, ok := nlmsg.ParseMessage(buf[:n])
		if !ok || len(rest) != 0 || len(msg.Buffer()) < linux.NetlinkMessageHeaderSize+4 {
			t.Fatalf("sequence %d: malformed response %x", expected.seq, buf[:n])
		}
		hdr := msg.Header()
		got := int32(binary.NativeEndian.Uint32(msg.Buffer()[linux.NetlinkMessageHeaderSize:]))
		if hdr.Seq != expected.seq || hdr.Type != expected.typ || hdr.Flags != expected.flags || got != expected.value {
			t.Fatalf("got header %+v, payload %d; want %+v", hdr, got, expected)
		}
	}
	if n := s.connection.SendQueuedSize(); n != 0 {
		t.Errorf("receive queue has %d bytes after terminal message", n)
	}
	followup := linux.NetlinkMessageHeader{Type: linux.NLMSG_MIN_TYPE, Seq: eagerSeq + 2, Flags: linux.NLM_F_REQUEST | linux.NLM_F_DUMP}
	if err := s.protocol.Receive(ctx, s, nlmsg.NewMessage(followup).Finalize()); err != nil {
		t.Fatalf("process followup request %d: %v", followup.Seq, err)
	}
	wantFollowup := linux.NetlinkMessageHeader{Type: linux.NLMSG_MIN_TYPE, Flags: linux.NLM_F_MULTI, Seq: followup.Seq, PortID: 0}
	receiveDumpMessage(t, s, false, wantFollowup, 55)
	wantFollowup.Type = linux.NLMSG_DONE
	receiveDumpMessage(t, s, false, wantFollowup, 0)
}

func TestIdleEagerDumpPreservesPartialReplyAndProducerError(t *testing.T) {
	s := dumpTestSocket(t)
	ctx := context.Background()
	s.protocol = eagerReplyProtocol{replyErr: syserr.ErrInvalidArgument}
	const seq = 48
	hdr := linux.NetlinkMessageHeader{Type: linux.NLMSG_MIN_TYPE, Seq: seq, Flags: linux.NLM_F_REQUEST | linux.NLM_F_DUMP}
	if err := s.protocol.Receive(ctx, s, nlmsg.NewMessage(hdr).Finalize()); err != nil {
		t.Fatalf("process request %d: %v", hdr.Seq, err)
	}
	var buf [512]byte
	n, err := s.Read(ctx, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
	if err != nil {
		t.Fatalf("read first datagram: %v", err)
	}
	msg, rest, ok := nlmsg.ParseMessage(buf[:n])
	if !ok {
		t.Fatalf("parse first message from datagram %x", buf[:n])
	}
	if len(msg.Buffer()) < linux.NetlinkMessageHeaderSize+4 {
		t.Fatalf("first message too short: got %d bytes, want at least %d", len(msg.Buffer()), linux.NetlinkMessageHeaderSize+4)
	}
	gotHdr := msg.Header()
	got := int32(binary.NativeEndian.Uint32(msg.Buffer()[linux.NetlinkMessageHeaderSize:]))
	if gotHdr.Type != linux.NLMSG_MIN_TYPE || gotHdr.Seq != seq || got != 55 {
		t.Fatalf("got header %+v, payload %d; want type %d, seq %d, payload 55", gotHdr, got, linux.NLMSG_MIN_TYPE, seq)
	}
	msg, rest, ok = nlmsg.ParseMessage(rest)
	if !ok {
		t.Fatalf("parse second message: got no message")
	}
	if len(rest) != 0 {
		t.Fatalf("got trailing bytes after second message: %x", rest)
	}
	if len(msg.Buffer()) < linux.NetlinkMessageHeaderSize+4 {
		t.Fatalf("second message too short: got %d bytes, want at least %d", len(msg.Buffer()), linux.NetlinkMessageHeaderSize+4)
	}
	gotHdr = msg.Header()
	got = int32(binary.NativeEndian.Uint32(msg.Buffer()[linux.NetlinkMessageHeaderSize:]))
	wantPayload := -int32(syserr.ErrInvalidArgument.ToLinux())
	if gotHdr.Type != linux.NLMSG_ERROR || gotHdr.Seq != seq || got != wantPayload {
		t.Fatalf("got header %+v, payload %d; want type %d, seq %d, payload %d", gotHdr, got, linux.NLMSG_ERROR, seq, wantPayload)
	}
	want := linux.NetlinkMessageHeader{Type: linux.NLMSG_DONE, Flags: linux.NLM_F_MULTI, Seq: seq, PortID: 0}
	receiveDumpMessage(t, s, false, want, 0)
}
