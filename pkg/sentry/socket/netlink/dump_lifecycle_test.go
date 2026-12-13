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
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/sentry/socket/unix/transport"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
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

func TestKernelDatagramDropsOnPressureAndIgnoresActiveDump(t *testing.T) {
	s := dumpTestSocket(t)
	ctx := context.Background()
	if err := s.StartDump(ctx, nlmsg.NewMessageSet(1, 2), &numberedDump{next: 1, end: 4}); err != nil {
		t.Fatalf("start dump: %v", err)
	}
	chunk := linux.NetlinkMessageHeader{Type: linux.NLMSG_MIN_TYPE, Flags: linux.NLM_F_MULTI, Seq: 2, PortID: 1}
	receiveDumpMessage(t, s, false, chunk, 1)
	fillDumpReceiveQueue(t, s)
	clock := faketime.NewManualClock()
	msg := nlmsg.NewMessage(linux.NetlinkMessageHeader{Type: linux.NFNL_SUBSYS_ULOG << 8})
	msg.Put(primitive.AllocateInt32(5))
	data := msg.Finalize()
	clock.AfterFunc(time.Second, func() { s.SendKernelDatagram(data) })
	clock.Advance(time.Second)
	var discard [1]byte
	if _, _, err := s.ep.RecvMsg(ctx, [][]byte{discard[:]}, transport.RecvArgs{}); err != nil {
		t.Fatalf("drain queue filler: %v", err)
	}
	if _, _, err := s.ep.RecvMsg(ctx, [][]byte{discard[:]}, transport.RecvArgs{}); err != syserr.ErrWouldBlock {
		t.Fatalf("receive after full-queue loss: %v, want EAGAIN", err)
	}
	clock.AfterFunc(time.Second, func() { s.SendKernelDatagram(data) })
	clock.Advance(time.Second)
	receiveDumpMessage(t, s, false, linux.NetlinkMessageHeader{Type: linux.NFNL_SUBSYS_ULOG << 8}, 5)
}

func TestRestoredKernelBatchWaitsForReceiveSpace(t *testing.T) {
	s := dumpTestSocket(t)
	s.netns = inet.NewRootNamespace(nil, nil, nil)
	fillDumpReceiveQueue(t, s)
	hdr := linux.NetlinkMessageHeader{Type: linux.NFNL_SUBSYS_ULOG << 8}
	m := nlmsg.NewMessage(hdr)
	m.Put(primitive.AllocateInt32(17))
	data := m.Finalize()
	s.dump.mu.Lock()
	s.restoreDatagrams = [][]byte{data[:len(data):len(data)]}
	s.dump.mu.Unlock()
	restored := restoreDumpTestSocket(t, s)
	restored = restoreDumpTestSocket(t, restored)
	if got := restored.netns.RestoredNetlinkBytes.Load(); got != int64(len(data)) {
		t.Fatalf("backlog after two restores = %d bytes, want %d", got, len(data))
	}
	ctx := context.Background()
	var discard [1]byte
	if _, _, err := restored.ep.RecvMsg(ctx, [][]byte{discard[:]}, transport.RecvArgs{}); err != nil {
		t.Fatalf("drain queue filler: %v", err)
	}
	restored.dumpAfterRecv(ctx, 1, false)
	if got := restored.netns.RestoredNetlinkBytes.Load(); got != 0 {
		t.Fatalf("backlog after enqueue = %d bytes, want 0", got)
	}
	receiveDumpMessage(t, restored, false, hdr, 17)
	if _, _, err := restored.ep.RecvMsg(ctx, [][]byte{discard[:]}, transport.RecvArgs{}); err != syserr.ErrWouldBlock {
		t.Fatalf("receive after draining restored batch: %v, want EAGAIN", err)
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
