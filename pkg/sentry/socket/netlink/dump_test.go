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
	"encoding/binary"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/sentry/socket/unix/transport"
	"gvisor.dev/gvisor/pkg/syserr"
)

type numberedDump struct {
	next, end int
	closed    int
	limits    []int
	failAt    int
}

func (d *numberedDump) DumpChunk(_ context.Context, chunk *nlmsg.MessageSet, limit int) (bool, *syserr.Error) {
	d.limits = append(d.limits, limit)
	if d.next == d.failAt {
		return false, syserr.ErrInvalidArgument
	}
	m := chunk.AddMessage(linux.NetlinkMessageHeader{Type: linux.NLMSG_MIN_TYPE})
	m.Put(primitive.AllocateInt32(int32(d.next)))
	d.next++
	return d.next < d.end, nil
}

func (d *numberedDump) DumpDone() { d.closed++ }

func dumpTestSocket(t *testing.T) *Socket {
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
	s := &Socket{ep: ep, connection: sender}
	t.Cleanup(s.cancelDump)
	return s
}

func receiveDumpMessage(t *testing.T, s *Socket, peek bool, header linux.NetlinkMessageHeader, want int32) {
	t.Helper()
	ctx := context.Background()
	buf := make([]byte, 512)
	out, notify, err := s.ep.RecvMsg(ctx, [][]byte{buf}, transport.RecvArgs{Peek: peek})
	if err != nil {
		t.Fatalf("receive sequence %d: %v", header.Seq, err)
	}
	if notify != nil {
		notify()
	}
	msg, rest, ok := nlmsg.ParseMessage(buf[:out.RecvLen])
	if !ok || len(rest) != 0 || len(msg.Buffer()) != linux.NetlinkMessageHeaderSize+4 {
		t.Fatalf("receive sequence %d: malformed datagram: %x", header.Seq, buf[:out.RecvLen])
	}
	got := msg.Header()
	if got.Type != header.Type || got.Flags != header.Flags || got.Seq != header.Seq || got.PortID != header.PortID {
		t.Errorf("receive header = %+v, want %+v", got, header)
	}
	if got := int32(binary.NativeEndian.Uint32(msg.Buffer()[linux.NetlinkMessageHeaderSize:])); got != want {
		t.Errorf("receive payload = %d, want %d", got, want)
	}
}

func TestDumpContinuesOnlyAfterConsuming(t *testing.T) {
	s := dumpTestSocket(t)
	ctx := context.Background()
	ms := nlmsg.NewMessageSet(11, 21)
	d := &numberedDump{next: 1, end: 3}
	if err := s.StartDump(ctx, ms, d); err != nil {
		t.Fatalf("start dump: %v", err)
	}
	data := linux.NetlinkMessageHeader{Type: linux.NLMSG_MIN_TYPE, Flags: linux.NLM_F_MULTI, Seq: 21, PortID: 11}
	receiveDumpMessage(t, s, true, data, 1)
	s.dumpAfterRecv(ctx, int64(maxDumpChunkBytes)*2, true)
	if len(d.limits) != 1 {
		t.Fatalf("peek produced another chunk: limits = %v", d.limits)
	}
	if err := s.StartDump(ctx, nlmsg.NewMessageSet(11, 22), &numberedDump{next: 1, end: 2}); err != syserr.ErrBusy {
		t.Fatalf("start second dump = %v, want EBUSY", err)
	}
	receiveDumpMessage(t, s, false, data, 1)
	s.dumpAfterRecv(ctx, 512, false)
	if len(d.limits) != 2 || d.limits[0] != minDumpChunkBytes || d.limits[1] != maxDumpChunkBytes {
		t.Fatalf("dump limits = %v, want [%d %d]", d.limits, minDumpChunkBytes, maxDumpChunkBytes)
	}
	receiveDumpMessage(t, s, false, data, 2)
	s.dumpAfterRecv(ctx, 512, false)
	data.Type = linux.NLMSG_DONE
	receiveDumpMessage(t, s, false, data, 0)
	if d.closed != 1 {
		t.Errorf("dump cursor closed %d times, want 1", d.closed)
	}
}

func TestDumpRestoreTerminatesInterruptedSequence(t *testing.T) {
	s := dumpTestSocket(t)
	ctx := context.Background()
	d := &numberedDump{next: 1, end: 4}
	if err := s.StartDump(ctx, nlmsg.NewMessageSet(72, 44), d); err != nil {
		t.Fatalf("start dump: %v", err)
	}
	restored := restoreDumpTestSocket(t, s)
	want := linux.NetlinkMessageHeader{Type: linux.NLMSG_MIN_TYPE, Flags: linux.NLM_F_MULTI, Seq: 44, PortID: 72}
	receiveDumpMessage(t, restored, false, want, 1)
	want.Type = linux.NLMSG_DONE
	want.Flags |= linux.NLM_F_DUMP_INTR
	receiveDumpMessage(t, restored, false, want, 0)
	if d.closed != 0 {
		t.Fatalf("saving closed the live cursor %d times", d.closed)
	}
	s.cancelDump()
	s.cancelDump()
	if d.closed != 1 || d.next != 2 {
		t.Errorf("cancelation: close count %d, cursor %d; want 1, 2", d.closed, d.next)
	}
}

func TestDumpContinuationReportsErrorInTerminator(t *testing.T) {
	s := dumpTestSocket(t)
	ctx := context.Background()
	d := &numberedDump{next: 1, end: 4, failAt: 2}
	if err := s.StartDump(ctx, nlmsg.NewMessageSet(11, 21), d); err != nil {
		t.Fatalf("start dump: %v", err)
	}
	want := linux.NetlinkMessageHeader{Type: linux.NLMSG_MIN_TYPE, Flags: linux.NLM_F_MULTI, Seq: 21, PortID: 11}
	receiveDumpMessage(t, s, false, want, 1)
	s.dumpAfterRecv(ctx, 512, false)
	want.Type = linux.NLMSG_DONE
	receiveDumpMessage(t, s, false, want, -int32(syserr.ErrInvalidArgument.ToLinux()))
	if d.closed != 1 {
		t.Errorf("failed dump cursor closed %d times, want 1", d.closed)
	}
}

// nlmFDumpFiltered is NLM_F_DUMP_FILTERED.
const nlmFDumpFiltered = 0x20

type filteredDump struct {
	numberedDump
}

func (*filteredDump) AnswerFlags() uint16 { return nlmFDumpFiltered }

func TestDumpTerminatorCarriesAnswerFlags(t *testing.T) {
	ctx := context.Background()
	t.Run("complete", func(t *testing.T) {
		s := dumpTestSocket(t)
		if err := s.StartDump(ctx, nlmsg.NewMessageSet(11, 21), &filteredDump{numberedDump{next: 1, end: 3}}); err != nil {
			t.Fatalf("start dump: %v", err)
		}
		want := linux.NetlinkMessageHeader{Type: linux.NLMSG_MIN_TYPE, Flags: linux.NLM_F_MULTI, Seq: 21, PortID: 11}
		receiveDumpMessage(t, s, false, want, 1)
		s.dumpAfterRecv(ctx, 512, false)
		receiveDumpMessage(t, s, false, want, 2)
		s.dumpAfterRecv(ctx, 512, false)
		want.Type, want.Flags = linux.NLMSG_DONE, linux.NLM_F_MULTI|nlmFDumpFiltered
		receiveDumpMessage(t, s, false, want, 0)
	})
	t.Run("interrupted by checkpoint", func(t *testing.T) {
		s := dumpTestSocket(t)
		if err := s.StartDump(ctx, nlmsg.NewMessageSet(72, 44), &filteredDump{numberedDump{next: 1, end: 4}}); err != nil {
			t.Fatalf("start dump: %v", err)
		}
		restored := restoreDumpTestSocket(t, s)
		want := linux.NetlinkMessageHeader{Type: linux.NLMSG_MIN_TYPE, Flags: linux.NLM_F_MULTI, Seq: 44, PortID: 72}
		receiveDumpMessage(t, restored, false, want, 1)
		want.Type, want.Flags = linux.NLMSG_DONE, linux.NLM_F_MULTI|linux.NLM_F_DUMP_INTR|nlmFDumpFiltered
		receiveDumpMessage(t, restored, false, want, 0)
	})
}
