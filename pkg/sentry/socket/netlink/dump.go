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
	stdcontext "context"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/sentry/socket/unix/transport"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/syserr"
)

const (
	minDumpChunkBytes = 4096 - 320
	maxDumpChunkBytes = 32768 - 320
)

// Dumper produces one multipart reply. The socket serializes its calls.
type Dumper interface {
	// DumpChunk appends complete messages whose combined aligned size is at
	// most limit. One message may exceed the limit if it cannot be split.
	// Reporting more requires appending at least one message. The socket
	// takes ownership of chunk.Messages on success.
	DumpChunk(ctx context.Context, chunk *nlmsg.MessageSet, limit int) (more bool, err *syserr.Error)

	// DumpDone releases resources on completion or cancellation.
	DumpDone()
}

// MessageSize returns the size of a message including its alignment padding.
func MessageSize(m *nlmsg.Message) int {
	return (len(m.Buffer()) + linux.NLMSG_ALIGNTO - 1) &^ (linux.NLMSG_ALIGNTO - 1)
}

// messageSetDump drains a protocol's snapshot without splitting a record or
// keeping already delivered messages alive.
type messageSetDump struct {
	messages []*nlmsg.Message
}

func (d *messageSetDump) DumpChunk(_ context.Context, chunk *nlmsg.MessageSet, limit int) (bool, *syserr.Error) {
	n := 0
	for _, m := range d.messages {
		size := MessageSize(m)
		if n != 0 && size > limit {
			break
		}
		limit -= size
		n++
	}
	chunk.Messages = d.messages[:n:n]
	d.messages = d.messages[n:]
	return len(d.messages) != 0, nil
}

func (d *messageSetDump) DumpDone() {
	d.messages = nil
}

type dumpState struct {
	mu sync.Mutex
	// +checklocks:mu
	dumper Dumper
	// +checklocks:mu
	pending [][]byte
	// +checklocks:mu
	terminalFlags uint16
	// +checklocks:mu
	result int32
	// +checklocks:mu
	seq uint32
	// +checklocks:mu
	portID int32
	// +checklocks:mu
	maxRecvLen int
}

// dumpResume preserves the terminator needed after restoring the receive queue.
//
// +stateify savable
type dumpResume struct {
	flags  uint16
	result int32
	seq    uint32
	portID int32
}

// +checklocks:d.mu
func (d *dumpState) busy() bool {
	return d.dumper != nil || len(d.pending) != 0 || d.terminalFlags != 0
}

// StartDump starts a multipart reply to the request identified by ms. On
// success the socket owns dumper and sends the reply instead of an ACK; on
// failure ownership stays with the caller.
func (s *Socket) StartDump(ctx context.Context, ms *nlmsg.MessageSet, dumper Dumper) *syserr.Error {
	d := &s.dump
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.busy() {
		return syserr.ErrBusy
	}
	d.seq, d.portID = ms.Seq, ms.PortID
	chunk := nlmsg.NewMessageSet(ms.PortID, ms.Seq)
	chunk.Multi = true
	more, err := dumper.DumpChunk(ctx, chunk, min(max(d.maxRecvLen, minDumpChunkBytes), maxDumpChunkBytes))
	if err != nil {
		return err
	}
	if more && len(chunk.Messages) == 0 {
		return syserr.ErrInvalidArgument
	}
	d.dumper = dumper
	d.setChunk(chunk, more, nil)
	d.flush(ctx, s.connection)
	ms.DumpStarted = true
	return nil
}

func (s *Socket) dumpAfterRecv(ctx context.Context, recvLen int64) {
	d := &s.dump
	d.mu.Lock()
	defer d.mu.Unlock()
	d.maxRecvLen = max(d.maxRecvLen, int(min(recvLen, maxDumpChunkBytes)))
	// Linux refills at the low watermark even when MSG_PEEK left the
	// datagram in the queue (net/netlink/af_netlink.c:netlink_recvmsg).
	if !d.busy() || s.connection.SendQueuedSize() > s.connection.SendMaxQueueSize()/2 {
		return
	}
	if len(d.pending) == 0 && d.dumper != nil {
		chunk := nlmsg.NewMessageSet(d.portID, d.seq)
		chunk.Multi = true
		more, err := d.dumper.DumpChunk(ctx, chunk, min(max(d.maxRecvLen, minDumpChunkBytes), maxDumpChunkBytes))
		d.setChunk(chunk, more, err)
	}
	d.flush(ctx, s.connection)
}

// +checklocks:d.mu
func (d *dumpState) setChunk(chunk *nlmsg.MessageSet, more bool, err *syserr.Error) {
	if more && err == nil && len(chunk.Messages) == 0 {
		err = syserr.ErrInvalidArgument
	}
	if err != nil {
		d.result = -int32(err.ToLinux())
	} else if len(chunk.Messages) != 0 {
		d.pending = make([][]byte, len(chunk.Messages))
		for i, m := range chunk.Messages {
			d.pending[i] = m.Finalize()
			chunk.Messages[i] = nil
		}
	}
	if !more || err != nil {
		d.dumper.DumpDone()
		d.dumper = nil
		d.terminalFlags = linux.NLM_F_MULTI
	}
}

// flush sends at most one datagram, retaining it when the receive queue is
// full. If it is the final data chunk, the terminator follows on the next
// read. A permanently oversized chunk ends the dump with EMSGSIZE.
//
// +checklocks:d.mu
func (d *dumpState) flush(ctx context.Context, sender transport.Sender) {
	if len(d.pending) != 0 {
		err := sendDumpDatagram(ctx, sender, d.pending)
		if err == syserr.ErrWouldBlock {
			return
		}
		d.pending = nil
		if err == nil {
			return
		}
		d.cancel()
		if err != syserr.ErrMessageTooLong {
			return
		}
		d.terminalFlags = linux.NLM_F_MULTI
		d.result = -int32(err.ToLinux())
	}
	if d.terminalFlags == 0 {
		return
	}
	done := newDoneMessage(d.portID, d.seq, d.terminalFlags, d.result)
	if err := sendDumpDatagram(ctx, sender, [][]byte{done}); err != syserr.ErrWouldBlock {
		d.terminalFlags = 0
		d.result = 0
	}
}

func sendDumpDatagram(ctx context.Context, sender transport.Sender, bufs [][]byte) *syserr.Error {
	_, notify, err := sender.Send(ctx, bufs, transport.ControlMessages{Credentials: kernelCreds}, transport.Address{Addr: "0"})
	if notify {
		sender.NotifyDataReady()
	}
	return err
}

func newDoneMessage(portID int32, seq uint32, flags uint16, result int32) []byte {
	m := nlmsg.NewMessage(linux.NetlinkMessageHeader{
		Type:   linux.NLMSG_DONE,
		Flags:  flags,
		Seq:    seq,
		PortID: uint32(portID),
	})
	m.Put(primitive.AllocateInt32(result))
	return m.Finalize()
}

// +checklocks:d.mu
func (d *dumpState) cancel() {
	if d.dumper != nil {
		d.dumper.DumpDone()
		d.dumper = nil
	}
	d.pending = nil
	d.terminalFlags = 0
	d.result = 0
}

func (s *Socket) cancelDump() {
	d := &s.dump
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cancel()
}

func (s *Socket) beforeSave() {
	d := &s.dump
	d.mu.Lock()
	defer d.mu.Unlock()
	flags := d.terminalFlags
	if d.dumper != nil || len(d.pending) != 0 {
		flags = linux.NLM_F_MULTI | linux.NLM_F_DUMP_INTR
	}
	s.dumpResume = dumpResume{
		flags:  flags,
		result: d.result,
		seq:    d.seq,
		portID: d.portID,
	}
}

func (s *Socket) afterLoad(_ stdcontext.Context) {
	resume := s.dumpResume
	s.dumpResume = dumpResume{}
	if resume.flags == 0 {
		return
	}
	d := &s.dump
	d.mu.Lock()
	defer d.mu.Unlock()
	d.seq, d.portID = resume.seq, resume.portID
	d.terminalFlags, d.result = resume.flags, resume.result
	d.flush(context.Background(), s.connection)
}
