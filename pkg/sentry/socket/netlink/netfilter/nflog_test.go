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
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestULogConfigAttributes(t *testing.T) {
	var storage [64]byte
	m := nlmsg.NewMessageIn(storage[:], linux.NetlinkMessageHeader{})
	m.PutAttr(99, nlmsg.PutU16(1))
	m.PutAttr(nfulaConfigThreshold, nlmsg.PutU32(8))
	m.PutAttr(nfulaConfigThreshold|linux.NLA_F_NET_BYTEORDER, nlmsg.PutU32(3))
	attrs, err := parseULogConfig(append(m.Buffer()[linux.NetlinkMessageHeaderSize:], 0xff))
	if err != nil {
		t.Fatalf("valid CONFIG attributes: %v", err)
	}
	if v := attrs[nfulaConfigThreshold]; len(v) != 4 || binary.BigEndian.Uint32(v) != 3 {
		t.Fatalf("duplicate threshold: got %x, want BE32(3)", v)
	}
	m = nlmsg.NewMessageIn(storage[:], linux.NetlinkMessageHeader{})
	m.PutAttr(nfulaConfigThreshold, nlmsg.PutU16(3))
	if _, err := parseULogConfig(m.Buffer()[linux.NetlinkMessageHeaderSize:]); err != syserr.ErrRange {
		t.Fatalf("short threshold: got %v, want ERANGE", err)
	}
	m = nlmsg.NewMessageIn(storage[:], linux.NetlinkMessageHeader{})
	m.PutAttr(nfulaConfigFlags, nlmsg.PutU16(nfulnlSeq|0x0008))
	if _, err := parseULogConfig(m.Buffer()[linux.NetlinkMessageHeaderSize:]); err != syserr.ErrInvalidArgument {
		t.Fatalf("reserved flag: got %v, want EINVAL", err)
	}
}

func TestULogConfigIgnoresInvalidSettingsAndKeepsPFSelectionSeparate(t *testing.T) {
	clock := faketime.NewManualClock()
	r := newULogRegistry(clock, &inet.Namespace{})
	var datagrams [][]byte
	r.send = func(_ *netlink.Socket, b []byte) { datagrams = append(datagrams, b) }
	owner, other := &netlink.Socket{}, &netlink.Socket{}
	const group = 7
	bindULogGroup(t, r, owner, group, ulogConfig{
		nfulaConfigMode: {0, 0, 0, 24, nfulnlCopyPacket, 0},
	})
	gen := linux.NetFilterGenMsg{Family: linux.AF_INET, ResourceID: nlmsg.HostToNetU16(group)}
	update := ulogConfig{
		nfulaConfigMode:       {0, 0, 0, 0, 0xff, 0},
		nfulaConfigBufferSize: {0, 0, 0, 12},
		nfulaConfigThreshold:  {0, 0, 0, 1},
	}
	if err := r.configure(owner, nil, linux.NetlinkMessageHeader{}, nil, gen, update); err != nil {
		t.Fatalf("CONFIG partial update: %v", err)
	}
	for _, tc := range []struct {
		cmd      byte
		selected uint16
	}{
		{nfulnlPFBind, 1 << linux.AF_INET},
		{nfulnlPFUnbind, 0},
	} {
		if err := r.configure(other, nil, linux.NetlinkMessageHeader{}, nil, gen, ulogConfig{nfulaConfigCommand: {tc.cmd}}); err != nil {
			t.Fatalf("PF command %d on another owner's group: %v", tc.cmd, err)
		}
		if got := r.defaultLoggerFamilies; got != tc.selected {
			t.Fatalf("PF command %d default selection: %#x, want %#x", tc.cmd, got, tc.selected)
		}
		r.LogPacket(ulogTestPacket(t, 16), stack.TargetContext{Hook: stack.Output}, &stack.PacketLogRule{Group: group})
	}
	if len(datagrams) != 2 {
		t.Fatalf("typed NFLOG did not retain valid threshold independent of PF logger: got %d datagrams, want 2", len(datagrams))
	}
	for _, data := range datagrams {
		expectULogDatagram(t, data, group, 24, 1)
	}
}

func bindULogGroup(t *testing.T, r *ulogRegistry, owner *netlink.Socket, group uint16, attrs ulogConfig) {
	t.Helper()
	attrs[nfulaConfigCommand] = []byte{nfulnlBind}
	gen := linux.NetFilterGenMsg{ResourceID: nlmsg.HostToNetU16(group)}
	if err := r.configure(owner, nil, linux.NetlinkMessageHeader{}, nil, gen, attrs); err != nil {
		t.Fatalf("bind group %d: %v", group, err)
	}
}

func ulogTestPacket(t *testing.T, size int) *stack.PacketBuffer {
	t.Helper()
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: header.IPv4MinimumSize,
		Payload:            buffer.MakeWithData(bytes.Repeat([]byte{0xad}, size)),
	})
	t.Cleanup(pkt.DecRef)
	pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
	pkt.NetworkHeader().Push(header.IPv4MinimumSize)[0] = 0x45
	return pkt
}

func expectULogDatagram(t *testing.T, data []byte, group uint16, payloadSize, records int) {
	t.Helper()
	for i := 0; i < records; i++ {
		m, rest, ok := nlmsg.ParseMessage(data)
		if !ok {
			t.Fatalf("packet %d of %d missing", i+1, records)
		}
		h := m.Header()
		if h.Type != nfulnlPacketType || h.Flags != 0 || h.Seq != 0 || h.PortID != 0 {
			t.Fatalf("packet header = %+v", h)
		}
		var gen linux.NetFilterGenMsg
		view, ok := m.GetData(&gen)
		if !ok || gen.Family != linux.AF_INET || nlmsg.NetToHostU16(gen.ResourceID) != group {
			t.Fatalf("packet genmsg = %+v, want IPv4 group %d", gen, group)
		}
		attrs, ok := view.Parse()
		if p := attrs[nfulaPayload]; !ok || len(p) != payloadSize || (len(p) > 0 && p[0] != 0x45) {
			t.Fatalf("packet %d: payload length %d, want %d starting at IPv4 header", i, len(p), payloadSize)
		}
		data = rest
	}
	if records > 1 {
		m, rest, ok := nlmsg.ParseMessage(data)
		if !ok || m.Header() != (linux.NetlinkMessageHeader{Type: linux.NLMSG_DONE, Length: nfulnlDoneSize}) {
			t.Fatal("multiple records lack in-datagram unflagged NLMSG_DONE")
		}
		var gen linux.NetFilterGenMsg
		if _, ok := m.GetData(&gen); !ok || gen != (linux.NetFilterGenMsg{ResourceID: nlmsg.HostToNetU16(group)}) {
			t.Fatalf("NLMSG_DONE genmsg = %+v, want group %d", gen, group)
		}
		data = rest
	}
	if len(data) != 0 {
		t.Fatalf("unexpected %d trailing datagram bytes", len(data))
	}
}

func TestULogBatchFirstDeadlineAndThreshold(t *testing.T) {
	clock := faketime.NewManualClock()
	r := newULogRegistry(clock, &inet.Namespace{})
	var datagrams [][]byte
	r.send = func(_ *netlink.Socket, b []byte) { datagrams = append(datagrams, b) }
	const group = 0x1234
	bindULogGroup(t, r, &netlink.Socket{}, group, ulogConfig{})
	pkt := ulogTestPacket(t, 15)
	ctx := stack.TargetContext{Hook: stack.Output}
	rule := stack.PacketLogRule{Group: group, Threshold: 3, LimitPayload: true, CopyLength: 21}
	r.LogPacket(pkt, ctx, &rule)
	clock.Advance(900 * time.Millisecond)
	r.LogPacket(pkt, ctx, &rule)
	if len(datagrams) != 0 {
		t.Fatal("batch sent before first deadline or threshold")
	}
	clock.Advance(100 * time.Millisecond)
	if len(datagrams) != 1 {
		t.Fatalf("datagrams at first record deadline = %d, want 1", len(datagrams))
	}
	expectULogDatagram(t, datagrams[0], group, 21, 2)
	for range 3 {
		r.LogPacket(pkt, ctx, &rule)
	}
	if len(datagrams) != 2 {
		t.Fatalf("datagrams after third record = %d, want 2", len(datagrams))
	}
	expectULogDatagram(t, datagrams[1], group, 21, 3)
	clock.Advance(time.Second)
	if len(datagrams) != 2 {
		t.Fatal("threshold timer replayed a sent batch")
	}
}

// queuedULogClock makes the gap between timer expiry and callback entry observable.
type queuedULogClock struct {
	*faketime.ManualClock
	ready chan func()
}

func (c queuedULogClock) AfterFunc(d time.Duration, f func()) tcpip.Timer {
	return c.ManualClock.AfterFunc(d, func() { c.ready <- f })
}

func TestULogExpiredTimerDoesNotFlushReplacementOrClosedGroup(t *testing.T) {
	clock := queuedULogClock{faketime.NewManualClock(), make(chan func(), 1)}
	r := newULogRegistry(clock, &inet.Namespace{})
	var datagrams [][]byte
	r.send = func(_ *netlink.Socket, b []byte) { datagrams = append(datagrams, b) }
	const group = 9
	bindULogGroup(t, r, &netlink.Socket{}, group, ulogConfig{})
	pkt := ulogTestPacket(t, 11)
	ctx := stack.TargetContext{Hook: stack.Output}
	rule := stack.PacketLogRule{Group: group, Threshold: 2}
	r.LogPacket(pkt, ctx, &rule)
	clock.Advance(time.Second)
	fire := <-clock.ready
	r.LogPacket(pkt, ctx, &rule)
	r.LogPacket(pkt, ctx, &rule)
	fire()
	if len(datagrams) != 1 {
		t.Fatalf("old callback delivered replacement batch: got %d datagrams, want 1", len(datagrams))
	}
	clock.Advance(time.Second)
	(<-clock.ready)()
	if len(datagrams) != 2 {
		t.Fatalf("reset timer did not deliver replacement batch: got %d datagrams, want 2", len(datagrams))
	}
	expectULogDatagram(t, datagrams[1], group, 31, 1)
	r.LogPacket(pkt, ctx, &rule)
	clock.Advance(time.Second)
	fire = <-clock.ready
	r.mu.Lock()
	r.remove(group, r.groups[group])
	r.mu.Unlock()
	bindULogGroup(t, r, &netlink.Socket{}, group, ulogConfig{})
	fire()
	if len(datagrams) != 3 {
		t.Fatalf("removed group's callback sent again: got %d datagrams, want 3", len(datagrams))
	}
}

func TestULogSavePausePreservesRemainingTime(t *testing.T) {
	clock := faketime.NewManualClock()
	r := newULogRegistry(clock, &inet.Namespace{})
	var datagrams [][]byte
	r.send = func(_ *netlink.Socket, b []byte) { datagrams = append(datagrams, b) }
	owner := &netlink.Socket{}
	const group = 12
	bindULogGroup(t, r, owner, group, ulogConfig{})
	pkt := ulogTestPacket(t, 8)
	ctx := stack.TargetContext{Hook: stack.Output}
	rule := stack.PacketLogRule{Group: group}
	r.LogPacket(pkt, ctx, &rule)
	clock.Advance(700 * time.Millisecond)
	saved, resume := r.pause(owner)
	if len(saved) != 1 {
		t.Fatalf("checkpoint contains %d datagrams, want 1", len(saved))
	}
	expectULogDatagram(t, saved[0], group, 28, 1)
	clock.Advance(5 * time.Second)
	r.LogPacket(pkt, ctx, &rule)
	resume()
	clock.Advance(299 * time.Millisecond)
	if len(datagrams) != 0 {
		t.Fatal("batch sent without waiting the remaining time")
	}
	clock.Advance(time.Millisecond)
	if len(datagrams) != 1 {
		t.Fatalf("source resume delivered %d datagrams, want 1", len(datagrams))
	}
	expectULogDatagram(t, datagrams[0], group, 28, 1)
}

func TestULogRestoredBatchesSharePendingCapacity(t *testing.T) {
	clock := faketime.NewManualClock()
	ns := &inet.Namespace{}
	ns.RestoredNetlinkBytes.Add(nfulnlMaxPending - nfulnlDefaultBuffer)
	r := newULogRegistry(clock, ns)
	var datagrams [][]byte
	r.send = func(_ *netlink.Socket, b []byte) { datagrams = append(datagrams, b) }
	bindULogGroup(t, r, &netlink.Socket{}, 1, ulogConfig{})
	bindULogGroup(t, r, &netlink.Socket{}, 2, ulogConfig{})
	pkt := ulogTestPacket(t, 8)
	ctx := stack.TargetContext{Hook: stack.Output}
	r.LogPacket(pkt, ctx, &stack.PacketLogRule{Group: 1})
	rule := stack.PacketLogRule{Group: 2, Threshold: 1}
	r.LogPacket(pkt, ctx, &rule)
	if len(datagrams) != 0 {
		t.Fatal("admitted a second batch while restored and live data filled the namespace budget")
	}
	ns.RestoredNetlinkBytes.Add(-nfulnlDefaultBuffer)
	r.LogPacket(pkt, ctx, &rule)
	if len(datagrams) != 1 {
		t.Fatalf("got %d datagrams after releasing restored space, want 1", len(datagrams))
	}
	expectULogDatagram(t, datagrams[0], 2, 28, 1)
	clock.Advance(time.Second)
	if len(datagrams) != 2 {
		t.Fatalf("got %d datagrams after timeout, want 2", len(datagrams))
	}
	expectULogDatagram(t, datagrams[1], 1, 28, 1)
}

func TestULogPendingCapacityAndLargeDefaultPacket(t *testing.T) {
	clock := faketime.NewManualClock()
	r := newULogRegistry(clock, &inet.Namespace{})
	var datagrams [][]byte
	r.send = func(_ *netlink.Socket, b []byte) { datagrams = append(datagrams, b) }
	owner := &netlink.Socket{}
	pkt := ulogTestPacket(t, 65515)
	ctx := stack.TargetContext{Hook: stack.Output}
	bindULogGroup(t, r, owner, 0, ulogConfig{})
	r.LogPacket(pkt, ctx, &stack.PacketLogRule{Threshold: 1})
	if len(datagrams) != 1 {
		t.Fatal("large packet did not fit in one default-config datagram")
	}
	expectULogDatagram(t, datagrams[0], 0, 65531, 1)
	clear(datagrams)
	datagrams = datagrams[:0]
	attrs := ulogConfig{nfulaConfigBufferSize: []byte{0, 2, 0, 0}}
	for group := uint16(1); group <= 33; group++ {
		bindULogGroup(t, r, owner, group, attrs)
		r.LogPacket(pkt, ctx, &stack.PacketLogRule{Group: group})
	}
	if len(datagrams) != 0 {
		t.Fatal("capacity pressure flushed existing pending batches")
	}
	clock.Advance(time.Second)
	if len(datagrams) != 32 {
		t.Fatalf("namespace budget sent %d large-capacity batches, want 32", len(datagrams))
	}
	r.LogPacket(pkt, ctx, &stack.PacketLogRule{Group: 33, Threshold: 1})
	if len(datagrams) != 33 {
		t.Fatal("flushing did not return pending capacity to namespace")
	}
	expectULogDatagram(t, datagrams[32], 33, 65531, 1)
}
