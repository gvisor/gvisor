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

package stack

import (
	"bytes"
	"context"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func newPendingUDPWriteTestRoute(t testing.TB, mtu uint32) (*Stack, *Route, *packetsPendingLinkResolution) {
	t.Helper()
	proto := fwdTestNetworkProtocol{addrResolveDelay: time.Hour}
	_, _, _ = fwdTestNetFactory(t, &proto)
	s := proto.stack
	s.mu.Lock()
	s.nics[1].NetworkLinkEndpoint.SetMTU(mtu)
	s.mu.Unlock()
	route, err := s.FindRoute(0, tcpip.Address{}, tcpip.AddrFrom4([4]byte{3, 0, 0, 0}), fwdTestNetNumber, false /* multicastLoop */)
	if err != nil {
		s.Destroy()
		t.Fatalf("FindRoute: %v", err)
	}
	s.mu.Lock()
	queue := &s.nics[1].linkResQueue
	s.mu.Unlock()
	return s, route, queue
}

func pendingUDPWriteTestRetainedBytes(queue *packetsPendingLinkResolution) (int, int) {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	entries := len(queue.mu.retainedBytes)
	total := 0
	for _, bytes := range queue.mu.retainedBytes {
		total = bytes
	}
	return entries, total
}

func newPendingUDPWriteTestAggregate(owner *restoreChargeEndpoint, payloadSize int, segmentSize uint16, charge int64, released *int) *PacketBuffer {
	pkt := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, payloadSize), segmentSize, released)
	pkt.NetworkProtocolNumber = fwdTestNetNumber
	result := NewUDPWriteResultForEndpointStats(&owner.stats)
	result.WriteOwner = owner
	result.SendBufferCharge = charge
	pkt.GSOOptions.UDPWriteForWrite().WriteResult = result
	pkt.GSOOptions.UDPWriteForWrite().WriteResultPayloadShared = true
	return pkt
}

func TestPendingUDPWriteAggregatesExceedCloneMemoryBound(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 256)
	defer s.Destroy()
	defer route.Release()
	releasedA := 0
	releasedB := 0
	aggregateA := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &releasedA)
	aggregateB := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &releasedB)
	if err := queue.enqueue(route, aggregateA); err != nil {
		t.Fatalf("enqueue A: %v", err)
	}
	if err := queue.enqueue(route, aggregateB); err != nil {
		t.Fatalf("enqueue B: %v", err)
	}
	aggregateA.DecRef()
	aggregateB.DecRef()
	if releasedA != 1 || releasedB != 0 {
		t.Fatalf("releases after exceeding the bound = A %d, B %d, want 1, 0", releasedA, releasedB)
	}
	if entries, _ := pendingUDPWriteTestRetainedBytes(queue); entries != 1 {
		t.Errorf("pending queue entries = %d, want 1 after oldest aggregate eviction", entries)
	}
	queue.cancel()
	if releasedA != 1 || releasedB != 1 {
		t.Errorf("releases after cancellation = A %d, B %d, want 1 each", releasedA, releasedB)
	}
}

func TestPendingUDPWriteStandaloneCloneChargesRetainedParent(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
	defer s.Destroy()
	defer route.Release()
	released := 0
	aggregate := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &released)
	aggregate.NetworkProtocolNumber = header.IPv4ProtocolNumber
	segments := SegmentUDPGSO(aggregate)
	segment := segments[0]
	segment.NetworkProtocolNumber = fwdTestNetNumber
	if err := queue.enqueue(route, segment); err != nil {
		t.Fatalf("enqueue standalone segment: %v", err)
	}
	entries, got := pendingUDPWriteTestRetainedBytes(queue)
	if entries != 1 {
		t.Fatalf("retained-byte entries = %d, want 1", entries)
	}
	want := int(aggregate.GSOOptions.UDPWriteForRead().WriteResult.SendBufferCharge) + 2*segment.MemSize() - int(segment.Data().Size()) + PacketBufferStructSize
	if got != want {
		t.Errorf("standalone pending charge = %d, want %d with retained parent overhead", got, want)
	}
	queue.cancel()
	aggregate.DecRef()
	for _, segment := range segments {
		segment.DecRef()
	}
	if released != 1 {
		t.Errorf("aggregate release after queue cancellation = %d, want 1", released)
	}
}

func pendingUDPWritePayloadBasePtr(pkt *PacketBuffer) *byte {
	buf := pkt.buf.Clone()
	defer buf.Release()
	views := buf.AsViewList()
	offset := pkt.dataOffset()
	for view := views.Front(); view != nil; view = view.Next() {
		if offset >= view.Size() {
			offset -= view.Size()
			continue
		}
		return view.BasePtr()
	}
	return nil
}

func TestPendingUDPWriteForwardedStandaloneCloneChargesIndependentStorage(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
	defer s.Destroy()
	defer route.Release()
	defer queue.cancel()
	released := 0
	aggregate := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &released)
	aggregate.NetworkProtocolNumber = header.IPv4ProtocolNumber
	segments := SegmentUDPGSO(aggregate)
	segment := segments[0]
	segment.NetworkProtocolNumber = fwdTestNetNumber
	forwarded := segment.DeepCopyForForwarding(64)
	if pendingUDPWritePayloadBasePtr(segment) != pendingUDPWritePayloadBasePtr(aggregate) {
		t.Fatal("standalone segment does not share aggregate payload backing")
	}
	if pendingUDPWritePayloadBasePtr(forwarded) == pendingUDPWritePayloadBasePtr(segment) {
		t.Fatal("forwarded packet shares standalone segment payload backing")
	}
	if err := queue.enqueue(route, forwarded); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	queue.mu.Lock()
	var ch <-chan struct{}
	for ch = range queue.mu.packets {
	}
	pending := queue.mu.packets[ch][0].pkt
	got := queue.mu.retainedBytes[ch]
	charge := forwarded.GSOOptions.UDPWriteForRead().WriteResult.SendBufferCharge
	segmentNonPayloadMemSize := segment.MemSize() - int(segment.Data().Size())
	forwardedMemSize := forwarded.MemSize()
	pendingMemSize := pending.MemSize()
	forwardedPendingShared := pendingUDPWritePayloadBasePtr(forwarded) == pendingUDPWritePayloadBasePtr(pending)
	segmentPendingShared := pendingUDPWritePayloadBasePtr(segment) == pendingUDPWritePayloadBasePtr(pending)
	queue.mu.Unlock()
	if forwardedPendingShared || segmentPendingShared {
		t.Fatal("pending deep clone shares payload backing with an independently charged parent")
	}
	aggregate.DecRef()
	forwarded.DecRef()
	for _, segment := range segments {
		segment.DecRef()
	}
	if released != 0 {
		t.Fatalf("aggregate released while queue retains its forwarding chain = %d, want 0", released)
	}
	want := int(charge) + segmentNonPayloadMemSize + forwardedMemSize + pendingMemSize + PacketBufferStructSize
	if got != want {
		t.Errorf("retained bytes = %d, want %d with independent forwarding storage, deficit = %d", got, want, want-got)
	}
	queue.cancel()
	if released != 1 {
		t.Errorf("aggregate release after queue cancellation = %d, want 1", released)
	}
}

func TestPendingUDPWriteMultiHopForwardingChargesAllCopies(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
	defer s.Destroy()
	defer route.Release()
	defer queue.cancel()
	const writes = 3
	released := make([]int, writes)
	chargePerWrite := 0
	for i := 0; i < writes; i++ {
		aggregate := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &released[i])
		first := aggregate.DeepCopyForForwarding(64)
		second := first.DeepCopyForForwarding(64)
		if !IsUDPGSO(second) {
			t.Fatal("second forwarding copy lost UDP GSO metadata")
		}
		chargePerWrite = int(second.GSOOptions.UDPWriteForRead().WriteResult.SendBufferCharge) + first.MemSize() + 2*second.MemSize() - int(second.Data().Size()) + PacketBufferStructSize
		if err := queue.enqueue(route, second); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
		aggregate.DecRef()
		first.DecRef()
		second.DecRef()
	}
	if released[0] != 1 || released[1] != 0 || released[2] != 0 {
		t.Errorf("releases after byte-bound eviction = %v, want [1 0 0]", released)
	}
	entries, got := pendingUDPWriteTestRetainedBytes(queue)
	if entries != 1 {
		t.Fatalf("retained-byte entries = %d, want 1", entries)
	}
	if want := 2 * chargePerWrite; got != want {
		t.Errorf("retained bytes after eviction = %d, want %d for two complete multi-hop chains", got, want)
	}
	queue.cancel()
	for i, got := range released {
		if got != 1 {
			t.Errorf("aggregate %d release after cancellation = %d, want 1", i, got)
		}
	}
}

func TestPendingUDPWriteNestedCloneChargesAllParents(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
	defer s.Destroy()
	defer route.Release()
	defer queue.cancel()
	released := 0
	aggregate := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &released)
	first := CloneForUDPWrite(aggregate)
	if err := queue.enqueue(route, first); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	queue.mu.Lock()
	var ch <-chan struct{}
	for ch = range queue.mu.packets {
	}
	pending := queue.mu.packets[ch][0].pkt
	got := queue.mu.retainedBytes[ch]
	queue.mu.Unlock()
	want := int(aggregate.GSOOptions.UDPWriteForRead().WriteResult.SendBufferCharge) + first.MemSize() - int(first.Data().Size()) + pending.MemSize() - int(pending.Data().Size()) + PacketBufferStructSize
	if got != want {
		t.Errorf("nested pending clone charge = %d, want %d with both parent overheads", got, want)
	}
	aggregate.DecRef()
	first.DecRef()
	if released != 0 {
		t.Fatalf("aggregate released while nested pending clones retain it = %d, want 0", released)
	}
	queue.cancel()
	if released != 1 {
		t.Errorf("aggregate release after queue cancellation = %d, want 1", released)
	}
}

func TestPendingUDPWriteSharedPayloadChargedOnce(t *testing.T) {
	for _, test := range []struct {
		name    string
		reverse bool
	}{
		{name: "forward"},
		{name: "reverse", reverse: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
			defer s.Destroy()
			defer route.Release()
			const aggregateCount = 4
			aggregates := make([]*PacketBuffer, aggregateCount)
			released := make([]int, aggregateCount)
			for i := range aggregates {
				aggregates[i] = newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 500, 60000, &released[i])
			}
			nonPayloadMemSize := aggregates[0].MemSize() - int(aggregates[0].Data().Size())
			for i := 0; i < aggregateCount; i++ {
				index := i
				if test.reverse {
					index = aggregateCount - 1 - i
				}
				if err := queue.enqueue(route, aggregates[index]); err != nil {
					t.Fatalf("enqueue aggregate %d: %v", index, err)
				}
				aggregates[index].DecRef()
			}
			for i, got := range released {
				if got != 0 {
					t.Errorf("aggregate %d releases after insertion = %d, want 0", i, got)
				}
			}
			entries, bytes := pendingUDPWriteTestRetainedBytes(queue)
			if entries != 1 {
				t.Fatalf("retained-byte entries = %d, want 1", entries)
			}
			if want := aggregateCount * (60000 + nonPayloadMemSize + PacketBufferStructSize); bytes != want {
				t.Errorf("retained bytes = %d, want %d with shared payload charged once", bytes, want)
			}
			queue.cancel()
			for i, got := range released {
				if got != 1 {
					t.Errorf("aggregate %d releases after cancellation = %d, want 1", i, got)
				}
			}
		})
	}
}

func TestPendingUDPWriteDeepForwardingCopyChargesIndependentPayload(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
	defer s.Destroy()
	defer route.Release()
	released := 0
	aggregate := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &released)
	forwarded := aggregate.DeepCopyForForwarding(64)
	if !IsUDPGSO(forwarded) {
		t.Fatal("deep forwarding copy lost UDP GSO metadata")
	}
	if packetDataBasePtr(forwarded) == packetDataBasePtr(aggregate) {
		t.Fatal("deep forwarding copy shares aggregate payload backing")
	}
	if err := queue.enqueue(route, forwarded); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	aggregate.DecRef()
	forwarded.DecRef()
	if released != 0 {
		t.Fatalf("aggregate released with queued forwarding copy = %d, want 0", released)
	}
	queue.mu.Lock()
	var ch <-chan struct{}
	for ch = range queue.mu.packets {
	}
	pending := queue.mu.packets[ch][0].pkt
	got := queue.mu.retainedBytes[ch]
	queue.mu.Unlock()
	charge := forwarded.GSOOptions.UDPWriteForRead().WriteResult.SendBufferCharge
	want := int(charge) + forwarded.MemSize() + pending.MemSize() - int(pending.Data().Size()) + PacketBufferStructSize
	if got != want {
		t.Errorf("deep forwarding retained bytes = %d, want %d with independent payload charged; omitted = %d", got, want, want-got)
	}
	queue.cancel()
	if released != 1 {
		t.Errorf("aggregate releases after cancellation = %d, want 1", released)
	}
}

func TestQueueRetainedBytesLockedRebuildsRestoredCloneCharges(t *testing.T) {
	released := 0
	original := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 200), 100, &released)
	clone := original.Clone()
	result := NewUDPWriteResultForEndpointStats(&tcpip.TransportEndpointStats{})
	result.SendBufferCharge = 60000
	original.GSOOptions.UDPWriteForWrite().WriteResult = result
	clone.GSOOptions.UDPWriteForWrite().WriteResult = result
	if packetDataBasePtr(original) != packetDataBasePtr(clone) {
		t.Fatal("live clone does not share aggregate payload backing")
	}
	packets := []*PacketBuffer{original, clone}
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, &packets); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	var restored []*PacketBuffer
	if _, err := state.Load(context.Background(), &saved, &restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	if len(restored) != 2 {
		t.Fatalf("restored packet count = %d, want 2", len(restored))
	}
	if packetDataBasePtr(restored[0]) == packetDataBasePtr(restored[1]) {
		t.Fatal("restored clones unexpectedly share payload backing")
	}
	if restored[0].GSOOptions.UDPWriteForRead().WriteResult != restored[1].GSOOptions.UDPWriteForRead().WriteResult {
		t.Fatal("restored clones do not share write result")
	}
	queue := &packetsPendingLinkResolution{}
	queue.init(nil)
	ch := make(chan struct{})
	pending := []pendingPacket{{pkt: restored[0]}, {pkt: restored[1]}}
	queue.mu.Lock()
	queue.mu.packets[ch] = pending
	got := queue.queueRetainedBytesLocked(ch, pending)
	queue.mu.Unlock()
	restoredResult := restored[0].GSOOptions.UDPWriteForRead().WriteResult
	want := int(restoredResult.SendBufferCharge) + restored[0].MemSize() - int(restored[0].Data().Size()) + restored[1].MemSize()
	if got != want {
		t.Errorf("restored retained bytes = %d, want %d with independent restored payload charged; omitted = %d", got, want, want-got)
	}
	s := New(Options{})
	defer s.Destroy()
	charge := &restoredUDPWriteCharge{release: func() { released++ }}
	charge.remaining.Store(int64(len(pending)))
	restoreState := &udpWriteRestoreState{charges: map[*UDPWriteResult]*restoredUDPWriteCharge{restoredResult: charge}}
	s.restoreUDPWriteResults(pending, restoreState)
	queue.cancel()
	if released != 1 {
		t.Errorf("restored aggregate releases after cancellation = %d, want 1", released)
	}
	original.DecRef()
	clone.DecRef()
}

func TestPendingUDPWriteChargeEvictionOrder(t *testing.T) {
	for _, test := range []struct {
		name          string
		reverse       bool
		wantAReleased int
		wantBReleased int
	}{
		{name: "A then B", wantAReleased: 1, wantBReleased: 0},
		{name: "B then A", reverse: true, wantAReleased: 0, wantBReleased: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, route, queue := newPendingUDPWriteTestRoute(t, 256)
			defer s.Destroy()
			defer route.Release()
			releasedA := 0
			releasedB := 0
			aggregateA := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &releasedA)
			aggregateB := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &releasedB)
			first, second := aggregateA, aggregateB
			if test.reverse {
				first, second = aggregateB, aggregateA
			}
			if err := queue.enqueue(route, first); err != nil {
				t.Fatalf("enqueue first: %v", err)
			}
			if err := queue.enqueue(route, second); err != nil {
				t.Fatalf("enqueue second: %v", err)
			}
			aggregateA.DecRef()
			aggregateB.DecRef()
			if releasedA != test.wantAReleased || releasedB != test.wantBReleased {
				t.Errorf("releases after eviction = A %d, B %d, want A %d, B %d", releasedA, releasedB, test.wantAReleased, test.wantBReleased)
			}
			entries, bytes := pendingUDPWriteTestRetainedBytes(queue)
			if entries != 1 {
				t.Fatalf("retained-byte entries = %d, want 1", entries)
			}
			if want := 60000 + second.MemSize() - int(second.Data().Size()) + PacketBufferStructSize; bytes != want {
				t.Errorf("retained bytes = %d, want %d", bytes, want)
			}
			queue.cancel()
			if releasedA != 1 || releasedB != 1 {
				t.Errorf("releases after cancellation = A %d, B %d, want 1 each", releasedA, releasedB)
			}
		})
	}
}

func TestPendingUDPWriteChargesOncePerAggregate(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 256)
	defer s.Destroy()
	defer route.Release()
	releasedA := 0
	releasedB := 0
	aggregateA := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &releasedA)
	aggregateB := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &releasedB)
	aggregateA.NetworkProtocolNumber = header.IPv4ProtocolNumber
	segments := SegmentUDPGSO(aggregateA)
	for _, segment := range segments {
		segment.NetworkProtocolNumber = fwdTestNetNumber
		if err := queue.enqueue(route, segment); err != nil {
			t.Fatalf("enqueue fragment: %v", err)
		}
		segment.DecRef()
	}
	if err := queue.enqueue(route, aggregateB); err != nil {
		t.Fatalf("enqueue B: %v", err)
	}
	aggregateA.DecRef()
	aggregateB.DecRef()
	if releasedA != 1 || releasedB != 0 {
		t.Errorf("releases with one charge per aggregate = A %d, B %d, want A 1 and B 0", releasedA, releasedB)
	}
	wantRetained := aggregateB.MemSize() - int(aggregateB.Data().Size()) + 60000 + PacketBufferStructSize
	entries, bytes := pendingUDPWriteTestRetainedBytes(queue)
	if entries != 1 {
		t.Fatalf("retained-byte entries = %d, want 1", entries)
	}
	if bytes != wantRetained {
		t.Errorf("retained bytes = %d, want %d", bytes, wantRetained)
	}
	queue.cancel()
	if releasedA != 1 || releasedB != 1 {
		t.Errorf("releases after cancellation = A %d, B %d, want 1 each", releasedA, releasedB)
	}
}

func TestPendingUDPWriteNewestOverBoundAggregateEvicted(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 128)
	defer s.Destroy()
	defer route.Release()
	released := 0
	aggregate := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 100, 60000, &released)
	result := aggregate.GSOOptions.UDPWriteForRead().WriteResult
	if err := queue.enqueue(route, aggregate); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	if !pendingUDPWriteResultEvicted(result) {
		t.Error("over-bound aggregate was not marked evicted")
	}
	aggregate.DecRef()
	if released != 1 {
		t.Fatalf("over-bound aggregate releases = %d, want 1", released)
	}
	entries, bytes := pendingUDPWriteTestRetainedBytes(queue)
	if entries != 1 || bytes != 0 {
		t.Fatalf("retained-byte state = (%d entries, %d bytes), want (1, 0)", entries, bytes)
	}
	queue.cancel()
	if released != 1 {
		t.Errorf("releases after cancellation = %d, want 1", released)
	}
}

func TestQueueRetainedBytesLockedRebuildsDistinctWriteCharges(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 512)
	defer s.Destroy()
	defer route.Release()
	releasedA := 0
	releasedB := 0
	aggregateA := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &releasedA)
	aggregateB := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &releasedB)
	aggregateA.NetworkProtocolNumber = header.IPv4ProtocolNumber
	segments := SegmentUDPGSO(aggregateA)
	segments[0].NetworkProtocolNumber = fwdTestNetNumber
	segments[1].NetworkProtocolNumber = fwdTestNetNumber
	packets := []pendingPacket{{pkt: CloneForUDPWrite(segments[0])}, {pkt: CloneForUDPWrite(segments[1])}, {pkt: CloneForUDPWrite(aggregateB)}}
	ch := make(chan struct{})
	wantRetained := aggregateB.MemSize() - int(aggregateB.Data().Size()) + 120000 + segments[0].MemSize() + segments[1].MemSize()
	queue.mu.Lock()
	queue.mu.packets[ch] = packets
	got := queue.queueRetainedBytesLocked(ch, packets)
	queue.mu.Unlock()
	if got != wantRetained {
		t.Errorf("rebuilt retained bytes = %d, want %d", got, wantRetained)
	}
	queue.cancel()
	aggregateA.DecRef()
	aggregateB.DecRef()
	for _, segment := range segments {
		segment.DecRef()
	}
}

func TestQueueRetainedBytesLockedRebuildsForwardedCloneWithoutParent(t *testing.T) {
	released := 0
	original := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 200), 100, &released)
	defer original.DecRef()
	result := NewUDPWriteResultForEndpointStats(&tcpip.TransportEndpointStats{})
	result.SendBufferCharge = int64(original.ReservedHeaderBytes()) + int64(original.Data().Size())
	original.GSOOptions.UDPWriteForWrite().WriteResult = result
	original.GSOOptions.UDPWriteForWrite().WriteResultPayloadShared = true
	forwarded := original.DeepCopyForForwarding(64)
	defer forwarded.DecRef()

	packets := []*PacketBuffer{forwarded}
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, &packets); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	var restored []*PacketBuffer
	if _, err := state.Load(context.Background(), &saved, &restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	if len(restored) != 1 {
		for _, pkt := range restored {
			pkt.DecRef()
		}
		t.Fatalf("restored packet count = %d, want 1", len(restored))
	}
	restoredResult := restored[0].GSOOptions.UDPWriteForRead().WriteResult
	if restoredResult == nil {
		restored[0].DecRef()
		t.Fatal("restored forwarding copy lost its write result")
	}
	if !restored[0].NetworkPacketInfo.IsForwardedPacket {
		restored[0].DecRef()
		t.Fatal("restored forwarding copy lost its forwarding marker")
	}

	queue := &packetsPendingLinkResolution{}
	queue.init(nil)
	ch := make(chan struct{})
	pending := []pendingPacket{{pkt: restored[0]}}
	queue.mu.Lock()
	queue.mu.packets[ch] = pending
	got := queue.queueRetainedBytesLocked(ch, pending)
	queue.mu.Unlock()
	want := int(restoredResult.SendBufferCharge) + restored[0].MemSize()
	if got != want {
		t.Errorf("restored forwarded retained bytes = %d, want %d with no former parent copy, overcharged = %d", got, want, got-want)
	}
	queue.cancel()
}

func TestPendingUDPWriteFailuresReportOncePerWrite(t *testing.T) {
	for _, test := range []struct {
		name     string
		ordinary bool
		merged   bool
		want     uint64
	}{
		{name: "ordinary", ordinary: true, want: 2},
		{name: "single owner", want: 1},
		{name: "merged owners", merged: true, want: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
			defer s.Destroy()
			defer route.Release()
			released := 0
			aggregate := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 2000, 1000, 2000, &released)
			if test.ordinary {
				aggregate.GSOOptions.UDPWriteForWrite().WriteResult = nil
			}
			if test.merged {
				aggregate.GSOOptions.UDPWriteForWrite().AdditionalWriteResults = []*UDPWriteResult{NewUDPWriteResult()}
			}
			pending := []pendingPacket{
				{pkt: CloneForUDPWrite(aggregate)},
				{pkt: CloneForUDPWrite(aggregate)},
			}
			before := s.Stats().IP.OutgoingPacketErrors.Value()
			queue.dequeuePackets(pending, "", &tcpip.ErrAborted{})
			if got := s.Stats().IP.OutgoingPacketErrors.Value() - before; got != test.want {
				t.Errorf("outgoing errors = %d, want %d", got, test.want)
			}
			aggregate.DecRef()
			if released != 1 {
				t.Errorf("aggregate releases = %d, want 1", released)
			}
		})
	}
}

func TestImmediateEvictionReportsOnlyNewOwners(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
	defer s.Destroy()
	defer route.Release()
	defer queue.cancel()
	destination := queue.destination(route.Fields())
	first := NewUDPWriteResult()
	second := NewUDPWriteResult()
	first.OutgoingPacketErrorReported.Store(true)
	pendingLinkResolutionEvictionsMu.Lock()
	first.markPendingLinkResolutionEvicted(destination)
	pendingLinkResolutionEvictionsMu.Unlock()
	pkt := NewPacketBuffer(PacketBufferOptions{})
	pkt.NetworkProtocolNumber = fwdTestNetNumber
	pkt.GSOOptions.UDPWriteForWrite().WriteResult = first
	pkt.GSOOptions.UDPWriteForWrite().AdditionalWriteResults = []*UDPWriteResult{second}
	before := s.Stats().IP.OutgoingPacketErrors.Value()
	if err := queue.enqueue(route, pkt); err != nil {
		t.Fatalf("enqueue with an evicted owner: %v", err)
	}
	if !pendingUDPWriteEvicted(pkt, destination) {
		t.Fatal("enqueue did not mark the additional owner evicted")
	}
	if got := s.Stats().IP.OutgoingPacketErrors.Value() - before; got != 1 {
		t.Errorf("outgoing errors = %d, want 1 for only the newly evicted owner", got)
	}
	if !second.OutgoingPacketErrorReported.Load() {
		t.Error("additional owner was evicted without an outgoing error")
	}
	pkt.DecRef()
}

func TestEvictionDoesNotDropOtherQueue(t *testing.T) {
	for _, test := range []struct {
		name   string
		evictA bool
	}{
		{name: "control", evictA: false},
		{name: "evictA", evictA: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			stackA, routeA, queueA := newPendingUDPWriteTestRoute(t, 256)
			defer stackA.Destroy()
			defer routeA.Release()
			stackB, routeB, queueB := newPendingUDPWriteTestRoute(t, 256)
			defer stackB.Destroy()
			defer routeB.Release()
			released := 0
			aggregate := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 1000, 1000, 70000, &released)
			aggregate.NetworkProtocolNumber = header.IPv4ProtocolNumber
			segments := SegmentUDPGSO(aggregate)
			if len(segments) != 1 {
				t.Fatalf("SegmentUDPGSO returned %d segments, want 1", len(segments))
			}
			segment := segments[0]
			segment.NetworkProtocolNumber = fwdTestNetNumber
			packetA := CloneForUDPWrite(segment)
			packetB := CloneForUDPWrite(segment)
			destinationA := queueA.destination(routeA.Fields())
			destinationB := queueB.destination(routeB.Fields())
			if test.evictA {
				if err := queueA.enqueue(routeA, packetA); err != nil {
					t.Fatalf("enqueue A: %v", err)
				}
				if !pendingUDPWriteEvicted(packetA, destinationA) {
					t.Fatal("queue A did not evict its over-bound write")
				}
			}
			packetA.DecRef()
			queueB.dequeuePackets([]pendingPacket{{pkt: packetB}}, "", nil)
			stackB.mu.Lock()
			linkB := stackB.nics[1].NetworkLinkEndpoint.(*fwdTestLinkEndpoint)
			stackB.mu.Unlock()
			select {
			case pkt := <-linkB.C:
				pkt.DecRef()
			case <-time.After(time.Second):
				t.Fatalf("queue B emitted no packet with eviction on queue A = %t", test.evictA)
			}
			if test.evictA {
				result := aggregate.GSOOptions.UDPWriteForRead().WriteResult
				result.WriteOwner = nil
				var saved bytes.Buffer
				if _, err := state.Save(context.Background(), &saved, result); err != nil {
					t.Fatalf("state.Save: %v", err)
				}
				restoredResult := new(UDPWriteResult)
				if _, err := state.Load(context.Background(), &saved, restoredResult); err != nil {
					t.Fatalf("state.Load: %v", err)
				}
				restoredPacket := NewPacketBuffer(PacketBufferOptions{})
				restoredPacket.GSOOptions.UDPWriteForWrite().WriteResult = restoredResult
				if !pendingUDPWriteEvicted(restoredPacket, destinationA) {
					t.Error("restored tombstone missing for evicted destination A")
				}
				if pendingUDPWriteEvicted(restoredPacket, destinationB) {
					t.Error("restored tombstone incorrectly applies to independent destination B")
				}
				restoredPacket.DecRef()
			}
			segment.DecRef()
			aggregate.DecRef()
		})
	}
}

func TestPendingLinkResolutionRestoreReservesID(t *testing.T) {
	savedID := pendingLinkResolutionIDGen.Add(1) + 1
	original := &packetsPendingLinkResolution{pendingLinkResolutionID: savedID}
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, original); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := new(packetsPendingLinkResolution)
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	if restored.pendingLinkResolutionID != savedID {
		t.Fatalf("restored queue ID = %d, want %d", restored.pendingLinkResolutionID, savedID)
	}
	fresh := new(packetsPendingLinkResolution)
	fresh.init(nil)
	if fresh.pendingLinkResolutionID == restored.pendingLinkResolutionID {
		t.Fatalf("fresh queue ID = %d, want distinct from restored ID %d", fresh.pendingLinkResolutionID, restored.pendingLinkResolutionID)
	}
}

func TestRestoreEvictionTombstoneReservesDrainedQueueID(t *testing.T) {
	previousIDGen := pendingLinkResolutionIDGen.Load()
	pendingLinkResolutionIDGen.Store(0)
	defer pendingLinkResolutionIDGen.Store(previousIDGen)
	routeInfo := RouteInfo{}
	destination := pendingLinkResolutionDestination{id: 2, routeInfo: routeInfo}
	result := NewUDPWriteResult()
	pendingLinkResolutionEvictionsMu.Lock()
	result.PendingLinkResolutionEvictions = map[pendingLinkResolutionDestination]struct{}{destination: {}}
	pendingLinkResolutionEvictionsMu.Unlock()
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, result); err != nil {
		t.Fatalf("state.Save result: %v", err)
	}
	restoredResult := new(UDPWriteResult)
	if _, err := state.Load(context.Background(), &saved, restoredResult); err != nil {
		t.Fatalf("state.Load result: %v", err)
	}
	liveQueue := &packetsPendingLinkResolution{pendingLinkResolutionID: 1}
	saved.Reset()
	if _, err := state.Save(context.Background(), &saved, liveQueue); err != nil {
		t.Fatalf("state.Save live queue: %v", err)
	}
	restoredQueue := new(packetsPendingLinkResolution)
	if _, err := state.Load(context.Background(), &saved, restoredQueue); err != nil {
		t.Fatalf("state.Load live queue: %v", err)
	}
	freshQueue := &packetsPendingLinkResolution{}
	freshQueue.init(nil)
	if got := freshQueue.pendingLinkResolutionID; got != 3 {
		t.Errorf("fresh queue ID = %d, want 3 after reserving live ID 1 and drained tombstone ID 2", got)
	}
	pkt := NewPacketBuffer(PacketBufferOptions{})
	pkt.GSOOptions.UDPWriteForWrite().WriteResult = restoredResult
	if pendingUDPWriteEvicted(pkt, freshQueue.destination(routeInfo)) {
		t.Error("drained queue tombstone suppresses an unrelated fresh queue with a reused ID")
	}
	pkt.DecRef()
}

func TestPendingLinkResolutionRestoreInitializesLegacyID(t *testing.T) {
	original := new(packetsPendingLinkResolution)
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, original); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := new(packetsPendingLinkResolution)
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	if restored.pendingLinkResolutionID == 0 {
		t.Fatal("restored legacy queue retained zero ID")
	}
}

func newPendingUDPWriteBenchmarkPacket(charged bool, released *int) *PacketBuffer {
	pkt := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 1200, 300, 1, released)
	if !charged {
		pkt.GSOOptions = GSO{}
	}
	return pkt
}

func TestPendingUDPWriteBenchmarkPacketMetadata(t *testing.T) {
	released := 0
	ordinary := newPendingUDPWriteBenchmarkPacket(false, &released)
	defer ordinary.DecRef()
	if IsUDPGSO(ordinary) {
		t.Error("ordinary benchmark packet IsUDPGSO = true, want false")
	}
	if ordinary.GSOOptions.UDPWrite != nil {
		t.Error("ordinary benchmark packet retained UDP write metadata")
	}
	charged := newPendingUDPWriteBenchmarkPacket(true, &released)
	defer charged.DecRef()
	if !IsUDPGSO(charged) {
		t.Error("charged benchmark packet IsUDPGSO = false, want true")
	}
	if charged.GSOOptions.UDPWrite == nil {
		t.Error("charged benchmark packet lost UDP write metadata")
	}
}

func BenchmarkPendingUDPWriteEnqueueDistinct256(b *testing.B) {
	for _, test := range []struct {
		name    string
		charged bool
	}{
		{name: "ordinary", charged: false},
		{name: "gso", charged: true},
	} {
		b.Run(test.name, func(b *testing.B) {
			s, route, queue := newPendingUDPWriteTestRoute(b, 1500)
			defer s.Destroy()
			defer route.Release()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				for j := 0; j < maxPendingPacketsPerResolution; j++ {
					released := 0
					pkt := newPendingUDPWriteBenchmarkPacket(test.charged, &released)
					if err := queue.enqueue(route, pkt); err != nil {
						b.Fatalf("enqueue %d: %v", j, err)
					}
					pkt.DecRef()
				}
				queue.cancel()
			}
		})
	}
}

func BenchmarkPendingUDPWriteEnqueueOverflow(b *testing.B) {
	for _, test := range []struct {
		name    string
		charged bool
	}{
		{name: "ordinary", charged: false},
		{name: "gso", charged: true},
	} {
		b.Run(test.name, func(b *testing.B) {
			s, route, queue := newPendingUDPWriteTestRoute(b, 1500)
			defer s.Destroy()
			defer route.Release()
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				for j := 0; j <= maxPendingPacketsPerResolution; j++ {
					released := 0
					pkt := newPendingUDPWriteBenchmarkPacket(test.charged, &released)
					if err := queue.enqueue(route, pkt); err != nil {
						b.Fatalf("enqueue %d: %v", j, err)
					}
					pkt.DecRef()
				}
				queue.cancel()
			}
		})
	}
}

func TestMergedUDPWriteResultsChargeAllOwners(t *testing.T) {
	first := NewPacketBuffer(PacketBufferOptions{})
	second := NewPacketBuffer(PacketBufferOptions{})
	first.GSOOptions.UDPWriteForWrite().WriteResult = &UDPWriteResult{SendBufferCharge: 1000}
	second.GSOOptions.UDPWriteForWrite().WriteResult = &UDPWriteResult{SendBufferCharge: 2000}
	first.GSOOptions.UDPWriteForWrite().WriteResultPendingClone = true
	second.GSOOptions.UDPWriteForWrite().WriteResultPendingClone = true
	MergeFragment(first, second)
	second.DecRef()

	queue := &packetsPendingLinkResolution{}
	queue.init(nil)
	ch := make(chan struct{})
	packets := []pendingPacket{{pkt: first}}
	queue.mu.Lock()
	got := queue.queueRetainedBytesLocked(ch, packets)
	queue.mu.Unlock()
	want := first.MemSize() + 3000
	if got != want {
		t.Errorf("merged queue charge = %d, want both owners %d", got, want)
	}
	queue.cancel()
}

func TestMergedUDPWriteRetainedParentCharges(t *testing.T) {
	first := NewPacketBuffer(PacketBufferOptions{})
	second := NewPacketBuffer(PacketBufferOptions{})
	result := &UDPWriteResult{SendBufferCharge: 1000}
	first.GSOOptions.UDPWriteForWrite().WriteResult = result
	second.GSOOptions.UDPWriteForWrite().WriteResult = result
	first.GSOOptions.UDPWriteForWrite().WriteResultPendingClone = true
	second.GSOOptions.UDPWriteForWrite().WriteResultPendingClone = true
	first.GSOOptions.UDPWriteForWrite().WriteResultRetainedParentMemSize = 100
	second.GSOOptions.UDPWriteForWrite().WriteResultRetainedParentMemSize = 200
	MergeFragment(first, second)
	second.DecRef()

	queue := &packetsPendingLinkResolution{}
	queue.init(nil)
	ch := make(chan struct{})
	packets := []pendingPacket{{pkt: first}}
	queue.mu.Lock()
	got := queue.queueRetainedBytesLocked(ch, packets)
	queue.mu.Unlock()
	want := first.MemSize() + 1000 + 300
	if got != want {
		t.Errorf("merged queue charge = %d, want all retained parents %d", got, want)
	}
	queue.cancel()
}

func TestMergedUDPWriteCloneRetainsLaterOwnerWithNilFirstResult(t *testing.T) {
	released := 0
	first := NewPacketBuffer(PacketBufferOptions{})
	second := NewPacketBuffer(PacketBufferOptions{
		OnRelease: func() {
			released++
		},
	})
	second.GSOOptions.UDPWriteForWrite().WriteResult = &UDPWriteResult{SendBufferCharge: 1000}
	MergeFragment(first, second)
	second.DecRef()
	clone := CloneForUDPWrite(first)

	first.DecRef()
	if released != 0 {
		t.Errorf("later owner released with clone still live = %d, want 0", released)
	}
	clone.DecRef()
	if released != 1 {
		t.Errorf("later owner release after clone release = %d, want 1", released)
	}
}

func TestRestoreMergedUDPWriteResultsReleasesAllOwners(t *testing.T) {
	s := New(Options{})
	defer s.Destroy()
	firstOwner := &restoreChargeEndpoint{}
	secondOwner := &restoreChargeEndpoint{}
	firstResult := NewUDPWriteResultForEndpointStats(&firstOwner.stats)
	firstResult.WriteOwner = firstOwner
	firstResult.SendBufferCharge = 1000
	secondResult := NewUDPWriteResultForEndpointStats(&secondOwner.stats)
	secondResult.WriteOwner = secondOwner
	secondResult.SendBufferCharge = 2000
	first := NewPacketBuffer(PacketBufferOptions{})
	first.GSOOptions.UDPWriteForWrite().WriteResult = firstResult
	second := NewPacketBuffer(PacketBufferOptions{})
	second.GSOOptions.UDPWriteForWrite().WriteResult = secondResult
	MergeFragment(first, second)
	second.DecRef()

	pending := [][]pendingPacket{{{pkt: first}}}
	restoreState := newUDPWriteRestoreState(pending)
	s.restoreUDPWriteResults(pending[0], restoreState)
	if len(firstOwner.charges) != 1 || firstOwner.charges[0] != 1000 {
		t.Errorf("first restored charges = %v, want [1000]", firstOwner.charges)
	}
	if len(secondOwner.charges) != 1 || secondOwner.charges[0] != 2000 {
		t.Errorf("second restored charges = %v, want [2000]", secondOwner.charges)
	}
	first.DecRef()
	if firstOwner.releases != 1 || secondOwner.releases != 1 {
		t.Errorf("releases after merged packet release = first %d, second %d, want 1 each", firstOwner.releases, secondOwner.releases)
	}
}

func TestUDPWriteResultMetadataDoesNotGrow(t *testing.T) {
	const (
		fanout = 8
		hops   = 5
	)
	pkt := NewPacketBuffer(PacketBufferOptions{})
	pkt.GSOOptions.UDPWriteForWrite().WriteResult = NewUDPWriteResult()
	for hop := 1; hop <= hops; hop++ {
		out := CloneForUDPWrite(pkt)
		for i := 1; i < fanout; i++ {
			frag := CloneForUDPWrite(pkt)
			MergeFragment(out, frag)
			frag.DecRef()
		}
		pkt.DecRef()
		pkt = out
		if got := 1 + len(pkt.GSOOptions.UDPWriteForRead().AdditionalWriteResults); got != 1 {
			t.Fatalf("hop %d: write-result pointers = %d, want 1", hop, got)
		}
	}
	pkt.DecRef()
}

func TestPendingOrdinaryFullMTURetainsCountLimit(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
	defer s.Destroy()
	defer route.Release()
	packets := make([]*PacketBuffer, 0, maxPendingPacketsPerResolution)
	for i := 0; i < maxPendingPacketsPerResolution; i++ {
		pkt := NewPacketBuffer(PacketBufferOptions{Payload: buffer.MakeWithData(make([]byte, 1500))})
		pkt.NetworkProtocolNumber = fwdTestNetNumber
		packets = append(packets, pkt)
		if err := queue.enqueue(route, pkt); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}
	queue.mu.Lock()
	remaining := 0
	for _, pending := range queue.mu.packets {
		remaining += len(pending)
	}
	queue.mu.Unlock()
	queue.cancel()
	for _, pkt := range packets {
		pkt.DecRef()
	}
	if remaining != maxPendingPacketsPerResolution {
		t.Errorf("ordinary full-MTU pending packets = %d, want %d", remaining, maxPendingPacketsPerResolution)
	}
}

func TestPendingEvictionDropsWholeOlderAggregate(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 128)
	defer s.Destroy()
	defer route.Release()
	releasedA := 0
	releasedB := 0
	aggregateA := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 128, 1, 128, &releasedA)
	aggregateB := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 1, 1, 1, &releasedB)
	aggregateA.NetworkProtocolNumber = header.IPv4ProtocolNumber
	aggregateB.NetworkProtocolNumber = header.IPv4ProtocolNumber
	segmentsA := SegmentUDPGSO(aggregateA)
	segmentsB := SegmentUDPGSO(aggregateB)
	for _, segment := range append(segmentsA, segmentsB...) {
		segment.NetworkProtocolNumber = fwdTestNetNumber
		if err := queue.enqueue(route, segment); err != nil {
			t.Fatalf("enqueue: %v", err)
		}
		segment.DecRef()
	}
	resultA := aggregateA.GSOOptions.UDPWriteForRead().WriteResult
	resultB := aggregateB.GSOOptions.UDPWriteForRead().WriteResult
	queue.mu.Lock()
	remainingA := 0
	remainingB := 0
	for _, pending := range queue.mu.packets {
		for _, p := range pending {
			switch p.pkt.GSOOptions.UDPWriteForRead().WriteResult {
			case resultA:
				remainingA++
			case resultB:
				remainingB++
			}
		}
	}
	queue.mu.Unlock()
	queue.cancel()
	aggregateA.DecRef()
	aggregateB.DecRef()
	if remainingA != 0 || remainingB != len(segmentsB) {
		t.Errorf("after eviction older A segments = %d of %d, newest B segments = %d of %d, want 0 and %d", remainingA, len(segmentsA), remainingB, len(segmentsB), len(segmentsB))
	}
	if releasedA != 1 || releasedB != 1 {
		t.Errorf("releases after cleanup = A %d, B %d, want 1 each", releasedA, releasedB)
	}
}

func TestPendingEvictionDoesNotReadReleasedOldest(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
	defer s.Destroy()
	defer route.Release()
	releasedA := 0
	releasedB := 0
	aggregateA := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 128, 1, 128, &releasedA)
	aggregateB := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 1, 1, 1, &releasedB)
	aggregateA.NetworkProtocolNumber = header.IPv4ProtocolNumber
	aggregateB.NetworkProtocolNumber = header.IPv4ProtocolNumber
	segmentsA := SegmentUDPGSO(aggregateA)
	segmentsB := SegmentUDPGSO(aggregateB)
	for _, segment := range segmentsA {
		segment.NetworkProtocolNumber = fwdTestNetNumber
		if err := queue.enqueue(route, segment); err != nil {
			t.Fatalf("enqueue A: %v", err)
		}
		segment.DecRef()
	}
	resultA := aggregateA.GSOOptions.UDPWriteForRead().WriteResult
	resultB := aggregateB.GSOOptions.UDPWriteForRead().WriteResult
	queue.mu.Lock()
	for _, pending := range queue.mu.packets {
		oldest := pending[0].pkt
		previousRelease := oldest.onRelease
		oldest.onRelease = func() {
			if previousRelease != nil {
				previousRelease()
			}
			oldest.GSOOptions.UDPWriteForWrite().WriteResult = resultB
		}
	}
	queue.mu.Unlock()
	s.mu.Lock()
	s.nics[1].NetworkLinkEndpoint.SetMTU(64)
	s.mu.Unlock()
	segmentsB[0].NetworkProtocolNumber = fwdTestNetNumber
	if err := queue.enqueue(route, segmentsB[0]); err != nil {
		t.Fatalf("enqueue B: %v", err)
	}
	segmentsB[0].DecRef()
	queue.mu.Lock()
	remaining := make(map[*UDPWriteResult]int)
	for _, pending := range queue.mu.packets {
		for _, p := range pending {
			remaining[p.pkt.GSOOptions.UDPWriteForRead().WriteResult]++
		}
	}
	queue.mu.Unlock()
	queue.cancel()
	aggregateA.DecRef()
	aggregateB.DecRef()
	if remaining[resultA] != 0 || remaining[resultB] != 1 {
		t.Errorf("after eviction retained A %d, B %d, want 0, 1", remaining[resultA], remaining[resultB])
	}
	if releasedA != 1 || releasedB != 1 {
		t.Errorf("releases after cleanup = A %d, B %d, want 1 each", releasedA, releasedB)
	}
}

func TestPendingEvictionDropsInterleavedOlderAggregate(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
	defer s.Destroy()
	defer route.Release()
	releasedA := 0
	releasedB := 0
	releasedC := 0
	aggregateA := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 128, 1, 128, &releasedA)
	aggregateB := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 1, 1, 1, &releasedB)
	aggregateC := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 1, 1, 1, &releasedC)
	aggregateA.NetworkProtocolNumber = header.IPv4ProtocolNumber
	aggregateB.NetworkProtocolNumber = header.IPv4ProtocolNumber
	aggregateC.NetworkProtocolNumber = header.IPv4ProtocolNumber
	segmentsA := SegmentUDPGSO(aggregateA)
	segmentsB := SegmentUDPGSO(aggregateB)
	segmentsC := SegmentUDPGSO(aggregateC)
	ordered := append([]*PacketBuffer{}, segmentsA[:len(segmentsA)/2]...)
	ordered = append(ordered, segmentsB[0])
	ordered = append(ordered, segmentsA[len(segmentsA)/2:]...)
	for _, segment := range ordered {
		segment.NetworkProtocolNumber = fwdTestNetNumber
		if err := queue.enqueue(route, segment); err != nil {
			t.Fatalf("enqueue before eviction: %v", err)
		}
		segment.DecRef()
	}
	s.mu.Lock()
	s.nics[1].NetworkLinkEndpoint.SetMTU(128)
	s.mu.Unlock()
	segmentsC[0].NetworkProtocolNumber = fwdTestNetNumber
	if err := queue.enqueue(route, segmentsC[0]); err != nil {
		t.Fatalf("enqueue triggering eviction: %v", err)
	}
	segmentsC[0].DecRef()
	resultA := aggregateA.GSOOptions.UDPWriteForRead().WriteResult
	resultB := aggregateB.GSOOptions.UDPWriteForRead().WriteResult
	resultC := aggregateC.GSOOptions.UDPWriteForRead().WriteResult
	queue.mu.Lock()
	remaining := make(map[*UDPWriteResult]int)
	for _, pending := range queue.mu.packets {
		for _, p := range pending {
			remaining[p.pkt.GSOOptions.UDPWriteForRead().WriteResult]++
		}
	}
	queue.mu.Unlock()
	queue.cancel()
	aggregateA.DecRef()
	aggregateB.DecRef()
	aggregateC.DecRef()
	if remaining[resultA] != 0 || remaining[resultB] != 1 || remaining[resultC] != 1 {
		t.Errorf("interleaved eviction retained A %d, B %d, C %d, want 0, 1, 1", remaining[resultA], remaining[resultB], remaining[resultC])
	}
	if releasedA != 1 || releasedB != 1 || releasedC != 1 {
		t.Errorf("releases after cleanup = A %d, B %d, C %d, want 1 each", releasedA, releasedB, releasedC)
	}
}

func TestPendingEvictionDropsLaterSegmentsOfEvictedAggregate(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 128)
	defer s.Destroy()
	defer route.Release()
	releasedA := 0
	releasedB := 0
	aggregateA := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 128, 1, 128, &releasedA)
	aggregateB := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 1, 1, 1, &releasedB)
	aggregateA.NetworkProtocolNumber = header.IPv4ProtocolNumber
	aggregateB.NetworkProtocolNumber = header.IPv4ProtocolNumber
	segmentsA := SegmentUDPGSO(aggregateA)
	segmentsB := SegmentUDPGSO(aggregateB)
	for _, segment := range segmentsA[:100] {
		segment.NetworkProtocolNumber = fwdTestNetNumber
		if err := queue.enqueue(route, segment); err != nil {
			t.Fatalf("enqueue initial A segment: %v", err)
		}
		segment.DecRef()
	}
	segmentsB[0].NetworkProtocolNumber = fwdTestNetNumber
	if err := queue.enqueue(route, segmentsB[0]); err != nil {
		t.Fatalf("enqueue B: %v", err)
	}
	segmentsB[0].DecRef()
	for i, segment := range segmentsA[100:] {
		segment.NetworkProtocolNumber = fwdTestNetNumber
		err := queue.enqueue(route, segment)
		segment.DecRef()
		if err != nil {
			t.Fatalf("enqueue later A segment %d: %v", i, err)
		}
	}
	resultA := aggregateA.GSOOptions.UDPWriteForRead().WriteResult
	resultB := aggregateB.GSOOptions.UDPWriteForRead().WriteResult
	queue.mu.Lock()
	remaining := make(map[*UDPWriteResult]int)
	for _, pending := range queue.mu.packets {
		for _, p := range pending {
			remaining[p.pkt.GSOOptions.UDPWriteForRead().WriteResult]++
		}
	}
	queue.mu.Unlock()
	queue.cancel()
	aggregateA.DecRef()
	aggregateB.DecRef()
	if remaining[resultA] != 0 || remaining[resultB] != 1 {
		t.Errorf("after later A segments retained A %d, B %d, want 0, 1", remaining[resultA], remaining[resultB])
	}
	if releasedA != 1 || releasedB != 1 {
		t.Errorf("releases after cleanup = A %d, B %d, want 1 each", releasedA, releasedB)
	}
}

func TestPendingAggregateBeyondPacketLimitEvictsAggregate(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 128)
	defer s.Destroy()
	defer route.Release()
	released := 0
	aggregate := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 1, 1, 1, &released)
	for i := 0; i <= maxPendingPacketsPerResolution; i++ {
		pkt := CloneForUDPWrite(aggregate)
		pkt.NetworkProtocolNumber = fwdTestNetNumber
		if err := queue.enqueue(route, pkt); err != nil {
			t.Fatalf("enqueue dependent packet %d: %v", i, err)
		}
		pkt.DecRef()
	}
	queue.mu.Lock()
	remaining := 0
	for _, pending := range queue.mu.packets {
		remaining += len(pending)
	}
	queue.mu.Unlock()
	queue.cancel()
	aggregate.DecRef()
	if remaining != 0 {
		t.Errorf("dependent pending packets = %d, want 0 after the aggregate exceeds the packet limit", remaining)
	}
	if released != 1 {
		t.Errorf("aggregate releases = %d, want 1", released)
	}
}

func TestPendingSegmentedEvictionDropsOversizedNewestAggregate(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 128)
	defer s.Destroy()
	defer route.Release()
	released := 0
	aggregate := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &released)
	aggregate.NetworkProtocolNumber = header.IPv4ProtocolNumber
	segments := SegmentUDPGSO(aggregate)
	for _, segment := range segments {
		segment.NetworkProtocolNumber = fwdTestNetNumber
		if err := queue.enqueue(route, segment); err != nil {
			t.Fatalf("enqueue segment: %v", err)
		}
		segment.DecRef()
	}
	queue.mu.Lock()
	remaining := 0
	for _, pending := range queue.mu.packets {
		remaining += len(pending)
	}
	queue.mu.Unlock()
	queue.cancel()
	aggregate.DecRef()
	if remaining != 0 {
		t.Errorf("pending segments for oversized newest write = %d, want 0", remaining)
	}
	if released != 1 {
		t.Errorf("aggregate releases after cleanup = %d, want 1", released)
	}
}

func TestPendingRestoreChargeIndependentOfPacketOrder(t *testing.T) {
	for _, test := range []struct {
		name            string
		standaloneFirst bool
	}{
		{name: "intactFirst"},
		{name: "standaloneFirst", standaloneFirst: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			released := 0
			original := makeUDPGSOTestPacket(header.IPv4ProtocolNumber, make([]byte, 200), 100, &released)
			result := NewUDPWriteResultForEndpointStats(&tcpip.TransportEndpointStats{})
			result.SendBufferCharge = 60000
			original.GSOOptions.UDPWriteForWrite().WriteResult = result
			segments := SegmentUDPGSO(original)
			packets := []*PacketBuffer{original, segments[0]}
			if test.standaloneFirst {
				packets[0], packets[1] = packets[1], packets[0]
			}
			var saved bytes.Buffer
			if _, err := state.Save(context.Background(), &saved, &packets); err != nil {
				t.Fatalf("state.Save: %v", err)
			}
			var restored []*PacketBuffer
			if _, err := state.Load(context.Background(), &saved, &restored); err != nil {
				t.Fatalf("state.Load: %v", err)
			}
			if len(restored) != 2 {
				t.Fatalf("restored packet count = %d, want 2", len(restored))
			}
			if restored[0].GSOOptions.UDPWriteForRead().WriteResult != restored[1].GSOOptions.UDPWriteForRead().WriteResult {
				t.Fatal("restored packets do not share a write result")
			}
			var intact, standalone *PacketBuffer
			for _, pkt := range restored {
				if IsUDPGSO(pkt) {
					intact = pkt
				} else {
					standalone = pkt
				}
			}
			if intact == nil || standalone == nil {
				t.Fatal("round trip did not produce one intact aggregate and one standalone segment")
			}
			queue := &packetsPendingLinkResolution{}
			queue.init(nil)
			ch := make(chan struct{})
			pending := []pendingPacket{{pkt: restored[0]}, {pkt: restored[1]}}
			queue.mu.Lock()
			queue.mu.packets[ch] = pending
			got := queue.queueRetainedBytesLocked(ch, pending)
			queue.mu.Unlock()
			restoredResult := restored[0].GSOOptions.UDPWriteForRead().WriteResult
			want := int(restoredResult.SendBufferCharge) + standalone.MemSize() + intact.MemSize() - int(intact.Data().Size())
			if got != want {
				t.Errorf("restored retained bytes = %d, want %d, overcharge = %d", got, want, got-want)
			}
			queue.cancel()
			original.DecRef()
			for _, segment := range segments {
				segment.DecRef()
			}
		})
	}
}

func TestPendingEvictionRemovesMergedOwners(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
	defer s.Destroy()
	defer route.Release()
	releasedA := 0
	releasedB := 0
	releasedC := 0
	aggregateA := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &releasedA)
	aggregateB := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 1, 1, 1, &releasedB)
	aggregateC := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 1, 1, 1, &releasedC)
	resultB := aggregateB.GSOOptions.UDPWriteForRead().WriteResult
	mergedB := CloneForUDPWrite(aggregateB)
	MergeFragment(aggregateA, mergedB)
	mergedB.DecRef()
	for _, pkt := range []*PacketBuffer{aggregateA, aggregateB} {
		if err := queue.enqueue(route, pkt); err != nil {
			t.Fatalf("enqueue before eviction: %v", err)
		}
	}
	s.mu.Lock()
	s.nics[1].NetworkLinkEndpoint.SetMTU(128)
	s.mu.Unlock()
	if err := queue.enqueue(route, aggregateC); err != nil {
		t.Fatalf("enqueue triggering eviction: %v", err)
	}
	remainingB := 0
	queue.mu.Lock()
	for _, pending := range queue.mu.packets {
		for _, p := range pending {
			ForEachUDPWriteResult(p.pkt, func(result *UDPWriteResult) {
				if result == resultB {
					remainingB++
				}
			})
		}
	}
	queue.mu.Unlock()
	evictedB := pendingUDPWriteResultEvicted(resultB)
	queue.cancel()
	aggregateA.DecRef()
	aggregateB.DecRef()
	aggregateC.DecRef()
	if !evictedB {
		t.Error("merged owner was not marked evicted")
	}
	if remainingB != 0 {
		t.Errorf("eviction left %d packets carrying the merged owner, want 0", remainingB)
	}
}

func TestPendingEvictionRemovesTransitiveMergedOwners(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
	defer s.Destroy()
	defer route.Release()
	releasedA := 0
	releasedB := 0
	releasedC := 0
	releasedD := 0
	aggregateA := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &releasedA)
	aggregateB := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 1, 1, 1, &releasedB)
	aggregateC := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 1, 1, 1, &releasedC)
	aggregateD := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 1, 1, 1, &releasedD)
	resultB := aggregateB.GSOOptions.UDPWriteForRead().WriteResult
	resultC := aggregateC.GSOOptions.UDPWriteForRead().WriteResult
	mergedB := CloneForUDPWrite(aggregateB)
	MergeFragment(aggregateA, mergedB)
	mergedB.DecRef()
	mergedC := CloneForUDPWrite(aggregateC)
	MergeFragment(aggregateB, mergedC)
	mergedC.DecRef()
	for _, pkt := range []*PacketBuffer{aggregateA, aggregateB, aggregateC} {
		if err := queue.enqueue(route, pkt); err != nil {
			t.Fatalf("enqueue before eviction: %v", err)
		}
	}
	s.mu.Lock()
	s.nics[1].NetworkLinkEndpoint.SetMTU(128)
	s.mu.Unlock()
	if err := queue.enqueue(route, aggregateD); err != nil {
		t.Fatalf("enqueue triggering eviction: %v", err)
	}
	remaining := make(map[*UDPWriteResult]int)
	queue.mu.Lock()
	for _, pending := range queue.mu.packets {
		for _, p := range pending {
			ForEachUDPWriteResult(p.pkt, func(result *UDPWriteResult) {
				remaining[result]++
			})
		}
	}
	queue.mu.Unlock()
	evictedB := pendingUDPWriteResultEvicted(resultB)
	evictedC := pendingUDPWriteResultEvicted(resultC)
	queue.cancel()
	aggregateA.DecRef()
	aggregateB.DecRef()
	aggregateC.DecRef()
	aggregateD.DecRef()
	if !evictedB || !evictedC {
		t.Errorf("transitive owner eviction flags = B %t, C %t, want both true", evictedB, evictedC)
	}
	if remaining[resultB] != 0 || remaining[resultC] != 0 {
		t.Errorf("transitive eviction left B %d and C %d packets, want both 0", remaining[resultB], remaining[resultC])
	}
}

func TestPendingEvictionRetainsNewestMergedOwners(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
	defer s.Destroy()
	defer route.Release()
	releasedA := 0
	releasedB := 0
	releasedC := 0
	aggregateA := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 1000, 1000, 1000, &releasedA)
	aggregateB := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 60000, 1000, 60000, &releasedB)
	aggregateC := newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 1, 1, 1, &releasedC)
	resultA := aggregateA.GSOOptions.UDPWriteForRead().WriteResult
	resultB := aggregateB.GSOOptions.UDPWriteForRead().WriteResult
	resultC := aggregateC.GSOOptions.UDPWriteForRead().WriteResult
	mergedC := CloneForUDPWrite(aggregateC)
	MergeFragment(aggregateA, mergedC)
	mergedC.DecRef()
	for _, pkt := range []*PacketBuffer{aggregateA, aggregateB} {
		if err := queue.enqueue(route, pkt); err != nil {
			t.Fatalf("enqueue before eviction: %v", err)
		}
	}
	s.mu.Lock()
	s.nics[1].NetworkLinkEndpoint.SetMTU(128)
	s.mu.Unlock()
	if err := queue.enqueue(route, aggregateC); err != nil {
		t.Fatalf("enqueue triggering eviction: %v", err)
	}
	remaining := make(map[*UDPWriteResult]int)
	queue.mu.Lock()
	for _, pending := range queue.mu.packets {
		for _, p := range pending {
			ForEachUDPWriteResult(p.pkt, func(result *UDPWriteResult) {
				remaining[result]++
			})
		}
	}
	queue.mu.Unlock()
	evictedA := pendingUDPWriteResultEvicted(resultA)
	evictedB := pendingUDPWriteResultEvicted(resultB)
	evictedC := pendingUDPWriteResultEvicted(resultC)
	queue.cancel()
	aggregateA.DecRef()
	aggregateB.DecRef()
	aggregateC.DecRef()
	if evictedA || evictedC {
		t.Errorf("newest component eviction flags = A %t, C %t, want both false", evictedA, evictedC)
	}
	if !evictedB {
		t.Error("unrelated older owner was not marked evicted")
	}
	if remaining[resultB] != 0 {
		t.Errorf("eviction left %d packets for unrelated older owner, want 0", remaining[resultB])
	}
	if remaining[resultA] == 0 || remaining[resultC] == 0 {
		t.Errorf("newest component remaining owners = A %d, C %d, want both present", remaining[resultA], remaining[resultC])
	}
}

func TestPendingTransitiveNewestComponentEvictionEnforcesQueueBounds(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
	defer s.Destroy()
	defer route.Release()
	const packetCount = maxPendingPacketsPerResolution + 1
	released := make([]int, packetCount+1)
	aggregates := make([]*PacketBuffer, packetCount+1)
	for i := range aggregates {
		aggregates[i] = newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 1, 1, 60000, &released[i])
	}
	defer func() {
		for _, aggregate := range aggregates {
			aggregate.DecRef()
		}
	}()
	for i := 0; i < packetCount; i++ {
		pkt := CloneForUDPWrite(aggregates[i])
		next := CloneForUDPWrite(aggregates[i+1])
		MergeFragment(pkt, next)
		next.DecRef()
		if err := queue.enqueue(route, pkt); err != nil {
			t.Fatalf("enqueue linked packet %d: %v", i, err)
		}
		pkt.DecRef()
	}
	remaining := 0
	queue.mu.Lock()
	for _, pending := range queue.mu.packets {
		remaining += len(pending)
	}
	queue.mu.Unlock()
	_, retainedBytes := pendingUDPWriteTestRetainedBytes(queue)
	queue.cancel()
	if remaining != 0 || retainedBytes != 0 {
		t.Fatalf("linked newest component retained %d packets and %d bytes, want both 0 within the queue limits", remaining, retainedBytes)
	}
}

func TestRestoreDuplicatePacketReleasesCharge(t *testing.T) {
	s := New(Options{})
	defer s.Destroy()
	owner := &restoreChargeEndpoint{}
	pkt := NewPacketBuffer(PacketBufferOptions{})
	pkt.IncRef()
	packets := []*PacketBuffer{pkt, pkt}
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, &packets); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	var restored []*PacketBuffer
	if _, err := state.Load(context.Background(), &saved, &restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	pkt.DecRef()
	pkt.DecRef()
	if len(restored) != 2 {
		t.Fatalf("restored packet count = %d, want 2", len(restored))
	}
	if restored[0] != restored[1] {
		restored[0].DecRef()
		restored[1].DecRef()
		t.Fatal("restored duplicate entries have distinct pointers")
	}
	result := NewUDPWriteResultForEndpointStats(&owner.stats)
	result.WriteOwner = owner
	result.SendBufferCharge = 1000
	restored[0].GSOOptions.UDPWriteForWrite().WriteResult = result
	pending := [][]pendingPacket{{{pkt: restored[0]}, {pkt: restored[1]}}}
	restoreState := newUDPWriteRestoreState(pending)
	s.restoreUDPWriteResults(pending[0], restoreState)
	if len(owner.charges) != 1 || owner.charges[0] != 1000 {
		t.Fatalf("restored charges = %v, want [1000]", owner.charges)
	}
	restored[0].DecRef()
	restored[1].DecRef()
	if owner.releases != 1 {
		t.Errorf("owner releases = %d, want 1", owner.releases)
	}
}

func TestOrdinaryOverflowSkipsComponentBuilder(t *testing.T) {
	s, route, queue := newPendingUDPWriteTestRoute(t, 1500)
	defer s.Destroy()
	defer route.Release()
	defer queue.cancel()
	calls := 0
	pendingUDPWriteComponentsHook = func(int, int) { calls++ }
	defer func() { pendingUDPWriteComponentsHook = nil }()
	pendingCount := func() int {
		queue.mu.Lock()
		defer queue.mu.Unlock()
		count := 0
		for _, packets := range queue.mu.packets {
			count += len(packets)
		}
		return count
	}
	for i := 0; i < maxPendingPacketsPerResolution+2; i++ {
		pkt := NewPacketBuffer(PacketBufferOptions{Payload: buffer.MakeWithData([]byte{byte(i)})})
		pkt.NetworkProtocolNumber = fwdTestNetNumber
		if err := queue.enqueue(route, pkt); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
		pkt.DecRef()
		if got, want := pendingCount(), min(i+1, maxPendingPacketsPerResolution); got != want {
			t.Fatalf("pending packets after enqueue %d = %d, want %d", i, got, want)
		}
	}
	if calls != 0 {
		t.Fatalf("component builder calls for wholly ordinary packets = %d, want 0", calls)
	}

	released := 0
	for i := 0; i <= maxPendingPacketsPerResolution; i++ {
		var pkt *PacketBuffer
		if i == 0 {
			pkt = newPendingUDPWriteTestAggregate(&restoreChargeEndpoint{}, 1200, 300, 1, &released)
		} else {
			pkt = NewPacketBuffer(PacketBufferOptions{Payload: buffer.MakeWithData([]byte{byte(i)})})
			pkt.NetworkProtocolNumber = fwdTestNetNumber
		}
		if err := queue.enqueue(route, pkt); err != nil {
			t.Fatalf("mixed enqueue %d: %v", i, err)
		}
		pkt.DecRef()
	}
	if calls == 0 {
		t.Fatal("mixed ownership did not use the full component builder")
	}
	if got := pendingCount(); got != maxPendingPacketsPerResolution {
		t.Fatalf("pending packets after mixed overflow = %d, want %d", got, maxPendingPacketsPerResolution)
	}
}

func TestUDPWriteResultSaveDuringEviction(t *testing.T) {
	result := NewUDPWriteResult()
	pkt := NewPacketBuffer(PacketBufferOptions{})
	pkt.GSOOptions.UDPWriteForWrite().WriteResult = result
	defer pkt.DecRef()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100000; i++ {
			markPendingUDPWriteEvicted(pkt, pendingLinkResolutionDestination{id: uint64(i%128 + 1)})
		}
	}()
	defer func() { <-done }()
	saves := 0
	for i := 0; i < 2000; i++ {
		select {
		case <-done:
			i = 2000
			continue
		default:
		}
		var saved bytes.Buffer
		if _, err := state.Save(context.Background(), &saved, result); err != nil {
			t.Fatalf("state.Save: %v", err)
		}
		saves++
	}
	if saves == 0 {
		t.Fatal("test completed without saving the result")
	}
}

func TestOrdinaryPacketEvictionQuerySkipsGlobalMutex(t *testing.T) {
	pkt := NewPacketBuffer(PacketBufferOptions{})
	defer pkt.DecRef()
	pendingLinkResolutionEvictionsMu.Lock()
	done := make(chan struct{})
	go func() {
		pendingUDPWriteEvicted(pkt, pendingLinkResolutionDestination{})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(50 * time.Millisecond):
		pendingLinkResolutionEvictionsMu.Unlock()
		t.Fatal("ordinary packet query blocked on the global mutex")
	}
	pendingLinkResolutionEvictionsMu.Unlock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("ordinary packet query remained blocked after unlock")
	}
}

func TestCapacityCancellationEvictsWholeUDPWrite(t *testing.T) {
	s, firstRoute, queue := newPendingUDPWriteTestRoute(t, 1500)
	defer s.Destroy()
	routes := []*Route{firstRoute}
	defer func() {
		for _, route := range routes {
			route.Release()
		}
	}()
	owner := &restoreChargeEndpoint{}
	released := 0
	aggregate := newPendingUDPWriteTestAggregate(owner, 2, 1, 2, &released)
	defer aggregate.DecRef()
	aggregate.NetworkProtocolNumber = header.IPv4ProtocolNumber
	segments := SegmentUDPGSO(aggregate)
	if len(segments) != 2 {
		t.Fatalf("SegmentUDPGSO returned %d segments, want 2", len(segments))
	}
	failures := make(chan struct{}, 1)
	fwdTestLinkResolutionFailureHook = func(*PacketBuffer) {
		failures <- struct{}{}
	}
	defer func() { fwdTestLinkResolutionFailureHook = nil }()
	defer func() {
		for _, segment := range segments {
			segment.DecRef()
		}
	}()
	segments[0].NetworkProtocolNumber = fwdTestNetNumber
	if err := queue.enqueue(firstRoute, segments[0]); err != nil {
		t.Fatalf("enqueue first segment: %v", err)
	}
	for i := 1; i <= maxPendingResolutions; i++ {
		route, err := s.FindRoute(0, tcpip.Address{}, tcpip.AddrFrom4([4]byte{3, 0, 0, byte(i)}), fwdTestNetNumber, false /* multicastLoop */)
		if err != nil {
			t.Fatalf("FindRoute(%d): %v", i, err)
		}
		routes = append(routes, route)
		pkt := NewPacketBuffer(PacketBufferOptions{})
		pkt.NetworkProtocolNumber = fwdTestNetNumber
		if err := queue.enqueue(route, pkt); err != nil {
			pkt.DecRef()
			t.Fatalf("enqueue destination %d: %v", i, err)
		}
		pkt.DecRef()
	}
	select {
	case <-failures:
	case <-time.After(time.Second):
		t.Fatal("capacity-cancelled packet did not reach HandleLinkResolutionFailure")
	}
	destination := queue.destination(firstRoute.Fields())
	result := aggregate.GSOOptions.UDPWriteForRead().WriteResult
	if !pendingUDPWriteEvicted(segments[0], destination) {
		t.Error("capacity-cancelled write has no eviction tombstone")
	}
	segments[1].NetworkProtocolNumber = fwdTestNetNumber
	if err := queue.enqueue(firstRoute, segments[1]); err != nil {
		t.Fatalf("enqueue later segment: %v", err)
	}
	queue.mu.Lock()
	remaining := 0
	for _, pending := range queue.mu.packets {
		for _, p := range pending {
			if p.pkt.GSOOptions.UDPWriteForRead().WriteResult == result {
				remaining++
			}
		}
	}
	queue.mu.Unlock()
	if remaining != 0 {
		t.Errorf("later segments retained after capacity cancellation = %d, want 0", remaining)
	}
	queue.cancel()
}
