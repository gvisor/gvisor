// Copyright 2021 The gVisor Authors.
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

package qdisc_test

import (
	"math/rand"
	"os"
	"reflect"
	"runtime"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/qdisc/fifo"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

var _ stack.LinkWriter = (*countWriter)(nil)

// countWriter implements LinkWriter.
type countWriter struct {
	mu sync.Mutex

	// +checklocks:mu
	packetsWritten int

	// packetsWanted and done are initialized before publication to the dispatcher.
	packetsWanted int
	done          chan struct{}
}

// +checklocksexclude:cw.mu
func (cw *countWriter) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	cw.packetsWritten += pkts.Len()
	// Opt out of using the done channel if packetsWanted is not set.
	if cw.packetsWanted > 0 && cw.packetsWritten == cw.packetsWanted {
		close(cw.done)
	}
	return pkts.Len(), nil
}

// In b/209690936, fast simultaneous writes on qdisc will cause panics. This test
// reproduces the behavior shown in that bug.
func TestFastSimultaneousWrites(t *testing.T) {
	lower := &countWriter{}
	linkEP := fifo.New(lower, 16, 1000)

	v := make([]byte, 1)

	// Simulate many simultaneous writes from various goroutines, similar to TCP's sendTCPBatch().
	nWriters := 100
	nWrites := 100
	var wg sync.WaitGroup
	for i := 0; i < nWriters; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < nWrites; j++ {
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
					Payload: buffer.MakeWithData(v),
				})
				pkt.Hash = rand.Uint32()
				linkEP.WritePacket(pkt)
				pkt.DecRef()
			}
		}()
	}
	wg.Wait()
	linkEP.Close()
}

func TestWritePacketRetainedParentBound(t *testing.T) {
	for _, test := range []struct {
		name    string
		parents int
		wantErr tcpip.Error
	}{
		{name: "full UDP write", parents: 127},
		{name: "excess parent", parents: 128, wantErr: &tcpip.ErrNoBufferSpace{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(make([]byte, header.UDPMaximumPacketSize))})
			pkt.TransportProtocolNumber = header.UDPProtocolNumber
			pkt.GSOOptions.UDPWriteForWrite().WriteResult = stack.NewUDPWriteResult()
			for i := 0; i < test.parents; i++ {
				next := stack.CloneForUDPWrite(pkt)
				pkt.DecRef()
				pkt = next
			}
			linkEP := fifo.New(&countWriter{}, 1, 1)
			defer linkEP.Close()
			linkEP.(stack.PausableQueueingDiscipline).Pause()
			err := linkEP.WritePacket(pkt)
			pkt.DecRef()
			if got, want := reflect.TypeOf(err), reflect.TypeOf(test.wantErr); got != want {
				t.Fatalf("WritePacket error = %T %v, want %T", err, err, test.wantErr)
			}
			packets := linkEP.(stack.PendingUDPWriteQueueingDiscipline).PendingUDPWritePackets()
			wantPackets := 1
			if test.wantErr != nil {
				wantPackets = 0
			}
			if len(packets) != wantPackets {
				t.Fatalf("queued packets = %d, want %d", len(packets), wantPackets)
			}
			for _, queued := range packets {
				queued.DecRef()
			}
		})
	}
}

func TestDetachedForwardPacketHasNoParentBound(t *testing.T) {
	rootReleased := 0
	root := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(make([]byte, header.UDPMaximumPacketSize)),
		OnRelease: func() {
			rootReleased++
		},
	})
	root.TransportProtocolNumber = header.UDPProtocolNumber
	root.GSOOptions.UDPWriteForWrite().WriteResult = stack.NewUDPWriteResult()
	current := root
	for i := 0; i < 129; i++ {
		next := current.DeepCopyForForwarding(0)
		current.DecRef()
		current = next
	}
	terminal := stack.CloneForUDPWriteTerminal(current)
	current.DecRef()
	defer terminal.DecRef()
	if rootReleased != 1 {
		t.Fatalf("root release count = %d, want 1 after terminal detachment", rootReleased)
	}
	if got := terminal.GSOOptions.UDPWriteForRead().WriteResult; got != nil {
		t.Fatalf("terminal WriteResult = %p, want nil", got)
	}
	if got := terminal.GSOOptions.UDPWriteForRead().WriteResultRetainedParentMemSize; got != 0 {
		t.Fatalf("terminal retained-parent charge = %d, want 0", got)
	}
	writer := &countWriter{}
	qdisc := fifo.New(writer, 1, 1)
	defer qdisc.Close()
	if err := qdisc.WritePacket(terminal); err != nil {
		t.Errorf("WritePacket for independently owned terminal packet = %v, want nil", err)
	}
}

func TestWriteRefusedAfterClosed(t *testing.T) {
	linkEp := fifo.New(nil, 1, 2)

	linkEp.Close()
	err := linkEp.WritePacket(nil)
	_, ok := err.(*tcpip.ErrClosedForSend)
	if !ok {
		t.Errorf("got err = %s, want %s", err, &tcpip.ErrClosedForSend{})
	}
}

func TestWriteMorePacketsThanBatchSize(t *testing.T) {
	tc := []int{fifo.BatchSize + 1, fifo.BatchSize*2 + 1}
	v := make([]byte, 1)

	for _, want := range tc {
		done := make(chan struct{})
		lower := &countWriter{done: done, packetsWanted: want}
		linkEp := fifo.New(lower, 1, 1000)
		// Close each iteration promptly below; this idempotent fallback
		// also joins the dispatcher if the test fails first.
		t.Cleanup(linkEp.Close)
		for i := 0; i < want; i++ {
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(v),
			})
			linkEp.WritePacket(pkt)
			pkt.DecRef()
		}
		select {
		case <-done:
		case <-time.After(1 * time.Second):
			lower.mu.Lock()
			packetsWritten := lower.packetsWritten
			lower.mu.Unlock()
			t.Fatalf("expected %d packets, but got only %d", want, packetsWritten)
		}
		linkEp.Close()
	}
}

// TestCloseConcurrentWithWritePacket fires many WritePackets concurrently
// with Close. It exercises the race where WritePacket loads closed=false,
// Close stores closed=true and asserts closeWaker, the dispatcher drains
// the queue and exits, and then WritePacket pushes a packet that nothing
// will drain. The leak check in TestMain catches the surviving ref.
//
// Distinct from TestFastSimultaneousWrites, which closes only after all
// writers have completed.
func TestCloseConcurrentWithWritePacket(t *testing.T) {
	const trials = 2000
	const nWriters = 64
	const nWrites = 50
	v := make([]byte, 1)
	for trial := 0; trial < trials; trial++ {
		lower := &countWriter{}
		linkEP := fifo.New(lower, 16, 1024)
		var wg sync.WaitGroup
		startGate := make(chan struct{})
		for i := 0; i < nWriters; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-startGate
				for j := 0; j < nWrites; j++ {
					pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
						Payload: buffer.MakeWithData(v),
					})
					pkt.Hash = rand.Uint32()
					linkEP.WritePacket(pkt)
					pkt.DecRef()
				}
			}()
		}
		close(startGate)
		runtime.Gosched()
		linkEP.Close()
		wg.Wait()
		refs.DoRepeatedLeakCheck()
	}
}

type pauseWriter struct {
	mu sync.Mutex

	// +checklocks:mu
	packetsWritten int
	// +checklocks:mu
	firstDone chan struct{}
	// +checklocks:mu
	release chan struct{}
}

// +checklocksexclude:w.mu
func (w *pauseWriter) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	w.mu.Lock()
	w.packetsWritten += pkts.Len()
	if w.firstDone != nil {
		close(w.firstDone)
		w.firstDone = nil
	}
	release := w.release
	w.mu.Unlock()
	<-release
	return pkts.Len(), nil
}

// +checklocksexclude:w.mu
func (w *pauseWriter) packets() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.packetsWritten
}

func (w *pauseWriter) releaseWrites() {
	w.mu.Lock()
	defer w.mu.Unlock()
	select {
	case <-w.release:
	default:
		close(w.release)
	}
}

func TestPauseDoesNotDrainAfterReturn(t *testing.T) {
	lower := &pauseWriter{firstDone: make(chan struct{}), release: make(chan struct{})}
	linkEP := fifo.New(lower, 1, fifo.BatchSize*2)
	defer func() {
		lower.releaseWrites()
		linkEP.Close()
	}()
	pausable := linkEP.(stack.PausableQueueingDiscipline)
	pausable.Pause()
	for i := 0; i < fifo.BatchSize*2; i++ {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte{1})})
		if err := linkEP.WritePacket(pkt); err != nil {
			t.Fatalf("WritePacket(%d): %v", i, err)
		}
		pkt.DecRef()
	}
	pausable.Resume()
	lower.mu.Lock()
	firstDone := lower.firstDone
	lower.mu.Unlock()
	select {
	case <-firstDone:
	case <-time.After(time.Second):
		t.Fatal("first lower write did not start")
	}
	pauseReturned := make(chan struct{})
	go func() {
		pausable.Pause()
		close(pauseReturned)
	}()
	deadline := time.Now().Add(time.Second)
	for !pausable.Paused() {
		if time.Now().After(deadline) {
			t.Fatal("Pause did not take effect")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-pauseReturned:
		t.Error("Pause returned before releasing the active lower write")
	case <-time.After(10 * time.Millisecond):
	}
	lower.releaseWrites()
	select {
	case <-pauseReturned:
	case <-time.After(time.Second):
		t.Fatal("Pause did not return after releasing the active lower write")
	}
	deadline = time.Now().Add(100 * time.Millisecond)
	for time.Now().Before(deadline) {
		if got := lower.packets(); got != fifo.BatchSize {
			t.Fatalf("packets after Pause = %d, want %d", got, fifo.BatchSize)
		}
		time.Sleep(time.Millisecond)
	}
	if got := lower.packets(); got != fifo.BatchSize {
		t.Fatalf("packets after Pause = %d, want %d", got, fifo.BatchSize)
	}
}

func TestMergedWriteChargesRetainedParentBound(t *testing.T) {
	for _, test := range []struct {
		name              string
		independentWrites int
	}{
		{name: "current packet", independentWrites: 128},
		{name: "extra aggregate", independentWrites: 129},
	} {
		t.Run(test.name, func(t *testing.T) {
			const (
				segmentSize      = 508
				segmentsPerWrite = 128
				payloadSize      = segmentSize * segmentsPerWrite
				chargeSize       = payloadSize + header.IPv4MinimumSize + header.UDPMinimumSize
			)
			released := 0
			defer func() {
				if released != test.independentWrites {
					t.Errorf("aggregate release count = %d, want %d", released, test.independentWrites)
				}
			}()
			var merged *stack.PacketBuffer
			for i := 0; i < test.independentWrites; i++ {
				original := stack.NewPacketBuffer(stack.PacketBufferOptions{
					ReserveHeaderBytes: header.IPv4MinimumSize + header.UDPMinimumSize,
					Payload:            buffer.MakeWithData(make([]byte, payloadSize)),
					OnRelease: func() {
						released++
					},
				})
				original.NetworkProtocolNumber = header.IPv4ProtocolNumber
				original.TransportProtocolNumber = header.UDPProtocolNumber
				udp := header.UDP(original.TransportHeader().Push(header.UDPMinimumSize))
				udp.Encode(&header.UDPFields{SrcPort: 1000, DstPort: 2000, Length: uint16(header.UDPMinimumSize + payloadSize)})
				ip := header.IPv4(original.NetworkHeader().Push(header.IPv4MinimumSize))
				ip.Encode(&header.IPv4Fields{
					TotalLength: uint16(chargeSize),
					TTL:         64,
					Protocol:    uint8(header.UDPProtocolNumber),
					SrcAddr:     tcpip.AddrFrom4([4]byte{192, 0, 2, 1}),
					DstAddr:     tcpip.AddrFrom4([4]byte{192, 0, 2, 2}),
				})
				ip.SetChecksum(^ip.CalculateChecksum())
				result := stack.NewUDPWriteResult()
				result.SendBufferCharge = chargeSize
				original.GSOOptions = stack.GSO{
					Type: stack.GSOGvisor,
					MSS:  segmentSize,
					UDPWrite: &stack.UDPWriteGSO{
						WriteResult:              result,
						WriteResultPayloadShared: true,
					},
				}
				segments := stack.SegmentUDPGSO(original)
				if len(segments) != segmentsPerWrite {
					t.Fatalf("SegmentUDPGSO returned %d segments, want %d", len(segments), segmentsPerWrite)
				}
				original.DecRef()
				var fragment *stack.PacketBuffer
				for i, segment := range segments {
					if i == 0 {
						fragment = stack.CloneForUDPWrite(segment)
					}
					segment.DecRef()
				}
				if merged == nil {
					merged = fragment
				} else {
					stack.MergeFragment(merged, fragment)
					fragment.DecRef()
				}
			}
			if got := merged.Data().Size(); got > 65535 {
				t.Fatalf("merged payload size = %d, exceeds IPv4's limit", got)
			}
			defer merged.DecRef()
			actualRetained := int64(merged.MemSize()) + int64(merged.GSOOptions.UDPWriteForRead().WriteResultRetainedParentMemSize)
			stack.ForEachUDPWriteResult(merged, func(result *stack.UDPWriteResult) {
				actualRetained += result.SendBufferCharge
			})
			const maxRetained = int64(128 * (header.UDPMaximumPacketSize + stack.PacketBufferStructSize))
			if actualRetained <= maxRetained {
				t.Fatalf("probe fixture retained %d bytes, want more than cap %d", actualRetained, maxRetained)
			}
			linkEP := fifo.New(&countWriter{}, 1, 1)
			defer linkEP.Close()
			linkEP.(stack.PausableQueueingDiscipline).Pause()
			err := linkEP.WritePacket(merged)
			if err == nil {
				t.Fatalf("WritePacket accepted %d aggregates retaining at least %d bytes with recorded parent charge %d and merged payload %d, want ErrNoBufferSpace", test.independentWrites, test.independentWrites*(chargeSize+stack.PacketBufferStructSize), merged.GSOOptions.UDPWriteForRead().WriteResultRetainedParentMemSize, merged.Data().Size())
			}
			if _, ok := err.(*tcpip.ErrNoBufferSpace); !ok {
				t.Fatalf("WritePacket error = %T %v, want ErrNoBufferSpace", err, err)
			}
		})
	}
}

func TestMergedWriteBelowBoundAdmission(t *testing.T) {
	merged := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte{1})})
	merged.TransportProtocolNumber = header.UDPProtocolNumber
	merged.GSOOptions.UDPWriteForWrite().WriteResult = stack.NewUDPWriteResult()
	merged.GSOOptions.UDPWriteForWrite().WriteResult.SendBufferCharge = 100
	fragment := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte{2})})
	fragment.TransportProtocolNumber = header.UDPProtocolNumber
	fragment.GSOOptions.UDPWriteForWrite().WriteResult = stack.NewUDPWriteResult()
	fragment.GSOOptions.UDPWriteForWrite().WriteResult.SendBufferCharge = 200
	stack.MergeFragment(merged, fragment)
	fragment.DecRef()
	defer merged.DecRef()
	if got := len(merged.GSOOptions.UDPWriteForRead().AdditionalWriteResults); got != 1 {
		t.Fatalf("additional write results = %d, want 1", got)
	}
	retained := int64(stack.UDPWriteCurrentMemSize(merged)) + int64(merged.GSOOptions.UDPWriteForRead().WriteResultRetainedParentMemSize)
	stack.ForEachUDPWriteResult(merged, func(result *stack.UDPWriteResult) {
		retained += result.SendBufferCharge
	})
	const maxRetained = int64(128 * (header.UDPMaximumPacketSize + stack.PacketBufferStructSize))
	if retained > maxRetained {
		t.Fatalf("retained size = %d, want at most %d", retained, maxRetained)
	}
	linkEP := fifo.New(&countWriter{}, 1, 1)
	defer linkEP.Close()
	linkEP.(stack.PausableQueueingDiscipline).Pause()
	if err := linkEP.WritePacket(merged); err != nil {
		t.Fatalf("WritePacket rejected below-bound merged write: %v", err)
	}
	packets := linkEP.(stack.PendingUDPWriteQueueingDiscipline).PendingUDPWritePackets()
	if len(packets) != 1 {
		t.Fatalf("queued packets = %d, want 1", len(packets))
	}
	for _, pkt := range packets {
		pkt.DecRef()
	}
}

func TestFreshSharedSegmentAdmission(t *testing.T) {
	const (
		segmentSize      = header.UDPMaximumPacketSize - header.IPv4MinimumSize - header.UDPMinimumSize
		segmentsPerWrite = 128
		payloadSize      = segmentSize * segmentsPerWrite
		chargeSize       = payloadSize + header.IPv4MinimumSize + header.UDPMinimumSize
	)
	original := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: header.IPv4MinimumSize + header.UDPMinimumSize,
		Payload:            buffer.MakeWithData(make([]byte, payloadSize)),
	})
	original.NetworkProtocolNumber = header.IPv4ProtocolNumber
	original.TransportProtocolNumber = header.UDPProtocolNumber
	udp := header.UDP(original.TransportHeader().Push(header.UDPMinimumSize))
	udp.Encode(&header.UDPFields{SrcPort: 1000, DstPort: 2000, Length: uint16((header.UDPMinimumSize + payloadSize) % (1 << 16))})
	ip := header.IPv4(original.NetworkHeader().Push(header.IPv4MinimumSize))
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(chargeSize % (1 << 16)), TTL: 64, Protocol: uint8(header.UDPProtocolNumber),
		SrcAddr: tcpip.AddrFrom4([4]byte{192, 0, 2, 1}), DstAddr: tcpip.AddrFrom4([4]byte{192, 0, 2, 2}),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	result := stack.NewUDPWriteResult()
	result.SendBufferCharge = chargeSize
	original.GSOOptions = stack.GSO{
		Type: stack.GSOGvisor, MSS: segmentSize,
		UDPWrite: &stack.UDPWriteGSO{WriteResult: result, WriteResultPayloadShared: true},
	}
	segments := stack.SegmentUDPGSO(original)
	if len(segments) != segmentsPerWrite {
		t.Fatalf("SegmentUDPGSO returned %d segments, want %d", len(segments), segmentsPerWrite)
	}
	segment := segments[0]
	for _, other := range segments[1:] {
		other.DecRef()
	}
	original.DecRef()
	defer segment.DecRef()
	independentCharge := segment.MemSize() - int(segment.Data().Size())
	actualCharge := stack.UDPWriteCurrentMemSize(segment)
	parentCharge := segment.GSOOptions.UDPWriteForRead().WriteResultRetainedParentMemSize
	correctRetained := int64(independentCharge+parentCharge) + result.SendBufferCharge
	const maxRetained = int64(128 * (header.UDPMaximumPacketSize + stack.PacketBufferStructSize))
	if actualCharge != independentCharge {
		t.Errorf("UDPWriteCurrentMemSize=%d, want %d for a segment sharing aggregate payload", actualCharge, independentCharge)
	}
	if correctRetained > maxRetained {
		t.Fatalf("correctRetained=%d exceeds cap=%d", correctRetained, maxRetained)
	}
	linkEP := fifo.New(&countWriter{}, 1, 1)
	defer linkEP.Close()
	linkEP.(stack.PausableQueueingDiscipline).Pause()
	if err := linkEP.WritePacket(segment); err != nil {
		t.Fatalf("FIFO rejected fresh shared segment with correctRetained=%d cap=%d: %v", correctRetained, maxRetained, err)
	}
}

func TestAdditionalParentHeaderCharge(t *testing.T) {
	const (
		initialReserve = header.IPv4MinimumSize + header.UDPMinimumSize
		extra          = 65535
		maxRetained    = int64(128 * (header.UDPMaximumPacketSize + stack.PacketBufferStructSize))
	)
	independentCharge := int64(extra + initialReserve + stack.PacketBufferStructSize)
	parentCharge := int64(stack.PacketBufferStructSize)
	payloadSize := int(maxRetained - independentCharge - parentCharge - initialReserve)
	segmentSize := (payloadSize + 127) / 128
	if payloadSize <= 0 || segmentSize > header.UDPMaximumPacketSize-initialReserve {
		t.Fatalf("invalid probe dimensions payloadSize=%d segmentSize=%d", payloadSize, segmentSize)
	}
	original := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: initialReserve,
		Payload:            buffer.MakeWithData(make([]byte, payloadSize)),
	})
	original.NetworkProtocolNumber = header.IPv4ProtocolNumber
	original.TransportProtocolNumber = header.UDPProtocolNumber
	udp := header.UDP(original.TransportHeader().Push(header.UDPMinimumSize))
	udp.Encode(&header.UDPFields{SrcPort: 1000, DstPort: 2000, Length: uint16((header.UDPMinimumSize + payloadSize) % (1 << 16))})
	ip := header.IPv4(original.NetworkHeader().Push(header.IPv4MinimumSize))
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16((initialReserve + payloadSize) % (1 << 16)), TTL: 64, Protocol: uint8(header.UDPProtocolNumber),
		SrcAddr: tcpip.AddrFrom4([4]byte{192, 0, 2, 1}), DstAddr: tcpip.AddrFrom4([4]byte{192, 0, 2, 2}),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	result := stack.NewUDPWriteResult()
	result.SendBufferCharge = int64(initialReserve + payloadSize)
	original.GSOOptions = stack.GSO{
		Type: stack.GSOGvisor, MSS: uint16(segmentSize),
		UDPWrite: &stack.UDPWriteGSO{WriteResult: result, WriteResultPayloadShared: true},
	}
	original.ReserveAdditionalHeaderBytes(extra)
	segments := stack.SegmentUDPGSO(original)
	if len(segments) != 128 {
		t.Fatalf("SegmentUDPGSO returned %d segments, want 128", len(segments))
	}
	segment := segments[0]
	defer original.DecRef()
	defer segment.DecRef()
	actualUnique := int64(original.MemSize()) + int64(segment.MemSize()) - int64(segment.Data().Size())
	recorded := result.SendBufferCharge + int64(stack.UDPWriteCurrentMemSize(segment)) + int64(segment.GSOOptions.UDPWriteForRead().WriteResultRetainedParentMemSize)
	if actualUnique != maxRetained+extra {
		t.Fatalf("actual unique storage = %d, want cap+%d = %d", actualUnique, extra, maxRetained+extra)
	}
	for _, other := range segments[1:] {
		other.DecRef()
	}
	linkEP := fifo.New(&countWriter{}, 1, 1)
	defer linkEP.Close()
	linkEP.(stack.PausableQueueingDiscipline).Pause()
	if err := linkEP.WritePacket(segment); err == nil {
		t.Errorf("FIFO accepted recorded charge %d at cap while actual unique storage is %d", recorded, actualUnique)
	} else if _, ok := err.(*tcpip.ErrNoBufferSpace); !ok {
		t.Fatalf("WritePacket error = %T %v, want ErrNoBufferSpace", err, err)
	}
	if recorded != actualUnique {
		t.Errorf("recorded charge = %d, want current unique storage %d", recorded, actualUnique)
	}
}

func TestSharedParentChainChargesOriginalObject(t *testing.T) {
	const clones = 128
	payloadSize := clones * header.UDPMaximumPacketSize
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(make([]byte, payloadSize))})
	pkt.TransportProtocolNumber = header.UDPProtocolNumber
	pkt.GSOOptions.Type = stack.GSOGvisor
	pkt.GSOOptions.MSS = header.UDPMaximumPacketSize
	result := stack.NewUDPWriteResult()
	result.SendBufferCharge = int64(payloadSize)
	pkt.GSOOptions.UDPWriteForWrite().WriteResult = result
	pkt.GSOOptions.UDPWriteForWrite().WriteResultPayloadShared = true
	for i := 0; i < clones; i++ {
		next := stack.CloneForUDPWrite(pkt)
		pkt.DecRef()
		pkt = next
	}
	defer pkt.DecRef()
	recorded := int64(stack.UDPWriteCurrentMemSize(pkt)) + int64(pkt.GSOOptions.UDPWriteForRead().WriteResultRetainedParentMemSize) + result.SendBufferCharge
	const maxRetained = int64(clones * (header.UDPMaximumPacketSize + stack.PacketBufferStructSize))
	actualLowerBound := int64(payloadSize + (clones+1)*stack.PacketBufferStructSize)
	if recorded != actualLowerBound {
		t.Fatalf("probe recorded charge = %d, want all retained parents %d", recorded, actualLowerBound)
	}
	if actualLowerBound <= maxRetained {
		t.Fatalf("probe actual retained lower bound = %d, want above cap %d", actualLowerBound, maxRetained)
	}
	linkEP := fifo.New(&countWriter{}, 1, 1)
	defer linkEP.Close()
	linkEP.(stack.PausableQueueingDiscipline).Pause()
	if err := linkEP.WritePacket(pkt); err == nil {
		t.Fatalf("WritePacket accepted actual retained lower bound %d above cap %d", actualLowerBound, maxRetained)
	} else if _, ok := err.(*tcpip.ErrNoBufferSpace); !ok {
		t.Fatalf("WritePacket error = %T %v, want ErrNoBufferSpace", err, err)
	}
}

func TestMain(m *testing.M) {
	refs.SetLeakMode(refs.LeaksPanic)
	code := m.Run()
	refs.DoLeakCheck()
	os.Exit(code)
}
