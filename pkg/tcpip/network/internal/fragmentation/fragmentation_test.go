// Copyright 2022 The gVisor Authors.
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

package fragmentation

import (
	"bytes"
	"context"
	"errors"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/internal/testutil"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// reassembleTimeout is dummy timeout used for testing, where the clock never
// advances.
const reassembleTimeout = 1

// buf is a helper to build a Buffer from different strings.
func buf(size int, pieces ...string) buffer.Buffer {
	buf := buffer.Buffer{}
	c := buf.Clone()
	defer c.Release()
	for _, p := range pieces {
		v := buffer.NewViewWithData([]byte(p))
		buf.Append(v)
	}

	return buf
}

func pkt(size int, pieces ...string) *stack.PacketBuffer {
	return stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buf(size, pieces...),
	})
}

func TestProcessAfterRelease(t *testing.T) {
	f := NewFragmentation(minBlockSize, HighFragThreshold, LowFragThreshold, reassembleTimeout, &faketime.NullClock{}, nil)
	f.Release()

	done := make(chan error, 1)
	go func() {
		p := pkt(1, "x")
		out, _, _, err := f.Process(FragmentID{}, 0, 0, false, 0, p)
		p.DecRef()
		if out != nil {
			out.DecRef()
		}
		if err == nil {
			done <- errors.New("Process succeeded after Release")
			return
		}
		f.Release()
		done <- nil
	}()

	// Keep a real-time watchdog: the regression blocks on f.mu, and mutex
	// waits are not durably blocked in synctest, so its clock would not advance.
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Process after Release or subsequent Release blocked")
	}
}

type processInput struct {
	id    FragmentID
	first uint16
	last  uint16
	more  bool
	proto uint8
	pkt   *stack.PacketBuffer
}

type processOutput struct {
	buf   buffer.Buffer
	proto uint8
	done  bool
}

func TestFragmentationProcess(t *testing.T) {
	var processTestCases = []struct {
		comment string
		in      []processInput
		out     []processOutput
	}{
		{
			comment: "One ID",
			in: []processInput{
				{id: FragmentID{ID: 0}, first: 0, last: 1, more: true, pkt: pkt(2, "01")},
				{id: FragmentID{ID: 0}, first: 2, last: 3, more: false, pkt: pkt(2, "23")},
			},
			out: []processOutput{
				{buf: buffer.Buffer{}, done: false},
				{buf: buf(4, "01", "23"), done: true},
			},
		},
		{
			comment: "Next Header protocol mismatch",
			in: []processInput{
				{id: FragmentID{ID: 0}, first: 0, last: 1, more: true, proto: 6, pkt: pkt(2, "01")},
				{id: FragmentID{ID: 0}, first: 2, last: 3, more: false, proto: 17, pkt: pkt(2, "23")},
			},
			out: []processOutput{
				{buf: buffer.Buffer{}, done: false},
				{buf: buf(4, "01", "23"), proto: 6, done: true},
			},
		},
		{
			comment: "Two IDs",
			in: []processInput{
				{id: FragmentID{ID: 0}, first: 0, last: 1, more: true, pkt: pkt(2, "01")},
				{id: FragmentID{ID: 1}, first: 0, last: 1, more: true, pkt: pkt(2, "ab")},
				{id: FragmentID{ID: 1}, first: 2, last: 3, more: false, pkt: pkt(2, "cd")},
				{id: FragmentID{ID: 0}, first: 2, last: 3, more: false, pkt: pkt(2, "23")},
			},
			out: []processOutput{
				{buf: buffer.Buffer{}, done: false},
				{buf: buffer.Buffer{}, done: false},
				{buf: buf(4, "ab", "cd"), done: true},
				{buf: buf(4, "01", "23"), done: true},
			},
		},
	}
	for _, c := range processTestCases {
		t.Run(c.comment, func(t *testing.T) {
			f := NewFragmentation(minBlockSize, 2048, 512, reassembleTimeout, &faketime.NullClock{}, nil)
			firstFragmentProto := c.in[0].proto
			for i, in := range c.in {
				in := in
				defer in.pkt.DecRef()
				defer c.out[i].buf.Release()
				resPkt, proto, done, err := f.Process(in.id, in.first, in.last, in.more, in.proto, in.pkt)
				if resPkt != nil {
					defer resPkt.DecRef()
				}
				if err != nil {
					t.Fatalf("f.Process(%+v, %d, %d, %t, %d, %#v) failed: %s",
						in.id, in.first, in.last, in.more, in.proto, in.pkt, err)
				}
				if done != c.out[i].done {
					t.Errorf("got Process(%+v, %d, %d, %t, %d, _) = (_, _, %t, _), want = (_, _, %t, _)",
						in.id, in.first, in.last, in.more, in.proto, done, c.out[i].done)
				}
				if c.out[i].done {
					if diff := cmp.Diff(c.out[i].buf.Flatten(), resPkt.Data().AsRange().ToSlice()); diff != "" {
						t.Errorf("got Process(%+v, %d, %d, %t, %d, %#v) result mismatch (-want, +got):\n%s",
							in.id, in.first, in.last, in.more, in.proto, in.pkt, diff)
					}
					if firstFragmentProto != proto {
						t.Errorf("got Process(%+v, %d, %d, %t, %d, _) = (_, %d, _, _), want = (_, %d, _, _)",
							in.id, in.first, in.last, in.more, in.proto, proto, firstFragmentProto)
					}
					f.mu.Lock()
					if _, ok := f.reassemblers[in.id]; ok {
						t.Errorf("Process(%d) did not remove buffer from reassemblers", i)
					}
					for n := f.rList.Front(); n != nil; n = n.Next() {
						if n.id == in.id {
							t.Errorf("Process(%d) did not remove buffer from rList", i)
						}
					}
					f.mu.Unlock()
				}
			}
		})
	}
}

func TestReassemblingTimeout(t *testing.T) {
	const (
		reassemblyTimeout = time.Millisecond
		protocol          = 0xff
	)

	type fragment struct {
		first uint16
		last  uint16
		more  bool
		data  string
	}

	type event struct {
		// name is a nickname of this event.
		name string

		// clockAdvance is a duration to advance the clock. The clock advances
		// before a fragment specified in the fragment field is processed.
		clockAdvance time.Duration

		// fragment is a fragment to process. This can be nil if there is no
		// fragment to process.
		fragment *fragment

		// expectDone is true if the fragmentation instance should report the
		// reassembly is done after the fragment is processd.
		expectDone bool

		// memSizeAfterEvent is the expected memory size of the fragmentation
		// instance after the event.
		memSizeAfterEvent int
	}

	memSizeOfFrags := func(frags ...*fragment) int {
		var size int
		for _, frag := range frags {
			p := pkt(len(frag.data), frag.data)
			size += p.MemSize()
			p.DecRef()
		}
		return size
	}

	half1 := &fragment{first: 0, last: 0, more: true, data: "0"}
	half2 := &fragment{first: 1, last: 1, more: false, data: "1"}

	tests := []struct {
		name   string
		events []event
	}{
		{
			name: "half1 and half2 are reassembled successfully",
			events: []event{
				{
					name:              "half1",
					fragment:          half1,
					expectDone:        false,
					memSizeAfterEvent: memSizeOfFrags(half1),
				},
				{
					name:              "half2",
					fragment:          half2,
					expectDone:        true,
					memSizeAfterEvent: 0,
				},
			},
		},
		{
			name: "half1 timeout, half2 timeout",
			events: []event{
				{
					name:              "half1",
					fragment:          half1,
					expectDone:        false,
					memSizeAfterEvent: memSizeOfFrags(half1),
				},
				{
					name:              "half1 just before reassembly timeout",
					clockAdvance:      reassemblyTimeout - 1,
					memSizeAfterEvent: memSizeOfFrags(half1),
				},
				{
					name:              "half1 reassembly timeout",
					clockAdvance:      1,
					memSizeAfterEvent: 0,
				},
				{
					name:              "half2",
					fragment:          half2,
					expectDone:        false,
					memSizeAfterEvent: memSizeOfFrags(half2),
				},
				{
					name:              "half2 just before reassembly timeout",
					clockAdvance:      reassemblyTimeout - 1,
					memSizeAfterEvent: memSizeOfFrags(half2),
				},
				{
					name:              "half2 reassembly timeout",
					clockAdvance:      1,
					memSizeAfterEvent: 0,
				},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clock := faketime.NewManualClock()
			f := NewFragmentation(minBlockSize, HighFragThreshold, LowFragThreshold, reassemblyTimeout, clock, nil)
			for _, event := range test.events {
				clock.Advance(event.clockAdvance)
				if frag := event.fragment; frag != nil {
					p := pkt(len(frag.data), frag.data)
					defer p.DecRef()
					pkt, _, done, err := f.Process(FragmentID{}, frag.first, frag.last, frag.more, protocol, p)
					if pkt != nil {
						pkt.DecRef()
					}
					if err != nil {
						t.Fatalf("%s: f.Process failed: %s", event.name, err)
					}
					if done != event.expectDone {
						t.Fatalf("%s: got done = %t, want = %t", event.name, done, event.expectDone)
					}
				}
				f.mu.Lock()
				gotMemSize := f.memSize
				f.mu.Unlock()
				if got, want := gotMemSize, event.memSizeAfterEvent; got != want {
					t.Errorf("%s: got f.memSize = %d, want = %d", event.name, got, want)
				}
			}
		})
	}
}

func TestMemoryLimits(t *testing.T) {
	p := pkt(1, "0")
	defer p.DecRef()
	lowLimit := p.MemSize()
	highLimit := 3 * lowLimit // Allow at most 3 such packets.
	// Using a manual clock here and below because the fragmentation object
	// cleans up its reassemblers with a job that's scheduled with the clock
	// argument. If the clock does not schedule jobs, the reassemblers are not
	// released and the fragmentation object leaks packets.
	c := faketime.NewManualClock()
	defer c.Advance(reassembleTimeout)
	f := NewFragmentation(minBlockSize, highLimit, lowLimit, reassembleTimeout, c, nil)
	// Send first fragment with id = 0.
	p0 := pkt(1, "0")
	defer p0.DecRef()
	if _, _, _, err := f.Process(FragmentID{ID: 0}, 0, 0, true, 0xFF, p0); err != nil {
		t.Fatal(err)
	}
	// Send first fragment with id = 1.
	p1 := pkt(1, "1")
	defer p1.DecRef()
	if _, _, _, err := f.Process(FragmentID{ID: 1}, 0, 0, true, 0xFF, p1); err != nil {
		t.Fatal(err)
	}
	// Send first fragment with id = 2.
	p2 := pkt(1, "2")
	defer p2.DecRef()
	if _, _, _, err := f.Process(FragmentID{ID: 2}, 0, 0, true, 0xFF, p2); err != nil {
		t.Fatal(err)
	}

	// Send first fragment with id = 3. This should caused id = 0 and id = 1 to be
	// evicted.
	p3 := pkt(1, "3")
	defer p3.DecRef()
	if _, _, _, err := f.Process(FragmentID{ID: 3}, 0, 0, true, 0xFF, p3); err != nil {
		t.Fatal(err)
	}

	f.mu.Lock()
	if _, ok := f.reassemblers[FragmentID{ID: 0}]; ok {
		t.Errorf("Memory limits are not respected: id=0 has not been evicted.")
	}
	if _, ok := f.reassemblers[FragmentID{ID: 1}]; ok {
		t.Errorf("Memory limits are not respected: id=1 has not been evicted.")
	}
	if _, ok := f.reassemblers[FragmentID{ID: 3}]; !ok {
		t.Errorf("Implementation of memory limits is wrong: id=3 is not present.")
	}
	f.mu.Unlock()
}

func TestMemoryLimitsIgnoresDuplicates(t *testing.T) {
	p0 := pkt(1, "0")
	defer p0.DecRef()
	memSize := p0.MemSize()
	c := faketime.NewManualClock()
	defer c.Advance(reassembleTimeout)
	f := NewFragmentation(minBlockSize, memSize, 0, reassembleTimeout, c, nil)
	// Send first fragment with id = 0.
	p1 := pkt(1, "0")
	defer p1.DecRef()
	if _, _, _, err := f.Process(FragmentID{}, 0, 0, true, 0xFF, p1); err != nil {
		t.Fatal(err)
	}
	// Send the same packet again.
	p1dup := pkt(1, "0")
	defer p1dup.DecRef()
	if _, _, _, err := f.Process(FragmentID{}, 0, 0, true, 0xFF, p1dup); err != nil {
		t.Fatal(err)
	}

	f.mu.Lock()
	gotMemSize := f.memSize
	f.mu.Unlock()
	if got, want := gotMemSize, memSize; got != want {
		t.Errorf("Wrong size, duplicates are not handled correctly: got=%d, want=%d.", got, want)
	}
}

func TestErrors(t *testing.T) {
	tests := []struct {
		name      string
		blockSize uint16
		first     uint16
		last      uint16
		more      bool
		data      string
		err       error
	}{
		{
			name:      "exact block size without more",
			blockSize: 2,
			first:     2,
			last:      3,
			more:      false,
			data:      "01",
		},
		{
			name:      "exact block size with more",
			blockSize: 2,
			first:     2,
			last:      3,
			more:      true,
			data:      "01",
		},
		{
			name:      "exact block size with more and extra data",
			blockSize: 2,
			first:     2,
			last:      3,
			more:      true,
			data:      "012",
			err:       ErrInvalidArgs,
		},
		{
			name:      "exact block size with more and too little data",
			blockSize: 2,
			first:     2,
			last:      3,
			more:      true,
			data:      "0",
			err:       ErrInvalidArgs,
		},
		{
			name:      "not exact block size with more",
			blockSize: 2,
			first:     2,
			last:      2,
			more:      true,
			data:      "0",
			err:       ErrInvalidArgs,
		},
		{
			name:      "not exact block size without more",
			blockSize: 2,
			first:     2,
			last:      2,
			more:      false,
			data:      "0",
		},
		{
			name:      "first not a multiple of block size",
			blockSize: 2,
			first:     3,
			last:      4,
			more:      true,
			data:      "01",
			err:       ErrInvalidArgs,
		},
		{
			name:      "first more than last",
			blockSize: 2,
			first:     4,
			last:      3,
			more:      true,
			data:      "01",
			err:       ErrInvalidArgs,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p0 := pkt(len(test.data), test.data)
			defer p0.DecRef()
			c := faketime.NewManualClock()
			defer c.Advance(reassembleTimeout)
			f := NewFragmentation(test.blockSize, HighFragThreshold, LowFragThreshold, reassembleTimeout, c, nil)
			resPkt, _, done, err := f.Process(FragmentID{}, test.first, test.last, test.more, 0, p0)

			if resPkt != nil {
				resPkt.DecRef()
			}
			if !errors.Is(err, test.err) {
				t.Errorf("got Process(_, %d, %d, %t, _, %q) = (_, _, _, %v), want = (_, _, _, %v)", test.first, test.last, test.more, test.data, err, test.err)
			}
			if done {
				t.Errorf("got Process(_, %d, %d, %t, _, %q) = (_, _, true, _), want = (_, _, false, _)", test.first, test.last, test.more, test.data)
			}
		})
	}
}

type fragmentInfo struct {
	remaining int
	copied    int
	offset    int
	more      bool
}

func TestPacketFragmenter(t *testing.T) {
	const (
		reserve = 60
		proto   = 0
	)

	tests := []struct {
		name               string
		fragmentPayloadLen uint32
		transportHeaderLen int
		payloadSize        int
		wantFragments      []fragmentInfo
	}{
		{
			name:               "Packet exactly fits in MTU",
			fragmentPayloadLen: 1280,
			transportHeaderLen: 0,
			payloadSize:        1280,
			wantFragments: []fragmentInfo{
				{remaining: 0, copied: 1280, offset: 0, more: false},
			},
		},
		{
			name:               "Packet exactly does not fit in MTU",
			fragmentPayloadLen: 1000,
			transportHeaderLen: 0,
			payloadSize:        1001,
			wantFragments: []fragmentInfo{
				{remaining: 1, copied: 1000, offset: 0, more: true},
				{remaining: 0, copied: 1, offset: 1000, more: false},
			},
		},
		{
			name:               "Packet has a transport header",
			fragmentPayloadLen: 560,
			transportHeaderLen: 40,
			payloadSize:        560,
			wantFragments: []fragmentInfo{
				{remaining: 1, copied: 560, offset: 0, more: true},
				{remaining: 0, copied: 40, offset: 560, more: false},
			},
		},
		{
			name:               "Packet has a huge transport header",
			fragmentPayloadLen: 500,
			transportHeaderLen: 1300,
			payloadSize:        500,
			wantFragments: []fragmentInfo{
				{remaining: 3, copied: 500, offset: 0, more: true},
				{remaining: 2, copied: 500, offset: 500, more: true},
				{remaining: 1, copied: 500, offset: 1000, more: true},
				{remaining: 0, copied: 300, offset: 1500, more: false},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			pkt := testutil.MakeRandPkt(test.transportHeaderLen, reserve, []int{test.payloadSize}, proto)
			defer pkt.DecRef()
			pkt.Mark = 0x1234
			payloadView := stack.PayloadSince(pkt.TransportHeader())
			defer payloadView.Release()
			originalPayload := payloadView.AsSlice()
			var reassembledPayload buffer.Buffer
			defer reassembledPayload.Release()
			pf := MakePacketFragmenter(pkt, test.fragmentPayloadLen, reserve)
			for i := 0; ; i++ {
				fragPkt, offset, copied, more := pf.BuildNextFragment()
				defer fragPkt.DecRef()
				if fragPkt.Mark != 0x1234 {
					t.Errorf("(fragment #%d) got Mark = 0x%x, want = 0x1234", i, fragPkt.Mark)
				}
				wantFragment := test.wantFragments[i]
				if got := pf.RemainingFragmentCount(); got != wantFragment.remaining {
					t.Errorf("(fragment #%d) got pf.RemainingFragmentCount() = %d, want = %d", i, got, wantFragment.remaining)
				}
				if copied != wantFragment.copied {
					t.Errorf("(fragment #%d) got copied = %d, want = %d", i, copied, wantFragment.copied)
				}
				if offset != wantFragment.offset {
					t.Errorf("(fragment #%d) got offset = %d, want = %d", i, offset, wantFragment.offset)
				}
				if more != wantFragment.more {
					t.Errorf("(fragment #%d) got more = %t, want = %t", i, more, wantFragment.more)
				}
				if got := uint32(fragPkt.Size()); got > test.fragmentPayloadLen {
					t.Errorf("(fragment #%d) got fragPkt.Size() = %d, want <= %d", i, got, test.fragmentPayloadLen)
				}
				if got := fragPkt.AvailableHeaderBytes(); got != reserve {
					t.Errorf("(fragment #%d) got fragPkt.AvailableHeaderBytes() = %d, want = %d", i, got, reserve)
				}
				if got := len(fragPkt.TransportHeader().Slice()); got != 0 {
					t.Errorf("(fragment #%d) got fragPkt.TransportHeader().View().Size() = %d, want = 0", i, got)
				}
				fragBuf := fragPkt.Data().ToBuffer()
				reassembledPayload.Merge(&fragBuf)
				if !more {
					if i != len(test.wantFragments)-1 {
						t.Errorf("got fragment count = %d, want = %d", i, len(test.wantFragments)-1)
					}
					break
				}
			}
			if diff := cmp.Diff(reassembledPayload.Flatten(), originalPayload); diff != "" {
				t.Errorf("reassembledPayload mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestPacketFragmenterPreservesTransportChecksumSuppression(t *testing.T) {
	const (
		reserve = 60
		proto   = 99
	)
	pkt := testutil.MakeRandPkt(0, reserve, []int{2000}, proto)
	defer pkt.DecRef()
	pkt.TransportChecksumSuppressed = true
	pf := MakePacketFragmenter(pkt, 1000, reserve)
	defer pf.Release()
	fragments := 0
	for {
		fragPkt, _, _, more := pf.BuildNextFragment()
		fragments++
		if !fragPkt.TransportChecksumSuppressed {
			t.Errorf("fragment %d lost checksum suppression", fragments)
		}
		fragPkt.DecRef()
		if !more {
			break
		}
	}
	if fragments != 2 {
		t.Errorf("fragment count = %d, want 2", fragments)
	}
}

func TestPacketFragmenterPreservesAggregate(t *testing.T) {
	const reserve = 60
	released := 0
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(make([]byte, 2000)),
		OnRelease: func() {
			released++
		},
	})
	pkt.GSOOptions.UDPWriteForWrite().WriteResult = stack.NewUDPWriteResult()
	pkt.GSOOptions.UDPWriteForWrite().WriteResultPayloadShared = true
	pf := MakePacketFragmenter(pkt, 1000, reserve)
	first, _, _, more := pf.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	second, _, _, more := pf.BuildNextFragment()
	if more {
		t.Fatal("second fragment is not the last")
	}
	pf.Release()
	pkt.DecRef()
	if released != 0 {
		t.Fatal("aggregate released before its fragments")
	}
	if first.GSOOptions.UDPWriteForRead().WriteResult != pkt.GSOOptions.UDPWriteForRead().WriteResult || second.GSOOptions.UDPWriteForRead().WriteResult != pkt.GSOOptions.UDPWriteForRead().WriteResult {
		t.Error("fragment lost the aggregate write result")
	}
	first.DecRef()
	if released != 0 {
		t.Fatal("aggregate released after only the first fragment")
	}
	second.DecRef()
	if released != 1 {
		t.Errorf("aggregate release count = %d, want 1", released)
	}
}

func TestPacketFragmenterPreservesAdditionalWriteResults(t *testing.T) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(make([]byte, 2000)),
	})
	pkt.GSOOptions.UDPWriteForWrite().WriteResult = stack.NewUDPWriteResult()
	additional := []*stack.UDPWriteResult{
		stack.NewUDPWriteResult(),
		stack.NewUDPWriteResult(),
		stack.NewUDPWriteResult(),
		stack.NewUDPWriteResult(),
	}
	pkt.GSOOptions.UDPWriteForWrite().AdditionalWriteResults = additional
	fragmenter := MakePacketFragmenter(pkt, 1000, 60)
	first, _, _, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	second, _, _, more := fragmenter.BuildNextFragment()
	if more {
		t.Fatal("second fragment is not the last")
	}
	for i, pkt := range []*stack.PacketBuffer{first, second} {
		results := pkt.GSOOptions.UDPWriteForRead().AdditionalWriteResults
		if len(results) != len(additional) {
			t.Errorf("fragment %d additional results = %d, want %d", i, len(results), len(additional))
			continue
		}
		for j, result := range results {
			if result != additional[j] {
				t.Errorf("fragment %d result %d does not match its owner", i, j)
			}
		}
		if &results[0] != &additional[0] {
			t.Errorf("fragment %d allocated a new additional-result list", i)
		}
	}
	first.DecRef()
	second.DecRef()
	fragmenter.Release()
	pkt.DecRef()
}

func newReassemblyOwnershipAggregate(released *int) *stack.PacketBuffer {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(make([]byte, 2000)),
		OnRelease: func() {
			(*released)++
		},
	})
	pkt.TransportProtocolNumber = 17
	pkt.GSOOptions.UDPWriteForWrite().WriteResult = stack.NewUDPWriteResult()
	pkt.GSOOptions.UDPWriteForWrite().WriteResultPayloadShared = true
	return pkt
}

func TestIncompleteReassemblyRetainsUDPWriteAggregate(t *testing.T) {
	f := NewFragmentation(minBlockSize, HighFragThreshold, LowFragThreshold, reassembleTimeout, &faketime.NullClock{}, nil)
	releasedFragmentation := false
	defer func() {
		if !releasedFragmentation {
			f.Release()
		}
	}()
	released := 0
	aggregate := newReassemblyOwnershipAggregate(&released)
	fragmenter := MakePacketFragmenter(aggregate, 1000, 60)
	fragment, _, _, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	out, _, done, err := f.Process(FragmentID{ID: 41}, 0, 999, true, 17, fragment)
	if err != nil || out != nil || done {
		t.Fatalf("first Process = (%p, %t, %v), want (nil, false, nil)", out, done, err)
	}
	fragment.DecRef()
	fragmenter.Release()
	aggregate.DecRef()
	if released != 0 {
		t.Errorf("aggregate released while incomplete reassembly owns a fragment = %d, want 0", released)
	}
	f.Release()
	releasedFragmentation = true
	if released != 1 {
		t.Errorf("aggregate release count after reassembly release = %d, want 1", released)
	}
}

func TestCompletedReassemblyRetainsUDPWriteAggregate(t *testing.T) {
	f := NewFragmentation(minBlockSize, HighFragThreshold, LowFragThreshold, reassembleTimeout, &faketime.NullClock{}, nil)
	releasedFragmentation := false
	defer func() {
		if !releasedFragmentation {
			f.Release()
		}
	}()
	released := 0
	aggregate := newReassemblyOwnershipAggregate(&released)
	fragmenter := MakePacketFragmenter(aggregate, 1000, 60)
	first, _, _, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	out, _, done, err := f.Process(FragmentID{ID: 42}, 0, 999, true, 17, first)
	if err != nil || out != nil || done {
		t.Fatalf("first Process = (%p, %t, %v), want (nil, false, nil)", out, done, err)
	}
	first.DecRef()
	second, _, _, more := fragmenter.BuildNextFragment()
	if more {
		t.Fatal("second fragment is not the last")
	}
	out, _, done, err = f.Process(FragmentID{ID: 42}, 1000, 1999, false, 17, second)
	if err != nil || out == nil || !done {
		t.Fatalf("second Process = (%p, %t, %v), want (packet, true, nil)", out, done, err)
	}
	second.DecRef()
	fragmenter.Release()
	aggregate.DecRef()
	if released != 0 {
		t.Errorf("aggregate released while completed packet is owned by its caller = %d, want 0", released)
	}
	out.DecRef()
	f.Release()
	releasedFragmentation = true
	if released != 1 {
		t.Errorf("aggregate release count after completed packet and holes release = %d, want 1", released)
	}
}

func TestReassemblyChargesAggregateOnceAcrossReassemblers(t *testing.T) {
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, &faketime.NullClock{}, nil)
	released := 0
	aggregate := newReassemblyOwnershipAggregate(&released)
	const charge = int64(60000)
	aggregate.GSOOptions.UDPWriteForWrite().WriteResult.SendBufferCharge = charge
	firstFragmenter := MakePacketFragmenter(aggregate, 1000, 60)
	first, _, _, more := firstFragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	secondFragmenter := MakePacketFragmenter(aggregate, 1000, 60)
	second, _, _, more := secondFragmenter.BuildNextFragment()
	if !more {
		t.Fatal("second fragment is also the last")
	}
	firstMemSize := first.MemSize()
	secondMemSize := second.MemSize()
	for i, fragment := range []*stack.PacketBuffer{first, second} {
		out, _, done, err := f.Process(FragmentID{ID: uint32(i)}, 0, 999, true, 17, fragment)
		if err != nil || out != nil || done {
			t.Fatalf("Process %d = (%p, %t, %v), want (nil, false, nil)", i, out, done, err)
		}
	}
	firstFragmenter.Release()
	secondFragmenter.Release()
	first.DecRef()
	second.DecRef()
	aggregate.DecRef()
	f.mu.Lock()
	got := f.memSize
	charges := len(f.udpWriteCharges)
	f.mu.Unlock()
	if want := int(charge) + 2*firstMemSize - int(first.Data().Size()) + 2*secondMemSize - int(second.Data().Size()) + 2*stack.PacketBufferStructSize; got != want {
		t.Errorf("retained bytes = %d, want one aggregate charge plus two fragments %d", got, want)
	}
	if charges != 1 {
		t.Errorf("aggregate charge count = %d, want 1", charges)
	}
	f.Release()
	if released != 1 {
		t.Errorf("aggregate releases after reassembly release = %d, want 1", released)
	}
}

func TestReassemblyChargeRebuildAfterRestore(t *testing.T) {
	clock := faketime.NewManualClock()
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, nil)
	defer f.Release()
	released := 0
	aggregate := newReassemblyOwnershipAggregate(&released)
	const charge = int64(60000)
	aggregate.GSOOptions.UDPWriteForWrite().WriteResult.SendBufferCharge = charge
	fragmenter := MakePacketFragmenter(aggregate, 1000, 60)
	fragment, _, _, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	out, _, done, err := f.Process(FragmentID{ID: 1}, 0, 999, true, 17, fragment)
	if err != nil || out != nil || done {
		t.Fatalf("Process = (%p, %t, %v), want (nil, false, nil)", out, done, err)
	}
	fragmentMemSize := fragment.MemSize()
	fragmenter.Release()
	fragment.DecRef()
	aggregate.DecRef()
	want := int(charge) + 2*fragmentMemSize - int(fragment.Data().Size()) + stack.PacketBufferStructSize
	f.mu.Lock()
	got := f.memSize
	f.mu.Unlock()
	if got != want {
		t.Fatalf("retained bytes before save = %d, want %d", got, want)
	}
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, f); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := new(Fragmentation)
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restored.Release()
	restored.mu.Lock()
	restoredCharges := restored.udpWriteCharges
	restored.mu.Unlock()
	if restoredCharges == nil {
		t.Fatal("restored charge map was not rebuilt")
	}
	if len(restoredCharges) != 1 {
		t.Errorf("restored charge map entries = %d, want 1", len(restoredCharges))
	}
	for _, count := range restoredCharges {
		if count != 1 {
			t.Errorf("restored charge references = %d, want 1", count)
		}
	}
	restored.Release()
	restored.mu.Lock()
	restoredMemSize := restored.memSize
	restored.mu.Unlock()
	if restoredMemSize != 0 {
		t.Errorf("restored retained bytes after release = %d, want 0", restoredMemSize)
	}
	f.Release()
	if released != 1 {
		t.Errorf("aggregate releases after reassembly release = %d, want 1", released)
	}
}

func TestReassemblyRestoreDropsObsoleteParentCharge(t *testing.T) {
	clock := faketime.NewManualClock()
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, nil)
	defer f.Release()
	released := 0
	aggregate := newReassemblyOwnershipAggregate(&released)
	const charge = int64(60000)
	aggregate.GSOOptions.UDPWriteForWrite().WriteResult.SendBufferCharge = charge
	fragmenter := MakePacketFragmenter(aggregate, 1000, 60)
	fragment, _, _, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	out, _, done, err := f.Process(FragmentID{ID: 1}, 0, 999, true, 17, fragment)
	if err != nil || out != nil || done {
		t.Fatalf("Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	fragmenter.Release()
	fragment.DecRef()
	aggregate.DecRef()
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, f); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := new(Fragmentation)
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restored.Release()
	want := int(charge)
	restored.mu.Lock()
	for _, r := range restored.reassemblers {
		r.mu.Lock()
		for _, h := range r.holes {
			if h.filled && h.pkt != nil {
				want += h.pkt.MemSize()
				if h.pkt.GSOOptions.UDPWriteForRead().WriteResultRetainedParentMemSize != 0 {
					t.Errorf("restored parent charge = %d, want 0", h.pkt.GSOOptions.UDPWriteForRead().WriteResultRetainedParentMemSize)
				}
			}
		}
		r.mu.Unlock()
	}
	got := restored.memSize
	restored.mu.Unlock()
	if got != want {
		t.Errorf("restored retained bytes = %d, want current packet ownership %d, obsolete parent bytes %d", got, want, got-want)
	}

	newPacket := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(make([]byte, 100))})
	newPacket.TransportProtocolNumber = 17
	newPacketMemSize := newPacket.MemSize()
	restored.mu.Lock()
	restored.highLimit = want + newPacketMemSize
	restored.lowLimit = want + newPacketMemSize
	restored.mu.Unlock()
	out, _, done, err = restored.Process(FragmentID{ID: 2}, 0, 99, true, 17, newPacket)
	newPacket.DecRef()
	if err != nil || out != nil || done {
		t.Fatalf("new Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	restored.mu.Lock()
	_, originalRetained := restored.reassemblers[FragmentID{ID: 1}]
	restored.mu.Unlock()
	if !originalRetained {
		t.Error("restored reassembly evicted at its exact current-ownership memory limit")
	}
	f.Release()
	if released != 1 {
		t.Errorf("aggregate releases after reassembly release = %d, want 1", released)
	}
}

func TestReassemblyRetainedAggregateCharge(t *testing.T) {
	const payloadSize = 60000
	var f *Fragmentation
	highLimit := 0
	liveCharge := int64(0)
	defer func() {
		if f != nil {
			f.Release()
		}
		if liveCharge != 0 {
			t.Errorf("aggregate charge after final release = %d, want 0", liveCharge)
		}
	}()
	for write := 0; write < 4; write++ {
		charge := int64(header.IPv4MaximumHeaderSize + header.UDPMinimumSize + payloadSize)
		liveCharge += charge
		aggregate := stack.NewPacketBuffer(stack.PacketBufferOptions{
			ReserveHeaderBytes: header.IPv4MaximumHeaderSize + header.UDPMinimumSize,
			Payload:            buffer.MakeWithData(make([]byte, payloadSize)),
			OnRelease: func() {
				liveCharge -= charge
			},
		})
		aggregate.TransportProtocolNumber = header.UDPProtocolNumber
		aggregate.NetworkProtocolNumber = header.IPv4ProtocolNumber
		udpHeader := header.UDP(aggregate.TransportHeader().Push(header.UDPMinimumSize))
		udpHeader.Encode(&header.UDPFields{
			SrcPort: 1000,
			DstPort: 2000,
			Length:  uint16(header.UDPMinimumSize + payloadSize),
		})
		ip := header.IPv4(aggregate.NetworkHeader().Push(header.IPv4MinimumSize))
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(header.IPv4MinimumSize + header.UDPMinimumSize + payloadSize),
			TTL:         64,
			Protocol:    uint8(header.UDPProtocolNumber),
			SrcAddr:     tcpip.AddrFrom4([4]byte{192, 0, 2, 1}),
			DstAddr:     tcpip.AddrFrom4([4]byte{192, 0, 2, 2}),
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		aggregate.GSOOptions = stack.GSO{
			Type: stack.GSOGvisor,
			MSS:  1200,
			UDPWrite: &stack.UDPWriteGSO{
				WriteResultPayloadShared: true,
				WriteResult: &stack.UDPWriteResult{
					SendBufferCharge: charge,
				},
			},
		}
		segments := stack.SegmentUDPGSO(aggregate)
		fragmenter := MakePacketFragmenter(segments[0], 128, segments[0].AvailableHeaderBytes()+len(segments[0].NetworkHeader().Slice()))
		fragment, _, copied, more := fragmenter.BuildNextFragment()
		if !more {
			t.Fatal("first fragment is final")
		}
		if f == nil {
			fragmentCharge := 2*fragment.MemSize() - copied + segments[0].MemSize() - int(segments[0].Data().Size()) + stack.PacketBufferStructSize
			highLimit = 2 * (int(charge) + fragmentCharge)
			f = NewFragmentation(minBlockSize, highLimit, highLimit/2, time.Second, &faketime.NullClock{}, nil)
		}
		out, _, done, err := f.Process(FragmentID{ID: uint32(write)}, 0, uint16(copied-1), true, uint8(header.UDPProtocolNumber), fragment)
		if err != nil || out != nil || done {
			t.Fatalf("Process %d = (%p, %t, %v), want (nil, false, nil)", write, out, done, err)
		}
		fragment.DecRef()
		fragmenter.Release()
		for _, segment := range segments {
			segment.DecRef()
		}
		aggregate.DecRef()
	}
	f.mu.Lock()
	accounted := f.memSize
	expectedAccounted := 0
	for _, r := range f.reassemblers {
		expectedAccounted += f.chargedMemSizes[r]
	}
	for result := range f.udpWriteCharges {
		expectedAccounted += int(result.SendBufferCharge)
	}
	reassemblers := len(f.reassemblers)
	f.mu.Unlock()
	t.Logf("highLimit=%d accounted=%d liveCharge=%d reassemblers=%d", highLimit, accounted, liveCharge, reassemblers)
	if reassemblers == 0 {
		t.Fatal("no reassemblies retained")
	}
	if liveCharge == 0 {
		t.Fatal("retained aggregate charge = 0, want positive charge")
	}
	if accounted == 0 {
		t.Fatal("fragment accounting = 0, want positive charge")
	}
	if accounted != expectedAccounted {
		t.Errorf("fragment accounting = %d, want exact retained charge %d", accounted, expectedAccounted)
	}
	if accounted > highLimit {
		t.Errorf("fragment accounting = %d, exceeds high limit %d", accounted, highLimit)
	}
	if liveCharge > int64(highLimit) {
		t.Fatalf("retained aggregate charge = %d, exceeds fragment high limit %d with %d reassemblers; fragment accounting = %d", liveCharge, highLimit, reassemblers, accounted)
	}
}

func TestReassemblyRetainsExactAggregateCharge(t *testing.T) {
	const payloadSize = 60000
	charge := int64(header.IPv4MaximumHeaderSize + header.UDPMinimumSize + payloadSize)
	liveCharge := charge
	f := NewFragmentation(minBlockSize, 1<<20, 0, time.Second, &faketime.NullClock{}, nil)
	defer func() {
		f.Release()
		if liveCharge != 0 {
			t.Errorf("aggregate charge after final release = %d, want 0", liveCharge)
		}
	}()
	aggregate := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: header.IPv4MaximumHeaderSize + header.UDPMinimumSize,
		Payload:            buffer.MakeWithData(make([]byte, payloadSize)),
		OnRelease: func() {
			liveCharge -= charge
		},
	})
	aggregate.TransportProtocolNumber = header.UDPProtocolNumber
	aggregate.NetworkProtocolNumber = header.IPv4ProtocolNumber
	udpHeader := header.UDP(aggregate.TransportHeader().Push(header.UDPMinimumSize))
	udpHeader.Encode(&header.UDPFields{
		SrcPort: 1000,
		DstPort: 2000,
		Length:  uint16(header.UDPMinimumSize + payloadSize),
	})
	ip := header.IPv4(aggregate.NetworkHeader().Push(header.IPv4MinimumSize))
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(header.IPv4MinimumSize + header.UDPMinimumSize + payloadSize),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4([4]byte{192, 0, 2, 1}),
		DstAddr:     tcpip.AddrFrom4([4]byte{192, 0, 2, 2}),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	aggregate.GSOOptions = stack.GSO{
		Type: stack.GSOGvisor,
		MSS:  1200,
		UDPWrite: &stack.UDPWriteGSO{
			WriteResultPayloadShared: true,
			WriteResult: &stack.UDPWriteResult{
				SendBufferCharge: charge,
			},
		},
	}
	segments := stack.SegmentUDPGSO(aggregate)
	fragmenter := MakePacketFragmenter(segments[0], 128, segments[0].AvailableHeaderBytes()+len(segments[0].NetworkHeader().Slice()))
	fragment, _, copied, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is final")
	}
	out, _, done, err := f.Process(FragmentID{ID: 1}, 0, uint16(copied-1), true, uint8(header.UDPProtocolNumber), fragment)
	if err != nil || out != nil || done {
		t.Fatalf("Process = (%p, %t, %v), want (nil, false, nil)", out, done, err)
	}
	fragment.DecRef()
	fragmenter.Release()
	for _, segment := range segments {
		segment.DecRef()
	}
	aggregate.DecRef()
	f.mu.Lock()
	reassemblers := len(f.reassemblers)
	f.mu.Unlock()
	if reassemblers != 1 {
		t.Errorf("surviving reassemblers = %d, want 1", reassemblers)
	}
	if liveCharge != charge {
		t.Errorf("retained aggregate charge = %d, want exact write charge %d", liveCharge, charge)
	}
}

func TestReassemblyRetainsAllWriteOwners(t *testing.T) {
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, &faketime.NullClock{}, nil)
	defer f.Release()
	releasedA := 0
	releasedB := 0
	aggregateA := newReassemblyOwnershipAggregate(&releasedA)
	aggregateB := newReassemblyOwnershipAggregate(&releasedB)
	aggregateA.GSOOptions.UDPWriteForWrite().WriteResult.SendBufferCharge = 60000
	aggregateB.GSOOptions.UDPWriteForWrite().WriteResult.SendBufferCharge = 60000
	fragmenterA := MakePacketFragmenter(aggregateA, 1000, 60)
	fragmenterB := MakePacketFragmenter(aggregateB, 1000, 60)
	firstA, _, _, more := fragmenterA.BuildNextFragment()
	if !more {
		t.Fatal("aggregate A first fragment is also the last")
	}
	id := FragmentID{ID: 4242}
	out, _, done, err := f.Process(id, 0, 999, true, 17, firstA)
	if err != nil || out != nil || done {
		t.Fatalf("first Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	firstA.DecRef()
	firstB, _, _, more := fragmenterB.BuildNextFragment()
	if !more {
		t.Fatal("aggregate B first fragment is also the last")
	}
	firstB.DecRef()
	secondB, _, _, more := fragmenterB.BuildNextFragment()
	if more {
		t.Fatal("aggregate B second fragment is not the last")
	}
	out, _, done, err = f.Process(id, 1000, 1999, false, 17, secondB)
	if err != nil || out == nil || !done {
		t.Fatalf("second Process = (%p, %t, %v), want completed reassembly", out, done, err)
	}
	secondB.DecRef()
	fragmenterA.Release()
	fragmenterB.Release()
	aggregateA.DecRef()
	aggregateB.DecRef()
	if releasedA != 0 || releasedB != 0 {
		t.Errorf("releases with reassembled packet retained = A %d, B %d, want both 0", releasedA, releasedB)
	}
	out.DecRef()
	f.Release()
	if releasedA != 1 || releasedB != 1 {
		t.Errorf("releases after output and fragmentation release = A %d, B %d, want both 1", releasedA, releasedB)
	}
}

func TestConcurrentDuplicateReassemblyReturnsOnePacket(t *testing.T) {
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, &faketime.NullClock{}, nil)
	defer f.Release()
	releasedA := 0
	releasedB := 0
	aggregateA := newReassemblyOwnershipAggregate(&releasedA)
	aggregateB := newReassemblyOwnershipAggregate(&releasedB)
	aggregateA.GSOOptions.UDPWriteForWrite().WriteResult.SendBufferCharge = 1000
	aggregateB.GSOOptions.UDPWriteForWrite().WriteResult.SendBufferCharge = 2000
	fragmenterA := MakePacketFragmenter(aggregateA, 1000, 60)
	fragmenterB := MakePacketFragmenter(aggregateB, 1000, 60)
	firstA, _, _, more := fragmenterA.BuildNextFragment()
	if !more {
		t.Fatal("aggregate A first fragment is final")
	}
	if out, _, done, err := f.Process(FragmentID{ID: 919}, 0, 999, true, 17, firstA); err != nil || out != nil || done {
		t.Fatalf("Process A = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	firstB, _, _, more := fragmenterB.BuildNextFragment()
	if !more {
		t.Fatal("aggregate B first fragment is final")
	}
	firstB.DecRef()
	secondB, _, _, more := fragmenterB.BuildNextFragment()
	if more {
		t.Fatal("aggregate B second fragment is not final")
	}
	releasedInputs := false
	releaseInputs := func() {
		if releasedInputs {
			return
		}
		releasedInputs = true
		fragmenterA.Release()
		fragmenterB.Release()
		firstA.DecRef()
		secondB.DecRef()
		aggregateA.DecRef()
		aggregateB.DecRef()
	}
	defer releaseInputs()

	entered := make(chan struct{})
	resume := make(chan struct{})
	afterReassemblerProcessHook = func() {
		close(entered)
		<-resume
	}
	defer func() {
		afterReassemblerProcessHook = nil
	}()
	firstResultCh := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(FragmentID{ID: 919}, 1000, 1999, false, 17, secondB)
		firstResultCh <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for first completion")
	}
	duplicateEntered := make(chan struct{})
	releaseDuplicate := make(chan struct{})
	afterReassemblerProcessHook = func() {
		close(duplicateEntered)
		<-releaseDuplicate
	}
	duplicateResultCh := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(FragmentID{ID: 919}, 1000, 1999, false, 17, secondB)
		duplicateResultCh <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	select {
	case <-duplicateEntered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for duplicate completion")
	}
	afterReassemblerProcessHook = nil
	close(resume)
	close(releaseDuplicate)
	var firstResult reassemblyProcessResult
	select {
	case firstResult = <-firstResultCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for first result")
	}
	var duplicateResult reassemblyProcessResult
	select {
	case duplicateResult = <-duplicateResultCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for duplicate result")
	}
	if firstResult.err != nil || firstResult.out == nil || !firstResult.done {
		t.Fatalf("first completion = (%p, %t, %v), want completed packet", firstResult.out, firstResult.done, firstResult.err)
	}
	if duplicateResult.err != nil || duplicateResult.out != nil || duplicateResult.done {
		t.Errorf("duplicate completion = (%p, %t, %v), want no packet", duplicateResult.out, duplicateResult.done, duplicateResult.err)
	}
	if duplicateResult.out != nil {
		defer duplicateResult.out.DecRef()
	}
	firstOut := firstResult.out
	defer func() {
		if firstOut != nil {
			firstOut.DecRef()
		}
	}()
	releaseInputs()
	if releasedA != 0 || releasedB != 0 {
		t.Errorf("aggregate releases while completed packet is live = A %d, B %d, want both 0", releasedA, releasedB)
	}
	firstOut.DecRef()
	firstOut = nil
	if releasedA != 1 || releasedB != 1 {
		t.Errorf("aggregate releases after completed packet release = A %d, B %d, want both 1", releasedA, releasedB)
	}
}

func TestReassemblyChargesAllMergedOwners(t *testing.T) {
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, &faketime.NullClock{}, nil)
	releasedSecond := 0
	first := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(make([]byte, 8))})
	second := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(make([]byte, 8)),
		OnRelease: func() {
			releasedSecond++
		},
	})
	secondResult := &stack.UDPWriteResult{SendBufferCharge: 2000}
	first.GSOOptions.UDPWriteForWrite().WriteResult = &stack.UDPWriteResult{SendBufferCharge: 1000}
	second.GSOOptions.UDPWriteForWrite().WriteResult = secondResult
	stack.MergeFragment(first, second)
	second.DecRef()
	fragmenter := MakePacketFragmenter(first, 8, 0)
	fragment, _, _, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	cleaned := false
	defer func() {
		if cleaned {
			return
		}
		f.Release()
		fragmenter.Release()
		fragment.DecRef()
		first.DecRef()
	}()
	if out, _, done, err := f.Process(FragmentID{ID: 937}, 0, 7, true, 17, fragment); err != nil || out != nil || done {
		t.Fatalf("Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	f.mu.Lock()
	gotSecondCharges := f.udpWriteCharges[secondResult]
	f.mu.Unlock()
	if gotSecondCharges != 1 {
		t.Errorf("second owner charge count = %d, want 1 while its owner remains retained", gotSecondCharges)
	}
	fragmenter.Release()
	fragment.DecRef()
	first.DecRef()
	if releasedSecond != 0 {
		t.Errorf("second owner released while reassembly retains it = %d, want 0", releasedSecond)
	}
	f.Release()
	if releasedSecond != 1 {
		t.Errorf("second owner releases after reassembly release = %d, want 1", releasedSecond)
	}
	cleaned = true
}

func TestUDPWriteChargeIncludesMergedOwners(t *testing.T) {
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, &faketime.NullClock{}, nil)
	defer f.Release()
	first := stack.NewPacketBuffer(stack.PacketBufferOptions{})
	first.GSOOptions.UDPWriteForWrite().WriteResult = &stack.UDPWriteResult{SendBufferCharge: 1000}
	second := stack.NewPacketBuffer(stack.PacketBufferOptions{})
	second.GSOOptions.UDPWriteForWrite().WriteResult = &stack.UDPWriteResult{SendBufferCharge: 2000}
	stack.MergeFragment(first, second)
	second.DecRef()
	f.mu.Lock()
	f.chargeUDPWriteLocked(first)
	charged := f.memSize
	f.unchargeUDPWriteLocked(first)
	remaining := f.memSize
	f.mu.Unlock()
	first.DecRef()
	if charged != 3000 {
		t.Errorf("merged write charge = %d, want 3000", charged)
	}
	if remaining != 0 {
		t.Errorf("memory charge after merged write release = %d, want 0", remaining)
	}
}

type reassemblyProcessResult struct {
	out  *stack.PacketBuffer
	done bool
	err  error
}

func waitForReassemblyProcessResult(t *testing.T, done <-chan reassemblyProcessResult) reassemblyProcessResult {
	t.Helper()
	select {
	case result := <-done:
		return result
	case <-time.After(time.Second):
		t.Fatal("reassembly Process did not finish")
		return reassemblyProcessResult{}
	}
}

func TestReassemblyReleaseBetweenProcessAndCharge(t *testing.T) {
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, &faketime.NullClock{}, nil)
	defer f.Release()
	released := 0
	aggregate := newReassemblyOwnershipAggregate(&released)
	defer aggregate.DecRef()
	aggregate.GSOOptions.UDPWriteForWrite().WriteResult.SendBufferCharge = 1000
	fragmenter := MakePacketFragmenter(aggregate, 1000, 60)
	defer fragmenter.Release()
	first, _, _, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	defer first.DecRef()
	id := FragmentID{ID: 77}
	out, _, done, err := f.Process(id, 0, 999, true, 17, first)
	if err != nil || out != nil || done {
		t.Fatalf("first Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	second, _, _, more := fragmenter.BuildNextFragment()
	if more {
		t.Fatal("second fragment is not the last")
	}
	defer second.DecRef()
	entered := make(chan struct{})
	resume := make(chan struct{})
	afterReassemblerProcessHook = func() {
		close(entered)
		<-resume
	}
	defer func() {
		afterReassemblerProcessHook = nil
	}()
	resultCh := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(id, 1000, 1999, false, 17, second)
		resultCh <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for fragment processing")
	}
	f.mu.Lock()
	f.release(f.reassemblers[id], true /* timedOut */)
	f.mu.Unlock()
	close(resume)
	var result reassemblyProcessResult
	select {
	case result = <-resultCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for raced Process")
	}
	if result.err != nil || result.out == nil || !result.done {
		t.Fatalf("raced Process = (%p, %t, %v), want completed reassembly", result.out, result.done, result.err)
	}
	result.out.DecRef()
	f.mu.Lock()
	memSize := f.memSize
	charges := len(f.udpWriteCharges)
	reassemblers := len(f.reassemblers)
	f.mu.Unlock()
	if reassemblers != 0 {
		t.Fatalf("reassemblers after release = %d, want 0", reassemblers)
	}
	if memSize != 0 || charges != 0 {
		t.Errorf("released reassembly leaves memSize = %d and UDP write charges = %d, want both 0", memSize, charges)
	}
}

func TestReassemblyReleaseSkipsUnchargedFragment(t *testing.T) {
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, &faketime.NullClock{}, nil)
	defer f.Release()
	released := 0
	aggregate := newReassemblyOwnershipAggregate(&released)
	defer aggregate.DecRef()
	const charge = int64(60000)
	aggregate.GSOOptions.UDPWriteForWrite().WriteResult.SendBufferCharge = charge

	fragmenterA := MakePacketFragmenter(aggregate, 1000, 60)
	defer fragmenterA.Release()
	firstA, _, _, more := fragmenterA.BuildNextFragment()
	if !more {
		t.Fatal("first A fragment is also the last")
	}
	idA := FragmentID{ID: 1}
	if out, _, done, err := f.Process(idA, 0, 999, true, 17, firstA); err != nil || out != nil || done {
		t.Fatalf("Process A = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	firstACharge := 2*firstA.MemSize() - int(firstA.Data().Size()) + stack.PacketBufferStructSize
	firstA.DecRef()

	fragmenterB := MakePacketFragmenter(aggregate, 1000, 60)
	defer fragmenterB.Release()
	firstB, _, _, more := fragmenterB.BuildNextFragment()
	if !more {
		t.Fatal("first B fragment is also the last")
	}
	defer firstB.DecRef()
	idB := FragmentID{ID: 2}
	entered := make(chan struct{})
	resume := make(chan struct{})
	afterReassemblerProcessHook = func() {
		close(entered)
		<-resume
	}
	defer func() {
		afterReassemblerProcessHook = nil
	}()
	resultCh := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(idB, 0, 999, true, 17, firstB)
		resultCh <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for fragment B processing")
	}
	f.mu.Lock()
	f.release(f.reassemblers[idB], false /* timedOut */)
	f.mu.Unlock()
	close(resume)
	var result reassemblyProcessResult
	select {
	case result = <-resultCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for raced Process B")
	}
	if result.err != nil {
		t.Fatalf("raced Process B error = %v", result.err)
	}
	f.mu.Lock()
	gotMemSize := f.memSize
	gotCharges := f.udpWriteCharges[aggregate.GSOOptions.UDPWriteForRead().WriteResult]
	gotReassemblers := len(f.reassemblers)
	_, aliveA := f.reassemblers[idA]
	f.mu.Unlock()
	if !aliveA || gotReassemblers != 1 {
		t.Fatalf("live reassemblers = %d, A alive = %t, want only A", gotReassemblers, aliveA)
	}
	if gotCharges != 1 || gotMemSize != firstACharge+int(charge) {
		t.Errorf("live reassembly charge = %d bytes and %d references, want %d bytes and 1 reference", gotMemSize, gotCharges, firstACharge+int(charge))
	}
}

func TestReassemblyFirstWriteChargeAfterRestore(t *testing.T) {
	clock := faketime.NewManualClock()
	original := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, nil)
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, original); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	original.Release()
	restored := new(Fragmentation)
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restored.Release()
	restored.mu.Lock()
	restoredCharges := restored.udpWriteCharges
	restored.mu.Unlock()
	if restoredCharges == nil {
		t.Fatal("restored charge map was not rebuilt")
	}
	if len(restoredCharges) != 0 {
		t.Errorf("restored charge map entries = %d, want 0", len(restoredCharges))
	}

	released := 0
	aggregate := newReassemblyOwnershipAggregate(&released)
	defer aggregate.DecRef()
	const charge = int64(60000)
	aggregate.GSOOptions.UDPWriteForWrite().WriteResult.SendBufferCharge = charge
	fragmenter := MakePacketFragmenter(aggregate, 1000, 60)
	defer fragmenter.Release()
	fragment, _, _, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	defer fragment.DecRef()
	if out, _, done, err := restored.Process(FragmentID{ID: 10}, 0, 999, true, 17, fragment); err != nil || out != nil || done {
		t.Fatalf("Process after restore = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	fragmentCharge := 2*fragment.MemSize() - int(fragment.Data().Size()) + stack.PacketBufferStructSize
	restored.mu.Lock()
	gotMemSize := restored.memSize
	gotCharges := restored.udpWriteCharges[aggregate.GSOOptions.UDPWriteForRead().WriteResult]
	restored.mu.Unlock()
	if gotCharges != 1 || gotMemSize != fragmentCharge+int(charge) {
		t.Errorf("first post-restore charge = %d bytes and %d references, want %d bytes and 1 reference", gotMemSize, gotCharges, fragmentCharge+int(charge))
	}
	restored.Release()
	restored.mu.Lock()
	staleCharges := restored.udpWriteCharges[aggregate.GSOOptions.UDPWriteForRead().WriteResult]
	finalMemSize := restored.memSize
	restored.mu.Unlock()
	if staleCharges != 0 || finalMemSize != 0 {
		t.Errorf("release leaves %d bytes and %d charge references, want both 0", finalMemSize, staleCharges)
	}
}

func TestReassemblyChargesForwardedAncestor(t *testing.T) {
	released := 0
	aggregate := newReassemblyOwnershipAggregate(&released)
	const charge = int64(60000)
	aggregate.GSOOptions.UDPWriteForWrite().WriteResult.SendBufferCharge = charge
	forwarded := aggregate.DeepCopyForForwarding(64)
	forwardedMemSize := forwarded.MemSize()
	fragmenter := MakePacketFragmenter(forwarded, 1000, 60)
	defer fragmenter.Release()
	fragment, _, _, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	want := int(charge) + forwardedMemSize + 2*fragment.MemSize() - int(fragment.Data().Size()) + stack.PacketBufferStructSize
	f := NewFragmentation(minBlockSize, want, 0, reassembleTimeout, &faketime.NullClock{}, nil)
	out, _, done, err := f.Process(FragmentID{ID: 41}, 0, 999, true, 17, fragment)
	if err != nil || out != nil || done {
		t.Fatalf("Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	fragment.DecRef()
	forwarded.DecRef()
	aggregate.DecRef()
	if released != 0 {
		t.Fatalf("aggregate released while reassembly retains its forwarding chain = %d, want 0", released)
	}
	f.mu.Lock()
	got := f.memSize
	f.mu.Unlock()
	if got != want {
		t.Errorf("reassembly retained bytes = %d, want %d with the stored clone and forwarding ancestor", got, want)
	}
	f.Release()
	if released != 1 {
		t.Errorf("aggregate release count after reassembly release = %d, want 1", released)
	}
}

type testTimeoutHandler struct {
	pkt *stack.PacketBuffer
}

func (h *testTimeoutHandler) OnReassemblyTimeout(pkt *stack.PacketBuffer) {
	if pkt != nil {
		h.pkt = pkt.Clone()
	}
}

func TestTimeoutHandler(t *testing.T) {
	const (
		proto = 99
	)

	pk1 := pkt(1, "1")
	defer pk1.DecRef()
	pk2 := pkt(1, "2")
	defer pk2.DecRef()

	type processParam struct {
		first uint16
		last  uint16
		more  bool
		pkt   *stack.PacketBuffer
	}

	tests := []struct {
		name      string
		params    []processParam
		wantError bool
		wantPkt   *stack.PacketBuffer
	}{
		{
			name: "onTimeout runs",
			params: []processParam{
				{
					first: 0,
					last:  0,
					more:  true,
					pkt:   pk1,
				},
			},
			wantError: false,
			wantPkt:   pk1,
		},
		{
			name: "no first fragment",
			params: []processParam{
				{
					first: 1,
					last:  1,
					more:  true,
					pkt:   pk1,
				},
			},
			wantError: false,
			wantPkt:   nil,
		},
		{
			name: "second pkt is ignored",
			params: []processParam{
				{
					first: 0,
					last:  0,
					more:  true,
					pkt:   pk1,
				},
				{
					first: 0,
					last:  0,
					more:  true,
					pkt:   pk2,
				},
			},
			wantError: false,
			wantPkt:   pk1,
		},
		{
			name: "invalid args - first is greater than last",
			params: []processParam{
				{
					first: 1,
					last:  0,
					more:  true,
					pkt:   pk1,
				},
			},
			wantError: true,
			wantPkt:   nil,
		},
	}

	id := FragmentID{ID: 0}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler := &testTimeoutHandler{pkt: nil}
			defer func() {
				if handler.pkt != nil {
					handler.pkt.DecRef()
				}
			}()

			f := NewFragmentation(minBlockSize, HighFragThreshold, LowFragThreshold, reassembleTimeout, &faketime.NullClock{}, handler)

			for _, p := range test.params {
				if _, _, _, err := f.Process(id, p.first, p.last, p.more, proto, p.pkt); err != nil && !test.wantError {
					t.Errorf("f.Process error = %s", err)
				}
			}
			if !test.wantError {
				f.mu.Lock()
				r, ok := f.reassemblers[id]
				if ok {
					f.release(r, true)
				}
				f.mu.Unlock()
				if !ok {
					t.Fatal("Reassembler not found")
				}
			}
			switch {
			case handler.pkt != nil && test.wantPkt == nil:
				t.Errorf("got handler.pkt = not nil (pkt.Data = %x), want = nil", handler.pkt.Data().AsRange().ToSlice())
			case handler.pkt == nil && test.wantPkt != nil:
				t.Errorf("got handler.pkt = nil, want = not nil (pkt.Data = %x)", test.wantPkt.Data().AsRange().ToSlice())
			case handler.pkt != nil && test.wantPkt != nil:
				if diff := cmp.Diff(test.wantPkt.Data().AsRange().ToSlice(), handler.pkt.Data().AsRange().ToSlice()); diff != "" {
					t.Errorf("pkt.Data mismatch (-want, +got):\n%s", diff)
				}
			}
		})
	}
}

type pendingPacketsTimeoutHandler struct {
	fragmentation *Fragmentation
}

func (h *pendingPacketsTimeoutHandler) OnReassemblyTimeout(*stack.PacketBuffer) {
	packets := h.fragmentation.PendingUDPWritePackets()
	for _, pkt := range packets {
		pkt.DecRef()
	}
}

func TestTimeoutHandlerCanGatherPendingPackets(t *testing.T) {
	handler := &pendingPacketsTimeoutHandler{}
	f := NewFragmentation(minBlockSize, HighFragThreshold, LowFragThreshold, reassembleTimeout, &faketime.NullClock{}, handler)
	handler.fragmentation = f
	p := pkt(1, "1")
	defer p.DecRef()
	id := FragmentID{ID: 42}
	if _, _, done, err := f.Process(id, 0, 0, true, 17, p); err != nil || done {
		t.Fatalf("Process = (done %t, err %v), want incomplete reassembly", done, err)
	}
	released := make(chan struct{})
	go func() {
		f.mu.Lock()
		f.release(f.reassemblers[id], true)
		f.mu.Unlock()
		close(released)
	}()
	select {
	case <-released:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout handler deadlocked gathering pending packets")
	}
	f.Release()
}

type releaseJobCountingClock struct {
	*faketime.ManualClock
	mu        sync.Mutex
	scheduled int
	fired     int
	durations []time.Duration
}

func (c *releaseJobCountingClock) AfterFunc(d time.Duration, f func()) tcpip.Timer {
	c.mu.Lock()
	c.scheduled++
	c.durations = append(c.durations, d)
	c.mu.Unlock()
	return c.ManualClock.AfterFunc(d, func() {
		c.mu.Lock()
		c.fired++
		c.mu.Unlock()
		f()
	})
}

func (c *releaseJobCountingClock) counts() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.scheduled, c.fired
}

func (c *releaseJobCountingClock) lastDuration() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.durations) == 0 {
		return -1
	}
	return c.durations[len(c.durations)-1]
}

func TestRestoreDefersReleaseJobArming(t *testing.T) {
	clock := &releaseJobCountingClock{ManualClock: faketime.NewManualClock()}
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, nil)
	defer f.Release()
	first := pkt(1, "A")
	defer first.DecRef()
	if _, _, done, err := f.Process(FragmentID{ID: 1}, 0, 0, true, 17, first); err != nil || done {
		t.Fatalf("Process = (done %t, err %v), want incomplete reassembly", done, err)
	}
	if scheduled, _ := clock.counts(); scheduled != 1 {
		t.Fatalf("initial release job schedules = %d, want 1", scheduled)
	}
	f.afterLoad(context.Background())
	if scheduled, _ := clock.counts(); scheduled != 1 {
		t.Errorf("release job schedules after accounting load = %d, want 1 before post-clock restore", scheduled)
	}
	f.Restore()
	if scheduled, _ := clock.counts(); scheduled != 2 {
		t.Errorf("release job schedules after post-clock restore = %d, want 2", scheduled)
	}
}

type blockingReassemblyTimeoutHandler struct {
	entered chan struct{}
	resume  chan struct{}
	mu      sync.Mutex
	calls   int
}

func (h *blockingReassemblyTimeoutHandler) OnReassemblyTimeout(*stack.PacketBuffer) {
	h.mu.Lock()
	h.calls++
	call := h.calls
	h.mu.Unlock()
	if call == 1 {
		close(h.entered)
		<-h.resume
	}
}

func TestReassemblyTimeoutDoesNotDuplicateReleaseJob(t *testing.T) {
	clock := &releaseJobCountingClock{ManualClock: faketime.NewManualClock()}
	handler := &blockingReassemblyTimeoutHandler{entered: make(chan struct{}), resume: make(chan struct{})}
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, handler)
	defer func() {
		select {
		case <-handler.resume:
		default:
			close(handler.resume)
		}
		f.Release()
	}()
	firstA := pkt(1, "A")
	defer firstA.DecRef()
	if _, _, done, err := f.Process(FragmentID{ID: 1}, 0, 0, true, 17, firstA); err != nil || done {
		t.Fatalf("Process A = (done %t, err %v), want incomplete reassembly", done, err)
	}
	advanced := make(chan struct{})
	go func() {
		clock.Advance(reassembleTimeout)
		close(advanced)
	}()
	select {
	case <-handler.entered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for reassembly timeout handler")
	}
	firstB := pkt(1, "B")
	defer firstB.DecRef()
	if _, _, done, err := f.Process(FragmentID{ID: 2}, 0, 0, true, 17, firstB); err != nil || done {
		t.Fatalf("Process B = (done %t, err %v), want incomplete reassembly", done, err)
	}
	scheduledDuringTimeout, _ := clock.counts()
	close(handler.resume)
	select {
	case <-advanced:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for release job")
	}
	scheduledAfterTimeout, _ := clock.counts()
	if scheduledDuringTimeout != 2 || scheduledAfterTimeout != 2 {
		t.Errorf("release job schedules = %d during timeout and %d after timeout, want 2 and 2", scheduledDuringTimeout, scheduledAfterTimeout)
	}
	clock.Advance(reassembleTimeout)
	scheduled, fired := clock.counts()
	if scheduled != 2 || fired != 2 {
		t.Errorf("release job schedules and firings = %d and %d, want 2 and 2", scheduled, fired)
	}
}

type timeoutInsertionHandler struct {
	fragmentation *Fragmentation
	clock         *faketime.ManualClock
	third         *stack.PacketBuffer
	calls         int
	err           error
}

func (h *timeoutInsertionHandler) OnReassemblyTimeout(*stack.PacketBuffer) {
	h.calls++
	if h.calls != 1 || h.err != nil {
		return
	}
	h.clock.Advance(30 * time.Second)
	_, _, done, err := h.fragmentation.Process(FragmentID{ID: 3}, 0, 0, true, 17, h.third)
	if err != nil {
		h.err = err
	}
	if done {
		h.err = ErrInvalidArgs
	}
}

func TestTimeoutInsertionUsesFreshClock(t *testing.T) {
	const timeout = 60 * time.Second
	clock := &releaseJobCountingClock{ManualClock: faketime.NewManualClock()}
	first := pkt(1, "1")
	defer first.DecRef()
	second := pkt(1, "2")
	defer second.DecRef()
	third := pkt(1, "3")
	defer third.DecRef()
	handler := &timeoutInsertionHandler{clock: clock.ManualClock, third: third}
	f := NewFragmentation(minBlockSize, HighFragThreshold, LowFragThreshold, timeout, clock, handler)
	defer f.Release()
	handler.fragmentation = f
	for _, fragment := range []struct {
		id  FragmentID
		pkt *stack.PacketBuffer
	}{{FragmentID{ID: 1}, first}, {FragmentID{ID: 2}, second}} {
		if _, _, done, err := f.Process(fragment.id, 0, 0, true, 17, fragment.pkt); err != nil || done {
			t.Fatalf("Process(%d) = (done %t, err %v), want incomplete reassembly", fragment.id.ID, done, err)
		}
	}
	clock.Advance(timeout)
	if handler.err != nil {
		t.Fatalf("inserting a fragment during timeout handling: %v", handler.err)
	}
	if got := clock.lastDuration(); got != timeout {
		t.Fatalf("new reassembler scheduled after %v, want %v", got, timeout)
	}
}

type expiredChargeTimeoutHandler struct {
	fragmentation *Fragmentation
	third         *stack.PacketBuffer
	calls         int
	err           error
}

func (h *expiredChargeTimeoutHandler) OnReassemblyTimeout(*stack.PacketBuffer) {
	h.calls++
	if h.calls != 1 {
		return
	}
	_, _, done, err := h.fragmentation.Process(FragmentID{ID: 3}, 0, 0, true, 17, h.third)
	if err != nil {
		h.err = err
	}
	if done {
		h.err = ErrInvalidArgs
	}
}

func TestTimeoutInsertionDropsExpiredChargeBeforeEviction(t *testing.T) {
	const timeout = time.Minute
	clock := faketime.NewManualClock()
	released := 0
	aggregate := newReassemblyOwnershipAggregate(&released)
	defer aggregate.DecRef()
	aggregate.GSOOptions.UDPWriteForWrite().WriteResult.SendBufferCharge = 60000
	fragmenter := MakePacketFragmenter(aggregate, 1000, 60)
	first, _, _, more := fragmenter.BuildNextFragment()
	if !more {
		t.Fatal("first fragment is also the last")
	}
	defer first.DecRef()
	defer fragmenter.Release()
	second := pkt(1, "B")
	defer second.DecRef()
	third := pkt(1, "C")
	defer third.DecRef()
	handler := &expiredChargeTimeoutHandler{third: third}
	f := NewFragmentation(minBlockSize, 1<<20, 0, timeout, clock, handler)
	defer f.Release()
	handler.fragmentation = f
	if out, _, done, err := f.Process(FragmentID{ID: 1}, 0, 999, true, 17, first); err != nil || out != nil || done {
		t.Fatalf("Process A = (%p, %t, %v), want incomplete", out, done, err)
	}
	clock.Advance(timeout / 2)
	if out, _, done, err := f.Process(FragmentID{ID: 2}, 0, 0, true, 17, second); err != nil || out != nil || done {
		t.Fatalf("Process B = (%p, %t, %v), want incomplete", out, done, err)
	}
	f.mu.Lock()
	f.highLimit = second.MemSize() + third.MemSize()
	f.lowLimit = f.highLimit
	f.mu.Unlock()
	clock.Advance(timeout / 2)
	if handler.err != nil {
		t.Fatalf("inserting C during A's timeout: %v", handler.err)
	}
	f.mu.Lock()
	_, hasB := f.reassemblers[FragmentID{ID: 2}]
	_, hasC := f.reassemblers[FragmentID{ID: 3}]
	memSize := f.memSize
	f.mu.Unlock()
	if !hasB || !hasC {
		t.Errorf("reassemblers after A's timeout and C insertion: B %t, C %t, want both retained", hasB, hasC)
	}
	if want := second.MemSize() + third.MemSize(); memSize != want {
		t.Errorf("retained bytes after A's timeout and C insertion = %d, want %d", memSize, want)
	}
}

func TestFragmentSurvivesReleaseJob(t *testing.T) {
	handler := &testTimeoutHandler{pkt: nil}
	c := faketime.NewManualClock()
	f := NewFragmentation(minBlockSize, HighFragThreshold, LowFragThreshold, reassembleTimeout, c, handler)
	pkt := pkt(2, "01")
	// Values to Process don't matter except for pkt.
	resPkt, _, _, _ := f.Process(FragmentID{ID: 0}, 0, 1, false, 0, pkt)
	pkt.DecRef()
	// This clears out the references held by the reassembler.
	c.Advance(reassembleTimeout)
	// If Process doesn't give the returned packet its own reference, this will
	// fail.
	resPkt.DecRef()
}

func TestRestoreDuringTimeoutHandlerRearmsRemainingReassembler(t *testing.T) {
	clock := faketime.NewManualClock()
	handler := &blockingReassemblyTimeoutHandler{entered: make(chan struct{}), resume: make(chan struct{})}
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, handler)
	first := pkt(1, "A")
	defer first.DecRef()
	second := pkt(1, "B")
	defer second.DecRef()
	for _, p := range []struct {
		id  uint32
		pkt *stack.PacketBuffer
	}{{id: 1, pkt: first}, {id: 2, pkt: second}} {
		if out, _, done, err := f.Process(FragmentID{ID: p.id}, 0, 0, true, 17, p.pkt); err != nil || out != nil || done {
			t.Fatalf("Process(%d) = (%p, %t, %v), want incomplete", p.id, out, done, err)
		}
	}
	advanced := make(chan struct{})
	go func() {
		clock.Advance(reassembleTimeout)
		close(advanced)
	}()
	defer func() {
		select {
		case <-handler.resume:
		default:
			close(handler.resume)
		}
		select {
		case <-advanced:
		case <-time.After(time.Second):
			t.Error("original timeout callback did not finish")
		}
		f.Release()
	}()
	select {
	case <-handler.entered:
	case <-time.After(time.Second):
		t.Fatal("first timeout handler did not run")
	}
	f.mu.Lock()
	if got := len(f.reassemblers); got != 1 {
		f.mu.Unlock()
		t.Fatalf("reassemblers during blocked handler = %d, want 1", got)
	}
	f.timeoutHandler = nil
	f.mu.Unlock()
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, f); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := new(Fragmentation)
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restored.Release()
	restored.Restore()
	restored.clock.(*faketime.ManualClock).Advance(2 * reassembleTimeout)
	pending := restored.PendingUDPWritePackets()
	for _, pkt := range pending {
		pkt.DecRef()
	}
	if len(pending) != 0 {
		t.Fatalf("restored pending fragments = %d, want 0 after advancing beyond the reassembly deadline", len(pending))
	}
}

func TestReleaseWaitsForReassemblyTimeoutHandler(t *testing.T) {
	clock := faketime.NewManualClock()
	handler := &blockingReassemblyTimeoutHandler{entered: make(chan struct{}), resume: make(chan struct{})}
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, handler)
	defer func() {
		select {
		case <-handler.resume:
		default:
			close(handler.resume)
		}
		f.Release()
	}()
	first := pkt(1, "A")
	defer first.DecRef()
	if out, _, done, err := f.Process(FragmentID{ID: 1}, 0, 0, true, 17, first); err != nil || out != nil || done {
		t.Fatalf("Process = (%p, %t, %v), want incomplete", out, done, err)
	}
	advanced := make(chan struct{})
	go func() {
		clock.Advance(reassembleTimeout)
		close(advanced)
	}()
	select {
	case <-handler.entered:
	case <-time.After(time.Second):
		t.Fatal("timeout handler did not run")
	}
	releaseReturned := make(chan struct{})
	go func() {
		f.Release()
		close(releaseReturned)
	}()
	earlyRelease := false
	select {
	case <-releaseReturned:
		earlyRelease = true
	case <-time.After(100 * time.Millisecond):
	}
	close(handler.resume)
	for name, done := range map[string]<-chan struct{}{"timeout job": advanced, "Release": releaseReturned} {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatalf("%s did not finish after the timeout handler resumed", name)
		}
	}
	if earlyRelease {
		t.Fatal("Release returned while the reassembly timeout handler and its packet references were still active")
	}
}

func TestReleaseWaitsForFinalPacketCallback(t *testing.T) {
	clock := faketime.NewManualClock()
	handler := &blockingReassemblyTimeoutHandler{entered: make(chan struct{}), resume: make(chan struct{})}
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, handler)
	packetReleaseStarted := make(chan struct{})
	allowPacketRelease := make(chan struct{})
	defer func() {
		select {
		case <-handler.resume:
		default:
			close(handler.resume)
		}
		select {
		case <-allowPacketRelease:
		default:
			close(allowPacketRelease)
		}
		f.Release()
	}()
	first := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData([]byte("A")),
		OnRelease: func() {
			close(packetReleaseStarted)
			<-allowPacketRelease
		},
	})
	first.GSOOptions.UDPWriteForWrite().WriteResult = stack.NewUDPWriteResult()
	if out, _, done, err := f.Process(FragmentID{ID: 1}, 0, 0, true, 17, first); err != nil || out != nil || done {
		t.Fatalf("Process = (%p, %t, %v), want incomplete", out, done, err)
	}
	first.DecRef()
	advanced := make(chan struct{})
	go func() {
		clock.Advance(reassembleTimeout)
		close(advanced)
	}()
	select {
	case <-handler.entered:
	case <-time.After(time.Second):
		t.Fatal("timeout handler did not run")
	}
	releaseReturned := make(chan struct{})
	go func() {
		f.Release()
		close(releaseReturned)
	}()
	deadline := time.Now().Add(time.Second)
	for {
		f.mu.Lock()
		cleared := f.reassemblers == nil
		f.mu.Unlock()
		if cleared {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Release did not clear the reassembler map")
		}
		time.Sleep(time.Millisecond)
	}
	close(handler.resume)
	select {
	case <-packetReleaseStarted:
	case <-time.After(time.Second):
		t.Fatal("final packet callback did not start")
	}
	returnedBeforePacketRelease := false
	select {
	case <-releaseReturned:
		returnedBeforePacketRelease = true
	case <-time.After(100 * time.Millisecond):
	}
	close(allowPacketRelease)
	for name, done := range map[string]<-chan struct{}{"timeout job": advanced, "Release": releaseReturned} {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatalf("%s did not finish after the packet callback resumed", name)
		}
	}
	if returnedBeforePacketRelease {
		t.Fatal("Release returned while the final packet callback was still running")
	}
}

type reenterReleaseTimeoutHandler struct {
	fragmentation *Fragmentation
	entered       chan struct{}
}

func (h *reenterReleaseTimeoutHandler) OnReassemblyTimeout(*stack.PacketBuffer) {
	close(h.entered)
	h.fragmentation.Release()
}

func TestReassemblyTimeoutCanReenterRelease(t *testing.T) {
	clock := faketime.NewManualClock()
	handler := &reenterReleaseTimeoutHandler{entered: make(chan struct{})}
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, handler)
	handler.fragmentation = f
	first := pkt(1, "A")
	defer first.DecRef()
	if _, _, done, err := f.Process(FragmentID{ID: 1}, 0, 0, true, 17, first); err != nil || done {
		t.Fatalf("Process = (done %t, err %v), want incomplete reassembly", done, err)
	}
	advanced := make(chan struct{})
	go func() {
		clock.Advance(reassembleTimeout)
		close(advanced)
	}()
	select {
	case <-handler.entered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for reassembly timeout handler")
	}
	select {
	case <-advanced:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("Release deadlocked when called synchronously from the timeout handler")
	}
}

func TestSaveDuringCompletedReassembly(t *testing.T) {
	clock := faketime.NewManualClock()
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, nil)
	defer f.Release()
	first := pkt(1, "A")
	defer first.DecRef()
	second := pkt(1, "B")
	defer second.DecRef()
	id := FragmentID{ID: 77}
	if out, _, done, err := f.Process(id, 0, 0, true, 17, first); err != nil || out != nil || done {
		t.Fatalf("first Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}

	entered := make(chan struct{})
	resume := make(chan struct{})
	afterReassemblerProcessHook = func() {
		close(entered)
		<-resume
	}
	var resumeOnce sync.Once
	unblock := func() {
		resumeOnce.Do(func() {
			afterReassemblerProcessHook = nil
			close(resume)
		})
	}
	defer unblock()
	originalResult := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(id, 1, 1, false, 17, second)
		originalResult <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("final Process did not reach the post-processing hook")
	}

	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, f); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := new(Fragmentation)
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restored.Release()
	restored.Restore()
	restored.mu.Lock()
	r := restored.reassemblers[id]
	savedPayloadBytes := 0
	r.mu.Lock()
	savedCompleted := r.completed
	for _, h := range r.holes {
		if h.filled && h.pkt != nil {
			savedPayloadBytes += h.pkt.Data().Size()
		}
	}
	r.mu.Unlock()
	restored.mu.Unlock()
	if !savedCompleted || savedPayloadBytes != 1 {
		t.Fatalf("saved fixture completed=%t payloadBytes=%d, want true and 1", savedCompleted, savedPayloadBytes)
	}

	unblock()
	var original reassemblyProcessResult
	select {
	case original = <-originalResult:
	case <-time.After(time.Second):
		t.Fatal("original final Process did not finish")
	}
	if original.out != nil {
		defer original.out.DecRef()
	}
	if original.err != nil || original.out == nil || !original.done {
		t.Fatalf("original final Process = (%p, %t, %v), want completed packet", original.out, original.done, original.err)
	}

	out, _, done, err := restored.Process(id, 1, 1, false, 17, second)
	if out != nil {
		defer out.DecRef()
	}
	if err != nil || out == nil || !done {
		t.Fatalf("restored final Process = (%p, %t, %v), saved completed=%t payloadBytes=%d, want complete AB datagram", out, done, err, savedCompleted, savedPayloadBytes)
	}
	if got := string(out.Data().AsRange().ToSlice()); got != "AB" {
		t.Fatalf("restored payload = %q, want AB", got)
	}
}

func TestSaveDuringCompletedReassemblyPreservesCharges(t *testing.T) {
	clock := faketime.NewManualClock()
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, nil)
	defer f.Release()
	first := pkt(1, "A")
	defer first.DecRef()
	second := pkt(1, "B")
	defer second.DecRef()
	second.GSOOptions.UDPWriteForWrite().WriteResult = stack.NewUDPWriteResult()
	second.GSOOptions.UDPWriteForWrite().WriteResult.SendBufferCharge = 500
	id := FragmentID{ID: 77}
	if out, _, done, err := f.Process(id, 0, 0, true, 17, first); err != nil || out != nil || done {
		t.Fatalf("first Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	other := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(make([]byte, 1000))})
	defer other.DecRef()
	otherID := FragmentID{ID: 99}
	if out, _, done, err := f.Process(otherID, 0, 999, true, 17, other); err != nil || out != nil || done {
		t.Fatalf("other Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	f.mu.Lock()
	otherCharge := f.chargedMemSizes[f.reassemblers[otherID]]
	f.mu.Unlock()

	entered := make(chan struct{})
	resume := make(chan struct{})
	afterReassemblerProcessHook = func() {
		close(entered)
		<-resume
	}
	var resumeOnce sync.Once
	unblock := func() {
		resumeOnce.Do(func() {
			afterReassemblerProcessHook = nil
			close(resume)
		})
	}
	defer unblock()
	originalResult := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(id, 1, 1, false, 17, second)
		originalResult <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("final Process did not reach the post-processing hook")
	}

	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, f); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := new(Fragmentation)
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restored.Release()
	restored.Restore()
	unblock()
	original := waitForReassemblyProcessResult(t, originalResult)
	if original.err != nil || original.out == nil || !original.done {
		t.Fatalf("original final Process = (%p, %t, %v), want completed packet", original.out, original.done, original.err)
	}
	defer original.out.DecRef()

	out, _, done, err := restored.Process(id, 1, 1, false, 17, second)
	if out != nil {
		defer out.DecRef()
	}
	if err != nil || out == nil || !done {
		t.Fatalf("restored final Process = (%p, %t, %v), want completed packet", out, done, err)
	}
	restored.mu.Lock()
	got := restored.memSize
	restored.mu.Unlock()
	if got != otherCharge {
		t.Errorf("retained memory after claiming completed reassembly = %d, want independent reassembler charge %d", got, otherCharge)
	}
}

type restoreCompletedChargeOwner struct {
	charges  []int64
	releases int
}

var restoredCompletedChargeOwnerAfterLoad *restoreCompletedChargeOwner

func (*restoreCompletedChargeOwner) StateTypeName() string {
	return "gvisor.dev/gvisor/pkg/tcpip/network/internal/fragmentation.restoreCompletedChargeOwner"
}

func (*restoreCompletedChargeOwner) StateFields() []string { return nil }
func (*restoreCompletedChargeOwner) StateSave(state.Sink)  {}
func (o *restoreCompletedChargeOwner) StateLoad(context.Context, state.Source) {
	restoredCompletedChargeOwnerAfterLoad = o
}

func init() {
	state.Register((*restoreCompletedChargeOwner)(nil))
	state.Register((*restoreCompletedNetworkProtocol)(nil))
}

func (o *restoreCompletedChargeOwner) RestorePendingUDPWrite(charge int64) func() {
	o.charges = append(o.charges, charge)
	return func() { o.releases++ }
}

type restoreCompletedNetworkProtocol struct {
	fragmentation *Fragmentation
}

func (*restoreCompletedNetworkProtocol) StateTypeName() string {
	return "gvisor.dev/gvisor/pkg/tcpip/network/internal/fragmentation.restoreCompletedNetworkProtocol"
}

func (*restoreCompletedNetworkProtocol) StateFields() []string { return []string{"fragmentation"} }

func (p *restoreCompletedNetworkProtocol) StateSave(s state.Sink) {
	s.Save(0, &p.fragmentation)
}

func (p *restoreCompletedNetworkProtocol) StateLoad(_ context.Context, s state.Source) {
	s.LoadWait(0, &p.fragmentation)
	s.AfterLoad(func() {})
}

func (*restoreCompletedNetworkProtocol) Number() tcpip.NetworkProtocolNumber { return 77 }

func (*restoreCompletedNetworkProtocol) ParseAddresses([]byte) (tcpip.Address, tcpip.Address) {
	return tcpip.Address{}, tcpip.Address{}
}

func (*restoreCompletedNetworkProtocol) NewEndpoint(stack.NetworkInterface, stack.TransportDispatcher) stack.NetworkEndpoint {
	return nil
}

func (*restoreCompletedNetworkProtocol) SetOption(tcpip.SettableNetworkProtocolOption) tcpip.Error {
	return &tcpip.ErrUnknownProtocolOption{}
}

func (*restoreCompletedNetworkProtocol) Option(tcpip.GettableNetworkProtocolOption) tcpip.Error {
	return &tcpip.ErrUnknownProtocolOption{}
}

func (*restoreCompletedNetworkProtocol) Close() {}
func (*restoreCompletedNetworkProtocol) Wait()  {}

func (*restoreCompletedNetworkProtocol) Parse(*stack.PacketBuffer) (tcpip.TransportProtocolNumber, bool, bool) {
	return 0, false, false
}

func (p *restoreCompletedNetworkProtocol) PendingUDPWritePackets() []*stack.PacketBuffer {
	return p.fragmentation.PendingUDPWritePackets()
}

func TestRestoredCompletedReassemblyRetainsChargeUntilOutputRelease(t *testing.T) {
	clock := faketime.NewManualClock()
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, nil)
	defer f.Release()
	protocol := &restoreCompletedNetworkProtocol{fragmentation: f}
	originalStack := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			func(*stack.Stack) stack.NetworkProtocol { return protocol },
		},
	})
	defer originalStack.Destroy()
	first := pkt(1, "A")
	defer first.DecRef()
	second := pkt(1, "B")
	defer second.DecRef()
	restoredCompletedChargeOwnerAfterLoad = nil
	result := stack.NewUDPWriteResultForEndpointStats(&tcpip.TransportEndpointStats{})
	result.WriteOwner = &restoreCompletedChargeOwner{}
	result.SendBufferCharge = 500
	second.GSOOptions.UDPWriteForWrite().WriteResult = result
	id := FragmentID{ID: 77}
	if out, _, done, err := f.Process(id, 0, 0, true, 17, first); err != nil || out != nil || done {
		t.Fatalf("first Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}

	entered := make(chan struct{})
	resume := make(chan struct{})
	afterReassemblerProcessHook = func() {
		close(entered)
		<-resume
	}
	var resumeOnce sync.Once
	unblock := func() {
		resumeOnce.Do(func() {
			afterReassemblerProcessHook = nil
			close(resume)
		})
	}
	defer unblock()
	originalResult := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(id, 1, 1, false, 17, second)
		originalResult <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("final Process did not reach the post-processing hook")
	}

	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, originalStack); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restoredStack := stack.New(stack.Options{})
	if _, err := state.Load(context.Background(), &saved, restoredStack); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restoredStack.Destroy()
	restoredProtocol, ok := restoredStack.NetworkProtocolInstance(protocol.Number()).(*restoreCompletedNetworkProtocol)
	if !ok {
		t.Fatal("restored protocol is missing")
	}
	restoredFragmentation := restoredProtocol.fragmentation
	defer restoredFragmentation.Release()
	restoredStack.ResetConfig()
	restoredStack.Restore()
	restoredFragmentation.Restore()

	// The completed output is the sole packet exposed for restored-charge
	// attachment, even though this reassembly contains two saved fragments.
	restoredFragmentation.mu.Lock()
	r := restoredFragmentation.reassemblers[id]
	r.mu.Lock()
	wantOutput := r.returned
	r.mu.Unlock()
	restoredFragmentation.mu.Unlock()
	gathered := restoredFragmentation.PendingUDPWritePackets()
	if len(gathered) != 1 || gathered[0] != wantOutput {
		t.Fatalf("PendingUDPWritePackets returned %d packets, want only completed output %p", len(gathered), wantOutput)
	}
	for _, pkt := range gathered {
		pkt.DecRef()
	}

	owner := restoredCompletedChargeOwnerAfterLoad
	if owner == nil {
		t.Fatal("restored owner is missing")
	}
	if len(owner.charges) != 1 || owner.charges[0] != 500 {
		t.Fatalf("restored charges = %v, want [500]", owner.charges)
	}

	unblock()
	original := waitForReassemblyProcessResult(t, originalResult)
	if original.err != nil || original.out == nil || !original.done {
		t.Fatalf("original final Process = (%p, %t, %v), want completed packet", original.out, original.done, original.err)
	}
	defer original.out.DecRef()

	out, _, done, err := restoredFragmentation.Process(id, 1, 1, false, 17, second)
	if out != nil {
		defer func() {
			if out != nil {
				out.DecRef()
			}
		}()
	}
	if err != nil || out == nil || !done {
		t.Fatalf("restored final Process = (%p, %t, %v), want completed packet", out, done, err)
	}
	if owner.releases != 0 {
		t.Fatalf("restored sender charge released %d times while completed output is still live, want 0", owner.releases)
	}
	out.DecRef()
	out = nil
	if owner.releases != 1 {
		t.Fatalf("restored sender charge releases after output release = %d, want 1", owner.releases)
	}
}

func TestRestoredCompletedReassemblyRejectsWrongFragment(t *testing.T) {
	clock := faketime.NewManualClock()
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, nil)
	defer f.Release()
	first := pkt(1, "A")
	defer first.DecRef()
	second := pkt(1, "B")
	defer second.DecRef()
	wrong := pkt(1, "X")
	defer wrong.DecRef()
	id := FragmentID{ID: 77}
	if out, _, done, err := f.Process(id, 0, 0, true, 17, first); err != nil || out != nil || done {
		t.Fatalf("first Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}

	entered := make(chan struct{})
	resume := make(chan struct{})
	afterReassemblerProcessHook = func() {
		close(entered)
		<-resume
	}
	var resumeOnce sync.Once
	unblock := func() {
		resumeOnce.Do(func() {
			afterReassemblerProcessHook = nil
			close(resume)
		})
	}
	defer unblock()
	originalResult := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(id, 1, 1, false, 17, second)
		originalResult <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("final Process did not reach the post-processing hook")
	}

	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, f); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := new(Fragmentation)
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restored.Release()
	restored.Restore()
	unblock()
	original := waitForReassemblyProcessResult(t, originalResult)
	if original.out != nil {
		defer original.out.DecRef()
	}
	if original.err != nil || original.out == nil || !original.done {
		t.Fatalf("original final Process = (%p, %t, %v), want completed packet", original.out, original.done, original.err)
	}

	reject := func(first, last uint16, more bool, proto uint8, pkt *stack.PacketBuffer) {
		t.Helper()
		out, _, done, err := restored.Process(id, first, last, more, proto, pkt)
		if out != nil {
			defer out.DecRef()
		}
		if out != nil || done || err != nil {
			t.Errorf("wrong restored Process = (%p, %t, %v), want no packet, not done, no error", out, done, err)
		}
	}
	for _, test := range []struct {
		name        string
		first, last uint16
		more        bool
		proto       uint8
		pkt         *stack.PacketBuffer
	}{
		{name: "offset", first: 2, last: 2, more: true, proto: 17, pkt: second},
		{name: "flags", first: 1, last: 1, more: true, proto: 17, pkt: second},
		{name: "protocol", first: 1, last: 1, more: false, proto: 6, pkt: second},
		{name: "payload", first: 1, last: 1, more: false, proto: 17, pkt: wrong},
	} {
		t.Run(test.name, func(t *testing.T) {
			reject(test.first, test.last, test.more, test.proto, test.pkt)
		})
	}
	out, _, done, err := restored.Process(id, 1, 1, false, 17, second)
	if out != nil {
		defer out.DecRef()
	}
	if err != nil || out == nil || !done {
		t.Errorf("valid restored final Process after wrong fragments = (%p, %t, %v), want complete AB datagram", out, done, err)
	} else if got := string(out.Data().AsRange().ToSlice()); got != "AB" {
		t.Errorf("valid restored payload = %q, want AB", got)
	}
}

func blockAfterReassemblerProcessForTest(t *testing.T) (<-chan struct{}, func()) {
	t.Helper()
	entered := make(chan struct{})
	resume := make(chan struct{})
	afterReassemblerProcessHook = func() {
		close(entered)
		<-resume
	}
	var once sync.Once
	return entered, func() {
		once.Do(func() {
			afterReassemblerProcessHook = nil
			close(resume)
		})
	}
}

func waitForReassemblerProcessHook(t *testing.T, entered <-chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("Process did not reach the post-processing hook")
	}
}

func TestSaveDuringIncompleteReassemblyAccounting(t *testing.T) {
	clock := faketime.NewManualClock()
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, nil)
	defer f.Release()
	first := pkt(1, "A")
	defer first.DecRef()
	const sendBufferCharge = 500
	first.GSOOptions.UDPWriteForWrite().WriteResult = stack.NewUDPWriteResult()
	first.GSOOptions.UDPWriteForWrite().WriteResult.SendBufferCharge = sendBufferCharge
	id := FragmentID{ID: 771}
	entered, unblock := blockAfterReassemblerProcessForTest(t)
	defer unblock()
	originalResult := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(id, 0, 0, true, 17, first)
		originalResult <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	waitForReassemblerProcessHook(t, entered)

	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, f); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := new(Fragmentation)
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restored.Release()
	restored.Restore()
	unblock()
	original := waitForReassemblyProcessResult(t, originalResult)
	if original.out != nil {
		defer original.out.DecRef()
	}
	if original.err != nil || original.out != nil || original.done {
		t.Fatalf("original incomplete Process = (%p, %t, %v), want no output", original.out, original.done, original.err)
	}

	restored.mu.Lock()
	r := restored.reassemblers[id]
	r.mu.Lock()
	expected := sendBufferCharge
	for _, h := range r.holes {
		if h.filled && h.pkt != nil {
			expected += h.pkt.MemSize() + h.pkt.GSOOptions.UDPWriteForRead().WriteResultRetainedParentMemSize
		}
	}
	r.mu.Unlock()
	got := restored.memSize
	restored.mu.Unlock()
	if got != expected {
		t.Errorf("restored incomplete reassembly memory = %d, want stored fragment, parent and sender charge %d", got, expected)
	}

	out, _, done, err := restored.Process(id, 0, 0, true, 17, first)
	if out != nil {
		defer out.DecRef()
	}
	if err != nil || out != nil || done {
		t.Fatalf("duplicate restored Process = (%p, %t, %v), want no output", out, done, err)
	}
	restored.mu.Lock()
	got = restored.memSize
	restored.mu.Unlock()
	if got != expected {
		t.Errorf("memory after duplicate restored Process = %d, want %d", got, expected)
	}
	restored.Release()
	restored.mu.Lock()
	got = restored.memSize
	restored.mu.Unlock()
	if got != 0 {
		t.Errorf("memory after restored reassembly release = %d, want 0", got)
	}
}

func TestRestoredCompletedReassemblyTimesOutWithoutProcess(t *testing.T) {
	clock := faketime.NewManualClock()
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, nil)
	defer f.Release()
	protocol := &restoreCompletedNetworkProtocol{fragmentation: f}
	originalStack := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			func(*stack.Stack) stack.NetworkProtocol { return protocol },
		},
	})
	defer originalStack.Destroy()
	first := pkt(1, "A")
	defer first.DecRef()
	second := pkt(1, "B")
	defer second.DecRef()
	restoredCompletedChargeOwnerAfterLoad = nil
	result := stack.NewUDPWriteResultForEndpointStats(&tcpip.TransportEndpointStats{})
	result.WriteOwner = &restoreCompletedChargeOwner{}
	result.SendBufferCharge = 500
	second.GSOOptions.UDPWriteForWrite().WriteResult = result
	id := FragmentID{ID: 772}
	if out, _, done, err := f.Process(id, 0, 0, true, 17, first); err != nil || out != nil || done {
		t.Fatalf("first Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	entered, unblock := blockAfterReassemblerProcessForTest(t)
	defer unblock()
	originalResult := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(id, 1, 1, false, 17, second)
		originalResult <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	waitForReassemblerProcessHook(t, entered)

	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, originalStack); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restoredStack := stack.New(stack.Options{})
	if _, err := state.Load(context.Background(), &saved, restoredStack); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restoredStack.Destroy()
	restoredProtocol := restoredStack.NetworkProtocolInstance(protocol.Number()).(*restoreCompletedNetworkProtocol)
	restoredFragmentation := restoredProtocol.fragmentation
	defer restoredFragmentation.Release()
	restoredStack.ResetConfig()
	restoredStack.Restore()
	restoredFragmentation.Restore()
	owner := restoredCompletedChargeOwnerAfterLoad
	if owner == nil || len(owner.charges) != 1 {
		t.Fatalf("restored owner charges = %v, want one", owner.charges)
	}
	unblock()
	original := waitForReassemblyProcessResult(t, originalResult)
	if original.out != nil {
		defer original.out.DecRef()
	}
	if original.err != nil || original.out == nil || !original.done {
		t.Fatalf("original final Process = (%p, %t, %v), want completed packet", original.out, original.done, original.err)
	}

	restoredClock := restoredFragmentation.clock.(*faketime.ManualClock)
	restoredClock.Advance(reassembleTimeout)
	restoredClock.RunImmediatelyScheduledJobs()
	pending := restoredFragmentation.PendingUDPWritePackets()
	for _, pkt := range pending {
		pkt.DecRef()
	}
	if len(pending) != 0 {
		t.Fatalf("fresh restore retained %d packets after timeout without a Process call, want 0", len(pending))
	}
	if owner.releases != 1 {
		t.Fatalf("restored sender charge releases = %d, want 1 after timeout", owner.releases)
	}
}

func TestRestoredCompletedReassemblyDoesNotBlockUnrelatedTimeout(t *testing.T) {
	clock := faketime.NewManualClock()
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, nil)
	defer f.Release()
	first := pkt(1, "A")
	defer first.DecRef()
	second := pkt(1, "B")
	defer second.DecRef()
	id := FragmentID{ID: 774}
	if out, _, done, err := f.Process(id, 0, 0, true, 17, first); err != nil || out != nil || done {
		t.Fatalf("first Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	entered, unblock := blockAfterReassemblerProcessForTest(t)
	defer unblock()
	originalResult := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(id, 1, 1, false, 17, second)
		originalResult <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	waitForReassemblerProcessHook(t, entered)

	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, f); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := new(Fragmentation)
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restored.Release()
	restored.Restore()
	restoredClock, ok := restored.clock.(*faketime.ManualClock)
	if !ok {
		t.Fatalf("restored clock has type %T, want *faketime.ManualClock", restored.clock)
	}
	unblock()
	original := waitForReassemblyProcessResult(t, originalResult)
	if original.out != nil {
		defer original.out.DecRef()
	}
	if original.err != nil || original.out == nil || !original.done {
		t.Fatalf("original final Process = (%p, %t, %v), want completed packet", original.out, original.done, original.err)
	}

	other := pkt(1, "C")
	defer other.DecRef()
	otherID := FragmentID{ID: 775}
	if out, _, done, err := restored.Process(otherID, 0, 0, true, 17, other); err != nil || out != nil || done {
		t.Fatalf("unrelated Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	restoredClock.Advance(reassembleTimeout)
	restoredClock.RunImmediatelyScheduledJobs()
	restored.mu.Lock()
	_, completedPresent := restored.reassemblers[id]
	_, otherPresent := restored.reassemblers[otherID]
	restored.mu.Unlock()
	if completedPresent {
		t.Fatal("restored completed reassembly survived its timeout without a matching claim")
	}
	if otherPresent {
		t.Fatal("unrelated reassembly survived its timeout behind a restored completed reassembly")
	}

	out, _, done, err := restored.Process(id, 1, 1, false, 17, second)
	if out != nil {
		defer out.DecRef()
	}
	if err != nil || out != nil || done {
		t.Fatalf("restored final Process after unrelated timeout = (%p, %t, %v), want new incomplete reassembly", out, done, err)
	}
}

func TestRestoredCompletedReassemblyPreservesPreclaimCharge(t *testing.T) {
	clock := faketime.NewManualClock()
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, nil)
	defer f.Release()
	first := pkt(1, "A")
	defer first.DecRef()
	second := pkt(1, "B")
	defer second.DecRef()
	third := pkt(1, "C")
	defer third.DecRef()
	id := FragmentID{ID: 773}
	if out, _, done, err := f.Process(id, 0, 0, true, 17, first); err != nil || out != nil || done {
		t.Fatalf("first Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	if out, _, done, err := f.Process(id, 1, 1, true, 17, second); err != nil || out != nil || done {
		t.Fatalf("second Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}

	entered, unblock := blockAfterReassemblerProcessForTest(t)
	defer unblock()
	originalResult := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(id, 2, 2, false, 17, third)
		originalResult <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	waitForReassemblerProcessHook(t, entered)

	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, f); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := new(Fragmentation)
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restored.Release()
	restored.Restore()
	restored.mu.Lock()
	r := restored.reassemblers[id]
	r.mu.Lock()
	expected := r.returned.MemSize()
	for _, h := range r.holes {
		if h.filled && h.pkt != nil {
			expected += h.pkt.MemSize()
		}
	}
	r.mu.Unlock()
	afterRestore := restored.memSize
	restored.mu.Unlock()
	if afterRestore != expected {
		t.Errorf("restored unclaimed reassembly memory = %d, want every restored packet and completed output = %d", afterRestore, expected)
	}

	unblock()
	original := waitForReassemblyProcessResult(t, originalResult)
	if original.out != nil {
		defer original.out.DecRef()
	}
	if original.err != nil || original.out == nil || !original.done {
		t.Fatalf("original final Process = (%p, %t, %v), want completed packet", original.out, original.done, original.err)
	}

	out, _, done, err := restored.Process(id, 2, 2, false, 17, third)
	if out != nil {
		defer out.DecRef()
	}
	if err != nil || out == nil || !done {
		t.Fatalf("restored final Process = (%p, %t, %v), want completed packet", out, done, err)
	}
	restored.mu.Lock()
	afterClaim := restored.memSize
	restored.mu.Unlock()
	if afterClaim != 0 {
		t.Errorf("restored memory after completed output claim = %d, want 0", afterClaim)
	}
}

type blockingRestoredTimeoutHandler struct {
	entered chan struct{}
	resume  chan struct{}
}

func (h *blockingRestoredTimeoutHandler) OnReassemblyTimeout(*stack.PacketBuffer) {
	close(h.entered)
	<-h.resume
}

func TestRestoredCompletionCannotBeClaimedAfterTimeout(t *testing.T) {
	clock := faketime.NewManualClock()
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, nil)
	defer f.Release()
	first := pkt(1, "A")
	defer first.DecRef()
	second := pkt(1, "B")
	defer second.DecRef()
	id := FragmentID{ID: 987}
	if out, _, done, err := f.Process(id, 0, 0, true, 17, first); err != nil || out != nil || done {
		t.Fatalf("first Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	entered, unblock := blockAfterReassemblerProcessForTest(t)
	defer unblock()
	originalResult := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(id, 1, 1, false, 17, second)
		originalResult <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	waitForReassemblerProcessHook(t, entered)
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, f); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := new(Fragmentation)
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restored.Release()
	restored.Restore()
	unblock()
	original := waitForReassemblyProcessResult(t, originalResult)
	if original.out != nil {
		defer original.out.DecRef()
	}
	if original.err != nil || original.out == nil || !original.done {
		t.Fatalf("original final Process = (%p, %t, %v), want completed packet", original.out, original.done, original.err)
	}

	handler := &blockingRestoredTimeoutHandler{entered: make(chan struct{}), resume: make(chan struct{})}
	var handlerOnce sync.Once
	unblockHandler := func() { handlerOnce.Do(func() { close(handler.resume) }) }
	defer unblockHandler()
	restored.timeoutHandler = handler
	claimEntered := make(chan struct{})
	resumeClaim := make(chan struct{})
	var claimOnce sync.Once
	unblockClaim := func() { claimOnce.Do(func() { close(resumeClaim) }) }
	defer unblockClaim()
	beforeReassemblerProcessHook = func() {
		close(claimEntered)
		<-resumeClaim
	}
	defer func() { beforeReassemblerProcessHook = nil }()
	claimResult := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := restored.Process(id, 1, 1, false, 17, second)
		claimResult <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	select {
	case <-claimEntered:
	case <-time.After(time.Second):
		t.Fatal("restored Process did not reach the pre-process hook")
	}

	restoredClock := restored.clock.(*faketime.ManualClock)
	timeoutDone := make(chan struct{})
	go func() {
		restoredClock.Advance(reassembleTimeout)
		restoredClock.RunImmediatelyScheduledJobs()
		close(timeoutDone)
	}()
	select {
	case <-handler.entered:
	case <-time.After(time.Second):
		t.Fatal("timeout handler did not start")
	}
	unblockClaim()
	claim := waitForReassemblyProcessResult(t, claimResult)
	if claim.out != nil {
		defer claim.out.DecRef()
	}
	if claim.err != nil || claim.out != nil || claim.done {
		t.Fatalf("restored final Process after timeout = (%p, %t, %v), want no completed packet", claim.out, claim.done, claim.err)
	}
	unblockHandler()
	select {
	case <-timeoutDone:
	case <-time.After(time.Second):
		t.Fatal("timeout handler did not finish")
	}
}

func TestRestoredCompletionReleasesParentAndChargesAllStorage(t *testing.T) {
	clock := faketime.NewManualClock()
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, nil)
	defer f.Release()
	protocol := &restoreCompletedNetworkProtocol{fragmentation: f}
	originalStack := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{
		func(*stack.Stack) stack.NetworkProtocol { return protocol },
	}})
	defer originalStack.Destroy()
	first := pkt(1, "A")
	defer first.DecRef()
	second := pkt(1, "B")
	defer second.DecRef()
	restoredCompletedChargeOwnerAfterLoad = nil
	result := stack.NewUDPWriteResultForEndpointStats(&tcpip.TransportEndpointStats{})
	result.WriteOwner = &restoreCompletedChargeOwner{}
	const sendBufferCharge = 500
	result.SendBufferCharge = sendBufferCharge
	first.GSOOptions.UDPWriteForWrite().WriteResult = result
	second.GSOOptions.UDPWriteForWrite().WriteResult = result
	id := FragmentID{ID: 988}
	if out, _, done, err := f.Process(id, 0, 0, true, 17, first); err != nil || out != nil || done {
		t.Fatalf("first Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	entered, unblock := blockAfterReassemblerProcessForTest(t)
	defer unblock()
	originalResult := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(id, 1, 1, false, 17, second)
		originalResult <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	waitForReassemblerProcessHook(t, entered)
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, originalStack); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restoredStack := stack.New(stack.Options{})
	if _, err := state.Load(context.Background(), &saved, restoredStack); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restoredStack.Destroy()
	restoredProtocol := restoredStack.NetworkProtocolInstance(protocol.Number()).(*restoreCompletedNetworkProtocol)
	restoredFragmentation := restoredProtocol.fragmentation
	defer restoredFragmentation.Release()
	restoredStack.ResetConfig()
	restoredStack.Restore()
	restoredFragmentation.Restore()
	owner := restoredCompletedChargeOwnerAfterLoad
	if owner == nil || len(owner.charges) != 1 {
		t.Fatalf("restored owner = %#v, want one charge", owner)
	}
	unblock()
	original := waitForReassemblyProcessResult(t, originalResult)
	if original.out != nil {
		defer original.out.DecRef()
	}
	if original.err != nil || original.out == nil || !original.done {
		t.Fatalf("original final Process = (%p, %t, %v), want completed packet", original.out, original.done, original.err)
	}

	restoredFragmentation.mu.Lock()
	r := restoredFragmentation.reassemblers[id]
	r.mu.Lock()
	firstStored := r.holes[0].pkt
	want := sendBufferCharge + r.returned.MemSize()
	for _, h := range r.holes {
		if h.filled && h.pkt != nil {
			want += h.pkt.MemSize()
		}
	}
	r.mu.Unlock()
	got := restoredFragmentation.memSize
	restoredFragmentation.mu.Unlock()
	if got != want {
		t.Errorf("restored retained memory = %d, want all restored packets, completed output, and sender charge = %d", got, want)
	}

	out, _, done, err := restoredFragmentation.Process(id, 1, 1, false, 17, second)
	if err != nil || out == nil || !done {
		t.Fatalf("restored final Process = (%p, %t, %v), want completed packet", out, done, err)
	}
	out.DecRef()
	releasesAfterOutput := owner.releases
	if releasesAfterOutput == 0 && firstStored.ReadRefs() == 1 {
		firstStored.DecRef()
	}
	if releasesAfterOutput != 1 {
		t.Errorf("restored owner releases = %d, want 1 after completed output release", releasesAfterOutput)
	}
	restoredFragmentation.Release()
	restoredFragmentation.mu.Lock()
	got = restoredFragmentation.memSize
	restoredFragmentation.mu.Unlock()
	if got != 0 {
		t.Errorf("retained memory after cleanup = %d, want 0", got)
	}
}

type firstRestoreOwner struct {
	charges  []int64
	releases int
}

var firstRestoreOwnerAfterLoad *firstRestoreOwner

func (*firstRestoreOwner) StateTypeName() string {
	return "gvisor.dev/gvisor/pkg/tcpip/network/internal/fragmentation.firstRestoreOwner"
}
func (*firstRestoreOwner) StateFields() []string { return nil }
func (*firstRestoreOwner) StateSave(state.Sink)  {}
func (o *firstRestoreOwner) StateLoad(context.Context, state.Source) {
	firstRestoreOwnerAfterLoad = o
}
func (o *firstRestoreOwner) RestorePendingUDPWrite(charge int64) func() {
	o.charges = append(o.charges, charge)
	return func() { o.releases++ }
}

type secondRestoreOwner struct {
	charges  []int64
	releases int
}

var secondRestoreOwnerAfterLoad *secondRestoreOwner

func (*secondRestoreOwner) StateTypeName() string {
	return "gvisor.dev/gvisor/pkg/tcpip/network/internal/fragmentation.secondRestoreOwner"
}
func (*secondRestoreOwner) StateFields() []string { return nil }
func (*secondRestoreOwner) StateSave(state.Sink)  {}
func (o *secondRestoreOwner) StateLoad(context.Context, state.Source) {
	secondRestoreOwnerAfterLoad = o
}
func (o *secondRestoreOwner) RestorePendingUDPWrite(charge int64) func() {
	o.charges = append(o.charges, charge)
	return func() { o.releases++ }
}

func init() {
	state.Register((*firstRestoreOwner)(nil))
	state.Register((*secondRestoreOwner)(nil))
}

func TestRestoredCompletionRetainsAllOwnersUntilOutputRelease(t *testing.T) {
	clock := faketime.NewManualClock()
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, nil)
	defer f.Release()
	protocol := &restoreCompletedNetworkProtocol{fragmentation: f}
	originalStack := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{
		func(*stack.Stack) stack.NetworkProtocol { return protocol },
	}})
	defer originalStack.Destroy()
	first := pkt(1, "A")
	defer first.DecRef()
	second := pkt(1, "B")
	defer second.DecRef()
	firstRestoreOwnerAfterLoad = nil
	secondRestoreOwnerAfterLoad = nil
	resultA := stack.NewUDPWriteResultForEndpointStats(&tcpip.TransportEndpointStats{})
	resultA.WriteOwner = &firstRestoreOwner{}
	resultA.SendBufferCharge = 500
	resultB := stack.NewUDPWriteResultForEndpointStats(&tcpip.TransportEndpointStats{})
	resultB.WriteOwner = &secondRestoreOwner{}
	resultB.SendBufferCharge = 700
	first.GSOOptions.UDPWriteForWrite().WriteResult = resultA
	second.GSOOptions.UDPWriteForWrite().WriteResult = resultB
	id := FragmentID{ID: 989}
	if out, _, done, err := f.Process(id, 0, 0, true, 17, first); err != nil || out != nil || done {
		t.Fatalf("first Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	entered, unblock := blockAfterReassemblerProcessForTest(t)
	defer unblock()
	originalResult := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(id, 1, 1, false, 17, second)
		originalResult <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	waitForReassemblerProcessHook(t, entered)
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, originalStack); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restoredStack := stack.New(stack.Options{})
	if _, err := state.Load(context.Background(), &saved, restoredStack); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restoredStack.Destroy()
	restoredProtocol := restoredStack.NetworkProtocolInstance(protocol.Number()).(*restoreCompletedNetworkProtocol)
	restoredFragmentation := restoredProtocol.fragmentation
	defer restoredFragmentation.Release()
	restoredStack.ResetConfig()
	restoredStack.Restore()
	restoredFragmentation.Restore()
	ownerA := firstRestoreOwnerAfterLoad
	ownerB := secondRestoreOwnerAfterLoad
	if ownerA == nil || len(ownerA.charges) != 1 || ownerB == nil || len(ownerB.charges) != 1 {
		t.Fatalf("restored charges A=%v B=%v, want one each", ownerA, ownerB)
	}
	unblock()
	original := waitForReassemblyProcessResult(t, originalResult)
	if original.out != nil {
		defer original.out.DecRef()
	}
	if original.err != nil || original.out == nil || !original.done {
		t.Fatalf("original final Process = (%p, %t, %v), want completed packet", original.out, original.done, original.err)
	}
	out, _, done, err := restoredFragmentation.Process(id, 1, 1, false, 17, second)
	if err != nil || out == nil || !done {
		t.Fatalf("restored final Process = (%p, %t, %v), want completed packet", out, done, err)
	}
	outputReleased := false
	defer func() {
		if !outputReleased {
			out.DecRef()
		}
	}()
	if ownerA.releases != 0 || ownerB.releases != 0 {
		t.Fatalf("releases with restored output live: A=%d B=%d, want 0 and 0", ownerA.releases, ownerB.releases)
	}
	out.DecRef()
	outputReleased = true
	if ownerA.releases != 1 || ownerB.releases != 1 {
		t.Errorf("releases after output release: A=%d B=%d, want 1 and 1", ownerA.releases, ownerB.releases)
	}
}

type crossHandlerReleaseTimeoutHandler struct {
	fragmentation *Fragmentation
	enteredA      chan struct{}
	enteredB      chan struct{}
	enteredC      chan struct{}
	resumeA       chan struct{}
	startRelease  chan struct{}
	unexpected    chan int
}

func (h *crossHandlerReleaseTimeoutHandler) OnReassemblyTimeout(pkt *stack.PacketBuffer) {
	if pkt == nil {
		h.unexpected <- -1
		return
	}
	switch pkt.Data().Size() {
	case 1:
		close(h.enteredA)
		<-h.resumeA
	case 2:
		close(h.enteredB)
		<-h.startRelease
		h.fragmentation.Release()
	case 3:
		close(h.enteredC)
		<-h.startRelease
		h.fragmentation.Release()
	default:
		h.unexpected <- pkt.Data().Size()
	}
}

func TestReleaseFromTimeoutHandlerWaitsForOtherHandler(t *testing.T) {
	clock := faketime.NewManualClock()
	handler := &crossHandlerReleaseTimeoutHandler{
		enteredA:     make(chan struct{}),
		enteredB:     make(chan struct{}),
		enteredC:     make(chan struct{}),
		resumeA:      make(chan struct{}),
		startRelease: make(chan struct{}),
		unexpected:   make(chan int, 1),
	}
	f := NewFragmentation(minBlockSize, 1<<20, 0, time.Hour, clock, handler)
	handler.fragmentation = f
	var resumeOnce sync.Once
	resume := func() {
		resumeOnce.Do(func() {
			close(handler.resumeA)
		})
	}
	var startReleaseOnce sync.Once
	startRelease := func() {
		startReleaseOnce.Do(func() {
			close(handler.startRelease)
		})
	}
	handlersFinished := false
	defer func() {
		resume()
		startRelease()
		if handlersFinished {
			f.Release()
		}
	}()

	first := pkt(1, "A")
	defer first.DecRef()
	second := pkt(2, "BB")
	defer second.DecRef()
	third := pkt(3, "CCC")
	defer third.DecRef()
	for _, tc := range []struct {
		id   FragmentID
		last uint16
		pkt  *stack.PacketBuffer
	}{
		{id: FragmentID{ID: 1}, last: 0, pkt: first},
		{id: FragmentID{ID: 2}, last: 1, pkt: second},
		{id: FragmentID{ID: 3}, last: 2, pkt: third},
	} {
		if out, _, done, err := f.Process(tc.id, 0, tc.last, true, 17, tc.pkt); err != nil || out != nil || done {
			t.Fatalf("Process(%v) = (%p, %t, %v), want incomplete", tc.id, out, done, err)
		}
	}

	f.mu.Lock()
	reassemblerA := f.reassemblers[FragmentID{ID: 1}]
	reassemblerB := f.reassemblers[FragmentID{ID: 2}]
	reassemblerC := f.reassemblers[FragmentID{ID: 3}]
	f.mu.Unlock()
	if reassemblerA == nil || reassemblerB == nil || reassemblerC == nil {
		t.Fatal("fixture did not create all reassemblers")
	}

	expire := func(r *reassembler, done chan<- struct{}) {
		f.mu.Lock()
		f.release(r, true)
		f.mu.Unlock()
		close(done)
	}
	doneA := make(chan struct{})
	doneB := make(chan struct{})
	go expire(reassemblerA, doneA)
	select {
	case <-handler.enteredA:
	case <-time.After(time.Second):
		t.Fatal("first timeout handler did not start")
	}
	doneC := make(chan struct{})
	go expire(reassemblerB, doneB)
	go expire(reassemblerC, doneC)
	for name, entered := range map[string]<-chan struct{}{"handler B": handler.enteredB, "handler C": handler.enteredC} {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatalf("%s did not start", name)
		}
	}
	startRelease()

	returnedEarly := false
	select {
	case <-doneB:
		returnedEarly = true
	case <-doneC:
		returnedEarly = true
	case <-time.After(100 * time.Millisecond):
	}
	resume()
	for name, done := range map[string]<-chan struct{}{"handler A": doneA, "handler B": doneB, "handler C": doneC} {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatalf("%s did not finish", name)
		}
	}
	handlersFinished = true
	select {
	case size := <-handler.unexpected:
		t.Fatalf("timeout handler received unexpected packet size %d", size)
	default:
	}
	if returnedEarly {
		t.Fatal("Release called by handler B or C returned while handler A was still active")
	}
}
func TestRestoredCompletedReassemblyRejectsMismatchedOffsets(t *testing.T) {
	clock := faketime.NewManualClock()
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, nil)
	defer f.Release()
	first := pkt(2, "AB")
	defer first.DecRef()
	second := pkt(2, "CD")
	defer second.DecRef()
	wrongFirst := pkt(3, "BCD")
	defer wrongFirst.DecRef()
	wrongLast := pkt(1, "C")
	defer wrongLast.DecRef()
	id := FragmentID{ID: 77}
	if out, _, done, err := f.Process(id, 0, 1, true, 17, first); err != nil || out != nil || done {
		t.Fatalf("first Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	entered, unblock := blockAfterReassemblerProcessForTest(t)
	defer unblock()
	originalResult := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(id, 2, 3, false, 17, second)
		originalResult <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	waitForReassemblerProcessHook(t, entered)
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, f); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := new(Fragmentation)
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restored.Release()
	restored.Restore()
	unblock()
	original := waitForReassemblyProcessResult(t, originalResult)
	if original.out != nil {
		defer original.out.DecRef()
	}
	if original.err != nil || original.out == nil || !original.done {
		t.Fatalf("original final Process = (%p, %t, %v), want completed packet", original.out, original.done, original.err)
	}
	for _, test := range []struct {
		name        string
		first, last uint16
		pkt         *stack.PacketBuffer
	}{
		{name: "first", first: 1, last: 3, pkt: wrongFirst},
		{name: "last", first: 2, last: 2, pkt: wrongLast},
	} {
		t.Run(test.name, func(t *testing.T) {
			out, _, done, err := restored.Process(id, test.first, test.last, false, 17, test.pkt)
			if out != nil {
				out.DecRef()
			}
			if out != nil || done || err != nil {
				t.Fatalf("wrong restored Process = (%p, %t, %v), want no packet, not done, no error", out, done, err)
			}
		})
	}
	out, _, done, err := restored.Process(id, 2, 3, false, 17, second)
	if out != nil {
		defer out.DecRef()
	}
	if err != nil || out == nil || !done {
		t.Fatalf("valid restored final Process = (%p, %t, %v), want completed packet", out, done, err)
	}
	if got := string(out.Data().AsRange().ToSlice()); got != "ABCD" {
		t.Fatalf("restored payload = %q, want ABCD", got)
	}
}

func TestRestoredCompletionMismatchAllocationBound(t *testing.T) {
	const (
		firstSize = 65528
		attempts  = 8
	)
	clock := faketime.NewManualClock()
	f := NewFragmentation(minBlockSize, 1<<20, 0, reassembleTimeout, clock, nil)
	defer f.Release()
	first := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(make([]byte, firstSize))})
	defer first.DecRef()
	second := pkt(1, "B")
	defer second.DecRef()
	wrong := pkt(1, "X")
	defer wrong.DecRef()
	id := FragmentID{ID: 77}
	if out, _, done, err := f.Process(id, 0, firstSize-1, true, 17, first); err != nil || out != nil || done {
		t.Fatalf("first Process = (%p, %t, %v), want incomplete reassembly", out, done, err)
	}
	entered, unblock := blockAfterReassemblerProcessForTest(t)
	defer unblock()
	originalResult := make(chan reassemblyProcessResult, 1)
	go func() {
		out, _, done, err := f.Process(id, firstSize, firstSize, false, 17, second)
		originalResult <- reassemblyProcessResult{out: out, done: done, err: err}
	}()
	waitForReassemblerProcessHook(t, entered)
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, f); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := new(Fragmentation)
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer restored.Release()
	restored.Restore()
	unblock()
	original := waitForReassemblyProcessResult(t, originalResult)
	if original.out != nil {
		defer original.out.DecRef()
	}
	if original.err != nil || original.out == nil || !original.done {
		t.Fatalf("original final Process = (%p, %t, %v), want completed packet", original.out, original.done, original.err)
	}
	rejectWrong := func() {
		t.Helper()
		out, _, done, err := restored.Process(id, firstSize, firstSize, false, 17, wrong)
		if out != nil {
			out.DecRef()
		}
		if out != nil || done || err != nil {
			t.Fatalf("wrong restored Process = (%p, %t, %v), want no packet, not done, no error", out, done, err)
		}
	}
	rejectWrong()
	restored.mu.Lock()
	memoryBefore := restored.memSize
	restored.mu.Unlock()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < attempts; i++ {
		rejectWrong()
	}
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	restored.mu.Lock()
	memoryAfter := restored.memSize
	restored.mu.Unlock()
	if memoryAfter != memoryBefore {
		t.Fatalf("retained memory changed from %d to %d after rejected fragments", memoryBefore, memoryAfter)
	}
	out, _, done, err := restored.Process(id, firstSize, firstSize, false, 17, second)
	if out != nil {
		defer out.DecRef()
	}
	if err != nil || out == nil || !done {
		t.Fatalf("valid restored final Process = (%p, %t, %v), want completed packet", out, done, err)
	}
	payload := out.Data().AsRange().ToSlice()
	if len(payload) != firstSize+1 || payload[len(payload)-1] != 'B' {
		t.Fatalf("restored payload has length %d and final byte %q, want length %d and B", len(payload), payload[len(payload)-1], firstSize+1)
	}
	delta := after.TotalAlloc - before.TotalAlloc
	t.Logf("allocation delta for %d rejected one-byte final fragments of a %d-byte restored output = %d bytes", attempts, firstSize+1, delta)
	if limit := uint64(attempts * (firstSize + 1) / 2); delta >= limit {
		t.Fatalf("allocation delta = %d bytes, want less than %d bytes", delta, limit)
	}
}
