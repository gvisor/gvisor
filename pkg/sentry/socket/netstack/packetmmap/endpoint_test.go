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

package packetmmap

import (
	"encoding/binary"
	"slices"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

// packetID returns the ID at the start of a packet that newPacket created.
func packetID(b []byte) uint32 {
	return binary.LittleEndian.Uint32(b)
}

// newPacket returns a packet of the given size that starts with id.
func newPacket(id uint32, size int) *stack.PacketBuffer {
	return stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(binary.LittleEndian.AppendUint32(make([]byte, 0, size), id)[:size]),
	})
}

// copyRecorder is a packet endpoint that records the IDs of the packets that it
// is asked to queue.
type copyRecorder struct {
	stack.MappablePacketEndpoint

	mu sync.Mutex
	// +checklocks:mu
	ids []uint32
}

// HandlePacketMMapCopy implements
// stack.MappablePacketEndpoint.HandlePacketMMapCopy.
func (r *copyRecorder) HandlePacketMMapCopy(
	_ tcpip.NICID,
	_ tcpip.NetworkProtocolNumber,
	pkt *stack.PacketBuffer,
) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ids = append(r.ids, packetID(pkt.Data().AsRange().ToSlice()))
	return true
}

// TestCopyOrder checks that the queued copies of packets that are too large for
// a frame have the same order as their frames, also when several NICs deliver
// packets at the same time.
func TestCopyOrder(t *testing.T) {
	const (
		nics          = 4
		packetsPerNIC = 256
		frames        = nics * packetsPerNIC
		frameSize     = 128
	)
	s := stack.New(stack.Options{})
	defer s.Destroy()

	var (
		copies copyRecorder
		wq     waiter.Queue
		m      Endpoint
	)
	if err := m.Init(contexttest.Context(t), stack.PacketMMapOpts{
		Req: &tcpip.TpacketReq{
			TpBlockSize: uint32(hostarch.PageSize),
			TpBlockNr:   uint32(frames * frameSize / hostarch.PageSize),
			TpFrameSize: frameSize,
			TpFrameNr:   frames,
		},
		IsRx:           true,
		Cooked:         true,
		Stack:          s,
		Wq:             &wq,
		PacketEndpoint: &copies,
		Version:        linux.TPACKET_V2,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer m.Close()

	var wg sync.WaitGroup
	for nic := range nics {
		wg.Go(func() {
			for i := range packetsPerNIC {
				pkt := newPacket(uint32(nic*packetsPerNIC+i), 2*frameSize)
				if !m.HandlePacket(tcpip.NICID(nic+1), header.IPv4ProtocolNumber, pkt) {
					t.Errorf("NIC %d: HandlePacket did not handle packet %d", nic+1, i)
				}
				pkt.DecRef()
			}
		})
	}
	wg.Wait()

	// The packets have no link header, so each frame has the packet at the
	// network offset.
	netOffset := linux.TPacketAlign(linux.TPACKET2_HDRLEN + 16)
	var ids []uint32
	rb := &m.rxRingBuffer
	rb.mu.Lock()
	defer rb.mu.Unlock()
	for frame := range uint32(frames) {
		ims, err := rb.internalMappingsForFrame(frame, hostarch.Read)
		if err != nil {
			t.Fatalf("internalMappingsForFrame(%d): %v", frame, err)
		}
		b := make([]byte, frameSize)
		if _, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(b)), ims); err != nil {
			t.Fatalf("reading frame %d: %v", frame, err)
		}
		if got, want := binary.LittleEndian.Uint32(b), uint32(linux.TP_STATUS_USER|linux.TP_STATUS_COPY); got != want {
			t.Fatalf("frame %d has status %#x, want %#x", frame, got, want)
		}
		ids = append(ids, packetID(b[netOffset:]))
	}

	copies.mu.Lock()
	defer copies.mu.Unlock()
	if !slices.Equal(copies.ids, ids) {
		t.Errorf("copies have a different order than their frames:\ncopies: %v\nframes: %v", copies.ids, ids)
	}
}
