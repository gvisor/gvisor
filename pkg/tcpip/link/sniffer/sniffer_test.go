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

package sniffer

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// fullDisk is an io.Writer that accepts a number of writes, and then fails as a
// file on a full disk does.
type fullDisk struct {
	accept int
	writes int
}

// Write implements io.Writer.
func (d *fullDisk) Write(b []byte) (int, error) {
	d.writes++
	if d.writes <= d.accept {
		return len(b), nil
	}
	return len(b) / 2, unix.ENOSPC
}

// countingDispatcher is a stack.NetworkDispatcher that counts packets.
type countingDispatcher struct {
	packets int
}

// DeliverNetworkPacket implements stack.NetworkDispatcher.
func (d *countingDispatcher) DeliverNetworkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {
	d.packets++
}

// DeliverLinkPacket implements stack.NetworkDispatcher.
func (*countingDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

func newPacket() *stack.PacketBuffer {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(make([]byte, header.IPv4MinimumSize)),
	})
	pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
	return pkt
}

// TestFailedCaptureKeepsTraffic checks that when a write to the capture fails,
// the endpoint writes nothing more to it, and still forwards all packets.
func TestFailedCaptureKeepsTraffic(t *testing.T) {
	const packets = 4
	// The header and one packet fit.
	disk := fullDisk{accept: 2}
	lower := channel.New(packets, header.IPv4MinimumMTU, "")
	defer lower.Close()
	ep, err := NewWithWriter(lower, &disk, header.IPv4MinimumMTU)
	if err != nil {
		t.Fatalf("NewWithWriter: %v", err)
	}
	var dispatcher countingDispatcher
	ep.Attach(&dispatcher)

	for i := range packets {
		pkt := newPacket()
		var pkts stack.PacketBufferList
		pkts.PushBack(pkt)
		if n, err := ep.WritePackets(pkts); n != 1 || err != nil {
			t.Errorf("WritePackets for packet %d = (%d, %v), want (1, nil)", i, n, err)
		}
		ep.DeliverNetworkPacket(header.IPv4ProtocolNumber, pkt)
		pkt.DecRef()
	}
	if got := lower.Drain(); got != packets {
		t.Errorf("sent %d packets, want %d", got, packets)
	}
	if dispatcher.packets != packets {
		t.Errorf("delivered %d packets, want %d", dispatcher.packets, packets)
	}
	if want := disk.accept + 1; disk.writes != want {
		t.Errorf("got %d writes to the capture, want %d", disk.writes, want)
	}
}

// TestDumpPacketReturnsWriteError checks that DumpPacket reports a failed write.
func TestDumpPacketReturnsWriteError(t *testing.T) {
	// Only the header fits.
	ep, err := NewWithWriter(nil, &fullDisk{accept: 1}, header.IPv4MinimumMTU)
	if err != nil {
		t.Fatalf("NewWithWriter: %v", err)
	}
	pkt := newPacket()
	defer pkt.DecRef()
	if err := ep.DumpPacket(DirectionSend, header.IPv4ProtocolNumber, pkt, nil); !errors.Is(err, unix.ENOSPC) {
		t.Errorf("DumpPacket = %v, want %v", err, unix.ENOSPC)
	}
}
