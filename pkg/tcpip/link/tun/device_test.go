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

package tun

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

type networkDispatcher func(tcpip.NetworkProtocolNumber, *stack.PacketBuffer)

func (d networkDispatcher) DeliverNetworkPacket(proto tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	d(proto, pkt)
}

func (networkDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {
	panic("unexpected link packet")
}

func segmentedBuffer(parts ...[]byte) buffer.Buffer {
	var b buffer.Buffer
	for _, part := range parts {
		v := buffer.MakeWithData(part)
		b.Merge(&v)
	}
	return b
}

func TestWriteSplitHeaders(t *testing.T) {
	d := Device{endpoint: &tunEndpoint{Endpoint: channel.New(1, 1500, "")}, flags: Flags{TAP: true}}
	defer d.endpoint.Close()
	eth := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x08, 0x00}
	// Split the packet information and Ethernet headers across views.
	data := segmentedBuffer([]byte{0, 0, 0x08}, append([]byte{0}, eth[:5]...), eth[5:], []byte{0x45, 1}, []byte{2, 3})
	length := data.Size()
	views := data.AsViewList()
	network := views.Back().Prev().AsSlice()
	delivered := false
	d.endpoint.Attach(networkDispatcher(func(proto tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
		delivered = true
		if proto != header.IPv4ProtocolNumber || !bytes.Equal(pkt.LinkHeader().Slice(), eth) {
			t.Errorf("delivered protocol %#x and Ethernet header %x, want %#x and %x", proto, pkt.LinkHeader().Slice(), header.IPv4ProtocolNumber, eth)
		}
		hdr, ok := pkt.NetworkHeader().Consume(len(network))
		if !ok || !bytes.Equal(hdr, network) {
			t.Fatalf("consumed network header %x, %t, want %x", hdr, ok, network)
		}
		if &hdr[0] != &network[0] {
			t.Error("consuming the network header copied the exclusively owned payload")
		}
		tail := pkt.Data().ToBuffer()
		defer tail.Release()
		if got, want := tail.Flatten(), []byte{2, 3}; !bytes.Equal(got, want) {
			t.Errorf("remaining payload = %x, want %x", got, want)
		}
	}))
	if n, err := d.Write(data); err != nil || n != length || !delivered {
		t.Fatalf("Write = (%d, %v), delivered = %t; want (%d, nil), delivered", n, err, delivered, length)
	}
}

// TestInvalidTUNVersion checks driver drops before normal network ingress.
func TestInvalidTUNVersion(t *testing.T) {
	ctx := context.Background()
	s := stack.New(stack.Options{})
	defer s.Destroy()
	var d Device
	if err := d.SetIff(ctx, s, "tun0", Flags{TUN: true, NoPacketInfo: true}); err != nil {
		t.Fatalf("SetIff: %v", err)
	}
	defer d.Release(ctx)
	for i, first := range []byte{0x10, 0x50, 0xf0} {
		if n, err := d.Write(buffer.MakeWithData([]byte{first})); n != 0 || err != linuxerr.EINVAL {
			t.Errorf("Write(%#x) = (%d, %v), want (0, EINVAL)", first, n, err)
		}
		if got := s.NICInfo()[1]; got.RxPackets != 0 || got.RxBytes != 0 || got.RxDropped != uint64(i+1) {
			t.Errorf("RX after %#x = %d packets/%d bytes/%d drops, want 0/0/%d", first, got.RxPackets, got.RxBytes, got.RxDropped, i+1)
		}
	}
}

type packetTap struct {
	packets int
}

// HandlePacket counts frames delivered to the packet socket.
func (p *packetTap) HandlePacket(tcpip.NICID, tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {
	p.packets++
}

// TestTAPUnclaimedEtherType checks that only frames without a listener incur a drop.
func TestTAPUnclaimedEtherType(t *testing.T) {
	ctx := context.Background()
	s := stack.New(stack.Options{})
	defer s.Destroy()
	var d Device
	if err := d.SetIff(ctx, s, "tap0", Flags{TAP: true, NoPacketInfo: true}); err != nil {
		t.Fatalf("SetIff: %v", err)
	}
	defer d.Release(ctx)

	const proto = 0x88b5
	var tap packetTap
	if err := s.RegisterPacketEndpoint(1, proto, &tap); err != nil {
		t.Fatalf("RegisterPacketEndpoint: %v", err)
	}
	const size = 64
	for i := range 2 {
		if i == 1 {
			s.UnregisterPacketEndpoint(1, proto, &tap)
		}
		frame := make([]byte, size)
		header.Ethernet(frame).Encode(&header.EthernetFields{
			SrcAddr: "\x02\x00\x00\x00\x00\x01",
			DstAddr: header.EthernetBroadcastAddress,
			Type:    proto,
		})
		if n, err := d.Write(buffer.MakeWithData(frame)); n != size || err != nil {
			t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, size)
		}
		if tap.packets != 1 {
			t.Errorf("packet socket received %d frames, want 1", tap.packets)
		}
		count := uint64(i + 1)
		if got := s.NICInfo()[1]; got.RxPackets != count || got.RxBytes != count*size || got.RxDropped != uint64(i) {
			t.Errorf("RX = %d packets/%d bytes/%d drops, want %d/%d/%d", got.RxPackets, got.RxBytes, got.RxDropped, count, count*size, i)
		}
	}
}

func TestTransmitStatsOnRead(t *testing.T) {
	for _, tc := range []struct {
		name      string
		flags     Flags
		frameSize int
		infoSize  int
	}{
		{"tun", Flags{TUN: true, NoPacketInfo: true}, 64, 0},
		{"tap", Flags{TAP: true}, 64 + header.EthernetMinimumSize, PacketInfoHeaderSize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			s := stack.New(stack.Options{})
			defer s.Destroy()
			var d Device
			if err := d.SetIff(ctx, s, tc.name, tc.flags); err != nil {
				t.Fatalf("SetIff: %v", err)
			}
			defer d.Release(ctx)
			for range 2 {
				if err := s.WritePacketToRemote(1, "\x02\x00\x00\x00\x00\x01", header.IPv4ProtocolNumber, buffer.MakeWithData(make([]byte, 64))); err != nil {
					t.Fatalf("WritePacketToRemote: %v", err)
				}
			}
			if got := s.NICInfo()[1]; got.TxPackets != 0 || got.TxBytes != 0 || got.TxDropped != 0 {
				t.Errorf("queued TX = %d packets/%d bytes/%d drops, want zero", got.TxPackets, got.TxBytes, got.TxDropped)
			}
			data, err := d.Read()
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			defer data.Release()
			if got, want := data.Size(), int64(tc.frameSize+tc.infoSize); got != want {
				t.Errorf("read %d bytes, want %d", got, want)
			}
			if got := s.NICInfo()[1]; got.TxPackets != 1 || got.TxBytes != uint64(tc.frameSize) || got.TxDropped != 0 {
				t.Errorf("TX after read = %d packets/%d bytes/%d drops, want 1/%d/0", got.TxPackets, got.TxBytes, got.TxDropped, tc.frameSize)
			}
		})
	}
}

// TestReadDuringEndpointUpdate checks that control operations do not stall queued reads.
func TestReadDuringEndpointUpdate(t *testing.T) {
	ctx := context.Background()
	s := stack.New(stack.Options{})
	defer s.Destroy()
	var d Device
	if err := d.SetIff(ctx, s, "tun0", Flags{TUN: true, NoPacketInfo: true}); err != nil {
		t.Fatalf("SetIff: %v", err)
	}
	defer d.Release(ctx)
	if err := s.WriteRawPacket(1, header.IPv4ProtocolNumber, buffer.MakeWithData([]byte{0x45})); err != nil {
		t.Fatalf("WriteRawPacket: %v", err)
	}

	d.mu.RLock()
	ep := d.endpoint
	d.mu.RUnlock()
	var dst bytes.Buffer
	var n int64
	var err error
	done := make(chan struct{})
	ep.mu.Lock()
	go func() {
		n, err = d.ReadToWriter(&dst, 1)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("read stalled while the endpoint mutex was held")
	}
	ep.mu.Unlock()
	<-done
	if n != 1 || err != nil || !bytes.Equal(dst.Bytes(), []byte{0x45}) {
		t.Errorf("read = (%d, %v, %x), want (1, nil, 45)", n, err, dst.Bytes())
	}
}

func TestZeroLengthReadRequiresAttachment(t *testing.T) {
	var d Device
	if n, err := d.ReadToWriter(io.Discard, 0); n != 0 || err != linuxerr.EBADFD {
		t.Errorf("unattached zero-length read = (%d, %v), want (0, EBADFD)", n, err)
	}
	ctx := context.Background()
	s := stack.New(stack.Options{})
	defer s.Destroy()
	if err := d.SetIff(ctx, s, "tun0", Flags{TUN: true, NoPacketInfo: true}); err != nil {
		t.Fatalf("SetIff: %v", err)
	}
	defer d.Release(ctx)
	if err := s.WriteRawPacket(1, header.IPv4ProtocolNumber, buffer.MakeWithData([]byte{0x45, 1})); err != nil {
		t.Fatalf("WriteRawPacket: %v", err)
	}
	if n, err := d.ReadToWriter(io.Discard, 0); n != 0 || err != nil {
		t.Fatalf("attached zero-length read = (%d, %v), want (0, nil)", n, err)
	}
	var dst bytes.Buffer
	if n, err := d.ReadToWriter(&dst, 2); n != 2 || err != nil || !bytes.Equal(dst.Bytes(), []byte{0x45, 1}) {
		t.Errorf("read after zero-length read = (%d, %v, %x), want (2, nil, 4501)", n, err, dst.Bytes())
	}
}

// TestReadAfterNICRemoval checks reads through a file that outlives its interface.
func TestReadAfterNICRemoval(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags Flags
	}{
		{"tun", Flags{TUN: true}},
		{"tap", Flags{TAP: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			s := stack.New(stack.Options{})
			defer s.Destroy()
			var d Device
			if err := d.SetIff(ctx, s, tc.name, tc.flags); err != nil {
				t.Fatalf("SetIff: %v", err)
			}
			defer d.Release(ctx)
			var notified waiter.EventMask
			entry := waiter.NewFunctionEntry(waiter.AllEvents, func(mask waiter.EventMask) {
				notified |= mask
			})
			d.EventRegister(&entry)
			defer d.EventUnregister(&entry)
			if n, err := d.ReadToWriter(io.Discard, 64); n != 0 || err != linuxerr.ErrWouldBlock {
				t.Fatalf("empty read = (%d, %v), want (0, ErrWouldBlock)", n, err)
			}
			if err := s.RemoveNIC(1); err != nil {
				t.Fatalf("RemoveNIC: %v", err)
			}
			if want := waiter.EventErr | waiter.EventHUp; notified != want {
				t.Errorf("removal notified %#x, want %#x", notified, want)
			}
			for _, mask := range []waiter.EventMask{waiter.AllEvents, waiter.WritableEvents, waiter.ReadableEvents} {
				if got := d.Readiness(mask); got != waiter.EventErr {
					t.Errorf("Readiness(%#x) after removal = %#x, want EventErr", mask, got)
				}
			}
			for _, count := range []int64{0, 64} {
				if n, err := d.ReadToWriter(io.Discard, count); n != 0 || err != linuxerr.EBADFD {
					t.Errorf("read(%d) after removal = (%d, %v), want (0, EBADFD)", count, n, err)
				}
			}
		})
	}
}

func TestTransmitStatsOnShortReadsAndFullQueue(t *testing.T) {
	ctx := context.Background()
	s := stack.New(stack.Options{})
	defer s.Destroy()
	var d Device
	if err := d.SetIff(ctx, s, "tun0", Flags{TUN: true}); err != nil {
		t.Fatalf("SetIff: %v", err)
	}
	defer d.Release(ctx)
	const size = 64
	for range defaultDevOutQueueLen + 1 {
		if err := s.WriteRawPacket(1, header.IPv4ProtocolNumber, buffer.MakeWithData(make([]byte, size))); err != nil {
			t.Fatalf("WriteRawPacket: %v", err)
		}
	}
	if got := s.NICInfo()[1]; got.TxPackets != 0 || got.TxBytes != 0 || got.TxDropped != 1 {
		t.Fatalf("full queue TX = %d packets/%d bytes/%d drops, want 0/0/1", got.TxPackets, got.TxBytes, got.TxDropped)
	}
	if n, err := d.ReadToWriter(io.Discard, 0); n != 0 || err != nil {
		t.Fatalf("zero-length read = (%d, %v), want (0, nil)", n, err)
	}
	if n, err := d.ReadToWriter(io.Discard, PacketInfoHeaderSize-1); n != 0 || err != linuxerr.EINVAL {
		t.Fatalf("short packet info read = (%d, %v), want (0, EINVAL)", n, err)
	}
	if got := s.NICInfo()[1]; got.TxPackets != 0 || got.TxBytes != 0 {
		t.Errorf("TX before a valid read = %d packets/%d bytes, want zero", got.TxPackets, got.TxBytes)
	}
	const limit = PacketInfoHeaderSize + 1
	if n, err := d.ReadToWriter(io.Discard, limit); n != limit || err != nil {
		t.Fatalf("truncated read = (%d, %v), want (%d, nil)", n, err, limit)
	}
	if got := s.NICInfo()[1]; got.TxPackets != 1 || got.TxBytes != size || got.TxDropped != 1 {
		t.Errorf("TX after truncated read = %d packets/%d bytes/%d drops, want 1/%d/1", got.TxPackets, got.TxBytes, got.TxDropped, size)
	}
}

// TestPartialPacketInfoFault checks that a short tun_pi copy cannot mask EFAULT.
func TestPartialPacketInfoFault(t *testing.T) {
	ctx := context.Background()
	s := stack.New(stack.Options{})
	defer s.Destroy()
	var d Device
	if err := d.SetIff(ctx, s, "tun0", Flags{TUN: true}); err != nil {
		t.Fatalf("SetIff: %v", err)
	}
	defer d.Release(ctx)
	if err := s.WriteRawPacket(1, header.IPv4ProtocolNumber, buffer.MakeWithData([]byte{0x45, 1})); err != nil {
		t.Fatalf("WriteRawPacket: %v", err)
	}
	var flags [2]byte
	dst := usermem.IOSequence{
		IO: &usermem.BytesIO{Bytes: flags[:]},
		Addrs: hostarch.AddrRangeSeqFromSlice([]hostarch.AddrRange{
			{Start: 0, End: 2},
			{Start: 4, End: 6},
		}),
	}
	if n, err := d.ReadToWriter(dst.Writer(ctx), dst.NumBytes()); n != 0 || err != linuxerr.EFAULT {
		t.Errorf("partial packet info read = (%d, %v), want (0, EFAULT)", n, err)
	}
	if got := binary.NativeEndian.Uint16(flags[:]); got != 1 {
		t.Errorf("flags copied to the first iovec = %#x, want TUN_PKT_STRIP", got)
	}
	if got := s.NICInfo()[1]; got.TxPackets != 0 || got.TxBytes != 0 {
		t.Errorf("TX after failed packet info copy = %d packets/%d bytes, want zero", got.TxPackets, got.TxBytes)
	}
}

func TestReadPacketInfoTruncation(t *testing.T) {
	for _, tc := range []struct {
		name      string
		flags     Flags
		frameSize int64
	}{
		{"tun", Flags{TUN: true}, 64},
		{"tap", Flags{TAP: true}, 64 + header.EthernetMinimumSize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			s := stack.New(stack.Options{})
			defer s.Destroy()
			var d Device
			if err := d.SetIff(ctx, s, tc.name, tc.flags); err != nil {
				t.Fatalf("SetIff: %v", err)
			}
			defer d.Release(ctx)
			full := PacketInfoHeaderSize + tc.frameSize
			for _, read := range []struct {
				count int64
				flags uint16
			}{{PacketInfoHeaderSize, 1}, {full - 1, 1}, {full, 0}} {
				if err := s.WritePacketToRemote(1, "\x02\x00\x00\x00\x00\x01", header.IPv4ProtocolNumber, buffer.MakeWithData(make([]byte, 64))); err != nil {
					t.Fatalf("WritePacketToRemote: %v", err)
				}
				var dst bytes.Buffer
				if n, err := d.ReadToWriter(&dst, read.count); n != read.count || err != nil {
					t.Fatalf("ReadToWriter(%d) = (%d, %v)", read.count, n, err)
				}
				pi := dst.Bytes()[:PacketInfoHeaderSize]
				if got := binary.NativeEndian.Uint16(pi); got != read.flags {
					t.Errorf("read %d/%d bytes: tun_pi.flags = %#x, want %#x", read.count, full, got, read.flags)
				}
				if got := binary.BigEndian.Uint16(pi[2:]); got != uint16(header.IPv4ProtocolNumber) {
					t.Errorf("tun_pi.proto = %#x, want IPv4", got)
				}
			}
			if got := s.NICInfo()[1]; got.TxPackets != 3 || got.TxBytes != 3*uint64(tc.frameSize) {
				t.Errorf("TX = %d packets/%d bytes, want 3/%d", got.TxPackets, got.TxBytes, 3*tc.frameSize)
			}
		})
	}
}

func TestReadPacketInfo(t *testing.T) {
	for _, tc := range []struct {
		name          string
		shared        bool
		firstViewSize int
	}{
		{"OwnedHeadroom", false, PacketInfoHeaderSize + 2},
		{"SharedHeadroom", true, PacketInfoHeaderSize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := Device{endpoint: &tunEndpoint{Endpoint: channel.New(1, 1500, "")}, flags: Flags{TUN: true}}
			defer d.endpoint.Close()
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				ReserveHeaderBytes: PacketInfoHeaderSize + 2,
				Payload:            segmentedBuffer([]byte{1, 2}, []byte{3, 4}),
			})
			pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
			copy(pkt.NetworkHeader().Push(2), []byte{0x45, 0})
			var packets stack.PacketBufferList
			packets.PushBack(pkt)
			n, err := d.endpoint.WritePackets(packets)
			if tc.shared {
				defer pkt.DecRef()
			} else {
				pkt.DecRef()
			}
			if err != nil || n != 1 {
				t.Fatalf("WritePackets = (%d, %v), want (1, nil)", n, err)
			}
			data, readErr := d.Read()
			if readErr != nil {
				t.Fatalf("Read: %v", readErr)
			}
			defer data.Release()
			if got, want := data.Flatten(), []byte{0, 0, 8, 0, 0x45, 0, 1, 2, 3, 4}; !bytes.Equal(got, want) {
				t.Fatalf("read packet = %x, want %x", got, want)
			}
			views := data.AsViewList()
			if got := views.Front().Size(); got != tc.firstViewSize {
				t.Errorf("first view size = %d, want %d", got, tc.firstViewSize)
			}
		})
	}
}
