// Copyright 2024 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package veth_test

import (
	"os"
	"testing"
	"testing/synctest"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/link/veth"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestSetLinkAddress(t *testing.T) {
	addrs := []tcpip.LinkAddress{"abc", "def"}
	e, e2 := veth.NewPair(1500, veth.DefaultBacklogSize)
	defer e.Close()
	defer e2.Close()
	for _, addr := range addrs {
		e.SetLinkAddress(addr)

		if want, v := addr, e.LinkAddress(); want != v {
			t.Errorf("LinkAddress() = %v, want %v", v, want)
		}
	}
}

type testNetworkDispatcher struct {
	ch chan *stack.PacketBuffer
	wg *sync.WaitGroup
}

func (d *testNetworkDispatcher) DeliverNetworkPacket(_ tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	d.ch <- pkt.Clone()
	d.wg.Wait()
}

func (*testNetworkDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {
	panic("not implemented")
}

func TestWritePacket(t *testing.T) {
	const (
		localLinkAddr  = tcpip.LinkAddress("\x02\x02\x03\x04\x05\x06")
		remoteLinkAddr = tcpip.LinkAddress("\x02\x02\x03\x04\x05\x07")

		netProto = 55
		nicID    = 5
	)

	veth1, veth2 := veth.NewPair(1500, veth.DefaultBacklogSize)
	veth1.SetLinkAddress(localLinkAddr)
	veth2.SetLinkAddress(remoteLinkAddr)

	s := stack.New(stack.Options{})
	if err := s.CreateNIC(nicID, ethernet.New(veth1)); err != nil {
		t.Fatalf("s.CreateNIC(%d, _): %s", nicID, err)
	}

	var wg sync.WaitGroup
	sink := &testNetworkDispatcher{ch: make(chan *stack.PacketBuffer, 1), wg: &wg}
	veth2Ethernet := ethernet.New(veth2)
	veth2Ethernet.Attach(sink)

	if err := s.WritePacketToRemote(nicID, remoteLinkAddr, netProto, buffer.Buffer{}); err != nil {
		t.Fatalf("s.WritePacketToRemote(%d, %s, _): %s", nicID, remoteLinkAddr, err)
	}
	pkt := <-sink.ch
	if pkt == nil {
		t.Fatal("expected to read a packet")
	}

	eth := header.Ethernet(pkt.LinkHeader().Slice())
	pkt.DecRef()
	if got := eth.SourceAddress(); got != localLinkAddr {
		t.Errorf("got eth.SourceAddress() = %s, want = %s", got, localLinkAddr)
	}
	if got := eth.DestinationAddress(); got != remoteLinkAddr {
		t.Errorf("got eth.DestinationAddress() = %s, want = %s", got, remoteLinkAddr)
	}
	if got := eth.Type(); got != netProto {
		t.Errorf("got eth.Type() = %d, want = %d", got, netProto)
	}
}

type gatedReceiver struct {
	*ethernet.Endpoint
	release <-chan struct{}
}

// DeliverNetworkPacket waits for the peer to finish inspecting the backlog.
func (r *gatedReceiver) DeliverNetworkPacket(proto tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	<-r.release
	r.Endpoint.DeliverNetworkPacket(proto, pkt)
}

func newGatedVeth(t *testing.T) (*stack.Stack, *veth.Endpoint, chan struct{}) {
	t.Helper()
	s := stack.New(stack.Options{})
	t.Cleanup(s.Destroy)
	tx, rx := veth.NewPair(1500, 1)
	t.Cleanup(tx.Close)
	if err := s.CreateNIC(1, ethernet.New(tx)); err != nil {
		t.Fatalf("CreateNIC(tx): %v", err)
	}
	peer := ethernet.New(rx)
	if err := s.CreateNIC(2, peer); err != nil {
		t.Fatalf("CreateNIC(rx): %v", err)
	}
	release := make(chan struct{})
	rx.Attach(&gatedReceiver{Endpoint: peer, release: release})
	return s, tx, release
}

// TestVethRXAtEnqueue checks that disabling a peer cannot undo a successful send.
func TestVethRXAtEnqueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _, release := newGatedVeth(t)

		const size = 64
		if err := s.WriteRawPacket(1, 0, buffer.MakeWithData(make([]byte, size))); err != nil {
			t.Fatalf("WriteRawPacket: %v", err)
		}
		before := s.NICInfo()
		if got := before[1]; got.TxPackets != 1 || got.TxBytes != size {
			t.Errorf("TX at enqueue = %d packets/%d bytes, want 1/%d", got.TxPackets, got.TxBytes, size)
		}
		if got := before[2]; got.RxPackets != 1 || got.RxBytes != size {
			t.Errorf("RX at enqueue = %d packets/%d bytes, want 1/%d", got.RxPackets, got.RxBytes, size)
		}
		err := s.DisableNIC(2)
		close(release)
		if err != nil {
			t.Fatalf("DisableNIC: %v", err)
		}
		synctest.Wait()
		if got := s.NICInfo()[2]; got.RxPackets != 1 || got.RxBytes != size || got.RxDropped != 0 {
			t.Errorf("RX after disable = %d packets/%d bytes/%d drops, want 1/%d/0", got.RxPackets, got.RxBytes, got.RxDropped, size)
		}
	})
}

// TestVethBacklogBatchDrops checks the receive drops for a partially queued batch.
func TestVethBacklogBatchDrops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, tx, release := newGatedVeth(t)
		defer close(release)
		if err := s.WriteRawPacket(1, 0, buffer.MakeWithData(make([]byte, 64))); err != nil {
			t.Fatalf("WriteRawPacket: %v", err)
		}
		synctest.Wait()

		var frames [3]*stack.PacketBuffer
		var pkts stack.PacketBufferList
		for i := range frames {
			frames[i] = stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(make([]byte, 64))})
			pkts.PushBack(frames[i])
		}
		n, err := tx.WritePackets(pkts)
		for _, pkt := range frames {
			pkt.DecRef()
		}
		if _, ok := err.(*tcpip.ErrNoBufferSpace); !ok || n != 1 {
			t.Fatalf("WritePackets = (%d, %v), want (1, ErrNoBufferSpace)", n, err)
		}
		if got := s.NICInfo()[2].RxDropped; got != 2 {
			t.Errorf("peer receive drops = %d, want 2", got)
		}
	})
}

// TestVethBacklogStats checks both NICs while the receiving side is stalled.
func TestVethBacklogStats(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _, release := newGatedVeth(t)
		defer close(release)
		for _, size := range []int{64, 80} {
			if err := s.WriteRawPacket(1, 0, buffer.MakeWithData(make([]byte, size))); err != nil {
				t.Fatalf("WriteRawPacket(%d): %v", size, err)
			}
			synctest.Wait()
		}
		err := s.WriteRawPacket(1, 0, buffer.MakeWithData(make([]byte, 96)))
		if _, ok := err.(*tcpip.ErrNoBufferSpace); !ok {
			t.Fatalf("full backlog: %v, want ErrNoBufferSpace", err)
		}

		info := s.NICInfo()
		if got := info[1]; got.TxPackets != 2 || got.TxBytes != 144 || got.TxDropped != 1 {
			t.Errorf("sender TX = %d packets/%d bytes/%d drops, want 2/144/1", got.TxPackets, got.TxBytes, got.TxDropped)
		}
		if got := info[2]; got.RxPackets != 2 || got.RxBytes != 144 || got.RxDropped != 1 {
			t.Errorf("peer RX = %d packets/%d bytes/%d drops, want 2/144/1", got.RxPackets, got.RxBytes, got.RxDropped)
		}
	})
}

func TestVethOverflows(t *testing.T) {
	const (
		localLinkAddr  = tcpip.LinkAddress("\x02\x02\x03\x04\x05\x06")
		remoteLinkAddr = tcpip.LinkAddress("\x02\x02\x03\x04\x05\x07")

		netProto = 55
		nicID    = 5
	)

	backlogSize := uint32(1)
	veth1, veth2 := veth.NewPair(1500, backlogSize)
	veth1.SetLinkAddress(localLinkAddr)
	veth2.SetLinkAddress(remoteLinkAddr)

	s := stack.New(stack.Options{})
	if err := s.CreateNIC(nicID, ethernet.New(veth1)); err != nil {
		t.Fatalf("s.CreateNIC(%d, _): %s", nicID, err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	// Use a unbuffered channel in the dispatcher so that the received packet won't be processed.
	sink := &testNetworkDispatcher{ch: make(chan *stack.PacketBuffer), wg: &wg}
	veth2Ethernet := ethernet.New(veth2)
	veth2Ethernet.Attach(sink)

	// Send 3 packets, the first packet will be blocked at the sink's channel, the
	// second packet will be waiting at the veth device's backlog queue, the third
	// packet will be rejected since it overflows the backlog queue.
	if err := s.WritePacketToRemote(nicID, remoteLinkAddr, netProto, buffer.Buffer{}); err != nil {
		t.Fatalf("s.WritePacketToRemote(%d, %s, _): %s", nicID, remoteLinkAddr, err)
	}
	firstPkt := <-sink.ch
	defer firstPkt.DecRef()
	if err := s.WritePacketToRemote(nicID, remoteLinkAddr, netProto, buffer.Buffer{}); err != nil {
		t.Fatalf("s.WritePacketToRemote(%d, %s, _): %s", nicID, remoteLinkAddr, err)
	}
	if err := s.WritePacketToRemote(nicID, remoteLinkAddr, netProto, buffer.Buffer{}); err == nil {
		t.Fatalf("s.WritePacketToRemote(%d, %s, _) got: %v, want: %v", nicID, remoteLinkAddr, err, &tcpip.ErrNoBufferSpace{})
	}
	wg.Done()
	pkt := <-sink.ch
	if pkt == nil {
		t.Fatal("expected to read a packet")
	}
	pkt.DecRef()
}

func TestDestroyDevices(t *testing.T) {
	const (
		vethFirstID  = 5
		vethSecondID = 6
	)

	veth1, veth2 := veth.NewPair(1500, veth.DefaultBacklogSize)

	s1 := stack.New(stack.Options{})
	if err := s1.CreateNIC(vethFirstID, ethernet.New(veth1)); err != nil {
		t.Fatalf("s.CreateNIC(%d, _): %s", vethFirstID, err)
	}

	s2 := stack.New(stack.Options{})
	if err := s2.CreateNIC(vethSecondID, ethernet.New(veth2)); err != nil {
		t.Fatalf("s.CreateNIC(%d, _): %s", vethSecondID, err)
	}

	s1.RemoveNIC(vethFirstID)
	timeout := time.Millisecond
	for s2.HasNIC(vethSecondID) && timeout < 5*time.Second {
		time.Sleep(timeout)
		timeout += timeout
	}
	if s2.HasNIC(vethSecondID) {
		t.Fatalf("veth2 hasn't been destroyed")
	}
}

type admissionDispatcher struct {
	stack.NetworkDispatcher
	admit func() bool
}

// AdmitInboundPackets runs a peer reconfiguration during admission.
func (d *admissionDispatcher) AdmitInboundPackets(stack.PacketBufferList) bool {
	return d.admit()
}

// TestCloseDuringAdmission checks that admission can reconfigure and close the pair.
func TestCloseDuringAdmission(t *testing.T) {
	tx, rx := veth.NewPair(1500, 1)
	defer tx.Close()
	done := make(chan struct{})
	rx.Attach(&admissionDispatcher{
		NetworkDispatcher: ethernet.New(rx),
		admit: func() bool {
			go func() {
				rx.SetMTU(1400)
				rx.Close()
				close(done)
			}()
			select {
			case <-done:
				return true
			case <-time.After(5 * time.Second):
				t.Error("peer reconfiguration blocked during admission")
				return false
			}
		},
	})
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(make([]byte, 64))})
	defer pkt.DecRef()
	var pkts stack.PacketBufferList
	pkts.PushBack(pkt)
	if n, err := tx.WritePackets(pkts); n != 0 || err != nil {
		t.Errorf("write after close during admission = (%d, %v), want (0, nil)", n, err)
	}
	if got := tx.MTU(); got != 1400 {
		t.Errorf("MTU after admission = %d, want 1400", got)
	}
}

func TestMTU(t *testing.T) {
	mtus := []uint32{100, 200}
	e, e2 := veth.NewPair(1500, veth.DefaultBacklogSize)
	defer e.Close()
	defer e2.Close()
	for _, mtu := range mtus {
		e.SetMTU(mtu)

		if want, v := mtu, e.MTU(); want != v {
			t.Errorf("MTU() = %v, want %v", v, want)
		}
	}
}

func TestMain(m *testing.M) {
	refs.SetLeakMode(refs.LeaksPanic)
	code := m.Run()
	refs.DoLeakCheck()
	os.Exit(code)
}
