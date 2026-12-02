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
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

type localBridgeDispatcher struct {
	packet *PacketBuffer
}

func (d *localBridgeDispatcher) DeliverNetworkPacket(_ tcpip.NetworkProtocolNumber, pkt *PacketBuffer) {
	d.packet = pkt.IncRef()
}

func (*localBridgeDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *PacketBuffer) {}

func TestBridgeLocalInputDetachesUDPWriteCharge(t *testing.T) {
	const (
		portID     = tcpip.NICID(1)
		portAddr   = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01")
		remoteAddr = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x02")
	)
	bridge := NewBridgeEndpoint(1500)
	link := &fwdTestLinkEndpoint{mtu: 1500, linkAddr: portAddr}
	networkNIC := &nic{id: portID, NetworkLinkEndpoint: link}
	dispatcher := &localBridgeDispatcher{}
	bridge.Attach(dispatcher)
	if err := bridge.AddNIC(networkNIC); err != nil {
		t.Fatalf("bridge.AddNIC: %v", err)
	}

	released := 0
	pkt := NewPacketBuffer(PacketBufferOptions{
		ReserveHeaderBytes: header.EthernetMinimumSize,
		OnRelease:          func() { released++ },
	})
	header.Ethernet(pkt.LinkHeader().Push(header.EthernetMinimumSize)).Encode(&header.EthernetFields{
		SrcAddr: remoteAddr,
		DstAddr: bridge.LinkAddress(),
		Type:    header.IPv4ProtocolNumber,
	})
	pkt.TransportProtocolNumber = header.UDPProtocolNumber
	pkt.GSOOptions.UDPWriteForWrite().WriteResult = NewUDPWriteResult()
	link.InjectInbound(header.IPv4ProtocolNumber, pkt)
	if dispatcher.packet == nil {
		t.Fatal("bridge-local frame was not passed to the network dispatcher")
	}
	if dispatcher.packet.GSOOptions.UDPWriteForRead().WriteResult != nil {
		t.Fatal("bridge-local network input retained the sender UDP write charge")
	}
	pkt.DecRef()
	if released != 0 {
		t.Fatalf("releases after dropping the original reference = %d, want 0", released)
	}
	dispatcher.packet.DecRef()
	if released != 1 {
		t.Errorf("releases after terminal handoff = %d, want 1", released)
	}
}

// TestBridgeShouldLearnLocked checks the conditions that DeliverNetworkPacket
// checks again once it holds bridge.mu for writing, after the port or the
// bridge's addresses may have changed.
func TestBridgeShouldLearnLocked(t *testing.T) {
	const (
		remote    = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01")
		multicast = tcpip.LinkAddress("\x01\x00\x5e\x00\x00\x01")
		portAddr  = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x02")
	)
	b := NewBridgeEndpoint(1500)
	port := &bridgePort{bridge: b, nic: &nic{id: 1}}
	removed := &bridgePort{bridge: b, nic: &nic{id: 2}}

	b.mu.Lock()
	defer b.mu.Unlock()
	b.ports[port.nic.id] = port

	if !b.shouldLearnLocked(port, remote) {
		t.Errorf("shouldLearnLocked(port, %s) = false, want true", remote)
	}
	if b.shouldLearnLocked(removed, remote) {
		t.Errorf("shouldLearnLocked(removed port, %s) = true, want false", remote)
	}
	if b.shouldLearnLocked(port, multicast) {
		t.Errorf("shouldLearnLocked(port, %s) = true, want false for a multicast address", multicast)
	}
	if b.shouldLearnLocked(port, b.addr) {
		t.Errorf("shouldLearnLocked(port, %s) = true, want false for the bridge's address", b.addr)
	}
	b.localAddrs[portAddr]++
	if b.shouldLearnLocked(port, portAddr) {
		t.Errorf("shouldLearnLocked(port, %s) = true, want false for a port's address", portAddr)
	}
	b.addFDBEntryLocked(remote, port, 0)
	if b.shouldLearnLocked(port, remote) {
		t.Errorf("shouldLearnLocked(port, %s) = true, want false once learned", remote)
	}
}

func TestBridgeForwardingRetainsUDPWriteAggregate(t *testing.T) {
	const (
		sourceNICID = 1
		destNICID   = 2
		bridgeNICID = 3
		protocol    = 55
	)
	sourceLinkAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01")
	destLinkAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x02")
	remoteSourceAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x11")
	remoteDestAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x12")
	for _, test := range []struct {
		name   string
		fdbHit bool
	}{
		{name: "FDB miss"},
		{name: "FDB hit", fdbHit: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := New(Options{})
			defer s.Destroy()
			sourceLink := &fwdTestLinkEndpoint{C: make(chan *PacketBuffer, 1), mtu: 1500, linkAddr: sourceLinkAddr}
			destLink := &fwdTestLinkEndpoint{C: make(chan *PacketBuffer, 1), mtu: 1500, linkAddr: destLinkAddr}
			bridge := NewBridgeEndpoint(1500)
			if err := s.CreateNIC(sourceNICID, sourceLink); err != nil {
				t.Fatalf("CreateNIC(source): %v", err)
			}
			if err := s.CreateNIC(destNICID, destLink); err != nil {
				t.Fatalf("CreateNIC(destination): %v", err)
			}
			if err := s.CreateNIC(bridgeNICID, bridge); err != nil {
				t.Fatalf("CreateNIC(bridge): %v", err)
			}
			for _, nicID := range []tcpip.NICID{sourceNICID, destNICID} {
				if err := s.SetNICCoordinator(nicID, bridgeNICID); err != nil {
					t.Fatalf("SetNICCoordinator(%d): %v", nicID, err)
				}
			}
			if test.fdbHit {
				bridge.mu.Lock()
				bridge.addFDBEntryLocked(remoteDestAddr, bridge.ports[destNICID], 0)
				bridge.mu.Unlock()
			}

			released := 0
			pkt := NewPacketBuffer(PacketBufferOptions{
				ReserveHeaderBytes: header.EthernetMinimumSize,
				Payload:            buffer.MakeWithData([]byte("udp")),
				OnRelease: func() {
					released++
				},
			})
			header.Ethernet(pkt.LinkHeader().Push(header.EthernetMinimumSize)).Encode(&header.EthernetFields{
				SrcAddr: remoteSourceAddr,
				DstAddr: remoteDestAddr,
				Type:    protocol,
			})
			pkt.NetworkProtocolNumber = protocol
			pkt.TransportProtocolNumber = header.UDPProtocolNumber
			pkt.GSOOptions.UDPWriteForWrite().WriteResult = NewUDPWriteResult()
			sourceLink.InjectInbound(protocol, pkt)
			var forwarded *PacketBuffer
			select {
			case forwarded = <-destLink.C:
			default:
				t.Fatal("bridge did not forward the packet")
			}
			pkt.DecRef()
			if released != 0 {
				t.Fatalf("aggregate released with a bridge forwarding copy = %d, want 0", released)
			}
			forwarded.DecRef()
			if released != 1 {
				t.Errorf("aggregate released after forwarding copy release = %d, want 1", released)
			}
		})
	}
}

func packetDataBasePtr(pkt *PacketBuffer) *byte {
	buf := pkt.ToBuffer()
	defer buf.Release()
	views := buf.AsViewList()
	return views.Front().BasePtr()
}

func TestBridgeForwardingOrdinaryPacketUsesSharedBacking(t *testing.T) {
	const (
		sourceNICID = 1
		destNICID   = 2
		bridgeNICID = 3
		protocol    = 55
	)
	sourceLinkAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01")
	destLinkAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x02")
	remoteSourceAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x11")
	remoteDestAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x12")
	s := New(Options{})
	defer s.Destroy()
	sourceLink := &fwdTestLinkEndpoint{C: make(chan *PacketBuffer, 1), mtu: 1500, linkAddr: sourceLinkAddr}
	destLink := &fwdTestLinkEndpoint{C: make(chan *PacketBuffer, 1), mtu: 1500, linkAddr: destLinkAddr}
	bridge := NewBridgeEndpoint(1500)
	if err := s.CreateNIC(sourceNICID, sourceLink); err != nil {
		t.Fatalf("CreateNIC(source): %v", err)
	}
	if err := s.CreateNIC(destNICID, destLink); err != nil {
		t.Fatalf("CreateNIC(destination): %v", err)
	}
	if err := s.CreateNIC(bridgeNICID, bridge); err != nil {
		t.Fatalf("CreateNIC(bridge): %v", err)
	}
	for _, nicID := range []tcpip.NICID{sourceNICID, destNICID} {
		if err := s.SetNICCoordinator(nicID, bridgeNICID); err != nil {
			t.Fatalf("SetNICCoordinator(%d): %v", nicID, err)
		}
	}
	released := 0
	pkt := NewPacketBuffer(PacketBufferOptions{
		ReserveHeaderBytes: header.EthernetMinimumSize,
		Payload:            buffer.MakeWithData([]byte("udp")),
		OnRelease: func() {
			released++
		},
	})
	header.Ethernet(pkt.LinkHeader().Push(header.EthernetMinimumSize)).Encode(&header.EthernetFields{
		SrcAddr: remoteSourceAddr,
		DstAddr: remoteDestAddr,
		Type:    protocol,
	})
	pkt.NetworkProtocolNumber = protocol
	pkt.TransportProtocolNumber = header.UDPProtocolNumber
	wantBase := packetDataBasePtr(pkt)
	sourceLink.InjectInbound(protocol, pkt)
	var forwarded *PacketBuffer
	select {
	case forwarded = <-destLink.C:
	default:
		t.Fatal("bridge did not forward the packet")
	}
	if got := packetDataBasePtr(forwarded); got != wantBase {
		t.Errorf("forwarded backing pointer = %p, want shared %p", got, wantBase)
	}
	pkt.DecRef()
	if released != 1 {
		t.Errorf("ordinary packet release count = %d, want 1", released)
	}
	if got := forwarded.Data().AsRange().ToSlice(); !bytes.HasSuffix(got, []byte("udp")) {
		t.Errorf("forwarded payload = %q, want UDP suffix", got)
	}
	forwarded.DecRef()
}

func BenchmarkBridgeWritePacketsOrdinary(b *testing.B) {
	const (
		destNICID   = 2
		bridgeNICID = 3
	)
	s := New(Options{})
	defer s.Destroy()
	destLink := &fwdTestLinkEndpoint{C: make(chan *PacketBuffer, 1), mtu: 1500}
	bridge := NewBridgeEndpoint(1500)
	if err := s.CreateNIC(destNICID, destLink); err != nil {
		b.Fatalf("CreateNIC(destination): %v", err)
	}
	if err := s.CreateNIC(bridgeNICID, bridge); err != nil {
		b.Fatalf("CreateNIC(bridge): %v", err)
	}
	if err := s.SetNICCoordinator(destNICID, bridgeNICID); err != nil {
		b.Fatalf("SetNICCoordinator(%d): %v", destNICID, err)
	}
	pkt := NewPacketBuffer(PacketBufferOptions{Payload: buffer.MakeWithData(make([]byte, 1200))})
	defer pkt.DecRef()
	pkt.TransportProtocolNumber = header.UDPProtocolNumber
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		var pkts PacketBufferList
		pkts.PushBack(pkt)
		if n, err := bridge.WritePackets(pkts); n != 1 || err != nil {
			b.Fatalf("WritePackets = (%d, %v), want (1, nil)", n, err)
		}
		forwarded := <-destLink.C
		forwarded.DecRef()
	}
}

func TestSetNICStackRoundTrip(t *testing.T) {
	source := New(Options{})
	defer source.Destroy()
	destination := New(Options{})
	defer destination.Destroy()
	link := &fwdTestLinkEndpoint{mtu: 1500}
	if err := source.CreateNIC(1, link); err != nil {
		t.Fatalf("source CreateNIC: %v", err)
	}
	movedID, err := source.SetNICStack(1, destination)
	if err != nil {
		t.Fatalf("initial SetNICStack: %v", err)
	}
	returnedID, err := destination.SetNICStack(movedID, source)
	if err != nil {
		t.Fatalf("reverse SetNICStack: %v", err)
	}
	if !source.CheckNIC(returnedID) {
		t.Fatalf("source does not own returned NIC %d", returnedID)
	}
	if destination.CheckNIC(movedID) {
		t.Fatalf("destination still owns NIC %d after reverse move", movedID)
	}
	if !link.IsAttached() {
		t.Fatal("link is detached after reverse move")
	}
}

func TestMovedNICReservationsReclaimedAfterDestinationRemoval(t *testing.T) {
	source := New(Options{})
	defer source.Destroy()
	destination := New(Options{})
	defer destination.Destroy()
	const moveCount = 4
	for i := 1; i <= moveCount; i++ {
		id := tcpip.NICID(i)
		link := &fwdTestLinkEndpoint{mtu: 1500}
		if err := source.CreateNIC(id, link); err != nil {
			t.Fatalf("source CreateNIC(%d): %v", id, err)
		}
		movedID, err := source.SetNICStack(id, destination)
		if err != nil {
			t.Fatalf("SetNICStack(%d): %v", id, err)
		}
		if err := destination.RemoveNIC(movedID); err != nil {
			t.Fatalf("destination RemoveNIC(%d): %v", movedID, err)
		}
		source.nicLifecycleMu.Lock()
		retained := len(source.removingNICs)
		source.nicLifecycleMu.Unlock()
		if retained != 0 {
			t.Fatalf("after %d completed moves and destination removals, source retains %d NIC removal records, want 0", i, retained)
		}
	}
}

func TestSetNICStackReverseMoveCollapsesEarlierHistory(t *testing.T) {
	first := New(Options{})
	defer first.Destroy()
	second := New(Options{})
	defer second.Destroy()
	third := New(Options{})
	defer third.Destroy()
	link := &fwdTestLinkEndpoint{mtu: 1500}
	if err := first.CreateNIC(1, link); err != nil {
		t.Fatalf("first CreateNIC: %v", err)
	}
	secondID, err := first.SetNICStack(1, second)
	if err != nil {
		t.Fatalf("first to second SetNICStack: %v", err)
	}
	thirdID, err := second.SetNICStack(secondID, third)
	if err != nil {
		t.Fatalf("second to third SetNICStack: %v", err)
	}
	returnedID, err := third.SetNICStack(thirdID, first)
	if err != nil {
		t.Fatalf("third to first SetNICStack: %v", err)
	}
	if err := second.CreateNIC(1, link); err == nil {
		if removeErr := second.RemoveNIC(1); removeErr != nil {
			t.Fatalf("second RemoveNIC after unexpected recreation: %v", removeErr)
		}
		t.Fatal("second recreated the link while first still owned it")
	} else if _, ok := err.(*tcpip.ErrDuplicateNICID); !ok {
		t.Fatalf("second CreateNIC with owned link = %T %v, want ErrDuplicateNICID", err, err)
	}
	if err := first.RemoveNIC(returnedID); err != nil {
		t.Fatalf("first RemoveNIC after reverse move: %v", err)
	}
	for name, s := range map[string]*Stack{"first": first, "second": second, "third": third} {
		s.nicLifecycleMu.Lock()
		retained := len(s.removingNICs)
		s.nicLifecycleMu.Unlock()
		if retained != 0 {
			t.Errorf("%s stack retains %d NIC removal records after final removal, want 0", name, retained)
		}
	}
}

func TestDestroyedMoveSourceRetention(t *testing.T) {
	first := New(Options{})
	firstAlive := true
	defer func() {
		if firstAlive {
			first.Destroy()
		}
	}()
	second := New(Options{})
	secondAlive := true
	defer func() {
		if secondAlive {
			second.Destroy()
		}
	}()
	third := New(Options{})
	defer third.Destroy()
	link := &fwdTestLinkEndpoint{mtu: 1500}
	if err := first.CreateNIC(1, link); err != nil {
		t.Fatalf("first CreateNIC: %v", err)
	}
	secondID, err := first.SetNICStack(1, second)
	if err != nil {
		t.Fatalf("first to second SetNICStack: %v", err)
	}
	first.Destroy()
	firstAlive = false
	thirdID, err := second.SetNICStack(secondID, third)
	if err != nil {
		t.Fatalf("second to third SetNICStack: %v", err)
	}
	second.Destroy()
	secondAlive = false
	thirdNIC, err := third.GetNICByID(thirdID)
	if err != nil {
		t.Fatalf("third GetNICByID: %v", err)
	}
	first.nicLifecycleMu.Lock()
	firstRetained := len(first.removingNICs)
	first.nicLifecycleMu.Unlock()
	second.nicLifecycleMu.Lock()
	secondRetained := len(second.removingNICs)
	second.nicLifecycleMu.Unlock()
	nicMoveHistoryMu.Lock()
	secondOwner := thirdNIC.movedFrom.owner
	firstOwner := thirdNIC.movedFrom.previous.owner
	nicMoveHistoryMu.Unlock()
	if firstRetained != 0 || secondRetained != 0 || secondOwner != nil || firstOwner != nil {
		t.Errorf("destroyed sources retained first map=%d second map=%d first owner=%p second owner=%p, want all released", firstRetained, secondRetained, firstOwner, secondOwner)
	}
}

func TestCheckpointRemovalReleasesMovedHistory(t *testing.T) {
	for _, test := range []struct {
		name             string
		destinationFirst bool
	}{
		{name: "sourceFirst", destinationFirst: false},
		{name: "destinationFirst", destinationFirst: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := New(Options{})
			destination := New(Options{})
			link := &fwdTestLinkEndpoint{mtu: 1500}
			if err := source.CreateNIC(1, link); err != nil {
				t.Fatalf("CreateNIC: %v", err)
			}
			if _, err := source.SetNICStack(1, destination); err != nil {
				t.Fatalf("SetNICStack: %v", err)
			}
			destination.SetRemoveConf(true)
			originalRoots := [2]any{source, destination}
			if test.destinationFirst {
				originalRoots = [2]any{destination, source}
			}
			var saved bytes.Buffer
			if _, err := state.Save(context.Background(), &saved, &originalRoots); err != nil {
				t.Fatalf("state.Save: %v", err)
			}
			source.Destroy()
			destination.Destroy()
			restoredRoots := [2]any{New(Options{}), New(Options{})}
			if _, err := state.Load(context.Background(), &saved, &restoredRoots); err != nil {
				t.Fatalf("state.Load: %v", err)
			}
			restoredSource := restoredRoots[0].(*Stack)
			if test.destinationFirst {
				restoredSource = restoredRoots[1].(*Stack)
			}
			restoredSource.nicLifecycleMu.Lock()
			retained := len(restoredSource.removingNICs)
			restoredSource.nicLifecycleMu.Unlock()
			if retained != 0 {
				t.Fatalf("restored source retains %d reservations after checkpoint destination removal, want 0", retained)
			}
			for _, root := range restoredRoots {
				root.(*Stack).Destroy()
			}
		})
	}
}

func TestReverseMoveDifferentIDsCollapseHistory(t *testing.T) {
	first := New(Options{})
	defer first.Destroy()
	second := New(Options{})
	defer second.Destroy()
	link := &fwdTestLinkEndpoint{mtu: 1500}
	firstID := first.NextNICID()
	if err := first.CreateNIC(firstID, link); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	secondID, err := first.SetNICStack(firstID, second)
	if err != nil {
		t.Fatalf("first SetNICStack: %v", err)
	}
	returnedID, err := second.SetNICStack(secondID, first)
	if err != nil {
		t.Fatalf("reverse SetNICStack: %v", err)
	}
	if returnedID == firstID {
		t.Fatalf("reverse move reused ID %d, want distinct IDs", returnedID)
	}
	firstNIC, err := first.GetNICByID(returnedID)
	if err != nil {
		t.Fatalf("GetNICByID: %v", err)
	}
	first.nicLifecycleMu.Lock()
	retainedFirst := len(first.removingNICs)
	first.nicLifecycleMu.Unlock()
	nicMoveHistoryMu.Lock()
	historyLength := 0
	for current := firstNIC.movedFrom; current != nil; current = current.previous {
		historyLength++
	}
	nicMoveHistoryMu.Unlock()
	if retainedFirst != 0 || historyLength != 1 {
		t.Fatalf("reverse move retainedFirst=%d historyLength=%d, want 0 and 1 (firstID=%d secondID=%d returnedID=%d)", retainedFirst, historyLength, firstID, secondID, returnedID)
	}
	if err := first.CreateNIC(firstID, link); err == nil {
		t.Fatal("same-link recreation at the old ID succeeded while the link is active at a different ID")
	} else if _, ok := err.(*tcpip.ErrDuplicateNICID); !ok {
		t.Fatalf("same-link recreation at the old ID = %T %v, want ErrDuplicateNICID", err, err)
	}
}

type saveRejectingCoordinator struct {
	*BridgeEndpoint
}

func (*saveRejectingCoordinator) DelNIC(*nic) tcpip.Error {
	return &tcpip.ErrNotSupported{}
}

func TestSaveDelNICFailureRejectsSave(t *testing.T) {
	s := New(Options{})
	bridge := &saveRejectingCoordinator{BridgeEndpoint: NewBridgeEndpoint(1500)}
	if err := s.CreateNIC(1, bridge); err != nil {
		t.Fatalf("CreateNIC(bridge): %v", err)
	}
	link := &fwdTestLinkEndpoint{mtu: 1500}
	if err := s.CreateNIC(2, link); err != nil {
		t.Fatalf("CreateNIC(child): %v", err)
	}
	child, err := s.GetNICByID(2)
	if err != nil {
		t.Fatalf("GetNICByID(child): %v", err)
	}
	defer func() {
		act, _ := child.remove(true)
		if act != nil {
			act()
		}
		s.Destroy()
	}()
	if err := s.SetNICCoordinator(2, 1); err != nil {
		t.Fatalf("SetNICCoordinator: %v", err)
	}
	s.SetRemoveConf(true)
	defer func() {
		got := recover()
		rejection, ok := got.(*tcpip.ErrSaveRejection)
		if !ok {
			t.Fatalf("beforeSave panic = %T %v, want ErrSaveRejection", got, got)
		}
		if got, want := rejection.Err.Error(), (&tcpip.ErrNotSupported{}).String(); got != want {
			t.Fatalf("beforeSave rejection cause = %q, want %q", got, want)
		}
	}()
	s.beforeSave()
}

type secondDelNICRejectionCoordinator struct {
	*BridgeEndpoint
	calls int
}

func (c *secondDelNICRejectionCoordinator) DelNIC(nic *nic) tcpip.Error {
	c.calls++
	if c.calls == 2 {
		return &tcpip.ErrNotSupported{}
	}
	return c.BridgeEndpoint.DelNIC(nic)
}

func TestSaveDelNICFailureRestoresNICLifecycle(t *testing.T) {
	s := New(Options{})
	bridge := &secondDelNICRejectionCoordinator{BridgeEndpoint: NewBridgeEndpoint(1500)}
	if err := s.CreateNIC(1, bridge); err != nil {
		t.Fatalf("CreateNIC(bridge): %v", err)
	}
	for _, id := range []tcpip.NICID{2, 3} {
		if err := s.CreateNIC(id, &fwdTestLinkEndpoint{mtu: 1500}); err != nil {
			t.Fatalf("CreateNIC(%d): %v", id, err)
		}
		if err := s.SetNICCoordinator(id, 1); err != nil {
			t.Fatalf("SetNICCoordinator(%d): %v", id, err)
		}
	}
	defer func() {
		var removals []*nicRemoval
		s.nicLifecycleMu.Lock()
		for _, removal := range s.cleaningNICs {
			for current := removal; current != nil; current = current.next {
				removals = append(removals, current)
			}
		}
		s.nicLifecycleMu.Unlock()
		for _, removal := range removals {
			act, _ := removal.nic.remove(true)
			if act != nil {
				act()
			}
			s.finishNICRemoval(removal.id, removal.nic, false)
		}
		s.Destroy()
	}()
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 2}, {Destination: header.IPv4EmptySubnet, NIC: 3}})
	s.SetRemoveConf(true)
	func() {
		defer func() {
			got := recover()
			if _, ok := got.(*tcpip.ErrSaveRejection); !ok {
				t.Fatalf("beforeSave panic = %T %v, want ErrSaveRejection", got, got)
			}
		}()
		s.beforeSave()
	}()
	s.nicLifecycleMu.Lock()
	cleaning := len(s.cleaningNICs)
	s.nicLifecycleMu.Unlock()
	s.mu.RLock()
	nics := len(s.nics)
	s.mu.RUnlock()
	if cleaning != 0 || nics != 3 {
		t.Fatalf("after rejected save cleaningNICs=%d nics=%d, want 0 and 3", cleaning, nics)
	}
	bridge.mu.Lock()
	ports := len(bridge.ports)
	bridge.mu.Unlock()
	if ports != 2 {
		t.Fatalf("after rejected save bridge ports = %d, want 2", ports)
	}
	routes := s.GetRouteTable()
	if len(routes) != 2 || routes[0].NIC != 2 || routes[1].NIC != 3 {
		t.Fatalf("after rejected save routes = %v, want routes through NICs 2 and 3", routes)
	}
	nic2, err := s.GetNICByID(2)
	if err != nil {
		t.Fatalf("GetNICByID(2): %v", err)
	}
	nic3, err := s.GetNICByID(3)
	if err != nil {
		t.Fatalf("GetNICByID(3): %v", err)
	}
	if nic2.LinkAddress() != nic3.LinkAddress() {
		t.Fatal("test requires both child NICs to share one link address")
	}
	bridge.mu.Lock()
	got := bridge.localAddrs[nic2.LinkAddress()]
	bridge.mu.Unlock()
	if got != 2 {
		t.Errorf("after rejected save shared local address count = %d, want 2", got)
	}
	for _, id := range []tcpip.NICID{2, 3} {
		if err := s.RemoveNIC(id); err != nil {
			t.Fatalf("RemoveNIC(%d) after rejected save: %v", id, err)
		}
	}
	bridge.mu.Lock()
	remaining := len(bridge.localAddrs)
	bridge.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("local addresses after removing restored NICs = %d, want 0", remaining)
	}
}

func TestSaveRollbackRetainsDifferentLinkReplacementAfterMove(t *testing.T) {
	source := New(Options{})
	defer source.Destroy()
	destination := New(Options{})
	defer destination.Destroy()

	originalLink := &fwdTestLinkEndpoint{mtu: 1500}
	if err := source.CreateNIC(1, originalLink); err != nil {
		t.Fatalf("CreateNIC(original): %v", err)
	}
	if _, err := source.SetNICStack(1, destination); err != nil {
		t.Fatalf("SetNICStack(original): %v", err)
	}

	bridge := &saveRejectingCoordinator{BridgeEndpoint: NewBridgeEndpoint(1500)}
	if err := source.CreateNIC(2, bridge); err != nil {
		t.Fatalf("CreateNIC(coordinator): %v", err)
	}
	replacementLink := &fwdTestLinkEndpoint{mtu: 1500}
	if err := source.CreateNIC(1, replacementLink); err != nil {
		t.Fatalf("CreateNIC(replacement): %v", err)
	}
	if err := source.SetNICCoordinator(1, 2); err != nil {
		t.Fatalf("SetNICCoordinator(replacement): %v", err)
	}
	source.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	source.SetRemoveConf(true)
	func() {
		defer func() {
			got := recover()
			if _, ok := got.(*tcpip.ErrSaveRejection); !ok {
				t.Fatalf("beforeSave panic = %T %v, want ErrSaveRejection", got, got)
			}
		}()
		source.beforeSave()
	}()

	if _, err := source.GetNICByID(1); err != nil {
		t.Errorf("replacement NIC missing after rejected save: %v", err)
	}
	routes := source.GetRouteTable()
	if len(routes) != 1 || routes[0].NIC != 1 {
		t.Errorf("routes after rejected save = %v, want replacement NIC 1 route", routes)
	}
}

type restoreMoveLink struct {
	*fwdTestLinkEndpoint
}

func (*restoreMoveLink) Capabilities() LinkEndpointCapabilities {
	return CapabilitySaveRestore
}

func (*restoreMoveLink) StateTypeName() string {
	return "gvisor.dev/gvisor/pkg/tcpip/stack.restoreMoveLink"
}

func (*restoreMoveLink) StateFields() []string { return nil }
func (*restoreMoveLink) StateSave(state.Sink)  {}
func (l *restoreMoveLink) StateLoad(context.Context, state.Source) {
	l.fwdTestLinkEndpoint = &fwdTestLinkEndpoint{mtu: 1500}
}

type restoreMoveBlockingQDisc struct {
	LinkWriter
	closeStarted chan struct{}
	resumeClose  chan struct{}
	once         sync.Once
}

func (q *restoreMoveBlockingQDisc) WritePacket(pkt *PacketBuffer) tcpip.Error {
	var packets PacketBufferList
	packets.PushBack(pkt)
	_, err := q.LinkWriter.WritePackets(packets)
	return err
}

func (q *restoreMoveBlockingQDisc) Close() {
	if q.closeStarted == nil {
		return
	}
	q.once.Do(func() { close(q.closeStarted) })
	<-q.resumeClose
}

func (*restoreMoveBlockingQDisc) StateTypeName() string {
	return "gvisor.dev/gvisor/pkg/tcpip/stack.restoreMoveBlockingQDisc"
}

func (*restoreMoveBlockingQDisc) StateFields() []string { return nil }
func (*restoreMoveBlockingQDisc) StateSave(state.Sink)  {}
func (*restoreMoveBlockingQDisc) StateLoad(context.Context, state.Source) {
}

func init() {
	state.Register((*restoreMoveLink)(nil))
	state.Register((*restoreMoveBlockingQDisc)(nil))
}

func TestSourceOnlyRestoreReleasesCompletedMoveReservation(t *testing.T) {
	source := New(Options{})
	defer source.Destroy()
	destination := New(Options{})
	defer destination.Destroy()
	link := &restoreMoveLink{fwdTestLinkEndpoint: &fwdTestLinkEndpoint{mtu: 1500}}
	if err := source.CreateNICWithOptions(1, link, NICOptions{Name: "tun", Kind: "tun"}); err != nil {
		t.Fatalf("CreateNICWithOptions: %v", err)
	}
	if _, err := source.SetNICStack(1, destination); err != nil {
		t.Fatalf("SetNICStack: %v", err)
	}
	source.nicLifecycleMu.Lock()
	completed := source.removingNICs[1] != nil && source.removingNICs[1].moveSucceeded
	source.nicLifecycleMu.Unlock()
	if !completed {
		t.Fatal("probe setup did not complete the source move")
	}

	originalRoots := [1]any{source}
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, &originalRoots); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restoredRoots := [1]any{New(Options{})}
	if _, err := state.Load(context.Background(), &saved, &restoredRoots); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	restored := restoredRoots[0].(*Stack)
	defer restored.Destroy()
	restored.ResetConfig()
	restored.nicLifecycleMu.Lock()
	removal := restored.removingNICs[1]
	restored.nicLifecycleMu.Unlock()
	if removal == nil {
		t.Fatal("completed move reservation missing after load")
	}
	restoredLink, ok := removal.link.(LinkEndpoint)
	if !ok {
		t.Fatalf("restored link has type %T, want LinkEndpoint", removal.link)
	}
	restored.Restore()
	if err := restored.CreateNICWithOptions(1, restoredLink, NICOptions{Name: "recreated", Kind: "tun"}); err != nil {
		t.Fatalf("same-link creation after source-only restore = %T %v, want success", err, err)
	}
}

func TestRestoredInProgressMoveDoesNotBlockRecreation(t *testing.T) {
	source := New(Options{})
	destination := New(Options{})
	originalLink := &restoreMoveLink{fwdTestLinkEndpoint: &fwdTestLinkEndpoint{mtu: 1500}}
	qdisc := &restoreMoveBlockingQDisc{
		LinkWriter:   originalLink,
		closeStarted: make(chan struct{}),
		resumeClose:  make(chan struct{}),
	}
	var resumeOnce sync.Once
	resume := func() { resumeOnce.Do(func() { close(qdisc.resumeClose) }) }
	defer resume()
	if err := source.CreateNICWithOptions(1, originalLink, NICOptions{Name: "tun", Kind: "tun", QDisc: qdisc}); err != nil {
		t.Fatalf("CreateNICWithOptions: %v", err)
	}
	type moveResult struct {
		id  tcpip.NICID
		err tcpip.Error
	}
	moveDone := make(chan moveResult, 1)
	go func() {
		id, err := source.SetNICStack(1, destination)
		moveDone <- moveResult{id: id, err: err}
	}()
	select {
	case <-qdisc.closeStarted:
	case <-time.After(time.Second):
		t.Fatal("SetNICStack did not reach qdisc Close")
	}
	originalRoots := [1]any{source}
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, &originalRoots); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	resume()
	select {
	case result := <-moveDone:
		if result.err != nil {
			t.Fatalf("SetNICStack: %v", result.err)
		}
	case <-time.After(time.Second):
		t.Fatal("SetNICStack did not finish")
	}
	source.Destroy()
	destination.Destroy()

	restoredRoots := [1]any{New(Options{})}
	if _, err := state.Load(context.Background(), &saved, &restoredRoots); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	restored := restoredRoots[0].(*Stack)
	defer restored.Destroy()
	restored.ResetConfig()
	restored.nicLifecycleMu.Lock()
	removal := restored.removingNICs[1]
	restored.nicLifecycleMu.Unlock()
	if removal == nil {
		t.Fatal("restored move reservation is missing before Restore")
	}
	restoredLink, ok := removal.link.(LinkEndpoint)
	if !ok {
		t.Fatalf("restored move link has type %T, want LinkEndpoint", removal.link)
	}
	restored.Restore()
	restored.nicLifecycleMu.Lock()
	remaining := restored.removingNICs[1]
	restored.nicLifecycleMu.Unlock()
	if remaining != nil {
		t.Fatal("unfinished move reservation survived Restore")
	}
	createDone := make(chan tcpip.Error, 1)
	go func() {
		createDone <- restored.CreateNICWithOptions(1, restoredLink, NICOptions{Name: "recreated", Kind: "tun"})
	}()
	select {
	case err := <-createDone:
		if err != nil {
			t.Fatalf("same-link creation after restoring unfinished move = %T %v, want success", err, err)
		}
	case <-time.After(100 * time.Millisecond):
		restored.finishNICMove(removal, nil, nil)
		select {
		case <-createDone:
		case <-time.After(time.Second):
			t.Fatal("same-link creation did not finish after the restored move completer")
		}
		t.Fatal("same-link creation blocked with no restored move completer")
	}
}

const restoredMoveTestTimeout = 2 * time.Second

type restoredMoveResult struct {
	id  tcpip.NICID
	err tcpip.Error
}

func waitForRestoredMove(t *testing.T, done <-chan restoredMoveResult) restoredMoveResult {
	t.Helper()
	select {
	case result := <-done:
		return result
	case <-time.After(restoredMoveTestTimeout):
		t.Fatal("SetNICStack did not finish")
		return restoredMoveResult{}
	}
}

func waitForRestoredMoveSignal(t *testing.T, signal <-chan struct{}, description string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(restoredMoveTestTimeout):
		t.Fatalf("timed out waiting for %s", description)
	}
}

func TestRestoredMoveHistoryWithAbsentOwnerDoesNotPanic(t *testing.T) {
	source := New(Options{})
	defer source.Destroy()
	intermediate := New(Options{})
	defer intermediate.Destroy()
	destination := New(Options{})
	defer destination.Destroy()

	originalLink := &restoreMoveLink{fwdTestLinkEndpoint: &fwdTestLinkEndpoint{mtu: 1500}}
	if err := source.CreateNICWithOptions(1, originalLink, NICOptions{Name: "tun", Kind: "tun"}); err != nil {
		t.Fatalf("CreateNICWithOptions: %v", err)
	}
	intermediateID, err := source.SetNICStack(1, intermediate)
	if err != nil {
		t.Fatalf("first SetNICStack: %v", err)
	}

	intermediateNIC, err := intermediate.GetNICByID(intermediateID)
	if err != nil {
		t.Fatalf("GetNICByID(%d): %v", intermediateID, err)
	}
	qdisc := &restoreMoveBlockingQDisc{
		LinkWriter:   originalLink,
		closeStarted: make(chan struct{}),
		resumeClose:  make(chan struct{}),
	}
	intermediateNIC.qDisc = qdisc

	var resumeOnce sync.Once
	resume := func() { resumeOnce.Do(func() { close(qdisc.resumeClose) }) }
	moveDone := make(chan restoredMoveResult, 1)
	moveComplete := false
	defer func() {
		resume()
		if !moveComplete {
			select {
			case <-moveDone:
			case <-time.After(restoredMoveTestTimeout):
			}
		}
	}()
	go func() {
		id, err := intermediate.SetNICStack(intermediateID, destination)
		moveDone <- restoredMoveResult{id: id, err: err}
	}()
	waitForRestoredMoveSignal(t, qdisc.closeStarted, "the second move's qdisc Close")

	originalRoots := [1]any{intermediate}
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, &originalRoots); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	resume()
	result := waitForRestoredMove(t, moveDone)
	moveComplete = true
	if result.err != nil {
		t.Fatalf("second SetNICStack: %v", result.err)
	}

	restoredRoots := [1]any{New(Options{})}
	if _, err := state.Load(context.Background(), &saved, &restoredRoots); err != nil {
		restoredRoots[0].(*Stack).Destroy()
		t.Fatalf("state.Load: %v", err)
	}
	restored := restoredRoots[0].(*Stack)
	defer restored.Destroy()
	restored.ResetConfig()
	restored.nicLifecycleMu.Lock()
	removal := restored.removingNICs[intermediateID]
	restored.nicLifecycleMu.Unlock()
	if removal == nil {
		t.Fatal("restored second-move reservation is missing")
	}
	if readNICRemovalPrevious(removal) == nil {
		t.Fatal("restored second move has no first-move history")
	}

	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				t.Fatalf("Restore panicked while releasing move history with an absent previous owner: %v", recovered)
			}
		}()
		restored.Restore()
	}()

	restored.nicLifecycleMu.Lock()
	remaining := restored.removingNICs[intermediateID]
	restored.nicLifecycleMu.Unlock()
	if remaining != nil {
		t.Fatal("unfinished second-move reservation survived Restore")
	}
}

func TestImmediateReverseMove(t *testing.T) {
	source := New(Options{})
	defer source.Destroy()
	destination := New(Options{})
	defer destination.Destroy()
	originalLink := &restoreMoveLink{fwdTestLinkEndpoint: &fwdTestLinkEndpoint{mtu: 1500}}
	if err := source.CreateNICWithOptions(1, originalLink, NICOptions{Name: "tun", Kind: "tun"}); err != nil {
		t.Fatalf("CreateNICWithOptions: %v", err)
	}

	destinationCreated := make(chan struct{})
	resumeFirst := make(chan struct{})
	var resumeOnce sync.Once
	resume := func() { resumeOnce.Do(func() { close(resumeFirst) }) }
	defer resume()
	destination.nicMoveDestinationCreatedForTest = func() {
		close(destinationCreated)
		<-resumeFirst
	}
	firstDone := make(chan restoredMoveResult, 1)
	go func() {
		id, err := source.SetNICStack(1, destination)
		firstDone <- restoredMoveResult{id: id, err: err}
	}()
	waitForRestoredMoveSignal(t, destinationCreated, "first move destination creation")

	// The destination was empty, so the first move uses its first valid NIC ID.
	const movedID tcpip.NICID = 1
	if !destination.CheckNIC(movedID) {
		t.Fatal("first move has no visible destination NIC")
	}
	secondDone := make(chan restoredMoveResult, 1)
	go func() {
		id, err := destination.SetNICStack(movedID, source)
		secondDone <- restoredMoveResult{id: id, err: err}
	}()
	var second restoredMoveResult
	secondReturned := false
	select {
	case second = <-secondDone:
		secondReturned = true
	case <-time.After(restoredMoveTestTimeout):
		// A correct implementation may wait for the first move to finish.
	}
	resume()
	if !secondReturned {
		select {
		case second = <-secondDone:
		case <-time.After(restoredMoveTestTimeout):
			t.Fatal("reverse SetNICStack did not finish after the first move resumed")
		}
	}
	if second.err != nil {
		t.Errorf("immediate reverse SetNICStack = (%d, %T %v), want success", second.id, second.err, second.err)
	}
	select {
	case first := <-firstDone:
		if first.err != nil {
			t.Errorf("first SetNICStack = (%d, %v), want success", first.id, first.err)
		}
	case <-time.After(restoredMoveTestTimeout):
		t.Fatal("first SetNICStack did not finish")
	}
	if second.err == nil {
		if !source.CheckNIC(second.id) {
			t.Errorf("source does not own reverse-moved NIC %d", second.id)
		}
		if destination.CheckNIC(movedID) {
			t.Errorf("destination still owns NIC %d after reverse move", movedID)
		}
		if !originalLink.IsAttached() {
			t.Error("reverse-moved link is detached")
		}
	}
}

func TestRestoredActiveDestinationRetainsSourceReservation(t *testing.T) {
	for _, test := range []struct {
		name             string
		destinationFirst bool
	}{
		{name: "sourceFirst", destinationFirst: false},
		{name: "destinationFirst", destinationFirst: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			testRestoredActiveDestinationRetainsSourceReservation(t, test.destinationFirst)
		})
	}
}

func testRestoredActiveDestinationRetainsSourceReservation(t *testing.T, destinationFirst bool) {
	source := New(Options{})
	defer source.Destroy()
	destination := New(Options{})
	defer destination.Destroy()

	originalLink := &restoreMoveLink{fwdTestLinkEndpoint: &fwdTestLinkEndpoint{mtu: 1500}}
	if err := source.CreateNICWithOptions(1, originalLink, NICOptions{Name: "tun", Kind: "tun"}); err != nil {
		t.Fatalf("CreateNICWithOptions: %v", err)
	}

	destinationCreated := make(chan struct{})
	resumeCreation := make(chan struct{})
	var resumeOnce sync.Once
	resume := func() { resumeOnce.Do(func() { close(resumeCreation) }) }
	destination.nicMoveDestinationCreatedForTest = func() {
		close(destinationCreated)
		<-resumeCreation
	}

	moveDone := make(chan restoredMoveResult, 1)
	moveComplete := false
	defer func() {
		destination.nicMoveDestinationCreatedForTest = nil
		resume()
		if !moveComplete {
			select {
			case <-moveDone:
			case <-time.After(restoredMoveTestTimeout):
			}
		}
	}()
	go func() {
		id, err := source.SetNICStack(1, destination)
		moveDone <- restoredMoveResult{id: id, err: err}
	}()
	waitForRestoredMoveSignal(t, destinationCreated, "destination creation before finishNICMove")

	originalRoots := [2]any{source, destination}
	if destinationFirst {
		originalRoots = [2]any{destination, source}
	}
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, &originalRoots); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	resume()
	result := waitForRestoredMove(t, moveDone)
	moveComplete = true
	if result.err != nil {
		t.Fatalf("SetNICStack: %v", result.err)
	}
	movedID := result.id

	restoredRoots := [2]any{New(Options{}), New(Options{})}
	if _, err := state.Load(context.Background(), &saved, &restoredRoots); err != nil {
		for _, root := range restoredRoots {
			root.(*Stack).Destroy()
		}
		t.Fatalf("state.Load: %v", err)
	}
	restoredSource := restoredRoots[0].(*Stack)
	defer restoredSource.Destroy()
	restoredDestination := restoredRoots[1].(*Stack)
	defer restoredDestination.Destroy()
	if destinationFirst {
		restoredSource, restoredDestination = restoredDestination, restoredSource
	}
	restoredSource.ResetConfig()
	restoredDestination.ResetConfig()

	restoredSource.nicLifecycleMu.Lock()
	removal := restoredSource.removingNICs[1]
	restoredSource.nicLifecycleMu.Unlock()
	if removal == nil {
		t.Fatal("restored source move reservation is missing before Restore")
	}
	restoredSource.Restore()
	restoredDestination.Restore()

	restoredLink := restoredDestination.GetLinkEndpointByName("tun")
	if restoredLink == nil {
		t.Fatal("restored destination has no moved link")
	}
	if !restoredDestination.CheckNIC(movedID) {
		t.Fatalf("restored destination does not own NIC %d", movedID)
	}

	createDone := make(chan tcpip.Error, 1)
	go func() {
		createDone <- restoredSource.CreateNICWithOptions(1, restoredLink, NICOptions{Name: "duplicate", Kind: "tun"})
	}()
	select {
	case err := <-createDone:
		if err == nil {
			t.Fatal("same-link source creation succeeded while the restored destination owns the link")
		}
		if _, ok := err.(*tcpip.ErrDuplicateNICID); !ok {
			t.Fatalf("same-link source creation error = %T %v, want ErrDuplicateNICID", err, err)
		}
	case <-time.After(restoredMoveTestTimeout):
		restoredSource.finishNICMove(removal, nil, nil)
		select {
		case <-createDone:
		case <-time.After(restoredMoveTestTimeout):
		}
		t.Fatal("same-link source creation blocked after restoring an active destination move")
	}
}

type beforeSaveCloseBlockingLink struct {
	*fwdTestLinkEndpoint
	closeStarted chan struct{}
	resumeClose  chan struct{}
	once         sync.Once
}

func (l *beforeSaveCloseBlockingLink) Close() {
	l.once.Do(func() { close(l.closeStarted) })
	<-l.resumeClose
	l.fwdTestLinkEndpoint.Close()
}

func TestBeforeSaveRecreationWaitsForLinkClose(t *testing.T) {
	s := New(Options{})
	defer s.Destroy()
	link := &beforeSaveCloseBlockingLink{
		fwdTestLinkEndpoint: &fwdTestLinkEndpoint{mtu: 1500},
		closeStarted:        make(chan struct{}),
		resumeClose:         make(chan struct{}),
	}
	var resumeOnce sync.Once
	resume := func() { resumeOnce.Do(func() { close(link.resumeClose) }) }
	defer resume()
	if err := s.CreateNIC(1, link); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	s.SetRemoveConf(true)
	saveDone := make(chan struct{})
	go func() {
		s.beforeSave()
		close(saveDone)
	}()
	select {
	case <-link.closeStarted:
	case <-time.After(time.Second):
		t.Fatal("beforeSave did not enter link Close")
	}
	recreateDone := make(chan tcpip.Error, 1)
	go func() { recreateDone <- s.CreateNIC(1, link) }()
	var recreateErr tcpip.Error
	recreatedBeforeClose := false
	select {
	case recreateErr = <-recreateDone:
		recreatedBeforeClose = true
	case <-time.After(100 * time.Millisecond):
	}
	resume()
	select {
	case <-saveDone:
	case <-time.After(time.Second):
		t.Fatal("beforeSave did not finish after link Close resumed")
	}
	if !recreatedBeforeClose {
		select {
		case recreateErr = <-recreateDone:
		case <-time.After(time.Second):
			t.Fatal("CreateNIC did not finish after link Close")
		}
	}
	if recreatedBeforeClose {
		t.Error("CreateNIC completed before beforeSave finished the old link Close")
	}
	if recreateErr != nil {
		t.Errorf("CreateNIC: %v", recreateErr)
	}
}

func TestSaveRollbackAfterConcurrentNICRemove(t *testing.T) {
	source := New(Options{})
	defer source.Destroy()
	link := &fwdTestLinkEndpoint{mtu: 1500}
	if err := source.CreateNIC(1, link); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	source.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	source.SetRemoveConf(true)
	var removeErr tcpip.Error
	beforeSaveNICReservationHook = func() {
		removeErr = source.RemoveNIC(1)
	}
	defer func() { beforeSaveNICReservationHook = nil }()
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		source.beforeSave()
	}()
	if removeErr != nil {
		t.Fatalf("RemoveNIC: %v", removeErr)
	}
	if _, ok := recovered.(*tcpip.ErrSaveRejection); !ok {
		t.Fatalf("beforeSave panic = %T %v, want ErrSaveRejection", recovered, recovered)
	}
	if _, err := source.GetNICByID(1); err == nil {
		t.Error("rollback resurrected a NIC that was removed concurrently")
	}
	if routes := source.GetRouteTable(); len(routes) != 0 {
		t.Errorf("rollback restored routes for the concurrently removed NIC: %v", routes)
	}
}

func TestSaveRollbackAfterConcurrentNICMove(t *testing.T) {
	source := New(Options{})
	defer source.Destroy()
	destination := New(Options{})
	defer destination.Destroy()
	link := &fwdTestLinkEndpoint{mtu: 1500}
	if err := source.CreateNIC(1, link); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	source.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	source.SetRemoveConf(true)
	var (
		newID   tcpip.NICID
		moveErr tcpip.Error
	)
	beforeSaveNICReservationHook = func() {
		newID, moveErr = source.SetNICStack(1, destination)
	}
	defer func() { beforeSaveNICReservationHook = nil }()
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		source.beforeSave()
	}()
	if moveErr != nil {
		t.Fatalf("SetNICStack: %v", moveErr)
	}
	if _, ok := recovered.(*tcpip.ErrSaveRejection); !ok {
		t.Fatalf("beforeSave panic = %T %v, want ErrSaveRejection", recovered, recovered)
	}
	if _, err := source.GetNICByID(1); err == nil {
		t.Error("source retained the concurrently moved NIC")
	}
	if source.CheckNIC(1) {
		t.Error("source reports the stale detached NIC as enabled")
	}
	if !destination.CheckNIC(newID) {
		t.Error("destination does not report the moved NIC as enabled")
	}
	routes := source.GetRouteTable()
	if len(routes) != 0 {
		t.Errorf("source routes after rollback = %v, want no stale routes", routes)
	}
}

type retryDelNICCoordinator struct {
	*BridgeEndpoint
	calls int
}

func (c *retryDelNICCoordinator) DelNIC(nic *nic) tcpip.Error {
	c.calls++
	if c.calls == 1 {
		return &tcpip.ErrNotSupported{}
	}
	return c.BridgeEndpoint.DelNIC(nic)
}

func TestFailedMoveDelNICPreservesRetryAndHistory(t *testing.T) {
	source := New(Options{})
	defer source.Destroy()
	destination := New(Options{})
	defer destination.Destroy()
	originalLink := &fwdTestLinkEndpoint{mtu: 1500}
	if err := source.CreateNIC(1, originalLink); err != nil {
		t.Fatalf("CreateNIC(original): %v", err)
	}
	movedID, err := source.SetNICStack(1, destination)
	if err != nil {
		t.Fatalf("SetNICStack: %v", err)
	}
	bridge := &retryDelNICCoordinator{BridgeEndpoint: NewBridgeEndpoint(1500)}
	if err := destination.CreateNIC(2, bridge); err != nil {
		t.Fatalf("CreateNIC(coordinator): %v", err)
	}
	if err := destination.SetNICCoordinator(movedID, 2); err != nil {
		t.Fatalf("SetNICCoordinator: %v", err)
	}
	if err := destination.RemoveNIC(movedID); err == nil {
		t.Fatal("first RemoveNIC succeeded, want injected DelNIC failure")
	}
	if err := destination.RemoveNIC(movedID); err != nil {
		t.Fatalf("RemoveNIC retry after DelNIC failure: %v", err)
	}
	if err := source.CreateNIC(1, originalLink); err != nil {
		t.Fatalf("same-link creation after completed removal: %v", err)
	}
}

func TestFailedMoveEnableRemovalDoesNotReleaseSourceEarly(t *testing.T) {
	source := New(Options{})
	defer source.Destroy()
	peerProto := fwdTestNetworkProtocol{enableErr: &tcpip.ErrNotSupported{}}
	destination := New(Options{NetworkProtocols: []NetworkProtocolFactory{func(s *Stack) NetworkProtocol {
		peerProto.stack = s
		return &peerProto
	}}})
	defer destination.Destroy()
	link := &beforeSaveCloseBlockingLink{
		fwdTestLinkEndpoint: &fwdTestLinkEndpoint{mtu: 1500},
		closeStarted:        make(chan struct{}),
		resumeClose:         make(chan struct{}),
	}
	var closeOnce sync.Once
	resumeClose := func() { closeOnce.Do(func() { close(link.resumeClose) }) }
	defer resumeClose()
	if err := source.CreateNIC(1, link); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}

	hookEntered := make(chan struct{})
	resumeMove := make(chan struct{})
	destination.nicMoveDestinationCreatedForTest = func() {
		close(hookEntered)
		<-resumeMove
	}
	var moveOnce sync.Once
	releaseMove := func() { moveOnce.Do(func() { close(resumeMove) }) }
	defer releaseMove()
	moveDone := make(chan tcpip.Error, 1)
	go func() {
		_, err := source.SetNICStack(1, destination)
		moveDone <- err
	}()
	select {
	case <-hookEntered:
	case <-time.After(time.Second):
		t.Fatal("SetNICStack did not reach destination-created hook")
	}

	removeDone := make(chan tcpip.Error, 1)
	go func() { removeDone <- destination.RemoveNIC(1) }()
	select {
	case <-link.closeStarted:
	case <-time.After(time.Second):
		t.Fatal("RemoveNIC did not enter final link Close")
	}
	releaseMove()
	select {
	case err := <-moveDone:
		if err == nil {
			t.Fatal("SetNICStack succeeded, want injected enable failure")
		}
	case <-time.After(time.Second):
		t.Fatal("SetNICStack did not finish")
	}

	createDone := make(chan tcpip.Error, 1)
	go func() { createDone <- source.CreateNIC(1, link) }()
	var createErr tcpip.Error
	returnedBeforeClose := false
	select {
	case createErr = <-createDone:
		returnedBeforeClose = true
	case <-time.After(100 * time.Millisecond):
	}
	resumeClose()
	select {
	case err := <-removeDone:
		if err != nil {
			t.Fatalf("RemoveNIC: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("RemoveNIC did not finish after Close resumed")
	}
	if returnedBeforeClose && createErr == nil {
		t.Error("same-link source creation completed before destination Close")
		return
	}
	if returnedBeforeClose {
		if _, ok := createErr.(*tcpip.ErrDuplicateNICID); !ok {
			t.Fatalf("early CreateNIC error = %T %v, want ErrDuplicateNICID", createErr, createErr)
		}
		createDone = make(chan tcpip.Error, 1)
		go func() { createDone <- source.CreateNIC(1, link) }()
	}
	select {
	case err := <-createDone:
		if err != nil {
			t.Errorf("CreateNIC after destination removal: %T %v, want success", err, err)
		}
	case <-time.After(time.Second):
		t.Fatal("CreateNIC remained blocked after destination removal")
	}
}

func TestFailedMoveEnableRetainsSourceReservation(t *testing.T) {
	source := New(Options{})
	defer source.Destroy()
	peerProto := fwdTestNetworkProtocol{enableErr: &tcpip.ErrNotSupported{}}
	destination := New(Options{NetworkProtocols: []NetworkProtocolFactory{func(s *Stack) NetworkProtocol {
		peerProto.stack = s
		return &peerProto
	}}})
	defer destination.Destroy()
	originalLink := &fwdTestLinkEndpoint{mtu: 1500}
	if err := source.CreateNIC(1, originalLink); err != nil {
		t.Fatalf("CreateNIC(original): %v", err)
	}
	movedID, err := source.SetNICStack(1, destination)
	if err == nil {
		t.Fatal("SetNICStack succeeded, want injected Enable failure")
	}
	if _, err := destination.GetNICByID(movedID); err != nil {
		t.Fatalf("destination NIC missing after Enable failure: %v", err)
	}
	if err := source.CreateNIC(1, originalLink); err == nil {
		t.Fatal("same-link source creation succeeded while the failed destination NIC remains visible")
	}
	if err := destination.RemoveNIC(movedID); err != nil {
		t.Fatalf("RemoveNIC after Enable failure: %v", err)
	}
	if err := source.CreateNIC(1, originalLink); err != nil {
		t.Fatalf("same-link creation after failed destination removal: %v", err)
	}
}

func TestFailedMoveDuplicateDestinationReleasesSourceReservation(t *testing.T) {
	source := New(Options{})
	defer source.Destroy()
	destination := New(Options{})
	defer destination.Destroy()
	originalLink := &fwdTestLinkEndpoint{mtu: 1500}
	if err := source.CreateNIC(1, originalLink); err != nil {
		t.Fatalf("CreateNIC(original): %v", err)
	}
	otherLink := &fwdTestLinkEndpoint{mtu: 1500, linkAddr: "other"}
	if err := destination.CreateNIC(1, otherLink); err != nil {
		t.Fatalf("CreateNIC(unrelated destination): %v", err)
	}
	if _, err := source.SetNICStack(1, destination); err == nil {
		t.Fatal("SetNICStack succeeded, want duplicate NIC ID")
	}
	if err := destination.RemoveNIC(1); err != nil {
		t.Fatalf("RemoveNIC(unrelated destination): %v", err)
	}
	if err := source.CreateNIC(1, originalLink); err != nil {
		t.Fatalf("same-link creation after unrelated destination removal: %v", err)
	}
}
