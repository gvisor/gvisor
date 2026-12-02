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

package udp

import (
	"bytes"
	"context"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/link/pipe"
	"gvisor.dev/gvisor/pkg/tcpip/link/qdisc/fifo"
	"gvisor.dev/gvisor/pkg/tcpip/link/qdisc/tbf"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/ports"
	"gvisor.dev/gvisor/pkg/tcpip/prependable"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

func newUDPGSOReceiveMemoryPacket(payload []byte, segmentSize uint16) *stack.PacketBuffer {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: header.EthernetMinimumSize + header.IPv4MinimumSize + header.UDPMinimumSize,
		Payload:            buffer.MakeWithData(payload),
	})
	pkt.TransportProtocolNumber = header.UDPProtocolNumber
	pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
	udpHeader := header.UDP(pkt.TransportHeader().Push(header.UDPMinimumSize))
	udpHeader.Encode(&header.UDPFields{
		SrcPort: 1000,
		DstPort: 2000,
		Length:  uint16(header.UDPMinimumSize + len(payload)),
	})
	ip := header.IPv4(pkt.NetworkHeader().Push(header.IPv4MinimumSize))
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(header.IPv4MinimumSize + header.UDPMinimumSize + len(payload)),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4([4]byte{192, 0, 2, 1}),
		DstAddr:     tcpip.AddrFrom4([4]byte{192, 0, 2, 2}),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	pkt.GSOOptions = stack.GSO{Type: stack.GSOGvisor, MSS: segmentSize}
	return pkt
}

func receiveQueueState(e *endpoint) (int, int64, int) {
	e.rcvMu.Lock()
	defer e.rcvMu.Unlock()
	capacity := 0
	for packet := e.rcvList.Front(); packet != nil; packet = packet.Next() {
		views, _ := packet.pkt.AsViewList()
		for view := views.Front(); view != nil; view = view.Next() {
			capacity += view.Capacity()
		}
	}
	return e.rcvList.Len(), int64(e.rcvBufSize), capacity
}

func TestUDPGSOReceiveQueueReplacementUsesBoundedStorage(t *testing.T) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	defer s.Destroy()
	e := newEndpoint(s, header.IPv4ProtocolNumber, &waiter.Queue{})
	defer e.Close()
	e.rcvMu.Lock()
	e.rcvReady = true
	e.rcvMu.Unlock()

	probe := newUDPGSOReceiveMemoryPacket(make([]byte, 65024), 512)
	segments := stack.SegmentUDPGSO(probe)
	segmentMemSize := segments[0].MemSize()
	for _, segment := range segments {
		segment.DecRef()
	}
	probe.DecRef()
	limit := int64(2 * segmentMemSize)
	e.ops.SetReceiveBufferSize(limit, false /* notify */)
	id := stack.TransportEndpointID{
		LocalAddress:  tcpip.AddrFrom4([4]byte{192, 0, 2, 2}),
		LocalPort:     2000,
		RemoteAddress: tcpip.AddrFrom4([4]byte{192, 0, 2, 1}),
		RemotePort:    1000,
	}
	for i := 0; i < 4; i++ {
		pkt := newUDPGSOReceiveMemoryPacket(make([]byte, 65024), 512)
		e.HandlePacket(id, pkt)
		pkt.DecRef()
		queued, used, backing := receiveQueueState(e)
		if got := queued; got != 2 {
			t.Fatalf("iteration %d queued packets = %d, want 2", i, got)
		}
		if got := used; got != limit {
			t.Errorf("iteration %d ReceiveBufferUsed = %d, want %d", i, got, limit)
		}
		if got := backing; got != 2048 {
			t.Errorf("iteration %d queued backing capacity = %d, want 2048", i, got)
		}
		if i == 3 {
			break
		}
		var received bytes.Buffer
		if _, err := e.Read(&received, tcpip.ReadOptions{}); err != nil {
			t.Fatalf("iteration %d Read: %v", i, err)
		}
	}
}

func TestPipeSegmentedReceiveUsesBoundedStorage(t *testing.T) {
	testPipeSegmentedReceiveUsesBoundedStorage(t, 1500, false)
}

func TestPipeFragmentedSegmentedReceiveUsesBoundedStorage(t *testing.T) {
	testPipeSegmentedReceiveUsesBoundedStorage(t, 508, true)
}

func testPipeSegmentedReceiveUsesBoundedStorage(t *testing.T, egressMTU uint32, useDNAT bool) {
	const (
		senderNICID   = 1
		bridgeNICID   = 2
		bridgePort1ID = 3
		bridgePort2ID = 4
		receiverNICID = 1
		receiverPort  = 2000
	)
	newStack := func() *stack.Stack {
		return stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{arp.NewProtocol, ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
		})
	}
	sender := newStack()
	defer sender.Destroy()
	receiver := newStack()
	defer receiver.Destroy()
	senderAddr := tcpip.AddrFrom4([4]byte{192, 0, 2, 1})
	receiverAddr := tcpip.AddrFrom4([4]byte{192, 0, 2, 2})
	preDNATAddr := tcpip.AddrFrom4([4]byte{203, 0, 113, 10})
	senderLinkAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01")
	bridgeLinkAddr1 := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x02")
	bridgeLinkAddr2 := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x03")
	receiverLinkAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x04")
	var senderPipe, receiverPipe *pipe.Endpoint
	if useDNAT {
		senderPipe, receiverPipe = pipe.New(senderLinkAddr, receiverLinkAddr, egressMTU)
	} else {
		bridgeStack := newStack()
		defer bridgeStack.Destroy()
		var bridgePipe1, bridgePipe2 *pipe.Endpoint
		senderPipe, bridgePipe1 = pipe.New(senderLinkAddr, bridgeLinkAddr1, 1500)
		bridgePipe2, receiverPipe = pipe.New(bridgeLinkAddr2, receiverLinkAddr, egressMTU)
		bridgeEndpoint := stack.NewBridgeEndpoint(1500)
		if err := bridgeStack.CreateNIC(bridgeNICID, bridgeEndpoint); err != nil {
			t.Fatalf("bridgeStack.CreateNIC: %v", err)
		}
		for _, port := range []struct {
			id   tcpip.NICID
			link *pipe.Endpoint
		}{
			{id: bridgePort1ID, link: bridgePipe1},
			{id: bridgePort2ID, link: bridgePipe2},
		} {
			if err := bridgeStack.CreateNIC(port.id, ethernet.New(port.link)); err != nil {
				t.Fatalf("bridgeStack.CreateNIC(%d): %v", port.id, err)
			}
			if err := bridgeStack.SetNICCoordinator(port.id, bridgeNICID); err != nil {
				t.Fatalf("bridgeStack.SetNICCoordinator(%d): %v", port.id, err)
			}
		}
	}
	if err := sender.CreateNIC(senderNICID, ethernet.New(senderPipe)); err != nil {
		t.Fatalf("sender.CreateNIC: %v", err)
	}
	if err := sender.AddProtocolAddress(senderNICID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: senderAddr, PrefixLen: 24},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("sender.AddProtocolAddress: %v", err)
	}
	routes := []tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: senderNICID}}
	if useDNAT {
		routes = append(routes,
			tcpip.Route{Destination: (tcpip.AddressWithPrefix{Address: preDNATAddr, PrefixLen: 32}).Subnet(), NIC: senderNICID, MTU: 1500},
			tcpip.Route{Destination: (tcpip.AddressWithPrefix{Address: receiverAddr, PrefixLen: 32}).Subnet(), NIC: senderNICID, MTU: egressMTU})
	}
	sender.SetRouteTable(routes)
	if err := sender.AddStaticNeighbor(senderNICID, ipv4.ProtocolNumber, receiverAddr, receiverLinkAddr); err != nil {
		t.Fatalf("sender.AddStaticNeighbor: %v", err)
	}
	if err := receiver.CreateNIC(receiverNICID, ethernet.New(receiverPipe)); err != nil {
		t.Fatalf("receiver.CreateNIC: %v", err)
	}
	if err := receiver.AddProtocolAddress(receiverNICID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: receiverAddr, PrefixLen: 24},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("receiver.AddProtocolAddress: %v", err)
	}
	if err := receiver.AddStaticNeighbor(receiverNICID, ipv4.ProtocolNumber, senderAddr, senderLinkAddr); err != nil {
		t.Fatalf("receiver.AddStaticNeighbor: %v", err)
	}

	probe := newUDPGSOReceiveMemoryPacket(make([]byte, 65024), 512)
	segments := stack.SegmentUDPGSO(probe)
	segmentMemSize := segments[0].MemSize()
	for _, segment := range segments {
		segment.DecRef()
	}
	probe.DecRef()
	limit := int64(2 * segmentMemSize)
	receiverEP := newEndpoint(receiver, header.IPv4ProtocolNumber, &waiter.Queue{})
	defer receiverEP.Close()
	receiverEP.ops.SetReceiveBufferSize(limit, false /* notify */)
	if err := receiverEP.Bind(tcpip.FullAddress{Addr: receiverAddr, Port: receiverPort}); err != nil {
		t.Fatalf("receiver.Bind: %v", err)
	}
	senderEP, err := sender.NewEndpoint(ProtocolNumber, ipv4.ProtocolNumber, &waiter.Queue{})
	if err != nil {
		t.Fatalf("sender.NewEndpoint: %v", err)
	}
	defer senderEP.Close()
	destination := receiverAddr
	if useDNAT {
		ipt := sender.IPTables()
		table := ipt.GetTable(stack.NATID, false /* ipv6 */)
		outputRule := table.BuiltinChains[stack.Output]
		table.Rules[outputRule].Filter = stack.IPHeaderFilter{Protocol: ProtocolNumber, CheckProtocol: true}
		table.Rules[outputRule].Target = &stack.DNATTarget{NetworkProtocol: ipv4.ProtocolNumber, Addr: receiverAddr, Port: receiverPort, ChangeAddress: true, ChangePort: true}
		table.Rules[outputRule+1].Target = &stack.AcceptTarget{}
		ipt.ForceReplaceTable(stack.NATID, table, false /* ipv6 */)
		destination = preDNATAddr
	}
	if err := senderEP.Connect(tcpip.FullAddress{Addr: destination, Port: receiverPort}); err != nil {
		t.Fatalf("sender.Connect: %v", err)
	}
	payload := make([]byte, 65024)
	for i := range payload {
		payload[i] = byte(i)
	}
	writeAggregate := func(data []byte) {
		t.Helper()
		n, err := senderEP.Write(bytes.NewReader(data), tcpip.WriteOptions{
			ControlMessages: tcpip.SendableControlMessages{GSOSize: 512},
		})
		if n != int64(len(data)) || err != nil {
			t.Fatalf("sender.Write = (%d, %v), want (%d, nil)", n, err, len(data))
		}
	}
	readSegment := func(wantOffset int) {
		t.Helper()
		var received bytes.Buffer
		result, err := receiverEP.Read(&received, tcpip.ReadOptions{})
		if err != nil {
			t.Fatalf("receiver.Read: %v", err)
		}
		if result.Count != 512 || !bytes.Equal(received.Bytes(), payload[wantOffset:wantOffset+512]) {
			t.Errorf("receiver payload at %d has count %d or wrong data", wantOffset, result.Count)
		}
	}

	writeAggregate(payload)
	receiverEP.rcvMu.Lock()
	retainedResults := 0
	for p := receiverEP.rcvList.Front(); p != nil; p = p.Next() {
		stack.ForEachUDPWriteResult(p.pkt, func(*stack.UDPWriteResult) {
			retainedResults++
		})
	}
	receiverEP.rcvMu.Unlock()
	if retainedResults != 0 {
		t.Fatalf("receive queue retains %d UDP write results after reassembly, want 0", retainedResults)
	}
	queued, used, backing := receiveQueueState(receiverEP)
	t.Logf("after first send queued = %d, used = %d, limit = %d, backing = %d", queued, used, limit, backing)
	readSegment(0)
	queued, used, _ = receiveQueueState(receiverEP)
	t.Logf("after first read queued = %d, used = %d, limit = %d", queued, used, limit)
	writeAggregate(append([]byte(nil), payload...))
	queued, used, backing = receiveQueueState(receiverEP)
	t.Logf("PIPE MEMORY fragmented = %t, after second send queued = %d, used = %d, limit = %d, backing = %d", useDNAT, queued, used, limit, backing)
	if got := queued; got != 2 {
		t.Fatalf("queued packets = %d, want 2", got)
	}
	if got := used; got != limit {
		t.Errorf("ReceiveBufferUsed = %d, want %d", got, limit)
	}
	// Direct pipe input detaches sender metadata before reassembly. The bridged
	// path has already detached it and retains the original backing size.
	wantBacking := 2048
	if useDNAT {
		wantBacking = 2304
	}
	if got := backing; got != wantBacking {
		t.Errorf("queued backing capacity = %d, want %d", got, wantBacking)
	}
	readSegment(512)
	readSegment(0)
}

func TestForwarderRequestRetainsUDPWriteAggregate(t *testing.T) {
	released := 0
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData([]byte("udp")),
		OnRelease: func() {
			released++
		},
	})
	pkt.TransportProtocolNumber = ProtocolNumber
	pkt.GSOOptions.UDPWriteForWrite().WriteResult = stack.NewUDPWriteResult()
	s := stack.New(stack.Options{})
	defer s.Destroy()
	request := NewForwarderRequest(s, stack.TransportEndpointID{}, pkt)
	pkt.DecRef()
	if released != 0 {
		t.Fatalf("aggregate released with a forwarder request = %d, want 0", released)
	}
	request.pkt.DecRef()
	if released != 1 {
		t.Errorf("aggregate released after forwarder request release = %d, want 1", released)
	}
}

func TestMulticastForwardingRestoreSharesAggregateCharge(t *testing.T) {
	const (
		incomingNICID = 1
		outgoingNIC1  = 2
		outgoingNIC2  = 3
		payloadSize   = 300
	)
	clock := faketime.NewManualClock()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{arp.NewProtocol, ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
		Clock:              clock,
	})
	defer s.Destroy()
	groupAddr := tcpip.AddrFrom4([4]byte{224, 0, 0, 1})
	addresses := map[tcpip.NICID]tcpip.Address{
		incomingNICID: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}),
		outgoingNIC1:  tcpip.AddrFrom4([4]byte{11, 0, 0, 1}),
		outgoingNIC2:  tcpip.AddrFrom4([4]byte{12, 0, 0, 1}),
	}
	localLinkAddresses := map[tcpip.NICID]tcpip.LinkAddress{
		incomingNICID: tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01"),
		outgoingNIC1:  tcpip.LinkAddress("\x02\x00\x00\x00\x00\x02"),
		outgoingNIC2:  tcpip.LinkAddress("\x02\x00\x00\x00\x00\x03"),
	}
	remoteLinkAddresses := map[tcpip.NICID]tcpip.LinkAddress{
		outgoingNIC1: tcpip.LinkAddress("\x02\x00\x00\x00\x00\x12"),
		outgoingNIC2: tcpip.LinkAddress("\x02\x00\x00\x00\x00\x13"),
	}
	links := make(map[tcpip.NICID]*channel.Endpoint)
	for _, spec := range []struct {
		id   tcpip.NICID
		name string
	}{
		{id: incomingNICID, name: "incoming"},
		{id: outgoingNIC1, name: "outgoing1"},
		{id: outgoingNIC2, name: "outgoing2"},
	} {
		link := channel.New(16, 1500, localLinkAddresses[spec.id])
		link.LinkEPCapabilities |= stack.CapabilityResolutionRequired | stack.CapabilitySaveRestore
		if err := s.CreateNICWithOptions(spec.id, link, stack.NICOptions{Name: spec.name, Kind: "tun"}); err != nil {
			t.Fatalf("CreateNICWithOptions(%d): %v", spec.id, err)
		}
		if err := s.AddProtocolAddress(spec.id, tcpip.ProtocolAddress{
			Protocol:          ipv4.ProtocolNumber,
			AddressWithPrefix: tcpip.AddressWithPrefix{Address: addresses[spec.id], PrefixLen: 8},
		}, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress(%d): %v", spec.id, err)
		}
		links[spec.id] = link
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: incomingNICID}})
	e := newEndpoint(s, header.IPv4ProtocolNumber, &waiter.Queue{})
	defer e.Close()
	if err := e.Bind(tcpip.FullAddress{Addr: addresses[incomingNICID], Port: 1000}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	e.ops.SetMulticastLoop(false)
	aggregateCharge := int64(header.UDPMinimumSize + header.IPv4MaximumHeaderSize + payloadSize)
	e.ops.SetSendBufferSize(aggregateCharge, false /* notify */)
	writeCtx, err := e.net.AcquireContextForWrite(tcpip.WriteOptions{To: &tcpip.FullAddress{Addr: groupAddr, Port: 2000}})
	if err != nil {
		t.Fatalf("AcquireContextForWrite: %v", err)
	}
	defer writeCtx.Release()
	payload := make([]byte, payloadSize)
	pkt, err := writeCtx.TryNewPacketBufferFromPayloader(header.UDPMinimumSize+header.IPv4MaximumHeaderSize, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("TryNewPacketBufferFromPayloader: %v", err)
	}
	defer pkt.DecRef()
	pkt.NetworkProtocolNumber = ipv4.ProtocolNumber
	pkt.TransportProtocolNumber = ProtocolNumber
	header.UDP(pkt.TransportHeader().Push(header.UDPMinimumSize)).Encode(&header.UDPFields{
		SrcPort: 1000,
		DstPort: 2000,
		Length:  header.UDPMinimumSize + payloadSize,
	})
	result := stack.NewUDPWriteResultForEndpointStats(&e.stats)
	result.WriteOwner = e
	result.SendBufferCharge = aggregateCharge
	if got := int64(pkt.ReservedHeaderBytes()) + int64(pkt.Data().Size()); got != aggregateCharge {
		t.Fatalf("aggregate charge = %d, want %d", got, aggregateCharge)
	}
	pkt.GSOOptions = stack.GSO{Type: stack.GSOGvisor, MSS: 100, UDPWrite: &stack.UDPWriteGSO{WriteResult: result}}
	for _, nicID := range []tcpip.NICID{outgoingNIC1, outgoingNIC2} {
		route := s.NewRouteForMulticast(nicID, groupAddr, ipv4.ProtocolNumber)
		if route == nil {
			t.Fatalf("NewRouteForMulticast(%d) = nil", nicID)
		}
		route.ResolveWith(tcpip.LinkAddress([]byte(nil)))
		copyPkt := pkt.DeepCopyForForwarding(int(route.MaxHeaderLength()))
		err := route.WritePacket(stack.NetworkHeaderParams{Protocol: ProtocolNumber, TTL: 64}, copyPkt)
		copyPkt.DecRef()
		route.Release()
		if err != nil {
			t.Fatalf("WritePacket(%d): %v", nicID, err)
		}
	}
	beforeWritable := e.Readiness(waiter.WritableEvents)&waiter.WritableEvents != 0
	if beforeWritable {
		t.Fatal("sender is writable with one full aggregate charge")
	}
	clock.RunImmediatelyScheduledJobs()
	for _, nicID := range []tcpip.NICID{outgoingNIC1, outgoingNIC2} {
		if request := links[nicID].Read(); request == nil {
			t.Fatalf("NIC %d has no ARP request", nicID)
		} else {
			request.DecRef()
		}
	}

	stats := s.Stats()
	result.Submitted(&stats.UDP)
	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, s); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	if got := s.Stats().UDP.PacketsSent.Value(); got != 1 {
		t.Errorf("original PacketsSent = %d, want 1", got)
	}
	if got := e.stats.PacketsSent.Value(); got != 1 {
		t.Errorf("original endpoint PacketsSent = %d, want 1", got)
	}
	restored := stack.New(stack.Options{})
	defer restored.Destroy()
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	restored.Restore()
	registered := restored.RegisteredEndpoints()
	if len(registered) != 1 {
		t.Fatalf("restored endpoint count = %d, want 1", len(registered))
	}
	restoredSender, ok := registered[0].(tcpip.Endpoint)
	if !ok {
		t.Fatalf("restored endpoint type = %T, want tcpip.Endpoint", registered[0])
	}
	if got := restored.Stats().UDP.PacketsSent.Value(); got != 1 {
		t.Errorf("restored PacketsSent = %d, want saved value 1", got)
	}
	if got := restoredSender.Stats().(*tcpip.TransportEndpointStats).PacketsSent.Value(); got != 1 {
		t.Errorf("restored endpoint PacketsSent = %d, want saved value 1", got)
	}
	if got := restoredSender.Readiness(waiter.WritableEvents) & waiter.WritableEvents; got != 0 {
		t.Errorf("restored writable readiness with two pending NICs = %d, want 0", got)
	}
	restoredClock := restored.Clock().(*faketime.ManualClock)
	for _, nicID := range []tcpip.NICID{outgoingNIC1, outgoingNIC2} {
		restoredLink := restored.GetLinkEndpointByName(map[tcpip.NICID]string{outgoingNIC1: "outgoing1", outgoingNIC2: "outgoing2"}[nicID]).(*channel.Endpoint)
		reply := make([]byte, header.ARPSize)
		arpReply := header.ARP(reply)
		arpReply.SetIPv4OverEthernet()
		arpReply.SetOp(header.ARPReply)
		copy(arpReply.HardwareAddressSender(), remoteLinkAddresses[nicID])
		copy(arpReply.ProtocolAddressSender(), groupAddr.AsSlice())
		copy(arpReply.HardwareAddressTarget(), restoredLink.LinkAddress())
		localAddr := addresses[nicID]
		copy(arpReply.ProtocolAddressTarget(), localAddr.AsSlice())
		arpPkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(reply)})
		restoredLink.InjectInbound(arp.ProtocolNumber, arpPkt)
		arpPkt.DecRef()
		restoredClock.RunImmediatelyScheduledJobs()
		for i := 0; i < 3; i++ {
			segment := restoredLink.Read()
			if segment == nil {
				t.Fatalf("NIC %d segment %d missing", nicID, i)
			}
			segment.DecRef()
		}
		if nicID == outgoingNIC1 {
			if got := restoredSender.Readiness(waiter.WritableEvents) & waiter.WritableEvents; got != 0 {
				t.Errorf("restored writable readiness after resolving one NIC = %d, want 0", got)
			}
		} else if got := restoredSender.Readiness(waiter.WritableEvents) & waiter.WritableEvents; got == 0 {
			t.Error("restored sender is not writable after resolving both NICs")
		}
	}
	if got := restored.Stats().UDP.PacketsSent.Value(); got != 1 {
		t.Errorf("restored PacketsSent after both resolutions = %d, want 1", got)
	}
	if got := restoredSender.Stats().(*tcpip.TransportEndpointStats).PacketsSent.Value(); got != 1 {
		t.Errorf("restored endpoint PacketsSent after both resolutions = %d, want 1", got)
	}
	t.Logf("RESTORE MULTICAST CHARGE charge = %d, send buffer = %d, writable before = %t, writable after = %t", aggregateCharge, aggregateCharge, beforeWritable, restoredSender.Readiness(waiter.WritableEvents)&waiter.WritableEvents != 0)
	t.Logf("RESTORE MULTICAST COMPLETION original accounting = %d, restored accounting = %d after both resolutions", s.Stats().UDP.PacketsSent.Value(), restored.Stats().UDP.PacketsSent.Value())
}

type pendingMulticastEventDispatcher struct{}

func (*pendingMulticastEventDispatcher) OnMissingRoute(stack.MulticastPacketContext) {}
func (*pendingMulticastEventDispatcher) OnUnexpectedInputInterface(stack.MulticastPacketContext, tcpip.NICID) {
}

func TestMulticastPendingRouteRestoreRetainsCharge(t *testing.T) {
	const (
		inputNICID  = 1
		payloadSize = 100
		charge      = int64(header.IPv4MinimumSize + header.UDPMinimumSize + payloadSize)
	)
	clock := faketime.NewManualClock()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
		Clock:              clock,
	})
	defer s.Destroy()
	localAddr := tcpip.AddrFrom4([4]byte{10, 0, 0, 1})
	inputLink := channel.New(4, 1500, tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01"))
	inputLink.LinkEPCapabilities |= stack.CapabilitySaveRestore
	if err := s.CreateNICWithOptions(inputNICID, inputLink, stack.NICOptions{Name: "input", Kind: "tun"}); err != nil {
		t.Fatalf("CreateNICWithOptions: %v", err)
	}
	if err := s.AddProtocolAddress(inputNICID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: localAddr, PrefixLen: 8},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: inputNICID}})
	if _, err := s.EnableMulticastForwardingForProtocol(ipv4.ProtocolNumber, &pendingMulticastEventDispatcher{}); err != nil {
		t.Fatalf("EnableMulticastForwardingForProtocol: %v", err)
	}
	if _, err := s.SetNICMulticastForwarding(inputNICID, ipv4.ProtocolNumber, true); err != nil {
		t.Fatalf("SetNICMulticastForwarding: %v", err)
	}
	e := newEndpoint(s, header.IPv4ProtocolNumber, &waiter.Queue{})
	defer e.Close()
	if err := e.Bind(tcpip.FullAddress{Addr: localAddr, Port: 1000}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	e.ops.SetSendBufferSize(charge, false /* notify */)
	releaseOriginalCharge := e.net.RestoreSendBufferCharge(charge)
	defer releaseOriginalCharge()
	if got := e.Readiness(waiter.WritableEvents); got != 0 {
		t.Fatalf("original writable readiness = %d, want 0", got)
	}

	sourceAddr := tcpip.AddrFrom4([4]byte{192, 0, 2, 1})
	groupAddr := tcpip.AddrFrom4([4]byte{224, 0, 0, 1})
	wire := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+payloadSize)
	header.UDP(wire[header.IPv4MinimumSize:]).Encode(&header.UDPFields{
		SrcPort: 1000,
		DstPort: 2000,
		Length:  header.UDPMinimumSize + payloadSize,
	})
	ip := header.IPv4(wire)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(wire)),
		TTL:         64,
		Protocol:    uint8(ProtocolNumber),
		SrcAddr:     sourceAddr,
		DstAddr:     groupAddr,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	result := stack.NewUDPWriteResultForEndpointStats(&e.stats)
	result.WriteOwner = e
	result.SendBufferCharge = charge
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(wire)})
	pkt.TransportProtocolNumber = ProtocolNumber
	pkt.GSOOptions.UDPWriteForWrite().WriteResult = result
	inputLink.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
	s.DisableMulticastForwardingForProtocol(ipv4.ProtocolNumber)

	var saved bytes.Buffer
	if _, err := state.Save(context.Background(), &saved, s); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	restored := stack.New(stack.Options{})
	defer restored.Destroy()
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	restored.Restore()
	registered := restored.RegisteredEndpoints()
	if len(registered) != 1 {
		t.Fatalf("restored endpoint count = %d, want 1", len(registered))
	}
	restoredSender, ok := registered[0].(tcpip.Endpoint)
	if !ok {
		t.Fatalf("restored endpoint type = %T, want tcpip.Endpoint", registered[0])
	}
	if got := restoredSender.Readiness(waiter.WritableEvents); got != 0 {
		t.Fatalf("restored writable readiness with multicast pending packet = %d, want 0", got)
	}
	restored.Clock().(*faketime.ManualClock).Advance(11 * time.Second)
	if got := restoredSender.Readiness(waiter.WritableEvents); got != waiter.WritableEvents {
		t.Errorf("restored writable readiness after pending multicast expiration = %d, want %d", got, waiter.WritableEvents)
	}
	restored.Close()
	if got := restoredSender.Readiness(waiter.WritableEvents); got != waiter.WritableEvents {
		t.Errorf("restored writable readiness after multicast packet release = %d, want %d", got, waiter.WritableEvents)
	}
}

func TestFragmentReassemblyRestoreRetainsCharge(t *testing.T) {
	for _, test := range []struct {
		name              string
		netProto          tcpip.NetworkProtocolNumber
		protoFactory      stack.NetworkProtocolFactory
		localAddr         tcpip.Address
		sourceAddr        tcpip.Address
		emptySubnet       tcpip.Subnet
		reassembleTimeout time.Duration
	}{
		{
			name:              "IPv4",
			netProto:          ipv4.ProtocolNumber,
			protoFactory:      ipv4.NewProtocol,
			localAddr:         tcpip.AddrFrom4([4]byte{10, 0, 0, 1}),
			sourceAddr:        tcpip.AddrFrom4([4]byte{192, 0, 2, 1}),
			emptySubnet:       header.IPv4EmptySubnet,
			reassembleTimeout: ipv4.ReassembleTimeout,
		},
		{
			name:              "IPv6",
			netProto:          ipv6.ProtocolNumber,
			protoFactory:      ipv6.NewProtocol,
			localAddr:         tcpip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}),
			sourceAddr:        tcpip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}),
			emptySubnet:       header.IPv6EmptySubnet,
			reassembleTimeout: ipv6.ReassembleTimeout,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			const (
				inputNICID          = 1
				payloadSize         = 100
				fragmentPayloadSize = 96
			)
			clock := faketime.NewManualClock()
			s := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{test.protoFactory},
				TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
				Clock:              clock,
			})
			defer s.Destroy()
			inputLink := channel.New(4, 1500, tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01"))
			inputLink.LinkEPCapabilities |= stack.CapabilitySaveRestore
			if err := s.CreateNICWithOptions(inputNICID, inputLink, stack.NICOptions{Name: "input", Kind: "tun"}); err != nil {
				t.Fatalf("CreateNICWithOptions: %v", err)
			}
			if err := s.AddProtocolAddress(inputNICID, tcpip.ProtocolAddress{
				Protocol:          test.netProto,
				AddressWithPrefix: tcpip.AddressWithPrefix{Address: test.localAddr, PrefixLen: 8},
			}, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress: %v", err)
			}
			s.SetRouteTable([]tcpip.Route{{Destination: test.emptySubnet, NIC: inputNICID}})
			e := newEndpoint(s, test.netProto, &waiter.Queue{})
			defer e.Close()
			if err := e.Bind(tcpip.FullAddress{Addr: test.localAddr, Port: 1000}); err != nil {
				t.Fatalf("Bind: %v", err)
			}
			headerSize := header.IPv4MinimumSize
			if test.netProto == ipv6.ProtocolNumber {
				headerSize = header.IPv6MinimumSize + header.IPv6FragmentHeaderSize
			}
			charge := int64(headerSize + header.UDPMinimumSize + payloadSize)
			e.ops.SetSendBufferSize(charge, false /* notify */)
			releaseOriginalCharge := e.net.RestoreSendBufferCharge(charge)
			defer releaseOriginalCharge()
			if got := e.Readiness(waiter.WritableEvents); got != 0 {
				t.Fatalf("original writable readiness = %d, want 0", got)
			}

			var wire []byte
			if test.netProto == ipv4.ProtocolNumber {
				wire = make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+fragmentPayloadSize)
				ip := header.IPv4(wire)
				ip.Encode(&header.IPv4Fields{
					TotalLength: uint16(len(wire)),
					ID:          41,
					Flags:       header.IPv4FlagMoreFragments,
					TTL:         64,
					Protocol:    uint8(ProtocolNumber),
					SrcAddr:     test.sourceAddr,
					DstAddr:     test.localAddr,
				})
				ip.SetChecksum(^ip.CalculateChecksum())
			} else {
				hdr := prependable.New(header.IPv6MinimumSize + header.IPv6FragmentHeaderSize)
				ip := header.IPv6(hdr.Prepend(header.IPv6MinimumSize + header.IPv6FragmentHeaderSize))
				fragmentFields := header.IPv6SerializableFragmentExtHdr{M: true, Identification: 41}
				fields := header.IPv6Fields{
					PayloadLength:     header.IPv6FragmentHeaderSize + header.UDPMinimumSize + fragmentPayloadSize,
					TransportProtocol: header.UDPProtocolNumber,
					HopLimit:          64,
					SrcAddr:           test.sourceAddr,
					DstAddr:           test.localAddr,
				}
				fields.ExtensionHeaders = append(fields.ExtensionHeaders, &fragmentFields)
				ip.Encode(&fields)
				wire = append(hdr.View(), make([]byte, header.UDPMinimumSize+fragmentPayloadSize)...)
			}
			header.UDP(wire[headerSize:]).Encode(&header.UDPFields{
				SrcPort: 1000,
				DstPort: 2000,
				Length:  header.UDPMinimumSize + payloadSize,
			})
			result := stack.NewUDPWriteResultForEndpointStats(&e.stats)
			result.WriteOwner = e
			result.SendBufferCharge = charge
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(wire)})
			pkt.TransportProtocolNumber = ProtocolNumber
			pkt.GSOOptions.UDPWriteForWrite().WriteResult = result
			inputLink.InjectInbound(test.netProto, pkt)
			pkt.DecRef()

			var saved bytes.Buffer
			if _, err := state.Save(context.Background(), &saved, s); err != nil {
				t.Fatalf("state.Save: %v", err)
			}
			restored := stack.New(stack.Options{})
			defer restored.Destroy()
			if _, err := state.Load(context.Background(), &saved, restored); err != nil {
				t.Fatalf("state.Load: %v", err)
			}
			restored.Restore()
			registered := restored.RegisteredEndpoints()
			if len(registered) != 1 {
				t.Fatalf("restored endpoint count = %d, want 1", len(registered))
			}
			restoredSender, ok := registered[0].(tcpip.Endpoint)
			if !ok {
				t.Fatalf("restored endpoint type = %T, want tcpip.Endpoint", registered[0])
			}
			if got := restoredSender.Readiness(waiter.WritableEvents); got != 0 {
				t.Errorf("restored writable readiness with a pending fragment = %d, want 0", got)
			}
			restored.Clock().(*faketime.ManualClock).Advance(test.reassembleTimeout + time.Second)
			if got := restoredSender.Readiness(waiter.WritableEvents); got != waiter.WritableEvents {
				t.Errorf("restored writable readiness after fragment timeout = %d, want %d", got, waiter.WritableEvents)
			}
			restored.Close()
			if got := restoredSender.Readiness(waiter.WritableEvents); got != waiter.WritableEvents {
				t.Errorf("restored writable readiness after fragment release = %d, want %d", got, waiter.WritableEvents)
			}
		})
	}
}

func TestLocalGSOReceiveDropsAdditionalUDPWriteResults(t *testing.T) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	defer s.Destroy()
	e := newEndpoint(s, header.IPv4ProtocolNumber, &waiter.Queue{})
	defer e.Close()
	e.rcvMu.Lock()
	e.rcvReady = true
	e.rcvMu.Unlock()
	pkt := newUDPGSOReceiveMemoryPacket([]byte("x"), 1)
	pkt.GSOOptions.UDPWriteForWrite().WriteResult = stack.NewUDPWriteResult()
	pkt.GSOOptions.UDPWriteForWrite().AdditionalWriteResults = []*stack.UDPWriteResult{stack.NewUDPWriteResult()}
	id := stack.TransportEndpointID{
		LocalAddress:  tcpip.AddrFrom4([4]byte{192, 0, 2, 2}),
		LocalPort:     2000,
		RemoteAddress: tcpip.AddrFrom4([4]byte{192, 0, 2, 1}),
		RemotePort:    1000,
	}
	e.HandlePacket(id, pkt)
	pkt.DecRef()
	e.rcvMu.Lock()
	queued := e.rcvList.Len()
	retainedResults := 0
	for p := e.rcvList.Front(); p != nil; p = p.Next() {
		stack.ForEachUDPWriteResult(p.pkt, func(*stack.UDPWriteResult) {
			retainedResults++
		})
	}
	e.rcvMu.Unlock()
	if queued != 1 {
		t.Fatalf("queued datagrams = %d, want 1", queued)
	}
	if retainedResults != 0 {
		t.Errorf("receive queue retains %d UDP write results, want 0", retainedResults)
	}
}

// TestLocalGSOReceiveDropsSenderWriteResult checks that queued receive-owned
// packets do not retain a closed sender through transmit completion state.
func TestLocalGSOReceiveDropsSenderWriteResult(t *testing.T) {
	const (
		nicID        = 1
		receiverPort = 2000
	)
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	defer s.Destroy()
	if err := s.CreateNIC(nicID, loopback.New()); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: header.IPv4Loopback, PrefixLen: 8},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})
	receiverEP := newEndpoint(s, header.IPv4ProtocolNumber, &waiter.Queue{})
	defer receiverEP.Close()
	if err := receiverEP.Bind(tcpip.FullAddress{Addr: header.IPv4Loopback, Port: receiverPort}); err != nil {
		t.Fatalf("receiver.Bind: %v", err)
	}
	senderEP := newEndpoint(s, header.IPv4ProtocolNumber, &waiter.Queue{})
	if err := senderEP.Connect(tcpip.FullAddress{Addr: header.IPv4Loopback, Port: receiverPort}); err != nil {
		t.Fatalf("sender.Connect: %v", err)
	}
	senderBefore := senderEP.stats.PacketsSent.Value()
	stackBefore := s.Stats().UDP.PacketsSent.Value()
	n, err := senderEP.Write(bytes.NewReader([]byte("AB")), tcpip.WriteOptions{
		ControlMessages: tcpip.SendableControlMessages{GSOSize: 1},
	})
	if n != 2 || err != nil {
		t.Fatalf("sender.Write = (%d, %v), want (2, nil)", n, err)
	}
	senderStats := &senderEP.stats
	if got := senderStats.PacketsSent.Value() - senderBefore; got != 1 {
		t.Errorf("sender PacketsSent grew by %d after Write, want 1", got)
	}
	if got := s.Stats().UDP.PacketsSent.Value() - stackBefore; got != 1 {
		t.Errorf("stack PacketsSent grew by %d after Write, want 1", got)
	}
	senderEP.Close()

	receiverEP.rcvMu.Lock()
	queued := receiverEP.rcvList.Len()
	var writeResults []*stack.UDPWriteResult
	for packet := receiverEP.rcvList.Front(); packet != nil; packet = packet.Next() {
		writeResults = append(writeResults, packet.pkt.GSOOptions.UDPWriteForRead().WriteResult)
	}
	receiverEP.rcvMu.Unlock()
	if got := queued; got != 2 {
		t.Fatalf("queued packets = %d, want 2", got)
	}
	for i, result := range writeResults {
		if result != nil {
			t.Errorf("queued packet %d retains WriteResult, sender EndpointStats = %t", i, result.EndpointStats == senderStats)
		}
	}
	for _, want := range []byte("AB") {
		var received bytes.Buffer
		result, err := receiverEP.Read(&received, tcpip.ReadOptions{})
		if err != nil {
			t.Fatalf("receiver.Read: %v", err)
		}
		if result.Count != 1 || !bytes.Equal(received.Bytes(), []byte{want}) {
			t.Errorf("receiver got %q, want %q", received.Bytes(), []byte{want})
		}
	}
	if got := senderStats.PacketsSent.Value() - senderBefore; got != 1 {
		t.Errorf("sender PacketsSent grew by %d after close and receive, want 1", got)
	}
	if got := s.Stats().UDP.PacketsSent.Value() - stackBefore; got != 1 {
		t.Errorf("stack PacketsSent grew by %d after close and receive, want 1", got)
	}
}

func TestConnectedRouteRegistrationConflictPreservesOldReservation(t *testing.T) {
	const (
		firstNIC  = 1
		secondNIC = 2
	)
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	defer s.Destroy()
	firstLocal := tcpip.AddrFrom4([4]byte{192, 0, 2, 1})
	secondLocal := tcpip.AddrFrom4([4]byte{198, 51, 100, 1})
	for _, nic := range []struct {
		id      tcpip.NICID
		address tcpip.Address
	}{
		{id: firstNIC, address: firstLocal},
		{id: secondNIC, address: secondLocal},
	} {
		if err := s.CreateNIC(nic.id, channel.New(1, 1500, "")); err != nil {
			t.Fatalf("CreateNIC(%d): %v", nic.id, err)
		}
		if err := s.AddProtocolAddress(nic.id, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: nic.address.WithPrefix()}, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress(%d): %v", nic.id, err)
		}
	}
	remote := tcpip.FullAddress{Addr: tcpip.AddrFrom4([4]byte{203, 0, 113, 2}), Port: 4242}
	s.SetRouteTable([]tcpip.Route{{Destination: remote.Addr.WithPrefix().Subnet(), NIC: firstNIC, MTU: 1500}})
	var localPort, remotePort uint16
	var effectiveNetProtos []tcpip.NetworkProtocolNumber
	var boundPortFlags ports.Flags
	var previousID, nextID stack.TransportEndpointID
	var conflict *endpoint
	var conflictPortFlags ports.Flags
	for _, test := range []struct {
		name                 string
		rollbackRace         bool
		installConflict      func()
		unregisterConflict   func()
		checkNextReservation func()
	}{
		{
			name:         "port_conflict",
			rollbackRace: true,
			installConflict: func() {
				if err := conflict.Bind(tcpip.FullAddress{Addr: secondLocal, Port: localPort}); err != nil {
					t.Fatalf("conflict Bind: %v", err)
				}
			},
		},
		{
			name: "demux_conflict",
			installConflict: func() {
				if err := s.RegisterTransportEndpoint(effectiveNetProtos, ProtocolNumber, nextID, conflict, conflictPortFlags, 0); err != nil {
					t.Fatalf("RegisterTransportEndpoint conflict: %v", err)
				}
				previousReservation := ports.Reservation{
					Networks:  effectiveNetProtos,
					Transport: ProtocolNumber,
					Addr:      previousID.LocalAddress,
					Port:      localPort,
					Flags:     boundPortFlags,
					Dest:      tcpip.FullAddress{},
				}
				nextReservation := previousReservation
				nextReservation.Addr = secondLocal
				if !s.ReplacePortReservation(previousReservation, nextReservation) {
					t.Fatal("next-source port reservation is unavailable before the route update")
				}
				if !s.ReplacePortReservation(nextReservation, previousReservation) {
					t.Fatal("old-source port reservation cannot be restored before the route update")
				}
			},
			unregisterConflict: func() {
				s.UnregisterTransportEndpoint(effectiveNetProtos, ProtocolNumber, nextID, conflict, conflictPortFlags, 0)
			},
			checkNextReservation: func() {
				nextConflict := newEndpoint(s, ipv4.ProtocolNumber, &waiter.Queue{})
				defer nextConflict.Close()
				if err := nextConflict.Bind(tcpip.FullAddress{Addr: secondLocal, Port: localPort}); err != nil {
					t.Errorf("next-source port reservation leaked after a failed route registration update: %v", err)
				}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			e := newEndpoint(s, ipv4.ProtocolNumber, &waiter.Queue{})
			defer e.Close()
			if err := e.Connect(remote); err != nil {
				t.Fatalf("Connect: %v", err)
			}
			e.mu.RLock()
			localPort = e.localPort
			remotePort = e.remotePort
			effectiveNetProtos = e.effectiveNetProtos
			boundPortFlags = e.boundPortFlags
			e.mu.RUnlock()
			previousID = e.net.Info().ID
			previousID.LocalPort = localPort
			previousID.RemotePort = remotePort
			nextID = previousID
			nextID.LocalAddress = secondLocal
			conflict = newEndpoint(s, ipv4.ProtocolNumber, &waiter.Queue{})
			defer conflict.Close()
			conflict.mu.RLock()
			conflictPortFlags = conflict.boundPortFlags
			conflict.mu.RUnlock()
			test.installConflict()
			if test.unregisterConflict != nil {
				defer test.unregisterConflict()
			}
			var err tcpip.Error
			var raceErr tcpip.Error
			if test.rollbackRace {
				afterReplace := make(chan struct{})
				resume := make(chan struct{})
				resumed := false
				defer func() {
					updateConnectedRouteRegistrationAfterReplaceForTest = nil
					if !resumed {
						close(resume)
					}
				}()
				updateConnectedRouteRegistrationAfterReplaceForTest = func() {
					close(afterReplace)
					<-resume
				}
				updateDone := make(chan tcpip.Error, 1)
				go func() {
					e.mu.Lock()
					updateDone <- e.updateConnectedRouteRegistration(previousID, nextID)
					e.mu.Unlock()
				}()
				select {
				case <-afterReplace:
				case <-time.After(time.Second):
					t.Fatal("route update did not reach the reservation rollback barrier")
				}
				raceConflict := newEndpoint(s, ipv4.ProtocolNumber, &waiter.Queue{})
				defer raceConflict.Close()
				raceErr = raceConflict.Bind(tcpip.FullAddress{Addr: firstLocal, Port: localPort})
				if _, ok := raceErr.(*tcpip.ErrPortInUse); raceErr != nil && !ok {
					t.Fatalf("competitor could not take the old reservation during rollback: %v", raceErr)
				}
				close(resume)
				resumed = true
				select {
				case err = <-updateDone:
				case <-time.After(time.Second):
					t.Fatal("route update did not complete after the reservation rollback barrier")
				}
			} else {
				e.mu.Lock()
				err = e.updateConnectedRouteRegistration(previousID, nextID)
				e.mu.Unlock()
			}
			if _, ok := err.(*tcpip.ErrPortInUse); !ok {
				t.Fatalf("updateConnectedRouteRegistration error = %T %v, want ErrPortInUse", err, err)
			}
			if got := s.FindTransportEndpoint(ipv4.ProtocolNumber, ProtocolNumber, previousID, firstNIC); got != e {
				t.Errorf("old-source registration = %v, want original endpoint", got)
			}
			if got := s.FindTransportEndpoint(ipv4.ProtocolNumber, ProtocolNumber, nextID, secondNIC); got == e {
				t.Errorf("next-source registration leaked after a failed route registration update: %v", got)
			}
			oldConflict := newEndpoint(s, ipv4.ProtocolNumber, &waiter.Queue{})
			defer oldConflict.Close()
			if err := oldConflict.Bind(tcpip.FullAddress{Addr: firstLocal, Port: localPort}); err == nil {
				t.Error("old-source port reservation was released after a failed route registration update")
			}
			if test.checkNextReservation != nil {
				test.checkNextReservation()
			}
			if test.rollbackRace {
				e.Close()
				reservation := ports.Reservation{Networks: effectiveNetProtos, Transport: ProtocolNumber, Addr: firstLocal, Port: localPort, Flags: boundPortFlags}
				if raceErr == nil {
					if _, err := s.ReservePort(s.SecureRNG(), reservation, nil); err == nil {
						s.ReleasePort(reservation)
						t.Error("original endpoint released the still-open competitor's old-source reservation")
					}
				} else if _, err := s.ReservePort(s.SecureRNG(), reservation, nil); err != nil {
					t.Errorf("old-source reservation was not released after endpoint close: %v", err)
				} else {
					s.ReleasePort(reservation)
				}
			}
		})
	}
}

type retainingOnlyQDisc struct {
	packets []*stack.PacketBuffer
}

func (*retainingOnlyQDisc) StateTypeName() string {
	return "gvisor.dev/gvisor/pkg/tcpip/transport/udp.retainingOnlyQDisc"
}
func (*retainingOnlyQDisc) StateFields() []string { return []string{"packets"} }
func (q *retainingOnlyQDisc) StateSave(s state.Sink) {
	s.Save(0, &q.packets)
}
func (q *retainingOnlyQDisc) StateLoad(_ context.Context, s state.Source) {
	s.LoadWait(0, &q.packets)
	s.AfterLoad(func() {})
}
func init() {
	state.Register((*retainingOnlyQDisc)(nil))
}

func (q *retainingOnlyQDisc) WritePacket(pkt *stack.PacketBuffer) tcpip.Error {
	q.packets = append(q.packets, pkt.IncRef())
	return nil
}

func (q *retainingOnlyQDisc) Close() {
	for _, pkt := range q.packets {
		pkt.DecRef()
	}
	q.packets = nil
}

func TestCustomQdiscSaveRejectsUnrestorableUDPWrite(t *testing.T) {
	const (
		nicID       = 1
		payloadSize = 128 * 100
	)
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{arp.NewProtocol, ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	defer s.Destroy()
	localAddr := tcpip.AddrFrom4([4]byte{10, 0, 0, 1})
	remoteAddr := tcpip.AddrFrom4([4]byte{10, 0, 0, 2})
	localLinkAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01")
	remoteLinkAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x02")
	link := channel.New(128, 1500, localLinkAddr)
	link.LinkEPCapabilities |= stack.CapabilitySaveRestore
	qdisc := &retainingOnlyQDisc{}
	if err := s.CreateNICWithOptions(nicID, link, stack.NICOptions{Name: "tun", Kind: "tun", QDisc: qdisc}); err != nil {
		t.Fatalf("CreateNICWithOptions: %v", err)
	}
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: localAddr, PrefixLen: 8},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})
	e := newEndpoint(s, header.IPv4ProtocolNumber, &waiter.Queue{})
	defer e.Close()
	if err := e.Bind(tcpip.FullAddress{Addr: localAddr, Port: 1000}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	charge := int64(header.UDPMinimumSize + header.IPv4MaximumHeaderSize + payloadSize)
	e.ops.SetSendBufferSize(charge, false)
	writeCtx, err := e.net.AcquireContextForWrite(tcpip.WriteOptions{To: &tcpip.FullAddress{Addr: remoteAddr, Port: 2000}})
	if err != nil {
		t.Fatalf("AcquireContextForWrite: %v", err)
	}
	defer writeCtx.Release()
	pkt, err := writeCtx.TryNewPacketBufferFromPayloader(header.UDPMinimumSize+header.IPv4MaximumHeaderSize, bytes.NewReader(make([]byte, payloadSize)))
	if err != nil {
		t.Fatalf("TryNewPacketBufferFromPayloader: %v", err)
	}
	defer pkt.DecRef()
	pkt.NetworkProtocolNumber = ipv4.ProtocolNumber
	pkt.TransportProtocolNumber = ProtocolNumber
	header.UDP(pkt.TransportHeader().Push(header.UDPMinimumSize)).Encode(&header.UDPFields{
		SrcPort: 1000,
		DstPort: 2000,
		Length:  header.UDPMinimumSize + payloadSize,
	})
	result := stack.NewUDPWriteResultForEndpointStats(&e.stats)
	result.WriteOwner = e
	result.SendBufferCharge = charge
	pkt.GSOOptions = stack.GSO{Type: stack.GSOGvisor, MSS: 100, UDPWrite: &stack.UDPWriteGSO{WriteResult: result, WriteResultPayloadShared: true}}
	route, err := s.FindRoute(0, localAddr, remoteAddr, ipv4.ProtocolNumber, false)
	if err != nil {
		t.Fatalf("FindRoute: %v", err)
	}
	defer route.Release()
	route.ResolveWith(remoteLinkAddr)
	if err := route.WritePacket(stack.NetworkHeaderParams{Protocol: ProtocolNumber, TTL: 64}, pkt); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}
	if got := e.Readiness(waiter.WritableEvents) & waiter.WritableEvents; got != 0 {
		t.Fatalf("original writable readiness with retained aggregate = %d, want 0", got)
	}
	var saved bytes.Buffer
	s.Pause()
	_, saveErr := state.Save(context.Background(), &saved, s)
	s.Resume()
	if saveErr == nil {
		t.Fatal("state.Save succeeded with UDP write ownership that the custom qdisc cannot restore")
	}
}

func TestQdiscRestoreRetainsAndReleasesSenderCharge(t *testing.T) {
	for _, test := range []struct {
		name     string
		useFIFO  bool
		dispatch bool
	}{
		{name: "tbf"},
		{name: "fifo", useFIFO: true},
		{name: "tbf_dispatch", dispatch: true},
		{name: "fifo_dispatch", useFIFO: true, dispatch: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			testQdiscRestoreRetainsAndReleasesSenderCharge(t, test.useFIFO, test.dispatch)
		})
	}
}

func testQdiscRestoreRetainsAndReleasesSenderCharge(t *testing.T, useFIFO, dispatch bool) {
	const (
		nicID       = 1
		payloadSize = 128 * 100
	)
	clock := faketime.NewManualClock()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{arp.NewProtocol, ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
		Clock:              clock,
	})
	defer s.Destroy()
	localAddr := tcpip.AddrFrom4([4]byte{10, 0, 0, 1})
	remoteAddr := tcpip.AddrFrom4([4]byte{10, 0, 0, 2})
	localLinkAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01")
	remoteLinkAddr := tcpip.LinkAddress("\x02\x00\x00\x00\x00\x02")
	link := channel.New(128, 1500, localLinkAddr)
	link.LinkEPCapabilities |= stack.CapabilitySaveRestore
	var qdisc stack.QueueingDiscipline
	if useFIFO {
		qdisc = fifo.New(link, 1, 128)
	} else {
		var qdiscErr error
		qdisc, qdiscErr = tbf.New(link, clock, 1, 1500, 128)
		if qdiscErr != nil {
			t.Fatalf("tbf.New: %v", qdiscErr)
		}
	}
	if err := s.CreateNICWithOptions(nicID, link, stack.NICOptions{Name: "tun", Kind: "tun", QDisc: qdisc}); err != nil {
		t.Fatalf("CreateNICWithOptions: %v", err)
	}
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: localAddr, PrefixLen: 8},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})
	e := newEndpoint(s, header.IPv4ProtocolNumber, &waiter.Queue{})
	defer e.Close()
	if err := e.Bind(tcpip.FullAddress{Addr: localAddr, Port: 1000}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	charge := int64(header.UDPMinimumSize + header.IPv4MaximumHeaderSize + payloadSize)
	e.ops.SetSendBufferSize(charge, false /* notify */)
	writeCtx, err := e.net.AcquireContextForWrite(tcpip.WriteOptions{To: &tcpip.FullAddress{Addr: remoteAddr, Port: 2000}})
	if err != nil {
		t.Fatalf("AcquireContextForWrite: %v", err)
	}
	defer writeCtx.Release()
	pkt, err := writeCtx.TryNewPacketBufferFromPayloader(header.UDPMinimumSize+header.IPv4MaximumHeaderSize, bytes.NewReader(make([]byte, payloadSize)))
	if err != nil {
		t.Fatalf("TryNewPacketBufferFromPayloader: %v", err)
	}
	defer pkt.DecRef()
	pkt.NetworkProtocolNumber = ipv4.ProtocolNumber
	pkt.TransportProtocolNumber = ProtocolNumber
	header.UDP(pkt.TransportHeader().Push(header.UDPMinimumSize)).Encode(&header.UDPFields{
		SrcPort: 1000,
		DstPort: 2000,
		Length:  header.UDPMinimumSize + payloadSize,
	})
	result := stack.NewUDPWriteResultForEndpointStats(&e.stats)
	result.WriteOwner = e
	result.SendBufferCharge = charge
	pkt.GSOOptions = stack.GSO{Type: stack.GSOGvisor, MSS: 100, UDPWrite: &stack.UDPWriteGSO{WriteResult: result, WriteResultPayloadShared: true}}
	route, err := s.FindRoute(0, localAddr, remoteAddr, ipv4.ProtocolNumber, false /* multicastLoop */)
	if err != nil {
		t.Fatalf("FindRoute: %v", err)
	}
	defer route.Release()
	route.ResolveWith(remoteLinkAddr)
	if err := route.WritePacket(stack.NetworkHeaderParams{Protocol: ProtocolNumber, TTL: 64}, pkt); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}
	stats := s.Stats()
	result.Submitted(&stats.UDP)
	if got := e.Readiness(waiter.WritableEvents) & waiter.WritableEvents; got != 0 {
		t.Fatalf("original writable readiness with queued segments = %d, want 0", got)
	}
	var saved bytes.Buffer
	s.Pause()
	for pkt := link.Read(); pkt != nil; pkt = link.Read() {
		pkt.DecRef()
	}
	_, saveErr := state.Save(context.Background(), &saved, s)
	s.Resume()
	if saveErr != nil {
		t.Fatalf("state.Save: %v", saveErr)
	}
	restored := stack.New(stack.Options{})
	defer restored.Destroy()
	if _, err := state.Load(context.Background(), &saved, restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	restored.Restore()
	if dispatch {
		restored.Resume()
		restoredNIC, err := restored.GetNICByID(nicID)
		if err != nil {
			t.Fatalf("restored.GetNICByID: %v", err)
		}
		restoredLink := restoredNIC.NetworkLinkEndpoint.(*channel.Endpoint)
		readCtx, cancelRead := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancelRead()
		if delivered := restoredLink.ReadContext(readCtx); delivered == nil {
			t.Fatal("restored qdisc did not dispatch a pending segment after Stack.Resume")
		} else {
			delivered.DecRef()
		}
	}
	pauseDone := make(chan struct{})
	go func() {
		restored.Pause()
		close(pauseDone)
	}()
	select {
	case <-pauseDone:
	case <-time.After(time.Second):
		t.Fatal("second Stack.Pause blocked after qdisc restore")
	}
	registered := restored.RegisteredEndpoints()
	if len(registered) != 1 {
		t.Fatalf("restored endpoint count = %d, want 1", len(registered))
	}
	restoredSender, ok := registered[0].(tcpip.Endpoint)
	if !ok {
		t.Fatalf("restored endpoint type = %T, want tcpip.Endpoint", registered[0])
	}
	if !dispatch {
		if got := restoredSender.Readiness(waiter.WritableEvents) & waiter.WritableEvents; got != 0 {
			t.Errorf("restored writable readiness with queued qdisc segments = %d, want 0", got)
		}
	}
	if err := restored.RemoveNIC(nicID); err != nil {
		t.Fatalf("restored.RemoveNIC: %v", err)
	}
	restored.Resume()
	if got := restoredSender.Readiness(waiter.WritableEvents) & waiter.WritableEvents; got == 0 {
		t.Error("restored sender is not writable after releasing queued qdisc segments")
	}
}
