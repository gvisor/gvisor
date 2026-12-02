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

package veth

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/link/packetsocket"
	"gvisor.dev/gvisor/pkg/tcpip/link/waitable"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type backlogVethOwner struct {
	stats tcpip.TransportEndpointStats
}

func (*backlogVethOwner) RestorePendingUDPWrite(int64) func() {
	return func() {}
}

type checkpointBlockingDispatcher struct {
	entered chan struct{}
	unblock chan struct{}
}

func (d *checkpointBlockingDispatcher) DeliverNetworkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {
	d.entered <- struct{}{}
	<-d.unblock
}

func (*checkpointBlockingDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {
}

func newCheckpointVethPacket(released chan<- struct{}) *stack.PacketBuffer {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{OnRelease: func() { released <- struct{}{} }})
	pkt.TransportProtocolNumber = header.UDPProtocolNumber
	pkt.GSOOptions.UDPWriteForWrite().WriteResult = stack.NewUDPWriteResult()
	return pkt
}

func TestVethFailedSendCheckpointWaitsForRelease(t *testing.T) {
	v := &veth{backlogQueue: make(chan vethPacket), mtu: 1500}
	v.endpoints[0].peer = &v.endpoints[1]
	v.endpoints[1].peer = &v.endpoints[0]
	for i := range v.endpoints {
		v.endpoints[i].veth = v
	}
	defer v.close()
	releaseStarted := make(chan struct{})
	resumeRelease := make(chan struct{})
	var resumeOnce sync.Once
	resume := func() { resumeOnce.Do(func() { close(resumeRelease) }) }
	defer resume()
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{OnRelease: func() {
		close(releaseStarted)
		<-resumeRelease
	}})
	pkt.TransportProtocolNumber = header.UDPProtocolNumber
	pkt.GSOOptions.UDPWriteForWrite().WriteResult = stack.NewUDPWriteResult()
	deliveryRetained := make(chan struct{})
	allowSend := make(chan struct{})
	writePacketsDeliveryRetainedForTest = func() {
		close(deliveryRetained)
		<-allowSend
	}
	defer func() { writePacketsDeliveryRetainedForTest = nil }()
	writeDone := make(chan tcpip.Error, 1)
	go func() {
		var packets stack.PacketBufferList
		packets.PushBack(pkt)
		_, err := v.endpoints[0].WritePackets(packets)
		writeDone <- err
	}()
	select {
	case <-deliveryRetained:
	case <-time.After(time.Second):
		t.Fatal("failed send did not retain a delivery")
	}
	pkt.DecRef()
	close(allowSend)
	select {
	case <-releaseStarted:
	case <-time.After(time.Second):
		t.Fatal("failed send did not enter packet release")
	}
	if err := v.endpoints[0].ValidateCheckpoint(1); err == nil {
		t.Error("ValidateCheckpoint during packet release = nil, want rejection")
	}
	resume()
	select {
	case err := <-writeDone:
		if _, ok := err.(*tcpip.ErrNoBufferSpace); !ok {
			t.Fatalf("WritePackets error = %T %v, want ErrNoBufferSpace", err, err)
		}
	case <-time.After(time.Second):
		t.Fatal("WritePackets did not finish after release resumed")
	}
	if err := v.endpoints[0].ValidateCheckpoint(1); err != nil {
		t.Errorf("ValidateCheckpoint after release: %v", err)
	}
	v.endpoints[0].ResumeCheckpoint(1)
}

func TestVethCheckpointValidationExcludesWriterStart(t *testing.T) {
	v := &veth{backlogQueue: make(chan vethPacket, 1), mtu: 1500}
	v.endpoints[0].peer = &v.endpoints[1]
	v.endpoints[1].peer = &v.endpoints[0]
	for i := range v.endpoints {
		v.endpoints[i].veth = v
	}
	defer v.close()
	started := make(chan struct{})
	allow := make(chan struct{})
	var allowOnce sync.Once
	resume := func() { allowOnce.Do(func() { close(allow) }) }
	defer resume()
	writePacketsDeliveryStartForTest = func() {
		close(started)
		<-allow
	}
	defer func() { writePacketsDeliveryStartForTest = nil }()
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{})
	pkt.TransportProtocolNumber = header.UDPProtocolNumber
	pkt.GSOOptions.UDPWriteForWrite().WriteResult = stack.NewUDPWriteResult()
	writeDone := make(chan tcpip.Error, 1)
	go func() {
		var packets stack.PacketBufferList
		packets.PushBack(pkt)
		_, err := v.endpoints[0].WritePackets(packets)
		writeDone <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("writer did not reach the delivery-start barrier")
	}
	validationDone := make(chan error, 1)
	go func() { validationDone <- v.endpoints[0].ValidateCheckpoint(1) }()
	validationReturned := false
	select {
	case err := <-validationDone:
		validationReturned = true
		if err == nil {
			t.Error("ValidateCheckpoint with a writer before delivery accounting = nil, want rejection")
		}
	case <-time.After(25 * time.Millisecond):
	}
	resume()
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("WritePackets: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("WritePackets did not finish")
	}
	if !validationReturned {
		select {
		case err := <-validationDone:
			if err == nil {
				t.Error("ValidateCheckpoint after the writer finished = nil, want rejection")
			}
		case <-time.After(time.Second):
			t.Fatal("ValidateCheckpoint did not finish after the writer")
		}
	}
	if got := len(v.backlogQueue); got != 1 {
		t.Fatalf("backlog length after validation = %d, want 1", got)
	}
	queued := <-v.backlogQueue
	queued.pkt.DecRef()
	pkt.DecRef()
}

func TestVethBacklogUDPWriteRestore(t *testing.T) {
	for _, test := range []struct {
		name               string
		makeEndpoint       func(*Endpoint) stack.LinkEndpoint
		reserveHeaderBytes int
	}{
		{
			name: "direct_backlog",
			makeEndpoint: func(e *Endpoint) stack.LinkEndpoint {
				return e
			},
		},
		{
			name: "waitable_backlog",
			makeEndpoint: func(e *Endpoint) stack.LinkEndpoint {
				return waitable.New(e)
			},
		},
		{
			name: "wrapped_backlog",
			makeEndpoint: func(e *Endpoint) stack.LinkEndpoint {
				return packetsocket.New(ethernet.NewWithNetworkMTU(e))
			},
			reserveHeaderBytes: header.EthernetMinimumSize,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			v := &veth{
				backlogQueue: make(chan vethPacket, 8),
				mtu:          1500,
			}
			v.endpoints[0].peer = &v.endpoints[1]
			v.endpoints[1].peer = &v.endpoints[0]
			for i := range v.endpoints {
				v.endpoints[i].veth = v
			}
			original := stack.New(stack.Options{})
			defer original.Destroy()
			defer func() {
				for len(v.backlogQueue) != 0 {
					queued := <-v.backlogQueue
					queued.pkt.DecRef()
				}
			}()
			if err := original.CreateNIC(1, test.makeEndpoint(&v.endpoints[0])); err != nil {
				t.Fatalf("CreateNIC: %v", err)
			}
			nic, err := original.GetNICByID(1)
			if err != nil {
				t.Fatalf("GetNICByID: %v", err)
			}
			var emptySaved bytes.Buffer
			original.Pause()
			if _, err := state.Save(context.Background(), &emptySaved, original); err != nil {
				t.Fatalf("state.Save with an empty Veth backlog: %v", err)
			}
			writePacket := func() tcpip.Error {
				owner := &backlogVethOwner{}
				result := stack.NewUDPWriteResultForEndpointStats(&owner.stats)
				result.WriteOwner = owner
				result.SendBufferCharge = 1000
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: test.reserveHeaderBytes})
				pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
				pkt.TransportProtocolNumber = header.UDPProtocolNumber
				pkt.GSOOptions.UDPWriteForWrite().WriteResult = result
				err := nic.WritePacketToRemote("remote", pkt)
				pkt.DecRef()
				return err
			}
			if err := writePacket(); err == nil {
				t.Error("WritePacketToRemote after save but before Resume succeeded, want rejection")
			} else if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
				t.Errorf("WritePacketToRemote after save but before Resume = %T %v, want ErrWouldBlock", err, err)
			}
			if got := len(v.backlogQueue); got != 0 {
				t.Fatalf("backlog length after rejected write = %d, want 0", got)
			}
			original.Resume()
			if err := writePacket(); err != nil {
				t.Fatalf("WritePacketToRemote after Resume: %v", err)
			}
			if got := len(v.backlogQueue); got != 1 {
				t.Fatalf("backlog length = %d, want 1", got)
			}
			original.Pause()
			var saved bytes.Buffer
			var saveErr error
			var recovered any
			func() {
				defer func() { recovered = recover() }()
				_, saveErr = state.Save(context.Background(), &saved, original)
			}()
			if recovered != nil {
				if _, ok := recovered.(*tcpip.ErrSaveRejection); !ok {
					t.Fatalf("state.Save panic = %T %v, want ErrSaveRejection", recovered, recovered)
				}
				return
			}
			if saveErr != nil {
				if !strings.Contains(saveErr.Error(), "veth backlog is not serializable") {
					t.Fatalf("state.Save: %v", saveErr)
				}
				return
			}
			t.Fatal("state.Save succeeded, want ErrSaveRejection")
		})
	}

	t.Run("in-flight delivery and failed send", func(t *testing.T) {
		first, second := NewPair(1500, 1)
		defer first.Close()
		defer second.Close()
		dispatcher := &checkpointBlockingDispatcher{entered: make(chan struct{}, 1), unblock: make(chan struct{})}
		second.Attach(dispatcher)
		released := make(chan struct{}, 3)
		writePacket := func(pkt *stack.PacketBuffer) (int, tcpip.Error) {
			var packets stack.PacketBufferList
			packets.PushBack(pkt)
			return first.WritePackets(packets)
		}

		firstPacket := newCheckpointVethPacket(released)
		if n, err := writePacket(firstPacket); n != 1 || err != nil {
			t.Fatalf("first WritePackets = (%d, %v), want (1, nil)", n, err)
		}
		firstPacket.DecRef()
		select {
		case <-dispatcher.entered:
		case <-time.After(time.Second):
			t.Fatal("veth delivery did not start")
		}
		if err := first.ValidateCheckpoint(1); err == nil {
			t.Error("ValidateCheckpoint with an in-flight delivery = nil, want rejection")
		}

		secondPacket := newCheckpointVethPacket(released)
		if n, err := writePacket(secondPacket); n != 1 || err != nil {
			t.Fatalf("second WritePackets = (%d, %v), want (1, nil)", n, err)
		}
		secondPacket.DecRef()
		thirdPacket := newCheckpointVethPacket(released)
		if n, err := writePacket(thirdPacket); n != 0 {
			t.Errorf("full-queue WritePackets count = %d, want 0", n)
		} else if _, ok := err.(*tcpip.ErrNoBufferSpace); !ok {
			t.Errorf("full-queue WritePackets error = %T %v, want ErrNoBufferSpace", err, err)
		}
		thirdPacket.DecRef()

		close(dispatcher.unblock)
		for i := 0; i < 3; i++ {
			select {
			case <-released:
			case <-time.After(time.Second):
				t.Fatalf("veth released %d packets, want 3", i)
			}
		}
		if err := first.ValidateCheckpoint(1); err != nil {
			t.Errorf("ValidateCheckpoint after completed delivery: %v", err)
		}
		first.ResumeCheckpoint(1)
	})
}

func TestVethCheckpointWriteAfterValidation(t *testing.T) {
	v := &veth{backlogQueue: make(chan vethPacket, 1), mtu: 1500}
	v.endpoints[0].peer = &v.endpoints[1]
	v.endpoints[1].peer = &v.endpoints[0]
	for i := range v.endpoints {
		v.endpoints[i].veth = v
	}
	original := stack.New(stack.Options{})
	defer original.Destroy()
	defer func() {
		for len(v.backlogQueue) != 0 {
			queued := <-v.backlogQueue
			queued.pkt.DecRef()
		}
	}()
	if err := original.CreateNIC(1, &v.endpoints[0]); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	nic, err := original.GetNICByID(1)
	if err != nil {
		t.Fatalf("GetNICByID: %v", err)
	}
	writePacket := func() tcpip.Error {
		owner := &backlogVethOwner{}
		result := stack.NewUDPWriteResultForEndpointStats(&owner.stats)
		result.WriteOwner = owner
		result.SendBufferCharge = 1000
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{})
		pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
		pkt.TransportProtocolNumber = header.UDPProtocolNumber
		pkt.GSOOptions.UDPWriteForWrite().WriteResult = result
		err := nic.WritePacketToRemote("remote", pkt)
		pkt.DecRef()
		return err
	}
	validated := make(chan struct{})
	allowSave := make(chan struct{})
	validateCheckpointForTest = func() {
		close(validated)
		<-allowSave
	}
	defer func() { validateCheckpointForTest = nil }()
	original.Pause()
	saveDone := make(chan error, 1)
	go func() {
		var saved bytes.Buffer
		_, err := state.Save(context.Background(), &saved, original)
		saveDone <- err
	}()
	select {
	case <-validated:
	case <-time.After(time.Second):
		t.Fatal("checkpoint did not reach validation barrier")
	}
	if err := writePacket(); err == nil {
		t.Error("WritePacketToRemote after validation succeeded, want rejection")
	} else if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
		t.Errorf("WritePacketToRemote after validation = %T %v, want ErrWouldBlock", err, err)
	}
	if got := len(v.backlogQueue); got != 0 {
		t.Fatalf("backlog length after rejected write = %d, want 0", got)
	}
	close(allowSave)
	select {
	case err := <-saveDone:
		if err != nil {
			t.Fatalf("state.Save with rejected write: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("state.Save did not finish")
	}
	if err := writePacket(); err == nil {
		t.Error("WritePacketToRemote after save but before Resume succeeded, want rejection")
	} else if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
		t.Errorf("WritePacketToRemote after save but before Resume = %T %v, want ErrWouldBlock", err, err)
	}
	original.Resume()
	if err := writePacket(); err != nil {
		t.Fatalf("WritePacketToRemote after Resume: %v", err)
	}
	if got := len(v.backlogQueue); got != 1 {
		t.Fatalf("backlog length after Resume = %d, want 1", got)
	}
}

func TestVethCheckpointGenerationOwnership(t *testing.T) {
	v := &veth{backlogQueue: make(chan vethPacket, 2), mtu: 1500}
	v.endpoints[0].peer = &v.endpoints[1]
	v.endpoints[1].peer = &v.endpoints[0]
	for i := range v.endpoints {
		v.endpoints[i].veth = v
	}
	e := &v.endpoints[0]
	defer func() {
		for len(v.backlogQueue) != 0 {
			queued := <-v.backlogQueue
			queued.pkt.DecRef()
		}
	}()
	if err := e.ValidateCheckpoint(1); err != nil {
		t.Fatalf("ValidateCheckpoint(1): %v", err)
	}
	if err := e.ValidateCheckpoint(1); err != nil {
		t.Fatalf("repeated ValidateCheckpoint(1): %v", err)
	}
	if err := e.ValidateCheckpoint(2); err != nil {
		t.Fatalf("independent ValidateCheckpoint(2): %v", err)
	}
	write := func() (int, tcpip.Error) {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{})
		var packets stack.PacketBufferList
		packets.PushBack(pkt)
		n, err := e.WritePackets(packets)
		pkt.DecRef()
		return n, err
	}
	e.ResumeCheckpoint(2)
	if n, err := write(); n != 0 {
		t.Errorf("WritePackets after stale resume count = %d, want 0", n)
	} else if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
		t.Errorf("WritePackets after stale resume = %T %v, want ErrWouldBlock", err, err)
	}
	e.ResumeCheckpoint(1)
	if n, err := write(); n != 1 || err != nil {
		t.Fatalf("WritePackets after owner resume = (%d, %v), want (1, nil)", n, err)
	}
	if err := e.ValidateCheckpoint(2); err == nil {
		t.Fatal("ValidateCheckpoint with a backlog succeeded, want rejection")
	}
	queued := <-v.backlogQueue
	queued.pkt.DecRef()
	if n, err := write(); n != 1 || err != nil {
		t.Fatalf("WritePackets after failed validation = (%d, %v), want (1, nil)", n, err)
	}
}

func TestVethSharedCheckpointAcrossStacks(t *testing.T) {
	left, right := NewPair(1500, 8)
	first := stack.New(stack.Options{})
	defer first.Destroy()
	second := stack.New(stack.Options{})
	defer second.Destroy()
	if err := first.CreateNICWithOptions(1, left, stack.NICOptions{Name: "left", Kind: "tun"}); err != nil {
		t.Fatalf("first CreateNICWithOptions: %v", err)
	}
	if err := second.CreateNICWithOptions(1, right, stack.NICOptions{Name: "right", Kind: "tun"}); err != nil {
		t.Fatalf("second CreateNICWithOptions: %v", err)
	}
	validationCalls := 0
	validateCheckpointForTest = func() {
		validationCalls++
	}
	defer func() { validateCheckpointForTest = nil }()
	first.Pause()
	defer first.Resume()
	second.Pause()
	defer second.Resume()
	graphEngine := state.GraphEngineEnabled()
	state.EnableGraphEngine(false)
	defer state.EnableGraphEngine(graphEngine)
	var saved bytes.Buffer
	stacks := [2]*stack.Stack{first, second}
	if _, err := state.Save(context.Background(), &saved, &stacks); err != nil {
		t.Fatalf("state.Save across two stacks sharing an idle veth: %v", err)
	}
	if validationCalls != 2 {
		t.Fatalf("ValidateCheckpoint calls = %d, want one on each stack", validationCalls)
	}
	restoredStacks := [2]*stack.Stack{stack.New(stack.Options{}), stack.New(stack.Options{})}
	for _, restored := range restoredStacks {
		defer restored.Destroy()
	}
	if _, err := state.Load(context.Background(), &saved, &restoredStacks); err != nil {
		t.Fatalf("state.Load across two stacks sharing an idle veth: %v", err)
	}
	for _, restored := range restoredStacks {
		restored.ResetConfig()
		restored.Restore()
		restored.Resume()
	}
	restoredNIC, err := restoredStacks[0].GetNICByID(1)
	if err != nil {
		t.Fatalf("restored GetNICByID: %v", err)
	}
	restoredEndpoint := restoredNIC.NetworkLinkEndpoint.(*Endpoint)
	restoredPeerNIC, err := restoredStacks[1].GetNICByID(1)
	if err != nil {
		t.Fatalf("restored peer GetNICByID: %v", err)
	}
	dispatcher := &checkpointBlockingDispatcher{entered: make(chan struct{}, 1), unblock: make(chan struct{})}
	restoredPeerNIC.NetworkLinkEndpoint.(*Endpoint).Attach(dispatcher)
	var unblockOnce sync.Once
	unblock := func() { unblockOnce.Do(func() { close(dispatcher.unblock) }) }
	defer unblock()
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{})
	var packets stack.PacketBufferList
	packets.PushBack(pkt)
	n, err := restoredEndpoint.WritePackets(packets)
	pkt.DecRef()
	if n != 1 || err != nil {
		t.Fatalf("WritePackets after idle veth restore = (%d, %v), want (1, nil)", n, err)
	}
	select {
	case <-dispatcher.entered:
		unblock()
	case <-time.After(time.Second):
		t.Fatal("restored veth did not deliver the written packet")
	}
	for deadline := time.Now().Add(time.Second); restoredEndpoint.veth.outstandingDeliveryCount.Load() != 0; {
		if time.Now().After(deadline) {
			t.Fatal("restored veth did not release the delivered packet")
		}
		time.Sleep(time.Millisecond)
	}
}
