// Copyright 2024 The gVisor Authors.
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

// Package veth provides the implementation of virtual ethernet device pair.
package veth

import (
	"context"
	"errors"
	"sync"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// DefaultBacklogSize is the default size of a veth device's buffer.
const DefaultBacklogSize = 1000

var writePacketsDeliveryRetainedForTest func()
var writePacketsDeliveryStartForTest func()
var validateCheckpointForTest func()

var _ stack.LinkEndpoint = (*Endpoint)(nil)
var _ stack.GSOEndpoint = (*Endpoint)(nil)

// +stateify savable
type veth struct {
	mu vethRWMutex `state:"nosave"`

	// +checklocks:mu
	closed bool

	backlogQueue     chan vethPacket `state:"nosave"`
	backlogQueueSize uint32
	// outstandingDeliveryCount counts queued writes and deliveries that have not
	// released their final packet reference.
	outstandingDeliveryCount atomicbitops.Int64 `state:"nosave"`

	// checkpointGenerations tracks independent checkpoint write-gate owners.
	// An empty map leaves writes ungated.
	checkpointGenerations sync.Map `state:"nosave"`

	// +checklocks:mu
	mtu uint32

	endpoints [2]Endpoint
}

// addCheckpointGeneration installs generation and reports whether generation is
// nonzero. Independent generations may be active together.
func (v *veth) addCheckpointGeneration(generation uint64) bool {
	if generation == 0 {
		return false
	}
	v.checkpointGenerations.Store(generation, generation)
	return true
}

// removeCheckpointGeneration releases only generation's write gate.
func (v *veth) removeCheckpointGeneration(generation uint64) {
	v.checkpointGenerations.Delete(generation)
}

// checkpointWritesBlocked reports whether any checkpoint generation is active.
func (v *veth) checkpointWritesBlocked() bool {
	blocked := false
	v.checkpointGenerations.Range(func(_, _ any) bool {
		blocked = true
		return false
	})
	return blocked
}

// close shuts down both endpoints, invoking close callbacks after unlocking.
//
// The caller must not hold either endpoint's mutex. checklocks cannot name
// those mutexes through the endpoints array.
//
// +checklocksexclude:v.mu
func (v *veth) close() {
	v.mu.Lock()
	closed := v.closed
	v.closed = true
	v.mu.Unlock()
	if closed {
		return
	}

	for i := range v.endpoints {
		e := &v.endpoints[i]
		e.mu.Lock()
		action := e.onCloseAction
		e.onCloseAction = nil
		e.mu.Unlock()
		if action != nil {
			action()
		}
	}
	close(v.backlogQueue)
}

// +stateify savable
type vethPacket struct {
	e        *Endpoint
	protocol tcpip.NetworkProtocolNumber
	pkt      *stack.PacketBuffer
}

// Endpoint is link layer endpoint that redirects packets to a pair veth endpoint.
//
// +stateify savable
type Endpoint struct {
	peer *Endpoint

	veth *veth

	mu endpointRWMutex `state:"nosave"`
	// +checklocks:mu
	dispatcher stack.NetworkDispatcher
	// linkAddr is the local address of this endpoint.
	//
	// +checklocks:mu
	linkAddr tcpip.LinkAddress
	// +checklocks:mu
	onCloseAction func() `state:"nosave"`
}

// ValidateCheckpoint implements stack.CheckpointValidator.
func (e *Endpoint) ValidateCheckpoint(generation uint64) error {
	if generation == 0 {
		return errors.New("invalid checkpoint generation")
	}
	if !e.veth.addCheckpointGeneration(generation) {
		return errors.New("veth checkpoint is already in progress")
	}
	e.veth.mu.RLock()
	defer e.veth.mu.RUnlock()
	if len(e.veth.backlogQueue) != 0 || e.veth.outstandingDeliveryCount.Load() != 0 {
		e.veth.removeCheckpointGeneration(generation)
		return errors.New("veth backlog is not serializable")
	}
	if hook := validateCheckpointForTest; hook != nil {
		hook()
	}
	return nil
}

// ResumeCheckpoint implements stack.CheckpointValidator.
func (e *Endpoint) ResumeCheckpoint(generation uint64) {
	e.veth.removeCheckpointGeneration(generation)
}

// startDelivery delivers queued packets until the backlog closes.
func (v *veth) startDelivery() {
	go func() {
		for t := range v.backlogQueue {
			t.e.InjectInbound(t.protocol, t.pkt)
			t.pkt.DecRef()
			v.outstandingDeliveryCount.Add(-1)
		}
	}()
}

// afterLoad reconstructs the backlog and its delivery worker.
func (v *veth) afterLoad(context.Context) {
	backlogQueueSize := v.backlogQueueSize
	if backlogQueueSize == 0 {
		backlogQueueSize = DefaultBacklogSize
	}
	v.backlogQueue = make(chan vethPacket, backlogQueueSize)
	v.startDelivery()
	v.mu.Lock()
	closed := v.closed
	v.mu.Unlock()
	if closed {
		close(v.backlogQueue)
	}
}

// NewPair creates a new veth pair.
func NewPair(mtu, backlogQueueSize uint32) (*Endpoint, *Endpoint) {
	veth := veth{
		backlogQueue:     make(chan vethPacket, backlogQueueSize),
		backlogQueueSize: backlogQueueSize,
		mtu:              mtu,
		endpoints: [2]Endpoint{
			{
				linkAddr: tcpip.GetRandMacAddr(),
			},
			{
				linkAddr: tcpip.GetRandMacAddr(),
			},
		},
	}
	a := &veth.endpoints[0]
	b := &veth.endpoints[1]
	a.peer = b
	b.peer = a
	a.veth = &veth
	b.veth = &veth
	veth.startDelivery()
	return a, b
}

// Close closes e. Further packet injections will return an error, and all pending
// packets are discarded. Close may be called concurrently with WritePackets.
//
// +checklocksexclude:e.veth.mu
// +checklocksexclude:e.mu
// +checklocksexclude:e.peer.mu
func (e *Endpoint) Close() {
	e.veth.close()
}

// InjectInbound injects an inbound packet. If the endpoint is not attached, the
// packet is not delivered.
//
// +checklocksexclude:e.mu
func (e *Endpoint) InjectInbound(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	e.mu.RLock()
	d := e.dispatcher
	e.mu.RUnlock()
	if d != nil {
		d.DeliverNetworkPacket(protocol, pkt)
	}
}

// Attach saves the stack network-layer dispatcher for use later when packets
// are injected.
//
// +checklocksexclude:e.mu
func (e *Endpoint) Attach(dispatcher stack.NetworkDispatcher) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.dispatcher = dispatcher
}

// IsAttached implements stack.LinkEndpoint.IsAttached.
//
// +checklocksexclude:e.mu
func (e *Endpoint) IsAttached() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.dispatcher != nil
}

// MTU implements stack.LinkEndpoint.MTU.
//
// +checklocksexclude:e.veth.mu
func (e *Endpoint) MTU() uint32 {
	e.veth.mu.RLock()
	defer e.veth.mu.RUnlock()
	return e.veth.mtu
}

// SetMTU implements stack.LinkEndpoint.SetMTU.
//
// +checklocksexclude:e.veth.mu
func (e *Endpoint) SetMTU(mtu uint32) {
	e.veth.mu.Lock()
	defer e.veth.mu.Unlock()
	e.veth.mtu = mtu
}

// Capabilities implements stack.LinkEndpoint.Capabilities.
func (e *Endpoint) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityRXChecksumOffload | stack.CapabilitySaveRestore | stack.CapabilityTXChecksumOffload | stack.CapabilityDetachUDPWriteCharge
}

// GSOMaxSize implements stack.GSOEndpoint.
func (*Endpoint) GSOMaxSize() uint32 {
	return tcpip.GVisorGSOMaxSize
}

// SupportedGSO implements stack.GSOEndpoint.
func (e *Endpoint) SupportedGSO() stack.SupportedGSO {
	return stack.GVisorGSOSupported
}

// MaxHeaderLength returns the maximum size of the link layer header. Given it
// doesn't have a header, it just returns 0.
func (*Endpoint) MaxHeaderLength() uint16 {
	return 0
}

// LinkAddress returns the link address of this endpoint.
//
// +checklocksexclude:e.mu
func (e *Endpoint) LinkAddress() tcpip.LinkAddress {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.linkAddr
}

// SetLinkAddress implements stack.LinkEndpoint.SetLinkAddress.
//
// +checklocksexclude:e.mu
func (e *Endpoint) SetLinkAddress(addr tcpip.LinkAddress) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.linkAddr = addr
}

// WritePackets stores outbound packets into the channel.
// Multiple concurrent calls are permitted.
//
// +checklocksexclude:e.veth.mu
func (e *Endpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	e.veth.outstandingDeliveryCount.Add(1)
	defer e.veth.outstandingDeliveryCount.Add(-1)
	e.veth.mu.RLock()
	defer e.veth.mu.RUnlock()

	if hook := writePacketsDeliveryStartForTest; hook != nil {
		hook()
	}
	if e.veth.closed {
		return 0, nil
	}
	if e.veth.checkpointWritesBlocked() {
		return 0, &tcpip.ErrWouldBlock{}
	}

	n := 0
	for _, pkt := range pkts.AsSlice() {
		// Create a fresh packet with the underlying payload and no headers.
		// Preserve transport checksum suppression, the transport protocol and UDP
		// write metadata. Deep clone the payload to avoid two goroutines writing
		// to the same buffer.
		//
		// TODO(b/240580913): Remove this once IP headers use reference counted
		// views instead of raw byte slices.
		payload := pkt.ToBuffer()
		newPkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: payload.DeepClone(),
		})
		newPkt.TransportChecksumSuppressed = pkt.TransportChecksumSuppressed
		newPkt.TransportProtocolNumber = pkt.TransportProtocolNumber
		if pkt.TransportProtocolNumber == header.UDPProtocolNumber && (pkt.GSOOptions.UDPWriteForRead().WriteResult != nil || len(pkt.GSOOptions.UDPWriteForRead().AdditionalWriteResults) != 0) {
			newPkt.GSOOptions.UDPWriteForWrite().WriteResult = pkt.GSOOptions.UDPWriteForRead().WriteResult
			newPkt.GSOOptions.UDPWriteForWrite().AdditionalWriteResults = pkt.GSOOptions.UDPWriteForRead().AdditionalWriteResults
			newPkt.RetainUntilRelease(pkt, false)
		}
		payload.Release()
		e.veth.outstandingDeliveryCount.Add(1)
		if hook := writePacketsDeliveryRetainedForTest; hook != nil {
			hook()
		}
		select {
		case (e.veth.backlogQueue) <- vethPacket{
			e:        e.peer,
			protocol: pkt.NetworkProtocolNumber,
			pkt:      newPkt,
		}:
			n++
		default:
			newPkt.DecRef()
			e.veth.outstandingDeliveryCount.Add(-1)
			return n, &tcpip.ErrNoBufferSpace{}
		}
	}
	return n, nil
}

// Wait implements stack.LinkEndpoint.Wait.
func (*Endpoint) Wait() {}

// ARPHardwareType implements stack.LinkEndpoint.ARPHardwareType.
func (*Endpoint) ARPHardwareType() header.ARPHardwareType {
	return header.ARPHardwareNone
}

// AddHeader implements stack.LinkEndpoint.AddHeader.
func (e *Endpoint) AddHeader(pkt *stack.PacketBuffer) {}

// ParseHeader implements stack.LinkEndpoint.ParseHeader.
func (e *Endpoint) ParseHeader(pkt *stack.PacketBuffer) bool { return true }

// SetOnCloseAction implements stack.LinkEndpoint.
//
// +checklocksexclude:e.mu
func (e *Endpoint) SetOnCloseAction(action func()) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onCloseAction = action
}
