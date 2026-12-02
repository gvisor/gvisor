// Copyright 2020 The gVisor Authors.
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

// Package fifo provides the implementation of FIFO queuing discipline that
// queues all outbound packets and asynchronously dispatches them to the
// lower link endpoint in the order that they were queued.
package fifo

import (
	"context"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/sleep"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/qdisc"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

var _ stack.QueueingDiscipline = (*discipline)(nil)
var _ stack.PendingUDPWriteQueueingDiscipline = (*discipline)(nil)
var _ stack.PausableQueueingDiscipline = (*discipline)(nil)
var _ stack.RestorableQueueingDiscipline = (*discipline)(nil)

const (
	// BatchSize is the number of packets to write in each syscall. It is 47
	// because when GVisorGSO is in use then a single 65KB TCP segment can get
	// split into 46 segments of 1420 bytes and a single 216 byte segment.
	BatchSize = 47

	qDiscClosed = 1
	qDiscPaused = 1
)

// discipline represents a QueueingDiscipline which implements a FIFO queue for
// all outgoing packets. discipline can have 1 or more underlying
// queueDispatchers. All outgoing packets are consistently hashed to a single
// underlying queue using the PacketBuffer.Hash if set, otherwise all packets
// are queued to the first queue to avoid reordering in case of missing hash.
//
// +stateify savable
type discipline struct {
	wg          sync.WaitGroup `state:"nosave"`
	dispatchers []queueDispatcher

	closed atomicbitops.Int32
	paused atomicbitops.Int32 `state:"nosave"`
}

// queueDispatcher is responsible for dispatching all outbound packets in its
// queue. It will also smartly batch packets when possible and write them
// through the lower LinkWriter.
//
// +stateify savable
type queueDispatcher struct {
	lower stack.LinkWriter

	mu queueDispatcherMutex `state:"nosave"`
	// +checklocks:mu
	queue qdisc.PacketBufferCircularList

	newPacketWaker sleep.Waker         `state:"nosave"`
	closeWaker     sleep.Waker         `state:"nosave"`
	resumeWaker    sleep.Waker         `state:"nosave"`
	paused         *atomicbitops.Int32 `state:"nosave"`
	writeDone      chan struct{}       `state:"nosave"`
}

// New creates a new fifo queuing discipline with the n queues with maximum
// capacity of queueLen.
//
// +checklocksignore: we don't have to hold locks during initialization.
func New(lower stack.LinkWriter, n int, queueLen int) stack.QueueingDiscipline {
	d := &discipline{
		dispatchers: make([]queueDispatcher, n),
	}
	// Create the required dispatchers
	for i := range d.dispatchers {
		qd := &d.dispatchers[i]
		qd.lower = lower
		qd.paused = &d.paused
		qd.writeDone = make(chan struct{})
		close(qd.writeDone)
		qd.queue.Init(queueLen)
	}
	d.startDispatchers()
	return d
}

// afterLoad restores dispatcher runtime state that is not serialized.
func (d *discipline) afterLoad(context.Context) {
	for i := range d.dispatchers {
		qd := &d.dispatchers[i]
		qd.paused = &d.paused
		qd.writeDone = make(chan struct{})
		close(qd.writeDone)
	}
}

// startDispatchers starts all queue workers with their current pause state.
func (d *discipline) startDispatchers() {
	for i := range d.dispatchers {
		qd := &d.dispatchers[i]
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			qd.dispatchLoop()
		}()
	}
}

// Restore implements stack.RestorableQueueingDiscipline.
func (d *discipline) Restore(tcpip.Clock) {
	if d.closed.Load() == qDiscClosed {
		return
	}
	d.paused.Store(qDiscPaused)
	d.startDispatchers()
}

func (qd *queueDispatcher) dispatchLoop() {
	s := sleep.Sleeper{}
	s.AddWaker(&qd.newPacketWaker)
	s.AddWaker(&qd.closeWaker)
	s.AddWaker(&qd.resumeWaker)
	defer s.Done()

	var batch stack.PacketBufferList
	for {
		switch w := s.Fetch(true); w {
		case &qd.newPacketWaker, &qd.resumeWaker:
		case &qd.closeWaker:
			qd.mu.Lock()
			for p := qd.queue.RemoveFront(); p != nil; p = qd.queue.RemoveFront() {
				p.DecRef()
			}
			qd.queue.DecRef()
			qd.mu.Unlock()
			return
		default:
			panic("unknown waker")
		}
		qd.mu.Lock()
		if qd.paused.Load() == qDiscPaused {
			qd.mu.Unlock()
			continue
		}
		for pkt := qd.queue.RemoveFront(); pkt != nil; pkt = qd.queue.RemoveFront() {
			batch.PushBack(pkt)
			if batch.Len() < BatchSize && !qd.queue.IsEmpty() {
				continue
			}
			qd.writeDone = make(chan struct{})
			qd.mu.Unlock()
			_, _ = qd.lower.WritePackets(batch)
			batch.Reset()
			qd.mu.Lock()
			close(qd.writeDone)
			if qd.paused.Load() == qDiscPaused {
				break
			}
		}
		qd.mu.Unlock()
	}
}

// WritePacket implements stack.QueueingDiscipline.WritePacket.
//
// The packet must have the following fields populated:
//   - pkt.EgressRoute
//   - pkt.GSOOptions
//   - pkt.NetworkProtocolNumber
func (d *discipline) WritePacket(pkt *stack.PacketBuffer) tcpip.Error {
	if d.closed.Load() == qDiscClosed {
		return &tcpip.ErrClosedForSend{}
	}
	qd := &d.dispatchers[int(pkt.Hash)%len(d.dispatchers)]
	qd.mu.Lock()
	if d.closed.Load() == qDiscClosed {
		qd.mu.Unlock()
		return &tcpip.ErrClosedForSend{}
	}
	haveSpace := qd.queue.HasSpaceForPacket(pkt)
	if haveSpace {
		qd.queue.PushBack(pkt.IncRef())
	}
	qd.mu.Unlock()
	if !haveSpace {
		return &tcpip.ErrNoBufferSpace{}
	}
	qd.newPacketWaker.Assert()
	return nil
}

// Pause implements stack.PausableQueueingDiscipline.Pause.
func (d *discipline) Pause() {
	d.paused.Store(qDiscPaused)
	for i := range d.dispatchers {
		qd := &d.dispatchers[i]
		qd.mu.Lock()
		d.paused.Store(qDiscPaused)
		qd.mu.Unlock()
	}
	for i := range d.dispatchers {
		<-d.dispatchers[i].writeDone
	}
}

// Paused implements stack.PausableQueueingDiscipline.Paused.
func (d *discipline) Paused() bool {
	return d.paused.Load() == qDiscPaused
}

// Resume implements stack.PausableQueueingDiscipline.Resume.
func (d *discipline) Resume() {
	d.paused.Store(0)
	for i := range d.dispatchers {
		d.dispatchers[i].resumeWaker.Assert()
	}
}

// PendingUDPWritePackets implements stack.PendingUDPWriteQueueingDiscipline.
func (d *discipline) PendingUDPWritePackets() []*stack.PacketBuffer {
	var packets []*stack.PacketBuffer
	for i := range d.dispatchers {
		qd := &d.dispatchers[i]
		qd.mu.Lock()
		packets = append(packets, qd.queue.Packets()...)
		qd.mu.Unlock()
	}
	return packets
}

func (d *discipline) Close() {
	d.closed.Store(qDiscClosed)
	for i := range d.dispatchers {
		d.dispatchers[i].closeWaker.Assert()
	}
	d.wg.Wait()
	for i := range d.dispatchers {
		qd := &d.dispatchers[i]
		qd.mu.Lock()
		qd.queue.DecRef()
		qd.mu.Unlock()
	}
}
