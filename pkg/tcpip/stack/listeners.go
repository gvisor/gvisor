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
	"cmp"
	"net/netip"
	"slices"

	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// Listener describes transport endpoints that need packets for a local port from
// outside: listening TCP endpoints, and UDP endpoints that are bound to a port
// that the application chose. A UDP endpoint can be connected. It then still
// needs its port, but only accepts packets from its peer.
type Listener struct {
	Protocol tcpip.TransportProtocolNumber

	// NIC is the only NIC that the endpoints accept packets from. It is zero
	// if they accept packets from all NICs.
	NIC tcpip.NICID

	// Addr is the local address. It is the zero Addr if the endpoints accept
	// packets for all local addresses.
	Addr netip.Addr
	Port uint16

	// IPv4 and IPv6 are the IP versions that the endpoints accept.
	IPv4 bool
	IPv6 bool
}

// NewListener returns the Listener for an endpoint that is bound to local.
func NewListener(proto tcpip.TransportProtocolNumber, netProtos []tcpip.NetworkProtocolNumber, nic tcpip.NICID, local netip.AddrPort) Listener {
	l := Listener{
		Protocol: proto,
		NIC:      nic,
		Port:     local.Port(),
	}
	if a := local.Addr(); a.IsValid() && !a.IsUnspecified() {
		// An endpoint can be registered for both IP versions with one address.
		l.Addr = a
		l.IPv4 = a.Is4()
		l.IPv6 = a.Is6()
		return l
	}
	for _, p := range netProtos {
		switch p {
		case header.IPv4ProtocolNumber:
			l.IPv4 = true
		case header.IPv6ProtocolNumber:
			l.IPv6 = true
		}
	}
	return l
}

// ListenerTracker tracks the listeners of a Stack.
type ListenerTracker struct {
	// changed has a buffer of one, so that a change is never missed.
	changed chan struct{}

	mu sync.Mutex
	// +checklocks:mu
	listeners map[Listener]*trackedListener
	// lastSeq is the highest seq of all listeners so far.
	//
	// +checklocks:mu
	lastSeq uint64
}

type trackedListener struct {
	// count is the number of endpoints. Several endpoints can share a port with
	// SO_REUSEPORT.
	count int
	// seq is lower for older listeners. It is never zero.
	seq uint64
}

// NewListenerTracker returns a tracker without listeners.
func NewListenerTracker() *ListenerTracker {
	return &ListenerTracker{
		changed:   make(chan struct{}, 1),
		listeners: make(map[Listener]*trackedListener),
	}
}

// Changed returns a channel that receives a value after the set of listeners
// changes. Several changes can result in one value.
func (t *ListenerTracker) Changed() <-chan struct{} {
	return t.changed
}

// Listeners returns the current listeners, oldest first. A caller that can only
// use some of them then keeps the same ones when new listeners start.
func (t *ListenerTracker) Listeners() []Listener {
	type entry struct {
		l   Listener
		seq uint64
	}
	t.mu.Lock()
	entries := make([]entry, 0, len(t.listeners))
	for l, tl := range t.listeners {
		entries = append(entries, entry{l, tl.seq})
	}
	t.mu.Unlock()

	// Sort without the lock, because endpoints need it to bind and close.
	slices.SortFunc(entries, func(a, b entry) int { return cmp.Compare(a.seq, b.seq) })
	ls := make([]Listener, 0, len(entries))
	for _, e := range entries {
		ls = append(ls, e.l)
	}
	return ls
}

// add adds an endpoint of l and returns the seq of l. If l is new, it gets the
// passed seq, or the next one if that is zero.
func (t *ListenerTracker) add(l Listener, seq uint64) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if tl := t.listeners[l]; tl != nil {
		tl.count++
		return tl.seq
	}
	if seq == 0 {
		seq = t.lastSeq + 1
	}
	t.lastSeq = max(t.lastSeq, seq)
	t.listeners[l] = &trackedListener{count: 1, seq: seq}
	t.notify()
	return seq
}

func (t *ListenerTracker) remove(l Listener) {
	t.mu.Lock()
	defer t.mu.Unlock()
	tl := t.listeners[l]
	tl.count--
	if tl.count == 0 {
		delete(t.listeners, l)
		t.notify()
	}
}

func (t *ListenerTracker) notify() {
	select {
	case t.changed <- struct{}{}:
	default:
	}
}

// SetListenerTracker makes t track the listeners of s. It must be called
// before endpoints of s are bound or restored.
func (s *Stack) SetListenerTracker(t *ListenerTracker) {
	s.listenerTracker = t
}

// EndpointListener is the part of an endpoint that tells the Stack whether the
// endpoint is a listener. The lock of the endpoint must protect it.
//
// +stateify savable
type EndpointListener struct {
	// current is what the tracker has for the endpoint. It is the zero Listener
	// if the endpoint is not a listener.
	current Listener `state:"nosave"`
	// seq is the number of current in the tracker, or zero. It is saved, so that
	// the order of the listeners is the same after a restore.
	seq uint64
}

// Update makes the listener tracker of s match l, which is the zero Listener if
// the endpoint is not a listener. The result only depends on l, so it is safe to
// call Update at any time and more than once.
func (e *EndpointListener) Update(s *Stack, l Listener) {
	t := s.listenerTracker
	if t == nil || l == e.current {
		return
	}
	old := e.current
	if old != (Listener{}) {
		// This is a new listener. Only a restored one keeps its number.
		e.seq = 0
	}
	e.current = l
	if l != (Listener{}) {
		e.seq = t.add(l, e.seq)
	}
	// Remove the old one last, so that the port is always in the listeners.
	if old != (Listener{}) {
		t.remove(old)
	}
}
