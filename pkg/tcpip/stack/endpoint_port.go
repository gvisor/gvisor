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
	"net/netip"
	"slices"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/ports"
)

// PortRegistration describes which packets an endpoint receives.
//
// +stateify savable
type PortRegistration struct {
	NetProtos  []tcpip.NetworkProtocolNumber
	TransProto tcpip.TransportProtocolNumber
	ID         TransportEndpointID
	Flags      ports.Flags
	// NIC is the only NIC that the endpoint receives packets from, or zero.
	NIC tcpip.NICID
}

func (r *PortRegistration) equal(o *PortRegistration) bool {
	return slices.Equal(r.NetProtos, o.NetProtos) && r.TransProto == o.TransProto && r.ID == o.ID && r.Flags == o.Flags && r.NIC == o.NIC
}

// EndpointPort owns the local port of a transport endpoint: the reservation of the
// port, and the registration with which the endpoint receives packets.
//
// The socket options, the NIC and the addresses of an endpoint can change at any
// time, but what it reserved and registered must be removed exactly as it was made.
// EndpointPort therefore remembers both, and only its methods can change them.
//
// The zero value has no port. The endpoint must serialize all calls.
//
// +stateify savable
type EndpointPort struct {
	// reservation has no networks if the port is not reserved.
	reservation ports.Reservation
	// registered has no network protocols if the endpoint is not registered.
	registered PortRegistration
	// listening is true if the endpoint is a listener while it is registered and its
	// read side is open.
	listening bool
	// readShutdown is true if the endpoint drops all packets. It is never reset.
	readShutdown bool
	listener     EndpointListener
}

// ID returns the ID with which the endpoint is registered. After Close, it is the
// last one.
func (p *EndpointPort) ID() TransportEndpointID {
	return p.registered.ID
}

// NetProtos returns the network protocols with which the endpoint is registered.
func (p *EndpointPort) NetProtos() []tcpip.NetworkProtocolNumber {
	return p.registered.NetProtos
}

// Set registers ep as described by next, and then removes the previous registration,
// so that ep doesn't miss packets. If Set fails, nothing changes.
//
// If ep has no port yet, Set reserves the local port of next, or a free one if that
// is zero. Otherwise ep keeps its port, and the local port of next is ignored.
//
// Whether ep can share the port with other endpoints is only checked when ep gets
// the port, and not when it changes its registration later.
func (p *EndpointPort) Set(s *Stack, ep TransportEndpoint, next PortRegistration) tcpip.Error {
	registered := len(p.registered.NetProtos) != 0
	reservation := p.reservation
	if registered {
		next.ID.Local = netip.AddrPortFrom(next.ID.Local.Addr(), p.registered.ID.Local.Port())
		if next.equal(&p.registered) {
			return nil
		}
	} else {
		reservation = ports.Reservation{
			Networks:     next.NetProtos,
			Transport:    next.TransProto,
			Local:        next.ID.Local,
			Flags:        next.Flags,
			BindToDevice: next.NIC,
		}
		port, err := s.ReservePort(s.SecureRNG(), reservation, nil /* testPort */)
		if err != nil {
			return err
		}
		next.ID.Local = netip.AddrPortFrom(next.ID.Local.Addr(), port)
		reservation.Local = next.ID.Local
	}

	// An endpoint that got its port in another way than from Set has no reservation,
	// so nothing has checked yet whether it can share the port.
	hasPort := registered && len(reservation.Networks) != 0
	if err := s.demux.registerEndpoint(next.NetProtos, next.TransProto, next.ID, ep, next.Flags, next.NIC, !hasPort); err != nil {
		if !registered {
			s.ReleasePort(reservation)
		}
		return err
	}
	p.unregister(s, ep)
	p.reservation = reservation
	p.registered = next
	p.updateListener(s)
	return nil
}

// SetListening sets whether the endpoint is a listener. It is not one by default.
func (p *EndpointPort) SetListening(s *Stack, listening bool) {
	p.listening = listening
	p.updateListener(s)
}

// ShutdownRead must be called if the endpoint drops all packets from now on. It is
// never a listener again, also not with another port.
func (p *EndpointPort) ShutdownRead(s *Stack) {
	p.readShutdown = true
	p.updateListener(s)
}

// Restore must be called after the endpoint was restored.
func (p *EndpointPort) Restore(s *Stack) {
	p.updateListener(s)
}

// SetForwarded registers ep for a connection to a port that ep doesn't reserve,
// because it may belong to another endpoint. If ep has a port already, it releases
// that. If SetForwarded fails, nothing changes.
func (p *EndpointPort) SetForwarded(s *Stack, ep TransportEndpoint, next PortRegistration) tcpip.Error {
	if err := s.RegisterTransportEndpoint(next.NetProtos, next.TransProto, next.ID, ep, next.Flags, next.NIC); err != nil {
		return err
	}
	p.Close(s, ep)
	p.registered = next
	return nil
}

// Clear removes the registration and releases the port. Set can be used again.
func (p *EndpointPort) Clear(s *Stack, ep TransportEndpoint) {
	p.Close(s, ep)
	p.registered = PortRegistration{}
}

// Close is like Clear, but ID still returns the last ID.
func (p *EndpointPort) Close(s *Stack, ep TransportEndpoint) {
	p.unregister(s, ep)
	if len(p.reservation.Networks) != 0 {
		s.ReleasePort(p.reservation)
		p.reservation = ports.Reservation{}
	}
	p.SetListening(s, false)
}

func (p *EndpointPort) unregister(s *Stack, ep TransportEndpoint) {
	if r := p.registered; len(r.NetProtos) != 0 {
		s.UnregisterTransportEndpoint(r.NetProtos, r.TransProto, r.ID, ep, r.Flags, r.NIC)
		p.registered = PortRegistration{ID: r.ID}
	}
}

func (p *EndpointPort) updateListener(s *Stack) {
	var l Listener
	if r := p.registered; p.listening && !p.readShutdown && len(r.NetProtos) != 0 {
		l = NewListener(r.TransProto, r.NetProtos, r.NIC, r.ID.Local)
		if peer := r.ID.Remote.Addr(); peer.IsValid() {
			// A connected endpoint can be registered for both IP versions, but it
			// only gets packets from its peer.
			l.IPv4 = peer.Is4()
			l.IPv6 = peer.Is6()
		}
	}
	p.listener.Update(s, l)
}
