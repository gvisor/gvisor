// Copyright 2018 The gVisor Authors.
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
	"fmt"
	"net/netip"
	"slices"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/hash/jenkins"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/ports"
)

// +stateify savable
type protocolIDs struct {
	network   tcpip.NetworkProtocolNumber
	transport tcpip.TransportProtocolNumber
}

// transportEndpoints manages all endpoints of a given protocol. It has its own
// mutex so as to reduce interference between protocols.
//
// +stateify savable
type transportEndpoints struct {
	// If mu is locked for several network protocols, the one with the lowest
	// protocol number is locked first.
	mu transportEndpointsRWMutex `state:"nosave"`
	// +checklocks:mu
	endpoints map[TransportEndpointID]*endpointsByNIC
	// rawEndpoints contains endpoints for raw sockets, which receive all
	// traffic of a given protocol regardless of port.
	//
	// +checklocks:mu
	rawEndpoints []RawTransportEndpoint
}

// unregisterEndpoint unregisters the endpoint with the given id such that it
// won't receive any more packets.
func (eps *transportEndpoints) unregisterEndpoint(id TransportEndpointID, ep TransportEndpoint, flags ports.Flags, bindToDevice tcpip.NICID) {
	eps.mu.Lock()
	defer eps.mu.Unlock()
	epsByNIC, ok := eps.endpoints[id]
	if !ok {
		return
	}
	if !epsByNIC.unregisterEndpoint(bindToDevice, ep, flags) {
		return
	}
	delete(eps.endpoints, id)
}

// registeredFlags returns the flags with which an endpoint that has the given id
// and flags is registered.
func registeredFlags(id TransportEndpointID, flags ports.Flags) ports.Flags {
	if id.Remote.Port() != 0 {
		// SO_REUSEPORT only applies to bound/listening endpoints.
		flags.LoadBalanced = false
	}
	return flags
}

// checkEndpoint checks if an endpoint can be registered.
func (eps *transportEndpoints) checkEndpoint(
	id TransportEndpointID,
	flags ports.Flags,
	bindToDevice tcpip.NICID,
) tcpip.Error {
	eps.mu.RLock()
	defer eps.mu.RUnlock()
	return eps.checkEndpointLocked(id, flags, bindToDevice)
}

// checkEndpointLocked implements checkEndpoint.
//
// +checklocksread:eps.mu
func (eps *transportEndpoints) checkEndpointLocked(
	id TransportEndpointID,
	flags ports.Flags,
	bindToDevice tcpip.NICID,
) tcpip.Error {
	epsByNIC, ok := eps.endpoints[id]
	if !ok {
		return nil
	}
	return epsByNIC.checkEndpoint(registeredFlags(id, flags), bindToDevice)
}

// registerEndpointLocked registers an endpoint.
//
// Preconditions: checkEndpointLocked has succeeded with the same arguments since
// the caller locked eps.mu. checklocks cannot express the check.
//
// +checklocks:eps.mu
func (eps *transportEndpoints) registerEndpointLocked(
	d *transportDemuxer,
	protoIDs protocolIDs,
	id TransportEndpointID,
	ep TransportEndpoint,
	flags ports.Flags,
	bindToDevice tcpip.NICID,
) {
	epsByNIC, ok := eps.endpoints[id]
	if !ok {
		epsByNIC = &endpointsByNIC{
			endpoints: make(map[tcpip.NICID]*multiPortEndpoint),
			seed:      d.stack.seed,
		}
		eps.endpoints[id] = epsByNIC
	}

	epsByNIC.mu.Lock()
	defer epsByNIC.mu.Unlock()
	mpep, ok := epsByNIC.endpoints[bindToDevice]
	if !ok {
		mpep = &multiPortEndpoint{
			demux:      d,
			netProto:   protoIDs.network,
			transProto: protoIDs.transport,
		}
		epsByNIC.endpoints[bindToDevice] = mpep
	}
	mpep.endpoints = append(mpep.endpoints, ep)
	mpep.flags.AddRef(registeredFlags(id, flags).Bits() & ports.MultiBindFlagMask)
}

func (eps *transportEndpoints) transportEndpoints() []TransportEndpoint {
	eps.mu.RLock()
	defer eps.mu.RUnlock()
	es := make([]TransportEndpoint, 0, len(eps.endpoints))
	for _, e := range eps.endpoints {
		es = append(es, e.transportEndpoints()...)
	}
	return es
}

// numMatchIDs is the number of IDs that matchID returns for an ID.
const numMatchIDs = 4

// matchID returns the i-th ID that matches id, in descending order of match
// quality.
func matchID(id TransportEndpointID, i int) TransportEndpointID {
	switch i {
	case 0:
		// The id as provided.
	case 1:
		// The id minus the local address.
		id.Local = netip.AddrPortFrom(netip.Addr{}, id.Local.Port())
	case 2:
		// The id minus the remote part.
		id.Remote = netip.AddrPort{}
	case 3:
		// Only the local port.
		id.Local = netip.AddrPortFrom(netip.Addr{}, id.Local.Port())
		id.Remote = netip.AddrPort{}
	default:
		// A formatted message would keep the compiler from inlining matchID.
		panic("match index out of range")
	}
	return id
}

// findAllEndpointsLocked returns all endpointsByNIC in eps that match id, in
// descending order of match quality.
//
// +checklocksread:eps.mu
func (eps *transportEndpoints) findAllEndpointsLocked(id TransportEndpointID) []*endpointsByNIC {
	var matchedEPs []*endpointsByNIC
	for i := 0; i < numMatchIDs; i++ {
		if ep, ok := eps.endpoints[matchID(id, i)]; ok {
			matchedEPs = append(matchedEPs, ep)
		}
	}
	return matchedEPs
}

// +stateify savable
type endpointsByNIC struct {
	// seed is a random secret for a jenkins hash.
	seed uint32

	// LOCK ORDERING: transportEndpoints.mu > mu > Stack.mu.
	mu endpointsByNICRWMutex `state:"nosave"`
	// +checklocks:mu
	endpoints map[tcpip.NICID]*multiPortEndpoint
}

func (epsByNIC *endpointsByNIC) transportEndpoints() []TransportEndpoint {
	epsByNIC.mu.RLock()
	defer epsByNIC.mu.RUnlock()
	var eps []TransportEndpoint
	for _, mpep := range epsByNIC.endpoints {
		eps = append(eps, mpep.endpoints...)
	}
	return eps
}

// deliverRLocked delivers pkt to mpep, which is in epsByNIC. It releases
// epsByNIC.mu.
//
// +checklocksreleaseread:epsByNIC.mu
func (epsByNIC *endpointsByNIC) deliverRLocked(
	mpep *multiPortEndpoint,
	id TransportEndpointID,
	pkt *PacketBuffer,
) {
	// If this is a broadcast or multicast datagram, deliver the datagram to all
	// endpoints bound to the right device.
	if isInboundMulticastOrBroadcast(pkt, id.Local.Addr()) {
		epsByNIC.handlePacketAllRLocked(mpep, id, pkt)
		epsByNIC.mu.RUnlock() // Don't use defer for performance reasons.
		return
	}
	// multiPortEndpoints are guaranteed to have at least one element.
	transEP := epsByNIC.selectEndpointRLocked(mpep, id)
	if queuedProtocol, mustQueue := mpep.demux.queuedProtocols[protocolIDs{mpep.netProto, mpep.transProto}]; mustQueue {
		queuedProtocol.QueuePacket(transEP, id, pkt)
		epsByNIC.mu.RUnlock()
		return
	}
	epsByNIC.mu.RUnlock()

	transEP.HandlePacket(id, pkt)
}

// handleErrorRLocked delivers an error to the transport endpoint in mpep,
// which is in epsByNIC, identified by id. It releases epsByNIC.mu.
//
// +checklocksreleaseread:epsByNIC.mu
func (epsByNIC *endpointsByNIC) handleErrorRLocked(
	mpep *multiPortEndpoint,
	id TransportEndpointID,
	transErr TransportError,
	pkt *PacketBuffer,
) {
	// TODO(eyalsoha): Why don't we look at id to see if this packet needs to
	// broadcast like we are doing with deliverRLocked above?

	// multiPortEndpoints are guaranteed to have at least one element.
	transEP := epsByNIC.selectEndpointRLocked(mpep, id)
	epsByNIC.mu.RUnlock()

	transEP.HandleError(transErr, pkt)
}

func (epsByNIC *endpointsByNIC) checkEndpoint(flags ports.Flags, bindToDevice tcpip.NICID) tcpip.Error {
	epsByNIC.mu.RLock()
	defer epsByNIC.mu.RUnlock()

	multiPortEp, ok := epsByNIC.endpoints[bindToDevice]
	if !ok {
		return nil
	}

	bits := flags.Bits() & ports.MultiBindFlagMask

	if len(multiPortEp.endpoints) != 0 {
		// If it was previously bound, we need to check if we can bind again.
		if multiPortEp.flags.TotalRefs() > 0 && bits&multiPortEp.flags.SharedFlags() == 0 {
			return &tcpip.ErrPortInUse{}
		}
	}

	return nil
}

// unregisterEndpoint returns true if endpointsByNIC has to be unregistered.
func (epsByNIC *endpointsByNIC) unregisterEndpoint(bindToDevice tcpip.NICID, t TransportEndpoint, flags ports.Flags) bool {
	epsByNIC.mu.Lock()
	defer epsByNIC.mu.Unlock()
	multiPortEp, ok := epsByNIC.endpoints[bindToDevice]
	if !ok {
		return false
	}
	for i, endpoint := range multiPortEp.endpoints {
		if endpoint == t {
			multiPortEp.endpoints = slices.Delete(multiPortEp.endpoints, i, i+1)
			multiPortEp.flags.DropRef(flags.Bits() & ports.MultiBindFlagMask)
			break
		}
	}
	if len(multiPortEp.endpoints) == 0 {
		delete(epsByNIC.endpoints, bindToDevice)
	}
	return len(epsByNIC.endpoints) == 0
}

// transportDemuxer demultiplexes packets targeted at a transport endpoint
// (i.e., after they've been parsed by the network layer). It does two levels
// of demultiplexing: first based on the network and transport protocols, then
// based on endpoints IDs. It should only be instantiated via
// newTransportDemuxer.
//
// +stateify savable
type transportDemuxer struct {
	stack *Stack

	// protocol is immutable.
	protocol        map[protocolIDs]*transportEndpoints
	queuedProtocols map[protocolIDs]queuedTransportProtocol
}

// queuedTransportProtocol if supported by a protocol implementation will cause
// the dispatcher to delivery packets to the QueuePacket method instead of
// calling HandlePacket directly on the endpoint.
type queuedTransportProtocol interface {
	QueuePacket(ep TransportEndpoint, id TransportEndpointID, pkt *PacketBuffer)
}

func newTransportDemuxer(stack *Stack) *transportDemuxer {
	d := &transportDemuxer{
		stack:           stack,
		protocol:        make(map[protocolIDs]*transportEndpoints),
		queuedProtocols: make(map[protocolIDs]queuedTransportProtocol),
	}

	// Add each network and transport pair to the demuxer.
	for netProto := range stack.networkProtocols {
		for proto := range stack.transportProtocols {
			protoIDs := protocolIDs{netProto, proto}
			d.protocol[protoIDs] = &transportEndpoints{
				endpoints: make(map[TransportEndpointID]*endpointsByNIC),
			}
			qTransProto, isQueued := (stack.transportProtocols[proto].proto).(queuedTransportProtocol)
			if isQueued {
				d.queuedProtocols[protoIDs] = qTransProto
			}
		}
	}

	return d
}

// endpointForNICLocked returns the endpoints in epsByNIC that get a packet to
// localAddr that arrived on the given NIC. These are the endpoints that are
// bound to that NIC, or else those that are not bound to a device. It returns
// nil if there are neither.
//
// For TCP, endpoints that are bound to another NIC on which the packet counts as
// arrived (see Stack.IsInputNIC) have priority over both. If there are several
// such NICs, the one with the lowest ID gets the packet.
//
// +checklocksread:epsByNIC.mu
func (d *transportDemuxer) endpointForNICLocked(
	epsByNIC *endpointsByNIC,
	protocol tcpip.TransportProtocolNumber,
	nicID tcpip.NICID,
	localAddr netip.Addr,
) *multiPortEndpoint {
	mpep, ok := epsByNIC.endpoints[nicID]
	if !ok {
		mpep, ok = epsByNIC.endpoints[0]
	}
	// If the only endpoints match, no others can have priority.
	if protocol != header.TCPProtocolNumber || (ok && len(epsByNIC.endpoints) == 1) || !d.stack.isLoopbackNIC(nicID) {
		return mpep
	}
	var inputNICID tcpip.NICID
	for id, ep := range epsByNIC.endpoints {
		if id == 0 || id == nicID || (inputNICID != 0 && id > inputNICID) {
			continue
		}
		if d.stack.IsInputNIC(id, nicID, localAddr) {
			inputNICID, mpep = id, ep
		}
	}
	return mpep
}

// checkNetProtos returns ErrNotSupported unless netProtos contains one protocol
// or two different ones.
func checkNetProtos(netProtos []tcpip.NetworkProtocolNumber) tcpip.Error {
	switch len(netProtos) {
	case 1:
		return nil
	case 2:
		if netProtos[0] != netProtos[1] {
			return nil
		}
	}
	return &tcpip.ErrNotSupported{}
}

// registerEndpoint registers the given endpoint with the dispatcher such that
// packets that match the endpoint ID are delivered to it. If it returns an
// error, the endpoint was not registered for any of netProtos at any time, so it
// got no packets. See checkNetProtos for the supported netProtos.
func (d *transportDemuxer) registerEndpoint(
	netProtos []tcpip.NetworkProtocolNumber,
	protocol tcpip.TransportProtocolNumber,
	id TransportEndpointID,
	ep TransportEndpoint,
	flags ports.Flags,
	bindToDevice tcpip.NICID,
) tcpip.Error {
	if err := checkNetProtos(netProtos); err != nil {
		return err
	}
	if len(netProtos) == 1 {
		protoIDs := protocolIDs{netProtos[0], protocol}
		eps, ok := d.protocol[protoIDs]
		if !ok {
			return &tcpip.ErrUnknownProtocol{}
		}

		eps.mu.Lock()
		defer eps.mu.Unlock()
		if err := eps.checkEndpointLocked(id, flags, bindToDevice); err != nil {
			return err
		}
		eps.registerEndpointLocked(d, protoIDs, id, ep, flags, bindToDevice)
		return nil
	}

	firstIDs := protocolIDs{min(netProtos[0], netProtos[1]), protocol}
	secondIDs := protocolIDs{max(netProtos[0], netProtos[1]), protocol}
	first, ok := d.protocol[firstIDs]
	if !ok {
		return &tcpip.ErrUnknownProtocol{}
	}
	second, ok := d.protocol[secondIDs]
	if !ok {
		return &tcpip.ErrUnknownProtocol{}
	}

	// Both stay locked from the checks to the registrations, so that the
	// registrations cannot fail.
	first.mu.NestedLock(transportEndpointsLockFirst)
	defer first.mu.NestedUnlock(transportEndpointsLockFirst)
	second.mu.NestedLock(transportEndpointsLockSecond)
	defer second.mu.NestedUnlock(transportEndpointsLockSecond)
	if err := first.checkEndpointLocked(id, flags, bindToDevice); err != nil {
		return err
	}
	if err := second.checkEndpointLocked(id, flags, bindToDevice); err != nil {
		return err
	}
	first.registerEndpointLocked(d, firstIDs, id, ep, flags, bindToDevice)
	second.registerEndpointLocked(d, secondIDs, id, ep, flags, bindToDevice)
	return nil
}

// checkEndpoint checks if an endpoint can be registered with the dispatcher. See
// checkNetProtos for the supported netProtos.
func (d *transportDemuxer) checkEndpoint(
	netProtos []tcpip.NetworkProtocolNumber,
	protocol tcpip.TransportProtocolNumber,
	id TransportEndpointID,
	flags ports.Flags,
	bindToDevice tcpip.NICID,
) tcpip.Error {
	if err := checkNetProtos(netProtos); err != nil {
		return err
	}
	for _, n := range netProtos {
		eps, ok := d.protocol[protocolIDs{n, protocol}]
		if !ok {
			return &tcpip.ErrUnknownProtocol{}
		}
		if err := eps.checkEndpoint(id, flags, bindToDevice); err != nil {
			return err
		}
	}

	return nil
}

// multiPortEndpoint is a container for TransportEndpoints which are bound to
// the same pair of address and port. endpointsArr always has at least one
// element.
//
// FIXME(gvisor.dev/issue/873): Restore this properly. Currently, we just save
// this to ensure that the underlying endpoints get saved/restored, but not not
// use the restored copy.
//
// +stateify savable
type multiPortEndpoint struct {
	demux      *transportDemuxer
	netProto   tcpip.NetworkProtocolNumber
	transProto tcpip.TransportProtocolNumber

	// flags counts the flags of endpoints.
	//
	// flags has no annotation: it is protected by the mu of the endpointsByNIC
	// that contains this struct, which has no reference to it.
	flags ports.FlagCounter

	// endpoints stores the transport endpoints in the order in which they
	// were bound. This is required for UDP SO_REUSEADDR.
	//
	// endpoints has no annotation: it is protected by the mu of the
	// endpointsByNIC that contains this struct, which has no reference to it.
	endpoints []TransportEndpoint
}

// reciprocalScale scales a value into range [0, n).
//
// This is similar to val % n, but faster.
// See http://lemire.me/blog/2016/06/27/a-fast-alternative-to-the-modulo-reduction/
func reciprocalScale(val, n uint32) uint32 {
	return uint32((uint64(val) * uint64(n)) >> 32)
}

// selectEndpointRLocked calculates a hash of destination and source addresses and
// ports then uses it to select a socket. In this case, all packets from one
// address will be sent to same endpoint. mpep is in epsByNIC.
//
// +checklocksread:epsByNIC.mu
func (epsByNIC *endpointsByNIC) selectEndpointRLocked(
	mpep *multiPortEndpoint,
	id TransportEndpointID,
) TransportEndpoint {
	if len(mpep.endpoints) == 1 {
		return mpep.endpoints[0]
	}

	if mpep.flags.SharedFlags().ToFlags().Effective().MostRecent {
		return mpep.endpoints[len(mpep.endpoints)-1]
	}

	payload := []byte{
		byte(id.Local.Port()),
		byte(id.Local.Port() >> 8),
		byte(id.Remote.Port()),
		byte(id.Remote.Port() >> 8),
	}

	h := jenkins.Sum32(epsByNIC.seed)
	h.Write(payload)
	h.Write(id.Local.Addr().AsSlice())
	h.Write(id.Remote.Addr().AsSlice())
	hash := h.Sum32()

	idx := reciprocalScale(hash, uint32(len(mpep.endpoints)))
	return mpep.endpoints[idx]
}

// handlePacketAllRLocked delivers pkt to all endpoints in mpep, which is in
// epsByNIC.
//
// +checklocksread:epsByNIC.mu
func (epsByNIC *endpointsByNIC) handlePacketAllRLocked(
	mpep *multiPortEndpoint,
	id TransportEndpointID,
	pkt *PacketBuffer,
) {
	queuedProtocol, mustQueue := mpep.demux.queuedProtocols[protocolIDs{mpep.netProto, mpep.transProto}]
	// HandlePacket may modify pkt, so each endpoint needs
	// its own copy except for the final one.
	for _, endpoint := range mpep.endpoints[:len(mpep.endpoints)-1] {
		clone := pkt.Clone()
		if mustQueue {
			queuedProtocol.QueuePacket(endpoint, id, clone)
		} else {
			endpoint.HandlePacket(id, clone)
		}
		clone.DecRef()
	}
	if endpoint := mpep.endpoints[len(mpep.endpoints)-1]; mustQueue {
		queuedProtocol.QueuePacket(endpoint, id, pkt)
	} else {
		endpoint.HandlePacket(id, pkt)
	}
}

// unregisterEndpoint unregisters the endpoint with the given id such that it
// won't receive any more packets.
func (d *transportDemuxer) unregisterEndpoint(netProtos []tcpip.NetworkProtocolNumber, protocol tcpip.TransportProtocolNumber, id TransportEndpointID, ep TransportEndpoint, flags ports.Flags, bindToDevice tcpip.NICID) {
	for _, n := range netProtos {
		if eps, ok := d.protocol[protocolIDs{n, protocol}]; ok {
			eps.unregisterEndpoint(id, ep, registeredFlags(id, flags), bindToDevice)
		}
	}
}

// deliverPacket attempts to find one or more matching transport endpoints, and
// then, if matches are found, delivers the packet to them. Returns true if
// the packet no longer needs to be handled.
func (d *transportDemuxer) deliverPacket(protocol tcpip.TransportProtocolNumber, pkt *PacketBuffer, id TransportEndpointID) bool {
	eps, ok := d.protocol[protocolIDs{pkt.NetworkProtocolNumber, protocol}]
	if !ok {
		return false
	}

	// If the packet is a UDP broadcast or multicast, then find all matching
	// transport endpoints.
	if protocol == header.UDPProtocolNumber && isInboundMulticastOrBroadcast(pkt, id.Local.Addr()) {
		eps.mu.RLock()
		destEPs := eps.findAllEndpointsLocked(id)
		eps.mu.RUnlock()
		// Fail if we didn't find at least one matching transport endpoint.
		if len(destEPs) == 0 {
			d.stack.stats.UDP.UnknownPortErrors.Increment()
			return false
		}
		// Delivery may modify the packet, so each endpoint needs its own copy
		// except for the final one.
		for i, ep := range destEPs {
			p := pkt
			if i != len(destEPs)-1 {
				p = pkt.Clone()
			}
			ep.mu.RLock()
			if mpep := d.endpointForNICLocked(ep, protocol, pkt.NICID, id.Local.Addr()); mpep != nil {
				ep.deliverRLocked(mpep, id, p)
			} else {
				ep.mu.RUnlock()
			}
			if p != pkt {
				p.DecRef()
			}
		}
		return true
	}

	// If the packet is a TCP packet with a unspecified source or non-unicast
	// destination address, then do nothing further and instruct the caller to do
	// the same. The network layer handles address validation for specified source
	// addresses.
	if protocol == header.TCPProtocolNumber && (!isSpecified(id.Local.Addr()) || !isSpecified(id.Remote.Addr()) || isInboundMulticastOrBroadcast(pkt, id.Local.Addr())) {
		// TCP can only be used to communicate between a single source and a
		// single destination; the addresses must be unicast.e
		d.stack.stats.TCP.InvalidSegmentsReceived.Increment()
		return true
	}

	// Deliver to the most specific match that has an endpoint for the NIC.
	eps.mu.RLock()
	for i := 0; i < numMatchIDs; i++ {
		ep, ok := eps.endpoints[matchID(id, i)]
		if !ok {
			continue
		}
		// Lock ep before releasing eps.mu, so that an unregistration cannot
		// remove ep's endpoints between the lookup and the delivery. Writers
		// of ep.mu hold eps.mu, so this never waits.
		ep.mu.RLock()
		if mpep := d.endpointForNICLocked(ep, protocol, pkt.NICID, id.Local.Addr()); mpep != nil {
			eps.mu.RUnlock()
			ep.deliverRLocked(mpep, id, pkt)
			return true
		}
		ep.mu.RUnlock()
	}
	eps.mu.RUnlock()
	if protocol == header.UDPProtocolNumber {
		d.stack.stats.UDP.UnknownPortErrors.Increment()
	}
	return false
}

// deliverRawPacket attempts to deliver the given packet and returns whether it
// was delivered successfully.
func (d *transportDemuxer) deliverRawPacket(protocol tcpip.TransportProtocolNumber, pkt *PacketBuffer) bool {
	eps, ok := d.protocol[protocolIDs{pkt.NetworkProtocolNumber, protocol}]
	if !ok {
		return false
	}

	// As in net/ipv4/ip_input.c:ip_local_deliver, attempt to deliver via
	// raw endpoint first. If there are multiple raw endpoints, they all
	// receive the packet.
	eps.mu.RLock()
	// Copy the list of raw endpoints to avoid packet handling under lock.
	var rawEPs []RawTransportEndpoint
	if n := len(eps.rawEndpoints); n != 0 {
		rawEPs = make([]RawTransportEndpoint, n)
		if m := copy(rawEPs, eps.rawEndpoints); m != n {
			panic(fmt.Sprintf("unexpected copy = %d, want %d", m, n))
		}
	}
	eps.mu.RUnlock()
	for _, rawEP := range rawEPs {
		// Each endpoint gets its own copy of the packet for the sake
		// of save/restore.
		clone := pkt.Clone()
		rawEP.HandlePacket(clone)
		clone.DecRef()
	}

	return len(rawEPs) != 0
}

// deliverError attempts to deliver the given error to the appropriate transport
// endpoint.
//
// Returns true if the error was delivered.
func (d *transportDemuxer) deliverError(n *nic, net tcpip.NetworkProtocolNumber, trans tcpip.TransportProtocolNumber, transErr TransportError, pkt *PacketBuffer, id TransportEndpointID) bool {
	eps, ok := d.protocol[protocolIDs{net, trans}]
	if !ok {
		return false
	}

	matches := numMatchIDs
	if trans == header.TCPProtocolNumber {
		// A TCP error is about one connection, so it does not go to a less
		// specific endpoint, such as a listener.
		matches = 1
	}
	// See deliverPacket.
	eps.mu.RLock()
	for i := 0; i < matches; i++ {
		ep, ok := eps.endpoints[matchID(id, i)]
		if !ok {
			continue
		}
		ep.mu.RLock()
		if mpep := d.endpointForNICLocked(ep, trans, n.ID(), id.Local.Addr()); mpep != nil {
			eps.mu.RUnlock()
			ep.handleErrorRLocked(mpep, id, transErr, pkt)
			return true
		}
		ep.mu.RUnlock()
	}
	eps.mu.RUnlock()
	return false
}

// findTransportEndpoint find a single endpoint that most closely matches the provided id.
func (d *transportDemuxer) findTransportEndpoint(netProto tcpip.NetworkProtocolNumber, transProto tcpip.TransportProtocolNumber, id TransportEndpointID, nicID tcpip.NICID) TransportEndpoint {
	eps, ok := d.protocol[protocolIDs{netProto, transProto}]
	if !ok {
		return nil
	}

	eps.mu.RLock()
	for i := 0; i < numMatchIDs; i++ {
		epsByNIC, ok := eps.endpoints[matchID(id, i)]
		if !ok {
			continue
		}
		epsByNIC.mu.RLock()
		if mpep := d.endpointForNICLocked(epsByNIC, transProto, nicID, id.Local.Addr()); mpep != nil {
			eps.mu.RUnlock()
			ep := epsByNIC.selectEndpointRLocked(mpep, id)
			epsByNIC.mu.RUnlock()
			return ep
		}
		epsByNIC.mu.RUnlock()
	}
	eps.mu.RUnlock()
	return nil
}

// registerRawEndpoint registers the given endpoint with the dispatcher such
// that packets of the appropriate protocol are delivered to it. A single
// packet can be sent to one or more raw endpoints along with a non-raw
// endpoint.
func (d *transportDemuxer) registerRawEndpoint(netProto tcpip.NetworkProtocolNumber, transProto tcpip.TransportProtocolNumber, ep RawTransportEndpoint) tcpip.Error {
	eps, ok := d.protocol[protocolIDs{netProto, transProto}]
	if !ok {
		return &tcpip.ErrNotSupported{}
	}

	eps.mu.Lock()
	eps.rawEndpoints = append(eps.rawEndpoints, ep)
	eps.mu.Unlock()

	return nil
}

// unregisterRawEndpoint unregisters the raw endpoint for the given transport
// protocol such that it won't receive any more packets.
func (d *transportDemuxer) unregisterRawEndpoint(netProto tcpip.NetworkProtocolNumber, transProto tcpip.TransportProtocolNumber, ep RawTransportEndpoint) {
	eps, ok := d.protocol[protocolIDs{netProto, transProto}]
	if !ok {
		panic(fmt.Errorf("tried to unregister endpoint with unsupported network and transport protocol pair: %d, %d", netProto, transProto))
	}

	eps.mu.Lock()
	for i, rawEP := range eps.rawEndpoints {
		if rawEP == ep {
			lastIdx := len(eps.rawEndpoints) - 1
			eps.rawEndpoints[i] = eps.rawEndpoints[lastIdx]
			eps.rawEndpoints[lastIdx] = nil
			eps.rawEndpoints = eps.rawEndpoints[:lastIdx]
			break
		}
	}
	eps.mu.Unlock()
}

func isInboundMulticastOrBroadcast(pkt *PacketBuffer, localAddr netip.Addr) bool {
	return pkt.NetworkPacketInfo.LocalAddressBroadcast || header.IsV4MulticastAddress(localAddr) || header.IsV6MulticastAddress(localAddr)
}

func isSpecified(addr netip.Addr) bool {
	return addr.IsValid() && !addr.IsUnspecified()
}
