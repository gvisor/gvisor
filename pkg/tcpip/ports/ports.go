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

// Package ports provides PortManager that manages allocating, reserving and
// releasing ports.
package ports

import (
	"math"
	"net/netip"
	"strconv"
	"strings"

	"gvisor.dev/gvisor/pkg/rand"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
)

const (
	firstEphemeral = 16000
)

var (
	anyIPAddress = netip.Addr{}
)

// Reservation describes a port reservation.
type Reservation struct {
	// Networks is a list of network protocols to which the reservation
	// applies. Can be IPv4, IPv6, or both.
	Networks []tcpip.NetworkProtocolNumber

	// Transport is the transport protocol to which the reservation applies.
	Transport tcpip.TransportProtocolNumber

	// Local is the local address and port. An invalid address with a nonzero
	// port represents a wildcard binding.
	Local netip.AddrPort

	// Flags describe features of the reservation.
	Flags Flags

	// BindToDevice is the NIC to which the reservation applies.
	BindToDevice tcpip.NICID

	// Dest is the destination address and port.
	Dest netip.AddrPort
}

// +stateify savable
type portDescriptor struct {
	network   tcpip.NetworkProtocolNumber
	transport tcpip.TransportProtocolNumber
	port      uint16
}

// destToCounter maps each destination to the FlagCounter that represents
// endpoints to that destination.
//
// destToCounter is never empty. When it has no elements, it is removed from
// the map that references it.
type destToCounter map[netip.AddrPort]FlagCounter

// intersectionFlags calculates the intersection of flag bit values which affect
// the specified destination.
//
// If no destinations are present, all flag values are returned as there are no
// entries to limit possible flag values of a new entry.
//
// In addition to the intersection, the number of intersecting refs is
// returned.
func (dc destToCounter) intersectionFlags(res Reservation) (BitFlags, int) {
	intersection := FlagMask
	var count int

	for dest, counter := range dc {
		if dest == res.Dest {
			intersection &= counter.SharedFlags()
			count++
			continue
		}
		// Wildcard destinations affect all destinations for TupleOnly.
		if dest.Addr() == anyIPAddress || res.Dest.Addr() == anyIPAddress {
			// Only bitwise and the TupleOnlyFlag.
			intersection &= (^TupleOnlyFlag) | counter.SharedFlags()
			count++
		}
	}

	return intersection, count
}

// deviceToDest maps NICs to destinations for which there are port reservations.
//
// deviceToDest is never empty. When it has no elements, it is removed from the
// map that references it.
type deviceToDest map[tcpip.NICID]destToCounter

// isAvailable checks whether binding is possible by device. If not binding to
// a device, check against all FlagCounters. If binding to a specific device,
// check against the unspecified device and the provided device.
//
// If either of the port reuse flags is enabled on any of the nodes, all nodes
// sharing a port must share at least one reuse flag. This matches Linux's
// behavior.
//
// Reuse flags only apply to a specified port. A port picked for a reservation
// without a port (!portSpecified) must not be in use, whatever its flags.
func (dd deviceToDest) isAvailable(res Reservation, portSpecified bool) bool {
	flagBits := res.Flags.Bits()
	if res.BindToDevice == 0 {
		if !portSpecified {
			return false
		}
		intersection := FlagMask
		for _, dest := range dd {
			flags, count := dest.intersectionFlags(res)
			if count == 0 {
				continue
			}
			intersection &= flags
			if intersection&flagBits == 0 {
				// Can't bind because the (addr,port) was
				// previously bound without reuse.
				return false
			}
		}
		return true
	}

	intersection := FlagMask

	if dests, ok := dd[0]; ok {
		var count int
		intersection, count = dests.intersectionFlags(res)
		if count > 0 {
			if intersection&flagBits == 0 {
				return false
			}
			if !portSpecified {
				return false
			}
		}
	}

	if dests, ok := dd[res.BindToDevice]; ok {
		flags, count := dests.intersectionFlags(res)
		intersection &= flags
		if count > 0 {
			if intersection&flagBits == 0 {
				return false
			}
			if !portSpecified {
				return false
			}
		}
	}

	return true
}

// addrToDevice maps IP addresses to NICs that have port reservations.
type addrToDevice map[netip.Addr]deviceToDest

// isAvailable checks whether an IP address is available to bind to. If the
// address is the "any" address, check all other addresses. Otherwise, just
// check against the "any" address and the provided address.
func (ad addrToDevice) isAvailable(res Reservation, portSpecified bool) bool {
	if res.Local.Addr() == anyIPAddress {
		// If binding to the "any" address then check that there are no
		// conflicts with all addresses.
		for _, devices := range ad {
			if !devices.isAvailable(res, portSpecified) {
				return false
			}
		}
		return true
	}

	// Check that there is no conflict with the "any" address.
	if devices, ok := ad[anyIPAddress]; ok {
		if !devices.isAvailable(res, portSpecified) {
			return false
		}
	}

	// Check that this is no conflict with the provided address.
	if devices, ok := ad[res.Local.Addr()]; ok {
		if !devices.isAvailable(res, portSpecified) {
			return false
		}
	}

	return true
}

// PortManager manages allocating, reserving and releasing ports.
//
// +stateify savable
type PortManager struct {
	// LOCK ORDERING: mu > ephemeralMu.
	mu sync.RWMutex `state:"nosave"`

	// allocatedPorts is a nesting of maps that ultimately map Reservations
	// to FlagCounters describing whether the Reservation is valid and can
	// be reused.
	//
	// mu also protects nested maps reached through allocatedPorts. Their
	// helper receivers have no reference to this PortManager, so checklocks
	// cannot express those helpers' owner-lock precondition.
	//
	// +checklocks:mu
	allocatedPorts map[portDescriptor]addrToDevice

	// +checklocks:mu
	echoIDs map[uint16]FlagCounter

	// +checklocks:mu
	nextEchoID uint16

	ephemeralMu sync.RWMutex `state:"nosave"`

	// +checklocks:ephemeralMu
	firstEphemeral uint16

	// +checklocks:ephemeralMu
	numEphemeral uint16

	// Published masks are immutable. A search can finish on its snapshot
	// without holding ephemeralMu across a caller's port tester.
	// +checklocks:ephemeralMu
	reserved *[1024]uint64
}

// NewPortManager creates new PortManager.
func NewPortManager() *PortManager {
	return &PortManager{
		allocatedPorts: make(map[portDescriptor]addrToDevice),
		firstEphemeral: firstEphemeral,
		numEphemeral:   math.MaxUint16 - firstEphemeral + 1,
	}
}

// PortTester indicates whether the passed in port is suitable. Returning an
// error causes the function to which the PortTester is passed to return that
// error.
type PortTester func(port uint16) (good bool, err tcpip.Error)

// PickEphemeralPort randomly chooses a starting point and iterates over all
// possible ephemeral ports, allowing the caller to decide whether a given port
// is suitable for its needs, and stopping when a port is found or an error
// occurs.
//
// testPort is called synchronously without ephemeralMu held. Locks held by
// the caller remain held during the callback.
//
// +checklocksexclude:pm.ephemeralMu
func (pm *PortManager) PickEphemeralPort(rng rand.RNG, testPort PortTester) (port uint16, err tcpip.Error) {
	pm.ephemeralMu.RLock()
	firstEphemeral := pm.firstEphemeral
	numEphemeral := pm.numEphemeral
	reserved := pm.reserved
	pm.ephemeralMu.RUnlock()
	if reserved != nil {
		test := testPort
		testPort = func(port uint16) (bool, tcpip.Error) {
			if reserved[port/64]&(uint64(1)<<(port%64)) != 0 {
				return false, nil
			}
			return test(port)
		}
	}

	return pickEphemeralPort(rng.Uint32(), firstEphemeral, numEphemeral, testPort)
}

// ReserveICMPEchoID reserves an ICMP echo ID across IPv4 and IPv6 if
// register succeeds. If id is zero, it tries unused IDs until register
// succeeds or returns an error other than tcpip.ErrPortInUse.
//
// register runs with pm.mu held and must not reacquire it.
//
// +checklocksexclude:pm.mu
func (pm *PortManager) ReserveICMPEchoID(rng rand.RNG, id uint16, flags Flags, register func(uint16) tcpip.Error) (uint16, tcpip.Error) {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	if id == 0 {
		ids := pm.echoIDs
		if pm.nextEchoID == 0 {
			pm.nextEchoID = uint16(rng.Uint32()%math.MaxUint16) + 1
		}
		offset := uint32(pm.nextEchoID - 1)
		var err tcpip.Error
		id, err = pickEphemeralPort(offset, 1, math.MaxUint16, func(candidate uint16) (bool, tcpip.Error) {
			if _, used := ids[candidate]; used {
				return false, nil
			}
			err := register(candidate)
			if _, busy := err.(*tcpip.ErrPortInUse); busy {
				return false, nil
			}
			return err == nil, err
		})
		if err != nil {
			return 0, err
		}
		pm.nextEchoID = id%math.MaxUint16 + 1
	} else {
		if counter, used := pm.echoIDs[id]; used && counter.SharedFlags()&flags.Bits() == 0 {
			return 0, &tcpip.ErrPortInUse{}
		}
		if err := register(id); err != nil {
			return 0, err
		}
	}

	if pm.echoIDs == nil {
		pm.echoIDs = make(map[uint16]FlagCounter)
	}
	counter := pm.echoIDs[id]
	counter.AddRef(flags.Bits())
	pm.echoIDs[id] = counter
	return id, nil
}

// UpdateICMPEchoID changes one reservation's reuse flags and updates the
// demultiplexer under the same lock. updateDemux must not reacquire pm.mu.
//
// +checklocksexclude:pm.mu
func (pm *PortManager) UpdateICMPEchoID(id uint16, from, to Flags, updateDemux func()) {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	updateDemux()
	counter := pm.echoIDs[id]
	counter.DropRef(from.Bits())
	counter.AddRef(to.Bits())
	pm.echoIDs[id] = counter
}

// ReleaseICMPEchoID releases one reservation for id with the given flags.
//
// +checklocksexclude:pm.mu
func (pm *PortManager) ReleaseICMPEchoID(id uint16, flags Flags) {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	counter := pm.echoIDs[id]
	counter.DropRef(flags.Bits())
	if counter.TotalRefs() == 0 {
		delete(pm.echoIDs, id)
	} else {
		pm.echoIDs[id] = counter
	}
}

// pickEphemeralPort starts at the offset specified from the FirstEphemeral port
// and iterates over the number of ports specified by count and allows the
// caller to decide whether a given port is suitable for its needs, and stopping
// when a port is found or an error occurs.
func pickEphemeralPort(offset uint32, first, count uint16, testPort PortTester) (port uint16, err tcpip.Error) {
	// This implements Algorithm 1 as per RFC 6056 Section 3.3.1.
	for range count {
		// Reduce the offset before advancing it so a uint32 wrap cannot
		// skip part of the port range.
		offset %= uint32(count)
		port := first + uint16(offset)
		ok, err := testPort(port)
		if err != nil {
			return 0, err
		}

		if ok {
			return port, nil
		}
		offset++
	}

	return 0, &tcpip.ErrNoPortAvailable{}
}

// ReservePort marks a port/IP combination as reserved so that it cannot be
// reserved by another endpoint. If port is zero, ReservePort will search for
// an unreserved ephemeral port and reserve it, returning its value in the
// "port" return value.
//
// An optional PortTester can be passed in which if provided will be used to
// test if the picked port can be used. The function should return true if the
// port is safe to use, false otherwise.
//
// testPort is called synchronously with pm.mu held and must not call methods
// that acquire the same pm.mu.
//
// +checklocksexclude:pm.mu
// +checklocksexclude:pm.ephemeralMu
func (pm *PortManager) ReservePort(rng rand.RNG, res Reservation, testPort PortTester) (reservedPort uint16, err tcpip.Error) {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	// If a port is specified, just try to reserve it for all network
	// protocols.
	if res.Local.Port() != 0 {
		if !pm.reserveSpecificPortLocked(res, true /* portSpecified */) {
			return 0, &tcpip.ErrPortInUse{}
		}
		if testPort != nil {
			ok, err := testPort(res.Local.Port())
			if err != nil {
				pm.releasePortLocked(res)
				return 0, err
			}
			if !ok {
				pm.releasePortLocked(res)
				return 0, &tcpip.ErrPortInUse{}
			}
		}
		return res.Local.Port(), nil
	}

	// A port wasn't specified, so try to find one. PickEphemeralPort calls
	// this callback synchronously with pm.mu still held, but checklocks
	// analyzes passed callbacks without the caller's lock state.
	return pm.PickEphemeralPort(rng, func(p uint16) (bool, tcpip.Error) {
		res.Local = netip.AddrPortFrom(res.Local.Addr(), p)
		if !pm.reserveSpecificPortLocked(res, false /* portSpecified */) { // +checklocksignore
			return false, nil
		}
		if testPort != nil {
			ok, err := testPort(p)
			if err != nil {
				pm.releasePortLocked(res) // +checklocksignore
				return false, err
			}
			if !ok {
				pm.releasePortLocked(res) // +checklocksignore
				return false, nil
			}
		}
		return true, nil
	})
}

// reserveSpecificPortLocked tries to reserve the given port on all given
// protocols.
//
// +checklocks:pm.mu
func (pm *PortManager) reserveSpecificPortLocked(res Reservation, portSpecified bool) bool {
	// Make sure the port is available.
	for _, network := range res.Networks {
		desc := portDescriptor{network, res.Transport, res.Local.Port()}
		if addrs, ok := pm.allocatedPorts[desc]; ok {
			if !addrs.isAvailable(res, portSpecified) {
				return false
			}
		}
	}

	// Reserve port on all network protocols.
	flagBits := res.Flags.Bits()
	dst := res.Dest
	for _, network := range res.Networks {
		desc := portDescriptor{network, res.Transport, res.Local.Port()}
		addrToDev, ok := pm.allocatedPorts[desc]
		if !ok {
			addrToDev = make(addrToDevice)
			pm.allocatedPorts[desc] = addrToDev
		}
		devToDest, ok := addrToDev[res.Local.Addr()]
		if !ok {
			devToDest = make(deviceToDest)
			addrToDev[res.Local.Addr()] = devToDest
		}
		destToCntr := devToDest[res.BindToDevice]
		if destToCntr == nil {
			destToCntr = make(destToCounter)
		}
		counter := destToCntr[dst]
		counter.AddRef(flagBits)
		destToCntr[dst] = counter
		devToDest[res.BindToDevice] = destToCntr
	}

	return true
}

// ReserveTuple adds a port reservation for the tuple on all given protocol.
//
// +checklocksexclude:pm.mu
func (pm *PortManager) ReserveTuple(res Reservation) bool {
	flagBits := res.Flags.Bits()
	dst := res.Dest

	pm.mu.Lock()
	defer pm.mu.Unlock()

	// It is easier to undo the entire reservation, so if we find that the
	// tuple can't be fully added, finish and undo the whole thing.
	undo := false

	// Reserve port on all network protocols.
	for _, network := range res.Networks {
		desc := portDescriptor{network, res.Transport, res.Local.Port()}
		addrToDev, ok := pm.allocatedPorts[desc]
		if !ok {
			addrToDev = make(addrToDevice)
			pm.allocatedPorts[desc] = addrToDev
		}
		devToDest, ok := addrToDev[res.Local.Addr()]
		if !ok {
			devToDest = make(deviceToDest)
			addrToDev[res.Local.Addr()] = devToDest
		}
		destToCntr := devToDest[res.BindToDevice]
		if destToCntr == nil {
			destToCntr = make(destToCounter)
		}

		counter := destToCntr[dst]
		if counter.TotalRefs() != 0 && counter.SharedFlags()&flagBits == 0 {
			// Tuple already exists.
			undo = true
		}
		counter.AddRef(flagBits)
		destToCntr[dst] = counter
		devToDest[res.BindToDevice] = destToCntr
	}

	if undo {
		// releasePortLocked decrements the counts (rather than setting
		// them to zero), so it will undo the incorrect incrementing
		// above.
		pm.releasePortLocked(res)
		return false
	}

	return true
}

// ReleasePort releases the reservation on a port/IP combination so that it can
// be reserved by other endpoints.
//
// +checklocksexclude:pm.mu
func (pm *PortManager) ReleasePort(res Reservation) {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	pm.releasePortLocked(res)
}

// releasePortLocked releases a reservation without dropping the caller's lock.
//
// +checklocks:pm.mu
func (pm *PortManager) releasePortLocked(res Reservation) {
	dst := res.Dest
	for _, network := range res.Networks {
		desc := portDescriptor{network, res.Transport, res.Local.Port()}
		addrToDev, ok := pm.allocatedPorts[desc]
		if !ok {
			continue
		}
		devToDest, ok := addrToDev[res.Local.Addr()]
		if !ok {
			continue
		}
		destToCounter, ok := devToDest[res.BindToDevice]
		if !ok {
			continue
		}
		counter, ok := destToCounter[dst]
		if !ok {
			continue
		}
		counter.DropRef(res.Flags.Bits())
		if counter.TotalRefs() > 0 {
			destToCounter[dst] = counter
			continue
		}
		delete(destToCounter, dst)
		if len(destToCounter) > 0 {
			continue
		}
		delete(devToDest, res.BindToDevice)
		if len(devToDest) > 0 {
			continue
		}
		delete(addrToDev, res.Local.Addr())
		if len(addrToDev) > 0 {
			continue
		}
		delete(pm.allocatedPorts, desc)
	}
}

// SetReservedPorts replaces the port exclusions for automatic bindings.
// The input uses Linux's ip_local_reserved_ports list syntax.
//
// +checklocksexclude:pm.ephemeralMu
func (pm *PortManager) SetReservedPorts(text string) tcpip.Error {
	_, err := pm.WriteReservedPorts(text, 0, int64(len(text)))
	return err
}

// parseReservedPort follows proc_get_long's base detection and 20-byte limit.
// Only a leading zero or 0x selects a non-decimal base, not Go's 0b, 0o or
// underscore syntax. Range checks follow the page-boundary checks below.
func parseReservedPort(text, trailers string) (uint64, string, bool) {
	end := strings.IndexAny(text, trailers)
	if end < 0 {
		end = len(text)
	}
	if end > 20 {
		return 0, "", false
	}
	number := text[:end]
	base := 10
	switch {
	case strings.HasPrefix(number, "0x"), strings.HasPrefix(number, "0X"):
		base = 16
		number = number[2:]
	case strings.HasPrefix(number, "0"):
		base = 8
	}
	port, err := strconv.ParseUint(number, base, 64)
	return port, text[end:], err == nil
}

// WriteReservedPorts applies a prefix of a count-byte ip_local_reserved_ports
// write. Offset zero replaces the bitmap; continuations add to it. As in
// Linux's proc_do_large_bitmap, a truncated entry is left for the next write.
//
// +checklocksexclude:pm.ephemeralMu
func (pm *PortManager) WriteReservedPorts(text string, offset, count int64) (int64, tcpip.Error) {
	truncated := int64(len(text)) < count
	var next *[1024]uint64
	rest := strings.TrimLeft(text, "\n")
	for rest != "" {
		lo, tail, ok := parseReservedPort(rest, "-,\n")
		if !ok {
			return 0, &tcpip.ErrInvalidPortRange{}
		}
		if truncated && len(tail) <= 1 {
			break
		}
		if lo > math.MaxUint16 {
			return 0, &tcpip.ErrInvalidPortRange{}
		}
		hi := lo
		if strings.HasPrefix(tail, "-") {
			hi, tail, ok = parseReservedPort(tail[1:], ",\n\x00")
			if !ok {
				return 0, &tcpip.ErrInvalidPortRange{}
			}
			if truncated && len(tail) == 0 {
				break
			}
			if hi < lo || hi > math.MaxUint16 {
				return 0, &tcpip.ErrInvalidPortRange{}
			}
		}
		if next == nil {
			next = new([1024]uint64)
		}
		for word := lo / 64; word <= hi/64; word++ {
			first := max(lo, word*64) % 64
			last := min(hi, word*64+63) % 64
			next[word] |= (^uint64(0) << first) & (^uint64(0) >> (63 - last))
		}
		rest = tail
		if len(tail) != 0 {
			rest = strings.TrimLeft(tail[1:], "\n")
		}
	}

	consumed := int64(len(text) - len(rest))
	if offset != 0 && next == nil {
		return consumed, nil
	}
	pm.ephemeralMu.Lock()
	if offset != 0 && pm.reserved != nil {
		for i, word := range pm.reserved {
			next[i] |= word
		}
	}
	pm.reserved = next
	pm.ephemeralMu.Unlock()
	return consumed, nil
}

// ReservedPorts returns up to limit bytes of the normalized
// ip_local_reserved_ports list, without a trailing newline.
//
// +checklocksexclude:pm.ephemeralMu
func (pm *PortManager) ReservedPorts(limit int64) []byte {
	if limit <= 0 {
		return nil
	}
	pm.ephemeralMu.RLock()
	mask := pm.reserved
	pm.ephemeralMu.RUnlock()
	if mask == nil {
		return nil
	}
	var result []byte
	for p := 0; p <= math.MaxUint16 && int64(len(result)) < limit; p++ {
		if mask[p/64]&(uint64(1)<<(p%64)) == 0 {
			continue
		}
		if len(result) != 0 {
			result = append(result, ',')
		}
		start := p
		result = strconv.AppendInt(result, int64(start), 10)
		if int64(len(result)) >= limit {
			return result[:limit]
		}
		for p < math.MaxUint16 && mask[(p+1)/64]&(uint64(1)<<((p+1)%64)) != 0 {
			p++
		}
		if p != start {
			result = append(result, '-')
			result = strconv.AppendInt(result, int64(p), 10)
		}
	}
	return result[:min(int64(len(result)), limit)]
}

// PortRange returns the UDP and TCP inclusive range of ephemeral ports used in
// both IPv4 and IPv6.
//
// +checklocksexclude:pm.ephemeralMu
func (pm *PortManager) PortRange() (uint16, uint16) {
	pm.ephemeralMu.RLock()
	defer pm.ephemeralMu.RUnlock()
	return pm.firstEphemeral, pm.firstEphemeral + pm.numEphemeral - 1
}

// SetPortRange sets the UDP and TCP IPv4 and IPv6 ephemeral port range
// (inclusive).
//
// +checklocksexclude:pm.ephemeralMu
func (pm *PortManager) SetPortRange(start uint16, end uint16) tcpip.Error {
	if start > end {
		return &tcpip.ErrInvalidPortRange{}
	}
	pm.ephemeralMu.Lock()
	defer pm.ephemeralMu.Unlock()
	pm.firstEphemeral = start
	pm.numEphemeral = end - start + 1
	return nil
}
