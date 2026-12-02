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
	"context"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// PendingUDPWriteEndpoint restores the send-buffer ownership of a pending UDP
// write.
type PendingUDPWriteEndpoint interface {
	RestorePendingUDPWrite(charge int64) (release func())
}

// UDPWriteResult tracks send-buffer ownership for one UDP GSO write.
//
// +stateify savable
type UDPWriteResult struct {
	// WriteOwner retains the originating endpoint for pending send-buffer
	// ownership independently of transport demux registration.
	WriteOwner PendingUDPWriteEndpoint
	// EndpointStats is the originating endpoint's statistics, preserved across
	// checkpoint and restore.
	EndpointStats *tcpip.TransportEndpointStats
	// SendBufferCharge is the original aggregate's send-buffer charge.
	SendBufferCharge int64
	// OutgoingPacketErrorReported suppresses duplicate IP error accounting for
	// later segments of the same write.
	OutgoingPacketErrorReported atomicbitops.Bool
	// PendingLinkResolutionEvictions suppresses later segments of a write evicted
	// from each pending link-resolution destination.
	//
	// +checklocks:pendingLinkResolutionEvictionsMu
	PendingLinkResolutionEvictions map[pendingLinkResolutionDestination]struct{} `state:".(map[pendingLinkResolutionDestination]struct{})"`
}

// NewUDPWriteResult returns a UDP write result.
func NewUDPWriteResult() *UDPWriteResult {
	return &UDPWriteResult{}
}

// NewUDPWriteResultForEndpointStats returns a UDP write result associated with
// the originating endpoint's stats.
func NewUDPWriteResultForEndpointStats(endpointStats *tcpip.TransportEndpointStats) *UDPWriteResult {
	return &UDPWriteResult{EndpointStats: endpointStats}
}

// pendingLinkResolutionEvicted reports whether the write was evicted from
// destination.
//
// +checklocks:pendingLinkResolutionEvictionsMu
func (r *UDPWriteResult) pendingLinkResolutionEvicted(destination pendingLinkResolutionDestination) bool {
	_, ok := r.PendingLinkResolutionEvictions[destination]
	return ok
}

// markPendingLinkResolutionEvicted marks the write evicted from destination.
//
// +checklocks:pendingLinkResolutionEvictionsMu
func (r *UDPWriteResult) markPendingLinkResolutionEvicted(destination pendingLinkResolutionDestination) {
	if r.PendingLinkResolutionEvictions == nil {
		r.PendingLinkResolutionEvictions = make(map[pendingLinkResolutionDestination]struct{})
	}
	r.PendingLinkResolutionEvictions[destination] = struct{}{}
}

// savePendingLinkResolutionEvictions returns a stable snapshot of the eviction
// tombstones while concurrent queue eviction continues.
func (r *UDPWriteResult) savePendingLinkResolutionEvictions() map[pendingLinkResolutionDestination]struct{} {
	pendingLinkResolutionEvictionsMu.Lock()
	defer pendingLinkResolutionEvictionsMu.Unlock()
	if r.PendingLinkResolutionEvictions == nil {
		return nil
	}
	saved := make(map[pendingLinkResolutionDestination]struct{}, len(r.PendingLinkResolutionEvictions))
	for destination := range r.PendingLinkResolutionEvictions {
		saved[destination] = struct{}{}
	}
	return saved
}

// loadPendingLinkResolutionEvictions restores the saved tombstone snapshot.
func (r *UDPWriteResult) loadPendingLinkResolutionEvictions(_ context.Context, saved map[pendingLinkResolutionDestination]struct{}) {
	pendingLinkResolutionEvictionsMu.Lock()
	defer pendingLinkResolutionEvictionsMu.Unlock()
	for destination := range saved {
		reservePendingLinkResolutionID(destination.id)
	}
	r.PendingLinkResolutionEvictions = saved
}

// ForEachUDPWriteResult calls fn for every UDP write owner carried by pkt.
func ForEachUDPWriteResult(pkt *PacketBuffer, fn func(*UDPWriteResult)) {
	if pkt.GSOOptions.UDPWriteForRead().WriteResult != nil {
		fn(pkt.GSOOptions.UDPWriteForRead().WriteResult)
	}
	for _, result := range pkt.GSOOptions.UDPWriteForRead().AdditionalWriteResults {
		fn(result)
	}
}

// SetUDPEgressMTU captures the selected route's payload and raw full MTUs for
// segmentation and error reporting.
func SetUDPEgressMTU(pkt *PacketBuffer, route *Route) {
	udpWrite := pkt.GSOOptions.UDPWriteForWrite()
	if udpWrite.EgressRoute == route {
		return
	}
	var egressMTU uint32
	fullMTU := route.ConfiguredMTU()
	if route.HasConfiguredMTU() {
		egressMTU = route.MTU()
	} else if !pkt.GSOOptions.UDPWriteForRead().UseDeviceMTU {
		fullMTU = route.FullMTU()
		endpointHeaderSize := route.outgoingNIC.getNetworkEndpoint(route.NetProto()).EndpointHeaderSize()
		if fullMTU < endpointHeaderSize || (route.NetProto() == header.IPv6ProtocolNumber && fullMTU < header.IPv6MinimumMTU) {
			egressMTU = 0
		} else {
			egressMTU = fullMTU - endpointHeaderSize
		}
	} else {
		egressMTU = route.MTU()
	}
	udpWrite.EgressMTU = egressMTU
	udpWrite.EgressFullMTU = fullMTU
	udpWrite.EgressRoute = route
}

// SetUDPMessageTooLongRoute records route and networkMTU for a final-route MTU error on pkt.
func SetUDPMessageTooLongRoute(pkt *PacketBuffer, route *Route, networkMTU uint32) {
	if pkt.TransportProtocolNumber != header.UDPProtocolNumber {
		return
	}
	udpWrite := pkt.GSOOptions.UDPWriteForWrite()
	fullMTU := networkMTU + uint32(len(pkt.NetworkHeader().Slice()))
	if networkMTU == 0 && (udpWrite.EgressFullMTU != 0 || udpWrite.EgressRoute != nil) {
		fullMTU = udpWrite.EgressFullMTU
	}
	if route.HasConfiguredMTU() {
		fullMTU = route.ConfiguredMTU()
	}
	if udpWrite.UseDeviceMTU {
		fullMTU = udpWrite.DeviceMTU
	}
	udpWrite.MessageTooLongRoute = &tcpip.MessageTooLongRoute{
		MTU:                 networkMTU,
		FullMTU:             fullMTU,
		NetworkHeaderLength: uint32(len(pkt.NetworkHeader().Slice())),
		ConfiguredMTU:       route.ConfiguredMTU(),
		DeviceMTU:           udpWrite.DeviceMTU,
		UsesDeviceMTU:       udpWrite.UseDeviceMTU,
		HasConfiguredMTU:    route.HasConfiguredMTU(),
	}
}

// UDPWriteCurrentMemSize returns pkt's independent storage, excluding payload
// represented by the original write's send-buffer charge and all ancestors.
func UDPWriteCurrentMemSize(pkt *PacketBuffer) int {
	charge := pkt.MemSize()
	if HasUDPWriteCharge(pkt) {
		udpWrite := pkt.GSOOptions.UDPWriteForRead()
		if udpWrite.WriteResultPayloadShared || udpWrite.WriteResultParentPayloadShared {
			charge -= int(pkt.Data().Size())
		}
	}
	return charge
}

// HasUDPWriteCharge reports whether pkt carries a nonzero UDP send-buffer charge.
func HasUDPWriteCharge(pkt *PacketBuffer) bool {
	charged := false
	ForEachUDPWriteResult(pkt, func(result *UDPWriteResult) {
		charged = charged || result.SendBufferCharge != 0
	})
	return charged
}

// Submitted records that the network layer accepted the aggregate and increments
// the aggregate's statistics once.
func (r *UDPWriteResult) Submitted(stackStats *tcpip.UDPStats) {
	if stackStats != nil {
		stackStats.PacketsSent.Increment()
	}
	if r.EndpointStats != nil {
		r.EndpointStats.PacketsSent.Increment()
	}
}

// ReportOutgoingPacketError increments the supplied IP error counter at most
// once for this write.
func (r *UDPWriteResult) ReportOutgoingPacketError(increment func()) {
	if !r.OutgoingPacketErrorReported.CompareAndSwap(false, true) {
		return
	}
	increment()
}

// WriteUDPSegments writes every standalone segment through writePacket and
// returns the first transmission error.
func WriteUDPSegments(pkt *PacketBuffer, writePacket func(*PacketBuffer) tcpip.Error) tcpip.Error {
	segments := SegmentUDPGSO(pkt)
	var firstErr tcpip.Error
	for _, segment := range segments {
		err := writePacket(segment)
		segment.DecRef()
		if err == nil {
			continue
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// UDPDataExceedsMTU reports whether one UDP datagram of pkt exceeds
// networkMTU. An aggregate is measured by its largest standalone segment.
func UDPDataExceedsMTU(pkt *PacketBuffer, networkMTU uint32) bool {
	dataSize := pkt.Data().Size()
	if IsUDPGSO(pkt) {
		dataSize = min(dataSize, int(pkt.GSOOptions.MSS))
	}
	return uint32(len(pkt.TransportHeader().Slice())+dataSize) > networkMTU
}

// UDPAnySegmentFitsMTU reports whether at least one standalone segment fits
// networkMTU without fragmentation.
func UDPAnySegmentFitsMTU(pkt *PacketBuffer, networkMTU uint32) bool {
	if !UDPDataExceedsMTU(pkt, networkMTU) {
		return true
	}
	if !IsUDPGSO(pkt) {
		return false
	}
	tailSize := pkt.Data().Size() % int(pkt.GSOOptions.MSS)
	if tailSize == 0 {
		return false
	}
	return uint32(len(pkt.TransportHeader().Slice())+tailSize) <= networkMTU
}

// IsUDPGSO reports whether pkt carries gVisor UDP GSO metadata.
func IsUDPGSO(pkt *PacketBuffer) bool {
	return pkt.TransportProtocolNumber == header.UDPProtocolNumber &&
		pkt.GSOOptions.Type == GSOGvisor &&
		pkt.GSOOptions.MSS != 0
}

// SegmentUDPGSO splits an aggregate UDP packet into standalone datagrams. It
// returns nil when pkt does not need UDP GSO segmentation. Each returned packet
// holds pkt alive so that resources charged to the aggregate are released only
// after every segment is released.
func SegmentUDPGSO(pkt *PacketBuffer) []*PacketBuffer {
	if !IsUDPGSO(pkt) {
		return nil
	}

	networkHeader := pkt.NetworkHeader().Slice()
	transportHeader := pkt.TransportHeader().Slice()
	if len(transportHeader) != header.UDPMinimumSize {
		panic("UDP GSO packet has no complete UDP header")
	}
	payload := pkt.Data().ToBuffer()
	defer payload.Release()
	segmentSize := int(pkt.GSOOptions.MSS)
	reserveHeaderBytes := pkt.AvailableHeaderBytes() + len(networkHeader) + header.UDPMinimumSize
	segmentCount := int((payload.Size() + int64(segmentSize) - 1) / int64(segmentSize))
	if segmentCount == 0 {
		segmentCount = 1
	}
	segments := make([]*PacketBuffer, 0, segmentCount)
	for i := 0; payload.Size() > 0 || i == 0; i++ {
		size := min(segmentSize, int(payload.Size()))
		segment := pkt.Clone()
		segment.buf.Release()
		segment.buf = buffer.Buffer{}
		segment.reserved = 0
		segment.pushed = 0
		segment.consumed = 0
		segment.headers = [numHeaderType]headerInfo{}
		segment.GSOOptions = GSO{
			UDPWrite: &UDPWriteGSO{
				IPv4PMTUDiscoveryWant:       pkt.GSOOptions.UDPWriteForRead().IPv4PMTUDiscoveryWant,
				WriteResult:                 pkt.GSOOptions.UDPWriteForRead().WriteResult,
				AdditionalWriteResults:      pkt.GSOOptions.UDPWriteForRead().AdditionalWriteResults,
				WriteResultPayloadShared:    pkt.GSOOptions.UDPWriteForRead().WriteResultPayloadShared,
				IPv4FragmentSegments:        pkt.GSOOptions.UDPWriteForRead().IPv4FragmentSegments,
				IPv4AllowLocalFragmentation: pkt.GSOOptions.UDPWriteForRead().IPv4AllowLocalFragmentation,
				IPv6AllowLocalFragmentation: pkt.GSOOptions.UDPWriteForRead().IPv6AllowLocalFragmentation,
				UseDeviceMTU:                pkt.GSOOptions.UDPWriteForRead().UseDeviceMTU,
				DeviceMTU:                   pkt.GSOOptions.UDPWriteForRead().DeviceMTU,
				DeviceMTUNICID:              pkt.GSOOptions.UDPWriteForRead().DeviceMTUNICID,
				EgressMTU:                   pkt.GSOOptions.UDPWriteForRead().EgressMTU,
				EgressFullMTU:               pkt.GSOOptions.UDPWriteForRead().EgressFullMTU,
				MessageTooLongRoute:         pkt.GSOOptions.UDPWriteForRead().MessageTooLongRoute,
			},
		}
		segment.GROSegmentSize = 0
		segment.RXChecksumValidated = false
		segment.ReserveHeaderBytes(reserveHeaderBytes)
		segment.Data().ReadFrom(&payload, size)

		udp := header.UDP(segment.TransportHeader().Push(header.UDPMinimumSize))
		copy(udp, transportHeader)
		udp.SetLength(uint16(header.UDPMinimumSize + size))
		segmentNetworkHeader := segment.NetworkHeader().Push(len(networkHeader))
		copy(segmentNetworkHeader, networkHeader)
		switch pkt.NetworkProtocolNumber {
		case header.IPv4ProtocolNumber:
			ip := header.IPv4(segmentNetworkHeader)
			ip.SetTotalLength(uint16(len(segmentNetworkHeader) + header.UDPMinimumSize + size))
			ip.SetID(header.IPv4(networkHeader).ID() + uint16(i))
			if pkt.GSOOptions.UDPWriteForRead().IPv4FragmentSegments {
				ip.SetFlagsFragmentOffset(ip.Flags()&^header.IPv4FlagDontFragment, ip.FragmentOffset())
			}
			ip.SetChecksum(0)
			ip.SetChecksum(^ip.CalculateChecksum())
		case header.IPv6ProtocolNumber:
			ip := header.IPv6(segmentNetworkHeader)
			ip.SetPayloadLength(uint16(len(segmentNetworkHeader) - header.IPv6MinimumSize + header.UDPMinimumSize + size))
		default:
			panic("UDP GSO packet has an unsupported network protocol")
		}
		segment.CalculateTransportChecksum()
		segment.RetainUntilRelease(pkt, true)
		segments = append(segments, segment)
	}
	return segments
}
