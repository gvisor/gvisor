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
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcpconntrack"
)

const (
	conntrackStatusSeenReply  = 1 << 1
	conntrackStatusAssured    = 1 << 2
	conntrackStatusConfirmed  = 1 << 3
	conntrackStatusDying      = 1 << 9
	conntrackStatusSrcNAT     = 1 << 4
	conntrackStatusDstNAT     = 1 << 5
	conntrackStatusSrcNATDone = 1 << 7
	conntrackStatusDstNATDone = 1 << 8
)

const (
	_ = iota
	conntrackTCPSynSent
	conntrackTCPSynRecv
	conntrackTCPEstablished
	_
	_
	_
	conntrackTCPTimeWait
	conntrackTCPClose
)

// ConntrackTuple is one direction of a tracked connection. For ICMP echo,
// the identifier occupies SrcPort in the original tuple and DstPort in the reply.
type ConntrackTuple struct {
	NetProto   tcpip.NetworkProtocolNumber
	TransProto tcpip.TransportProtocolNumber
	Src        netip.Addr
	Dst        netip.Addr
	SrcPort    uint16
	DstPort    uint16
}

// ConntrackCounters accounts for one direction of a tracked connection.
//
// +stateify savable
type ConntrackCounters struct {
	Packets uint64
	Bytes   uint64
}

// ConntrackSnapshot is a read-only view of a tracked connection.
type ConntrackSnapshot struct {
	ID       uint32
	Original ConntrackTuple
	Reply    ConntrackTuple
	Status   uint32
	Timeout  time.Duration
	TCPState uint8
	Mark     uint32
	Counters [2]ConntrackCounters
}

// ConntrackEntry is a snapshot of one confirmed connection. Its operations
// act on the connection it came from, not on a later reuse of the tuple.
type ConntrackEntry struct {
	ConntrackSnapshot

	conn *conn
}

func tupleOfID(id tupleID) ConntrackTuple {
	return ConntrackTuple{
		NetProto:   id.netProto,
		TransProto: id.transProto,
		Src:        id.srcAddr,
		Dst:        id.dstAddr,
		SrcPort:    id.srcPortOrEchoRequestIdent,
		DstPort:    id.dstPortOrEchoReplyIdent,
	}
}

func (cn *conn) snapshot(now tcpip.MonotonicTime) (ConntrackEntry, bool) {
	cn.mu.RLock()
	reply := cn.reply.tupleID
	sourceManip, destinationManip := cn.sourceManip, cn.destinationManip
	cn.mu.RUnlock()

	cn.stateMu.RLock()
	left := cn.remainingLocked(now)
	dying, udpAssured := cn.dying, cn.udpAssured
	tcpState, replySeen := cn.tcb.State(), cn.replySeen
	mark, counters := cn.mark, cn.counters
	cn.stateMu.RUnlock()

	e := ConntrackEntry{
		ConntrackSnapshot: ConntrackSnapshot{
			ID:       cn.id,
			Original: tupleOfID(cn.original.tupleID),
			Reply:    tupleOfID(reply),
			Timeout:  max(0, left),
			Mark:     mark,
			Counters: counters,
		},
		conn: cn,
	}
	if cn.getFinalizeResult() == finalizeResultSuccess {
		e.Status |= conntrackStatusConfirmed
	}
	if replySeen {
		e.Status |= conntrackStatusSeenReply
	}
	if dying {
		e.Status |= conntrackStatusDying
	}
	if sourceManip.rewritesTuple() {
		e.Status |= conntrackStatusSrcNAT
	}
	if destinationManip.rewritesTuple() {
		e.Status |= conntrackStatusDstNAT
	}
	if sourceManip.rewritesTuple() || sourceManip == manipPerformedNoop {
		e.Status |= conntrackStatusSrcNATDone
	}
	if destinationManip.rewritesTuple() || destinationManip == manipPerformedNoop {
		e.Status |= conntrackStatusDstNATDone
	}
	switch e.Original.TransProto {
	case header.UDPProtocolNumber:
		if udpAssured {
			e.Status |= conntrackStatusAssured
		}
	case header.TCPProtocolNumber:
		switch tcpState {
		case tcpconntrack.ResultConnecting:
			e.TCPState = conntrackTCPSynSent
			if replySeen {
				e.TCPState = conntrackTCPSynRecv
			}
		case tcpconntrack.ResultAlive:
			e.TCPState = conntrackTCPEstablished
			e.Status |= conntrackStatusAssured
		case tcpconntrack.ResultReset:
			e.TCPState = conntrackTCPClose
		case tcpconntrack.ResultClosedByOriginator, tcpconntrack.ResultClosedByResponder:
			e.TCPState = conntrackTCPTimeWait
		}
	}
	return e, !dying && left >= 0
}

const (
	conntrackInfoEstablished = iota
	conntrackInfoRelated
	conntrackInfoNew
	conntrackInfoEstablishedReply
	conntrackInfoRelatedReply
)

type packetConntrack struct {
	tuple       *tuple
	info        uint32
	preAttached bool
}

// PacketConntrack returns the connection and classification visible to the table.
func (pk *PacketBuffer) PacketConntrack(table TableID) (ConntrackSnapshot, uint32, bool) {
	a := pk.logConntrack
	if a.tuple == nil || (table == RawID && !a.preAttached) {
		return ConntrackSnapshot{}, 0, false
	}
	cn := a.tuple.conn
	e, _ := cn.snapshot(cn.ct.clock.NowMonotonic())
	return e.ConntrackSnapshot, a.info, true
}

// ICMPErrorOrigin distinguishes network errors, including REJECT, from errors
// generated by transport delivery.
type ICMPErrorOrigin uint8

const (
	ICMPErrorFromNetwork ICMPErrorOrigin = iota
	ICMPErrorFromTransport
)

// AttachICMPErrorConntrack associates network-generated errors with the reverse
// flow before OUTPUT. Transport errors rely on OUTPUT to look up the quoted tuple.
func (pk *PacketBuffer) AttachICMPErrorConntrack(trigger *PacketBuffer, origin ICMPErrorOrigin) {
	if origin != ICMPErrorFromNetwork {
		return
	}
	t := trigger.logConntrack.tuple
	if t == nil {
		return
	}
	tuple, info := &t.conn.original, uint32(conntrackInfoRelated)
	if !t.reply {
		info = conntrackInfoRelatedReply
		tuple = &t.conn.reply
	}
	pk.logConntrack = packetConntrack{tuple: tuple, info: info, preAttached: true}
}

func (pk *PacketBuffer) conntrackInfo(reply, seenReply bool) uint32 {
	if pk.isConntrackError() {
		if reply {
			return conntrackInfoRelatedReply
		}
		return conntrackInfoRelated
	}
	if reply {
		return conntrackInfoEstablishedReply
	}
	if seenReply {
		return conntrackInfoEstablished
	}
	return conntrackInfoNew
}

func (pk *PacketBuffer) isConntrackError() bool {
	switch pk.TransportProtocolNumber {
	case header.ICMPv4ProtocolNumber:
		h := header.ICMPv4(pk.TransportHeader().Slice())
		if len(h) < header.ICMPv4MinimumSize {
			return false
		}
		switch h.Type() {
		case header.ICMPv4DstUnreachable, header.ICMPv4TimeExceeded,
			header.ICMPv4ParamProblem:
			return true
		}
	case header.ICMPv6ProtocolNumber:
		h := header.ICMPv6(pk.TransportHeader().Slice())
		if len(h) < header.ICMPv6MinimumSize {
			return false
		}
		switch h.Type() {
		case header.ICMPv6DstUnreachable, header.ICMPv6PacketTooBig,
			header.ICMPv6TimeExceeded, header.ICMPv6ParamProblem:
			return true
		}
	}
	return false
}

// TakeCounters returns and clears the counters of the snapshotted connection.
func (e ConntrackEntry) TakeCounters() [2]ConntrackCounters {
	cn := e.conn
	cn.stateMu.Lock()
	defer cn.stateMu.Unlock()
	counters := cn.counters
	cn.counters = [2]ConntrackCounters{}
	return counters
}

// SetMark updates the selected bits of a live connection's mark.
func (e ConntrackEntry) SetMark(mark, mask uint32) bool {
	cn := e.conn
	cn.stateMu.Lock()
	defer cn.stateMu.Unlock()
	if cn.dying || cn.remainingLocked(cn.ct.clock.NowMonotonic()) < 0 {
		return false
	}
	cn.mark = cn.mark&^mask | mark&mask
	return true
}

// Delete expires a live connection. Its tuples are collected by the reaper.
func (e ConntrackEntry) Delete() bool {
	cn := e.conn
	cn.stateMu.Lock()
	defer cn.stateMu.Unlock()
	if cn.dying || cn.remainingLocked(cn.ct.clock.NowMonotonic()) < 0 {
		return false
	}
	cn.dying = true
	return true
}

func (ct *ConnTrack) snapshotBuckets() []bucket {
	ct.mu.RLock()
	defer ct.mu.RUnlock()
	return ct.buckets
}

// ConntrackScan appends the confirmed entries in the next bucket to dst. It
// reports whether more buckets remain and must not be called concurrently.
type ConntrackScan func(dst []ConntrackEntry) (entries []ConntrackEntry, more bool)

// Scanner starts a bucket-at-a-time iteration of original tuples. A connection
// that stays alive for the entire scan is visited exactly once.
func (ct *ConnTrack) Scanner() ConntrackScan {
	buckets := ct.snapshotBuckets()
	next := 0
	var candidates []*conn
	return func(dst []ConntrackEntry) ([]ConntrackEntry, bool) {
		if next >= len(buckets) {
			return dst, false
		}
		bkt := &buckets[next]
		now := ct.clock.NowMonotonic()
		clear(candidates)
		candidates = candidates[:0]
		bkt.mu.RLock()
		for t := bkt.tuples.Front(); t != nil; t = t.Next() {
			if t.reply || t.conn.getFinalizeResult() != finalizeResultSuccess {
				continue
			}
			candidates = append(candidates, t.conn)
		}
		bkt.mu.RUnlock()
		// Snapshot after releasing the bucket lock because NAT takes
		// the connection lock before the bucket lock.
		for _, candidate := range candidates {
			if e, ok := candidate.snapshot(now); ok {
				dst = append(dst, e)
			}
		}
		next++
		return dst, next < len(buckets)
	}
}

// Lookup snapshots the confirmed connection that owns the tuple in either
// direction. An uninitialized table has no connections.
func (ct *ConnTrack) Lookup(t ConntrackTuple) (ConntrackEntry, bool) {
	buckets := ct.snapshotBuckets()
	if len(buckets) == 0 {
		return ConntrackEntry{}, false
	}
	id := tupleID{
		srcAddr:                   t.Src,
		dstAddr:                   t.Dst,
		srcPortOrEchoRequestIdent: t.SrcPort,
		dstPortOrEchoReplyIdent:   t.DstPort,
		transProto:                t.TransProto,
		netProto:                  t.NetProto,
	}
	now := ct.clock.NowMonotonic()
	tup := buckets[ct.bucketWithTableLength(id, len(buckets))].connForTID(id, now)
	if tup == nil || tup.conn.getFinalizeResult() != finalizeResultSuccess {
		return ConntrackEntry{}, false
	}
	return tup.conn.snapshot(now)
}

// ConnTrack returns the legacy iptables connection table.
func (it *IPTables) ConnTrack() *ConnTrack {
	return &it.connections
}
