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
)

const (
	conntrackStatusExpected     = 1 << 0
	conntrackStatusSeenReply    = 1 << 1
	conntrackStatusAssured      = 1 << 2
	conntrackStatusConfirmed    = 1 << 3
	conntrackStatusSrcNAT       = 1 << 4
	conntrackStatusDstNAT       = 1 << 5
	conntrackStatusSrcNATDone   = 1 << 7
	conntrackStatusDstNATDone   = 1 << 8
	conntrackStatusDying        = 1 << 9
	conntrackStatusFixedTimeout = 1 << 10
	conntrackStatusHelper       = 1 << 13
)

const (
	conntrackTCPNone = iota
	conntrackTCPSynSent
	conntrackTCPSynRecv
	conntrackTCPEstablished
	conntrackTCPFinWait
	conntrackTCPCloseWait
	conntrackTCPLastAck
	conntrackTCPTimeWait
	conntrackTCPClose
	conntrackTCPSynSent2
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

const conntrackTCPWindowScale = 1

// ConntrackTCPInfo records TCP protocol state by conntrack direction.
//
// +stateify savable
type ConntrackTCPInfo struct {
	State       uint8
	WindowScale [2]uint8
	Flags       [2]uint8
}

// ConntrackEntry is a snapshot of one confirmed connection. Its operations
// act on the connection it came from, not on a later reuse of the tuple.
type ConntrackEntry struct {
	ID       uint32
	Original ConntrackTuple
	Reply    ConntrackTuple
	Status   uint32
	Timeout  time.Duration
	TCP      ConntrackTCPInfo
	Mark     uint32
	Counters [2]ConntrackCounters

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
	if cn.dying || left < 0 {
		cn.stateMu.RUnlock()
		return ConntrackEntry{}, false
	}
	info, status := cn.tcpInfo, cn.status
	mark, counters := cn.mark, cn.counters
	cn.stateMu.RUnlock()

	e := ConntrackEntry{
		ID:       cn.id,
		Original: tupleOfID(cn.original.tupleID),
		Reply:    tupleOfID(reply),
		Status:   conntrackStatusConfirmed | status,
		Timeout:  left,
		TCP:      info,
		Mark:     mark,
		Counters: counters,
		conn:     cn,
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
	return e, true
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

// ConntrackUpdate describes changes to an existing connection. A nil
// pointer leaves its field unchanged. Mark and mask are applied as in
// ctnetlink_change_mark: clear the masked bits, then XOR the value.
type ConntrackUpdate struct {
	Timeout  *time.Duration
	Status   *uint32
	TCP      *ConntrackTCPUpdate
	Mark     uint32
	MarkMask uint32
}

// ConntrackTCPUpdate describes the TCP fields supplied by userspace.
type ConntrackTCPUpdate struct {
	State       *uint8
	WindowScale [2]*uint8
	Flags       [2]uint8
	FlagsMask   [2]uint8
}

// Update applies changes in ctnetlink order. A failure changing status
// does not roll back a successful timeout change.
func (e ConntrackEntry) Update(u ConntrackUpdate) tcpip.Error {
	cn := e.conn
	cn.stateMu.Lock()
	defer cn.stateMu.Unlock()
	now := cn.ct.clock.NowMonotonic()
	if cn.dying || cn.remainingLocked(now) < 0 {
		return &tcpip.ErrNoSuchFile{}
	}
	if u.Timeout != nil {
		if cn.status&conntrackStatusFixedTimeout != 0 {
			return &tcpip.ErrNotPermitted{}
		}
		cn.expiresAt = now.Add(*u.Timeout)
		if *u.Timeout == 0 {
			cn.dying = true
		}
	}
	if u.Status != nil {
		const immutable = conntrackStatusExpected | conntrackStatusConfirmed | conntrackStatusDying
		const sticky = conntrackStatusSeenReply | conntrackStatusAssured
		if *u.Status&immutable != conntrackStatusConfirmed || cn.status&sticky&^*u.Status != 0 {
			return &tcpip.ErrEndpointBusy{}
		}
		cn.status |= *u.Status & (sticky | conntrackStatusFixedTimeout | conntrackStatusHelper)
	}
	if u.TCP != nil {
		cn.updateTCPInfoLocked(u.TCP)
	}
	cn.mark = cn.mark&^u.MarkMask ^ u.Mark
	return nil
}

// +checklocks:cn.stateMu
func (cn *conn) updateTCPInfoLocked(u *ConntrackTCPUpdate) {
	info := &cn.tcpInfo
	if u.State != nil && info.State != *u.State {
		cn.setTCPStateLocked(*u.State)
	}
	for i, mask := range u.FlagsMask {
		info.Flags[i] = info.Flags[i]&^mask | u.Flags[i]&mask
	}
	if u.WindowScale[0] != nil && u.WindowScale[1] != nil && info.Flags[0]&info.Flags[1]&conntrackTCPWindowScale != 0 {
		info.WindowScale = [2]uint8{*u.WindowScale[0], *u.WindowScale[1]}
		cn.tcb.SetWindowScale(info.WindowScale[0], info.WindowScale[1])
	}
}

// Delete expires a live connection. Its tuples are collected by the reaper.
func (e ConntrackEntry) Delete() bool {
	return e.DeleteIfMatch(ConntrackMatch{})
}

// ConntrackMatch selects the mutable attributes of confirmed connections.
type ConntrackMatch struct {
	Mark, MarkMask     uint32
	Status, StatusMask uint32
}

// Matches reports whether the masked values equal the selectors.
func (m ConntrackMatch) Matches(mark, status uint32) bool {
	return mark&m.MarkMask == m.Mark && status&m.StatusMask == m.Status
}

// DeleteIfMatch checks the live mark and status under the expiry lock.
func (e ConntrackEntry) DeleteIfMatch(m ConntrackMatch) bool {
	cn := e.conn
	cn.stateMu.Lock()
	defer cn.stateMu.Unlock()
	if cn.dying || !m.Matches(cn.mark, e.Status|cn.status) || cn.remainingLocked(cn.ct.clock.NowMonotonic()) < 0 {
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
