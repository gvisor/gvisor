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

package tcp

import (
	"sort"

	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
)

// sentIndex lists the segments of the write list that carry data and have
// been sent, in sequence order, with a running count of their pieces of up to
// SMSS bytes. SACK loss recovery counts and searches these segments on every
// ACK; the index answers in a few binary searches where the write list would
// have to be walked.
//
// The index is a cache of the write list. A new segment is appended when it
// is sent and the first is dropped when it is acknowledged. Any other change
// to a sent segment invalidates the index, and it is rebuilt from the write
// list when next used. SetPipe and NextSeg walk the write list, as they did
// before the index, in the cases that it does not cover.
type sentIndex struct {
	// segs[head:] are the indexed segments.
	segs []*segment
	head int

	// ords[i] is the number of pieces in the segments before segs[i], from
	// an arbitrary origin. len(ords) == len(segs).
	ords []uint64

	// pieces is the number of pieces in segs[head:], and big the number of
	// those segments that are larger than smss.
	pieces uint64
	big    int

	// end is the sequence number after the last indexed segment, and smss
	// the piece size, as they were when the index was last updated.
	end  seqnum.Value
	smss seqnum.Size

	valid bool

	// off is set when a sent segment was given a new sequence number, after
	// which the write list is no longer in sequence order. The index is
	// not used from then on.
	off bool
}

// sentIndexKeep is the number of segments whose space an empty index keeps.
const sentIndexKeep = 1024

// invalidate drops the index. It holds no segment afterwards.
func (x *sentIndex) invalidate() {
	clear(x.segs)
	x.segs, x.ords, x.head, x.pieces, x.big, x.valid = x.segs[:0], x.ords[:0], 0, 0, 0, false
	if cap(x.segs) > sentIndexKeep && x.off {
		x.segs, x.ords = nil, nil
	}
}

// len returns the number of indexed segments.
func (x *sentIndex) len() int {
	return len(x.segs) - x.head
}

// at returns the i-th indexed segment.
func (x *sentIndex) at(i int) *segment {
	return x.segs[x.head+i]
}

// piecesOf returns the number of pieces of up to smss bytes in size bytes.
func piecesOf(size int, smss seqnum.Size) uint64 {
	return uint64((seqnum.Size(size) + smss - 1) / smss)
}

// add appends seg, which follows the last indexed segment.
func (x *sentIndex) add(seg *segment) {
	size := seqnum.Size(seg.payloadSize())
	n := uint64((size + x.smss - 1) / x.smss)
	x.ords = append(x.ords, x.ordEnd())
	x.segs = append(x.segs, seg)
	x.pieces += n
	if n > 1 {
		x.big++
	}
	x.end = seg.sequenceNumber.Add(size)
}

// ordEnd returns the ordinal after the last piece.
func (x *sentIndex) ordEnd() uint64 {
	if x.len() == 0 {
		return 0
	}
	return x.ords[x.head] + x.pieces
}

// removeFront drops the first indexed segment.
func (x *sentIndex) removeFront() {
	// The pieces of the first segment, as counted when it was added.
	n := x.pieces
	if x.head+1 < len(x.ords) {
		n = x.ords[x.head+1] - x.ords[x.head]
	}
	x.pieces -= n
	if n > 1 {
		// Only a segment larger than smss has more than one piece.
		x.big--
	}
	x.segs[x.head] = nil
	x.head++
	if x.head == len(x.segs) {
		x.segs, x.ords, x.head = x.segs[:0], x.ords[:0], 0
		if cap(x.segs) > sentIndexKeep {
			// Do not keep the memory of a large window for the rest of
			// the connection.
			x.segs, x.ords = nil, nil
		}
	} else if x.head >= 64 && x.head >= len(x.segs)/2 {
		n := copy(x.segs, x.segs[x.head:])
		clear(x.segs[n:])
		x.segs = x.segs[:n]
		x.ords = x.ords[:copy(x.ords, x.ords[x.head:])]
		x.head = 0
	}
}

// firstFrom returns the number of indexed segments that start before seq,
// which is the position of the first that starts at or after it.
func (x *sentIndex) firstFrom(seq seqnum.Value) int {
	segs := x.segs[x.head:]
	return sort.Search(len(segs), func(i int) bool {
		return !segs[i].sequenceNumber.LessThan(seq)
	})
}

// startBefore returns the number of pieces that start before seq.
func (x *sentIndex) startBefore(seq seqnum.Value) uint64 {
	i := x.firstFrom(seq)
	if i == 0 {
		return 0
	}
	// The last segment that starts before seq.
	seg := x.at(i - 1)
	n := piecesOf(int(seg.sequenceNumber.Size(seq)), x.smss)
	if k := piecesOf(seg.payloadSize(), x.smss); n > k {
		n = k
	}
	return x.ords[x.head+i-1] - x.ords[x.head] + n
}

// endBy returns the number of pieces that end at or before seq.
func (x *sentIndex) endBy(seq seqnum.Value) uint64 {
	i := x.firstFrom(seq)
	if i == 0 {
		return 0
	}
	seg := x.at(i - 1)
	var n uint64
	if size := seqnum.Size(seg.payloadSize()); seg.sequenceNumber.Add(size).LessThanEq(seq) {
		n = piecesOf(seg.payloadSize(), x.smss)
	} else {
		n = uint64(seg.sequenceNumber.Size(seq) / x.smss)
	}
	return x.ords[x.head+i-1] - x.ords[x.head] + n
}

// within returns the number of pieces that lie entirely in [start, end).
func (x *sentIndex) within(start, end seqnum.Value) uint64 {
	a, b := x.startBefore(start), x.endBy(end)
	if b <= a {
		return 0
	}
	return b - a
}

// sentSegments returns the index of the write list, rebuilding it if a
// change to the write list invalidated it.
//
// +checklocks:s.ep.mu
func (s *sender) sentSegments() *sentIndex {
	x := &s.sent
	smss := seqnum.Size(s.ep.scoreboard.SMSS())
	if x.valid && x.smss == smss {
		// Sending and acknowledging keep the index in step with the write
		// list. These checks cost nothing and catch a change that did not.
		if n := x.len(); n == 0 {
			if f := s.writeList.Front(); f == nil || !s.isIndexable(f) {
				return x
			}
		} else if last := x.at(n - 1); x.at(0) == s.writeList.Front() && last.sequenceNumber.LessThan(s.SndNxt) {
			if next := last.Next(); next == nil || !s.isIndexable(next) {
				return x
			}
		}
	}
	x.invalidate()
	x.smss = smss
	for seg := s.writeList.Front(); seg != nil && s.isIndexable(seg); seg = seg.Next() {
		x.add(seg)
	}
	x.valid = true
	return x
}

// isIndexable returns whether seg carries data and has been sent.
//
// +checklocks:s.ep.mu
func (s *sender) isIndexable(seg *segment) bool {
	return seg.payloadSize() != 0 && s.isAssignedSequenceNumber(seg) && seg.sequenceNumber.LessThan(s.SndNxt)
}

// sentIndexAdd records that seg, the segment after the last sent one, was
// sent for the first time.
//
// +checklocks:s.ep.mu
func (s *sender) sentIndexAdd(seg *segment) {
	if x := &s.sent; x.valid {
		if seg.payloadSize() == 0 {
			// A FIN. It follows the data and is not indexed.
			return
		}
		if (x.len() != 0 && x.end != seg.sequenceNumber) || (x.len() == 0 && s.writeList.Front() != seg) {
			x.invalidate()
			return
		}
		x.add(seg)
	}
}

// sentIndexRemove records that seg is about to leave the write list.
//
// +checklocks:s.ep.mu
func (s *sender) sentIndexRemove(seg *segment) {
	x := &s.sent
	if !x.valid || x.len() == 0 {
		return
	}
	if x.at(0) == seg {
		x.removeFront()
		return
	}
	if !s.isAssignedSequenceNumber(seg) {
		// Never sent, as a segment merged into the one before it.
		return
	}
	if i := x.firstFrom(seg.sequenceNumber); i < x.len() && x.at(i) == seg {
		x.invalidate()
	}
}

// sentIndexChanged records that seg changed size or sequence number.
//
// +checklocks:s.ep.mu
func (s *sender) sentIndexChanged(seg *segment) {
	if x := &s.sent; x.valid && x.len() != 0 && s.isAssignedSequenceNumber(seg) && seg.sequenceNumber.LessThan(s.SndNxt) {
		x.invalidate()
	}
}

// sackedRanges returns the SACKed ranges in sequence order. The result is
// valid until the next call.
//
// ok is whether every range has data and lies wholly above the one before it.
// The scoreboard merges the ranges that it is given, but it also takes a
// range that ends at or before its start, which a peer can send. The index
// is not used with such ranges.
//
// +checklocks:s.ep.mu
func (s *sender) sackedRanges() (ranges []header.SACKBlock, ok bool) {
	ranges, ok = s.sackRanges[:0], true
	if r := s.ep.scoreboard.ranges; r != nil {
		r.Ascend(func(b header.SACKBlock) bool {
			if !b.Start.LessThan(b.End) || (len(ranges) != 0 && !ranges[len(ranges)-1].End.LessThan(b.Start)) {
				ok = false
			}
			ranges = append(ranges, b)
			return true
		})
	}
	s.sackRanges = ranges
	return ranges, ok
}

// lostBelow returns the position in ranges of the highest range below whose
// start SACKScoreboard.IsRangeLost holds for every sequence number that is
// not SACKed, or -1 if it holds for none.
//
// IsRangeLost counts the ranges that start at or above a sequence number and
// their bytes, so it holds below the start of the highest range that, with
// the ranges above it, reaches a threshold.
func lostBelow(ranges []header.SACKBlock, smss seqnum.Size) int {
	var bytes seqnum.Size
	for k := len(ranges) - 1; k >= 0; k-- {
		bytes += ranges[k].Start.Size(ranges[k].End)
		if len(ranges)-k >= nDupAckThreshold || bytes > (nDupAckThreshold-1)*smss {
			return k
		}
	}
	return -1
}

// pipe returns what SetPipe() of RFC 6675 computes, in pieces of up to SMSS
// bytes: for each piece of sent data that is not SACKed, one if it is not
// lost and one more if its segment starts at or below HighRxt. It returns
// what pipeWalk returns.
//
// +checklocks:s.ep.mu
func (s *sender) pipe() int {
	x := s.sentSegments()
	ranges, ok := s.sackedRanges()
	if !ok || x.off {
		return s.pipeWalk()
	}
	n := x.len()
	if n == 0 {
		return 0
	}

	// (a) Pieces that are not SACKed and not lost: those that start at or
	// above the start of ranges[lost] and are not inside a range. A piece
	// that starts inside a range and ends beyond it is not SACKed, and
	// IsRangeLost judges it from the end of that range.
	first := 0
	notLost := x.pieces
	if lost := lostBelow(ranges, x.smss); lost >= 0 {
		first = lost
		notLost -= x.startBefore(ranges[lost].Start)
	}
	for _, r := range ranges[first:] {
		notLost -= x.within(r.Start, r.End)
	}

	// (b) Pieces that are not SACKed in segments that start at or below
	// HighRxt.
	var rxt uint64
	if i := x.firstFrom(s.FastRecovery.HighRxt + 1); i > 0 {
		last := x.at(i - 1)
		end := last.sequenceNumber.Add(seqnum.Size(last.payloadSize()))
		rxt = x.ords[x.head+i-1] - x.ords[x.head] + piecesOf(last.payloadSize(), x.smss)
		for _, r := range ranges {
			if !r.Start.LessThan(end) {
				break
			}
			rEnd := r.End
			if end.LessThan(rEnd) {
				rEnd = end
			}
			rxt -= x.within(r.Start, rEnd)
		}
	}
	return int(notLost + rxt)
}

// pipeWalk is pipe by a walk of the write list that asks the scoreboard about
// every piece.
//
// +checklocks:s.ep.mu
func (s *sender) pipeWalk() int {
	pipe := 0
	smss := seqnum.Size(s.ep.scoreboard.SMSS())
	for s1 := s.writeList.Front(); s1 != nil && s1.payloadSize() != 0 && s.isAssignedSequenceNumber(s1); s1 = s1.Next() {
		// With GSO each segment can be much larger than SMSS. So check the segment
		// in SMSS sized ranges.
		segEnd := s1.sequenceNumber.Add(seqnum.Size(s1.payloadSize()))
		for startSeq := s1.sequenceNumber; startSeq.LessThan(segEnd); startSeq = startSeq.Add(smss) {
			endSeq := startSeq.Add(smss)
			if segEnd.LessThan(endSeq) {
				endSeq = segEnd
			}
			sb := header.SACKBlock{Start: startSeq, End: endSeq}
			// SetPipe():
			//
			// After initializing pipe to zero, the following steps are
			// taken for each octet 'S1' in the sequence space between
			// HighACK and HighData that has not been SACKed:
			if !s1.sequenceNumber.LessThan(s.SndNxt) {
				break
			}
			if s.ep.scoreboard.IsSACKED(sb) {
				continue
			}

			// SetPipe():
			//
			//    (a) If IsLost(S1) returns false, Pipe is incremened by 1.
			//
			// NOTE: here we mark the whole segment as lost. We do not try
			// and test every byte in our write buffer as we maintain our
			// pipe in terms of outstanding packets and not bytes.
			if !s.ep.scoreboard.IsRangeLost(sb) {
				pipe++
			}
			// SetPipe():
			//    (b) If S1 <= HighRxt, Pipe is incremented by 1.
			if s1.sequenceNumber.LessThanEq(s.FastRecovery.HighRxt) {
				pipe++
			}
		}
	}
	return pipe
}

// sentIndexRenumbered records that seg is about to get SndNxt as its sequence
// number. If it had another, the write list is not in sequence order
// afterwards.
//
// +checklocks:s.ep.mu
func (s *sender) sentIndexRenumbered(seg *segment) {
	if s.isAssignedSequenceNumber(seg) && seg.sequenceNumber != s.SndNxt {
		s.sent.off = true
		s.sent.invalidate()
	}
}
