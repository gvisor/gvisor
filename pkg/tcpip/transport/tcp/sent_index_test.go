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
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// sentIndexTest builds senders in SACK recovery with random write lists.
type sentIndexTest struct {
	t    testing.TB
	r    *rand.Rand
	s    *sender
	smss int
	// unsentSeq is the sequence number of the next segment to send.
	unsentSeq seqnum.Value
	// seed and step name the place in the test, for failures.
	seed int64
	step string
	// walk makes check use the walks of the write list only. A test runs
	// such a sender beside one that uses the index and compares them.
	walk bool
	// results counts the NextSeg calls that the index answered, by kind of
	// result.
	results map[string]int
}

// newSentIndexTest returns a test with an empty write list. The caller holds
// the endpoint's lock until it calls close.
//
// +checklocksacquire:x.s.ep.mu
func newSentIndexTest(t testing.TB, st *stack.Stack, seed int64) (x *sentIndexTest) {
	r := rand.New(rand.NewSource(seed))
	t.Helper()
	smss := []int{536, 1200, 1460}[r.Intn(3)]
	// Start near the top of the sequence space in some runs, so that it
	// wraps inside the write list.
	iss := seqnum.Value(r.Uint32())
	if r.Intn(3) == 0 {
		iss = seqnum.Value(^uint32(0) - uint32(r.Intn(40*smss)))
	}
	s := &sender{ep: &Endpoint{stack: st}}
	s.ep.mu.Lock()
	s.ep.SACKPermitted = true
	s.ep.scoreboard = NewSACKScoreboard(uint16(smss), iss)
	s.writeList.set = make(map[*segment]struct{})
	s.MaxPayloadSize = smss
	s.SndUna, s.SndNxt = iss, iss
	s.FastRecovery.Active = true
	s.FastRecovery.HighRxt = iss - 1
	s.FastRecovery.RescueRxt = iss - 1
	return &sentIndexTest{t: t, r: r, s: s, smss: smss, unsentSeq: iss, seed: seed, step: fmt.Sprintf("seed %d", seed), results: make(map[string]int)}
}

// close releases the write list.
//
// +checklocksrelease:x.s.ep.mu
func (x *sentIndexTest) close() {
	s := x.s
	s.updateWriteNext(nil)
	for seg := s.writeList.Front(); seg != nil; seg = s.writeList.Front() {
		s.sentIndexRemove(seg)
		s.writeList.Remove(seg)
		seg.DecRef()
	}
	s.ep.mu.Unlock()
}

func newSentIndexStack(t testing.TB) *stack.Stack {
	t.Helper()
	st := stack.New(stack.Options{Clock: faketime.NewManualClock()})
	t.Cleanup(func() {
		st.Close()
		st.Wait()
	})
	return st
}

// size returns a random segment size: most often SMSS, sometimes smaller and
// sometimes, as with GSO, several times larger. big is whether sizes above
// SMSS are allowed.
func (x *sentIndexTest) size(big bool) int {
	switch n := x.r.Intn(20); {
	case n < 12:
		return x.smss
	case n < 17 || !big:
		return 1 + x.r.Intn(x.smss)
	default:
		return x.smss + 1 + x.r.Intn(5*x.smss)
	}
}

// queue appends an unsent segment of size bytes to the write list.
//
// +checklocks:x.s.ep.mu
func (x *sentIndexTest) queue(size int) *segment {
	seg := newOutgoingSegment(stack.TransportEndpointID{}, x.s.ep.stack.Clock(), buffer.MakeWithData(make([]byte, size)), 0)
	x.s.writeList.PushBack(seg)
	return seg
}

// send sends the first unsent segment as maybeSendSegment does. After a
// timeout that is a segment that was sent before.
//
// +checklocks:x.s.ep.mu
func (x *sentIndexTest) send() bool {
	s := x.s
	for seg := s.writeList.Front(); seg != nil; seg = seg.Next() {
		if s.isAssignedSequenceNumber(seg) && seg.sequenceNumber.LessThan(s.SndNxt) {
			continue
		}
		if !s.isAssignedSequenceNumber(seg) {
			seg.sequenceNumber = x.unsentSeq
			seg.flags = header.TCPFlagAck
			if seg.payloadSize() == 0 {
				seg.flags |= header.TCPFlagFin
			}
			x.unsentSeq = x.unsentSeq.Add(seg.logicalLen())
		}
		if segEnd := seg.sequenceNumber.Add(seg.logicalLen()); s.SndNxt.LessThan(segEnd) {
			s.SndNxt = segEnd
			s.sentIndexAdd(seg)
		}
		return true
	}
	return false
}

// timeout starts sending from the front of the write list again, as a
// retransmission timeout does.
//
// +checklocks:x.s.ep.mu
func (x *sentIndexTest) timeout() {
	s := x.s
	if x.r.Intn(2) == 0 {
		// Nothing but closing the endpoint moves SndNxt back today. The
		// index must not depend on that.
		s.SndNxt = s.SndUna
	}
	s.ep.scoreboard.Reset()
	s.updateWriteNext(s.writeList.Front())
}

// ack acknowledges the data below to as handleRcvdSegment does.
//
// +checklocks:x.s.ep.mu
func (x *sentIndexTest) ack(to seqnum.Value) {
	s := x.s
	for seg := s.writeList.Front(); seg != nil && seg.sequenceNumber.LessThan(to); seg = s.writeList.Front() {
		if end := seg.sequenceNumber.Add(seqnum.Size(seg.payloadSize())); to.LessThan(end) {
			n := seg.sequenceNumber.Size(to)
			s.sentIndexChanged(seg)
			seg.TrimFront(n)
			seg.sequenceNumber.UpdateForward(n)
			break
		}
		if s.writeNext == seg {
			s.updateWriteNext(seg.Next())
		}
		s.sentIndexRemove(seg)
		s.writeList.Remove(seg)
		seg.DecRef()
	}
	s.SndUna = to
	s.ep.scoreboard.Delete(s.SndUna)
}

// sack marks [start, end) as SACKed under the conditions of
// handleRcvdSegment, which let through a range that ends at or before its
// start.
//
// +checklocks:x.s.ep.mu
func (x *sentIndexTest) sack(start, end seqnum.Value) {
	s := x.s
	sb := header.SACKBlock{Start: start, End: end}
	if s.SndUna.LessThan(sb.Start) && sb.End.LessThanEq(s.SndNxt) && !s.ep.scoreboard.IsSACKED(sb) {
		s.ep.scoreboard.Insert(sb)
	}
}

// sent returns the sent segments that carry data.
//
// +checklocks:x.s.ep.mu
func (x *sentIndexTest) sent() []*segment {
	var segs []*segment
	for seg := x.s.writeList.Front(); seg != nil && x.s.isIndexable(seg); seg = seg.Next() {
		segs = append(segs, seg)
	}
	return segs
}

// seq returns a random sequence number at or near the sent data: often a
// segment boundary, sometimes inside a segment or outside the sent range.
//
// +checklocks:x.s.ep.mu
func (x *sentIndexTest) seq() seqnum.Value {
	s := x.s
	segs := x.sent()
	switch n := x.r.Intn(10); {
	case n == 0 || len(segs) == 0:
		return s.SndUna.Add(seqnum.Size(x.r.Intn(3))) - 1
	case n == 1:
		return s.SndNxt.Add(seqnum.Size(x.r.Intn(3))) - 1
	case n < 7:
		seg := segs[x.r.Intn(len(segs))]
		if x.r.Intn(2) == 0 {
			return seg.sequenceNumber
		}
		return seg.sequenceNumber.Add(seqnum.Size(seg.payloadSize()))
	default:
		return s.SndUna.Add(seqnum.Size(x.r.Intn(int(s.SndUna.Size(s.SndNxt)) + 1)))
	}
}

// describe returns the state that a failure needs.
//
// +checklocks:x.s.ep.mu
func (x *sentIndexTest) describe() string {
	s := x.s
	ranges, _ := s.sackedRanges()
	var d strings.Builder
	fmt.Fprintf(&d, "%s: smss %d una %d nxt %d highRxt %d rescueRxt %d maxSACKED %d ranges %v\nsegments:", x.step, x.smss, s.SndUna, s.SndNxt, s.FastRecovery.HighRxt, s.FastRecovery.RescueRxt, s.ep.scoreboard.maxSACKED, ranges)
	for seg := s.writeList.Front(); seg != nil; seg = seg.Next() {
		fmt.Fprintf(&d, " %d+%d", seg.sequenceNumber, seg.payloadSize())
		if !s.isAssignedSequenceNumber(seg) {
			d.WriteString("u")
		}
	}
	return d.String()
}

// checkIndex compares the index with one built from the write list.
//
// +checklocks:x.s.ep.mu
func (x *sentIndexTest) checkIndex() {
	x.t.Helper()
	s := x.s
	idx := s.sentSegments()
	if idx.off {
		// The write list is out of order and the index is not used.
		return
	}
	want := x.sent()
	if idx.len() != len(want) {
		x.t.Fatalf("index has %d segments, write list %d sent\n%s", idx.len(), len(want), x.describe())
	}
	var pieces uint64
	big := 0
	for i, seg := range want {
		if idx.at(i) != seg {
			x.t.Fatalf("index segment %d is %p, want %p\n%s", i, idx.at(i), seg, x.describe())
		}
		if got := idx.ords[idx.head+i] - idx.ords[idx.head]; got != pieces {
			x.t.Fatalf("index segment %d is at piece %d, want %d\n%s", i, got, pieces, x.describe())
		}
		pieces += piecesOf(seg.payloadSize(), seqnum.Size(x.smss))
		if seg.payloadSize() > x.smss {
			big++
		}
	}
	if idx.pieces != pieces || idx.big != big {
		x.t.Fatalf("index has %d pieces and %d large segments, want %d and %d\n%s", idx.pieces, idx.big, pieces, big, x.describe())
	}
}

// check compares the index with the write list, and SetPipe and NextSeg with
// the walks of the write list. It returns the results and the write list
// after them, which NextSeg may have changed, to compare with the sender that
// only walks.
//
// +checklocks:x.s.ep.mu
func (x *sentIndexTest) check() string {
	x.t.Helper()
	s := x.s
	x.checkIndex()
	want := s.pipeWalk()
	if got := s.pipe(); got != want {
		x.t.Fatalf("pipe() = %d, the walk gives %d\n%s", got, want, x.describe())
	}
	if _, ok := s.sackedRanges(); ok && !s.sent.off {
		x.results["pipe"]++
	}
	s.SetPipe()
	if got := s.Outstanding; got != want {
		x.t.Fatalf("SetPipe() set %d, the walk gives %d\n%s", got, want, x.describe())
	}

	hint := x.hint()
	before := x.describe()
	var a, b *segment
	var c bool
	if x.walk {
		a, b, c = s.nextSegWalk(hint)
	} else {
		a, b, c = s.NextSeg(hint)
		if idx := s.sentSegments(); idx.big == 0 {
			// The walk changes nothing then, so it can follow.
			p, q, r := s.nextSegWalk(hint)
			if a != p || b != q || c != r {
				x.t.Fatalf("NextSeg(%s) = %s, %s, %t; the walk gives %s, %s, %t\n%s", segName(hint), segName(a), segName(b), c, segName(p), segName(q), r, before)
			}
			x.count(idx, hint, a, b, c)
		}
	}
	x.checkIndex()
	return fmt.Sprintf("pipe %d, NextSeg(%s) = %s, %s, %t\n%s", want, segName(hint), segName(a), segName(b), c, x.describe())
}

// count records the kind of a result of NextSeg, if the index gave it.
//
// +checklocks:x.s.ep.mu
func (x *sentIndexTest) count(idx *sentIndex, hint, seg, next *segment, rescue bool) {
	s := x.s
	if hint == nil {
		return
	}
	i := idx.firstFrom(hint.sequenceNumber)
	if i == idx.len() || idx.at(i) != hint {
		return
	}
	if _, _, _, ok := s.nextSegIndexed(idx, i); !ok {
		return
	}
	kind := ""
	switch {
	case rescue && seg == nil:
		kind = "nothing"
	case rescue && seg.payloadSize() == 0:
		kind = "rescue FIN"
	case rescue:
		kind = "rescue"
	case !s.isAssignedSequenceNumber(seg) || s.SndNxt.LessThanEq(seg.sequenceNumber):
		kind = "unsent"
	case s.ep.scoreboard.IsLost(seg.sequenceNumber):
		kind = "lost"
	case next == nil && seg.Next() != nil:
		kind = "not lost, before unsent"
	default:
		kind = "not lost"
	}
	x.results[kind]++
}

// sentIndexTwins runs fn on two senders built from seed, one that uses the
// index and one that only walks, and fails if what fn returns differs.
func sentIndexTwins(t *testing.T, st *stack.Stack, seed int64, big bool, results map[string]int, fn func(x *sentIndexTest, big bool) string) {
	t.Helper()
	var got [2]string
	for i := range got {
		x := newSentIndexTest(t, st, seed)
		x.walk = i == 1
		got[i] = fn(x, big)
		for kind, n := range x.results {
			results[kind] += n
		}
		x.close()
	}
	if got[0] != got[1] {
		t.Fatalf("seed %d: with the index:\n%s\nwith the walks:\n%s", seed, got[0], got[1])
	}
}

// sentIndexResults are the kinds of result that the index gave: "pipe" for
// SetPipe, the others for NextSeg.
var sentIndexResults = []string{"pipe", "lost", "not lost", "not lost, before unsent", "unsent", "rescue", "rescue FIN", "nothing"}

func segName(seg *segment) string {
	if seg == nil {
		return "nil"
	}
	return fmt.Sprintf("%d+%d", seg.sequenceNumber, seg.payloadSize())
}

// hint returns a hint for NextSeg: most often the front of the write list,
// as handleSACKRecovery passes first.
//
// +checklocks:x.s.ep.mu
func (x *sentIndexTest) hint() *segment {
	s := x.s
	switch n := x.r.Intn(10); {
	case n < 6:
		return s.writeList.Front()
	case n == 6:
		return nil
	default:
		var segs []*segment
		for seg := s.writeList.Front(); seg != nil; seg = seg.Next() {
			segs = append(segs, seg)
		}
		if len(segs) == 0 {
			return nil
		}
		return segs[x.r.Intn(len(segs))]
	}
}

// randomize builds a write list, sends part of it and gives the recovery a
// random state.
//
// +checklocks:x.s.ep.mu
func (x *sentIndexTest) randomize(big bool) {
	r := x.r
	n := r.Intn(60)
	for i := 0; i < n; i++ {
		x.queue(x.size(big))
	}
	for i := r.Intn(n + 1); i > 0; i-- {
		x.send()
	}
	if r.Intn(4) == 0 {
		// Send everything, and a FIN after it in most cases.
		for x.send() {
		}
		x.queue(0)
		if r.Intn(4) != 0 {
			x.send()
		}
	}
	x.setRecovery()
}

// setRecovery SACKs random ranges and sets HighRxt, RescueRxt and writeNext.
//
// +checklocks:x.s.ep.mu
func (x *sentIndexTest) setRecovery() {
	s, r := x.s, x.r
	for i := r.Intn(12); i > 0; i-- {
		a, b := x.seq(), x.seq()
		if b.LessThan(a) && r.Intn(30) != 0 {
			// Now and then a range that ends before its start, as a
			// peer can send.
			a, b = b, a
		}
		x.sack(a, b)
	}
	s.FastRecovery.HighRxt = x.seq() - 1
	s.FastRecovery.RescueRxt = x.seq() - 1
	if r.Intn(2) == 0 {
		// No rescue retransmission yet.
		s.FastRecovery.RescueRxt = s.SndUna - 2
	}
	s.FastRecovery.Last = s.SndNxt - 1
	// writeNext is the first unsent segment, except after a timeout.
	var next *segment
	for seg := s.writeList.Front(); seg != nil; seg = seg.Next() {
		if !s.isAssignedSequenceNumber(seg) || s.SndNxt.LessThanEq(seg.sequenceNumber) {
			next = seg
			break
		}
	}
	switch r.Intn(6) {
	case 0:
		next = x.hint()
	case 1:
		next = nil
	}
	s.updateWriteNext(next)
}

// randomState builds a random state and checks it.
//
// +checklocks:x.s.ep.mu
func (x *sentIndexTest) randomState(big bool) string {
	x.randomize(big)
	return x.check()
}

// randomOperations checks the sender through random sends, ACKs, partial
// ACKs, SACKs, splits, removals and timeouts.
//
// +checklocks:x.s.ep.mu
func (x *sentIndexTest) randomOperations(big bool) string {
	s, r := x.s, x.r
	trace := ""
	for step := 0; step < 400; step++ {
		x.step = fmt.Sprintf("seed %d step %d", x.seed, step)
		switch op := r.Intn(40); {
		case op < 12:
			x.queue(x.size(big))
		case op < 24:
			x.send()
		case op < 28:
			// ACK whole segments.
			if segs := x.sent(); len(segs) != 0 {
				end := segs[r.Intn(len(segs))]
				x.ack(end.sequenceNumber.Add(seqnum.Size(end.payloadSize())))
			}
		case op < 30:
			// ACK part of a segment.
			if segs := x.sent(); len(segs) != 0 {
				end := segs[r.Intn(len(segs))]
				if n := end.payloadSize(); n > 1 {
					x.ack(end.sequenceNumber.Add(seqnum.Size(1 + r.Intn(n-1))))
				}
			}
		case op < 36:
			a, b := x.seq(), x.seq()
			if b.LessThan(a) && r.Intn(30) != 0 {
				a, b = b, a
			}
			x.sack(a, b)
		case op < 38:
			// Split a segment, sent or not, as a retransmission
			// or a smaller window does.
			if seg := x.hint(); seg != nil && seg.payloadSize() > 1 {
				s.splitSeg(seg, 1+r.Intn(seg.payloadSize()-1))
			}
		case op == 38:
			x.setRecovery()
		case r.Intn(4) == 0:
			x.timeout()
		case r.Intn(40) == 0:
			// The cork timer gives the next segment to send a new
			// sequence number, even one that was sent before and is
			// sent again after a timeout. The write list is out of
			// order then.
			// writeNext follows sent segments only.
			seg := s.writeNext
			for prev := s.writeList.Front(); seg != nil && prev != seg; prev = prev.Next() {
				if !s.isAssignedSequenceNumber(prev) || s.SndNxt.LessThanEq(prev.sequenceNumber) {
					seg = nil
				}
			}
			if seg != nil {
				s.sentIndexRenumbered(seg)
				seg.sequenceNumber = s.SndNxt
				seg.flags = header.TCPFlagAck | header.TCPFlagPsh
				if end := seg.sequenceNumber.Add(seqnum.Size(seg.payloadSize())); x.unsentSeq.LessThan(end) {
					x.unsentSeq = end
				}
			}
		case r.Intn(4) == 0:
			// The scoreboard's SMSS does not change today.
			// The index must not depend on that.
			x.smss = []int{536, 1200, 1460}[r.Intn(3)]
			s.ep.scoreboard.smss = uint16(x.smss)
		case r.Intn(2) == 0:
			// Nothing removes a segment from the middle of
			// the write list today. The index must not
			// depend on that.
			if seg := x.hint(); seg != nil {
				if s.writeNext == seg {
					s.updateWriteNext(seg.Next())
				}
				s.sentIndexRemove(seg)
				s.writeList.Remove(seg)
				seg.DecRef()
			}
		}
		// Read the index only now and then, so that several
		// changes reach it between two reads.
		if r.Intn(3) == 0 {
			trace = x.check()
		}
	}
	return trace + x.check()
}

// longRecovery checks the sender through a loss recovery with thousands of
// segments in flight: the receiver SACKs more, the sender retransmits, sends
// new data and gets its oldest data acknowledged.
//
// +checklocks:x.s.ep.mu
func (x *sentIndexTest) longRecovery(big bool) string {
	s, r := x.s, x.r
	for i := 0; i < 2000; i++ {
		x.queue(x.size(big))
		x.send()
	}
	trace := ""
	for step := 0; step < 100; step++ {
		x.step = fmt.Sprintf("seed %d step %d", x.seed, step)
		segs := x.sent()
		if len(segs) < 100 {
			break
		}
		// SACK a run of segments, at times from inside one.
		from := r.Intn(len(segs))
		to := from + r.Intn(40)
		if to >= len(segs) {
			to = len(segs) - 1
		}
		start := segs[from].sequenceNumber
		if r.Intn(5) == 0 {
			start = start.Add(seqnum.Size(r.Intn(segs[from].payloadSize())))
		}
		x.sack(start, segs[to].sequenceNumber.Add(seqnum.Size(segs[to].payloadSize())))
		// Retransmit up to some segment.
		if rxt := segs[r.Intn(1+len(segs)/4)].sequenceNumber; s.FastRecovery.HighRxt.LessThan(rxt) {
			s.FastRecovery.HighRxt = rxt
		}
		if r.Intn(3) == 0 {
			end := segs[r.Intn(90)]
			x.ack(end.sequenceNumber.Add(seqnum.Size(end.payloadSize())))
			if s.FastRecovery.HighRxt.LessThan(s.SndUna - 1) {
				s.FastRecovery.HighRxt = s.SndUna - 1
			}
		}
		for i := r.Intn(30); i > 0; i-- {
			x.queue(x.size(big))
			if r.Intn(4) != 0 {
				x.send()
			}
		}
		trace = x.check()
	}
	return trace
}

// TestSentIndexMatchesWalk checks that SetPipe and NextSeg give what a walk of
// the write list gives, for random write lists and SACK scoreboards.
func TestSentIndexMatchesWalk(t *testing.T) {
	for _, big := range []bool{false, true} {
		t.Run(fmt.Sprintf("big=%t", big), func(t *testing.T) {
			st := newSentIndexStack(t)
			results := make(map[string]int)
			for seed := int64(0); seed < 4000; seed++ {
				sentIndexTwins(t, st, seed, big, results, (*sentIndexTest).randomState)
			}
			for _, kind := range sentIndexResults {
				if n := results[kind]; !big && n < 20 {
					t.Errorf("the index gave %d results of kind %q, want at least 20", n, kind)
				}
			}
		})
	}
}

// TestSentIndexFollowsWriteList checks that the index stays equal to the
// write list, and SetPipe and NextSeg to the walks, through random sends,
// ACKs, partial ACKs, SACKs, splits, removals and timeouts.
func TestSentIndexFollowsWriteList(t *testing.T) {
	for _, big := range []bool{false, true} {
		t.Run(fmt.Sprintf("big=%t", big), func(t *testing.T) {
			st := newSentIndexStack(t)
			results := make(map[string]int)
			for seed := int64(0); seed < 300; seed++ {
				sentIndexTwins(t, st, seed, big, results, (*sentIndexTest).randomOperations)
			}
			for _, kind := range sentIndexResults {
				if kind == "rescue FIN" {
					// This test sends no FIN.
					continue
				}
				if n := results[kind]; !big && n < 20 {
					t.Errorf("the index gave %d results of kind %q, want at least 20", n, kind)
				}
			}
		})
	}
}

// TestSentIndexLongWriteList checks the index, SetPipe and NextSeg on write
// lists of thousands of segments while a loss recovery proceeds.
func TestSentIndexLongWriteList(t *testing.T) {
	st := newSentIndexStack(t)
	results := make(map[string]int)
	for seed := int64(0); seed < 2; seed++ {
		// Segments larger than SMSS in every other run.
		sentIndexTwins(t, st, seed, seed%2 == 1, results, (*sentIndexTest).longRecovery)
	}
}

// TestSentIndexAddAndRemoveFront checks the piece counts of the index while
// segments of all sizes are added to it and removed from its front, which
// moves its contents now and then.
func TestSentIndexAddAndRemoveFront(t *testing.T) {
	st := newSentIndexStack(t)
	x := newSentIndexTest(t, st, 1)
	defer x.close()
	s, r := x.s, x.r
	for step := 0; step < 3000; step++ {
		x.step = fmt.Sprintf("step %d", step)
		// More sends than ACKs at first, then the reverse.
		if n := len(x.sent()); n == 0 || r.Intn(600) > n {
			x.queue(x.size(true))
			x.send()
		} else {
			front := s.writeList.Front()
			x.ack(front.sequenceNumber.Add(seqnum.Size(front.payloadSize())))
		}
		if !s.sent.valid && step != 0 {
			t.Fatalf("step %d: the index was dropped", step)
		}
		x.checkIndex()
		if got, want := s.pipe(), s.pipeWalk(); got != want {
			t.Fatalf("pipe() = %d, the walk gives %d\n%s", got, want, x.describe())
		}
	}
}

// sackRecoveryBenchmark returns a sender in the middle of a loss recovery with
// n segments sent. The first segment was lost and has been retransmitted,
// another a third of the way was lost too, and the receiver has SACKed the
// rest of the first half.
//
// +checklocksacquire:x.s.ep.mu
func sackRecoveryBenchmark(b *testing.B, n int) (x *sentIndexTest) {
	x = newSentIndexTest(b, newSentIndexStack(b), 1)
	s := x.s
	segs := make([]*segment, n)
	for i := range segs {
		segs[i] = x.queue(x.smss)
		x.send()
	}
	x.sack(segs[1].sequenceNumber, segs[n/3].sequenceNumber)
	x.sack(segs[n/3+1].sequenceNumber, segs[n/2].sequenceNumber)
	s.FastRecovery.HighRxt = segs[0].sequenceNumber
	s.FastRecovery.RescueRxt = s.SndUna - 2
	s.FastRecovery.Last = s.SndNxt - 1
	return x
}

// BenchmarkSACKRecovery measures what a sender in SACK loss recovery does for
// every ACK, SetPipe and NextSeg: with the index, with an index that has to be
// rebuilt every time, and with the walks of the write list that it replaces.
func BenchmarkSACKRecovery(b *testing.B) {
	for _, n := range []int{100, 1000, 5000, 20000} {
		b.Run(fmt.Sprintf("segments=%d/index", n), func(b *testing.B) {
			x := sackRecoveryBenchmark(b, n)
			defer x.close()
			s := x.s
			front := s.writeList.Front()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				s.SetPipe()
				if seg, _, _ := s.NextSeg(front); seg == nil {
					b.Fatal("NextSeg found no segment")
				}
			}
		})
		// The worst case for the index: a change to the write list drops it
		// before every ACK, as a split of a sent segment does.
		b.Run(fmt.Sprintf("segments=%d/rebuilt", n), func(b *testing.B) {
			x := sackRecoveryBenchmark(b, n)
			defer x.close()
			s := x.s
			front := s.writeList.Front()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				s.sent.invalidate()
				s.SetPipe()
				if seg, _, _ := s.NextSeg(front); seg == nil {
					b.Fatal("NextSeg found no segment")
				}
			}
		})
		b.Run(fmt.Sprintf("segments=%d/walk", n), func(b *testing.B) {
			x := sackRecoveryBenchmark(b, n)
			defer x.close()
			s := x.s
			front := s.writeList.Front()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				s.Outstanding = s.pipeWalk()
				if seg, _, _ := s.nextSegWalk(front); seg == nil {
					b.Fatal("NextSeg found no segment")
				}
			}
		})
	}
}

// BenchmarkSentIndexSendAndACK measures what keeping the index costs outside
// loss recovery: one segment sent and one acknowledged, with n segments in
// flight.
func BenchmarkSentIndexSendAndACK(b *testing.B) {
	for _, n := range []int{100, 5000} {
		b.Run(fmt.Sprintf("segments=%d", n), func(b *testing.B) {
			x := sackRecoveryBenchmark(b, n)
			defer x.close()
			s := x.s
			idx := s.sentSegments()
			// The loop sends the segment that it acknowledged last, so that
			// it measures the index and nothing else.
			extra := newOutgoingSegment(stack.TransportEndpointID{}, s.ep.stack.Clock(), buffer.MakeWithData(make([]byte, x.smss)), 0)
			defer extra.DecRef()
			extra.flags = header.TCPFlagAck
			seg := extra
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				seg.sequenceNumber = s.SndNxt
				s.SndNxt = s.SndNxt.Add(seqnum.Size(x.smss))
				s.sentIndexAdd(seg)

				seg = idx.at(0)
				s.SndUna = s.SndUna.Add(seqnum.Size(x.smss))
				s.sentIndexRemove(seg)
			}
			b.StopTimer()
			if !idx.valid || idx.len() != n {
				b.Fatalf("the index is valid: %t, with %d segments, want %d", idx.valid, idx.len(), n)
			}
		})
	}
}

// TestSentIndexRemoveAfterSndNxtMovesBack checks that the index lets go of a
// segment that leaves the write list while SndNxt is below it, when nothing
// else says that the segment was sent.
func TestSentIndexRemoveAfterSndNxtMovesBack(t *testing.T) {
	x := newSentIndexTest(t, newSentIndexStack(t), 1)
	defer x.close()
	s := x.s
	var segs []*segment
	for i := 0; i < 3; i++ {
		segs = append(segs, x.queue(x.smss))
		x.send()
	}
	x.checkIndex()
	s.SndNxt = s.SndUna
	s.sentIndexRemove(segs[2])
	s.writeList.Remove(segs[2])
	segs[2].DecRef()
	if s.sent.valid {
		t.Errorf("the index is still valid, with %d segments", s.sent.len())
	}
	x.checkIndex()
	if got := s.pipe(); got != 0 {
		t.Errorf("pipe() = %d, want 0", got)
	}
}

// TestSentIndexPurgeWriteQueue checks that the index holds no segment after
// the write list is purged, when its segments go back to the pool.
func TestSentIndexPurgeWriteQueue(t *testing.T) {
	x := newSentIndexTest(t, newSentIndexStack(t), 1)
	defer x.close()
	s := x.s
	for i := 0; i < 10; i++ {
		x.queue(x.smss)
		x.send()
	}
	x.checkIndex()
	s.ep.snd = s
	s.ep.purgeWriteQueue()
	if s.sent.valid || s.sent.len() != 0 {
		t.Errorf("the index is valid: %t, with %d segments, want false and 0", s.sent.valid, s.sent.len())
	}
	x.checkIndex()
}

// TestSentIndexReleasesMemory checks that the index does not keep the space
// of a large window once everything is acknowledged.
func TestSentIndexReleasesMemory(t *testing.T) {
	x := newSentIndexTest(t, newSentIndexStack(t), 1)
	defer x.close()
	s := x.s
	for i := 0; i < 2*sentIndexKeep; i++ {
		x.queue(x.smss)
		x.send()
	}
	x.checkIndex()
	x.ack(s.SndNxt)
	if !s.sent.valid || s.sent.len() != 0 {
		t.Fatalf("the index is valid: %t, with %d segments, want true and 0", s.sent.valid, s.sent.len())
	}
	if n, m := cap(s.sent.segs), cap(s.sent.ords); n != 0 || m != 0 {
		t.Errorf("the empty index keeps space for %d segments and %d counts, want 0", n, m)
	}
}
