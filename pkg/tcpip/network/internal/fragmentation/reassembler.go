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

package fragmentation

import (
	"bytes"
	"cmp"
	"context"
	"math"
	"slices"

	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// hole describes a missing or received range in a reassembler.
//
// Holes stored in reassembler.holes are protected by that reassembler's mu
// until release takes exclusive ownership. A hole has no reference to its
// reassembler, so checklocks cannot name the owning mutex.
//
// +stateify savable
type hole struct {
	first  uint16
	last   uint16
	filled bool
	final  bool
	// pkt is the fragment packet if hole is filled. We keep the whole pkt rather
	// than the fragmented payload to prevent binding to specific buffer types.
	pkt *stack.PacketBuffer
}

// reassembler holds a packet's fragments until reassembly or release.
//
// Fragmentation.release claims exclusive ownership of memSize, holes, and
// pkt by marking reassembly done under mu. Those cleanup accesses need
// exceptions because checklocks cannot model the ownership transfer.
//
// +stateify savable
type reassembler struct {
	// reassemblerEntry is protected by the owning Fragmentation.mu. There
	// is no reference back to that Fragmentation, so checklocks cannot name
	// its mutex here.
	reassemblerEntry
	id FragmentID
	// +checklocks:mu
	memSize int
	// +checklocks:mu
	proto uint8
	// mu follows the owning Fragmentation.mu in lock order.
	mu sync.Mutex `state:"nosave"`
	// +checklocks:mu
	holes []hole
	// +checklocks:mu
	filled int
	// completed is set when a complete packet is constructed and prevents
	// duplicate completions before release marks done.
	// +checklocks:mu
	completed bool
	// returned is the completed packet saved while its owning Process call is
	// outside the fragmentation lock.
	// +checklocks:mu
	returned *stack.PacketBuffer
	// returnedRestoreClaimRequired allows only the restored Process call to
	// claim returned. It is cleared after that claim or release.
	// +checklocks:mu
	returnedRestoreClaimRequired bool `state:"nosave"`
	// completedMemConsumed is the final fragment charge that has not yet been
	// added to the owning Fragmentation's memory total.
	// +checklocks:mu
	completedMemConsumed int
	// completedStoredPkt is the final fragment whose packet and UDP write
	// charges have not yet been added to the owning Fragmentation.
	// +checklocks:mu
	completedStoredPkt *stack.PacketBuffer
	// completedFirst and completedLast are the final fragment's offset bounds.
	// +checklocks:mu
	completedFirst uint16
	// +checklocks:mu
	completedLast uint16
	// completedMore is the final fragment's more-fragments flag.
	// +checklocks:mu
	completedMore bool
	// completedProto is the final fragment's protocol value.
	// +checklocks:mu
	completedProto uint8
	// +checklocks:mu
	done      bool
	createdAt tcpip.MonotonicTime
	// +checklocks:mu
	pkt *stack.PacketBuffer
}

func newReassembler(id FragmentID, clock tcpip.Clock) *reassembler {
	r := &reassembler{
		id:        id,
		createdAt: clock.NowMonotonic(),
	}
	r.holes = append(r.holes, hole{
		first:  0,
		last:   math.MaxUint16,
		filled: false,
		final:  true,
	})
	return r
}

// afterLoad makes a saved completed packet available to the restored Process
// call without permitting live duplicate completions. It reconnects every saved
// fragment parent release in merge order.
func (r *reassembler) afterLoad(context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.completed && r.returned != nil {
		r.returned.GSOOptions.UDPWriteForWrite().WriteResultRestoredCompleted = true
		for i, h := range r.holes {
			parent := h.pkt
			if parent != nil && (parent.GSOOptions.UDPWriteForRead().WriteResult != nil || len(parent.GSOOptions.UDPWriteForRead().AdditionalWriteResults) != 0) {
				if i != 0 {
					parent.IncRef()
				}
				stack.RestoreUDPWriteParentRelease(r.returned, parent)
			}
		}
	}
	r.returnedRestoreClaimRequired = r.completed && r.returned != nil
}

// restoredCompletionClaimPending reports whether a restored Process still needs
// to claim the completed packet.
func (r *reassembler) restoredCompletionClaimPending() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.returnedRestoreClaimRequired && r.returned != nil
}

// restoredCompletionMatches reports whether pkt is the final fragment whose
// completed reassembly was saved.
//
// +checklocks:r.mu
func (r *reassembler) restoredCompletionMatches(first, last uint16, more bool, proto uint8, pkt *stack.PacketBuffer) bool {
	if first != r.completedFirst || last != r.completedLast || more != r.completedMore || proto != r.completedProto {
		return false
	}
	data := r.returned.Data().AsRange()
	return int(last) < data.Size() && bytes.Equal(pkt.Data().AsRange().ToSlice(), data.SubRange(int(first)).Capped(int(last-first)+1).ToSlice())
}

// +checklocksexclude:r.mu
func (r *reassembler) process(first, last uint16, more bool, proto uint8, pkt *stack.PacketBuffer) (*stack.PacketBuffer, uint8, bool, int, *stack.PacketBuffer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.done {
		return nil, 0, false, 0, nil, nil
	}
	if r.completed && r.returnedRestoreClaimRequired {
		if !r.restoredCompletionMatches(first, last, more, proto, pkt) {
			return nil, 0, false, 0, nil, nil
		}
		resPkt := r.returned
		r.returned = nil
		r.returnedRestoreClaimRequired = false
		return resPkt, r.proto, true /* done */, 0, nil, nil
	}
	if r.completed {
		// A concurrent goroutine might have already constructed or reassembled
		// the packet while this goroutine was waiting on the mutex. We don't
		// have to do anything in this case.
		return nil, 0, false, 0, nil, nil
	}

	var holeFound bool
	var memConsumed int
	var storedPkt *stack.PacketBuffer
	for i := range r.holes {
		currentHole := &r.holes[i]

		if last < currentHole.first || currentHole.last < first {
			continue
		}
		// For IPv6, overlaps with an existing fragment are explicitly forbidden by
		// RFC 8200 section 4.5:
		//   If any of the fragments being reassembled overlap with any other
		//   fragments being reassembled for the same packet, reassembly of that
		//   packet must be abandoned and all the fragments that have been received
		//   for that packet must be discarded, and no ICMP error messages should be
		//   sent.
		//
		// It is not explicitly forbidden for IPv4, but to keep parity with Linux we
		// disallow it as well:
		// https://github.com/torvalds/linux/blob/38525c6/net/ipv4/inet_fragment.c#L349
		if first < currentHole.first || currentHole.last < last {
			// Incoming fragment only partially fits in the free hole.
			return nil, 0, false, 0, nil, ErrFragmentOverlap
		}
		if !more {
			if !currentHole.final || currentHole.filled && currentHole.last != last {
				// We have another final fragment, which does not perfectly overlap.
				return nil, 0, false, 0, nil, ErrFragmentConflict
			}
		}

		holeFound = true
		// IPv6: rfc8200#section-4.5
		//  Changed the text to require that IPv6 nodes must not create
		//  overlapping fragments.  Also, when reassembling an IPv6
		//  datagram, if one or more its constituent fragments is
		//  determined to be an overlapping fragment, the entire datagram
		//  (and any constituent fragments) must be silently discarded.
		//  Includes a clarification that no ICMP error message should be
		//  sent if overlapping fragments are received.
		if currentHole.filled {
			// Incoming fragment is a subset of an existing fragment.
			if first != currentHole.first || last != currentHole.last {
				return nil, 0, false, 0, nil, ErrFragmentOverlap
			}
			// Incoming fragment is an equal-range duplicate.
			// Not dropping packet in case of duplicates.
			continue
		}

		// We are populating the current hole with the payload and creating a new
		// hole for any unfilled ranges on either end.
		if first > currentHole.first {
			r.holes = append(r.holes, hole{
				first:  currentHole.first,
				last:   first - 1,
				filled: false,
				final:  false,
			})
		}
		if last < currentHole.last && more {
			r.holes = append(r.holes, hole{
				first:  last + 1,
				last:   currentHole.last,
				filled: false,
				final:  currentHole.final,
			})
			currentHole.final = false
		}
		// Update the current hole to precisely match the incoming fragment.
		r.holes[i] = hole{
			first:  first,
			last:   last,
			filled: true,
			final:  currentHole.final,
			pkt:    stack.CloneForUDPWrite(pkt),
		}
		storedPkt = r.holes[i].pkt
		memConsumed = storedPkt.MemSize() + storedPkt.GSOOptions.UDPWriteForRead().WriteResultRetainedParentMemSize
		r.memSize += memConsumed
		r.filled++
		// For IPv6, it is possible to have different Protocol values between
		// fragments of a packet (because, unlike IPv4, the Protocol is not used to
		// identify a fragment). In this case, only the Protocol of the first
		// fragment must be used as per RFC 8200 Section 4.5.
		//
		// TODO(gvisor.dev/issue/3648): During reassembly of an IPv6 packet, IP
		// options received in the first fragment should be used - and they should
		// override options from following fragments.
		if first == 0 {
			if r.pkt != nil {
				r.pkt.DecRef()
			}
			r.pkt = r.holes[i].pkt.IncRef()
			r.proto = proto
		}
		break
	}
	if !holeFound {
		// Incoming fragment is beyond end.
		return nil, 0, false, 0, nil, ErrFragmentConflict
	}

	// Check if all the holes have been filled and we are ready to reassemble.
	if r.filled < len(r.holes) {
		return nil, 0, false, memConsumed, storedPkt, nil
	}

	slices.SortFunc(r.holes, func(a, b hole) int {
		return cmp.Compare(a.first, b.first)
	})

	resPkt := stack.CloneForUDPWrite(r.holes[0].pkt)
	for i := 1; i < len(r.holes); i++ {
		stack.MergeFragment(resPkt, r.holes[i].pkt)
	}
	r.returned = resPkt
	r.completedMemConsumed = memConsumed
	r.completedStoredPkt = storedPkt
	r.completedFirst = first
	r.completedLast = last
	r.completedMore = more
	r.completedProto = proto
	r.completed = true
	return resPkt, r.proto, true /* done */, memConsumed, storedPkt, nil
}

// +checklocksexclude:r.mu
func (r *reassembler) checkDoneOrMark() bool {
	r.mu.Lock()
	prev := r.done
	r.done = true
	r.mu.Unlock()
	return prev
}
