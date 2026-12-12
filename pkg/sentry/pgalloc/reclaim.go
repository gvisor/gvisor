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

package pgalloc

import (
	"fmt"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

// ReclaimReason distinguishes opportunistic eviction from actual pressure.
type ReclaimReason uint8

const (
	// ReclaimPressure requests relief across the memory file.
	ReclaimPressure ReclaimReason = iota
	// ReclaimHigh targets subtrees exceeding memory.high.
	ReclaimHigh
	ReclaimMax
	// ReclaimIdle is the allocator's background cache cleanup.
	ReclaimIdle
	reclaimDrain
)

type reclaimRequest struct {
	reason ReclaimReason
	target uint32
}

// reclaimState is protected by MemoryFile.mu. Only one worker may consume
// subtree budgets at a time, even when multiple pressure sources fire.
type reclaimState struct {
	policy      func(*Reclaim)
	generation  uint64
	chargeSeq   uint64
	lastCharge  map[uint32]uint64
	pending     map[reclaimRequest]struct{}
	flight      *Eviction
	idlePending bool
}

type Eviction struct {
	done     chan struct{}
	drainErr error
}

func (e *Eviction) Wait() {
	if e != nil {
		<-e.done
	}
}

// SetReclaimPolicy installs the memory controller's policy for ordinary cache
// eviction. Passing nil restores unrestricted eviction. Changes invalidate
// budgets computed before the controller was updated or removed.
func (f *MemoryFile) SetReclaimPolicy(policy func(*Reclaim)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setReclaimPolicyLocked(policy)
	if f.opts.DelayedEviction == DelayedEvictionDisabled || (f.opts.DelayedEviction == DelayedEvictionEnabled && !f.opts.UseHostMemcgPressure) {
		f.reclaim.idlePending = false
		f.startReclaimLocked(ReclaimIdle, 0)
	}
}

func (f *MemoryFile) SetReclaimLimits(policy func(*Reclaim)) uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setReclaimPolicyLocked(policy)
	return f.reclaim.chargeSeq
}

// +checklocks:f.mu
func (f *MemoryFile) setReclaimPolicyLocked(policy func(*Reclaim)) {
	f.reclaim.policy = policy
	f.reclaim.generation++
}

func (f *MemoryFile) DrainEvictions() error {
	f.mu.Lock()
	f.reclaim.idlePending = false
	f.startReclaimLocked(reclaimDrain, 0)
	flight := f.reclaim.flight
	f.mu.Unlock()
	flight.Wait()
	if flight != nil && flight.drainErr != nil {
		return flight.drainErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.evictable) != 0 {
		return fmt.Errorf("failed to drain evictable memory for %d users", len(f.evictable))
	}
	return nil
}

func (f *MemoryFile) StartReclaim(reason ReclaimReason, target uint32) *Eviction {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.startReclaimLocked(reason, target)
	return f.reclaim.flight
}

// +checklocks:f.mu
func (f *MemoryFile) startReclaimLocked(reason ReclaimReason, target uint32) bool {
	if len(f.evictable) == 0 || f.destroyed {
		return false
	}
	startWorker := f.reclaim.flight == nil
	if f.reclaim.pending == nil {
		f.reclaim.pending = make(map[reclaimRequest]struct{})
		f.reclaim.flight = &Eviction{done: make(chan struct{})}
	}
	f.reclaim.pending[reclaimRequest{reason, target}] = struct{}{}
	if !startWorker {
		return false
	}
	go f.reclaimCache() // S/R-SAFE: f.reclaim.flight
	return true
}

func (f *MemoryFile) reclaimCache() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for f.reclaim.pending != nil {
		pending, flight := f.reclaim.pending, f.reclaim.flight
		f.reclaim.pending = nil
		f.reclaimBatchLocked(pending, flight)
		close(flight.done)
	}
	f.reclaim.flight = nil
}

// +checklocks:f.mu
func (f *MemoryFile) reclaimBatchLocked(pending map[reclaimRequest]struct{}, flight *Eviction) {
	for len(pending) != 0 && len(f.evictable) != 0 && !f.destroyed {
		var request reclaimRequest
		for request = range pending {
			break
		}
		delete(pending, request)
		generation := f.reclaim.generation
		policy := f.reclaim.policy
		if request.reason == reclaimDrain {
			policy = nil
		} else if policy == nil && request.target != 0 {
			continue
		}
		r := &Reclaim{Reason: request.reason, Target: request.target, file: f, generation: generation}
		if policy != nil {
			f.mu.Unlock()
			err := f.UpdateUsage(nil)
			f.mu.Lock()
			if err != nil {
				log.Debugf("pgalloc: scanning memory for cache reclaim: %v", err)
				continue
			}
			if generation != f.reclaim.generation {
				pending[request] = struct{}{}
				continue
			}
			r.Charged = make(map[uint32]uint64)
			for s := f.memAcct.FirstSegment(); s.Ok(); s = s.NextSegment() {
				ma := s.ValuePtr()
				if !ma.wasteOrReleasing && (ma.knownCommitted || ma.reclaimableCache) {
					r.Charged[ma.memCgID] += s.Range().Length()
				}
			}
		}
		r.users = make([]EvictableMemoryUser, 0, len(f.evictable))
		for user := range f.evictable {
			r.users = append(r.users, user)
		}
		f.mu.Unlock()
		if policy != nil {
			policy(r)
		} else {
			r.Evict(nil, nil)
		}
		f.mu.Lock()
		if request.reason == reclaimDrain {
			flight.drainErr = r.err
		} else if generation != f.reclaim.generation {
			pending[request] = struct{}{}
		}
	}
}

// Reclaim is one memory pressure request. Charged counts resident bytes by
// owning cgroup, excluding pages already queued for release. The request is
// valid only for the duration of the policy callback.
type Reclaim struct {
	Reason  ReclaimReason
	Target  uint32
	Charged map[uint32]uint64

	file       *MemoryFile
	generation uint64
	users      []EvictableMemoryUser
	allow      func(id uint32, bytes uint64) uint64
	debit      func(id uint32, bytes uint64)
	selectedID uint32
	selected   uint64
	err        error
}

// Evict scans all cache owners once. allow selects up to bytes from id in
// whole pages while MemoryFile.mu is held and must not acquire locks. debit
// runs only after the owner has successfully dropped the selected range.
func (r *Reclaim) Evict(allow func(id uint32, bytes uint64) uint64, debit func(id uint32, bytes uint64)) {
	r.allow = allow
	r.debit = debit
	for _, user := range r.users {
		user.Reclaim(context.Background(), r)
	}
}

// NextRange returns the first reclaimable part of fr, or an empty range.
// The owner must keep its mapping of cache offsets to fr stable across this
// call and eviction, then continue at the returned end. Contiguous file
// offsets can have different cgroup owners, even within one cache segment.
func (r *Reclaim) NextRange(fr memmap.FileRange) memmap.FileRange {
	f := r.file
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Reason != reclaimDrain && r.generation != f.reclaim.generation {
		return memmap.FileRange{}
	}
	for s := f.memAcct.LowerBoundSegment(fr.Start); s.Ok() && s.Start() < fr.End; s = s.NextSegment() {
		ma := s.ValuePtr()
		if ma.kind != usage.PageCache || !ma.reclaimableCache {
			continue
		}
		candidate := s.Range().Intersect(fr)
		if r.allow == nil {
			return candidate
		}
		if n := r.allow(ma.memCgID, candidate.Length()); n != 0 {
			r.selectedID, r.selected = ma.memCgID, n
			candidate.End = candidate.Start + n
			return candidate
		}
	}
	return memmap.FileRange{}
}

// Reclaimed accounts for the last range returned by NextRange. The owner
// calls it once after dropping that range, and not if writeback failed.
func (r *Reclaim) Reclaimed() {
	if r.debit != nil {
		r.debit(r.selectedID, r.selected)
		r.selected = 0
	}
}

func (r *Reclaim) WritebackFailed(err error) {
	if r.err == nil {
		r.err = err
	}
}
