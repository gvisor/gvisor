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

package cgroup2fs

import (
	"math"
	"math/bits"
	"slices"
	"time"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sync"
)

// BenchmarkGoferBackingDispatch measured the highest average throughput
// for both directfs and LISAFS at depth one.
const maxOutstandingIO = 1

// Linux block/blk-throttle.c:DFL_THROTL_SLICE_SSD.
const ioSlice = time.Second / 50

// ioScheduler is shared by the entire hierarchy. Its lock protects policy,
// reservations and service clocks, but is never held over I/O or a wait.
// Kernel.Pause drains requests before saving the hierarchy.
//
// +stateify savable
type ioScheduler struct {
	mu       sync.Mutex `state:"nosave"`
	defaults int
	rules    map[uint32]int
	devices  map[uint32]*ioDevice `state:"nosave"`
}

type ioDevice struct {
	queue   []*ioRequest
	busy    int
	changed chan struct{}
}

type ioService struct {
	nextRead, nextWrite time.Time
	pass                uint64
	floor               uint64
}

type ioRequest struct {
	group     *ioController
	minor     uint32
	op        kernel.BackingIOOperation
	drain     <-chan struct{}
	submitted time.Time
	bytes     uint64
	ops       uint64
	staged    bool
}

func (r *ioRequest) draining() bool {
	select {
	case <-r.drain:
		return true
	default:
		return false
	}
}

func (d *ioDevice) notify() {
	if d.changed != nil {
		close(d.changed)
		d.changed = nil
	}
}

func (d *ioDevice) wakeup() chan struct{} {
	if d.changed == nil {
		d.changed = make(chan struct{})
	}
	return d.changed
}

func (s *ioScheduler) setDefaultWeight(ic *ioController, weight uint64) {
	if ic.weight() == weight {
		return
	}
	if ic.weight() != defaultIOWeight {
		s.defaults--
	}
	if weight != defaultIOWeight {
		s.defaults++
	}
	ic.defaultWeight = weight
	for _, d := range s.devices {
		d.notify()
	}
}

func (s *ioScheduler) setPolicy(ic *ioController, minor uint32, p ioPolicy) {
	old := ic.policies[minor]
	if old == p {
		return
	}
	if p == (ioPolicy{}) {
		delete(ic.policies, minor)
		s.rules[minor]--
		if s.rules[minor] == 0 {
			delete(s.rules, minor)
		}
	} else {
		if ic.policies == nil {
			ic.policies = make(map[uint32]ioPolicy)
		}
		if s.rules == nil {
			s.rules = make(map[uint32]int)
		}
		if old == (ioPolicy{}) {
			s.rules[minor]++
		}
		ic.policies[minor] = p
	}
	if state, ok := ic.service[minor]; ok && old.limits != p.limits {
		if old.limits.rbps != p.limits.rbps || old.limits.riops != p.limits.riops {
			state.nextRead = time.Time{}
		}
		if old.limits.wbps != p.limits.wbps || old.limits.wiops != p.limits.wiops {
			state.nextWrite = time.Time{}
		}
		ic.service[minor] = state
	}
	if d := s.devices[minor]; d != nil {
		d.notify()
	}
}

func (ic *ioController) retirePolicies() {
	s := ic.scheduler
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setDefaultWeight(ic, defaultIOWeight)
	for minor := range ic.policies {
		s.setPolicy(ic, minor, ioPolicy{})
		ic.vfs.PutAnonBlockDevMinor(minor)
	}
	ic.service = nil
}

// ControlsIO reports whether any group competes for this backing device.
func (ic *ioController) ControlsIO(minor uint32) bool {
	s := ic.scheduler
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.defaults != 0 || s.rules[minor] != 0
}

func (r *ioRequest) nextService(g *ioController, now time.Time) time.Time {
	state, limits := g.service[r.minor], g.policies[r.minor].limits
	last, bps, iops := state.nextRead, limits.rbps, limits.riops
	if r.op == kernel.BackingWrite {
		last, bps, iops = state.nextWrite, limits.wbps, limits.wiops
	}
	cost := max(ioDuration(r.bytes, bps), ioDuration(r.ops, iops))
	if cost == 0 {
		return last
	}
	start := r.submitted
	if cost <= ioSlice {
		start = now.Add(-ioSlice)
	}
	if last.After(start) {
		start = last
	}
	return start.Add(cost)
}

func (r *ioRequest) readyAt(now time.Time) time.Time {
	var deadline time.Time
	for g := r.group; g != nil; g = g.parent {
		if next := r.nextService(g, now); next.After(deadline) {
			deadline = next
		}
	}
	return deadline
}

// Compare sibling service at the first fork in the hierarchy. A busy subtree
// cannot gain a larger share by creating more children.
func (r *ioRequest) precedes(other *ioRequest) bool {
	a, b := r.group, other.group
	for a.depth > b.depth {
		a = a.parent
	}
	for b.depth > a.depth {
		b = b.parent
	}
	for a.parent != b.parent {
		a, b = a.parent, b.parent
	}
	if a == b {
		return false
	}
	floor := a.parent.service[r.minor].floor
	return max(a.service[r.minor].pass, floor) < max(b.service[r.minor].pass, floor)
}

// An idle sibling starts at the current service floor instead of banking credit.
func (r *ioRequest) advanceFloor() {
	for g := r.group; g.parent != nil; g = g.parent {
		if g.parent.service == nil {
			g.parent.service = make(map[uint32]ioService)
		}
		p := g.parent.service[r.minor]
		p.floor = max(p.floor, g.service[r.minor].pass)
		g.parent.service[r.minor] = p
	}
}

func (d *ioDevice) selectNext(now time.Time) (*ioRequest, time.Time) {
	var best *ioRequest
	var earliest time.Time
	for _, r := range d.queue {
		if r.staged {
			continue
		}
		if when := r.readyAt(now); when.After(now) && !r.draining() {
			if earliest.IsZero() || when.Before(earliest) {
				earliest = when
			}
			continue
		}
		if best == nil || r.precedes(best) {
			best = r
		}
	}
	return best, earliest
}

func (r *ioRequest) waitForDispatch(ctx context.Context, changed chan struct{}, at time.Time) {
	ctx.UninterruptibleSleepStart()
	defer ctx.UninterruptibleSleepFinish()
	if at.IsZero() {
		<-changed
		return
	}
	if delay := time.Until(at); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-r.drain:
		case <-changed:
		case <-timer.C:
		}
	}
}

func (r *ioRequest) waitLocked(ctx context.Context, d *ioDevice) time.Time {
	s := r.group.scheduler
	for {
		var wake time.Time
		if d.busy < maxOutstandingIO {
			now := time.Now()
			best, next := d.selectNext(now)
			if best == r {
				return now
			}
			if best == nil {
				wake = next
			}
		}
		ch := d.wakeup()
		s.mu.Unlock()
		r.waitForDispatch(ctx, ch, wake)
		s.mu.Lock()
	}
}

// AcquireIO waits before revalidating the file and user mappings. A staged
// request keeps its queue position, but cannot block a fault or writeback
// that already holds a lock needed by the retry.
func (ic *ioController) AcquireIO(ctx context.Context, minor uint32, op kernel.BackingIOOperation, bytes uint64) (kernel.BackingIOGrant, error) {
	drain, _ := ctx.Value(kernel.CtxAIODrain).(<-chan struct{})
	r := &ioRequest{group: ic, minor: minor, op: op, drain: drain, submitted: time.Now(), bytes: bytes, ops: 1}
	s := ic.scheduler
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.devices == nil {
		s.devices = make(map[uint32]*ioDevice)
	}
	d := s.devices[minor]
	if d == nil {
		d = &ioDevice{}
		s.devices[minor] = d
	}
	d.queue = append(d.queue, r)
	r.waitLocked(ctx, d)
	r.staged = true
	d.notify()
	return r, nil
}

func (d *ioDevice) dequeue(r *ioRequest) {
	i := slices.Index(d.queue, r)
	d.queue = slices.Delete(d.queue, i, i+1)
}

func (r *ioRequest) Release() {
	s := r.group.scheduler
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.staged {
		s.devices[r.minor].dequeue(r)
	}
}

// Dispatch rechecks the actual transfer size and any service consumed during
// revalidation. No caller may acquire file or memory locks while in the slot.
func (r *ioRequest) Dispatch(ctx context.Context, bytes, ops uint64) {
	s := r.group.scheduler
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[r.minor]
	if r.staged {
		r.staged = false
	} else {
		r.submitted = time.Now()
		d.queue = append(d.queue, r)
	}
	r.bytes, r.ops = bytes, ops
	now := r.waitLocked(ctx, d)
	d.dequeue(r)
	d.busy++
	r.advanceFloor()
	for g := r.group; g != nil; g = g.parent {
		if g.detached.Load() {
			continue
		}
		if g.service == nil {
			g.service = make(map[uint32]ioService)
		}
		state := g.service[r.minor]
		next := r.nextService(g, now)
		if !next.IsZero() && next.Before(now.Add(-ioSlice)) {
			next = now
		}
		if r.op == kernel.BackingWrite {
			state.nextWrite = next
		} else {
			state.nextRead = next
		}
		g.service[r.minor] = state
	}
}

func ioDuration(n, rate uint64) time.Duration {
	if rate == 0 || n == 0 {
		return 0
	}
	hi, lo := bits.Mul64(n, uint64(time.Second))
	if hi >= rate {
		return time.Duration(math.MaxInt64)
	}
	ns, rem := bits.Div64(hi, lo, rate)
	if ns >= math.MaxInt64 {
		return time.Duration(math.MaxInt64)
	}
	if rem != 0 {
		ns++
	}
	return time.Duration(ns)
}

func (r *ioRequest) Complete(transfer kernel.BackingIOStats) {
	s := r.group.scheduler
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[r.minor]
	d.busy--
	d.notify()
	bytes := transfer.ReadBytes + transfer.WriteBytes
	if bytes == 0 {
		return
	}
	for g := r.group; g.parent != nil; g = g.parent {
		if g.detached.Load() {
			continue
		}
		state := g.service[r.minor]
		weight := g.policies[r.minor].weight
		if weight == 0 {
			weight = g.weight()
		}
		state.pass = max(state.pass, g.parent.service[r.minor].floor) + bytes*10000/weight
		g.service[r.minor] = state
	}
}
