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
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/goid"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sync"
)

// BenchmarkGoferBackingDispatch measured the highest average throughput
// for both directfs and LISAFS at depth one. A slot covers one issuing
// operation and is released before its rate-limit delay.
const maxOutstandingIO = 1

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
	group *ioController
	minor uint32
	op    kernel.BackingIOOperation
	drain <-chan struct{}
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

func (r *ioRequest) readyAt(op kernel.BackingIOOperation) time.Time {
	var deadline time.Time
	for g := r.group; g != nil; g = g.parent {
		state := g.service[r.minor]
		next := state.nextRead
		if op == kernel.BackingWrite {
			next = state.nextWrite
		}
		if next.After(deadline) {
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
		if when := r.readyAt(r.op); when.After(now) && !r.draining() {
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

func (r *ioRequest) waitForDispatch(ctx context.Context, changed chan struct{}, at time.Time) error {
	// Task.AsyncContext also carries a Task, but only the task goroutine
	// can consume its interrupts or use its blocking timer.
	if t := kernel.TaskFromContext(ctx); t != nil && t.GoroutineID() == goid.Get() {
		if at.IsZero() {
			return t.BlockKillable(changed)
		}
		if delay := time.Until(at); delay > 0 {
			if err := t.BlockKillableWithTimeout(changed, delay); err != linuxerr.ETIMEDOUT {
				return err
			}
		}
		return nil
	}
	if at.IsZero() {
		return ctx.Block(changed)
	}
	if delay := time.Until(at); delay > 0 {
		if r.drain != nil {
			timer := time.NewTimer(delay)
			defer timer.Stop()
			select {
			case <-r.drain:
			case <-changed:
			case <-timer.C:
			}
			return nil
		}
		left, err := ctx.BlockWithTimeout(changed, true, delay)
		if left > 0 {
			return err
		}
	}
	return nil
}

func (ic *ioController) ChargeIO(minor uint32, transfer kernel.BackingIOStats) {
	s := ic.scheduler
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.defaults == 0 && s.rules[minor] == 0 {
		return
	}
	r := ioRequest{group: ic, minor: minor}
	r.chargeLocked(transfer)
	if d := s.devices[minor]; d != nil {
		d.notify()
	}
}

// +stateify savable
type userCopyRead struct {
	group *ioController
	minor uint32
}

func (r *userCopyRead) TaskWork(t *kernel.Task) {
	release, err := r.group.AcquireIO(t, r.minor, kernel.BackingRead)
	if err == nil {
		release(t, kernel.BackingIOStats{})
	}
}

// AcquireIO runs only after the caller has dropped inode and memory locks.
func (ic *ioController) AcquireIO(ctx context.Context, minor uint32, op kernel.BackingIOOperation) (kernel.BackingIOCompletion, error) {
	drain, _ := ctx.Value(kernel.CtxAIODrain).(<-chan struct{})
	if drain == nil && op == kernel.BackingRead && ctx.Value(memmap.UserCopyIOKey{}) != nil {
		return func(ctx context.Context, transfer kernel.BackingIOStats) {
			if transfer.ReadBytes == 0 {
				return
			}
			ic.ChargeIO(minor, transfer)
			if t := kernel.TaskFromContext(ctx); t != nil {
				t.RegisterWork(&userCopyRead{group: ic, minor: minor})
			}
		}, nil
	}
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
	r := &ioRequest{group: ic, minor: minor, op: op, drain: drain}
	d.queue = append(d.queue, r)
	defer func() {
		i := slices.Index(d.queue, r)
		d.queue = slices.Delete(d.queue, i, i+1)
		d.notify()
	}()
	for {
		var wake time.Time
		if d.busy < maxOutstandingIO {
			best, next := d.selectNext(time.Now())
			if best == r {
				r.advanceFloor()
				d.busy++
				return r.complete, nil
			}
			wake = next
		}
		ch := d.wakeup()
		s.mu.Unlock()
		err := r.waitForDispatch(ctx, ch, wake)
		s.mu.Lock()
		if err != nil {
			return nil, err
		}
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

func nextIOTime(now, last time.Time, bytes, ops, bps, iops uint64) time.Time {
	cost := max(ioDuration(bytes, bps), ioDuration(ops, iops))
	if cost == 0 {
		return last
	}
	if last.After(now) {
		now = last
	}
	return now.Add(cost)
}

func (r *ioRequest) chargeLocked(transfer kernel.BackingIOStats) time.Time {
	now := time.Now()
	var deadline time.Time
	for g := r.group; g != nil; g = g.parent {
		if g.detached.Load() {
			continue
		}
		if g.service == nil {
			g.service = make(map[uint32]ioService)
		}
		state, policy := g.service[r.minor], g.policies[r.minor]
		weight := policy.weight
		if weight == 0 {
			weight = g.weight()
		}
		if g.parent != nil {
			state.pass = max(state.pass, g.parent.service[r.minor].floor) + (transfer.ReadBytes+transfer.WriteBytes)*10000/weight
		}
		l := policy.limits
		state.nextRead = nextIOTime(now, state.nextRead, transfer.ReadBytes, transfer.Reads, l.rbps, l.riops)
		state.nextWrite = nextIOTime(now, state.nextWrite, transfer.WriteBytes, transfer.Writes, l.wbps, l.wiops)
		g.service[r.minor] = state
		if transfer.ReadBytes != 0 && state.nextRead.After(deadline) {
			deadline = state.nextRead
		}
		if transfer.WriteBytes != 0 && state.nextWrite.After(deadline) {
			deadline = state.nextWrite
		}
	}
	return deadline
}

func (r *ioRequest) complete(ctx context.Context, transfer kernel.BackingIOStats) {
	s := r.group.scheduler
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[r.minor]
	d.busy--
	d.notify()
	if transfer.ReadBytes == 0 && transfer.WriteBytes == 0 {
		return
	}
	deadline := r.chargeLocked(transfer)
	// Charge completed bytes, not the size requested by the guest. The
	// issuing goroutine pays the debt even for the final accepted AIO.
	for deadline.After(time.Now()) && !r.draining() {
		ch := d.wakeup()
		s.mu.Unlock()
		err := r.waitForDispatch(ctx, ch, deadline)
		s.mu.Lock()
		if err != nil {
			return
		}
		var next time.Time
		if transfer.ReadBytes != 0 {
			next = r.readyAt(kernel.BackingRead)
		}
		if write := r.readyAt(kernel.BackingWrite); transfer.WriteBytes != 0 && write.After(next) {
			next = write
		}
		if next.Before(deadline) {
			deadline = next
		}
	}
}
