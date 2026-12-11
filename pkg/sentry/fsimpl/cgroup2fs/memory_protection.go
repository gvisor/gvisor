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
	"math/bits"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
)

// memoryProtection is a snapshot in bytes. The root has no protection files
// and doesn't constrain the requests of its immediate children.
type memoryProtection struct {
	mem                      *memory
	parent                   *memoryProtection
	used                     uint64
	min, low                 uint64
	childrenMin, childrenLow uint64
	hitLow, hitHigh          bool
}

// effectiveMemoryProtection counts only usage below each requested boundary
// when dividing an overcommitted parent's protection, as in Linux's
// effective_protection(). Min and low have independent budgets.
//
// +checklocksread:root.fs.treeMu
func effectiveMemoryProtection(root *cgroup, charged map[uint32]uint64) map[uint32]*memoryProtection {
	groups := make(map[uint32]*memoryProtection, len(charged))
	var order []*memoryProtection
	root.walkSubtreeLocked(func(c *cgroup) bool {
		m, ok := c.ctrls[kernel.Cgroup2Memory].(*memory) // +checklocksforce: c.fs is root.fs.
		if !ok {
			return false
		}
		p := &memoryProtection{mem: m, parent: groups[m.parent.id], used: charged[m.id]}
		groups[m.id] = p
		order = append(order, p)
		return true
	})
	for i := len(order) - 1; i >= 0; i-- {
		p := order[i]
		p.min = min(p.used, uint64(p.mem.minBytes.Load()))
		p.low = min(p.used, uint64(p.mem.lowBytes.Load()))
		if parent := p.parent; parent != nil {
			parent.used += p.used
			parent.childrenMin += p.min
			parent.childrenLow += p.low
		}
	}
	for _, p := range order {
		if parent := p.parent; parent != nil {
			p.min = protectionShare(p.min, parent.childrenMin, parent.min)
			p.low = protectionShare(p.low, parent.childrenLow, parent.low)
		}
	}
	return groups
}

func protectionShare(request, total, budget uint64) uint64 {
	if total <= budget {
		return request
	}
	hi, lo := bits.Mul64(request, budget)
	share, _ := bits.Div64(hi, lo, total)
	return hostarch.PageRoundDown(share)
}

type memoryReclaim struct {
	groups     map[uint32]*memoryProtection
	rootID     uint32
	reason     pgalloc.ReclaimReason
	reclaimed  uint64
	breakLow   bool
	lowSkipped bool
}

// reclaimMemory runs without treeMu across cache writeback. A global pressure
// notification has no byte target, so any progress satisfies it. A high limit
// has a target, and can still need a second pass after partial progress.
func (root *cgroup) reclaimMemory(r *pgalloc.Reclaim) {
	root.fs.treeMu.RLock()
	budget := memoryReclaim{groups: effectiveMemoryProtection(root, r.Charged), rootID: root.memoryID, reason: r.Reason}
	root.fs.treeMu.RUnlock()
	r.Evict(budget.allow, budget.debit)
	if budget.lowSkipped && (r.Reason == pgalloc.ReclaimHigh || (r.Reason == pgalloc.ReclaimPressure && budget.reclaimed == 0)) {
		budget.breakLow = true
		r.Evict(budget.allow, budget.debit)
	}
	ctx := root.fs.kernel.SupervisorContext()
	for _, p := range budget.groups {
		if p.hitLow {
			p.mem.recordMemoryEvent(ctx, memoryHitLow)
		}
		if p.hitHigh {
			p.mem.recordMemoryEvent(ctx, memoryHitHigh)
		}
	}
}

func (b *memoryReclaim) allow(id uint32, bytes uint64) uint64 {
	group := b.groups[id]
	// A new controller may have appeared below a protected parent since the snapshot.
	if group == nil && id != 0 && id != b.rootID {
		return 0
	}
	var excess uint64
	for p := group; p != nil; p = p.parent {
		if p.used <= p.min {
			return 0
		}
		bytes = min(bytes, p.used-p.min)
		if !b.breakLow && p.low > p.min && p.used-bytes < p.low {
			b.lowSkipped = true
			if p.used <= p.low {
				return 0
			}
			bytes = p.used - p.low
		}
		if high := uint64(p.mem.highBytes.Load()); p.used > high {
			excess = max(excess, p.used-high)
		}
	}
	if b.reason == pgalloc.ReclaimHigh {
		bytes = min(bytes, excess)
	}
	return bytes
}

// debit charges every ancestor, including those whose children have not
// requested protection. Siblings must not spend the same excess twice.
func (b *memoryReclaim) debit(id uint32, bytes uint64) {
	for p := b.groups[id]; p != nil; p = p.parent {
		if b.reason == pgalloc.ReclaimHigh && p.used > uint64(p.mem.highBytes.Load()) {
			p.hitHigh = true
		}
		p.used -= bytes
		if p.used < p.low {
			p.hitLow = true
		}
	}
	b.reclaimed += bytes
}
