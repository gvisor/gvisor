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
	hitLow                   bool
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
	target     *memory
	remaining  uint64
	reclaimed  uint64
	breakLow   bool
	lowSkipped bool
}

func (root *cgroup) reclaimMemory(r *pgalloc.Reclaim) {
	var target *memory
	if r.Reason == pgalloc.ReclaimHigh || r.Reason == pgalloc.ReclaimMax {
		e := &root.fs.memoryEnforcer
		e.mu.Lock()
		target = e.limited[r.Target]
		e.mu.Unlock()
		if target == nil {
			return
		}
		root = target.c
	}
	root.fs.treeMu.RLock()
	if target != nil && ((r.Reason == pgalloc.ReclaimHigh && target.highDeferred.Load() != 0) ||
		(r.Reason == pgalloc.ReclaimMax && target.maxDeferred.Load() != 0)) {
		root.fs.treeMu.RUnlock()
		return
	}
	groups := effectiveMemoryProtection(root, r.Charged)
	root.fs.treeMu.RUnlock()
	budget := memoryReclaim{groups: groups, rootID: root.memoryID, target: target}
	if target != nil {
		used := r.Charged[target.id]
		for id := range groups {
			used += r.Charged[id]
		}
		limit := uint64(target.highBytes.Load())
		if r.Reason == pgalloc.ReclaimMax {
			limit = uint64(target.maxBytes.Load())
		}
		if !target.isActive() || used <= limit {
			return
		}
		budget.remaining = used - limit
	}
	r.Evict(budget.allow, budget.debit)
	if budget.lowSkipped && (budget.remaining != 0 || (r.Reason == pgalloc.ReclaimPressure && budget.reclaimed == 0)) {
		budget.breakLow = true
		r.Evict(budget.allow, budget.debit)
	}
	ctx := root.fs.kernel.SupervisorContext()
	for _, p := range budget.groups {
		if p.hitLow {
			p.mem.recordMemoryEvent(ctx, memoryHitLow)
		}
	}
}

func (b *memoryReclaim) allow(id uint32, bytes uint64) uint64 {
	group := b.groups[id]
	if group == nil && id != b.rootID && (id != 0 || b.target != nil) {
		return 0
	}
	if b.target != nil {
		bytes = min(bytes, b.remaining)
	}
	if p := group; p != nil {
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
	}
	return bytes
}

func (b *memoryReclaim) debit(id uint32, bytes uint64) {
	group := b.groups[id]
	for p := group; p != nil; p = p.parent {
		p.used -= bytes
		if p == group && p.used < p.low {
			p.hitLow = true
		}
	}
	if b.target != nil {
		b.remaining -= bytes
	}
	b.reclaimed += bytes
}
