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
)

// memoryProtection is a snapshot in bytes. The root has no protection files
// and doesn't constrain the requests of its immediate children.
type memoryProtection struct {
	mem                      *memory
	parent                   *memoryProtection
	used                     uint64
	min, low                 uint64
	childrenMin, childrenLow uint64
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
