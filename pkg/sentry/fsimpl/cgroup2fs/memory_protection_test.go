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
	"testing"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
)

func newMemoryGroup(parent *memory, id uint32) *memory {
	c := &cgroup{memoryID: id}
	if parent == nil {
		c.fs = &filesystem{}
	} else {
		c.parent = parent.c
		c.fs = parent.c.fs
	}
	c.fs.treeMu.Lock()
	defer c.fs.treeMu.Unlock()
	c.children = make(map[*cgroup]struct{})
	if c.parent != nil {
		c.parent.children[c] = struct{}{}
	}
	m := c.newController(kernel.Cgroup2Memory).(*memory)
	c.ctrls[kernel.Cgroup2Memory] = m
	c.closestCtrls.Store(c.ctrls.fork())
	return m
}

func TestMemoryLimitSaturatesNumericOverflow(t *testing.T) {
	for _, input := range []string{"18446744073709551616", "0x10000000000000000", "18014398509481984K", "18446744073709551616000M"} {
		if got, err := parseMemoryLimit(input); err != nil || got != math.MaxInt64 {
			t.Errorf("parseMemoryLimit(%q) = (%d, %v), want max", input, got, err)
		}
	}
}

func TestNestedMemoryProtection(t *testing.T) {
	page := uint64(hostarch.PageSize)
	root := newMemoryGroup(nil, 1)
	parent := newMemoryGroup(root, 2)
	child := newMemoryGroup(parent, 3)
	leaf := newMemoryGroup(child, 4)
	parent.minBytes.Store(int64(6 * page))
	parent.lowBytes.Store(int64(12 * page))
	child.minBytes.Store(int64(8 * page))
	child.lowBytes.Store(int64(5 * page))
	leaf.minBytes.Store(math.MaxInt64)
	leaf.lowBytes.Store(math.MaxInt64)
	charged := map[uint32]uint64{parent.id: 2 * page, leaf.id: 9 * page}
	root.c.fs.treeMu.RLock()
	defer root.c.fs.treeMu.RUnlock()
	groups := effectiveMemoryProtection(root.c, charged)
	if got := groups[parent.id]; got.used != 11*page || got.low != 11*page {
		t.Errorf("parent usage = %d, low = %d, want 11 pages including direct charges", got.used, got.low)
	}
	if got := groups[leaf.id]; got.min != 6*page || got.low != 5*page {
		t.Errorf("leaf min = %d, low = %d, want 6 and 5 pages after ancestor limits", got.min, got.low)
	}
	parent.minBytes.Store(0)
	if got := effectiveMemoryProtection(root.c, charged)[leaf.id].min; got != 0 {
		t.Errorf("leaf min = %d with unprotected parent, want 0", got)
	}
}

func TestOvercommittedMemoryProtection(t *testing.T) {
	const unit = 1 << 40
	root := newMemoryGroup(nil, 1)
	parent := newMemoryGroup(root, 2)
	a := newMemoryGroup(parent, 3)
	b := newMemoryGroup(parent, 4)
	idle := newMemoryGroup(parent, 5)
	leaf := newMemoryGroup(b, 6)
	parent.minBytes.Store(4 * unit)
	parent.lowBytes.Store(6 * unit)
	for _, m := range []*memory{a, b, idle, leaf} {
		m.minBytes.Store(math.MaxInt64)
		m.lowBytes.Store(math.MaxInt64)
	}
	b.lowBytes.Store(2 * unit)
	charged := map[uint32]uint64{a.id: 2 * unit, leaf.id: 6 * unit}
	root.c.fs.treeMu.RLock()
	defer root.c.fs.treeMu.RUnlock()
	groups := effectiveMemoryProtection(root.c, charged)
	for _, tc := range []struct {
		group *memory
		min   uint64
		low   uint64
	}{
		{a, unit, 2 * unit},
		{b, 3 * unit, 2 * unit},
		{idle, 0, 0},
		{leaf, 3 * unit, 2 * unit},
	} {
		got := groups[tc.group.id]
		if got.min != tc.min || got.low != tc.low {
			t.Errorf("group %d: min = %d, low = %d, want %d and %d", tc.group.id, got.min, got.low, tc.min, tc.low)
		}
	}
}
