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
	"bytes"
	"fmt"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

// +stateify savable
type memoryStat struct {
	m *memory
}

func (ms *memoryStat) Generate(_ context.Context, buf *bytes.Buffer) error {
	c := ms.m.c
	var s pgalloc.CgroupMemoryStats
	var err error
	if c.parent == nil {
		s, err = c.fs.kernel.MemoryFile().CgroupUsage(nil)
	} else {
		s, err = c.memoryUsage()
	}
	if err != nil {
		return err
	}
	for _, field := range [...]struct {
		name  string
		bytes uint64
	}{
		{"anon", s.Anonymous},
		{"file", s.PageCache + s.Mapped + s.Tmpfs + s.Ramdiskfs},
		{"kernel", s.System},
		{"shmem", s.Tmpfs},
		{"file_mapped", s.Mapped},
		{"inactive_anon", s.Anonymous + s.Tmpfs},
		// The Sentry tracks kinds, not LRU activity. Approximate inactive_file
		// from reclaimable cache; consumers use it to derive working set.
		{"inactive_file", s.PageCache - s.UnevictablePageCache},
		{"active_file", s.Mapped},
	} {
		fmt.Fprintf(buf, "%s %d\n", field.name, field.bytes)
	}
	return nil
}

// +checklocksread:c.fs.treeMu
func collectMemCgIDs(c *cgroup, ids map[uint32]pgalloc.CgroupMemoryStats) {
	if m := c.ctrls[kernel.Cgroup2Memory]; m != nil {
		ids[m.(*memory).id] = pgalloc.CgroupMemoryStats{}
	}
	for child := range c.children {
		collectMemCgIDs(child, ids) // +checklocksforce: child.fs is c.fs.
	}
}

func (c *cgroup) memoryUsage() (pgalloc.CgroupMemoryStats, error) {
	ids := make(map[uint32]pgalloc.CgroupMemoryStats)
	c.fs.treeMu.RLock()
	collectMemCgIDs(c, ids)
	c.fs.treeMu.RUnlock()
	return c.fs.kernel.MemoryFile().CgroupUsage(ids)
}

func totalMemoryUsage(s usage.MemoryStats) uint64 {
	return s.Anonymous + s.PageCache + s.Mapped + s.Tmpfs + s.Ramdiskfs + s.System
}

const (
	memoryHitMax = iota
	memoryOOM
	memoryOOMKill
	memoryOOMGroupKill
	memoryHitLow
	memoryHitHigh
	memoryEventCount
)

func (m *memory) recordMemoryEvent(ctx context.Context, events ...int) {
	for _, event := range events {
		m.localEvents[event].Add(1)
	}
	if m.localEventsFile != nil {
		m.localEventsFile.Notify(ctx)
	}
	for p := m; p != nil; p = p.parent {
		for _, event := range events {
			p.events[event].Add(1)
		}
		if p.eventsFile != nil {
			p.eventsFile.Notify(ctx)
		}
	}
}

// +stateify savable
type memoryEvents struct {
	m     *memory
	local bool
}

func (me *memoryEvents) Generate(_ context.Context, buf *bytes.Buffer) error {
	var events *[memoryEventCount]atomicbitops.Uint64
	if me.local {
		events = &me.m.localEvents
	} else {
		events = &me.m.events
	}
	fmt.Fprintf(buf, "low %d\nhigh %d\nmax %d\noom %d\noom_kill %d\noom_group_kill %d\nsock_throttled 0\n", events[memoryHitLow].Load(), events[memoryHitHigh].Load(), events[memoryHitMax].Load(), events[memoryOOM].Load(), events[memoryOOMKill].Load(), events[memoryOOMGroupKill].Load())
	return nil
}
