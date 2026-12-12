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
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// The Sentry sees pages committed directly by applications only after a
// scan. Poll no more frequently than the CPU accounting tick near a limit,
// at half that frequency away from limits. As with the allocator's regular
// scan, wait at least eight times the preceding scan cost.
const memoryPollInterval = linux.ClockTick
const memoryIdlePollInterval = 2 * memoryPollInterval
const memoryScanBackoff = 8

type memoryEnforcer struct {
	mu      sync.Mutex
	limited map[*memory]struct{}
	paused  bool
	stop    chan struct{}
	done    chan struct{}
}

// +checklocksread:fs.treeMu
func (fs *filesystem) setMemoryLimitLocked(m *memory, limit int64) {
	m.maxBytes.Store(limit)
	fs.updateMemoryEnforcer(m)
}

func (fs *filesystem) updateMemoryEnforcer(m *memory) {
	e := &fs.memoryEnforcer
	e.mu.Lock()
	defer e.mu.Unlock()
	if !m.isActive() || m.maxBytes.Load() == math.MaxInt64 {
		delete(e.limited, m)
		return
	}
	if e.limited == nil {
		e.limited = make(map[*memory]struct{})
	}
	e.limited[m] = struct{}{}
	fs.startMemoryEnforcerLocked()
}

// +checklocks:fs.memoryEnforcer.mu
func (fs *filesystem) startMemoryEnforcerLocked() {
	e := &fs.memoryEnforcer
	if e.paused || e.done != nil || len(e.limited) == 0 {
		return
	}
	e.stop, e.done = make(chan struct{}), make(chan struct{})
	go fs.enforceMemoryLimits(e.stop, e.done)
}

func (fs *filesystem) pauseMemoryEnforcer() {
	e := &fs.memoryEnforcer
	e.mu.Lock()
	if !e.paused && e.stop != nil {
		close(e.stop)
	}
	e.paused = true
	done := e.done
	e.mu.Unlock()
	if done != nil {
		<-done
	}
}

func (fs *filesystem) enforceMemoryLimits(stop <-chan struct{}, done chan struct{}) {
	e := &fs.memoryEnforcer
	defer close(done)
	ctx := fs.kernel.SupervisorContext()
	timer := time.NewTimer(memoryPollInterval)
	defer timer.Stop()
	var limited []*memory
	for {
		select {
		case <-stop:
		case <-timer.C:
		}
		e.mu.Lock()
		if e.paused || len(e.limited) == 0 {
			e.stop, e.done = nil, nil
			e.mu.Unlock()
			return
		}
		for m := range e.limited {
			limited = append(limited, m)
		}
		e.mu.Unlock()
		start := time.Now()
		delay := memoryIdlePollInterval
		if fs.root.Inode().(*cgroup).checkMemoryLimits(ctx, limited) {
			delay = memoryPollInterval
		}
		clear(limited)
		limited = limited[:0]
		timer.Reset(max(delay, memoryScanBackoff*time.Since(start)))
	}
}

var _ vfs.FilesystemImplSaveRestoreExtension = (*filesystem)(nil)

func (fs *filesystem) PrepareSave(context.Context, vfs.PrepareSaveOptions) error {
	fs.pauseMemoryEnforcer()
	return nil
}

func (fs *filesystem) BeforeResume(context.Context) {
	fs.memoryEnforcer.mu.Lock()
	defer fs.memoryEnforcer.mu.Unlock()
	fs.memoryEnforcer.paused = false
	fs.startMemoryEnforcerLocked()
}

func (fs *filesystem) CompleteRestore(context.Context, vfs.CompleteRestoreOptions) error {
	fs.treeMu.RLock()
	defer fs.treeMu.RUnlock()
	root := fs.root.Inode().(*cgroup)
	restore := func(c *cgroup) bool {
		if m, ok := c.ctrls[kernel.Cgroup2Memory].(*memory); ok { // +checklocksforce: c.fs is fs.
			fs.updateMemoryEnforcer(m)
		}
		return true
	}
	restore(root)
	root.walkSubtreeLocked(restore) // +checklocksforce: root.fs is fs.
	return nil
}

func (root *cgroup) checkMemoryLimits(ctx context.Context, limited []*memory) bool {
	charged := make(map[uint32]pgalloc.CgroupMemoryStats)
	root.fs.treeMu.RLock()
	generation := root.fs.memoryGeneration
	for _, m := range limited {
		collectMemCgIDs(m.c, charged) // +checklocksforce: m.c.fs is root.fs.
	}
	root.fs.treeMu.RUnlock()
	mf := root.fs.kernel.MemoryFile()
	reclaim := make(map[uint32]struct{})
	var attempted map[uint32]struct{}
	for {
		if _, err := mf.CgroupUsage(charged); err != nil {
			log.Debugf("cgroup2: scanning memory limits: %v", err)
			return false
		}
		root.fs.treeMu.RLock()
		if generation != root.fs.memoryGeneration {
			root.fs.treeMu.RUnlock()
			return true
		}
		root.collectCachePressureLocked(charged, reclaim)
		for id := range attempted {
			delete(reclaim, id)
		}
		if len(reclaim) == 0 {
			pressure := checkMemorySubtree(ctx, root, charged)
			root.fs.treeMu.RUnlock()
			return pressure.nearLimit
		}
		root.fs.treeMu.RUnlock()
		mf.ReclaimCgroupCache(ctx, reclaim)
		if attempted == nil {
			attempted = make(map[uint32]struct{}, len(reclaim))
		}
		for id := range reclaim {
			attempted[id] = struct{}{}
		}
		clear(reclaim)
	}
}

func limitUsage(s pgalloc.CgroupMemoryStats) uint64 {
	return s.Anonymous + s.Tmpfs + s.Ramdiskfs + s.Mapped + s.PageCache
}

// +checklocksread:c.fs.treeMu
func (c *cgroup) collectCachePressureLocked(charged map[uint32]pgalloc.CgroupMemoryStats, reclaim map[uint32]struct{}) uint64 {
	var used uint64
	for child := range c.children {
		used += child.collectCachePressureLocked(charged, reclaim) // +checklocksforce: child.fs is c.fs.
	}
	m, ok := c.ctrls[kernel.Cgroup2Memory].(*memory)
	if !ok {
		return used
	}
	used += limitUsage(charged[m.id])
	if used <= uint64(m.maxBytes.Load()) {
		return used
	}
	add := func(n *cgroup) bool {
		ctrl, ok := n.ctrls[kernel.Cgroup2Memory].(*memory) // +checklocksforce: n.fs is c.fs.
		if !ok {
			return false
		}
		if s := charged[ctrl.id]; s.PageCache > s.UnevictablePageCache {
			reclaim[ctrl.id] = struct{}{}
		}
		return true
	}
	add(c)
	c.walkSubtreeLocked(add)
	return used
}

// +stateify savable
type oomGate struct {
	pending []*kernel.ThreadGroup
	checks  uint8
}

// allow waits for a killed process to leave and gives its pages another scan
// to disappear before selecting another victim. Persistently charged tmpfs can
// otherwise keep reclaim from ever allowing the next victim to be selected.
func (g *oomGate) allow(over bool, present map[*kernel.ThreadGroup]struct{}) bool {
	if !over {
		*g = oomGate{}
		return false
	}
	for _, group := range g.pending {
		if _, ok := present[group]; ok {
			return false
		}
	}
	if len(g.pending) != 0 && g.checks == 0 {
		g.checks++
		return false
	}
	g.pending = nil
	g.checks = 0
	return true
}

// memoryPressure processes children before their parents, avoiding an ancestor
// kill based on a usage snapshot that still includes a child's new victim.
type memoryPressure struct {
	used      uint64
	nearLimit bool
	killed    bool
}

// +checklocksread:c.fs.treeMu
func checkMemorySubtree(ctx context.Context, c *cgroup, charged map[uint32]pgalloc.CgroupMemoryStats) memoryPressure {
	var pressure memoryPressure
	for child := range c.children {
		p := checkMemorySubtree(ctx, child, charged) // +checklocksforce: child.fs is c.fs.
		pressure.used += p.used
		pressure.nearLimit = pressure.nearLimit || p.nearLimit
		pressure.killed = pressure.killed || p.killed
	}
	m, ok := c.ctrls[kernel.Cgroup2Memory].(*memory)
	if !ok {
		return pressure
	}
	pressure.used += limitUsage(charged[m.id])
	limit := uint64(m.maxBytes.Load())
	if limit == math.MaxInt64 {
		return pressure
	}
	pressure.nearLimit = pressure.nearLimit || pressure.used >= limit/2
	if pressure.used <= limit {
		m.oomGate = oomGate{}
		return pressure
	}
	if !pressure.killed && c.populated() {
		pressure.killed = m.killOverLimit(ctx, limit) // +checklocksforce: m.c is c.
	}
	return pressure
}

type oomCandidate struct {
	task *kernel.Task
	mem  *memory
	pid  kernel.ThreadID
	rss  uint64
	adj  int32
}

func (c oomCandidate) score(limit uint64) int64 {
	adj := int64(c.adj)
	limit = min(limit, math.MaxInt64/2)
	return int64(min(c.rss, math.MaxInt64/2)) + adj*int64(limit/1000) + adj*int64(limit%1000)/1000
}

func selectOOMVictim(candidates []oomCandidate, limit uint64) oomCandidate {
	var victim oomCandidate
	for _, candidate := range candidates {
		if candidate.adj == -1000 || candidate.pid == 0 {
			continue
		}
		if victim.pid == 0 || candidate.score(limit) > victim.score(limit) || (candidate.score(limit) == victim.score(limit) && candidate.pid < victim.pid) {
			victim = candidate
		}
	}
	return victim
}

// +checklocksread:m.c.fs.treeMu
func (m *memory) killOverLimit(ctx context.Context, limit uint64) bool {
	var candidates []oomCandidate
	fs := m.c.fs
	fs.tasksMu.RLock()
	m.c.appendOOMTasks(&candidates)
	m.c.walkSubtreeLocked(func(c *cgroup) bool {
		c.appendOOMTasks(&candidates) // +checklocksforce: c.fs is fs.
		return true
	})
	fs.tasksMu.RUnlock()

	rootPIDNS := fs.kernel.RootPIDNamespace()
	present := make(map[*kernel.ThreadGroup]struct{}, len(candidates))
	for i := range candidates {
		t := candidates[i].task
		present[t.ThreadGroup()] = struct{}{}
		if t.ExitState() != kernel.TaskExitNone || t.ThreadGroup().IsInitIn(rootPIDNS) {
			continue
		}
		candidates[i].pid = rootPIDNS.IDOfThreadGroup(t.ThreadGroup())
		candidates[i].adj = t.OOMScoreAdj()
		candidates[i].rss = t.OOMResidentSize()
	}
	if !m.oomGate.allow(true, present) {
		return true
	}
	m.recordMemoryEvent(ctx, memoryHitMax, memoryOOM)
	victim := selectOOMVictim(candidates, limit)
	if victim.pid == 0 {
		return false
	}
	var group *memory
	for curr := victim.mem; curr != nil; curr = curr.parent {
		if curr.oomGroup.Load() {
			group = curr
		}
		if curr == m {
			break
		}
	}
	if group == nil {
		m.killCandidate(ctx, victim)
	} else {
		for _, c := range candidates {
			if c.pid == 0 || c.adj == -1000 {
				continue
			}
			for curr := c.mem; curr != nil; curr = curr.parent {
				if curr == group {
					m.killCandidate(ctx, c)
					break
				}
			}
		}
		if len(m.oomGate.pending) != 0 {
			group.recordMemoryEvent(ctx, memoryOOMGroupKill)
		}
	}
	return len(m.oomGate.pending) != 0
}

// +checklocksread:c.fs.tasksMu
func (c *cgroup) appendOOMTasks(out *[]oomCandidate) {
	m, _ := c.closestCtrls.Load()[kernel.Cgroup2Memory].(*memory)
	for t := range c.tasks {
		*out = append(*out, oomCandidate{task: t, mem: m})
	}
}

func (m *memory) killCandidate(ctx context.Context, victim oomCandidate) {
	tg := victim.task.ThreadGroup()
	for _, pending := range m.oomGate.pending {
		if pending == tg {
			return
		}
	}
	if err := tg.SendForcedSignal(&linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		return
	}
	m.oomGate.pending = append(m.oomGate.pending, tg)
	victim.mem.recordMemoryEvent(ctx, memoryOOMKill)
	log.Infof("Memory cgroup %q killed process %d in %q", m.c.Path(), victim.pid, victim.mem.c.Path())
}

func (mm *memoryMax) storeLimit(limit int64) error {
	fs := mm.m.c.fs
	fs.treeMu.Lock()
	defer fs.treeMu.Unlock()
	if !mm.m.isActive() || mm.m.c.deleted.Load() {
		return linuxerr.ENODEV
	}
	fs.setMemoryLimitLocked(mm.m, limit)
	return nil
}
