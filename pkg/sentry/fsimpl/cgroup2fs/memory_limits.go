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
	scanMu  sync.Mutex
	mu      sync.Mutex
	limited map[uint32]*memory
	reclaim map[*memory]struct{}
	paused  bool
	stop    chan struct{}
	done    chan struct{}
}

type memoryChange uint8

const (
	limitsChanged memoryChange = iota
	protectionChanged
)

func (fs *filesystem) updateMemoryEnforcer(m *memory, change memoryChange) uint64 {
	var chargeSeq uint64
	e := &fs.memoryEnforcer
	e.mu.Lock()
	defer e.mu.Unlock()
	_, tracked := e.reclaim[m]
	limited := m.highBytes.Load() != math.MaxInt64 || m.maxBytes.Load() != math.MaxInt64
	enabled := m.isActive() && (limited || m.minBytes.Load() != 0 || m.lowBytes.Load() != 0)
	if enabled {
		if e.reclaim == nil {
			e.reclaim = make(map[*memory]struct{})
		}
		e.reclaim[m] = struct{}{}
	} else {
		delete(e.reclaim, m)
	}
	if enabled || tracked {
		var policy func(*pgalloc.Reclaim)
		if len(e.reclaim) != 0 {
			root := m.c
			for root.parent != nil {
				root = root.parent
			}
			policy = root.reclaimMemory
		}
		if change == limitsChanged {
			chargeSeq = fs.kernel.MemoryFile().SetReclaimLimits(policy)
		} else {
			fs.kernel.MemoryFile().SetReclaimPolicy(policy)
		}
	}
	if !m.isActive() || !limited {
		delete(e.limited, m.id)
		return chargeSeq
	}
	if e.limited == nil {
		e.limited = make(map[uint32]*memory)
	}
	e.limited[m.id] = m
	fs.startMemoryEnforcerLocked()
	return chargeSeq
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
		for _, m := range e.limited {
			limited = append(limited, m)
		}
		e.mu.Unlock()
		start := time.Now()
		delay := memoryIdlePollInterval
		if len(limited) != 0 && fs.root.Inode().(*cgroup).checkMemoryLimits(ctx, limited) {
			delay = memoryPollInterval
		}
		clear(limited)
		limited = limited[:0]
		timer.Reset(max(delay, memoryScanBackoff*time.Since(start)))
	}
}

var _ vfs.FilesystemImplSaveRestoreExtension = (*filesystem)(nil)

// PrepareSave implements vfs.FilesystemImplSaveRestoreExtension.PrepareSave.
func (fs *filesystem) PrepareSave(context.Context, vfs.PrepareSaveOptions) error {
	fs.pauseMemoryEnforcer()
	return nil
}

// BeforeResume implements vfs.FilesystemImplSaveRestoreExtension.BeforeResume.
func (fs *filesystem) BeforeResume(context.Context) {
	fs.memoryEnforcer.mu.Lock()
	defer fs.memoryEnforcer.mu.Unlock()
	fs.memoryEnforcer.paused = false
	fs.startMemoryEnforcerLocked()
}

// CompleteRestore implements vfs.FilesystemImplSaveRestoreExtension.CompleteRestore.
func (fs *filesystem) CompleteRestore(context.Context, vfs.CompleteRestoreOptions) error {
	fs.treeMu.RLock()
	defer fs.treeMu.RUnlock()
	root := fs.root.Inode().(*cgroup)
	restore := func(c *cgroup) bool {
		if m, ok := c.ctrls[kernel.Cgroup2Memory].(*memory); ok { // +checklocksforce: c.fs is fs.
			fs.updateMemoryEnforcer(m, limitsChanged)
		}
		return true
	}
	restore(root)
	root.walkSubtreeLocked(restore) // +checklocksforce: root.fs is fs.
	return nil
}

func (root *cgroup) checkMemoryLimits(ctx context.Context, limited []*memory) bool {
	root.fs.memoryEnforcer.scanMu.Lock()
	defer root.fs.memoryEnforcer.scanMu.Unlock()
	near, err := root.scanMemoryLimits(ctx, limited, nil)
	if err != nil {
		log.Debugf("cgroup2: scanning memory limits: %v", err)
	}
	return near
}

func (root *cgroup) scanMemoryLimits(ctx context.Context, limited []*memory, maxTarget *memory) (bool, error) {
	fs := root.fs
	mf := fs.kernel.MemoryFile()
	for {
		scan := memoryLimitScan{charged: make(map[uint32]pgalloc.CgroupMemoryStats), maxTarget: maxTarget}
		fs.treeMu.RLock()
		generation := fs.memoryGeneration
		for _, m := range limited {
			collectMemCgIDs(m.c, scan.charged) // +checklocksforce: m.c.fs is fs.
		}
		fs.treeMu.RUnlock()
		if _, err := mf.CgroupUsage(scan.charged); err != nil {
			return false, err
		}
		fs.treeMu.RLock()
		if generation != fs.memoryGeneration {
			fs.treeMu.RUnlock()
			if maxTarget == nil {
				return true, nil
			}
			continue
		}
		pressure := scan.checkMemorySubtree(ctx, root) // +checklocksforce: root.fs is fs.
		fs.treeMu.RUnlock()
		if len(scan.overMax) == 0 {
			return pressure.nearLimit || pressure.reclaim, nil
		}
		scan.maxReclaim.Wait()
		for id := range scan.charged {
			scan.charged[id] = pgalloc.CgroupMemoryStats{}
		}
		if _, err := mf.CgroupUsage(scan.charged); err != nil {
			return true, err
		}
		fs.treeMu.RLock()
		stale := generation != fs.memoryGeneration
		if !stale {
			scan.afterReclaim = true
			scan.checkMemorySubtree(ctx, root) // +checklocksforce: root.fs is fs.
		}
		fs.treeMu.RUnlock()
		if !stale || maxTarget == nil {
			return true, nil
		}
	}
}

// +stateify savable
type oomGate struct {
	requested bool
	pending   []*kernel.ThreadGroup
	checks    uint8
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

type memoryLimitScan struct {
	charged      map[uint32]pgalloc.CgroupMemoryStats
	overMax      map[*memory]struct{}
	maxTarget    *memory
	maxReclaim   *pgalloc.Eviction
	afterReclaim bool
}

type memoryPressure struct {
	resident   uint64
	lastCharge uint64
	hasCache   bool
	reclaim    bool
	nearLimit  bool
	killed     bool
}

// ThrottleMemory implements kernel.Cgroup2.ThrottleMemory.
func (c *cgroup) ThrottleMemory(ctx context.Context, chargedID uint32) {
	m, _ := c.closestCtrls.Load()[kernel.Cgroup2Memory].(*memory)
	if m == nil || m.id != chargedID {
		return
	}
	throttle := false
	for ; m != nil; m = m.parent {
		if m.overHigh.Load() && m.isActive() {
			m.recordMemoryEvent(ctx, memoryHitHigh)
			throttle = true
		}
	}
	if throttle {
		_, _ = ctx.BlockWithTimeout(nil, true, memoryPollInterval)
	}
}

// +checklocksread:c.fs.treeMu
func (scan *memoryLimitScan) checkMemorySubtree(ctx context.Context, c *cgroup) memoryPressure {
	var pressure memoryPressure
	for child := range c.children {
		p := scan.checkMemorySubtree(ctx, child) // +checklocksforce: child.fs is c.fs.
		pressure.resident += p.resident
		pressure.lastCharge = max(pressure.lastCharge, p.lastCharge)
		pressure.hasCache = pressure.hasCache || p.hasCache
		pressure.reclaim = pressure.reclaim || p.reclaim
		pressure.nearLimit = pressure.nearLimit || p.nearLimit
		pressure.killed = pressure.killed || p.killed
	}
	m, ok := c.ctrls[kernel.Cgroup2Memory].(*memory)
	if !ok {
		return pressure
	}
	s := scan.charged[m.id]
	pressure.resident += totalMemoryUsage(s.MemoryStats)
	pressure.lastCharge = max(pressure.lastCharge, s.LastCharge)
	pressure.hasCache = pressure.hasCache || s.PageCache > s.UnevictablePageCache
	if scan.maxTarget != nil && m != scan.maxTarget {
		return pressure
	}
	if high := uint64(m.highBytes.Load()); scan.maxTarget == nil && high != math.MaxInt64 && pressure.lastCharge >= m.highDeferred.Load() {
		m.highDeferred.Store(0)
		over := pressure.resident > high
		pressure.nearLimit = pressure.nearLimit || over
		newCharge := pressure.lastCharge > m.lastHighCharge
		if !m.overHigh.Swap(over) && over && newCharge {
			m.recordMemoryEvent(ctx, memoryHitHigh)
		}
		if !scan.afterReclaim {
			m.lastHighCharge = pressure.lastCharge
			if over && pressure.hasCache && (newCharge || c.populated()) {
				c.fs.kernel.MemoryFile().StartReclaim(pgalloc.ReclaimHigh, m.id)
				pressure.reclaim = true
			}
		}
	}
	limit := uint64(m.maxBytes.Load())
	if limit == math.MaxInt64 || pressure.lastCharge < m.maxDeferred.Load() {
		return pressure
	}
	m.maxDeferred.Store(0)
	pressure.nearLimit = pressure.nearLimit || pressure.resident >= limit/2
	if pressure.resident <= limit {
		m.oomGate = oomGate{}
		return pressure
	}
	if !scan.afterReclaim {
		newPressure := scan.maxTarget == m || pressure.lastCharge > m.lastMaxCharge
		if newPressure {
			m.oomGate.requested = true
			m.lastMaxCharge = pressure.lastCharge
			m.recordMemoryEvent(ctx, memoryHitMax)
		} else if !c.populated() {
			m.oomGate = oomGate{}
			return pressure
		}
		if pressure.hasCache {
			scan.maxReclaim = c.fs.kernel.MemoryFile().StartReclaim(pgalloc.ReclaimMax, m.id)
			pressure.reclaim = true
		}
		if !m.oomGate.requested && len(m.oomGate.pending) == 0 {
			return pressure
		}
		if scan.overMax == nil {
			scan.overMax = make(map[*memory]struct{})
		}
		scan.overMax[m] = struct{}{}
	} else if _, over := scan.overMax[m]; over && !pressure.killed {
		m.oomGate.requested = false
		if scan.maxTarget == m || c.populated() {
			pressure.killed = scan.killOverLimit(ctx, m, limit) // +checklocksforce: m.c is c.
		}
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
func (scan *memoryLimitScan) killOverLimit(ctx context.Context, m *memory, limit uint64) bool {
	var candidates []oomCandidate
	fs := m.c.fs
	fs.tasksMu.RLock()
	m.c.appendOOMTasks(&candidates)
	m.c.walkSubtreeLocked(func(c *cgroup) bool {
		c.appendOOMTasks(&candidates) // +checklocksforce: c.fs is fs.
		return true
	})
	fs.tasksMu.RUnlock()

	present := make(map[*kernel.ThreadGroup]struct{}, len(candidates))
	for i := range candidates {
		rootPIDNS := fs.kernel.RootPIDNamespace()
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
	victim := selectOOMVictim(candidates, limit)
	if scan.maxTarget == m || victim.pid != 0 {
		m.recordMemoryEvent(ctx, memoryOOM)
	}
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
