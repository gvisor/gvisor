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
	"math"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

func TestOOMScoreUsesLimitWithoutOverflow(t *testing.T) {
	const limit = 1 << 62
	candidates := []oomCandidate{
		{pid: 1, footprint: 1 << 60, adj: -1000},
		{pid: 2, footprint: 4096, adj: 990},
		{pid: 3, footprint: 4096, adj: 995},
	}
	if got := selectOOMVictim(candidates, limit).pid; got != 3 {
		t.Fatalf("victim = %d, want 3 (highest eligible adjustment at 4 EiB)", got)
	}
}

func TestOOMGateWaitsForKilledGroupAndReclaim(t *testing.T) {
	var gate oomGate
	if !gate.allow(true, nil) {
		t.Fatal("initial over-limit check did not permit an OOM kill")
	}
	group := &kernel.ThreadGroup{}
	gate.pending = append(gate.pending, group)
	for i := 0; i < 3; i++ {
		if gate.allow(true, map[*kernel.ThreadGroup]struct{}{group: {}}) {
			t.Fatal("another victim was permitted before the prior victim left")
		}
	}
	if gate.allow(true, nil) || !gate.allow(true, nil) {
		t.Fatal("continued pressure must allow a victim only after the settling check")
	}
}

func TestRootMemoryControlScopeAndReclaimableCache(t *testing.T) {
	if err := usage.Init(); err != nil {
		t.Fatal(err)
	}
	fd, err := memutil.CreateMemFD("cgroup-memory-stat-test", 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "cgroup-memory-stat-test")
	mf, err := pgalloc.NewMemoryFile(file, pgalloc.MemoryFileOpts{})
	if err != nil {
		file.Close()
		t.Fatal(err)
	}
	t.Cleanup(mf.Destroy)
	k := &kernel.Kernel{}
	k.SetMemoryFile(mf)
	root := &cgroup{fs: &filesystem{kernel: k}}
	const rootID, foreignID uint32 = 41, 42
	mem := &memory{c: root, id: rootID}
	root.fs.treeMu.Lock()
	root.ctrls[kernel.Cgroup2Memory] = mem
	root.fs.treeMu.Unlock()

	ctx := context.Background()
	page := uint64(hostarch.PageSize)
	for i, id := range []uint32{rootID, rootID, foreignID, 0} {
		kind := usage.PageCache
		if i >= 2 {
			kind = usage.Anonymous
		}
		fr, err := mf.Allocate(page, pgalloc.AllocOpts{
			Kind:   kind,
			Mode:   pgalloc.AllocateUncommitted,
			Charge: pgalloc.MemoryCgroupChargeFromContext(context.WithValue(ctx, pgalloc.CtxMemoryCgroupID, id)),
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { mf.DecRef(fr) })
		if _, err := file.WriteAt([]byte{1}, int64(fr.Start)); err != nil {
			t.Fatalf("populate page for cgroup ID %d: %v", id, err)
		}
		if i == 1 {
			mf.SetPageCacheReclaimability(fr, pgalloc.PageCacheReclaimable)
		}
	}

	current, err := root.ReadControl(ctx, "memory.current")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := strconv.ParseUint(strings.TrimSpace(current), 10, 64); err != nil || got != 2*page {
		t.Errorf("root control query memory.current = %q; want %d", current, 2*page)
	}
	var stat bytes.Buffer
	if err := (&memoryStat{m: mem}).Generate(ctx, &stat); err != nil {
		t.Fatal(err)
	}
	fields := make(map[string]string)
	for line := range strings.SplitSeq(stat.String(), "\n") {
		if name, value, ok := strings.Cut(line, " "); ok {
			fields[name] = value
		}
	}
	for name, want := range map[string]uint64{"anon": 2 * page, "file": 2 * page, "inactive_file": page} {
		if fields[name] != fmt.Sprint(want) {
			t.Errorf("root memory.stat %s = %q, want %d", name, fields[name], want)
		}
	}
}

// accountedContext returns a test context whose MemoryFile charges pages to
// memory cgroups, which the MemoryFile of contexttest.Context does not.
func accountedContext(t *testing.T) context.Context {
	t.Helper()
	if err := usage.Init(); err != nil {
		t.Fatal(err)
	}
	fd, err := memutil.CreateMemFD("cgroup-accounted-memory", 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "cgroup-accounted-memory")
	mf, err := pgalloc.NewMemoryFile(file, pgalloc.MemoryFileOpts{})
	if err != nil {
		file.Close()
		t.Fatal(err)
	}
	ctx := contexttest.Context(t)
	pgalloc.MemoryFileFromContext(ctx).Destroy()
	return context.WithValue(ctx, pgalloc.CtxMemoryFile, mf)
}

func chargedTask(t *testing.T, ctx context.Context, id uint32, data []byte) (*kernel.Task, *mm.MemoryManager) {
	t.Helper()
	cpuid.Initialize()
	ctx = context.WithValue(ctx, pgalloc.CtxMemoryCgroupID, id)
	mgr, err := mm.NewMemoryManager(platform.FromContext(ctx), pgalloc.MemoryFileFromContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mgr.DecUsers(ctx) })
	if _, err := mgr.SetMmapLayout(arch.New(arch.Host), limits.FromContext(ctx)); err != nil {
		t.Fatal(err)
	}
	addr, err := mgr.MMap(ctx, memmap.MMapOpts{
		Length:   uint64(len(data)),
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
		Private:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.CopyOut(ctx, addr, data, usermem.IOOpts{}); err != nil {
		t.Fatal(err)
	}
	task := &kernel.Task{}
	task.WithMuLocked(func(t *kernel.Task) { t.TaskImage().MemoryManager = mgr })
	task.SetMemCgID(id)
	return task, mgr
}

func TestIncompressibleReclaimIsNotSwapExhaustion(t *testing.T) {
	ctx := accountedContext(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	t.Cleanup(mf.Destroy)
	m := &memory{parent: &memory{}, id: 7}
	page := uint64(hostarch.PageSize)
	m.swap.maxBytes.Store(int64(page))
	mf.SetSwapAccount(m.id, m)
	data := make([]byte, page)
	if _, err := rand.NewChaCha8([32]byte{}).Read(data); err != nil {
		t.Fatal(err)
	}
	task, mgr := chargedTask(t, ctx, m.id, data)
	charged := map[uint32]pgalloc.CgroupMemoryStats{m.id: {}}
	if _, err := mf.CgroupUsage(charged); err != nil {
		t.Fatal(err)
	}
	req := reclaimRequest{target: page, owners: []*memory{m}, tasks: []*kernel.Task{task}}
	req.reclaim(ctx, charged, make(map[uint32]bool))
	if m.swap.fail.Load() != 0 || m.swap.current.Load() != 0 || mgr.ResidentSetSize() != page {
		t.Fatalf("codec refusal: failures %d, swap %d, RSS %d", m.swap.fail.Load(), m.swap.current.Load(), mgr.ResidentSetSize())
	}
	m.swap.maxBytes.Store(0)
	req.reclaim(ctx, charged, make(map[uint32]bool))
	if m.swap.fail.Load() != 0 {
		t.Fatalf("unchanged refused page was retried: %d failures", m.swap.fail.Load())
	}
	quota, _ := chargedTask(t, ctx, m.id, make([]byte, page))
	if _, err := mf.CgroupUsage(nil); err != nil {
		t.Fatal(err)
	}
	req.tasks = append(req.tasks, quota)
	req.reclaim(ctx, charged, make(map[uint32]bool))
	if m.swap.fail.Load() != 1 || m.swap.max.Load() != 1 {
		t.Fatalf("quota refusal: failures %d, max %d, want 1 each", m.swap.fail.Load(), m.swap.max.Load())
	}
}

func TestOOMVictimIncludesSwappedPages(t *testing.T) {
	ctx := accountedContext(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	t.Cleanup(mf.Destroy)
	page := uint64(hostarch.PageSize)
	large, mgr := chargedTask(t, ctx, 7, make([]byte, 5*page))
	small, _ := chargedTask(t, ctx, 7, make([]byte, 2*page))
	if _, err := mf.CgroupUsage(nil); err != nil {
		t.Fatal(err)
	}
	if n, err := mgr.SwapOut(7, 4*page); n != 4*page || err != nil {
		t.Fatalf("evicted %d bytes: %v", n, err)
	}
	candidates := []oomCandidate{
		{pid: 2, footprint: small.OOMMemorySize()},
		{pid: 3, footprint: large.OOMMemorySize()},
	}
	if got := selectOOMVictim(candidates, 2*page).pid; got != 3 || mgr.ResidentSetSize() != page {
		t.Fatalf("victim = %d, large RSS = %d; want PID 3 with one resident page", got, mgr.ResidentSetSize())
	}
}

func TestReclaimFollowsChargesAfterMigration(t *testing.T) {
	ctx := accountedContext(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	t.Cleanup(mf.Destroy)
	k := &kernel.Kernel{}
	k.SetMemoryFile(mf)
	k.Swappiness.Store(60)
	root := &cgroup{fs: &filesystem{kernel: k}}
	a := &cgroup{fs: root.fs, parent: root}
	b := &cgroup{fs: root.fs, parent: root}
	m := &memory{c: a, parent: &memory{}, id: 7}
	page := uint64(hostarch.PageSize)
	m.maxBytes.Store(int64(page))
	m.highBytes.Store(int64(page))
	moved, mgr := chargedTask(t, ctx, m.id, make([]byte, 2*page))
	moved.SetMemCgID(8)
	other := &kernel.Task{}
	root.fs.treeMu.Lock()
	root.children = map[*cgroup]struct{}{a: {}, b: {}}
	a.ctrls[kernel.Cgroup2Memory] = m // +checklocksforce: a.fs is root.fs.
	root.fs.tasksMu.Lock()
	a.tasks = map[*kernel.Task]struct{}{other: {}} // +checklocksforce: a.fs is root.fs.
	b.tasks = map[*kernel.Task]struct{}{moved: {}} // +checklocksforce: b.fs is root.fs.
	root.fs.tasksMu.Unlock()
	root.fs.treeMu.Unlock()
	charged := map[uint32]pgalloc.CgroupMemoryStats{m.id: {}}
	if _, err := mf.CgroupUsage(charged); err != nil {
		t.Fatal(err)
	}
	root.fs.treeMu.RLock()
	req := m.planReclaim(ctx, charged) // +checklocksforce: m.c.fs is root.fs.
	root.fs.treeMu.RUnlock()
	progress := make(map[uint32]bool)
	req.reclaim(ctx, charged, progress)
	root.fs.treeMu.RLock()
	checkMemorySubtree(ctx, a, charged, progress) // +checklocksforce: a.fs is root.fs.
	root.fs.treeMu.RUnlock()
	for _, controller := range []*memory{m, m.parent} {
		if hits, ooms := controller.events[memoryHitMax].Load(), controller.events[memoryOOM].Load(); hits != 1 || ooms != 0 {
			t.Errorf("successful hard limit reclaim: max %d, oom %d; want 1, 0", hits, ooms)
		}
	}
	if mgr.SwappedBytes() != page || charged[m.id].Anonymous != page {
		t.Fatalf("migrated MM swapped %d, original charge %d; want one page each", mgr.SwappedBytes(), charged[m.id].Anonymous)
	}
}

func reclaimTestGroup(t *testing.T, ctx context.Context, data []byte) (*memory, *mm.MemoryManager) {
	t.Helper()
	mf := pgalloc.MemoryFileFromContext(ctx)
	t.Cleanup(mf.Destroy)
	k := &kernel.Kernel{}
	k.SetMemoryFile(mf)
	k.Swappiness.Store(1)
	fs := &filesystem{kernel: k}
	fs.pauseMemoryEnforcer()
	root := &cgroup{fs: fs}
	fs.root = &kernfs.Dentry{}
	fs.root.Init(&fs.Filesystem, root)
	t.Cleanup(func() { fs.root.DecRef(ctx) })
	c := &cgroup{fs: fs, parent: root}
	m := &memory{c: c, parent: &memory{}, id: 7}
	m.highBytes.Store(int64(len(data)))
	task, mgr := chargedTask(t, ctx, m.id, data)
	task.SetMemCgID(8)
	c.fs.treeMu.Lock()
	root.children = map[*cgroup]struct{}{c: {}} // +checklocksforce: root.fs is c.fs.
	c.ctrls[kernel.Cgroup2Memory] = m
	c.closestCtrls.Store(&c.ctrls)
	fs.tasksMu.Lock()
	root.tasks = map[*kernel.Task]struct{}{task: {}} // +checklocksforce: root.fs is fs.
	c.tasksCount.Store(1)
	fs.tasksMu.Unlock()
	c.fs.treeMu.Unlock()
	return m, mgr
}

func TestReclaimProgressAfterLoweringMax(t *testing.T) {
	ctx := accountedContext(t)
	page := uint64(hostarch.PageSize)
	m, mgr := reclaimTestGroup(t, ctx, make([]byte, 5*page))

	for i, scan := range []struct {
		limit, want uint64
	}{
		{2 * page, 3 * page},
		{0, page},
		{0, 0},
	} {
		if err := (&memoryMax{m: m}).storeLimit(int64(scan.limit)); err != nil {
			t.Fatal(err)
		}
		m.c.fs.checkMemoryLimits(ctx, []*memory{m})
		if got, ooms := mgr.ResidentSetSize(), m.events[memoryOOM].Load(); got != scan.want || ooms != 0 {
			t.Fatalf("scan %d: RSS %d, OOMs %d, want RSS %d and no OOM", i, got, ooms, scan.want)
		}
	}
}

type swapQuotaAfterBatch struct {
	*memory
	attempts int
}

func (s *swapQuotaAfterBatch) SwapFull() bool {
	s.attempts++
	return s.attempts > 256
}

func TestUnmapDuringFailedReclaimAvoidsOOM(t *testing.T) {
	ctx := accountedContext(t)
	data := make([]byte, 257*hostarch.PageSize)
	if _, err := rand.NewChaCha8([32]byte{}).Read(data); err != nil {
		t.Fatal(err)
	}
	m, mgr := reclaimTestGroup(t, ctx, data)
	account := &swapQuotaAfterBatch{memory: m}
	pgalloc.MemoryFileFromContext(ctx).SetSwapAccount(m.id, account)
	m.swap.eventsFile = &eventFile{c: m.c}
	entry := waiter.NewFunctionEntry(waiter.EventPri, func(waiter.EventMask) {
		if err := mgr.MUnmap(ctx, 0, uint64(platform.FromContext(ctx).MaxUserAddress().RoundDown())); err != nil {
			t.Errorf("unmap after failed reclaim: %v", err)
		}
	})
	m.swap.eventsFile.notifyQueue.EventRegister(&entry)
	defer m.swap.eventsFile.notifyQueue.EventUnregister(&entry)
	m.c.fs.checkMemoryLimits(ctx, []*memory{m})
	if got := mgr.ResidentSetSize(); got != 0 || mgr.SwappedBytes() != 0 {
		t.Fatalf("after failed reclaim and unmap: RSS %d, swapped %d, want both zero", got, mgr.SwappedBytes())
	}
	if got := m.events[memoryOOM].Load(); got != 0 {
		t.Fatalf("recorded %d OOMs after the charge was released", got)
	}
}

func TestLimitWriteDuringReclaim(t *testing.T) {
	for _, name := range []string{"sibling max", "own high", "own max"} {
		t.Run(name, func(t *testing.T) {
			ctx := accountedContext(t)
			page := uint64(hostarch.PageSize)
			m, _ := reclaimTestGroup(t, ctx, make([]byte, 2*page))
			fs := m.c.fs
			sibling := &cgroup{fs: fs, parent: m.c.parent}
			other := &memory{c: sibling, parent: m.parent, id: 9}
			other.highBytes.Store(math.MaxInt64)
			fs.treeMu.Lock()
			sibling.parent.children[sibling] = struct{}{} // +checklocksforce: sibling.parent.fs is fs.
			sibling.ctrls[kernel.Cgroup2Memory] = other   // +checklocksforce: sibling.fs is fs.
			fs.treeMu.Unlock()
			fs.kernel.MemoryFile().SetSwapAccount(m.id, m)
			m.swap.eventsFile = &eventFile{c: m.c}
			entry := waiter.NewFunctionEntry(waiter.EventPri, func(waiter.EventMask) {
				var err error
				switch name {
				case "sibling max":
					err = (&memoryMax{m: other}).storeLimit(int64(page))
				case "own high":
					_, err = (&memoryHigh{m: m}).Write(ctx, nil, usermem.BytesIOSequence([]byte("0")), 0)
				case "own max":
					err = (&memoryMax{m: m}).storeLimit(int64(page))
				}
				if err != nil {
					t.Error(err)
				}
			})
			m.swap.eventsFile.notifyQueue.EventRegister(&entry)
			defer m.swap.eventsFile.notifyQueue.EventUnregister(&entry)
			fs.checkMemoryLimits(ctx, []*memory{m, other})
			if got := m.swap.max.Load(); got != 1 {
				t.Fatalf("swap quota refusals = %d, want one interleaved limit write", got)
			}
			want := uint64(1)
			if name == "own max" {
				want = 0
			}
			if got := m.events[memoryOOM].Load(); got != want {
				t.Errorf("OOM events = %d, want %d", got, want)
			}
		})
	}
}

func TestNewExcessWaitsForReclaim(t *testing.T) {
	ctx := accountedContext(t)
	page := uint64(hostarch.PageSize)
	m, mgr := reclaimTestGroup(t, ctx, make([]byte, 2*page))
	m.maxBytes.Store(int64(page))
	m.highBytes.Store(int64(page))
	charged := map[uint32]pgalloc.CgroupMemoryStats{m.id: {}}
	m.c.fs.treeMu.RLock()
	m.planReclaim(ctx, charged)
	m.c.fs.treeMu.RUnlock()
	if _, err := m.c.fs.kernel.MemoryFile().CgroupUsage(charged); err != nil {
		t.Fatal(err)
	}
	m.c.fs.treeMu.RLock()
	p := checkMemorySubtree(ctx, m.c, charged, nil)
	m.c.fs.treeMu.RUnlock()
	if !p.nearLimit || m.events[memoryOOM].Load() != 0 || m.SwapDelay(ctx) != 0 {
		t.Fatal("new excess must trigger a rescan without an OOM or throttle")
	}
	m.c.fs.checkMemoryLimits(ctx, []*memory{m})
	if got := mgr.SwappedBytes(); got != page || m.events[memoryHitMax].Load() != 1 || m.events[memoryOOM].Load() != 0 {
		t.Fatalf("after rescan: swapped %d, max %d, OOM %d; want one page, one max event and no OOM", got, m.events[memoryHitMax].Load(), m.events[memoryOOM].Load())
	}
}

func TestRefaultsCannotDeferOOMIndefinitely(t *testing.T) {
	ctx := context.Background()
	page := uint64(hostarch.PageSize)
	c := &cgroup{fs: &filesystem{kernel: &kernel.Kernel{}}}
	m := &memory{c: c, id: 7}
	m.maxBytes.Store(int64(page))
	c.fs.tasksMu.Lock()
	c.tasksCount.Store(1)
	c.fs.tasksMu.Unlock()
	c.fs.treeMu.Lock()
	defer c.fs.treeMu.Unlock()
	c.ctrls[kernel.Cgroup2Memory] = m
	c.closestCtrls.Store(&c.ctrls)
	charged := make(map[uint32]pgalloc.CgroupMemoryStats)
	progress := map[uint32]bool{m.id: true}
	for i, pages := range []uint64{4, 3, 2, 2} {
		var s pgalloc.CgroupMemoryStats
		s.Tmpfs = 2 * page
		s.Anonymous = (pages - 2) * page
		charged[m.id] = s
		m.planReclaim(ctx, charged) // +checklocksforce: m.c is c.
		checkMemorySubtree(ctx, c, charged, progress)
		if got := m.events[memoryOOM].Load(); (got != 0) != (i == 3) {
			t.Fatalf("scan %d with %d pages after reclaim: got %d OOM events, want OOM only on stalled scan", i, pages, got)
		}
	}
}

func TestHighThrottleRequiresChargeAndFault(t *testing.T) {
	ctx := accountedContext(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	t.Cleanup(mf.Destroy)
	k := &kernel.Kernel{}
	k.SetMemoryFile(mf)
	k.Swappiness.Store(0)
	c := &cgroup{fs: &filesystem{kernel: k}}
	m := &memory{c: c, parent: &memory{}, id: 7}
	mf.SetSwapAccount(m.id, m)
	page := uint64(hostarch.PageSize)
	m.maxBytes.Store(int64(4 * page))
	m.highBytes.Store(int64(page))
	c.fs.treeMu.Lock()
	c.ctrls[kernel.Cgroup2Memory] = m
	c.fs.treeMu.Unlock()
	var s pgalloc.CgroupMemoryStats
	s.Tmpfs = 2 * page
	poll := func() {
		c.fs.treeMu.RLock()
		defer c.fs.treeMu.RUnlock()
		charged := map[uint32]pgalloc.CgroupMemoryStats{m.id: s}
		m.planReclaim(ctx, charged) // +checklocksforce: m.c is c.
		checkMemorySubtree(ctx, c, charged, nil)
	}
	for range 3 {
		poll()
	}
	if got := m.events[memoryHitHigh].Load(); got != 0 {
		t.Fatalf("idle polls generated %d throttles", got)
	}
	if d := mf.SwapDelay(ctx, m.id); d <= 0 {
		t.Fatalf("new over-high charge did not delay the next fault: %v", d)
	}
	poll()
	if d := mf.SwapDelay(ctx, m.id); d != 0 || m.events[memoryHitHigh].Load() != 1 {
		t.Fatalf("unchanged charges caused a second delay: %v, events %d", d, m.events[memoryHitHigh].Load())
	}
	s.Tmpfs += page
	poll()
	if d := mf.SwapDelay(ctx, m.id); d <= 0 || m.events[memoryHitHigh].Load() != 2 {
		t.Fatalf("additional charge: delay %v, events %d", d, m.events[memoryHitHigh].Load())
	}
}

func TestHighThrottleAfterReclaim(t *testing.T) {
	page := uint64(hostarch.PageSize)
	for _, tc := range []struct {
		name   string
		pages  uint64
		events uint64
	}{
		{"satisfied", 6, 0},
		{"retry hits quota", 7, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := accountedContext(t)
			m, mgr := reclaimTestGroup(t, ctx, make([]byte, tc.pages*page))
			m.maxBytes.Store(math.MaxInt64)
			m.highBytes.Store(int64(4 * page))
			m.swap.maxBytes.Store(int64(2 * page))
			m.swap.highBytes.Store(math.MaxInt64)
			mf := pgalloc.MemoryFileFromContext(ctx)
			mf.SetSwapAccount(m.id, m)
			charged := map[uint32]pgalloc.CgroupMemoryStats{m.id: {}}
			if _, err := mf.CgroupUsage(charged); err != nil {
				t.Fatal(err)
			}
			m.c.fs.treeMu.RLock()
			req := m.planReclaim(ctx, charged)
			m.c.fs.treeMu.RUnlock()
			if d := mf.SwapDelay(ctx, m.id); d != 0 {
				t.Fatalf("fault before reclaim incurred delay %v", d)
			}
			progress := make(map[uint32]bool)
			req.reclaim(ctx, charged, progress)
			m.c.fs.treeMu.RLock()
			checkMemorySubtree(ctx, m.c, charged, progress)
			m.c.fs.treeMu.RUnlock()
			if got := mgr.SwappedBytes(); got != 2*page {
				t.Fatalf("first batch swapped %d bytes, want %d", got, 2*page)
			}
			if d := mf.SwapDelay(ctx, m.id); d != 0 || m.events[memoryHitHigh].Load() != 0 {
				t.Fatalf("fault after successful batch incurred delay %v, high events %d", d, m.events[memoryHitHigh].Load())
			}
			m.c.fs.checkMemoryLimits(ctx, []*memory{m})
			want := highDelay((tc.pages-2)*page, 4*page)
			if d := mf.SwapDelay(ctx, m.id); d != want || m.events[memoryHitHigh].Load() != tc.events {
				t.Fatalf("after retry: delay %v, events %d, want %v and %d", d, m.events[memoryHitHigh].Load(), want, tc.events)
			}
		})
	}
}

func TestPressureReclaimsAnonymousPagesBeforeOOM(t *testing.T) {
	ctx := context.Background()
	page := uint64(hostarch.PageSize)
	k := &kernel.Kernel{}
	k.Swappiness.Store(60)
	c := &cgroup{fs: &filesystem{kernel: k}}
	m := &memory{c: c, id: 7}
	m.highBytes.Store(int64(page))
	m.maxBytes.Store(int64(2 * page))
	c.fs.treeMu.Lock()
	defer c.fs.treeMu.Unlock()
	c.ctrls[kernel.Cgroup2Memory] = m
	s := pgalloc.CgroupMemoryStats{}
	s.Anonymous, s.PageCache = 3*page, 4*page
	charged := map[uint32]pgalloc.CgroupMemoryStats{m.id: s}
	req := m.planReclaim(ctx, charged) // +checklocksforce: m.c is c.
	if req.target != 2*page || len(req.owners) != 1 || req.owners[0] != m {
		t.Fatalf("reclaim target %d, owners %v: want two anonymous pages from this cgroup", req.target, req.owners)
	}
	if got := m.events[memoryHitHigh].Load(); got != 0 {
		t.Errorf("reclaim planning reported %d task throttles", got)
	}
	p := checkMemorySubtree(ctx, c, charged, map[uint32]bool{m.id: true})
	if p.killed || !p.nearLimit || p.used != 3*page {
		t.Fatalf("pressure after partial reclaim = %+v, want a rescan without killing", p)
	}
	m.highBytes.Store(int64(4 * page))
	if got := m.planReclaim(ctx, charged).target; got != page { // +checklocksforce: m.c is c.
		t.Errorf("hard limit reclaim target = %d, want %d", got, page)
	}
	s.Anonymous = 1024 * page
	charged[m.id] = s
	var previous uint64
	for _, value := range []int32{0, 1, 60, 100, 200} {
		k.Swappiness.Store(value)
		got := m.planReclaim(ctx, charged).target // +checklocksforce: m.c is c.
		if value == 0 && got != 0 {
			t.Errorf("zero swappiness scheduled %d bytes of anonymous reclaim", got)
		}
		if value > 0 && (got <= previous || got > 256*page || got%page != 0) {
			t.Errorf("swappiness %d: got %d after %d, want increasing whole-page budget within one pass", value, got, previous)
		}
		previous = got
	}
}
