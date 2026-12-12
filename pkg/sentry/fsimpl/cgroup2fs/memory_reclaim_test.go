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
	"os"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

func newReclaimHierarchy(t *testing.T) (*memory, *pgalloc.MemoryFile) {
	t.Helper()
	if err := usage.Init(); err != nil {
		t.Fatal(err)
	}
	fd, err := memutil.CreateMemFD("cgroup-reclaim-test", 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "cgroup-reclaim-test")
	mf, err := pgalloc.NewMemoryFile(file, pgalloc.MemoryFileOpts{DelayedEviction: pgalloc.DelayedEvictionManual})
	if err != nil {
		file.Close()
		t.Fatal(err)
	}
	root := newMemoryGroup(nil, 1)
	fs := root.c.fs
	fs.kernel = &kernel.Kernel{}
	fs.kernel.SetMemoryFile(mf)
	fs.pauseMemoryEnforcer()
	t.Cleanup(func() {
		fs.Shutdown()
		if err := mf.DrainEvictions(); err != nil {
			t.Error(err)
		}
		mf.Destroy()
	})
	return root, mf
}

func writeMemoryThreshold(t *testing.T, m *memory, kind memoryThresholdKind, pages int) {
	t.Helper()
	file := memoryThreshold{m: m, kind: kind}
	value := strconv.Itoa(pages * int(hostarch.PageSize))
	if _, err := file.Write(context.Background(), nil, usermem.BytesIOSequence([]byte(value)), 0); err != nil {
		t.Fatal(err)
	}
}

// cachePage owns one real page so tests can distinguish a selected page from
// a page that stayed in the cache for the next reclaim pass.
type cachePage struct {
	mf              *pgalloc.MemoryFile
	fr              memmap.FileRange
	writebackFailed bool
}

func cacheForGroup(t *testing.T, m *memory) *cachePage {
	t.Helper()
	mf := m.c.fs.kernel.MemoryFile()
	ctx := context.WithValue(context.Background(), pgalloc.CtxMemoryCgroupID, m.id)
	fr, err := mf.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{
		Kind:       usage.PageCache,
		Charge:     pgalloc.MemoryCgroupChargeFromContext(ctx),
		ReaderFunc: safemem.ZeroSeq,
	})
	if err != nil {
		t.Fatal(err)
	}
	p := &cachePage{mf: mf, fr: fr}
	mf.SetPageCacheReclaimability(fr, pgalloc.PageCacheReclaimable)
	mf.MarkEvictable(p, pgalloc.EvictableRange{End: fr.Length()})
	return p
}

func (p *cachePage) Reclaim(ctx context.Context, r *pgalloc.Reclaim) {
	if p.fr.Length() != 0 && r.NextRange(p.fr).Length() != 0 && !p.writebackFailed {
		p.mf.MarkAllUnevictable(p)
		p.mf.DecRef(p.fr)
		p.fr = memmap.FileRange{}
		r.Reclaimed()
	}
}

func TestMemoryPressureFallsBackToLowButNotMin(t *testing.T) {
	root, mf := newReclaimHierarchy(t)
	hard := newMemoryGroup(root, 2)
	leaf := newMemoryGroup(hard, 3)
	soft := newMemoryGroup(root, 4)
	unprotectedMin := newMemoryGroup(hard, 5)
	unprotectedLow := newMemoryGroup(soft, 6)
	lowLeaf := newMemoryGroup(soft, 7)
	writeMemoryThreshold(t, hard, thresholdMin, 2)
	writeMemoryThreshold(t, leaf, thresholdMin, 1)
	writeMemoryThreshold(t, soft, thresholdLow, 2)
	writeMemoryThreshold(t, lowLeaf, thresholdLow, 1)
	protected := cacheForGroup(t, leaf)
	last := cacheForGroup(t, lowLeaf)
	first := cacheForGroup(t, unprotectedMin)
	second := cacheForGroup(t, unprotectedLow)

	mf.StartReclaim(pgalloc.ReclaimPressure, 0)
	mf.WaitForEvictions()
	if first.fr.Length() != 0 || second.fr.Length() != 0 || last.fr.Length() == 0 || protected.fr.Length() == 0 {
		t.Fatalf("first pressure: unprotected %v and %v, low %v, min %v; only unprotected should be empty", first.fr, second.fr, last.fr, protected.fr)
	}
	if soft.localEvents[memoryHitLow].Load() != 0 {
		t.Error("reclaiming an unprotected child reported a parent low event")
	}
	mf.StartReclaim(pgalloc.ReclaimIdle, 0)
	mf.WaitForEvictions()
	if last.fr.Length() == 0 || protected.fr.Length() == 0 {
		t.Fatal("idle eviction consumed protected cache")
	}
	mf.StartReclaim(pgalloc.ReclaimPressure, 0)
	mf.WaitForEvictions()
	if last.fr.Length() != 0 || protected.fr.Length() == 0 || lowLeaf.localEvents[memoryHitLow].Load() != 1 {
		t.Fatalf("second pressure: low %v, min %v, low events %d; want only min retained and one low event", last.fr, protected.fr, lowLeaf.localEvents[memoryHitLow].Load())
	}
	if err := mf.DrainEvictions(); err != nil {
		t.Fatal(err)
	}
	if protected.fr.Length() != 0 {
		t.Fatal("checkpoint drain left protected cache behind")
	}
}

func TestEvictionWaitersStayWithTheirFlight(t *testing.T) {
	root, mf := newReclaimHierarchy(t)
	cacheForGroup(t, root)
	started := make(chan struct{})
	release := make(chan struct{})
	mf.SetReclaimPolicy(func(r *pgalloc.Reclaim) {
		if r.Reason == pgalloc.ReclaimHigh {
			close(started)
			<-release
		}
	})
	first := mf.StartReclaim(pgalloc.ReclaimPressure, 0)
	first.Wait()
	second := mf.StartReclaim(pgalloc.ReclaimHigh, root.id)
	<-started
	woke := make(chan struct{})
	go func() {
		first.Wait()
		close(woke)
	}()
	select {
	case <-woke:
	case <-time.After(5 * time.Second):
		t.Error("waiter for completed pressure reclaim blocked on the next eviction")
	}
	close(release)
	second.Wait()
	<-woke
}

func TestReclaimWaiterCompletesWhileNextRequestIsBlocked(t *testing.T) {
	root, mf := newReclaimHierarchy(t)
	cacheForGroup(t, root)
	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{})
		resume := make(chan struct{})
		mf.SetReclaimPolicy(func(*pgalloc.Reclaim) {
			started <- struct{}{}
			<-resume
		})
		first := mf.StartReclaim(pgalloc.ReclaimHigh, root.id)
		<-started
		second := mf.StartReclaim(pgalloc.ReclaimHigh, root.id)
		resume <- struct{}{}
		<-started
		woke := make(chan struct{})
		go func() {
			first.Wait()
			close(woke)
		}()
		synctest.Wait()
		select {
		case <-woke:
		default:
			t.Error("completed high reclaim still waiting on a later request")
		}
		close(resume)
		second.Wait()
		<-woke
	})
}

func TestPressureRetriesAfterProtectionChangesDuringWalk(t *testing.T) {
	root, mf := newReclaimHierarchy(t)
	leaf := newMemoryGroup(root, 2)
	other := newMemoryGroup(root, 3)
	protected := cacheForGroup(t, leaf)
	unprotected := cacheForGroup(t, other)
	walking := make(chan struct{})
	resume := make(chan struct{})
	mf.SetReclaimPolicy(func(r *pgalloc.Reclaim) {
		close(walking)
		<-resume
		r.Evict(nil, nil)
	})
	flight := mf.StartReclaim(pgalloc.ReclaimPressure, 0)
	<-walking
	writeMemoryThreshold(t, leaf, thresholdMin, 1)
	close(resume)
	flight.Wait()
	if protected.fr.Length() == 0 || unprotected.fr.Length() != 0 {
		t.Fatalf("after policy change: protected %v, unprotected %v, want only the protected page retained", protected.fr, unprotected.fr)
	}
}

func TestPressureRetriesAfterReparentingUnconfiguredChild(t *testing.T) {
	root, mf := newReclaimHierarchy(t)
	parent := newMemoryGroup(root, 2)
	child := newMemoryGroup(parent, 3)
	other := newMemoryGroup(root, 4)
	writeMemoryThreshold(t, other, thresholdMin, 1)
	page := cacheForGroup(t, child)
	protected := cacheForGroup(t, other)
	snapshot := make(chan struct{})
	resume := make(chan struct{})
	first := true
	mf.SetReclaimPolicy(func(r *pgalloc.Reclaim) {
		if first {
			first = false
			close(snapshot)
			<-resume
		}
		root.c.reclaimMemory(r)
	})
	flight := mf.StartReclaim(pgalloc.ReclaimPressure, 0)
	<-snapshot
	parent.c.fs.treeMu.Lock()
	delete(parent.c.children, child.c)
	child.detach()
	parent.c.reparentMemoryChargesLocked(child)
	parent.c.fs.treeMu.Unlock()
	close(resume)
	flight.Wait()
	if page.fr.Length() != 0 || protected.fr.Length() == 0 {
		t.Fatalf("after reparenting: parent %v, protected sibling %v; want only sibling retained", page.fr, protected.fr)
	}
}

func TestMemoryPressureAfterFailedWriteback(t *testing.T) {
	root, mf := newReclaimHierarchy(t)
	soft := newMemoryGroup(root, 2)
	other := newMemoryGroup(root, 3)
	writeMemoryThreshold(t, soft, thresholdLow, 1)
	dirty := cacheForGroup(t, other)
	dirty.writebackFailed = true
	defer func() { dirty.writebackFailed = false }()
	clean := cacheForGroup(t, soft)

	mf.StartReclaim(pgalloc.ReclaimPressure, 0)
	mf.WaitForEvictions()
	if dirty.fr.Length() == 0 || clean.fr.Length() != 0 || soft.localEvents[memoryHitLow].Load() != 1 {
		t.Fatalf("after failed writeback: dirty %v, clean %v, low events %d; want dirty page and one low event", dirty.fr, clean.fr, soft.localEvents[memoryHitLow].Load())
	}
}

func TestMemoryHighReclaimsRelativeToTarget(t *testing.T) {
	root, mf := newReclaimHierarchy(t)
	parent := newMemoryGroup(root, 2)
	target := newMemoryGroup(parent, 3)
	child := newMemoryGroup(target, 4)
	other := newMemoryGroup(parent, 5)
	writeMemoryThreshold(t, parent, thresholdMin, 4)
	writeMemoryThreshold(t, target, thresholdMin, 2)
	writeMemoryThreshold(t, target, thresholdLow, 2)
	writeMemoryThreshold(t, target, thresholdHigh, 0)
	direct := cacheForGroup(t, target)
	below := cacheForGroup(t, child)
	outside := cacheForGroup(t, other)

	charged := map[uint32]pgalloc.CgroupMemoryStats{target.id: {}, child.id: {}}
	if _, err := mf.CgroupUsage(charged); err != nil {
		t.Fatal(err)
	}
	root.c.fs.treeMu.RLock()
	scan := memoryLimitScan{charged: charged}
	pressure := scan.checkMemorySubtree(context.Background(), root.c)
	root.c.fs.treeMu.RUnlock()
	mf.WaitForEvictions()
	if !pressure.reclaim || pressure.killed {
		t.Fatalf("pressure = %+v, want cache reclaim without an OOM kill", pressure)
	}
	if direct.fr.Length() != 0 || below.fr.Length() != 0 || outside.fr.Length() == 0 {
		t.Fatalf("after high: target %v, child %v, sibling %v; want only the sibling retained", direct.fr, below.fr, outside.fr)
	}
	if target.localEvents[memoryHitHigh].Load() != 1 || target.localEvents[memoryHitLow].Load() != 0 {
		t.Errorf("high and low counts = %d and %d, want 1 and 0", target.localEvents[memoryHitHigh].Load(), target.localEvents[memoryHitLow].Load())
	}
}

func TestMemoryHighThrottlesAnonymousCharges(t *testing.T) {
	root, mf := newReclaimHierarchy(t)
	parent := newMemoryGroup(root, 2)
	child := newMemoryGroup(parent, 3)
	other := newMemoryGroup(root, 4)
	writeMemoryThreshold(t, parent, thresholdHigh, 0)
	task := &kernel.Task{}
	task.SetMemCgID(child.id)
	charge := pgalloc.MemoryCgroupChargeFromContext(task.AsyncContext())
	allocate := func() {
		t.Helper()
		fr, err := mf.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{
			Kind:       usage.Anonymous,
			Charge:     charge,
			ReaderFunc: safemem.ZeroSeq,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { mf.DecRef(fr) })
	}
	allocate()
	live := task.AsyncContext().Value(pgalloc.CtxMemoryCgroupID).(*pgalloc.TaskMemoryCgroup)
	live.ChargedID.Store(0)
	for range 2 {
		root.c.checkMemoryLimits(context.Background(), []*memory{parent})
	}
	if parent.localEvents[memoryHitHigh].Load() != 1 || root.events[memoryHitHigh].Load() != 1 {
		t.Fatal("anonymous pressure should report one high event without counting idle polls")
	}
	allocate()
	id := live.ChargedID.Swap(0)
	if id != child.id {
		t.Fatalf("continued charge owner = %d, want %d", id, child.id)
	}
	synctest.Test(t, func(t *testing.T) {
		ctx := task.AsyncContext()
		start := time.Now()
		child.c.ThrottleMemory(ctx, id)
		if delay := time.Since(start); delay <= 0 || delay > linux.ClockTick {
			t.Errorf("continued anonymous charge delayed by %v, want a positive delay of at most one tick", delay)
		}
		if parent.localEvents[memoryHitHigh].Load() != 2 || child.localEvents[memoryHitHigh].Load() != 0 {
			t.Error("continued pressure should count against the over-high ancestor only")
		}
		start = time.Now()
		other.c.ThrottleMemory(ctx, other.id)
		writeMemoryThreshold(t, parent, thresholdHigh, 4)
		child.c.ThrottleMemory(ctx, id)
		if delay := time.Since(start); delay != 0 {
			t.Errorf("sibling or relieved charge delayed by %v", delay)
		}
	})
}

func TestMemoryMaxReclaimsProtectedCacheBeforeOOM(t *testing.T) {
	root, mf := newReclaimHierarchy(t)
	limited := newMemoryGroup(root, 2)
	other := newMemoryGroup(root, 3)
	writeMemoryThreshold(t, limited, thresholdMin, 4)
	writeMemoryThreshold(t, limited, thresholdLow, 4)
	a := cacheForGroup(t, limited)
	b := cacheForGroup(t, limited)
	outside := cacheForGroup(t, other)
	limit := &memoryMax{m: limited}
	ctx := context.Background()
	data := usermem.BytesIOSequence([]byte(strconv.Itoa(int(hostarch.PageSize))))
	if n, err := limit.Write(ctx, nil, data, 0); err != nil || n != data.NumBytes() {
		t.Fatalf("blocking memory.max write = (%d, %v), want (%d, nil)", n, err, data.NumBytes())
	}
	if a.fr.Length()+b.fr.Length() != uint64(hostarch.PageSize) || outside.fr.Length() == 0 {
		t.Fatalf("after max reclaim: limited %v and %v, sibling %v; want one limited page and the sibling", a.fr, b.fr, outside.fr)
	}
	if limited.localEvents[memoryHitMax].Load() != 1 || limited.localEvents[memoryOOM].Load() != 0 {
		t.Fatal("successful max reclaim should report pressure without OOM")
	}
	a.writebackFailed, b.writebackFailed = true, true
	defer func() { a.writebackFailed, b.writebackFailed = false, false }()
	if _, err := limit.Write(ctx, nil, usermem.BytesIOSequence([]byte("0")), 0); err != nil {
		t.Fatal(err)
	}
	mf.WaitForEvictions()
	if limited.localEvents[memoryOOM].Load() != 1 || outside.fr.Length() == 0 {
		t.Fatal("failed max reclaim should trigger OOM only in the capped subtree")
	}
}

func TestIdleMemoryMaxDoesNotRepeatPressureEvents(t *testing.T) {
	root, mf := newReclaimHierarchy(t)
	limited := newMemoryGroup(root, 2)
	ctx := context.WithValue(context.Background(), pgalloc.CtxMemoryCgroupID, limited.id)
	charge := func() {
		t.Helper()
		fr, err := mf.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{
			Kind:       usage.Tmpfs,
			Charge:     pgalloc.MemoryCgroupChargeFromContext(ctx),
			ReaderFunc: safemem.ZeroSeq,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { mf.DecRef(fr) })
	}
	charge()
	limit := memoryMax{m: limited}
	if _, err := limit.Write(ctx, nil, usermem.BytesIOSequence([]byte("0")), 0); err != nil {
		t.Fatal(err)
	}
	if limited.localEvents[memoryOOM].Load() != 1 {
		t.Fatal("blocking memory.max did not attempt OOM handling for unreclaimable tmpfs")
	}
	for want := uint64(1); want <= 2; want++ {
		if want == 2 {
			charge()
		}
		for range 3 {
			root.c.checkMemoryLimits(ctx, []*memory{limited})
		}
		if got, oom := limited.localEvents[memoryHitMax].Load(), limited.localEvents[memoryOOM].Load(); got != want || oom != 1 {
			t.Fatalf("with %d persistent tmpfs pages: max = %d, oom = %d; want %d and 1", want, got, oom, want)
		}
		if root.events[memoryHitMax].Load() != want || root.events[memoryOOM].Load() != 1 {
			t.Fatal("idle polls notified an ancestor of pressure")
		}
	}
}

func TestNonblockingMemoryLimitsWaitForSubtreeCharge(t *testing.T) {
	for _, name := range []string{"high", "max"} {
		t.Run(name, func(t *testing.T) {
			root, mf := newReclaimHierarchy(t)
			limited := newMemoryGroup(root, 2)
			child := newMemoryGroup(limited, 3)
			other := newMemoryGroup(root, 4)
			page := cacheForGroup(t, child)
			ctx := context.Background()
			var fd vfs.FileDescription
			if err := fd.SetStatusFlags(ctx, nil, linux.O_NONBLOCK); err != nil {
				t.Fatal(err)
			}
			var limit vfs.WritableDynamicBytesSource = &memoryMax{m: limited}
			event := memoryHitMax
			if name == "high" {
				limit = &memoryThreshold{m: limited, kind: thresholdHigh}
				event = memoryHitHigh
			}
			if _, err := limit.Write(ctx, &fd, usermem.BytesIOSequence([]byte("0")), 0); err != nil {
				t.Fatal(err)
			}
			outside := cacheForGroup(t, other)
			for range 3 {
				root.c.checkMemoryLimits(ctx, []*memory{limited})
				mf.WaitForEvictions()
			}
			if page.fr.Length() == 0 || limited.localEvents[event].Load() != 0 || limited.localEvents[memoryOOM].Load() != 0 {
				t.Fatal("idle polls or a sibling charge enforced a deferred limit")
			}
			mf.MarkAllUnevictable(page)
			mf.DecRef(page.fr)
			replacement := cacheForGroup(t, child)
			root.c.checkMemoryLimits(ctx, []*memory{limited})
			mf.WaitForEvictions()
			if replacement.fr.Length() != 0 || outside.fr.Length() == 0 || limited.localEvents[event].Load() != 1 {
				t.Fatalf("after same-size replacement: child %v, sibling %v, events %d", replacement.fr, outside.fr, limited.localEvents[event].Load())
			}
		})
	}
}

func TestMemoryMaxWriteWaitsUnlessNonblocking(t *testing.T) {
	root, _ := newReclaimHierarchy(t)
	limited := newMemoryGroup(root, 2)
	child := newMemoryGroup(limited, 3)
	other := newMemoryGroup(root, 4)
	page := cacheForGroup(t, child)
	outside := cacheForGroup(t, other)
	ctx := context.Background()
	var fd vfs.FileDescription
	limit := memoryMax{m: limited}
	for _, flags := range []uint32{linux.O_NONBLOCK, 0} {
		if err := fd.SetStatusFlags(ctx, nil, flags); err != nil {
			t.Fatal(err)
		}
		if n, err := limit.Write(ctx, &fd, usermem.BytesIOSequence([]byte("0")), 0); err != nil || n != 1 {
			t.Fatalf("memory.max write with flags %#x = (%d, %v), want (1, nil)", flags, n, err)
		}
		if limited.maxBytes.Load() != 0 || (page.fr.Length() == 0) != (flags == 0) || outside.fr.Length() == 0 {
			t.Fatalf("flags %#x: limit = %d, child = %v, sibling = %v", flags, limited.maxBytes.Load(), page.fr, outside.fr)
		}
	}
}

func TestMemoryHighWriteWaitsUnlessNonblocking(t *testing.T) {
	root, _ := newReclaimHierarchy(t)
	limited := newMemoryGroup(root, 2)
	other := newMemoryGroup(root, 3)
	page := cacheForGroup(t, limited)
	outside := cacheForGroup(t, other)
	ctx := context.Background()
	var fd vfs.FileDescription
	high := memoryThreshold{m: limited, kind: thresholdHigh}
	write := func(flags uint32) {
		t.Helper()
		if err := fd.SetStatusFlags(ctx, nil, flags); err != nil {
			t.Fatal(err)
		}
		if n, err := high.Write(ctx, &fd, usermem.BytesIOSequence([]byte("0")), 0); err != nil || n != 1 {
			t.Fatalf("write memory.high with flags %#x = (%d, %v), want (1, nil)", flags, n, err)
		}
	}
	write(linux.O_NONBLOCK)
	if limited.highBytes.Load() != 0 || page.fr.Length() == 0 {
		t.Fatal("nonblocking write must set high without direct reclaim")
	}
	write(0)
	if page.fr.Length() != 0 || outside.fr.Length() == 0 {
		t.Fatalf("blocking write returned with limited page %v, sibling %v; want only sibling retained", page.fr, outside.fr)
	}
}

func TestMemoryHighHonorsImmediateChildMin(t *testing.T) {
	root, mf := newReclaimHierarchy(t)
	target := newMemoryGroup(root, 2)
	child := newMemoryGroup(target, 3)
	writeMemoryThreshold(t, target, thresholdHigh, 0)
	writeMemoryThreshold(t, child, thresholdMin, 1)
	protected := cacheForGroup(t, child)
	direct := cacheForGroup(t, target)
	mf.StartReclaim(pgalloc.ReclaimHigh, target.id).Wait()
	if direct.fr.Length() != 0 || protected.fr.Length() == 0 {
		t.Fatalf("after high: target %v, child %v; want only the child's min retained", direct.fr, protected.fr)
	}
}
