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
	"time"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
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
	other := newMemoryGroup(root, 5)
	writeMemoryThreshold(t, hard, thresholdMin, 1)
	writeMemoryThreshold(t, soft, thresholdLow, 1)
	protected := cacheForGroup(t, leaf)
	last := cacheForGroup(t, soft)
	first := cacheForGroup(t, other)

	mf.StartReclaim(pgalloc.ReclaimPressure)
	mf.WaitForEvictions()
	if first.fr.Length() != 0 || last.fr.Length() == 0 || protected.fr.Length() == 0 {
		t.Fatalf("first pressure: unprotected %v, low %v, min %v; only unprotected should be empty", first.fr, last.fr, protected.fr)
	}
	mf.StartReclaim(pgalloc.ReclaimIdle)
	mf.WaitForEvictions()
	if last.fr.Length() == 0 || protected.fr.Length() == 0 {
		t.Fatal("idle eviction consumed protected cache")
	}
	mf.StartReclaim(pgalloc.ReclaimPressure)
	mf.WaitForEvictions()
	if last.fr.Length() != 0 || protected.fr.Length() == 0 || soft.localEvents[memoryHitLow].Load() != 1 {
		t.Fatalf("second pressure: low %v, min %v, low events %d; want only min retained and one low event", last.fr, protected.fr, soft.localEvents[memoryHitLow].Load())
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
	first := mf.StartReclaim(pgalloc.ReclaimPressure)
	first.Wait()
	second := mf.StartReclaim(pgalloc.ReclaimHigh)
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
	flight := mf.StartReclaim(pgalloc.ReclaimPressure)
	<-walking
	writeMemoryThreshold(t, leaf, thresholdMin, 1)
	close(resume)
	flight.Wait()
	if protected.fr.Length() == 0 || unprotected.fr.Length() != 0 {
		t.Fatalf("after policy change: protected %v, unprotected %v, want only the protected page retained", protected.fr, unprotected.fr)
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

	mf.StartReclaim(pgalloc.ReclaimPressure)
	mf.WaitForEvictions()
	if dirty.fr.Length() == 0 || clean.fr.Length() != 0 || soft.localEvents[memoryHitLow].Load() != 1 {
		t.Fatalf("after failed writeback: dirty %v, clean %v, low events %d; want dirty page and one low event", dirty.fr, clean.fr, soft.localEvents[memoryHitLow].Load())
	}
}

func TestMemoryHighRespectsSharedSubtreeFloor(t *testing.T) {
	root, mf := newReclaimHierarchy(t)
	parent := newMemoryGroup(root, 2)
	a := newMemoryGroup(parent, 3)
	b := newMemoryGroup(parent, 4)
	other := newMemoryGroup(root, 5)
	writeMemoryThreshold(t, parent, thresholdMin, 1)
	writeMemoryThreshold(t, parent, thresholdLow, 2)
	writeMemoryThreshold(t, parent, thresholdHigh, 0)
	first := cacheForGroup(t, a)
	second := cacheForGroup(t, b)
	outside := cacheForGroup(t, other)

	charged := map[uint32]pgalloc.CgroupMemoryStats{a.id: {}, b.id: {}}
	if _, err := mf.CgroupUsage(charged); err != nil {
		t.Fatal(err)
	}
	root.c.fs.treeMu.RLock()
	pressure := checkMemorySubtree(context.Background(), root.c, charged)
	root.c.fs.treeMu.RUnlock()
	if !pressure.reclaim || pressure.killed {
		t.Fatalf("pressure = %+v, want cache reclaim without an OOM kill", pressure)
	}
	mf.StartReclaim(pgalloc.ReclaimHigh)
	mf.WaitForEvictions()
	if first.fr.Length()+second.fr.Length() != uint64(hostarch.PageSize) || outside.fr.Length() == 0 {
		t.Fatalf("after high: children %v and %v, outside %v; want one child page and the outside page", first.fr, second.fr, outside.fr)
	}
	if parent.localEvents[memoryHitHigh].Load() != 1 || parent.localEvents[memoryHitLow].Load() != 1 {
		t.Errorf("high and low counts = %d and %d, want 1 each", parent.localEvents[memoryHitHigh].Load(), parent.localEvents[memoryHitLow].Load())
	}
}
