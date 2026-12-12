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
	"os"
	"strconv"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/sentry/fsutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform/ptrace"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

func TestOOMScoreUsesLimitWithoutOverflow(t *testing.T) {
	const limit = 1 << 62
	candidates := []oomCandidate{
		{pid: 1, rss: 1 << 60, adj: -1000},
		{pid: 2, rss: 4096, adj: 990},
		{pid: 3, rss: 4096, adj: 995},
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

func newAccountingFile(t *testing.T, opts pgalloc.MemoryFileOpts) (*pgalloc.MemoryFile, *os.File) {
	t.Helper()
	if err := usage.Init(); err != nil {
		t.Fatal(err)
	}
	fd, err := memutil.CreateMemFD("cgroup-memory-stat-test", 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "cgroup-memory-stat-test")
	mf, err := pgalloc.NewMemoryFile(file, opts)
	if err != nil {
		file.Close()
		t.Fatal(err)
	}
	t.Cleanup(mf.Destroy)
	return mf, file
}

type accountingCache struct {
	mf         *pgalloc.MemoryFile
	pages      fsutil.FileRangeSet
	afterEvict func()
}

func (cache *accountingCache) Evict(_ context.Context, ids map[uint32]struct{}) {
	for _, er := range cache.mf.TakeEvictableRanges(cache, ids) {
		cache.pages.Drop(memmap.MappableRange{Start: er.Start, End: er.End}, cache.mf)
	}
	if cache.afterEvict != nil {
		cache.afterEvict()
	}
}

func TestRootMemoryControlScopeAndReclaimableCache(t *testing.T) {
	mf, file := newAccountingFile(t, pgalloc.MemoryFileOpts{DelayedEviction: pgalloc.DelayedEvictionManual})
	cache := &accountingCache{mf: mf}
	defer mf.MarkAllUnevictable(cache)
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
			mf.SetPageCacheReclaimability(cache, pgalloc.EvictableRange{End: page}, fr, pgalloc.PageCacheReclaimable)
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

func TestHostMappedChargesFollowFirstOwnerAcrossRetirement(t *testing.T) {
	mf, _ := newAccountingFile(t, pgalloc.MemoryFileOpts{})
	k := &kernel.Kernel{}
	k.SetMemoryFile(mf)
	root := &cgroup{fs: &filesystem{kernel: k}}
	const owner, other, parent, ancestor uint32 = 61, 62, 63, 64
	page := uint64(hostarch.PageSize)
	m := &memory{c: root, id: owner}
	m.maxBytes.Store(int64(2 * page))
	root.fs.treeMu.Lock()
	root.ctrls[kernel.Cgroup2Memory] = m
	root.fs.treeMu.Unlock()
	ctx := context.Background()
	first := context.WithValue(ctx, pgalloc.CtxMemoryCgroupID, owner)
	second := context.WithValue(ctx, pgalloc.CtxMemoryCgroupID, other)
	var host fsutil.MmapCachedFile
	host.SetFD(-1)
	defer host.MappableRelease()
	shared := memmap.FileRange{End: page}
	both := memmap.FileRange{End: 2 * page}
	host.IncRef(first, shared)
	host.IncRef(second, both)
	host.DecRef(shared)
	current, err := root.ReadControl(ctx, "memory.current")
	if err != nil || current != fmt.Sprintln(page) {
		t.Errorf("memory.current for shared mapping = %q, %v; want %d", current, err, page)
	}
	var stat bytes.Buffer
	if err := (&memoryStat{m: m}).Generate(ctx, &stat); err != nil {
		t.Error(err)
	}
	for _, key := range []string{"file", "file_mapped"} {
		if !strings.Contains("\n"+stat.String(), fmt.Sprintf("\n%s %d\n", key, 2*page)) {
			t.Errorf("root memory.stat missing %s %d: %s", key, 2*page, stat.String())
		}
	}
	ids := map[uint32]pgalloc.CgroupMemoryStats{owner: {}, other: {}, parent: {}, ancestor: {}}
	check := func(wantOwner, wantOther, wantAncestor uint64) {
		t.Helper()
		total, err := mf.CgroupUsage(ids)
		if err != nil || total.Mapped != wantOwner+wantOther+wantAncestor || ids[owner].Mapped != wantOwner || ids[other].Mapped != wantOther || ids[parent].Mapped != 0 || ids[ancestor].Mapped != wantAncestor {
			t.Errorf("mapped snapshot = %v (total %d), %v; want owner=%d other=%d parent=0 ancestor=%d", ids, total.Mapped, err, wantOwner, wantOther, wantAncestor)
		}
	}
	check(page, page, 0)
	root.fs.treeMu.RLock()
	pressure := checkMemorySubtree(ctx, root, ids)
	root.fs.treeMu.RUnlock()
	if !pressure.nearLimit || pressure.used != page {
		t.Errorf("host mapping pressure = %+v, want %d bytes near limit", pressure, page)
	}
	mf.ReparentCgroupCharges(owner, parent)
	mf.ReparentCgroupCharges(parent, ancestor)
	newRange := memmap.FileRange{Start: 2 * page, End: 3 * page}
	host.IncRef(first, newRange)
	check(page, page, page)
	host.DecRef(both)
	check(page, 0, 0)
	host.DecRef(newRange)
	check(0, 0, 0)
}

func TestCgroupUsageKeepsMappedTransfersAtomic(t *testing.T) {
	mf, _ := newAccountingFile(t, pgalloc.MemoryFileOpts{})
	const a, b = uint32(201), uint32(202)
	page := uint64(hostarch.PageSize)
	accounting := usage.MemoryAccounting
	accounting.Inc(page, usage.Mapped, a)
	defer accounting.Dec(page, usage.Mapped, a)
	ids := map[uint32]pgalloc.CgroupMemoryStats{a: {}, b: {}}
	for id := uint32(203); id < 267; id++ {
		ids[id] = pgalloc.CgroupMemoryStats{}
	}
	start := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-start
		for range 2048 {
			accounting.ReassignCgroup(page, usage.Mapped, a, b)
			accounting.ReassignCgroup(page, usage.Mapped, b, a)
		}
	}()
	close(start)
	defer func() { <-done }()
	for range 256 {
		total, err := mf.CgroupUsage(ids)
		if err != nil {
			t.Fatal(err)
		}
		if total.Mapped != page || ids[a].Mapped+ids[b].Mapped != page {
			t.Fatalf("mapped snapshot = %d + %d, total %d; want one %d-byte page", ids[a].Mapped, ids[b].Mapped, total.Mapped, page)
		}
	}
}

func TestMemoryMaxCountsLiveSystemCharges(t *testing.T) {
	mf, file := newAccountingFile(t, pgalloc.MemoryFileOpts{DelayedEviction: pgalloc.DelayedEvictionManual})
	k := &kernel.Kernel{}
	k.SetMemoryFile(mf)
	c := &cgroup{fs: &filesystem{kernel: k}}
	m := &memory{c: c, id: 75}
	page := uint64(hostarch.PageSize)
	m.maxBytes.Store(int64(page))
	c.fs.treeMu.Lock()
	c.ctrls[kernel.Cgroup2Memory] = m
	c.fs.treeMu.Unlock()
	ctx := context.Background()
	charge := pgalloc.MemoryCgroupChargeFromContext(context.WithValue(ctx, pgalloc.CtxMemoryCgroupID, m.id))
	cache := &accountingCache{mf: mf}
	defer cache.pages.DropAll(mf)
	defer mf.MarkAllUnevictable(cache)
	for _, kind := range []usage.MemoryKind{usage.System, usage.PageCache} {
		fr, err := mf.Allocate(page, pgalloc.AllocOpts{Kind: kind, Mode: pgalloc.AllocateUncommitted, Charge: charge})
		if err != nil {
			t.Fatal(err)
		}
		if kind == usage.System {
			defer mf.DecRef(fr)
		} else {
			cache.pages.InsertRange(memmap.MappableRange{End: page}, fr.Start)
			mf.SetPageCacheReclaimability(cache, pgalloc.EvictableRange{End: page}, fr, pgalloc.PageCacheReclaimable)
		}
		if _, err := file.WriteAt([]byte{1}, int64(fr.Start)); err != nil {
			t.Fatal(err)
		}
	}
	checkCurrent := func(want uint64) {
		t.Helper()
		var buf bytes.Buffer
		if err := (&memoryCurrent{m: m}).Generate(ctx, &buf); err != nil {
			t.Fatal(err)
		}
		if buf.String() != fmt.Sprintf("%d\n", want) {
			t.Errorf("memory.current = %q, want %d", buf.String(), want)
		}
	}
	checkCurrent(2 * page)
	if !c.checkMemoryLimits(ctx, []*memory{m}) {
		t.Error("one live system page should still be at the limit after reclaim")
	}
	if !cache.pages.IsEmpty() {
		t.Error("limit did not reclaim the cache page alongside a live system charge")
	}
	checkCurrent(page)
}

func TestMemoryMaxReclaimsNewSiblingPressure(t *testing.T) {
	mf, file := newAccountingFile(t, pgalloc.MemoryFileOpts{DelayedEviction: pgalloc.DelayedEvictionManual})
	k := &kernel.Kernel{}
	k.SetMemoryFile(mf)
	root := &cgroup{fs: &filesystem{kernel: k}}
	a := &cgroup{fs: root.fs, parent: root}
	b := &cgroup{fs: root.fs, parent: root}
	first := &memory{c: a, id: 81}
	second := &memory{c: b, id: 82}
	page := uint64(hostarch.PageSize)
	first.maxBytes.Store(int64(page))
	second.maxBytes.Store(int64(page))
	root.fs.treeMu.Lock()
	root.children = map[*cgroup]struct{}{a: {}, b: {}}
	a.ctrls[kernel.Cgroup2Memory] = first  // +checklocksforce: a.fs is root.fs.
	b.ctrls[kernel.Cgroup2Memory] = second // +checklocksforce: b.fs is root.fs.
	root.fs.treeMu.Unlock()

	cache := &accountingCache{mf: mf}
	defer cache.pages.DropAll(mf)
	defer mf.MarkAllUnevictable(cache)
	ctx := context.Background()
	fill := func(id uint32, off uint64) {
		t.Helper()
		charge := pgalloc.MemoryCgroupChargeFromContext(context.WithValue(ctx, pgalloc.CtxMemoryCgroupID, id))
		fr, err := mf.Allocate(2*page, pgalloc.AllocOpts{Kind: usage.PageCache, Charge: charge, Mode: pgalloc.AllocateUncommitted})
		if err != nil {
			t.Fatal(err)
		}
		cache.pages.InsertRange(memmap.MappableRange{Start: off, End: off + 2*page}, fr.Start)
		for pos := fr.Start; pos < fr.End; pos += page {
			if _, err := file.WriteAt([]byte{1}, int64(pos)); err != nil {
				t.Fatal(err)
			}
		}
		mf.SetPageCacheReclaimability(cache, pgalloc.EvictableRange{Start: off, End: off + 2*page}, fr, pgalloc.PageCacheReclaimable)
	}
	fill(first.id, 0)
	cache.afterEvict = func() {
		cache.afterEvict = nil
		b.fs.treeMu.Lock()
		id := b.ctrls[kernel.Cgroup2Memory].(*memory).id
		b.fs.treeMu.Unlock()
		fill(id, 2*page)
	}
	root.checkMemoryLimits(ctx, []*memory{first, second})
	if cache.afterEvict != nil || !cache.pages.IsEmpty() {
		t.Errorf("reclaim did not cover both siblings: remaining cache %v", cache.pages)
	}
}

func TestMemoryMaxReclaimsOnlyOverLimitSubtreeBeforeOOM(t *testing.T) {
	mf, file := newAccountingFile(t, pgalloc.MemoryFileOpts{DelayedEviction: pgalloc.DelayedEvictionManual})
	k := &kernel.Kernel{}
	k.SetMemoryFile(mf)
	ctx := context.Background()
	if err := k.VFS().Init(ctx); err != nil {
		t.Fatal(err)
	}
	defer k.VFS().Release(ctx)
	minor, err := k.VFS().GetAnonBlockDevMinor()
	if err != nil {
		t.Fatal(err)
	}
	fs := &filesystem{kernel: k, devMinor: minor}
	fs.VFSFilesystem().Init(k.VFS(), &FilesystemType{}, fs)
	defer fs.VFSFilesystem().DecRef(ctx)
	cpuid.Initialize()
	p := (&ptrace.PTrace{}).NewContext(context.WithValue(ctx, cpuid.CtxFeatureSet, cpuid.HostFeatureSet()))
	defer p.Release()
	task, err := k.TestOnlyNewSignalTask(fs.VFSFilesystem(), p)
	if err != nil {
		t.Fatal(err)
	}
	root := &cgroup{fs: fs}
	child := &cgroup{fs: fs, parent: root}
	leaf := &cgroup{fs: fs, parent: child, tasks: make(map[*kernel.Task]struct{})}
	sibling := &cgroup{fs: fs, parent: root}
	page := uint64(hostarch.PageSize)
	limited := &memory{c: child, id: 71}
	limited.maxBytes.Store(int64(3 * page))
	descendant := &memory{c: leaf, id: 72, parent: limited}
	descendant.maxBytes.Store(int64(8 * page))
	other := &memory{c: sibling, id: 73}
	other.maxBytes.Store(int64(4 * page))
	root.fs.treeMu.Lock()
	root.children = map[*cgroup]struct{}{child: {}, sibling: {}}
	child.children = map[*cgroup]struct{}{leaf: {}} // +checklocksforce: child.fs is root.fs.
	child.ctrls[kernel.Cgroup2Memory] = limited     // +checklocksforce: child.fs is root.fs.
	leaf.ctrls[kernel.Cgroup2Memory] = descendant   // +checklocksforce: leaf.fs is root.fs.
	sibling.ctrls[kernel.Cgroup2Memory] = other     // +checklocksforce: sibling.fs is root.fs.
	root.fs.treeMu.Unlock()
	child.closestCtrls.Store(&ctrlSet{kernel.Cgroup2Memory: limited})
	leaf.closestCtrls.Store(&ctrlSet{kernel.Cgroup2Memory: descendant})
	task.SetCgroup2(leaf)
	_, enter, err := leaf.CanEnter(ctx, task)
	if err != nil {
		t.Fatal(err)
	}
	enter()
	defer leaf.Exit(ctx, task)

	cache := &accountingCache{mf: mf}
	defer cache.pages.DropAll(mf)
	defer mf.MarkAllUnevictable(cache)
	for n, owner := range []uint32{limited.id, descendant.id, descendant.id, descendant.id, other.id} {
		charge := pgalloc.MemoryCgroupChargeFromContext(context.WithValue(ctx, pgalloc.CtxMemoryCgroupID, owner))
		fr, err := mf.Allocate(page, pgalloc.AllocOpts{Kind: usage.PageCache, Mode: pgalloc.AllocateUncommitted, Charge: charge})
		if err != nil {
			t.Fatal(err)
		}
		start := uint64(n+16) * page
		cache.pages.InsertRange(memmap.MappableRange{Start: start, End: start + page}, fr.Start)
		if _, err := file.WriteAt([]byte{1}, int64(fr.Start)); err != nil {
			t.Fatal(err)
		}
		if owner != limited.id {
			mf.SetPageCacheReclaimability(cache, pgalloc.EvictableRange{Start: start, End: start + page}, fr, pgalloc.PageCacheReclaimable)
		}
	}
	if root.checkMemoryLimits(ctx, []*memory{limited, other}) {
		t.Error("scan still reported pressure after reclaim left only one pinned page below half the limit")
	}
	ids := map[uint32]pgalloc.CgroupMemoryStats{limited.id: {}, descendant.id: {}, other.id: {}}
	if _, err := mf.CgroupUsage(ids); err != nil {
		t.Fatal(err)
	}
	if ids[limited.id].PageCache != page || ids[descendant.id].PageCache != 0 || ids[other.id].PageCache != page {
		t.Errorf("cache after reclaim = %v; want only the over-limit subtree's unpinned page evicted", ids)
	}
	if got := limited.events[memoryOOM].Load(); got != 0 {
		t.Errorf("OOM events after successful reclaim = %d, want 0", got)
	}
	if task.PendingSignals()&linux.SignalSetOf(linux.SIGKILL) != 0 {
		t.Fatal("successful reclaim killed the descendant")
	}

	limited.maxBytes.Store(0)
	root.checkMemoryLimits(ctx, []*memory{limited, other})
	if got := limited.events[memoryOOM].Load(); got != 1 {
		t.Errorf("OOM events with pinned pressure = %d, want 1", got)
	}
	if got := descendant.localEvents[memoryOOMKill].Load(); got != 1 {
		t.Errorf("descendant OOM kills = %d, want 1", got)
	}
	if task.PendingSignals()&linux.SignalSetOf(linux.SIGKILL) == 0 {
		t.Error("pinned pressure did not signal the eligible descendant")
	}
}

func TestProcessImageUsesNearestMemoryController(t *testing.T) {
	mf, file := newAccountingFile(t, pgalloc.MemoryFileOpts{})
	k := &kernel.Kernel{}
	parent := &cgroup{fs: &filesystem{kernel: k}}
	child := &cgroup{fs: parent.fs, parent: parent, memoryID: 102}
	ancestor := &memory{c: parent, id: 101}
	child.closestCtrls.Store(&ctrlSet{kernel.Cgroup2Memory: ancestor})
	args := kernel.CreateProcessArgs{InitialCgroupV2: child}
	charge := pgalloc.MemoryCgroupChargeFromContext(args.NewContext(k))
	if got := charge.ID(); got != ancestor.id {
		t.Errorf("inherited owner = %d, want %d", got, ancestor.id)
	}
	child.closestCtrls.Store(&ctrlSet{kernel.Cgroup2Memory: &memory{c: child, id: child.memoryID, parent: ancestor}})
	page := uint64(hostarch.PageSize)
	fr, err := mf.Allocate(page, pgalloc.AllocOpts{Kind: usage.Anonymous, Mode: pgalloc.AllocateUncommitted, Charge: charge})
	if err != nil {
		t.Fatal(err)
	}
	defer mf.DecRef(fr)
	if _, err := file.WriteAt([]byte{1}, int64(fr.Start)); err != nil {
		t.Fatal(err)
	}
	ids := map[uint32]pgalloc.CgroupMemoryStats{ancestor.id: {}, child.memoryID: {}}
	if _, err := mf.CgroupUsage(ids); err != nil {
		t.Fatal(err)
	}
	if ids[child.memoryID].Anonymous != page || ids[ancestor.id].Anonymous != 0 {
		t.Errorf("image charges after enabling controller = %v, want %d bytes charged only to child", ids, page)
	}
	child.closestCtrls.Store(&ctrlSet{})
	if got := charge.ID(); got != kernel.InvalidCgroupID {
		t.Errorf("owner without a v2 memory controller = %d, want 0", got)
	}
}
