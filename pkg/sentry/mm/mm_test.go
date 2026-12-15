// Copyright 2018 The gVisor Authors.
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

package mm

import (
	"bytes"
	"io"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/usermem"
)

// Typed versions of hostarch.PageSize, which is not a constant on all
// architectures.
var (
	pageSize     = uint64(hostarch.PageSize)
	pageSizeAddr = hostarch.Addr(hostarch.PageSize)
	pageSizeInt  = int(hostarch.PageSize)
)

func testMemoryManagerWithMmapDirection(ctx context.Context, t testing.TB, mmapDirection arch.MmapDirection) *MemoryManager {
	p := platform.FromContext(ctx)
	mm, err := NewMemoryManager(p, pgalloc.MemoryFileFromContext(ctx), NewVMPolicy())
	if err != nil {
		t.Fatalf("failed to create MemoryManager: %s", err)
	}
	minAddr, ok := p.MinUserAddress().RoundUp()
	if !ok {
		t.Fatalf("MinUserAddress %#x overflows when rounded up", p.MinUserAddress())
	}
	maxAddr := p.MaxUserAddress().RoundDown()
	mm.layout = arch.MmapLayout{
		MinAddr:          minAddr,
		MaxAddr:          maxAddr,
		BottomUpBase:     minAddr,
		TopDownBase:      maxAddr,
		DefaultDirection: mmapDirection,
	}
	return mm
}

func testMemoryManager(ctx context.Context, t testing.TB) *MemoryManager {
	return testMemoryManagerWithMmapDirection(ctx, t, arch.MmapBottomUp)
}

// +checklocksexclude:mm.mappingMu
func (mm *MemoryManager) realUsageAS() uint64 {
	mm.mappingMu.RLock()
	defer mm.mappingMu.RUnlock()
	return uint64(mm.vmas.Span())
}

func TestUsageASUpdates(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)

	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:  2 * pageSize,
		Private: true,
	})
	if err != nil {
		t.Fatalf("MMap got err %v want nil", err)
	}
	realUsage := mm.realUsageAS()
	if got := mm.VirtualMemorySize(); got != realUsage {
		t.Fatalf("usageAS believes %v bytes are mapped; %v bytes are actually mapped", got, realUsage)
	}

	mm.MUnmap(ctx, addr, pageSize)
	realUsage = mm.realUsageAS()
	if got := mm.VirtualMemorySize(); got != realUsage {
		t.Fatalf("usageAS believes %v bytes are mapped; %v bytes are actually mapped", got, realUsage)
	}
}

// +checklocksexclude:mm.mappingMu
func (mm *MemoryManager) realDataAS() uint64 {
	mm.mappingMu.RLock()
	defer mm.mappingMu.RUnlock()
	var sz uint64
	for seg := mm.vmas.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
		vma := seg.ValuePtr()
		if vma.isPrivateDataLocked() {
			sz += uint64(seg.Range().Length())
		}
	}
	return sz
}

func TestDataASUpdates(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)

	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:   3 * pageSize,
		Private:  true,
		Perms:    hostarch.Write,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap got err %v want nil", err)
	}
	if mm.VirtualDataSize() == 0 {
		t.Fatalf("dataAS is 0, wanted not 0")
	}
	realDataAS := mm.realDataAS()
	if got := mm.VirtualDataSize(); got != realDataAS {
		t.Fatalf("dataAS believes %v bytes are mapped; %v bytes are actually mapped", got, realDataAS)
	}

	mm.MUnmap(ctx, addr, pageSize)
	realDataAS = mm.realDataAS()
	if got := mm.VirtualDataSize(); got != realDataAS {
		t.Fatalf("dataAS believes %v bytes are mapped; %v bytes are actually mapped", got, realDataAS)
	}

	mm.MProtect(addr+pageSizeAddr, pageSize, hostarch.Read, false)
	realDataAS = mm.realDataAS()
	if got := mm.VirtualDataSize(); got != realDataAS {
		t.Fatalf("dataAS believes %v bytes are mapped; %v bytes are actually mapped", got, realDataAS)
	}

	mm.MRemap(ctx, addr+2*pageSizeAddr, pageSize, 2*pageSize, MRemapOpts{
		Move: MRemapMayMove,
	})
	realDataAS = mm.realDataAS()
	if got := mm.VirtualDataSize(); got != realDataAS {
		t.Fatalf("dataAS believes %v bytes are mapped; %v bytes are actually mapped", got, realDataAS)
	}
}

func TestMapCountAcrossSplitMergeAndFork(t *testing.T) {
	ctx := contexttest.Context(t)
	defer pgalloc.MemoryFileFromContext(ctx).Destroy()
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)
	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:   3 * pageSize,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
		Private:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	middle := addr + pageSizeAddr
	mm.policy.MaxMapCount.Store(2)
	if err := mm.MProtect(middle, pageSize, hostarch.Read, false); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Fatalf("split into three mappings with two slots: got %v, want ENOMEM", err)
	}
	if ar, err := mm.FindVMARange(middle); err != nil || ar.Start != middle || ar.End != addr+3*pageSizeAddr {
		t.Fatalf("mapping after second split failed: got (%v, %v), want the last two pages", ar, err)
	}
	child, err := mm.Fork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer child.DecUsers(ctx)
	mm.policy.MaxMapCount.Store(1)
	if _, err := child.MMap(ctx, memmap.MMapOpts{Length: pageSize, Private: true}); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Fatalf("child should retain both VMAs after failed split: got %v, want ENOMEM", err)
	}
	mm.policy.MaxMapCount.Store(3)
	if err := mm.MProtect(middle, pageSize, hostarch.Read, false); err != nil {
		t.Fatal(err)
	}
	mm.policy.MaxMapCount.Store(1)
	if err := mm.MProtect(middle, pageSize, hostarch.ReadWrite, false); err != nil {
		t.Fatal(err)
	}
	if err := mm.MUnmap(ctx, middle, pageSize); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Fatalf("unmap creating a hole: got %v, want ENOMEM", err)
	}
	if err := mm.MUnmap(ctx, addr, 3*pageSize); err != nil {
		t.Fatal(err)
	}
	if _, err := mm.MMap(ctx, memmap.MMapOpts{Length: pageSize, Private: true}); err != nil {
		t.Fatalf("map after unmap: %v", err)
	}
}

func TestUnchangedAttributesAtMapLimit(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)
	addr, err := mm.MMap(ctx, memmap.MMapOpts{Length: 3 * pageSize, Private: true})
	if err != nil {
		t.Fatal(err)
	}
	mm.policy.MaxMapCount.Store(1)
	middle := addr + pageSizeAddr
	if err := mm.MLock(ctx, middle, pageSize, memmap.MLockNone); err != nil {
		t.Errorf("munlock unlocked page: %v", err)
	}
	if err := mm.SetNumaPolicy(middle, pageSize, linux.MPOL_DEFAULT, 0); err != nil {
		t.Errorf("reapply default NUMA policy: %v", err)
	}
	if err := mm.SetDontFork(middle, pageSize, false); err != nil {
		t.Errorf("MADV_DOFORK on inheritable page: %v", err)
	}
}

func mapThreePages(tb testing.TB) (*MemoryManager, hostarch.Addr) {
	ctx := contexttest.Context(tb)
	tb.Cleanup(func() { pgalloc.MemoryFileFromContext(ctx).Destroy() })
	mm := testMemoryManager(ctx, tb)
	tb.Cleanup(func() { mm.DecUsers(ctx) })
	addr, err := mm.MMap(ctx, memmap.MMapOpts{Length: 3 * pageSize, Private: true})
	if err != nil {
		tb.Fatal(err)
	}
	return mm, addr
}

func TestSetDontDumpPartialVMAAllocations(t *testing.T) {
	mm, addr := mapThreePages(t)
	toggleAllocs := func(start hostarch.Addr, length uint64) float64 {
		return testing.AllocsPerRun(100, func() {
			if err := mm.SetDontDump(start, length, true); err != nil {
				t.Fatal(err)
			}
			if err := mm.SetDontDump(start, length, false); err != nil {
				t.Fatal(err)
			}
		})
	}
	whole := toggleAllocs(addr, 3*pageSize)
	if middle := toggleAllocs(addr+pageSizeAddr, pageSize); middle > whole {
		t.Errorf("SetDontDump toggle allocated %g objects on the middle page, want at most %g as for the whole VMA", middle, whole)
	}
}

func BenchmarkSetDontDumpPartialVMA(b *testing.B) {
	mm, addr := mapThreePages(b)
	middle := addr + pageSizeAddr
	dontdump := true
	b.ReportAllocs()
	for b.Loop() {
		if err := mm.SetDontDump(middle, pageSize, dontdump); err != nil {
			b.Fatal(err)
		}
		dontdump = !dontdump
	}
}

func TestDontForkSplitFailureAndHole(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)
	addr, err := mm.MMap(ctx, memmap.MMapOpts{Length: 3 * pageSize, Private: true})
	if err != nil {
		t.Fatal(err)
	}
	mm.policy.MaxMapCount.Store(1)
	if err := mm.SetDontFork(addr+pageSizeAddr, pageSize, true); !linuxerr.Equals(linuxerr.EAGAIN, err) {
		t.Errorf("MADV_DONTFORK requiring a split: got %v, want EAGAIN", err)
	}
	mm.policy.MaxMapCount.Store(2)
	if err := mm.SetDontFork(addr+pageSizeAddr, pageSize, true); !linuxerr.Equals(linuxerr.EAGAIN, err) {
		t.Fatalf("MADV_DONTFORK with one free slot: got %v, want EAGAIN", err)
	}
	// A no-op must not undo the first split.
	if err := mm.SetDontFork(addr, pageSize, false); err != nil {
		t.Fatal(err)
	}
	if ar, err := mm.FindVMARange(addr); err != nil || ar.End != addr+pageSizeAddr {
		t.Fatalf("mapping after second split failed: got (%v, %v), want only the first page", ar, err)
	}
	if err := mm.SetDontFork(addr, 4*pageSize, true); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Errorf("MADV_DONTFORK across a hole: got %v, want ENOMEM", err)
	}
}

func TestDontForkExtendsNeighborAtMapLimit(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)
	addr, err := mm.MMap(ctx, memmap.MMapOpts{Length: 3 * pageSize, Private: true})
	if err != nil {
		t.Fatal(err)
	}
	mm.policy.MaxMapCount.Store(2)
	if err := mm.SetDontFork(addr, pageSize, true); err != nil {
		t.Fatal(err)
	}
	middle := addr + pageSizeAddr
	if err := mm.SetDontFork(middle, pageSize, true); err != nil {
		t.Fatalf("extend MADV_DONTFORK: %v", err)
	}
	child, err := mm.Fork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer child.DecUsers(ctx)
	if _, _, err := child.NumaPolicy(middle); !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Errorf("child lookup of excluded page: got %v, want EFAULT", err)
	}
	if _, _, err := child.NumaPolicy(middle + pageSizeAddr); err != nil {
		t.Errorf("child lookup of inherited page: %v", err)
	}
	if err := mm.SetDontFork(middle, pageSize, false); err != nil {
		t.Fatalf("extend MADV_DOFORK from the right: %v", err)
	}
}

func TestMProtectExtendsNeighborAtMapLimit(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)

	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:   3 * pageSize,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatal(err)
	}
	mm.policy.MaxMapCount.Store(2)
	if err := mm.MProtect(addr, pageSize, hostarch.Read, false); err != nil {
		t.Fatal(err)
	}
	middle := addr + pageSizeAddr
	if err := mm.MProtect(middle, pageSize, hostarch.ReadExecute, false); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Fatalf("incompatible neighbor: got %v, want ENOMEM", err)
	}
	if err := mm.MProtect(middle, pageSize, hostarch.Read, false); err != nil {
		t.Fatalf("extend read-only mapping: %v", err)
	}
	if _, err := mm.CopyOut(ctx, middle, []byte{1}, usermem.IOOpts{}); !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Fatalf("write to read-only page: got %v, want EFAULT", err)
	}
	if got := mm.VirtualDataSize(); got != pageSize {
		t.Fatalf("writable bytes after extension: got %d, want %d", got, pageSize)
	}
	if err := mm.MProtect(middle, pageSize, hostarch.ReadWrite, false); err != nil {
		t.Fatalf("extend writable mapping: %v", err)
	}
	if _, err := mm.CopyOut(ctx, middle, []byte{1}, usermem.IOOpts{}); err != nil {
		t.Fatalf("write to reprotected page: %v", err)
	}
}

func TestMUnlockAllReleasesMapSlots(t *testing.T) {
	ctx := contexttest.Context(t)
	defer pgalloc.MemoryFileFromContext(ctx).Destroy()
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)
	addr, err := mm.MMap(ctx, memmap.MMapOpts{Length: 3 * pageSize, Private: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := mm.MLock(ctx, addr+pageSizeAddr, pageSize, memmap.MLockLazy); err != nil {
		t.Fatal(err)
	}
	mm.policy.MaxMapCount.Store(1)
	if err := mm.MLockAll(ctx, MLockAllOpts{Current: true, Mode: memmap.MLockNone}); err != nil {
		t.Fatal(err)
	}
	if _, err := mm.MMap(ctx, memmap.MMapOpts{Length: pageSize, Private: true}); err != nil {
		t.Fatalf("mmap after munlockall merged the three VMAs: %v", err)
	}
}

func TestMRemapFixedReservesMapCountBeforeUnmap(t *testing.T) {
	ctx := contexttest.Context(t)
	defer pgalloc.MemoryFileFromContext(ctx).Destroy()
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)
	src, err := mm.MMap(ctx, memmap.MMapOpts{Length: 3 * pageSize, Private: true})
	if err != nil {
		t.Fatal(err)
	}
	dst, err := mm.MMap(ctx, memmap.MMapOpts{
		Addr:     src + 4*pageSizeAddr,
		Length:   3 * pageSize,
		Fixed:    true,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Unmapping the destination and shrinking the source each split a VMA.
	dst += pageSizeAddr
	if _, err := mm.CopyOut(ctx, dst, []byte{42}, usermem.IOOpts{}); err != nil {
		t.Fatal(err)
	}

	opts := MRemapOpts{Move: MRemapMustMove, NewAddr: dst}
	mm.policy.MaxMapCount.Store(5)
	if _, err := mm.MRemap(ctx, src, 2*pageSize, pageSize, opts); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Errorf("fixed move with three free slots: got %v, want ENOMEM", err)
	}
	var buf [1]byte
	if _, err := mm.CopyIn(ctx, dst, buf[:], usermem.IOOpts{}); err != nil || buf[0] != 42 {
		t.Fatalf("destination after failed move: got (%d, %v), want (42, nil)", buf[0], err)
	}

	mm.policy.MaxMapCount.Store(6)
	if got, err := mm.MRemap(ctx, src, 2*pageSize, pageSize, opts); err != nil || got != dst {
		t.Errorf("fixed move with four free slots: got (%#x, %v), want (%#x, nil)", got, err, dst)
	}
}

func TestMRemapFixedChecksSourceBeforeUnmap(t *testing.T) {
	ctx := contexttest.Context(t)
	defer pgalloc.MemoryFileFromContext(ctx).Destroy()
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)
	src, err := mm.MMap(ctx, memmap.MMapOpts{Length: pageSize, Private: true})
	if err != nil {
		t.Fatal(err)
	}
	dst, err := mm.MMap(ctx, memmap.MMapOpts{
		Addr:     src + 4*pageSizeAddr,
		Length:   3 * pageSize,
		Fixed:    true,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mm.CopyOut(ctx, dst, []byte{42}, usermem.IOOpts{}); err != nil {
		t.Fatal(err)
	}

	mm.policy.MaxMapCount.Store(6)
	opts := MRemapOpts{Move: MRemapMustMove, NewAddr: dst}
	for _, tc := range []struct{ oldSize, newSize uint64 }{
		{2 * pageSize, 3 * pageSize},
		{3 * pageSize, 2 * pageSize},
	} {
		if _, err := mm.MRemap(ctx, src, tc.oldSize, tc.newSize, opts); !linuxerr.Equals(linuxerr.EFAULT, err) {
			t.Fatalf("fixed resize from %d to %d: got %v, want EFAULT", tc.oldSize, tc.newSize, err)
		}
		var buf [1]byte
		if _, err := mm.CopyIn(ctx, dst, buf[:], usermem.IOOpts{}); err != nil || buf[0] != 42 {
			t.Fatalf("destination after resizing from %d to %d: got (%d, %v), want (42, nil)", tc.oldSize, tc.newSize, buf[0], err)
		}
	}

	if got, err := mm.MRemap(ctx, src, 2*pageSize, pageSize, opts); err != nil || got != dst {
		t.Errorf("fixed shrink with an unmapped tail: got (%#x, %v), want (%#x, nil)", got, err, dst)
	}
}

func mapRemapTestPages(ctx context.Context, t *testing.T, mm *MemoryManager, start, pages uint64) hostarch.Addr {
	t.Helper()
	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Addr:     mm.layout.MinAddr + hostarch.Addr(start)*pageSizeAddr,
		Length:   pages * pageSize,
		Fixed:    true,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

func TestMRemapFixedGrowthChecksAddressSpaceBeforeUnmap(t *testing.T) {
	ctx := contexttest.Context(t)
	defer pgalloc.MemoryFileFromContext(ctx).Destroy()
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)
	src := mapRemapTestPages(ctx, t, mm, 0, 1)
	dst := mapRemapTestPages(ctx, t, mm, 4, 1)
	if _, err := mm.CopyOut(ctx, dst, []byte{42}, usermem.IOOpts{}); err != nil {
		t.Fatal(err)
	}
	mm.policy.MaxMapCount.Store(6)
	limits.FromContext(ctx).SetUnchecked(limits.AS, limits.Limit{Cur: 2 * pageSize, Max: 2 * pageSize})
	opts := MRemapOpts{Move: MRemapMustMove, NewAddr: dst}
	for _, size := range []uint64{3 * pageSize, 2 * pageSize} {
		if _, err := mm.MRemap(ctx, src, pageSize, size, opts); !linuxerr.Equals(linuxerr.ENOMEM, err) {
			t.Errorf("fixed growth to %d bytes: got %v, want ENOMEM", size, err)
		}
		var buf [1]byte
		if _, err := mm.CopyIn(ctx, dst, buf[:], usermem.IOOpts{}); err != nil || buf[0] != 42 {
			t.Fatalf("destination after rejected growth to %d bytes: got (%d, %v), want (42, nil)", size, buf[0], err)
		}
	}

	limits.FromContext(ctx).SetUnchecked(limits.AS, limits.Limit{Cur: pageSize, Max: 2 * pageSize})
	opts.NewAddr += 2 * pageSizeAddr
	if got, err := mm.MRemap(ctx, src, pageSize, pageSize, opts); err != nil || got != opts.NewAddr {
		t.Errorf("move without growth above lowered RLIMIT_AS: got (%#x, %v), want (%#x, nil)", got, err, opts.NewAddr)
	}
}

func TestMRemapWrappedShrink(t *testing.T) {
	ctx := contexttest.Context(t)
	defer pgalloc.MemoryFileFromContext(ctx).Destroy()
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)
	dst := mapRemapTestPages(ctx, t, mm, 0, 1)
	src := mapRemapTestPages(ctx, t, mm, 2, 1)
	mm.policy.MaxMapCount.Store(6)
	opts := MRemapOpts{Move: MRemapMustMove, NewAddr: dst}
	oldSize := ^uint64(0) - pageSize + 1
	_, err := mm.MRemap(ctx, src+pageSizeAddr, oldSize, pageSize, opts)
	wantError(t, linuxerr.EFAULT, "wrapped shrink from unmapped source", err)
	if _, err := mm.FindVMARange(dst); err != nil {
		t.Fatalf("destination removed before source lookup: %v", err)
	}

	_, err = mm.MRemap(ctx, src, oldSize, pageSize, opts)
	wantError(t, linuxerr.EINVAL, "wrapped shrink from mapped source", err)
	_, err = mm.FindVMARange(dst)
	wantError(t, linuxerr.EFAULT, "destination after invalid tail", err)
	if _, err := mm.FindVMARange(src); err != nil {
		t.Errorf("source removed on invalid tail: %v", err)
	}
}

func TestMRemapShrinkWithSealedTail(t *testing.T) {
	ctx := contexttest.Context(t)
	defer pgalloc.MemoryFileFromContext(ctx).Destroy()
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)
	dst := mapRemapTestPages(ctx, t, mm, 0, 1)
	src := mapRemapTestPages(ctx, t, mm, 2, 1)
	sealed, err := mm.MMap(ctx, memmap.MMapOpts{
		Addr:    src + pageSizeAddr,
		Length:  pageSize,
		Fixed:   true,
		Private: true,
		Sealed:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	mm.policy.MaxMapCount.Store(7)
	opts := MRemapOpts{Move: MRemapMustMove, NewAddr: dst}
	_, err = mm.MRemap(ctx, src, 2*pageSize, pageSize, opts)
	wantError(t, linuxerr.EPERM, "shrink over a sentry mapping", err)
	if _, err := mm.FindVMARange(dst); err != nil {
		t.Fatalf("destination removed despite sentry seal: %v", err)
	}

	oldSize := uint64(mm.layout.MaxAddr-src) + pageSize
	_, err = mm.MRemap(ctx, src, oldSize, pageSize, opts)
	wantError(t, linuxerr.EINVAL, "invalid tail spanning a sentry mapping", err)
	_, err = mm.FindVMARange(dst)
	wantError(t, linuxerr.EFAULT, "destination after invalid tail", err)
	for _, addr := range []hostarch.Addr{src, sealed} {
		if _, err := mm.FindVMARange(addr); err != nil {
			t.Errorf("source mapping at %#x after invalid tail: %v", addr, err)
		}
	}
}

func TestMRemapShrinkRejectsTailAboveMaxAddr(t *testing.T) {
	ctx := contexttest.Context(t)
	defer pgalloc.MemoryFileFromContext(ctx).Destroy()
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)
	dst := mapRemapTestPages(ctx, t, mm, 0, 1)
	src := mapRemapTestPages(ctx, t, mm, 2, 1)
	higher := mapRemapTestPages(ctx, t, mm, 4, 1)
	mm.policy.MaxMapCount.Store(7)
	oldSize := uint64(mm.layout.MaxAddr-src) + pageSize
	for _, opts := range []MRemapOpts{{Move: MRemapMustMove, NewAddr: dst}, {}} {
		_, err := mm.MRemap(ctx, src, oldSize, pageSize, opts)
		wantError(t, linuxerr.EINVAL, "shrink past MaxAddr", err)
		if opts.Move == MRemapMustMove {
			_, err := mm.FindVMARange(dst)
			wantError(t, linuxerr.EFAULT, "destination of rejected fixed shrink", err)
		}
		for _, addr := range []hostarch.Addr{src, higher} {
			if _, err := mm.FindVMARange(addr); err != nil {
				t.Fatalf("shrink with %+v removed mapping at %#x: %v", opts, addr, err)
			}
		}
	}
}

func TestMRemapFixedMovesSeparateVMAs(t *testing.T) {
	for _, tc := range []struct {
		name string
		hole bool
	}{
		{name: "failed second split"},
		{name: "mapped destination under source hole", hole: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := contexttest.Context(t)
			defer pgalloc.MemoryFileFromContext(ctx).Destroy()
			mm := testMemoryManager(ctx, t)
			defer mm.DecUsers(ctx)
			src := mapRemapTestPages(ctx, t, mm, 0, 3)
			dst := src + 5*pageSizeAddr
			want := [3]byte{1, 2, 3}
			for i, val := range want {
				if _, err := mm.CopyOut(ctx, src+hostarch.Addr(i)*pageSizeAddr, []byte{val}, usermem.IOOpts{}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.hole {
				if err := mm.MUnmap(ctx, src+pageSizeAddr, pageSize); err != nil {
					t.Fatal(err)
				}
				middle := mapRemapTestPages(ctx, t, mm, 6, 1)
				want[1] = 42
				if _, err := mm.CopyOut(ctx, middle, want[1:2], usermem.IOOpts{}); err != nil {
					t.Fatal(err)
				}
			} else {
				mm.policy.MaxMapCount.Store(2)
				if err := mm.MProtect(src+pageSizeAddr, pageSize, hostarch.Read, false); !linuxerr.Equals(linuxerr.ENOMEM, err) {
					t.Fatalf("split middle page: got %v, want ENOMEM", err)
				}
				if ar, err := mm.FindVMARange(src); err != nil || ar.End != src+pageSizeAddr {
					t.Fatalf("first VMA after failed split: got (%v, %v), want one page", ar, err)
				}
			}
			mm.policy.MaxMapCount.Store(10)
			opts := MRemapOpts{Move: MRemapMustMove, NewAddr: dst}
			if got, err := mm.MRemap(ctx, src, 3*pageSize, 3*pageSize, opts); err != nil || got != dst {
				t.Fatalf("fixed move: got (%#x, %v), want (%#x, nil)", got, err, dst)
			}
			for i, val := range want {
				offset := hostarch.Addr(i) * pageSizeAddr
				if _, err := mm.FindVMARange(src + offset); !linuxerr.Equals(linuxerr.EFAULT, err) {
					t.Errorf("source page %d: got %v, want EFAULT", i, err)
				}
				var buf [1]byte
				if _, err := mm.CopyIn(ctx, dst+offset, buf[:], usermem.IOOpts{}); err != nil || buf[0] != val {
					t.Errorf("destination page %d: got (%d, %v), want (%d, nil)", i, buf[0], err, val)
				}
			}
		})
	}
}

func TestMRemapFixedRechecksLimitAfterEachDestinationSplit(t *testing.T) {
	ctx := contexttest.Context(t)
	defer pgalloc.MemoryFileFromContext(ctx).Destroy()
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)
	for i := range 3 {
		addr := mapRemapTestPages(ctx, t, mm, uint64(2*i), 1)
		if _, err := mm.CopyOut(ctx, addr, []byte{byte(i + 1)}, usermem.IOOpts{}); err != nil {
			t.Fatal(err)
		}
	}
	src := mm.layout.MinAddr
	base := mapRemapTestPages(ctx, t, mm, 7, 7)
	if err := mm.MProtect(base, 7*pageSize, hostarch.Read, false); err != nil {
		t.Fatal(err)
	}
	dst := base + pageSizeAddr
	mm.policy.MaxMapCount.Store(8)
	_, err := mm.MRemap(ctx, src, 5*pageSize, 5*pageSize, MRemapOpts{Move: MRemapMustMove, NewAddr: dst})
	wantError(t, linuxerr.ENOMEM, "third destination split", err)

	for i := range 3 {
		offset := hostarch.Addr(2*i) * pageSizeAddr
		mapped, unmapped := dst+offset, src+offset
		if i == 2 {
			mapped, unmapped = unmapped, mapped
		}
		if _, err := mm.FindVMARange(unmapped); !linuxerr.Equals(linuxerr.EFAULT, err) {
			t.Errorf("mapping at %#x: got %v, want EFAULT", unmapped, err)
		}
		var buf [1]byte
		if _, err := mm.CopyIn(ctx, mapped, buf[:], usermem.IOOpts{}); err != nil || buf[0] != byte(i+1) {
			t.Errorf("read at %#x: got (%d, %v), want (%d, nil)", mapped, buf[0], err, i+1)
		}
	}
}

func TestMRemapInPlaceReservesMapCount(t *testing.T) {
	ctx := contexttest.Context(t)
	defer pgalloc.MemoryFileFromContext(ctx).Destroy()
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)
	addr, err := mm.MMap(ctx, memmap.MMapOpts{Length: 2 * pageSize, Private: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := mm.SetNumaPolicy(addr, 2*pageSize, linux.MPOL_BIND, 1); err != nil {
		t.Fatal(err)
	}

	mm.policy.MaxMapCount.Store(4)
	overflowingOldSize := ^uint64(0) - pageSize + 1
	if _, err := mm.MRemap(ctx, addr+pageSizeAddr, overflowingOldSize, pageSize, MRemapOpts{}); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Errorf("overflowing source with three free slots: got %v, want ENOMEM", err)
	}
	if _, err := mm.MRemap(ctx, addr, pageSize, pageSize, MRemapOpts{Move: MRemapMustMove, NewAddr: addr}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("overlapping fixed move with three free slots: got %v, want EINVAL", err)
	}
	for _, size := range []uint64{pageSize, 2 * pageSize, 3 * pageSize} {
		if _, err := mm.MRemap(ctx, addr, 2*pageSize, size, MRemapOpts{}); !linuxerr.Equals(linuxerr.ENOMEM, err) {
			t.Errorf("in-place remap to %d bytes with three free slots: got %v, want ENOMEM", size, err)
		}
	}
	if ar, err := mm.FindVMARange(addr); err != nil || ar.End != addr+2*pageSizeAddr {
		t.Fatalf("mapping after rejected remaps: got (%v, %v), want the original two pages", ar, err)
	}

	mm.policy.MaxMapCount.Store(5)
	if got, err := mm.MRemap(ctx, addr, 2*pageSize, 3*pageSize, MRemapOpts{}); err != nil || got != addr {
		t.Fatalf("grow in place with four free slots: got (%#x, %v), want (%#x, nil)", got, err, addr)
	}
	if ar, err := mm.FindVMARange(addr); err != nil || ar.End != addr+3*pageSizeAddr {
		t.Errorf("mapping after growth: got (%v, %v), want all three pages", ar, err)
	}
	if policy, nodemask, err := mm.NumaPolicy(addr + 2*pageSizeAddr); err != nil || policy != linux.MPOL_BIND || nodemask != 1 {
		t.Errorf("grown page policy: got (%v, %#x, %v), want (%v, 0x1, nil)", policy, nodemask, err, linux.MPOL_BIND)
	}
}

func TestMRemapMayMoveReservesMapCount(t *testing.T) {
	ctx := contexttest.Context(t)
	defer pgalloc.MemoryFileFromContext(ctx).Destroy()
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)
	src, err := mm.MMap(ctx, memmap.MMapOpts{Length: pageSize, Private: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mm.MMap(ctx, memmap.MMapOpts{
		Addr:     src + pageSizeAddr,
		Length:   pageSize,
		Fixed:    true,
		Private:  true,
		Perms:    hostarch.Read,
		MaxPerms: hostarch.AnyAccess,
	}); err != nil {
		t.Fatal(err)
	}

	opts := MRemapOpts{Move: MRemapMayMove}
	mm.policy.MaxMapCount.Store(5)
	if _, err := mm.MRemap(ctx, src, pageSize, 2*pageSize, opts); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Fatalf("move with three free slots: got %v, want ENOMEM", err)
	}

	mm.policy.MaxMapCount.Store(6)
	if got, err := mm.MRemap(ctx, src, pageSize, 2*pageSize, opts); err != nil || got == src {
		t.Errorf("move with four free slots: got (%#x, %v), want a new address", got, err)
	}
}

// Copying a private mapping is invalid, even when the destination would
// have removed the source before the post-unmap lookup.
func TestMRemapCopyOntoSource(t *testing.T) {
	for _, test := range []struct {
		name    string
		oldSize uint64
	}{
		{
			name:    "zero",
			oldSize: 0,
		},
		{
			// Rounds up to 0, as in Linux.
			name:    "rounds up to zero",
			oldSize: 0xfffffffffffff001,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := contexttest.Context(t)
			defer pgalloc.MemoryFileFromContext(ctx).Destroy()
			mm := testMemoryManager(ctx, t)
			defer mm.DecUsers(ctx)

			addr, err := mm.MMap(ctx, memmap.MMapOpts{
				Length:   pageSize,
				Private:  true,
				Perms:    hostarch.ReadWrite,
				MaxPerms: hostarch.AnyAccess,
			})
			if err != nil {
				t.Fatalf("MMap got err %v want nil", err)
			}

			newAddr, err := mm.MRemap(ctx, addr, test.oldSize, pageSize, MRemapOpts{
				Move:    MRemapMustMove,
				NewAddr: addr,
			})
			if !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Errorf("MRemap got (%#x, %v), want (_, EINVAL)", newAddr, err)
			}
			if _, err := mm.FindVMARange(addr); err != nil {
				t.Errorf("source after rejected private copy: %v", err)
			}
		})
	}
}

func TestBrkShrinkSplitsReplacementAtMapLimit(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)

	base := platform.FromContext(ctx).MinUserAddress().MustRoundUp() + pageSizeAddr
	mm.BrkSetup(ctx, base)
	oldBrk := base + 3*pageSizeAddr
	if got, err := mm.Brk(ctx, oldBrk); err != nil || got != oldBrk {
		t.Fatalf("grow brk: got (%#x, %v), want (%#x, nil)", got, err, oldBrk)
	}
	if _, err := mm.MMap(ctx, memmap.MMapOpts{
		Addr:     base + pageSizeAddr,
		Length:   3 * pageSize,
		Fixed:    true,
		Unmap:    true,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	}); err != nil {
		t.Fatal(err)
	}

	newBrk := oldBrk - pageSizeAddr
	mm.policy.MaxMapCount.Store(2)
	if got, err := mm.Brk(ctx, newBrk); got != oldBrk || !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Fatalf("shrink at map limit: got (%#x, %v), want (%#x, ENOMEM)", got, err, oldBrk)
	}
	if _, err := mm.CopyOut(ctx, newBrk, []byte{1}, usermem.IOOpts{}); err != nil {
		t.Fatalf("heap tail after rejected shrink: %v", err)
	}

	mm.policy.MaxMapCount.Store(3)
	if got, err := mm.Brk(ctx, newBrk); err != nil || got != newBrk {
		t.Fatalf("retry shrink: got (%#x, %v), want (%#x, nil)", got, err, newBrk)
	}
	if _, err := mm.CopyOut(ctx, newBrk, []byte{1}, usermem.IOOpts{}); !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Fatalf("write to removed heap tail: got %v, want EFAULT", err)
	}
}

func TestBrkDataLimitUpdates(t *testing.T) {
	limitSet := limits.NewLimitSet()
	limitSet.Set(limits.Data, limits.Limit{}, true /* privileged */) // zero RLIMIT_DATA

	ctx := contexttest.WithLimitSet(contexttest.Context(t), limitSet)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)

	// Try to extend the brk by one page and expect doing so to fail.
	oldBrk, _ := mm.Brk(ctx, 0)
	if newBrk, _ := mm.Brk(ctx, oldBrk+pageSizeAddr); newBrk != oldBrk {
		t.Errorf("brk() increased data segment above RLIMIT_DATA (old brk = %#x, new brk = %#x", oldBrk, newBrk)
	}
}

// TestIOAfterUnmap ensures that IO fails after unmap.
func TestIOAfterUnmap(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)

	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:   pageSize,
		Private:  true,
		Perms:    hostarch.Read,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap got err %v want nil", err)
	}

	// IO works before munmap.
	b := make([]byte, 1)
	n, err := mm.CopyIn(ctx, addr, b, usermem.IOOpts{})
	if err != nil {
		t.Errorf("CopyIn got err %v want nil", err)
	}
	if n != 1 {
		t.Errorf("CopyIn got %d want 1", n)
	}

	err = mm.MUnmap(ctx, addr, pageSize)
	if err != nil {
		t.Fatalf("MUnmap got err %v want nil", err)
	}

	n, err = mm.CopyIn(ctx, addr, b, usermem.IOOpts{})
	if !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Errorf("CopyIn got err %v want EFAULT", err)
	}
	if n != 0 {
		t.Errorf("CopyIn got %d want 0", n)
	}
}

// TestIOAfterMProtect tests IO interaction with mprotect permissions.
func TestIOAfterMProtect(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)

	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:   pageSize,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap got err %v want nil", err)
	}

	// Writing works before mprotect.
	b := make([]byte, 1)
	n, err := mm.CopyOut(ctx, addr, b, usermem.IOOpts{})
	if err != nil {
		t.Errorf("CopyOut got err %v want nil", err)
	}
	if n != 1 {
		t.Errorf("CopyOut got %d want 1", n)
	}

	err = mm.MProtect(addr, pageSize, hostarch.Read, false)
	if err != nil {
		t.Errorf("MProtect got err %v want nil", err)
	}

	// Without IgnorePermissions, CopyOut should no longer succeed.
	n, err = mm.CopyOut(ctx, addr, b, usermem.IOOpts{})
	if !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Errorf("CopyOut got err %v want EFAULT", err)
	}
	if n != 0 {
		t.Errorf("CopyOut got %d want 0", n)
	}

	// With IgnorePermissions, CopyOut should succeed despite mprotect.
	n, err = mm.CopyOut(ctx, addr, b, usermem.IOOpts{
		IgnorePermissions: true,
	})
	if err != nil {
		t.Errorf("CopyOut got err %v want nil", err)
	}
	if n != 1 {
		t.Errorf("CopyOut got %d want 1", n)
	}
}

// TestAIOPrepareAfterDestroy tests that AIOContext should not be able to be
// prepared after destruction.
func TestAIOPrepareAfterDestroy(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)

	id, err := mm.NewAIOContext(ctx, 1)
	if err != nil {
		t.Fatalf("mm.NewAIOContext got err %v want nil", err)
	}
	aioCtx, ok := mm.LookupAIOContext(ctx, id)
	if !ok {
		t.Fatalf("AIOContext not found")
	}
	mm.DestroyAIOContext(ctx, id)

	// Prepare should fail because aioCtx should be destroyed.
	if err := aioCtx.Prepare(); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("aioCtx.Prepare got err %v want nil", err)
	} else if err == nil {
		aioCtx.CancelPendingRequest()
	}
}

// TestAIOLookupAfterDestroy tests that AIOContext should not be able to be
// looked up after memory manager is destroyed.
func TestAIOLookupAfterDestroy(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)

	id, err := mm.NewAIOContext(ctx, 1)
	if err != nil {
		mm.DecUsers(ctx)
		t.Fatalf("mm.NewAIOContext got err %v want nil", err)
	}
	mm.DecUsers(ctx) // This destroys the AIOContext manager.

	if _, ok := mm.LookupAIOContext(ctx, id); ok {
		t.Errorf("AIOContext found even after AIOContext manager is destroyed")
	}
}

func TestGetAllocationDirection(t *testing.T) {
	testCases := []struct {
		name          string
		mmapDirection arch.MmapDirection
		ar            hostarch.AddrRange
		vma           *vma
		expected      pgalloc.Direction
	}{
		{
			"No last fault in vma with mmap direction BottomUp",
			arch.MmapBottomUp,
			hostarch.AddrRange{123, 456},
			&vma{lastFault: 0},
			pgalloc.BottomUp,
		},
		{
			"No last fault in vma with mmap direction TopDown",
			arch.MmapTopDown,
			hostarch.AddrRange{123, 456},
			&vma{lastFault: 0},
			pgalloc.TopDown,
		},
		{
			"Last fault in vma equals to addr range, with mmap direction BottomUp",
			arch.MmapBottomUp,
			hostarch.AddrRange{123, 456},
			&vma{lastFault: 123},
			pgalloc.BottomUp,
		},
		{
			"Last fault in vma equals to addr range, with mmap direction TopDown",
			arch.MmapTopDown,
			hostarch.AddrRange{123, 456},
			&vma{lastFault: 123},
			pgalloc.TopDown,
		},
		{
			"Last fault in vma greater than addr range",
			arch.MmapTopDown,
			hostarch.AddrRange{123, 456},
			&vma{lastFault: 456},
			pgalloc.TopDown,
		},
		{
			"Last fault in vma smaller than addr range",
			arch.MmapTopDown,
			hostarch.AddrRange{123, 456},
			&vma{lastFault: 100},
			pgalloc.BottomUp,
		},
	}
	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			ctx := contexttest.Context(t)
			mm := testMemoryManagerWithMmapDirection(ctx, t, test.mmapDirection)
			actual := mm.getAllocationDirection(test.ar, test.vma)
			if actual != test.expected {
				t.Errorf("Unexpected allocation direction. Expected: %s, Actual: %s", test.expected, actual)
			}
		})
	}
}

// readPinnedRange returns the current contents of the pinned range pr.
func readPinnedRange(t *testing.T, pr PinnedRange) []byte {
	t.Helper()
	ims, err := pr.File.MapInternal(pr.FileRange(), hostarch.Read)
	if err != nil {
		t.Fatalf("MapInternal got err %v want nil", err)
	}
	buf := make([]byte, pr.Source.Length())
	if _, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf)), ims); err != nil {
		t.Fatalf("CopySeq got err %v want nil", err)
	}
	return buf
}

// TestPinnedPagesCopiedOnFork tests that Fork copies pinned pages to the
// child immediately instead of making them copy-on-write, so that the
// parent's mappings never diverge from pages registered for DMA.
func TestPinnedPagesCopiedOnFork(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)

	// Map 3 pages, but pin only the middle page, so that Fork must handle
	// both the pinned page and the copy-on-write pages surrounding it.
	const npages = 3
	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:   npages * pageSize,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap got err %v want nil", err)
	}
	preFork := bytes.Repeat([]byte{'A'}, npages*pageSizeInt)
	if _, err := mm.CopyOut(ctx, addr, preFork, usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyOut got err %v want nil", err)
	}

	pinAR := hostarch.AddrRange{
		Start: addr + pageSizeAddr,
		End:   addr + 2*pageSizeAddr,
	}
	prs, err := mm.Pin(ctx, pinAR, hostarch.ReadWrite, false /* ignorePermissions */)
	if err != nil {
		t.Fatalf("Pin got err %v want nil", err)
	}
	defer Unpin(prs)

	// Fork twice so that both the first fork of a pinned pma, and the fork
	// of the resulting parent pma state, are tested.
	for i := 0; i < 2; i++ {
		mm2, err := mm.Fork(ctx)
		if err != nil {
			t.Fatalf("Fork got err %v want nil", err)
		}
		defer mm2.DecUsers(ctx)

		// The parent's writes to the pinned page must be visible through the
		// pinned range, i.e. the parent must not have been moved to a new
		// copy of the page by copy-on-write.
		postFork := bytes.Repeat([]byte{'B' + byte(i)}, npages*pageSizeInt)
		if _, err := mm.CopyOut(ctx, addr, postFork, usermem.IOOpts{}); err != nil {
			t.Fatalf("CopyOut got err %v want nil", err)
		}
		if got, want := readPinnedRange(t, prs[0]), postFork[:hostarch.PageSize]; !bytes.Equal(got, want) {
			t.Errorf("pinned page contains %q..., want %q...; parent's mapping of the pinned page diverged", got[:4], want[:4])
		}

		// The child must see the pre-fork contents of all pages.
		childBuf := make([]byte, npages*hostarch.PageSize)
		if _, err := mm2.CopyIn(ctx, addr, childBuf, usermem.IOOpts{}); err != nil {
			t.Fatalf("CopyIn got err %v want nil", err)
		}
		if !bytes.Equal(childBuf, preFork) {
			t.Errorf("child read %q..., want %q...", childBuf[:4], preFork[:4])
		}

		// The child's writes must not be visible through the pinned range.
		if _, err := mm2.CopyOut(ctx, addr, bytes.Repeat([]byte{'z'}, npages*pageSizeInt), usermem.IOOpts{}); err != nil {
			t.Fatalf("CopyOut got err %v want nil", err)
		}
		if got, want := readPinnedRange(t, prs[0]), postFork[:hostarch.PageSize]; !bytes.Equal(got, want) {
			t.Errorf("pinned page contains %q..., want %q...; child's writes are visible through the pinned range", got[:4], want[:4])
		}

		preFork = postFork
	}
}

// TestPinUnsharesCopyOnWritePages tests that pinning copy-on-write pages
// breaks copy-on-write, so that the pinned pages are those mapped by the
// pinning process, even if the pin does not require write access.
func TestPinUnsharesCopyOnWritePages(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)

	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:   pageSize,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap got err %v want nil", err)
	}
	preFork := bytes.Repeat([]byte{'A'}, pageSizeInt)
	if _, err := mm.CopyOut(ctx, addr, preFork, usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyOut got err %v want nil", err)
	}

	// Make the page copy-on-write by forking, then pin it for reading only.
	mm2, err := mm.Fork(ctx)
	if err != nil {
		t.Fatalf("Fork got err %v want nil", err)
	}
	defer mm2.DecUsers(ctx)
	ar := hostarch.AddrRange{
		Start: addr,
		End:   addr + pageSizeAddr,
	}
	prs, err := mm.Pin(ctx, ar, hostarch.Read, false /* ignorePermissions */)
	if err != nil {
		t.Fatalf("Pin got err %v want nil", err)
	}
	defer Unpin(prs)

	// The parent's writes must be visible through the pinned range, and must
	// not be visible to the child.
	postFork := bytes.Repeat([]byte{'B'}, pageSizeInt)
	if _, err := mm.CopyOut(ctx, addr, postFork, usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyOut got err %v want nil", err)
	}
	if got := readPinnedRange(t, prs[0]); !bytes.Equal(got, postFork) {
		t.Errorf("pinned page contains %q..., want %q...; pin did not unshare the copy-on-write page", got[:4], postFork[:4])
	}
	childBuf := make([]byte, hostarch.PageSize)
	if _, err := mm2.CopyIn(ctx, addr, childBuf, usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyIn got err %v want nil", err)
	}
	if !bytes.Equal(childBuf, preFork) {
		t.Errorf("child read %q..., want %q...", childBuf[:4], preFork[:4])
	}
}

// TestUnpinnedPagesCopyOnWriteAfterFork tests that pages that were pinned but
// have been unpinned are once again made copy-on-write by Fork.
func TestUnpinnedPagesCopyOnWriteAfterFork(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)

	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:   pageSize,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap got err %v want nil", err)
	}
	if _, err := mm.CopyOut(ctx, addr, bytes.Repeat([]byte{'A'}, pageSizeInt), usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyOut got err %v want nil", err)
	}

	ar := hostarch.AddrRange{
		Start: addr,
		End:   addr + pageSizeAddr,
	}
	prs, err := mm.Pin(ctx, ar, hostarch.ReadWrite, false /* ignorePermissions */)
	if err != nil {
		t.Fatalf("Pin got err %v want nil", err)
	}
	Unpin(prs)

	mm2, err := mm.Fork(ctx)
	if err != nil {
		t.Fatalf("Fork got err %v want nil", err)
	}
	defer mm2.DecUsers(ctx)

	// Since no pages remain pinned, all pages should be copy-on-write, not
	// copied for the child.
	mm.activeMu.RLock()
	pseg := mm.pmas.FindSegment(addr)
	if !pseg.Ok() {
		mm.activeMu.RUnlock()
		t.Fatalf("no pma for addr %#x", addr)
	}
	needCOW := pseg.ValuePtr().needCOW
	mm.activeMu.RUnlock()
	if !needCOW {
		t.Errorf("pma is not copy-on-write after fork of unpinned page")
	}
}

func TestMRemapMappableOffsetOverflow(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)

	mf := pgalloc.MemoryFileFromContext(ctx)
	fr, err := mf.Allocate(3*pageSize, pgalloc.AllocOpts{})
	if err != nil {
		t.Fatalf("failed to allocate memory file range: %v", err)
	}
	mappable := NewSpecialMappable("test_mappable", mf, fr)
	defer mappable.DecRef(ctx)

	// Map a page at a high offset (2^64 - 2*PageSize).
	// This mapping itself is valid because offset + length (2^64 - PageSize) does not overflow.
	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:          pageSize,
		MappingIdentity: mappable,
		Mappable:        mappable,
		Offset:          ^uint64(0) - 2*pageSize + 1,
		Private:         true,
		MaxPerms:        hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap got err %v want nil", err)
	}

	// 1. A shrink should succeed, even if offset+newSize overflows.
	// We remap with oldSize = 3*PageSize, newSize = 2*PageSize.
	if _, err := mm.MRemap(ctx, addr, 3*pageSize, 2*pageSize, MRemapOpts{}); err != nil {
		t.Errorf("MRemap shrink got err %v want nil", err)
	}

	// 2. A grow should fail if offset+newSize overflows.
	// We remap with oldSize = PageSize, newSize = 3*PageSize.
	if _, err := mm.MRemap(ctx, addr, pageSize, 3*pageSize, MRemapOpts{}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("MRemap grow got err %v want EINVAL", err)
	}
}

// pmaAt returns the offset into the backing file for the page at addr that is in mm,
// and whether the pma mapping is COW.
func pmaAt(t *testing.T, mm *MemoryManager, addr hostarch.Addr) (uint64, bool) {
	t.Helper()
	mm.activeMu.RLock()
	defer mm.activeMu.RUnlock()
	pseg := mm.pmas.FindSegment(addr)
	if !pseg.Ok() {
		t.Fatalf("no pma for addr %#x", addr)
	}
	fr := pseg.fileRangeOf(hostarch.AddrRange{
		Start: addr,
		End:   addr + pageSizeAddr,
	})
	return fr.Start, pseg.ValuePtr().needCOW
}

// TestForkSkipsDontForkMappings tests that Fork does not give the child
// MADV_DONTFORK mappings or the pages in them, and does not mark those pages
// as COW in the parent.
func TestForkSkipsDontForkMappings(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)

	// Populate both pages before applying MADV_DONTFORK to only the second, so
	// that Fork must split a pma so it can skip the MADV_DONTFORK mapping.
	const npages = 2
	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:   npages * pageSize,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap got err %v want nil", err)
	}
	preFork := bytes.Repeat([]byte{'A'}, npages*pageSizeInt)
	if _, err := mm.CopyOut(ctx, addr, preFork, usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyOut got err %v want nil", err)
	}
	dontForkAddr := addr + pageSizeAddr
	if err := mm.SetDontFork(dontForkAddr, pageSize, true); err != nil {
		t.Fatalf("SetDontFork got err %v want nil", err)
	}

	mm2, err := mm.Fork(ctx)
	if err != nil {
		t.Fatalf("Fork got err %v want nil", err)
	}
	defer mm2.DecUsers(ctx)

	// The child must see the pre-fork contents of the first page, and must not
	// have the second page mapped.
	buf := make([]byte, hostarch.PageSize)
	if _, err := mm2.CopyIn(ctx, addr, buf, usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyIn got err %v want nil", err)
	}
	if !bytes.Equal(buf, preFork[:hostarch.PageSize]) {
		t.Errorf("child read %q..., want %q...", buf[:4], preFork[:4])
	}
	if _, err := mm2.CopyIn(ctx, dontForkAddr, buf, usermem.IOOpts{}); !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Errorf("CopyIn of MADV_DONTFORK page got err %v want EFAULT", err)
	}

	if _, needCOW := pmaAt(t, mm, dontForkAddr); needCOW {
		t.Errorf("parent's MADV_DONTFORK pma is copy-on-write after fork")
	}
}

// TestForkSkipsMMapOptsDontFork tests that Fork does not give the child
// mappings created with MMapOpts.DontFork.
func TestForkSkipsMMapOptsDontFork(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)

	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:   pageSize,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
		DontFork: true,
	})
	if err != nil {
		t.Fatalf("MMap got err %v want nil", err)
	}
	buf := make([]byte, hostarch.PageSize)
	if _, err := mm.CopyOut(ctx, addr, buf, usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyOut got err %v want nil", err)
	}

	mm2, err := mm.Fork(ctx)
	if err != nil {
		t.Fatalf("Fork got err %v want nil", err)
	}
	defer mm2.DecUsers(ctx)

	if _, err := mm2.CopyIn(ctx, addr, buf, usermem.IOOpts{}); !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Errorf("child CopyIn of DontFork mapping got err %v want EFAULT", err)
	}
	if _, err := mm.CopyIn(ctx, addr, buf, usermem.IOOpts{}); err != nil {
		t.Errorf("parent CopyIn of DontFork mapping got err %v want nil", err)
	}
}

// testMemoryManagerWithExhaustibleMemory returns a MemoryManager whose memory
// file is backed by a new memfd, and a function that exhausts the memory file
// by sealing the memfd against growth and allocating all of its free pages,
// causing later allocations from it to fail. Since the memory file releases
// freed pages asynchronously, pages freed before calling exhaust may become
// allocatable after it returns, so callers must not free memory from the
// memory file before calling exhaust.
func testMemoryManagerWithExhaustibleMemory(ctx context.Context, t *testing.T) (*MemoryManager, func()) {
	const name = "mm-test-memory"
	memfd, err := memutil.CreateMemFD(name, unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatalf("CreateMemFD got err %v want nil", err)
	}
	memfile := os.NewFile(uintptr(memfd), name)
	mf, err := pgalloc.NewMemoryFile(memfile, pgalloc.MemoryFileOpts{
		DisableMemoryAccounting: true,
	})
	if err != nil {
		memfile.Close()
		t.Fatalf("NewMemoryFile got err %v want nil", err)
	}
	mm := testMemoryManager(ctx, t)
	mm.mf = mf // mm has no mappings yet.

	exhaust := func() {
		t.Helper()
		if _, err := unix.FcntlInt(uintptr(memfd), unix.F_ADD_SEALS, unix.F_SEAL_GROW); err != nil {
			t.Fatalf("fcntl(F_ADD_SEALS, F_SEAL_GROW) got err %v want nil", err)
		}
		var frs []memmap.FileRange
		t.Cleanup(func() {
			for _, fr := range frs {
				mf.DecRef(fr)
			}
		})
		// Since mf can no longer grow, this terminates once all of its free
		// pages are allocated. The allocated pages are never committed.
		for length := uint64(1 << 30); length >= pageSize; length /= 2 {
			for {
				fr, err := mf.Allocate(length, pgalloc.AllocOpts{})
				if err != nil {
					break
				}
				frs = append(frs, fr)
			}
		}
	}
	return mm, exhaust
}

// TestForkCopyFailure tests that if Fork fails to copy pages for the child, it
// releases the references that it took for the child, leaving the parent's
// memory unchanged and usable.
func TestForkCopyFailure(t *testing.T) {
	for _, test := range []struct {
		name string
		// eagerForkCopy is memmap.MMapOpts.EagerForkCopy for the second page.
		eagerForkCopy bool
		// If pin is true, the second page is pinned.
		pin bool
	}{
		{
			name:          "EagerForkCopy",
			eagerForkCopy: true,
		},
		{
			name: "Pinned",
			pin:  true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := contexttest.Context(t)
			// Used to exhaust memory later.
			mm, exhaustMemory := testMemoryManagerWithExhaustibleMemory(ctx, t)
			defer mm.DecUsers(ctx)

			// Map a page that Fork marks COW, followed by a page that
			// Fork must copy, so that Fork fails after taking a reference on
			// the first page for the child. Map the pages separately, rather
			// than replacing part of a larger mapping, since MMap populates
			// small anonymous mappings, and replacing part of one would free
			// memory before exhaustMemory.
			const npages = 2
			opts := memmap.MMapOpts{
				Length:   pageSize,
				Private:  true,
				Perms:    hostarch.ReadWrite,
				MaxPerms: hostarch.AnyAccess,
			}
			addr, err := mm.MMap(ctx, opts)
			if err != nil {
				t.Fatalf("MMap got err %v want nil", err)
			}
			copyAR := hostarch.AddrRange{
				Start: addr + pageSizeAddr,
				End:   addr + npages*pageSizeAddr,
			}
			opts.Addr = copyAR.Start
			opts.Fixed = true
			opts.EagerForkCopy = test.eagerForkCopy
			if _, err := mm.MMap(ctx, opts); err != nil {
				t.Fatalf("MMap got err %v want nil", err)
			}
			if test.pin {
				prs, err := mm.Pin(ctx, copyAR, hostarch.ReadWrite, false /* ignorePermissions */)
				if err != nil {
					t.Fatalf("Pin got err %v want nil", err)
				}
				t.Cleanup(func() { Unpin(prs) })
			}
			preFork := bytes.Repeat([]byte{'A'}, npages*pageSizeInt)
			if _, err := mm.CopyOut(ctx, addr, preFork, usermem.IOOpts{}); err != nil {
				t.Fatalf("CopyOut got err %v want nil", err)
			}

			// Also map a MappingIdentity, on which Fork takes a reference for
			// the child.
			mf := pgalloc.MemoryFileFromContext(ctx)
			fr, err := mf.Allocate(pageSize, pgalloc.AllocOpts{})
			if err != nil {
				t.Fatalf("Allocate got err %v want nil", err)
			}
			mappable := NewSpecialMappable("test_mappable", mf, fr)
			defer mappable.DecRef(ctx)
			if _, err := mm.MMap(ctx, memmap.MMapOpts{
				Length:          pageSize,
				MappingIdentity: mappable,
				Mappable:        mappable,
				Private:         true,
				MaxPerms:        hostarch.AnyAccess,
			}); err != nil {
				t.Fatalf("MMap got err %v want nil", err)
			}
			wantRefs := mappable.ReadRefs()

			// Prevent Fork from allocating memory to copy pages for the child.
			exhaustMemory()
			if mm2, err := mm.Fork(ctx); err == nil {
				mm2.DecUsers(ctx)
				t.Fatalf("Fork got err nil want non-nil")
			}

			if got := mappable.ReadRefs(); got != wantRefs {
				t.Errorf("MappingIdentity has %d references after failed fork, want %d", got, wantRefs)
			}
			off, _ := pmaAt(t, mm, addr)
			if !mm.mf.HasUniqueRef(memmap.FileRange{Start: off, End: off + pageSize}) {
				t.Errorf("parent's copy-on-write page is still shared after failed fork")
			}

			// The parent's memory must be unchanged, and since the parent no
			// longer shares its pages with the child, writing to them must not
			// require allocating memory.
			buf := make([]byte, npages*hostarch.PageSize)
			if _, err := mm.CopyIn(ctx, addr, buf, usermem.IOOpts{}); err != nil {
				t.Fatalf("CopyIn got err %v want nil", err)
			}
			if !bytes.Equal(buf, preFork) {
				t.Errorf("parent read %q..., want %q...", buf[:4], preFork[:4])
			}
			if _, err := mm.CopyOut(ctx, addr, buf, usermem.IOOpts{}); err != nil {
				t.Errorf("CopyOut got err %v want nil", err)
			}
		})
	}
}

// TestEagerForkCopy tests that Fork gives the child a copy of pages in
// EagerForkCopy mappings immediately, so that later writes by the parent do
// not break COW, replacing the pages mapped by the parent.
func TestEagerForkCopy(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)

	// Mirror the usertrap table: read/execute for the application, but
	// written by the sentry with IgnorePermissions.
	const npages = 2
	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:        npages * pageSize,
		Private:       true,
		Perms:         hostarch.ReadExecute,
		MaxPerms:      hostarch.AnyAccess,
		EagerForkCopy: true,
	})
	if err != nil {
		t.Fatalf("MMap got err %v want nil", err)
	}
	ignorePerms := usermem.IOOpts{IgnorePermissions: true}
	preFork := bytes.Repeat([]byte{'A'}, npages*pageSizeInt)
	if _, err := mm.CopyOut(ctx, addr, preFork, ignorePerms); err != nil {
		t.Fatalf("CopyOut got err %v want nil", err)
	}

	offBefore, _ := pmaAt(t, mm, addr)

	// Fork twice to check that the parent's pma remains eligible for eager
	// copying after the first fork.
	for i := 0; i < 2; i++ {
		mm2, err := mm.Fork(ctx)
		if err != nil {
			t.Fatalf("Fork got err %v want nil", err)
		}
		defer mm2.DecUsers(ctx)

		if _, needCOW := pmaAt(t, mm, addr); needCOW {
			t.Errorf("parent pma is copy-on-write after fork")
		}
		childOff, childNeedCOW := pmaAt(t, mm2, addr)
		if childNeedCOW {
			t.Errorf("child pma is copy-on-write after fork")
		}
		if childOff == offBefore {
			t.Errorf("child pma shares memory with the parent at offset %#x", childOff)
		}

		// The parent's writes must not break COW.
		postFork := bytes.Repeat([]byte{'B' + byte(i)}, npages*pageSizeInt)
		if _, err := mm.CopyOut(ctx, addr, postFork, ignorePerms); err != nil {
			t.Fatalf("CopyOut got err %v want nil", err)
		}
		if off, _ := pmaAt(t, mm, addr); off != offBefore {
			t.Errorf("parent pma moved from offset %#x to %#x after write", offBefore, off)
		}

		// The child's view must be unchanged.
		childBuf := make([]byte, npages*hostarch.PageSize)
		if _, err := mm2.CopyIn(ctx, addr, childBuf, usermem.IOOpts{}); err != nil {
			t.Fatalf("CopyIn got err %v want nil", err)
		}
		if !bytes.Equal(childBuf, preFork) {
			t.Errorf("child read %q..., want %q...", childBuf[:4], preFork[:4])
		}
		preFork = postFork
	}
}

// TestEagerForkCopyAdjacentMappings tests that Fork only copies pages in
// EagerForkCopy mappings for the child, and still makes pages in adjacent
// mappings marked COW.
func TestEagerForkCopyAdjacentMappings(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)

	// Map an EagerForkCopy mapping between two mappings with otherwise
	// identical options, so that only EagerForkCopy distinguishes them.
	const npages = 4
	opts := memmap.MMapOpts{
		Length:   npages * pageSize,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	}
	addr, err := mm.MMap(ctx, opts)
	if err != nil {
		t.Fatalf("MMap got err %v want nil", err)
	}
	eagerAR := hostarch.AddrRange{
		Start: addr + pageSizeAddr,
		End:   addr + (npages-1)*pageSizeAddr,
	}
	opts.Length = uint64(eagerAR.Length())
	opts.Addr = eagerAR.Start
	opts.Fixed = true
	opts.Unmap = true
	opts.EagerForkCopy = true
	if _, err := mm.MMap(ctx, opts); err != nil {
		t.Fatalf("MMap got err %v want nil", err)
	}
	preFork := bytes.Repeat([]byte{'A'}, npages*pageSizeInt)
	if _, err := mm.CopyOut(ctx, addr, preFork, usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyOut got err %v want nil", err)
	}

	mm2, err := mm.Fork(ctx)
	if err != nil {
		t.Fatalf("Fork got err %v want nil", err)
	}
	defer mm2.DecUsers(ctx)

	// Only the parent's pages outside of the EagerForkCopy mapping should
	// have been made copy-on-write.
	for i := 0; i < npages; i++ {
		pageAddr := addr + hostarch.Addr(i)*pageSizeAddr
		wantCOW := !eagerAR.Contains(pageAddr)
		if _, needCOW := pmaAt(t, mm, pageAddr); needCOW != wantCOW {
			t.Errorf("parent pma for page %d: got needCOW %t want %t", i, needCOW, wantCOW)
		}
	}

	// The child must see the pre-fork contents of all pages, and not the
	// parent's post-fork writes.
	postFork := bytes.Repeat([]byte{'B'}, npages*pageSizeInt)
	if _, err := mm.CopyOut(ctx, addr, postFork, usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyOut got err %v want nil", err)
	}
	childBuf := make([]byte, npages*hostarch.PageSize)
	if _, err := mm2.CopyIn(ctx, addr, childBuf, usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyIn got err %v want nil", err)
	}
	if !bytes.Equal(childBuf, preFork) {
		t.Errorf("child read %q..., want %q...", childBuf[:4], preFork[:4])
	}
}

// wantError reports a test error if err is not want. op describes the
// operation that returned err.
func wantError(t *testing.T, want *errors.Error, op string, err error) {
	t.Helper()
	if !linuxerr.Equals(want, err) {
		t.Errorf("%s got err %v want %v", op, err, want)
	}
}

// TestSealedMapping tests that application operations that would
// modify a sealed vma fail with EPERM, without modifying other vmas in the
// same range.
func TestSealedMapping(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)

	// Map three unsealed pages, then replace the middle page with a sealed
	// mapping.
	base, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:   3 * pageSize,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap got err %v want nil", err)
	}
	sealedAddr := base + pageSizeAddr
	if _, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:   pageSize,
		Addr:     sealedAddr,
		Fixed:    true,
		Unmap:    true,
		Private:  true,
		Perms:    hostarch.ReadExecute,
		MaxPerms: hostarch.AnyAccess,
		Sealed:   true,
	}); err != nil {
		t.Fatalf("MMap(Sealed) got err %v want nil", err)
	}
	all := 3 * pageSize

	wantError(t, linuxerr.EPERM, "MUnmap(sealed)", mm.MUnmap(ctx, sealedAddr, pageSize))
	wantError(t, linuxerr.EPERM, "MUnmap(all)", mm.MUnmap(ctx, base, all))
	wantError(t, linuxerr.EPERM, "MProtect(sealed)", mm.MProtect(sealedAddr, pageSize, hostarch.ReadWrite, false))
	wantError(t, linuxerr.EPERM, "MProtect(all)", mm.MProtect(base, all, hostarch.Read, false))
	wantError(t, linuxerr.EPERM, "Decommit(sealed)", mm.Decommit(sealedAddr, pageSize))
	wantError(t, linuxerr.EPERM, "SetDontFork(all)", mm.SetDontFork(base, all, true))
	_, err = mm.MRemap(ctx, sealedAddr, pageSize, 2*pageSize, MRemapOpts{Move: MRemapMayMove})
	wantError(t, linuxerr.EPERM, "MRemap(grow sealed)", err)
	_, err = mm.MRemap(ctx, sealedAddr, 0, pageSize, MRemapOpts{Move: MRemapMayMove})
	wantError(t, linuxerr.EPERM, "MRemap(copy sealed)", err)
	_, err = mm.MRemap(ctx, base, pageSize, pageSize, MRemapOpts{Move: MRemapMustMove, NewAddr: sealedAddr})
	wantError(t, linuxerr.EPERM, "MRemap(move onto sealed)", err)
	_, err = mm.MMap(ctx, memmap.MMapOpts{
		Length:   pageSize,
		Addr:     sealedAddr,
		Fixed:    true,
		Unmap:    true,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	wantError(t, linuxerr.EPERM, "MMap(MAP_FIXED over sealed)", err)

	// None of the above should have modified the unsealed neighbors.
	b := []byte{'x'}
	for _, addr := range []hostarch.Addr{base, base + 2*pageSizeAddr} {
		if _, err := mm.CopyOut(ctx, addr, b, usermem.IOOpts{}); err != nil {
			t.Errorf("CopyOut(%#x) got err %v want nil", addr, err)
		}
	}
	mm.mappingMu.RLock()
	dontfork := mm.vmas.FindSegment(base).ValuePtr().dontfork
	mm.mappingMu.RUnlock()
	if dontfork {
		t.Errorf("unsealed vma became MADV_DONTFORK after failed SetDontFork")
	}

	// madvise operations are refused on sealed vmas, even ones that
	// would be no-ops.
	wantError(t, linuxerr.EPERM, "SetDontFork(sealed, false)", mm.SetDontFork(sealedAddr, pageSize, false))
	wantError(t, linuxerr.EPERM, "SetVMAAnonName(sealed)", mm.SetVMAAnonName(sealedAddr, pageSize, "x", false))

	// Operations that don't touch the sealed vma still work.
	if err := mm.MUnmap(ctx, base, pageSize); err != nil {
		t.Errorf("MUnmap(unsealed neighbor) got err %v want nil", err)
	}

	// Seals are inherited across fork.
	mm2, err := mm.Fork(ctx)
	if err != nil {
		t.Fatalf("Fork got err %v want nil", err)
	}
	defer mm2.DecUsers(ctx)
	wantError(t, linuxerr.EPERM, "child MUnmap(sealed)", mm2.MUnmap(ctx, sealedAddr, pageSize))
}

// gatedReaderAt blocks reads past offset from until `gate` is closed.
type gatedReaderAt struct {
	io.ReaderAt
	from int64
	gate chan struct{}
}

// ReadAt implements `io.ReaderAt.ReadAt`.
func (g *gatedReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off+int64(len(p)) > g.from {
		<-g.gate
	}
	return g.ReaderAt.ReadAt(p, off)
}

func newTestMemoryFile(t *testing.T) *pgalloc.MemoryFile {
	memfd, err := memutil.CreateMemFD("mm-test-memory", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: got err %v, want nil", err)
	}
	memfile := os.NewFile(uintptr(memfd), "mm-test-memory")
	mf, err := pgalloc.NewMemoryFile(memfile, pgalloc.MemoryFileOpts{
		DisableMemoryAccounting: true,
	})
	if err != nil {
		memfile.Close()
		t.Fatalf("NewMemoryFile: got err %v, want nil", err)
	}
	t.Cleanup(mf.Destroy)
	return mf
}

// TestIODuringAsyncPageLoad tests that I/O to part of a pma whose pages are
// being loaded asynchronously does not wait for the rest of the pma to load.
func TestIODuringAsyncPageLoad(t *testing.T) {
	const (
		size  = 2 * asyncLoadMapUnit
		gated = asyncLoadMapUnit
	)
	ctx := contexttest.Context(t)

	src := newTestMemoryFile(t)
	fr, err := src.Allocate(size, pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate got err %v want nil", err)
	}
	if _, err := unix.Pwrite(src.FD(), bytes.Repeat([]byte{1}, size), int64(fr.Start)); err != nil {
		t.Fatalf("Pwrite got err %v want nil", err)
	}
	var metadata, pages bytes.Buffer
	saveDone := make(chan error, 1)
	apfs, err := pgalloc.StartAsyncPagesFileSave(stateio.NewIOWriter(&pages, 1<<20, 1, 1), func(err error) { saveDone <- err })
	if err != nil {
		t.Fatalf("StartAsyncPagesFileSave got err %v want nil", err)
	}
	if err := src.SaveTo(ctx, &metadata, &pgalloc.SaveOpts{PagesFile: apfs}); err != nil {
		t.Fatalf("SaveTo got err %v want nil", err)
	}
	apfs.MemoryFilesDone()
	if err := <-saveDone; err != nil {
		t.Fatalf("async page save got err %v want nil", err)
	}

	mf := newTestMemoryFile(t)
	gate := make(chan struct{})
	loadDone := make(chan error, 1)
	apfl, err := pgalloc.StartAsyncPagesFileLoad(stateio.NewIOReader(&gatedReaderAt{bytes.NewReader(pages.Bytes()), gated, gate}, 1<<20, 1, 2), func(err error) { loadDone <- err }, nil, pgalloc.AsyncPagesFileLoadOpts{})
	if err != nil {
		t.Fatalf("StartAsyncPagesFileLoad got err %v want nil", err)
	}
	if err := mf.LoadFrom(ctx, &metadata, &pgalloc.LoadOpts{PagesFile: apfl}); err != nil {
		t.Fatalf("LoadFrom got err %v want nil", err)
	}
	apfl.MemoryFilesDone()

	// Map the restored pages with a single pma.
	mm := testMemoryManager(ctx, t)
	mm.mf = mf // mm has no mappings yet.
	defer mm.DecUsers(ctx)
	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:   size,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap got err %v want nil", err)
	}
	ar := hostarch.AddrRange{addr, addr + size}
	mm.activeMu.Lock()
	mm.pmas.Insert(mm.pmas.FindGap(ar.Start), ar, pma{
		file:           mf,
		off:            fr.Start,
		translatePerms: hostarch.AnyAccess,
		effectivePerms: hostarch.ReadWrite,
		maxPerms:       hostarch.AnyAccess,
		private:        true,
	})
	mm.addRSSLocked(ar)
	mm.activeMu.Unlock()

	// I/O to pages past offset gated waits until gate is closed, but should
	// not block concurrent I/O to other pages.
	gatedErr := make(chan error, 1)
	go func() {
		_, err := mm.CopyIn(ctx, addr+gated+pageSizeAddr, make([]byte, 8), usermem.IOOpts{})
		gatedErr <- err
	}()
	timer := time.AfterFunc(10*time.Second, func() {
		t.Errorf("CopyIn waited for pages past offset %#x", gated)
		close(gate)
	})
	b := make([]byte, 8)
	for end := time.Now().Add(100 * time.Millisecond); time.Now().Before(end); {
		if _, err = mm.CopyIn(ctx, addr+pageSizeAddr, b, usermem.IOOpts{}); err != nil {
			break
		}
	}
	if timer.Stop() {
		close(gate)
	}
	if err := <-gatedErr; err != nil {
		t.Errorf("CopyIn past offset %#x got err %v want nil", gated, err)
	}
	if err := <-loadDone; err != nil {
		t.Errorf("async page load got err %v want nil", err)
	}
	if err != nil {
		t.Fatalf("CopyIn got err %v want nil", err)
	}
	if want := bytes.Repeat([]byte{1}, len(b)); !bytes.Equal(b, want) {
		t.Errorf("CopyIn got %v want %v", b, want)
	}
}

type bufferedIOFallbackFile struct {
	*pgalloc.MemoryFile
}

func (f *bufferedIOFallbackFile) MapInternal(fr memmap.FileRange, at hostarch.AccessType) (safemem.BlockSeq, error) {
	return safemem.BlockSeq{}, memmap.BufferedIOFallbackErr{}
}

func (f *bufferedIOFallbackFile) BufferReadAt(off uint64, dst []byte) (uint64, error) {
	ims, err := f.MemoryFile.MapInternal(memmap.FileRange{Start: off, End: off + uint64(len(dst))}, hostarch.Read)
	if err != nil {
		return 0, err
	}
	return safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(dst)), ims)
}

func (f *bufferedIOFallbackFile) BufferWriteAt(off uint64, src []byte) (uint64, error) {
	ims, err := f.MemoryFile.MapInternal(memmap.FileRange{Start: off, End: off + uint64(len(src))}, hostarch.Write)
	if err != nil {
		return 0, err
	}
	return safemem.CopySeq(ims, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(src)))
}

type bufferedIOFallbackMappable struct {
	*SpecialMappable
	file *bufferedIOFallbackFile
}

func (m *bufferedIOFallbackMappable) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	ts, err := m.SpecialMappable.Translate(ctx, required, optional, at)
	for i := range ts {
		ts[i].File = m.file
	}
	return ts, err
}

// TestEnsurePMAsExistBufferedIOFallback tests that EnsurePMAsExist doesn't
// modify the contents of a mapping whose memmap.File requires buffered I/O.
func TestEnsurePMAsExistBufferedIOFallback(t *testing.T) {
	ctx := contexttest.Context(t)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)

	mf := pgalloc.MemoryFileFromContext(ctx)
	fr, err := mf.Allocate(pageSize, pgalloc.AllocOpts{})
	if err != nil {
		t.Fatalf("failed to allocate memory file range: %v", err)
	}
	want := bytes.Repeat([]byte{0xa5}, pageSizeInt)
	ims, err := mf.MapInternal(fr, hostarch.Write)
	if err != nil {
		t.Fatalf("MapInternal got err %v want nil", err)
	}
	if _, err := safemem.CopySeq(ims, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(want))); err != nil {
		t.Fatalf("failed to fill memory file range: %v", err)
	}

	mappable := &bufferedIOFallbackMappable{
		SpecialMappable: NewSpecialMappable("buffered_fallback", mf, fr),
		file:            &bufferedIOFallbackFile{MemoryFile: mf},
	}
	defer mappable.DecRef(ctx)

	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:          pageSize,
		MappingIdentity: mappable,
		Mappable:        mappable,
		Private:         false,
		Perms:           hostarch.ReadWrite,
		MaxPerms:        hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap got err %v want nil", err)
	}

	n, err := mm.EnsurePMAsExist(ctx, addr, int64(pageSize), usermem.IOOpts{})
	if err != nil || n != int64(pageSize) {
		t.Fatalf("EnsurePMAsExist(%d) got (%d, %v), want (%d, nil)", pageSize, n, err, pageSize)
	}

	got := make([]byte, pageSizeInt)
	ims, err = mf.MapInternal(fr, hostarch.Read)
	if err != nil {
		t.Fatalf("MapInternal got err %v want nil", err)
	}
	if _, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(got)), ims); err != nil {
		t.Fatalf("failed to read memory file range: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("EnsurePMAsExist modified mapped file contents: got %#x..., want %#x...", got[:4], want[:4])
	}
}

// TestGetByteSlicePtrZeroed tests that getByteSlicePtr returns zero-filled
// slices, including when it recycles a slice passed to putByteSlicePtr.
//
// sync.Pool doesn't guarantee that Get returns a slice that was just Put (for
// example, it randomly drops items when the race detector is enabled), so this
// test may not exercise recycling on every iteration. It never fails spuriously.
func TestGetByteSlicePtrZeroed(t *testing.T) {
	for i := 0; i < 100; i++ {
		dirty := getByteSlicePtr(pageSizeInt)
		for j := range *dirty {
			(*dirty)[j] = 0xfe
		}
		putByteSlicePtr(dirty)

		s := getByteSlicePtr(pageSizeInt)
		for j, b := range *s {
			if b != 0 {
				putByteSlicePtr(s)
				t.Fatalf("getByteSlicePtr returned non-zero byte %#x at index %d", b, j)
			}
		}
		putByteSlicePtr(s)
	}
}
