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

package pagetables

import (
	"os"
	"testing"

	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/hostarch"
)

func TestMain(m *testing.M) {
	cpuid.Initialize()
	os.Exit(m.Run())
}

func TestUnmap(t *testing.T) {
	use4KPagesForTest(t)

	pt := New(NewRuntimeAllocator())

	// Map and unmap one entry.
	pt.Map(0x400000, pteSize, MapOpts{AccessType: hostarch.ReadWrite}, pteSize*42)
	pt.Unmap(0x400000, pteSize)

	checkMappings(t, pt, nil)
}

func TestReadOnly(t *testing.T) {
	use4KPagesForTest(t)

	pt := New(NewRuntimeAllocator())

	// Map one entry.
	pt.Map(0x400000, pteSize, MapOpts{AccessType: hostarch.Read}, pteSize*42)

	checkMappings(t, pt, []mapping{
		{0x400000, pteSize, pteSize * 42, MapOpts{AccessType: hostarch.Read}},
	})
}

func TestReadWrite(t *testing.T) {
	use4KPagesForTest(t)

	pt := New(NewRuntimeAllocator())

	// Map one entry.
	pt.Map(0x400000, pteSize, MapOpts{AccessType: hostarch.ReadWrite}, pteSize*42)

	checkMappings(t, pt, []mapping{
		{0x400000, pteSize, pteSize * 42, MapOpts{AccessType: hostarch.ReadWrite}},
	})
}

func TestSerialEntries(t *testing.T) {
	use4KPagesForTest(t)

	pt := New(NewRuntimeAllocator())

	// Map two sequential entries.
	pt.Map(0x400000, pteSize, MapOpts{AccessType: hostarch.ReadWrite}, pteSize*42)
	pt.Map(0x401000, pteSize, MapOpts{AccessType: hostarch.ReadWrite}, pteSize*47)

	checkMappings(t, pt, []mapping{
		{0x400000, pteSize, pteSize * 42, MapOpts{AccessType: hostarch.ReadWrite}},
		{0x401000, pteSize, pteSize * 47, MapOpts{AccessType: hostarch.ReadWrite}},
	})
}

func TestSpanningEntries(t *testing.T) {
	use4KPagesForTest(t)

	pt := New(NewRuntimeAllocator())

	// Span a pgd with two pages.
	pt.Map(0x00007efffffff000, 2*pteSize, MapOpts{AccessType: hostarch.Read}, pteSize*42)

	checkMappings(t, pt, []mapping{
		{0x00007efffffff000, pteSize, pteSize * 42, MapOpts{AccessType: hostarch.Read}},
		{0x00007f0000000000, pteSize, pteSize * 43, MapOpts{AccessType: hostarch.Read}},
	})
}

func TestSparseEntries(t *testing.T) {
	use4KPagesForTest(t)

	pt := New(NewRuntimeAllocator())

	// Map two entries in different pgds.
	pt.Map(0x400000, pteSize, MapOpts{AccessType: hostarch.ReadWrite}, pteSize*42)
	pt.Map(0x00007f0000000000, pteSize, MapOpts{AccessType: hostarch.Read}, pteSize*47)

	checkMappings(t, pt, []mapping{
		{0x400000, pteSize, pteSize * 42, MapOpts{AccessType: hostarch.ReadWrite}},
		{0x00007f0000000000, pteSize, pteSize * 47, MapOpts{AccessType: hostarch.Read}},
	})
}

func TestProtectKeepsOnlyInstalledTranslations(t *testing.T) {
	use4KPagesForTest(t)
	pt := New(NewRuntimeAllocator())
	var parked ParkedTranslations
	const start = 0x400000
	whole := hostarch.AddrRange{Start: start, End: hostarch.Addr(start + 3*pteSize)}
	warm := hostarch.AddrRange{Start: start, End: hostarch.Addr(start + pteSize)}
	cold := warm.End
	other := hostarch.Addr(start + 2*pteSize)
	oldPhysical := uintptr(42 * pteSize)
	otherPhysical := uintptr(81 * pteSize)
	pt.Map(warm.Start, pteSize, MapOpts{AccessType: hostarch.ReadWrite}, oldPhysical)
	pt.Map(other, pteSize, MapOpts{AccessType: hostarch.ReadWrite}, otherPhysical)

	parked.Protect(pt, whole, hostarch.Read, nil)
	checkMappings(t, pt, []mapping{
		{uintptr(warm.Start), pteSize, oldPhysical, MapOpts{AccessType: hostarch.Read}},
		{uintptr(other), pteSize, otherPhysical, MapOpts{AccessType: hostarch.Read}},
	})
	parked.Protect(pt, whole, hostarch.NoAccess, nil)
	checkMappings(t, pt, nil)

	// Invalidating a translation while protected must not restore stale
	// backing. The remaining translation is restored without populating cold.
	parked.Forget(warm)
	parked.Protect(pt, whole, hostarch.Read, nil)
	checkMappings(t, pt, []mapping{
		{uintptr(other), pteSize, otherPhysical, MapOpts{AccessType: hostarch.Read}},
	})
	if _, _, size, _ := pt.Lookup(cold, false); size != 0 {
		t.Fatalf("cold address %#x was populated by protection", cold)
	}
}

func TestForgetMiddleOfParkedTranslation(t *testing.T) {
	use4KPagesForTest(t)
	pt := New(NewRuntimeAllocator())
	var parked ParkedTranslations
	page := hostarch.Addr(pteSize)
	const base = 0x400000
	whole := hostarch.AddrRange{Start: base, End: base + 5*page}
	opts := MapOpts{AccessType: hostarch.Read}
	pt.Map(base, 5*pteSize, opts, 42*pteSize)
	parked.Protect(pt, whole, hostarch.NoAccess, nil)

	parked.Forget(hostarch.AddrRange{Start: base + 2*page, End: base + 3*page})
	parked.Protect(pt, hostarch.AddrRange{Start: base + 3*page, End: base + 4*page}, hostarch.Read, nil)
	checkMappings(t, pt, []mapping{
		{base + 3*pteSize, pteSize, 45 * pteSize, opts},
	})

	parked.Protect(pt, whole, hostarch.Read, nil)
	checkMappings(t, pt, []mapping{
		{base, pteSize, 42 * pteSize, opts},
		{base + pteSize, pteSize, 43 * pteSize, opts},
		{base + 3*pteSize, pteSize, 45 * pteSize, opts},
		{base + 4*pteSize, pteSize, 46 * pteSize, opts},
	})
}

func BenchmarkForgetDisjointParkedTranslations(b *testing.B) {
	pt := New(NewRuntimeAllocator())
	var parked ParkedTranslations
	page := hostarch.Addr(pteSize)
	end := 32768 * page
	for addr := hostarch.Addr(0); addr < end; addr += 2 * page {
		pt.Map(addr, pteSize, MapOpts{AccessType: hostarch.Read}, uintptr(addr))
	}
	if !parked.Protect(pt, hostarch.AddrRange{Start: 0, End: end}, hostarch.NoAccess, nil) {
		b.Fatal("no translations parked")
	}

	// Simulate MapFile calls in the gaps between parked pages.
	addr := page
	b.ReportAllocs()
	for b.Loop() {
		parked.Forget(hostarch.AddrRange{Start: addr, End: addr + page})
		addr = (addr + 2*page) & (end - 1)
	}
}

func TestVisitForkTranslationsSkipsColdHoles(t *testing.T) {
	use4KPagesForTest(t)

	pt := New(NewRuntimeAllocator())
	var parked ParkedTranslations
	const base = 0x400000

	// Map pages at offsets 0, 2, 3, and 4 from base. Offset 1 is left as a
	// cold hole, and offset 4 lies outside the range visited below.
	pt.Map(hostarch.Addr(base), pteSize, MapOpts{AccessType: hostarch.ReadWrite}, pteSize*42)
	pt.Map(hostarch.Addr(base+2*pteSize), pteSize, MapOpts{AccessType: hostarch.ReadWrite}, pteSize*44)
	pt.Map(hostarch.Addr(base+3*pteSize), pteSize, MapOpts{AccessType: hostarch.ReadWrite}, pteSize*45)
	pt.Map(hostarch.Addr(base+4*pteSize), pteSize, MapOpts{AccessType: hostarch.ReadWrite}, pteSize*46)

	// Park only the page at offset 2.
	parked.Protect(pt, hostarch.AddrRange{
		Start: hostarch.Addr(base + 2*pteSize),
		End:   hostarch.Addr(base + 3*pteSize),
	}, hostarch.NoAccess, nil)

	visitedRange := hostarch.AddrRange{
		Start: hostarch.Addr(base),
		End:   hostarch.Addr(base + 4*pteSize),
	}
	seen := make(map[hostarch.Addr]bool)
	err := parked.VisitForkTranslations(pt, visitedRange, func(r hostarch.AddrRange) error {
		if seen[r.Start] {
			t.Errorf("translation starting at %#x was visited more than once", r.Start)
		}
		seen[r.Start] = true
		if r.End-r.Start != hostarch.Addr(pteSize) {
			t.Errorf("translation starting at %#x has size %#x, want %#x", r.Start, r.End-r.Start, pteSize)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("VisitForkTranslations(%#x-%#x) failed: %v", visitedRange.Start, visitedRange.End, err)
	}

	// Exactly the pages at offsets 0, 2, and 3 should be visited, in any
	// order: offset 1 is a cold hole and offset 4 is outside the range.
	for _, addr := range []hostarch.Addr{
		hostarch.Addr(base),
		hostarch.Addr(base + 2*pteSize),
		hostarch.Addr(base + 3*pteSize),
	} {
		if !seen[addr] {
			t.Errorf("translation starting at %#x was not visited", addr)
		}
	}
	if len(seen) != 3 {
		t.Errorf("visited %d translations, want 3 (pages at offsets 0, 2, and 3): %v", len(seen), seen)
	}
}

func TestVisitForkTranslationsClipsLargeLeaf(t *testing.T) {
	use4KPagesForTest(t)

	pt := New(NewRuntimeAllocator())
	var parked ParkedTranslations
	const base = 0x400000

	// Map one aligned read-only 2 MiB leaf.
	pt.Map(hostarch.Addr(base), 2*1024*1024, MapOpts{AccessType: hostarch.Read}, 0x800000)
	if _, _, size, _ := pt.Lookup(hostarch.Addr(base), false); size != 2*1024*1024 {
		t.Fatalf("mapping at %#x has size %#x, want %#x", hostarch.Addr(base), size, 2*1024*1024)
	}

	want := hostarch.AddrRange{
		Start: hostarch.Addr(base + pteSize),
		End:   hostarch.Addr(base + 3*pteSize),
	}
	var got []hostarch.AddrRange
	err := parked.VisitForkTranslations(pt, want, func(r hostarch.AddrRange) error {
		got = append(got, r)
		return nil
	})
	if err != nil {
		t.Fatalf("VisitForkTranslations(%#x-%#x) failed: %v", want.Start, want.End, err)
	}
	if len(got) != 1 {
		t.Fatalf("visited %d translations in [%#x-%#x), want exactly 1: %v", len(got), want.Start, want.End, got)
	}
	if got[0] != want {
		t.Errorf("visited translation range [%#x-%#x), want clipped range [%#x-%#x)", got[0].Start, got[0].End, want.Start, want.End)
	}
}

func TestObserveParkedLeafDoesNotReclaimPageTables(t *testing.T) {
	use4KPagesForTest(t)
	testObserveParkedLeafDoesNotReclaimPageTables(t, pteSize, 1<<21)
}

func testObserveParkedLeafDoesNotReclaimPageTables(t *testing.T, pageSize, leafTableSpan uintptr) {
	t.Helper()

	allocator := NewRuntimeAllocator()
	pt := New(allocator)
	var parked ParkedTranslations

	// 1 GiB is aligned in both 4K-page and large-page modes.
	const start = hostarch.Addr(1 << 30)
	whole := hostarch.AddrRange{Start: start, End: start + hostarch.Addr(leafTableSpan)}
	one := hostarch.AddrRange{Start: start, End: start + hostarch.Addr(pageSize)}

	pt.Map(start, pageSize, MapOpts{AccessType: hostarch.Read}, pageSize*42)

	allocated, freed := len(allocator.used), len(allocator.freed)

	// Park the sole page in the leaf table. This must leave the now-empty
	// leaf table attached: a one-page Unmap must not reclaim it.
	if !parked.Protect(pt, one, hostarch.NoAccess, nil) {
		t.Fatalf("Protect([%#x-%#x), %#v) = false, want true", one.Start, one.End, hostarch.NoAccess)
	}
	if len(allocator.used) != allocated || len(allocator.freed) != freed {
		t.Fatalf("parking sole page in [%#x-%#x) changed allocator counts: used=%d (saved allocated=%d) freed=%d (saved freed=%d), want both unchanged", one.Start, one.End, len(allocator.used), allocated, len(allocator.freed), freed)
	}

	// Observing the parked translation over the whole leaf-table span
	// should report exactly that one page (there is no live entry for it
	// in pt), and must not reclaim the leaf table.
	var got hostarch.AddrRange
	var visits int
	err := parked.VisitForkTranslations(pt, whole, func(r hostarch.AddrRange) error {
		got = r
		visits++
		return nil
	})
	if err != nil {
		t.Fatalf("VisitForkTranslations([%#x-%#x)) failed: %v", whole.Start, whole.End, err)
	}
	if visits != 1 || got != one {
		t.Fatalf("VisitForkTranslations([%#x-%#x)) visited %d translations [%#x-%#x), want exactly 1 translation [%#x-%#x)", whole.Start, whole.End, visits, got.Start, got.End, one.Start, one.End)
	}

	if !pt.IsEmpty(start, leafTableSpan) {
		t.Fatalf("IsEmpty(%#x, %#x) = false, want true", start, leafTableSpan)
	}
	if parked.Protect(pt, whole, hostarch.NoAccess, nil) {
		t.Fatalf("repeated Protect([%#x-%#x), %#v) = true, want false", whole.Start, whole.End, hostarch.NoAccess)
	}
	if len(allocator.used) != allocated || len(allocator.freed) != freed {
		t.Fatalf("observing parked leaf in [%#x-%#x) changed allocator counts: used=%d (saved allocated=%d) freed=%d (saved freed=%d), want both unchanged", whole.Start, whole.End, len(allocator.used), allocated, len(allocator.freed), freed)
	}

	// Mutating cleanup must still run: because observation did not detach
	// the empty leaf table, Unmap over the span frees it.
	pt.Unmap(start, leafTableSpan)
	if len(allocator.freed) <= freed {
		t.Fatalf("Unmap(%#x, %#x) did not free page tables: freed=%d, want > %d", start, leafTableSpan, len(allocator.freed), freed)
	}
}

func TestVisitForkTranslationsClipsUnalignedRanges(t *testing.T) {
	use4KPagesForTest(t)

	pt := New(NewRuntimeAllocator())
	var parked ParkedTranslations
	page := hostarch.Addr(pteSize)
	base := hostarch.Addr(0x400000)

	// Map read-only pages at offsets 0 and 2 from base, leaving the
	// middle page (offset 1) cold.
	pt.Map(base, pteSize, MapOpts{AccessType: hostarch.Read}, pteSize*42)
	pt.Map(base+2*page, pteSize, MapOpts{AccessType: hostarch.Read}, pteSize*44)

	// Park only the second mapped page.
	parked.Protect(pt, hostarch.AddrRange{
		Start: base + 2*page,
		End:   base + 3*page,
	}, hostarch.NoAccess, nil)

	visitRange := hostarch.AddrRange{
		Start: base + 1,
		End:   base + 3*page - 1,
	}
	want := map[hostarch.AddrRange]bool{
		{Start: base + 1, End: base + page}:            true,
		{Start: base + 2*page, End: base + 3*page - 1}: true,
	}
	seen := make(map[hostarch.AddrRange]int)
	err := parked.VisitForkTranslations(pt, visitRange, func(r hostarch.AddrRange) error {
		seen[r]++
		if !want[r] {
			t.Errorf("visited unexpected translation [%#x-%#x), want exactly [%#x-%#x) and [%#x-%#x)", r.Start, r.End, base+1, base+page, base+2*page, base+3*page-1)
		}
		if seen[r] > 1 {
			t.Errorf("translation [%#x-%#x) was visited more than once", r.Start, r.End)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("VisitForkTranslations([%#x-%#x)) failed: %v", visitRange.Start, visitRange.End, err)
	}
	for r := range want {
		if seen[r] != 1 {
			t.Errorf("translation [%#x-%#x) was visited %d times, want exactly 1", r.Start, r.End, seen[r])
		}
	}
	for r := range seen {
		if !want[r] {
			t.Errorf("visited unexpected translation [%#x-%#x)", r.Start, r.End)
		}
	}
	if len(seen) != len(want) {
		t.Errorf("visited %d distinct translations in [%#x-%#x), want exactly %d: %v", len(seen), visitRange.Start, visitRange.End, len(want), seen)
	}
}

func TestVisitForkTranslationsStopsAtUpperPage(t *testing.T) {
	use4KPagesForTest(t)
	testVisitForkTranslationsStopsAtUpperPage(t)
}

func testVisitForkTranslationsStopsAtUpperPage(t *testing.T) {
	t.Helper()

	pt := New(NewRuntimeAllocator())
	var parked ParkedTranslations
	page := hostarch.Addr(pteSize)
	last := ^hostarch.Addr(pteSize - 1)
	previous := last - page

	// Map only the preceding page as one readable page. The preceding
	// live entry is deliberate: a wrapped lookup could otherwise
	// iterate the empty leaf table indefinitely.
	pt.Map(previous, pteSize, MapOpts{AccessType: hostarch.Read}, pteSize*42)

	want := hostarch.AddrRange{Start: previous, End: last}
	visitRange := hostarch.AddrRange{Start: previous, End: last + page/2}
	reports := 0
	err := parked.VisitForkTranslations(pt, visitRange, func(r hostarch.AddrRange) error {
		reports++
		if reports > 1 {
			t.Fatalf("visited translation [%#x-%#x) more than once (report %d): [%#x-%#x)", want.Start, want.End, reports, r.Start, r.End)
		}
		if r != want {
			t.Fatalf("visited translation [%#x-%#x), want exactly [%#x-%#x)", r.Start, r.End, want.Start, want.End)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("VisitForkTranslations([%#x-%#x)) failed: %v", visitRange.Start, visitRange.End, err)
	}
	if reports != 1 {
		t.Fatalf("VisitForkTranslations([%#x-%#x)) reported %d translations, want exactly 1 ([%#x-%#x))", visitRange.Start, visitRange.End, reports, want.Start, want.End)
	}
}

func TestProtectWriteOnlyKeepsReadOnlyTranslations(t *testing.T) {
	use4KPagesForTest(t)

	pt := New(NewRuntimeAllocator())
	var parked ParkedTranslations
	page := hostarch.Addr(pteSize)
	base := hostarch.Addr(0x400000)
	firstPhysical := uintptr(42 * pteSize)
	secondPhysical := uintptr(44 * pteSize)

	// Map two readable pages at offsets 0 and 2 from base, leaving the
	// middle page cold.
	pt.Map(base, pteSize, MapOpts{AccessType: hostarch.Read}, firstPhysical)
	pt.Map(base+2*page, pteSize, MapOpts{AccessType: hostarch.Read}, secondPhysical)

	// Park the latter page.
	parked.Protect(pt, hostarch.AddrRange{
		Start: base + 2*page,
		End:   base + 3*page,
	}, hostarch.NoAccess, nil)

	// A write-only Protect over the full three-page range must not
	// grant writable backing to the read-only translations, nor
	// extrapolate contiguously over the cold page.
	parked.Protect(pt, hostarch.AddrRange{
		Start: base,
		End:   base + 3*page,
	}, hostarch.Write, nil)

	checkMappings(t, pt, []mapping{
		{uintptr(base), pteSize, firstPhysical, MapOpts{AccessType: hostarch.Read}},
		{uintptr(base + 2*page), pteSize, secondPhysical, MapOpts{AccessType: hostarch.Read}},
	})
}
