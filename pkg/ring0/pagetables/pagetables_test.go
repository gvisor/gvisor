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

func TestVisitForkTranslationsSkipsColdHoles(t *testing.T) {
	use4KPagesForTest(t)

	pt := New(NewRuntimeAllocator())
	var parked ParkedTranslations
	base := hostarch.Addr(0x400000)
	page := hostarch.Addr(pteSize)

	// Map one-page leaves at offsets 0, 2, 3, and 4 pages.
	pt.Map(base, pteSize, MapOpts{AccessType: hostarch.Read}, pteSize*42)
	pt.Map(base+2*page, pteSize, MapOpts{AccessType: hostarch.Read}, pteSize*43)
	pt.Map(base+3*page, pteSize, MapOpts{AccessType: hostarch.Read}, pteSize*44)
	pt.Map(base+4*page, pteSize, MapOpts{AccessType: hostarch.Read}, pteSize*45)

	// Park only the page at offset 2.
	parked.Protect(pt, hostarch.AddrRange{Start: base + 2*page, End: base + 3*page}, hostarch.NoAccess, nil)

	want := map[hostarch.AddrRange]struct{}{
		{Start: base, End: base + page}:            {},
		{Start: base + 2*page, End: base + 3*page}: {},
		{Start: base + 3*page, End: base + 4*page}: {},
	}
	err := parked.VisitForkTranslations(pt, hostarch.AddrRange{Start: base, End: base + 4*page}, func(ar hostarch.AddrRange) error {
		if _, ok := want[ar]; !ok {
			t.Errorf("VisitForkTranslations reported unexpected or duplicate range %v", ar)
			return nil
		}
		delete(want, ar)
		return nil
	})
	if err != nil {
		t.Fatalf("VisitForkTranslations returned error %v, want nil", err)
	}
	if len(want) != 0 {
		t.Fatalf("VisitForkTranslations did not report ranges %v", want)
	}
}

func TestVisitForkTranslationsClipsLargeLeaf(t *testing.T) {
	use4KPagesForTest(t)

	pt := New(NewRuntimeAllocator())
	var parked ParkedTranslations
	base := hostarch.Addr(0x400000)

	// Map a single 2 MiB aligned read-only leaf.
	pt.Map(base, 2*1024*1024, MapOpts{AccessType: hostarch.Read}, 0x800000)
	if _, _, size, _ := pt.Lookup(base, false); size != 2*1024*1024 {
		t.Fatalf("Lookup(%#x) size = %v, want %v", base, size, 2*1024*1024)
	}

	want := hostarch.AddrRange{Start: base + hostarch.Addr(pteSize), End: base + 3*hostarch.Addr(pteSize)}
	var got hostarch.AddrRange
	calls := 0
	err := parked.VisitForkTranslations(pt, want, func(ar hostarch.AddrRange) error {
		calls++
		got = ar
		return nil
	})
	if err != nil {
		t.Fatalf("VisitForkTranslations returned error %v, want nil", err)
	}
	if calls != 1 {
		t.Fatalf("VisitForkTranslations reported %d ranges, want exactly 1", calls)
	}
	if got != want {
		t.Fatalf("VisitForkTranslations reported range %v, want clipped range %v", got, want)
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
	const start = hostarch.Addr(1 << 30)
	whole := hostarch.AddrRange{Start: start, End: start + hostarch.Addr(leafTableSpan)}
	one := hostarch.AddrRange{Start: start, End: start + hostarch.Addr(pageSize)}

	// Map one readable page. Parking this sole page must not reclaim its
	// leaf table: observation over the wider range must leave the empty
	// table attached for a subsequent mutating cleanup.
	pt.Map(start, pageSize, MapOpts{AccessType: hostarch.Read}, pageSize*42)

	allocated, freed := len(allocator.used), len(allocator.freed)

	if !parked.Protect(pt, one, hostarch.NoAccess, nil) {
		t.Fatalf("Protect(%v, NoAccess) reported no change, want change", one)
	}
	if len(allocator.used) != allocated || len(allocator.freed) != freed {
		t.Fatalf("Protect(%v, NoAccess) changed allocator counts: allocated %d -> %d, freed %d -> %d", one, allocated, len(allocator.used), freed, len(allocator.freed))
	}

	calls := 0
	var got hostarch.AddrRange
	err := parked.VisitForkTranslations(pt, whole, func(ar hostarch.AddrRange) error {
		calls++
		got = ar
		return nil
	})
	if err != nil {
		t.Fatalf("VisitForkTranslations(%v) returned error %v, want nil", whole, err)
	}
	if calls != 1 || got != one {
		t.Fatalf("VisitForkTranslations(%v) reported %d ranges (%v), want exactly 1 range %v", whole, calls, got, one)
	}

	if !pt.IsEmpty(start, leafTableSpan) {
		t.Fatalf("IsEmpty(%v) = false, want true", whole)
	}
	if parked.Protect(pt, whole, hostarch.NoAccess, nil) {
		t.Fatalf("repeating Protect(%v, NoAccess) reported change, want no change", whole)
	}
	if len(allocator.used) != allocated || len(allocator.freed) != freed {
		t.Fatalf("observation of %v changed allocator counts: allocated %d -> %d, freed %d -> %d", whole, allocated, len(allocator.used), freed, len(allocator.freed))
	}

	pt.Unmap(start, leafTableSpan)
	if len(allocator.freed) <= freed {
		t.Fatalf("Unmap(%v) did not free a page table: freed %d -> %d", whole, freed, len(allocator.freed))
	}
}

func TestVisitForkTranslationsClipsUnalignedRanges(t *testing.T) {
	use4KPagesForTest(t)

	pt := New(NewRuntimeAllocator())
	var parked ParkedTranslations
	base := hostarch.Addr(0x400000)
	page := hostarch.Addr(pteSize)

	// Map read-only pages at offsets 0 and 2 pages, leaving the middle
	// page cold, and park only the second mapped page.
	pt.Map(base, pteSize, MapOpts{AccessType: hostarch.Read}, pteSize*42)
	pt.Map(base+2*page, pteSize, MapOpts{AccessType: hostarch.Read}, pteSize*43)
	parked.Protect(pt, hostarch.AddrRange{Start: base + 2*page, End: base + 3*page}, hostarch.NoAccess, nil)

	want := map[hostarch.AddrRange]struct{}{
		{Start: base + 1, End: base + page}:            {},
		{Start: base + 2*page, End: base + 3*page - 1}: {},
	}
	err := parked.VisitForkTranslations(pt, hostarch.AddrRange{Start: base + 1, End: base + 3*page - 1}, func(ar hostarch.AddrRange) error {
		if _, ok := want[ar]; !ok {
			t.Errorf("VisitForkTranslations reported unexpected or duplicate range %v", ar)
			return nil
		}
		delete(want, ar)
		return nil
	})
	if err != nil {
		t.Fatalf("VisitForkTranslations returned error %v, want nil", err)
	}
	if len(want) != 0 {
		t.Fatalf("VisitForkTranslations did not report ranges %v", want)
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

	// Map only the page before the last page. The preceding live entry is
	// deliberate: a wrapped lookup could otherwise iterate the empty leaf
	// table indefinitely.
	pt.Map(previous, pteSize, MapOpts{AccessType: hostarch.Read}, pteSize*42)

	want := hostarch.AddrRange{Start: previous, End: last}
	calls := 0
	err := parked.VisitForkTranslations(pt, hostarch.AddrRange{Start: previous, End: last + page/2}, func(ar hostarch.AddrRange) error {
		calls++
		if calls > 1 {
			t.Fatalf("VisitForkTranslations reported duplicate range %v, want exactly one report of %v", ar, want)
		}
		if ar != want {
			t.Fatalf("VisitForkTranslations reported unexpected range %v, want %v", ar, want)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("VisitForkTranslations returned error %v, want nil", err)
	}
	if calls != 1 {
		t.Fatalf("VisitForkTranslations reported %d ranges, want exactly 1", calls)
	}
}

func TestProtectWriteOnlyKeepsReadOnlyTranslations(t *testing.T) {
	use4KPagesForTest(t)

	pt := New(NewRuntimeAllocator())
	var parked ParkedTranslations
	base := hostarch.Addr(0x400000)
	page := hostarch.Addr(pteSize)
	firstPhysical := uintptr(42 * pteSize)
	secondPhysical := uintptr(81 * pteSize)

	// Map two readable pages separated by a cold middle page, and park
	// only the latter page.
	pt.Map(base, pteSize, MapOpts{AccessType: hostarch.Read}, firstPhysical)
	pt.Map(base+2*page, pteSize, MapOpts{AccessType: hostarch.Read}, secondPhysical)
	parked.Protect(pt, hostarch.AddrRange{Start: base + 2*page, End: base + 3*page}, hostarch.NoAccess, nil)

	// Protecting the full three-page range as write-only must not grant
	// writable backing or extrapolate over the cold page: precisely the
	// original two read-only translations survive.
	parked.Protect(pt, hostarch.AddrRange{Start: base, End: base + 3*page}, hostarch.Write, nil)
	checkMappings(t, pt, []mapping{
		{uintptr(base), pteSize, firstPhysical, MapOpts{AccessType: hostarch.Read}},
		{uintptr(base + 2*page), pteSize, secondPhysical, MapOpts{AccessType: hostarch.Read}},
	})
}
