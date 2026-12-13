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

package fsutil

import (
	"slices"
	"testing"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

// pageSize is hostarch.PageSize, which is not a constant on all architectures.
var pageSize = uint64(hostarch.PageSize)

func TestDirtySet(t *testing.T) {
	var set DirtySet
	set.MarkDirty(memmap.MappableRange{Start: 0, End: 2 * pageSize}, WritebackOwner{})
	set.KeepDirty(memmap.MappableRange{Start: pageSize, End: 2 * pageSize}, WritebackOwner{})
	set.MarkClean(memmap.MappableRange{Start: 0, End: 2 * pageSize})
	want := []DirtyFlatSegment{
		{pageSize, 2 * pageSize, DirtyInfo{Keep: true}},
	}
	if got := set.ExportSlice(); !slices.Equal(got, want) {
		t.Errorf("set:\n\tgot %v,\n\twant %v", got, want)
	}
}

type writebackCounter struct {
	bytes, writes uint64
}

func (c *writebackCounter) AccountWrite(_, _ uint32, n uint64) {
	c.bytes += n
	c.writes++
}

func TestDirtyMappingOwnerHandoff(t *testing.T) {
	var set DirtySet
	defer set.RemoveAllAndAccount()
	both := memmap.MappableRange{End: 2 * pageSize}
	first := memmap.MappableRange{End: pageSize}
	var old, newOwner, group writebackCounter
	set.KeepDirty(both, WritebackOwner{Task: &old, Cgroup: &group})
	set.AllowClean(first)
	set.KeepDirty(both, WritebackOwner{Task: &newOwner, Cgroup: &group})
	set.AccountWriteback(memmap.MappableRange{End: pageSize + 1}, 0, 1)
	if newOwner.bytes != pageSize || old.bytes != 1 {
		t.Errorf("new and original mapping charges = %d, %d bytes; want %d, 1", newOwner.bytes, old.bytes, pageSize)
	}
	if group.writes != 1 || group.bytes != pageSize+1 {
		t.Errorf("shared group charged %d writes, %d bytes; want 1, %d", group.writes, group.bytes, pageSize+1)
	}
}

func TestDirtySetAccounting(t *testing.T) {
	// Reset accounting for this test
	initialDirty, _ := usage.DirtyMemoryAccounting.Copy()

	var set DirtySet

	// Mark 2 pages dirty - should increment dirty counter
	set.MarkDirty(memmap.MappableRange{Start: 0, End: 2 * pageSize}, WritebackOwner{})
	dirty, _ := usage.DirtyMemoryAccounting.Copy()
	expectedDirty := initialDirty + 2*pageSize
	if dirty != expectedDirty {
		t.Errorf("after MarkDirty: dirty = %d, want %d", dirty, expectedDirty)
	}

	// Mark overlapping range dirty - should not double-count
	set.MarkDirty(memmap.MappableRange{Start: 0, End: pageSize}, WritebackOwner{})
	dirty, _ = usage.DirtyMemoryAccounting.Copy()
	if dirty != expectedDirty {
		t.Errorf("after overlapping MarkDirty: dirty = %d, want %d", dirty, expectedDirty)
	}

	// Mark 1 more page dirty
	set.MarkDirty(memmap.MappableRange{Start: 2 * pageSize, End: 3 * pageSize}, WritebackOwner{})
	dirty, _ = usage.DirtyMemoryAccounting.Copy()
	expectedDirty += pageSize
	if dirty != expectedDirty {
		t.Errorf("after extending MarkDirty: dirty = %d, want %d", dirty, expectedDirty)
	}

	// MarkClean should decrement (but not for Keep segments)
	set.KeepDirty(memmap.MappableRange{Start: pageSize, End: 2 * pageSize}, WritebackOwner{})
	set.MarkClean(memmap.MappableRange{Start: 0, End: 3 * pageSize})
	dirty, _ = usage.DirtyMemoryAccounting.Copy()
	// Only the Keep segment remains, so we lost 2 pages (0-1 and 2-3)
	expectedDirty -= 2 * pageSize
	if dirty != expectedDirty {
		t.Errorf("after MarkClean: dirty = %d, want %d", dirty, expectedDirty)
	}

	// RemoveAllAndAccount should remove remaining
	set.RemoveAllAndAccount()
	dirty, _ = usage.DirtyMemoryAccounting.Copy()
	expectedDirty -= pageSize
	if dirty != expectedDirty {
		t.Errorf("after RemoveAllAndAccount: dirty = %d, want %d", dirty, expectedDirty)
	}
}
