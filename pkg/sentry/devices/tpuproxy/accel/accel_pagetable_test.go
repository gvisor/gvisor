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

package accel

import (
	"os"
	"testing"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

func TestCrossPageTableIndexMergeIsolation(t *testing.T) {
	memFD, err := memutil.CreateMemFD("accel-pagetable-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(memFD), "accel-pagetable-test"), pgalloc.MemoryFileOpts{})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	defer mf.Destroy()

	pageSize := uint64(hostarch.PageSize)
	srcBase := hostarch.Addr(0x10000)
	srcPage := hostarch.Addr(pageSize)

	fr, err := mf.Allocate(2*pageSize, pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	defer mf.DecRef(fr)
	mf.IncRef(fr, 0)
	defer mf.DecRef(fr)

	var s DevAddrSet
	s.InsertRange(
		DevAddrRange{Start: pageSize, End: 2 * pageSize},
		pinnedAccelMem{
			pageTableIndex: 0,
			pinnedRange: mm.PinnedRange{
				Source: hostarch.AddrRange{Start: srcBase, End: srcBase + srcPage},
				File:   mf,
				Offset: fr.Start,
			},
		},
	)
	s.InsertRange(
		DevAddrRange{Start: 2 * pageSize, End: 3 * pageSize},
		pinnedAccelMem{
			pageTableIndex: 1,
			pinnedRange: mm.PinnedRange{
				Source: hostarch.AddrRange{Start: srcBase + srcPage, End: srcBase + 2*srcPage},
				File:   mf,
				Offset: fr.Start + pageSize,
			},
		},
	)

	seg0 := s.FindSegment(pageSize)
	seg1 := s.FindSegment(2 * pageSize)
	if seg0 == seg1 {
		t.Fatalf("devAddrSetFuncs.Merge merged distinct page tables into %v", seg0.Range())
	}
	if seg0.ValuePtr().pageTableIndex != 0 || seg1.ValuePtr().pageTableIndex != 1 {
		t.Fatalf("unexpected pageTableIndex values: seg0=%d seg1=%d", seg0.ValuePtr().pageTableIndex, seg1.ValuePtr().pageTableIndex)
	}
}
