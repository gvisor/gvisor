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

package nvproxy

import (
	"os"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

func TestOsDescMemDupKeepsPagePinned(t *testing.T) {
	ctx := context.Background()
	memFD, err := memutil.CreateMemFD("nvproxy-osdesc-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(memFD), "nvproxy-osdesc-test"), pgalloc.MemoryFileOpts{})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	defer mf.Destroy()

	pageSize := uint64(hostarch.PageSize)
	fr, err := mf.Allocate(pageSize, pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	defer mf.DecRef(fr)
	mf.IncRef(fr, 0) // Simulate mm.Pin().

	nvp := &nvproxy{clients: make(map[nvgpu.Handle]*rootClient)}
	c := &rootClient{handle: nvgpu.Handle{Val: 0x1001}, resources: make(map[nvgpu.Handle]*object)}
	nvp.clients[c.handle] = c

	srcH := nvgpu.Handle{Val: 0x2001}
	dstH := nvgpu.Handle{Val: 0x2002}

	am := appMirror{
		pinnedRanges: []mm.PinnedRange{{
			Source: hostarch.AddrRange{Start: 0x10000, End: 0x10000 + hostarch.Addr(hostarch.PageSize)},
			File:   mf,
			Offset: fr.Start,
		}},
	}
	obj := newOsDescMem(am, true)

	// Exercise the shared allocator rollback helper: registering deferred
	// rollback must not consume the initial pin ref.
	releaseObj := obj.makeReleaseCleanup(ctx)
	defer releaseObj.Clean()

	c.objsMu.Lock()
	nvp.objAdd(ctx, c, c.handle, nvgpu.NV01_ROOT_CLIENT, &miscObject{}, nvgpu.Handle{})
	nvp.objAdd(ctx, c, srcH, nvgpu.NV01_MEMORY_SYSTEM_OS_DESCRIPTOR, obj, c.handle)
	releaseObj.Release()

	// Duplicate osDescMem handle within the same client (avoids nested objsMu lock under lockdep).
	nvp.objDup(ctx, c, c, dstH, c.handle, srcH)

	// Freeing srcH must keep pages pinned while dstH is still alive.
	srcReleases := nvp.objFree(ctx, c, srcH)
	c.objsMu.Unlock()
	for _, fn := range srcReleases {
		fn()
	}
	if _, stillPinned := mf.FirstSharedRange(fr); !stillPinned {
		t.Fatalf("expected page to remain pinned while duplicated handle dstH is alive")
	}

	// Freeing dstH drops the last pin reference and unpins the pages.
	c.objsMu.Lock()
	dstReleases := nvp.objFree(ctx, c, dstH)
	c.objsMu.Unlock()
	for _, fn := range dstReleases {
		fn()
	}
	if _, stillPinned := mf.FirstSharedRange(fr); stillPinned {
		t.Fatalf("expected page to be unpinned after all handles are freed")
	}
}
