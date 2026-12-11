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

package mm

import (
	"bytes"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/usermem"
)

func swapTestMapping(t *testing.T, ctx context.Context, pages int) (*MemoryManager, hostarch.Addr, []byte) {
	t.Helper()
	mm := testMemoryManager(ctx, t)
	t.Cleanup(func() { mm.DecUsers(ctx) })
	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:   uint64(pages) * pageSize,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, pages*pageSizeInt)
	for i := range data {
		data[i] = byte(i%127 + i/pageSizeInt + 1)
	}
	if _, err := mm.CopyOut(ctx, addr, data, usermem.IOOpts{}); err != nil {
		t.Fatal(err)
	}
	if _, err := mm.mf.CgroupUsage(map[uint32]pgalloc.CgroupMemoryStats{0: {}}); err != nil {
		t.Fatal(err)
	}
	return mm, addr, data
}

func checkSwapData(t *testing.T, ctx context.Context, mm *MemoryManager, addr hostarch.Addr, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := mm.CopyIn(ctx, addr, got, usermem.IOOpts{}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("wrong page contents at %#x", addr)
	}
}

func TestSwapFaultAndSentryIO(t *testing.T) {
	ctx := contexttest.Context(t)
	mm, addr, data := swapTestMapping(t, ctx, 3)
	if err := mm.HandleUserFault(ctx, addr, hostarch.Read, 0); err != nil {
		t.Fatal(err)
	}
	if n, err := mm.SwapOut(1, pageSize); n != 0 || err != nil {
		t.Fatalf("reclaimed a different cgroup's pages: %d, %v", n, err)
	}
	if n, err := mm.SwapOut(0, 2*pageSize); n != 2*pageSize || err != nil {
		t.Fatalf("SwapOut: got %d, %v", n, err)
	}
	if got := mm.ResidentSetSize(); got != pageSize {
		t.Fatalf("resident after eviction = %d, want %d", got, pageSize)
	}
	if err := mm.HandleUserFault(ctx, addr, hostarch.Read, 0); err != nil {
		t.Fatal(err)
	}
	if got := mm.ResidentSetSize(); got != 2*pageSize {
		t.Fatalf("fault restored more than one page: RSS = %d", got)
	}
	checkSwapData(t, ctx, mm, addr, data)
	if got := mm.ResidentSetSize(); got != 3*pageSize {
		t.Fatalf("sentry read did not restore the remaining page: RSS = %d", got)
	}
}

func TestSwapSkipsPinnedAndSharedPages(t *testing.T) {
	ctx := contexttest.Context(t)
	mm, addr, data := swapTestMapping(t, ctx, 2)
	ar := hostarch.AddrRange{Start: addr, End: addr + pageSizeAddr}
	pins, err := mm.Pin(ctx, ar, hostarch.ReadWrite, false)
	if err != nil {
		t.Fatal(err)
	}
	defer Unpin(pins)
	child, err := mm.Fork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer child.DecUsers(ctx)
	if n, err := mm.SwapOut(0, 2*pageSize); n != 0 || err != nil {
		t.Fatalf("reclaimed pinned or shared memory: %d, %v", n, err)
	}
	checkSwapData(t, ctx, mm, addr, data)
	checkSwapData(t, ctx, child, addr, data)
}
