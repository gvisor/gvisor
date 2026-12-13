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
	"encoding/binary"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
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

type testSwapAccount struct {
	pages    int
	limit    int
	attempts int
}

func (a *testSwapAccount) SwapFull() bool {
	a.attempts++
	return a.pages >= a.limit
}

func (a *testSwapAccount) ChargeSwap() {
	a.pages++
}

func (a *testSwapAccount) UnchargeSwap() {
	a.pages--
}

func (a *testSwapAccount) SwapDelay(context.Context) time.Duration {
	if a.pages == 0 {
		return 0
	}
	return time.Second
}

type reclaimingFaultContext struct {
	context.Context
	mm     *MemoryManager
	blocks int
}

func (ctx *reclaimingFaultContext) BlockWithTimeout(chan struct{}, bool, time.Duration) (time.Duration, error) {
	ctx.blocks++
	_, err := ctx.mm.SwapOut(0, pageSize)
	return 0, err
}

func TestSwapThrottlePrecedesPageIn(t *testing.T) {
	ctx := contexttest.Context(t)
	mm, addr, data := swapTestMapping(t, ctx, 2)
	mm.mf.SetSwapAccount(0, &testSwapAccount{limit: 2})
	if n, err := mm.SwapOut(0, 2*pageSize); n != 2*pageSize || err != nil {
		t.Fatalf("evicted %d bytes: %v", n, err)
	}
	fault := &reclaimingFaultContext{Context: ctx, mm: mm}
	if err := mm.HandleUserFault(fault, addr, hostarch.Read, 0); err != nil {
		t.Fatal(err)
	}
	if fault.blocks != 1 || mm.ResidentSetSize() != pageSize {
		t.Fatalf("after %d delays, RSS = %d, want one delay and one resident page", fault.blocks, mm.ResidentSetSize())
	}
	checkSwapData(t, ctx, mm, addr, data[:pageSizeInt])
}

func TestSwapThrottleAcrossSplitLoad(t *testing.T) {
	cpuid.Initialize()
	ctx := context.WithValue(contexttest.Context(t), cpuid.CtxFeatureSet, cpuid.HostFeatureSet())
	t.Cleanup(pgalloc.MemoryFileFromContext(ctx).Destroy)
	mm, addr, data := swapTestMapping(t, ctx, 2)
	mm.mf.SetSwapAccount(0, &testSwapAccount{limit: 2})
	if n, err := mm.SwapOut(0, 2*pageSize); n != 2*pageSize || err != nil {
		t.Fatalf("evicted %d bytes: %v", n, err)
	}
	code := []byte{0x48, 0x8b, 0x30, 0x0f, 0x05}
	if arch.Host == arch.ARM64 {
		code = []byte{0x01, 0x00, 0x40, 0xf9, 0x01, 0x00, 0x00, 0xd4}
	}
	codeCtx := context.WithValue(ctx, pgalloc.CtxMemoryCgroupID, uint32(1))
	ip, err := mm.MMap(codeCtx, memmap.MMapOpts{
		Length:   pageSize,
		Private:  true,
		Perms:    hostarch.AnyAccess,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mm.CopyOut(codeCtx, ip, code, usermem.IOOpts{}); err != nil {
		t.Fatal(err)
	}
	if err := mm.HandleUserFault(codeCtx, ip, hostarch.Execute, ip); err != nil {
		t.Fatal(err)
	}
	fault := &reclaimingFaultContext{Context: ctx, mm: mm}
	pctx := platform.FromContext(ctx).NewContext(ctx)
	defer pctx.Release()
	ac := arch.New(arch.Host)
	ac.SetIP(uintptr(ip))
	ac.SetReturn(uintptr(addr + pageSizeAddr - 4))
	for _, page := range []hostarch.Addr{addr, addr + pageSizeAddr} {
		si, at, err := pctx.Switch(ctx, mm, ac, -1)
		if err != platform.ErrContextSignal || !at.Read || ac.IP() != uintptr(ip) || hostarch.Addr(si.Addr()).RoundDown() != page {
			t.Fatalf("expected read fault on %#x at %#x, got %+v, %v, %v at %#x", page, ip, si, at, err, ac.IP())
		}
		if err := mm.HandleUserFault(fault, hostarch.Addr(si.Addr()), at, hostarch.Addr(ac.IP())); err != nil {
			t.Fatal(err)
		}
	}
	if si, _, err := pctx.Switch(ctx, mm, ac, -1); err != nil {
		t.Fatalf("split load faulted again after %d delays: %+v, %v", fault.blocks, si, err)
	}
	if got, want := uint64(ac.SyscallArgs()[1].Value), binary.LittleEndian.Uint64(data[pageSizeInt-4:]); got != want || fault.blocks != 2 {
		t.Fatalf("load = %#x after %d delays, want %#x after two delays", got, fault.blocks, want)
	}
	if n, err := mm.SwapOut(0, 2*pageSize); n != 0 || err != linuxerr.EBUSY {
		t.Fatalf("first scan reclaimed %d bytes: %v", n, err)
	}
	if n, err := mm.SwapOut(0, 2*pageSize); n != 2*pageSize || err != nil {
		t.Fatalf("retry window did not expire: reclaimed %d bytes: %v", n, err)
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

func TestSwapContinuesPastIncompressibleBatch(t *testing.T) {
	ctx := contexttest.Context(t)
	mm, addr, data := swapTestMapping(t, ctx, 257)
	random := rand.NewChaCha8([32]byte{})
	prefix := data[:256*pageSizeInt]
	if _, err := random.Read(prefix); err != nil {
		t.Fatal(err)
	}
	if _, err := mm.CopyOut(ctx, addr, prefix, usermem.IOOpts{}); err != nil {
		t.Fatal(err)
	}
	if n, err := mm.SwapOut(0, pageSize); n != pageSize || err != nil {
		t.Fatalf("eviction past 256 incompressible pages = %d, %v, want one page", n, err)
	}
	checkSwapData(t, ctx, mm, addr, data)
}

func TestSwapSkipsRefusedPagesUntilAccessed(t *testing.T) {
	ctx := contexttest.Context(t)
	mm, addr, data := swapTestMapping(t, ctx, 3)
	random := rand.NewChaCha8([32]byte{})
	for _, page := range []int{0, 2} {
		chunk := data[page*pageSizeInt : (page+1)*pageSizeInt]
		if _, err := random.Read(chunk); err != nil {
			t.Fatal(err)
		}
		if _, err := mm.CopyOut(ctx, addr+hostarch.Addr(page)*pageSizeAddr, chunk, usermem.IOOpts{}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := mm.SwapOut(0, 3*pageSize); n != pageSize || err != linuxerr.E2BIG {
		t.Fatalf("first pass = %d, %v, want one compressible page and two refusals", n, err)
	}
	if n, err := mm.SwapOut(0, 3*pageSize); n != 0 || err != nil {
		t.Fatalf("unchanged refused pages were compressed again: %d, %v", n, err)
	}
	clear(data[:pageSizeInt])
	if _, err := mm.CopyOut(ctx, addr, data[:pageSizeInt], usermem.IOOpts{}); err != nil {
		t.Fatal(err)
	}
	if n, err := mm.SwapOut(0, 3*pageSize); n != pageSize || err != nil {
		t.Fatalf("after a sentry write = %d, %v, want the rewritten page", n, err)
	}
	if err := mm.HandleUserFault(ctx, addr+2*pageSizeAddr, hostarch.Read, 0); err != nil {
		t.Fatal(err)
	}
	if n, err := mm.SwapOut(0, 3*pageSize); n != 0 || err != linuxerr.E2BIG {
		t.Fatalf("after a fault = %d, %v, want the page compressed again", n, err)
	}
	checkSwapData(t, ctx, mm, addr, data)
}

func TestSwapRetriesOnlyAccessedRefusedPages(t *testing.T) {
	const pages = 512
	ctx := contexttest.Context(t)
	mm, addr, data := swapTestMapping(t, ctx, pages)
	if _, err := rand.NewChaCha8([32]byte{}).Read(data); err != nil {
		t.Fatal(err)
	}
	if _, err := mm.CopyOut(ctx, addr, data, usermem.IOOpts{}); err != nil {
		t.Fatal(err)
	}

	// Each uncached page passes the quota check just before compression.
	account := &testSwapAccount{limit: pages}
	mm.mf.SetSwapAccount(0, account)
	checkPass := func(wantAttempts int, wantErr error) {
		t.Helper()
		account.attempts = 0
		n, err := mm.SwapOut(0, pageSize)
		if n != 0 || err != wantErr || account.attempts != wantAttempts {
			t.Fatalf("SwapOut = %d, %v after %d attempts, want 0, %v after %d attempts", n, err, account.attempts, wantErr, wantAttempts)
		}
	}
	checkPass(pages, linuxerr.E2BIG)
	checkPass(0, nil)
	mid := pages / 2 * pageSizeInt
	checkSwapData(t, ctx, mm, addr+hostarch.Addr(mid+1), data[mid+1:mid+2])
	checkPass(1, linuxerr.E2BIG)

	// Leave the parent with a copy-on-write PMA and read across a boundary.
	child, err := mm.Fork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	child.DecUsers(ctx)
	checkSwapData(t, ctx, mm, addr+hostarch.Addr(mid-1), data[mid-1:mid+1])
	checkPass(2, linuxerr.E2BIG)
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

func TestSwapContinuesThroughFragmentedReferences(t *testing.T) {
	const pages = 257
	ctx := contexttest.Context(t)
	mm, addr, data := swapTestMapping(t, ctx, pages)
	first, err := mm.Fork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer first.DecUsers(ctx)
	second, err := mm.Fork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer second.DecUsers(ctx)
	for i := 0; i < pages; i += 2 {
		if err := first.MUnmap(ctx, addr+hostarch.Addr(i)*pageSizeAddr, pageSize); err != nil {
			t.Fatal(err)
		}
	}

	// The parent's PMA spans pages with alternating reference counts of 2
	// and 3. One lookup must stop at the first reference-count boundary.
	mm.activeMu.RLock()
	fr := mm.pmas.FindSegment(addr).fileRange()
	off, ok := mm.mf.NextSwapCandidate(fr, 0, pgalloc.SwapAny)
	mm.activeMu.RUnlock()
	if ok || off != fr.Start+pageSize {
		t.Fatalf("shared pages: got (%d, %t), want (%d, false)", off, ok, fr.Start+pageSize)
	}
	if n, err := mm.SwapOut(0, pageSize); n != 0 || err != nil {
		t.Fatalf("reclaimed shared pages: %d, %v", n, err)
	}

	last := addr + (pages-1)*pageSizeAddr
	if err := second.MUnmap(ctx, last, pageSize); err != nil {
		t.Fatal(err)
	}
	if n, err := mm.SwapOut(0, pageSize); n != pageSize || err != nil {
		t.Fatalf("reclaim past shared pages = %d, %v, want the last page", n, err)
	}
	checkSwapData(t, ctx, mm, last, data[(pages-1)*pageSizeInt:])
	if n := mm.SwappedBytes(); n != 0 {
		t.Fatalf("%d bytes still swapped after reading the last page", n)
	}
}

func TestSmapsSeparatesSwapAndResidentSharers(t *testing.T) {
	ctx := contexttest.Context(t)
	parent, addr, data := swapTestMapping(t, ctx, 1)
	if n, err := parent.SwapOut(0, pageSize); n != pageSize || err != nil {
		t.Fatalf("evicted %d bytes: %v", n, err)
	}
	child, err := parent.Fork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer child.DecUsers(ctx)
	check := func(mgr *MemoryManager, field string, want uint64) {
		t.Helper()
		var buf bytes.Buffer
		mgr.ReadSmapsDataInto(ctx, &buf)
		for line := range strings.SplitSeq(buf.String(), "\n") {
			if value, ok := strings.CutPrefix(line, field+":"); ok {
				got, err := strconv.ParseUint(strings.Fields(value)[0], 10, 64)
				if err != nil || got != want/1024 {
					t.Errorf("%s, want %d kB", line, want/1024)
				}
				return
			}
		}
		t.Fatalf("missing %s in smaps", field)
	}
	check(parent, "SwapPss", pageSize/2)
	checkSwapData(t, ctx, child, addr, data)
	check(parent, "SwapPss", pageSize)
	check(child, "Pss", pageSize)
	check(child, "Shared_Dirty", 0)
	checkSwapData(t, ctx, parent, addr, data)
	check(child, "Pss", pageSize/2)
}

func TestForkSharedSwapQuota(t *testing.T) {
	ctx := contexttest.Context(t)
	parent, addr, data := swapTestMapping(t, ctx, 2)
	account := &testSwapAccount{limit: 1}
	parent.mf.SetSwapAccount(0, account)
	if n, err := parent.SwapOut(0, pageSize); n != pageSize || err != nil {
		t.Fatalf("evicted %d bytes: %v", n, err)
	}
	child, err := parent.Fork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer child.DecUsers(ctx)
	if err := child.MUnmap(ctx, addr+pageSizeAddr, pageSize); err != nil {
		t.Fatal(err)
	}
	checkSwapData(t, ctx, child, addr, data[:pageSizeInt])
	if n, err := parent.SwapOut(0, pageSize); n != 0 || err != linuxerr.EDQUOT {
		t.Fatalf("swap while parent still holds the first slot = %d, %v, want quota refusal", n, err)
	}
	if err := parent.MUnmap(ctx, addr, pageSize); err != nil {
		t.Fatal(err)
	}
	if n, err := parent.SwapOut(0, pageSize); n != pageSize || err != nil {
		t.Fatalf("reuse after last swapped mapping disappeared = %d, %v", n, err)
	}
	checkSwapData(t, ctx, child, addr, data[:pageSizeInt])
}

func TestReclaimSoleResidentSwapSharer(t *testing.T) {
	ctx := contexttest.Context(t)
	parent, addr, data := swapTestMapping(t, ctx, 2)
	account := &testSwapAccount{limit: 1}
	parent.mf.SetSwapAccount(0, account)
	pins, err := parent.Pin(ctx, hostarch.AddrRange{Start: addr, End: addr + pageSizeAddr}, hostarch.ReadWrite, false)
	if err != nil {
		t.Fatal(err)
	}
	n, err := parent.SwapOut(0, pageSize)
	Unpin(pins)
	if n != pageSize || err != nil {
		t.Fatalf("initial eviction = %d, %v", n, err)
	}
	child, err := parent.Fork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer child.DecUsers(ctx)
	if err := parent.MUnmap(ctx, addr, pageSize); err != nil {
		t.Fatal(err)
	}
	checkSwapData(t, ctx, child, addr, data)
	sibling, err := child.Fork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n, err = child.SwapOut(0, pageSize)
	sibling.DecUsers(ctx)
	if n != 0 || err != nil {
		t.Fatalf("reclaimed with two resident sharers: %d, %v", n, err)
	}
	if n, err := child.SwapOut(0, pageSize); n != pageSize || err != nil {
		t.Fatalf("reclaim past full quota into existing slot = %d, %v", n, err)
	}
	if account.pages != 1 || parent.SwappedBytes() != pageSize || child.SwappedBytes() != pageSize || child.ResidentSetSize() != pageSize {
		t.Fatalf("slots = %d, parent swap = %d, child swap = %d, child RSS = %d", account.pages, parent.SwappedBytes(), child.SwappedBytes(), child.ResidentSetSize())
	}
	checkSwapData(t, ctx, parent, addr+pageSizeAddr, data[pageSizeInt:])
	if account.pages != 1 {
		t.Fatalf("first refault left %d slots, want 1", account.pages)
	}
	checkSwapData(t, ctx, child, addr, data)
	if account.pages != 0 {
		t.Fatalf("last refault left %d slots, want 0", account.pages)
	}
}

func TestSwappedForkCopyOnWrite(t *testing.T) {
	ctx := contexttest.Context(t)
	parent, addr, want := swapTestMapping(t, ctx, 2)
	if n, err := parent.SwapOut(0, 2*pageSize); n != 2*pageSize || err != nil {
		t.Fatalf("SwapOut: got %d, %v", n, err)
	}
	child, err := parent.Fork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer child.DecUsers(ctx)
	if parent.ResidentSetSize() != 0 || child.ResidentSetSize() != 0 || child.SwappedBytes() != 2*pageSize {
		t.Fatal("fork faulted in swapped backing or charged it as resident")
	}
	if _, err := child.CopyOut(ctx, addr, []byte{0xfe}, usermem.IOOpts{}); err != nil {
		t.Fatal(err)
	}
	if err := child.MUnmap(ctx, addr+pageSizeAddr, pageSize); err != nil {
		t.Fatal(err)
	}
	checkSwapData(t, ctx, parent, addr, want)
	want[0] = 0xfe
	checkSwapData(t, ctx, child, addr, want[:pageSizeInt])
	if child.SwappedBytes() != 0 || parent.SwappedBytes() != 0 {
		t.Fatal("stale swap accounting after COW, unmap and page-in")
	}
}

func TestSwappedRemapDiscardUnmap(t *testing.T) {
	ctx := contexttest.Context(t)
	mm, addr, want := swapTestMapping(t, ctx, 3)
	if n, err := mm.SwapOut(0, 3*pageSize); n != 3*pageSize || err != nil {
		t.Fatalf("SwapOut: got %d, %v", n, err)
	}
	dst, err := mm.MRemap(ctx, addr, 3*pageSize, 3*pageSize, MRemapOpts{
		Move:    MRemapMustMove,
		NewAddr: addr + 8*pageSizeAddr,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := mm.SwappedBytes(); got != 3*pageSize {
		t.Fatalf("remap left %d bytes swapped, want %d", got, 3*pageSize)
	}
	if err := mm.Decommit(dst+pageSizeAddr, pageSize); err != nil {
		t.Fatal(err)
	}
	if err := mm.MUnmap(ctx, dst+2*pageSizeAddr, pageSize); err != nil {
		t.Fatal(err)
	}
	if mm.ResidentSetSize() != 0 || mm.SwappedBytes() != pageSize {
		t.Fatal("discard or unmap faulted in the page or dropped its neighbor")
	}
	clear(want[pageSizeInt : 2*pageSizeInt])
	checkSwapData(t, ctx, mm, dst, want[:2*pageSizeInt])
	if err := mm.HandleUserFault(ctx, dst+2*pageSizeAddr, hostarch.Read, 0); err == nil {
		t.Fatal("fault resurrected an unmapped slot")
	}
}
