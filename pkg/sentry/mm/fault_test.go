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
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/usermem"
)

type noopPlatform struct {
	platform.Platform
}

func (*noopPlatform) MinUserAddress() hostarch.Addr { return 0x10000 }
func (*noopPlatform) MaxUserAddress() hostarch.Addr { return 0x00007fffffffe000 }
func (*noopPlatform) MapUnit() uint64               { return 0 }
func (*noopPlatform) SupportsAddressSpaceIO() bool  { return false }
func (*noopPlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return &noopAddressSpace{}, nil
}

type noopAddressSpace struct {
	platform.AddressSpace
	mapCalls   atomic.Uint64
	unmapCalls atomic.Uint64
	lastPerms  atomic.Uint32
}

func (a *noopAddressSpace) MapFile(addr hostarch.Addr, f memmap.File, fr memmap.FileRange, at hostarch.AccessType, precommit bool) error {
	a.mapCalls.Add(1)
	var bits uint32
	if at.Read {
		bits |= 1
	}
	if at.Write {
		bits |= 2
	}
	if at.Execute {
		bits |= 4
	}
	a.lastPerms.Store(bits)
	return nil
}

func (a *noopAddressSpace) Unmap(addr hostarch.Addr, length uint64) {
	a.unmapCalls.Add(1)
}

func (*noopAddressSpace) Release()                                                       {}
func (*noopAddressSpace) PreFork()                                                       {}
func (*noopAddressSpace) PostFork()                                                      {}
func (*noopAddressSpace) PrepareForPtrace(context.Context, platform.MemoryManager) error { return nil }

func newDedicatedMemoryFile(t *testing.T, opts pgalloc.MemoryFileOpts) *pgalloc.MemoryFile {
	t.Helper()
	memfd, err := memutil.CreateMemFD("mm-fault-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	memfile := os.NewFile(uintptr(memfd), "mm-fault-test")
	opts.DisableMemoryAccounting = true
	mf, err := pgalloc.NewMemoryFile(memfile, opts)
	if err != nil {
		memfile.Close()
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(func() {
		mf.Destroy()
	})
	return mf
}

func testMemoryManagerWithAS(ctx context.Context, t *testing.T, mf *pgalloc.MemoryFile) (*MemoryManager, *noopAddressSpace) {
	t.Helper()
	p := &noopPlatform{}
	mm, err := NewMemoryManager(p, mf)
	if err != nil {
		t.Fatalf("NewMemoryManager: %v", err)
	}
	minAddr := p.MinUserAddress()
	maxAddr := p.MaxUserAddress()
	mm.layout = arch.MmapLayout{
		MinAddr:          minAddr,
		MaxAddr:          maxAddr,
		BottomUpBase:     minAddr,
		TopDownBase:      maxAddr,
		DefaultDirection: arch.MmapBottomUp,
	}
	as := mm.as.(*noopAddressSpace)
	return mm, as
}

func assertRSSInvariant(t *testing.T, mm *MemoryManager) {
	t.Helper()
	mm.activeMu.RLock()
	defer mm.activeMu.RUnlock()
	if want := uint64(mm.pmas.Span()); mm.curRSS != want {
		t.Fatalf("mm.curRSS = %d, want pmas.Span() = %d", mm.curRSS, want)
	}
}

func TestHandleUserFaultExistingPMAAndMProtect(t *testing.T) {
	ctx := contexttest.Context(t)
	mf := newDedicatedMemoryFile(t, pgalloc.MemoryFileOpts{})
	mm, as := testMemoryManagerWithAS(ctx, t, mf)
	defer mm.DecUsers(ctx)

	mappingLen := 4 * uint64(hostarch.HugePageSize)
	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:   mappingLen,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap: %v", err)
	}

	// First fault allocates anon PMA and maps RW.
	if err := mm.HandleUserFault(ctx, addr, hostarch.Write, 0); err != nil {
		t.Fatalf("HandleUserFault(write): %v", err)
	}
	if got := as.mapCalls.Load(); got != 1 {
		t.Fatalf("mapCalls = %d, want 1", got)
	}

	// MProtect RW -> RX unmaps AddressSpace while keeping the PMA.
	if err := mm.MProtect(addr, pageSize, hostarch.ReadExecute, false); err != nil {
		t.Fatalf("MProtect(RX): %v", err)
	}
	if err := mm.HandleUserFault(ctx, addr, hostarch.Write, 0); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Fatalf("HandleUserFault(write on RX) = %v, want EPERM", err)
	}
	if err := mm.HandleUserFault(ctx, addr, hostarch.Execute, 0); err != nil {
		t.Fatalf("HandleUserFault(exec on RX): %v", err)
	}
	if got := as.mapCalls.Load(); got != 2 || as.lastPerms.Load() != (1|4) {
		t.Fatalf("after RX fault: mapCalls=%d perms=%d, want 2 and 5", got, as.lastPerms.Load())
	}

	// MProtect RX -> PROT_NONE must reject all faults with EPERM.
	if err := mm.MProtect(addr, pageSize, hostarch.NoAccess, false); err != nil {
		t.Fatalf("MProtect(NONE): %v", err)
	}
	if err := mm.HandleUserFault(ctx, addr, hostarch.Read, 0); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Fatalf("HandleUserFault(read on NONE) = %v, want EPERM", err)
	}

	// Pure permission upgrade PROT_NONE -> PROT_READ -> PROT_READ|PROT_WRITE.
	if err := mm.MProtect(addr, pageSize, hostarch.Read, false); err != nil {
		t.Fatalf("MProtect(R): %v", err)
	}
	if err := mm.HandleUserFault(ctx, addr, hostarch.Read, 0); err != nil {
		t.Fatalf("HandleUserFault(read after R): %v", err)
	}
	if err := mm.MProtect(addr, pageSize, hostarch.ReadWrite, false); err != nil {
		t.Fatalf("MProtect(RW): %v", err)
	}
	if err := mm.HandleUserFault(ctx, addr, hostarch.Write, 0); err != nil {
		t.Fatalf("HandleUserFault(write after RW): %v", err)
	}
	if got := as.mapCalls.Load(); got != 4 || as.lastPerms.Load() != (1|2) {
		t.Fatalf("after RW fault: mapCalls=%d perms=%d, want 4 and 3", got, as.lastPerms.Load())
	}

	// Fork marks PMA needCOW: read fault must hit fast path without breaking COW;
	// write fault must break COW and isolate data from child.
	if _, err := mm.CopyOut(ctx, addr, []byte{0x42}, usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyOut: %v", err)
	}
	mm2, err := mm.Fork(ctx)
	if err != nil {
		t.Fatalf("Fork: %v", err)
	}
	defer mm2.DecUsers(ctx)
	if err := mm.HandleUserFault(ctx, addr, hostarch.Read, 0); err != nil {
		t.Fatalf("HandleUserFault(COW read): %v", err)
	}
	mm.activeMu.RLock()
	pseg := mm.pmas.FindSegment(addr)
	if !pseg.Ok() || !pseg.ValuePtr().needCOW {
		mm.activeMu.RUnlock()
		t.Fatalf("COW read unexpectedly broke COW")
	}
	mm.activeMu.RUnlock()

	if err := mm.HandleUserFault(ctx, addr, hostarch.Write, 0); err != nil {
		t.Fatalf("HandleUserFault(COW write): %v", err)
	}
	if _, err := mm.CopyOut(ctx, addr, []byte{0x99}, usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyOut(after COW): %v", err)
	}
	var childByte [1]byte
	if _, err := mm2.CopyIn(ctx, addr, childByte[:], usermem.IOOpts{}); err != nil {
		t.Fatalf("mm2.CopyIn: %v", err)
	}
	if childByte[0] != 0x42 {
		t.Fatalf("child observed parent write: got %#x, want 0x42", childByte[0])
	}
	mm.activeMu.RLock()
	pseg = mm.pmas.FindSegment(addr)
	if !pseg.Ok() || pseg.ValuePtr().needCOW {
		mm.activeMu.RUnlock()
		t.Fatalf("expected COW to be broken after HandleUserFault(write)")
	}
	mm.activeMu.RUnlock()

	// Unmapped address must return EFAULT.
	if err := mm.HandleUserFault(ctx, addr+hostarch.Addr(mappingLen)+pageSizeAddr, hostarch.Read, 0); !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Fatalf("HandleUserFault(unmapped) = %v, want EFAULT", err)
	}
	assertRSSInvariant(t, mm)
}

func TestHandleUserFaultSinglePageAndGrowsDown(t *testing.T) {
	ctx := contexttest.Context(t)
	mf := newDedicatedMemoryFile(t, pgalloc.MemoryFileOpts{ExpectHugepages: true})
	mm, _ := testMemoryManagerWithAS(ctx, t, mf)
	defer mm.DecUsers(ctx)

	// GrowsDown / stack mapping should not allocate hugepages.
	stackLen := 2 * uint64(hostarch.HugePageSize)
	stackAddr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:    stackLen,
		Private:   true,
		GrowsDown: true,
		Perms:     hostarch.ReadWrite,
		MaxPerms:  hostarch.ReadWrite,
	})
	if err != nil {
		t.Fatalf("MMap(growsDown): %v", err)
	}
	if err := mm.HandleUserFault(ctx, stackAddr, hostarch.Write, 0); err != nil {
		t.Fatalf("HandleUserFault(growsDown): %v", err)
	}
	mm.activeMu.RLock()
	pseg := mm.pmas.FindSegment(stackAddr)
	if !pseg.Ok() || pseg.ValuePtr().huge {
		mm.activeMu.RUnlock()
		t.Fatalf("growsDown mapping should have non-huge pma")
	}
	mm.activeMu.RUnlock()

	// Single-page mapping exercises allocAR.Length() == PageSize.
	singleAddr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:   pageSize,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	})
	if err != nil {
		t.Fatalf("MMap(single): %v", err)
	}
	if err := mm.Decommit(singleAddr, pageSize); err != nil {
		t.Fatalf("Decommit(single): %v", err)
	}
	if err := mm.HandleUserFault(ctx, singleAddr, hostarch.Write, 0); err != nil {
		t.Fatalf("HandleUserFault(single): %v", err)
	}
	assertRSSInvariant(t, mm)
}

func TestHandleUserFaultConcurrentAnonAndMProtect(t *testing.T) {
	ctx := contexttest.Context(t)
	mf := newDedicatedMemoryFile(t, pgalloc.MemoryFileOpts{})
	mm, _ := testMemoryManagerWithAS(ctx, t, mf)
	defer mm.DecUsers(ctx)

	const numRegions = 32
	regionSize := uint64(hostarch.HugePageSize)
	addr, err := mm.MMap(ctx, memmap.MMapOpts{
		Length:   numRegions * regionSize,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap: %v", err)
	}

	// Race fault workers (hitting both shared and distinct 2MB regions) against
	// concurrent MProtect toggling region 0 and Decommit on region 1.
	var stop atomic.Bool
	var auxWG sync.WaitGroup
	auxWG.Add(1)
	go func() {
		defer auxWG.Done()
		for i := 0; !stop.Load(); i++ {
			perms := hostarch.ReadWrite
			if i%2 == 1 {
				perms = hostarch.AnyAccess
			}
			_ = mm.MProtect(addr, pageSize, perms, false)
			_ = mm.Decommit(addr+hostarch.Addr(regionSize), pageSize)
		}
	}()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < numRegions; i++ {
				target := addr + hostarch.Addr(uint64((id+i)%numRegions)*regionSize) + hostarch.Addr(uint64(id%4)*pageSize)
				if err := mm.HandleUserFault(ctx, target, hostarch.Write, 0); err != nil {
					t.Errorf("HandleUserFault(%#x): %v", target, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	stop.Store(true)
	auxWG.Wait()

	assertRSSInvariant(t, mm)
	for i := range mm.inflightPrealloc {
		if got := mm.inflightPrealloc[i].Load(); got != 0 {
			t.Fatalf("inflightPrealloc[%d] = %#x after workers finished, want 0", i, got)
		}
	}
}
