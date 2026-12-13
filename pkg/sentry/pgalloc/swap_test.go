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

package pgalloc

import (
	"bytes"
	"context"
	"math/rand/v2"
	"testing"

	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

func TestSwapStoreIsolatesPages(t *testing.T) {
	var store swapStore
	page := bytes.Repeat([]byte{42}, int(hostarch.PageSize))
	first, err := store.put(page)
	if err != nil {
		t.Fatal(err)
	}
	clear(page)
	second, err := store.put(page)
	if err != nil {
		t.Fatal(err)
	}
	if store.bytes >= len(page) {
		t.Fatalf("two constant pages took %d bytes", store.bytes)
	}
	if err := store.read(first, page); err != nil || !bytes.Equal(page, bytes.Repeat([]byte{42}, len(page))) {
		t.Fatalf("first page changed after source and encoder reuse: %v", err)
	}
	store.release(first)
	if err := store.read(second, page); err != nil || !bytes.Equal(page, make([]byte, len(page))) {
		t.Fatalf("second page did not survive release of first: %v", err)
	}
	store.release(second)
	if store.pages != 0 || store.bytes != 0 {
		t.Fatalf("leaked %d slots, %d bytes", store.pages, store.bytes)
	}
}

func TestSwapStoreAdmission(t *testing.T) {
	var store swapStore
	page := make([]byte, hostarch.PageSize)
	rng := rand.NewChaCha8([32]byte{1})
	if _, err := rng.Read(page); err != nil {
		t.Fatal(err)
	}
	if _, err := store.put(page); err != linuxerr.E2BIG {
		t.Fatalf("incompressible page: got %v, want E2BIG", err)
	}
	clear(page)
	slot, err := store.put(page)
	if err != nil {
		t.Fatal(err)
	}
	store.bytes = maxSwapBytes - len(slot.data) + 1
	if _, err := store.put(page); err != linuxerr.ENOSPC {
		t.Fatalf("one byte short: got %v, want ENOSPC", err)
	}
	store.bytes--
	store.pages = maxSwapPages - 1
	last, err := store.put(page)
	if err != nil {
		t.Fatalf("last slot: %v", err)
	}
	store.bytes = 0
	if _, err := store.put(page); err != linuxerr.ENOSPC {
		t.Fatalf("slot limit: got %v, want ENOSPC", err)
	}
	if err := store.read(last, page); err != nil {
		t.Fatalf("admission failure damaged existing slot: %v", err)
	}
}

func TestSwapStoreRejectsCorruption(t *testing.T) {
	var store swapStore
	page := make([]byte, hostarch.PageSize)
	slot, err := store.put(page)
	if err != nil {
		t.Fatal(err)
	}
	slot.data[len(slot.data)-1] ^= 1
	if err := store.read(slot, page); err == nil {
		t.Fatal("accepted a page with a bad checksum")
	}
	slot.data[len(slot.data)-1] ^= 1
	if err := store.read(slot, page); err != nil {
		t.Fatalf("decoding a valid page after a bad checksum: %v", err)
	}
}

func TestSwapCandidateStopsAtAccountingBoundaries(t *testing.T) {
	f := newSaveTestMemoryFile(t, "", false)
	page := uint64(hostarch.PageSize)
	fr, err := f.Allocate(3*page, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatal(err)
	}
	defer f.DecRef(fr)
	for i := range 3 {
		writeMappedPage(f, fr, i, 1)
	}
	if _, err := f.CgroupUsage(nil); err != nil {
		t.Fatal(err)
	}
	middle := memmap.FileRange{Start: fr.Start + page, End: fr.Start + 2*page}
	f.Decommit(middle)
	shared := memmap.FileRange{Start: fr.Start, End: middle.End}
	f.IncRef(shared, 0)
	defer f.DecRef(shared)

	// The shared reference spans two accounting segments.
	if off, ok := f.NextSwapCandidate(fr, 0, SwapAny); ok || off != middle.Start {
		t.Fatalf("shared page: got (%d, %t), want (%d, false)", off, ok, middle.Start)
	}
	fr.Start = middle.Start
	if off, ok := f.NextSwapCandidate(fr, 0, SwapAny); ok || off != middle.End {
		t.Fatalf("uncommitted page: got (%d, %t), want (%d, false)", off, ok, middle.End)
	}
	fr.Start = middle.End
	if off, ok := f.NextSwapCandidate(fr, 0, SwapAny); !ok || off != fr.Start {
		t.Fatalf("private page: got (%d, %t), want (%d, true)", off, ok, fr.Start)
	}
}

func TestSwapCheckpointMixedPages(t *testing.T) {
	f := newSaveTestMemoryFile(t, "", false)
	page := uint64(hostarch.PageSize)
	fr, err := f.Allocate(3*page, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.DecRef(fr) })
	for i := range 3 {
		writeMappedPage(f, fr, i, byte(41+i))
	}
	if _, err := f.CgroupUsage(nil); err != nil {
		t.Fatal(err)
	}
	for _, off := range []uint64{fr.Start, fr.Start + page} {
		if err := f.SwapOut(off, 0); err != nil {
			t.Fatal(err)
		}
	}
	var checkpoint bytes.Buffer
	if err := f.SaveTo(context.Background(), &checkpoint, &SaveOpts{ExcludeCommittedZeroPages: true}); err != nil {
		t.Fatal(err)
	}
	restored := newSaveTestMemoryFile(t, "", false)
	if err := restored.LoadFrom(context.Background(), &checkpoint, &LoadOpts{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { restored.DecRef(fr) })
	if restored.swap.pages != 2 || restored.knownCommittedBytes != page {
		t.Fatalf("loaded %d swap slots and %d resident bytes, want 2 and %d", restored.swap.pages, restored.knownCommittedBytes, page)
	}
	for _, off := range []uint64{fr.Start + page, fr.Start} {
		if err := restored.SwapIn(off); err != nil {
			t.Fatal(err)
		}
	}
	restored.forEachMappingSlice(fr, func(bs []byte) {
		for i := range 3 {
			if got := bs[uint64(i)*page+17]; got != byte(41+i) {
				t.Errorf("page %d after restore: got %d, want %d", i, got, 41+i)
			}
		}
	})
	if restored.swap.pages != 0 || restored.swap.bytes != 0 || restored.knownCommittedBytes != 3*page {
		t.Fatal("page-in failed to transfer the restored swap budget back to resident memory")
	}
}

func TestSwapCheckpointSharedSlot(t *testing.T) {
	f := newSaveTestMemoryFile(t, "", false)
	page := uint64(hostarch.PageSize)
	fr, err := f.Allocate(page, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatal(err)
	}
	defer f.DecRef(fr)
	writeMappedPage(f, fr, 0, 73)
	if _, err := f.CgroupUsage(nil); err != nil {
		t.Fatal(err)
	}
	if err := f.SwapOut(fr.Start, 0); err != nil {
		t.Fatal(err)
	}
	f.IncSwapRef(fr)
	f.IncSwapRef(fr)
	defer f.DecSwapRef(fr)
	defer f.DecSwapRef(fr)
	if err := f.SwapIn(fr.Start); err != nil {
		t.Fatal(err)
	}
	var checkpoint bytes.Buffer
	if err := f.SaveTo(context.Background(), &checkpoint, &SaveOpts{ExcludeCommittedZeroPages: true}); err != nil {
		t.Fatal(err)
	}
	restored := newSaveTestMemoryFile(t, "", false)
	if err := restored.LoadFrom(context.Background(), &checkpoint, &LoadOpts{}); err != nil {
		t.Fatal(err)
	}
	restored.DecRef(fr)
	if restored.swap.pages != 1 || restored.knownCommittedBytes != 0 {
		t.Fatalf("last resident released: %d slots, %d resident bytes", restored.swap.pages, restored.knownCommittedBytes)
	}
	restored.DecSwapRef(fr)
	if restored.swap.pages != 1 {
		t.Fatal("lost charge while one swapped mapping remained")
	}
	defer restored.DecRef(fr)
	if err := restored.SwapIn(fr.Start); err != nil {
		t.Fatal(err)
	}
	if restored.swap.pages != 0 || restored.knownCommittedBytes != page {
		t.Fatal("last fault failed to transfer the charge")
	}
	restored.forEachMappingSlice(fr, func(bs []byte) {
		if bs[17] != 73 {
			t.Fatalf("restored byte = %d, want 73", bs[17])
		}
	})
}

func TestSwapCacheReleaseDuringAsyncRestore(t *testing.T) {
	page := uint64(hostarch.PageSize)
	src := newSaveTestMemoryFile(t, "", false)
	fr, err := src.Allocate(5*page, AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatal(err)
	}
	defer src.DecRef(fr)
	for i := range 5 {
		writeMappedPage(src, fr, i, byte(73+i))
	}
	if _, err := src.CgroupUsage(nil); err != nil {
		t.Fatal(err)
	}
	ordinary := memmap.FileRange{Start: fr.End - 2*page, End: fr.End - page}
	last := memmap.FileRange{Start: ordinary.End, End: fr.End}
	cachedOffsets := []uint64{fr.Start, fr.Start + page, fr.Start + 2*page, last.Start}
	for _, off := range cachedOffsets {
		if err := src.SwapOut(off, 0); err != nil {
			t.Fatal(err)
		}
		r := memmap.FileRange{Start: off, End: off + page}
		src.IncSwapRef(r)
		defer src.DecSwapRef(r)
		if err := src.SwapIn(off); err != nil {
			t.Fatal(err)
		}
	}
	meta, pages := saveTestPageFiles(t, src, false)
	dst := newSaveTestMemoryFile(t, "", false)
	reader := &blockingPageReader{
		AsyncReader: stateio.NewIOReader(bytes.NewReader(pages), page, 1, 1),
		started:     make(chan struct{}, 1),
		release:     make(chan struct{}),
	}
	done := make(chan error, 1)
	loader, err := StartAsyncPagesFileLoad(reader, func(err error) { done <- err }, nil, AsyncPagesFileLoadOpts{})
	if err != nil {
		t.Fatal(err)
	}
	err = dst.LoadFrom(t.Context(), bytes.NewReader(meta), &LoadOpts{PagesFile: loader})
	loader.MemoryFilesDone()
	if err == nil {
		<-reader.started
		reader.release <- struct{}{}
		<-reader.started
		dst.DecRef(memmap.FileRange{Start: fr.Start, End: ordinary.Start})
		reader.release <- struct{}{}
		<-reader.started
		dst.mu.Lock()
		if resident, slots := dst.knownCommittedBytes, dst.swap.pages; resident != 2*page || slots != 4 {
			t.Errorf("while unrelated load pending: %d resident bytes, %d slots, want %d and 4", resident, slots, 2*page)
		}
		// Hold mu across completion so the loader cannot start the last read
		// before we drop its sole resident reference.
		reader.release <- struct{}{}
		if err := dst.asyncPageLoad.Load().awaitLoad(ordinary); err != nil {
			t.Error(err)
		}
		dst.decRefLocked(last)
		dst.mu.Unlock()
	}
	close(reader.release)
	if loadErr := <-done; loadErr != nil {
		t.Fatal(loadErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer dst.DecRef(fr)
	if dst.IsAsyncLoading() {
		t.Error("last cancelled read left the memory file loading")
	}
	if off, ok := dst.NextSwapCandidate(ordinary, 0, SwapAny); !ok || off != ordinary.Start {
		t.Errorf("resident page ineligible after cancellation: got (%d, %t), want (%d, true)", off, ok, ordinary.Start)
	}
	for _, off := range cachedOffsets {
		if err := dst.SwapIn(off); err != nil {
			t.Fatal(err)
		}
	}
	dst.forEachMappingSlice(fr, func(bs []byte) {
		for i := range 5 {
			if got := bs[uint64(i)*page+17]; got != byte(73+i) {
				t.Errorf("page %d: got %d, want %d", i, got, 73+i)
			}
		}
	})
}

func TestSwapCheckpointRejectsBadSlot(t *testing.T) {
	f := newSaveTestMemoryFile(t, "", false)
	fr, err := f.Allocate(uint64(hostarch.PageSize), AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.DecRef(fr) })
	writeMappedPage(f, fr, 0, 99)
	if _, err := f.CgroupUsage(nil); err != nil {
		t.Fatal(err)
	}
	if err := f.SwapOut(fr.Start, 0); err != nil {
		t.Fatal(err)
	}
	pb := f.exportMetadataProto()
	data := pb.MemAcct[0].SwapData
	pb.MemAcct[0].SwapData = data[:len(data)-1]
	restored := newSaveTestMemoryFile(t, "", false)
	if err := restored.importMetadataProto(pb); err == nil {
		t.Fatal("accepted a truncated compressed page")
	}
}
