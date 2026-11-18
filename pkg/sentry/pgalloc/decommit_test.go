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
	"errors"
	"fmt"
	"math/rand"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
	"gvisor.dev/gvisor/pkg/sync"
)

const decommitTestTimeout = 10 * time.Second

// decommitTestReader is an io.ReaderAt that records the offset of each read.
// If gated, it reports the start of each read on started, then waits for a
// value from release or for release to close. Otherwise, it delays each read
// by a random duration of up to maxDelay. Reads at failOff fail.
type decommitTestReader struct {
	r        *bytes.Reader
	failOff  int64
	gated    bool
	maxDelay time.Duration
	started  chan int64
	release  chan struct{}

	closeStarted chan struct{}
	closeRelease chan struct{}

	mu sync.Mutex
	// +checklocks:mu
	rng *rand.Rand
	// +checklocks:mu
	offs []int64
}

func (d *decommitTestReader) ReadAt(b []byte, off int64) (int, error) {
	d.mu.Lock()
	d.offs = append(d.offs, off)
	var delay time.Duration
	if !d.gated && d.maxDelay > 0 {
		delay = time.Duration(d.rng.Int63n(int64(d.maxDelay)))
	}
	d.mu.Unlock()
	if d.gated {
		d.started <- off
		<-d.release
	} else {
		time.Sleep(delay)
	}
	if off == d.failOff {
		return 0, errors.New("injected read failure")
	}
	return d.r.ReadAt(b, off)
}

// Close blocks until closeRelease is closed when close gating is enabled.
func (d *decommitTestReader) Close() error {
	if d.closeStarted != nil {
		close(d.closeStarted)
		<-d.closeRelease
	}
	return nil
}

func (d *decommitTestReader) readOffsets() []int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]int64(nil), d.offs...)
}

// checkSkipped verifies that no single-page read started in [start, end).
func (d *decommitTestReader) checkSkipped(t *testing.T, start, end int64) {
	t.Helper()
	for _, off := range d.readOffsets() {
		if page := off / int64(hostarch.PageSize); start <= page && page < end {
			t.Errorf("discarded page %d was read", page)
		}
	}
}

// decommitTestOpts configures startDecommitTestLoadOpts.
type decommitTestOpts struct {
	numFiles     int
	pages        int
	failOff      int64
	gated        bool
	maxDelay     time.Duration
	throttled    bool
	withholdDone bool
	seed         int64
	maxReadPages int
	maxParallel  int
}

// decommitTestLoad is an async load of one or more MemoryFiles, each
// containing the same number of pages, from a single pages file. Every byte of
// page i of each MemoryFile is initially i+1, and page i of MemoryFile j is at
// offset (pages*j+i)*PageSize in the pages file.
type decommitTestLoad struct {
	r        *decommitTestReader
	fs       []*MemoryFile
	frs      []memmap.FileRange
	released [][]bool
	apfl     *AsyncPagesFileLoad
	fileDone []chan error
	done     chan error
}

// startDecommitTestLoad starts an async load of numFiles MemoryFiles of 16
// pages each, read one page at a time with one read in flight, by a gated
// reader.
func startDecommitTestLoad(t *testing.T, numFiles int, failOff int64) *decommitTestLoad {
	return startDecommitTestLoadOpts(t, decommitTestOpts{
		numFiles:     numFiles,
		pages:        16,
		failOff:      failOff,
		gated:        true,
		maxReadPages: 1,
		maxParallel:  1,
	})
}

func startDecommitTestLoadOpts(t *testing.T, opts decommitTestOpts) *decommitTestLoad {
	t.Helper()
	var pagesBuf bytes.Buffer
	saveDone := make(chan error, 1)
	apfs, err := StartAsyncPagesFileSave(stateio.NewIOWriter(&pagesBuf, 1<<20, 1, 1), func(err error) { saveDone <- err })
	if err != nil {
		t.Fatalf("StartAsyncPagesFileSave: %v", err)
	}
	var metas [][]byte
	var frs []memmap.FileRange
	for range opts.numFiles {
		src := newSaveTestMemoryFile(t, "", false)
		fr, err := src.Allocate(uint64(opts.pages)*uint64(hostarch.PageSize), AllocOpts{Mode: AllocateUncommitted})
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		t.Cleanup(func() { src.DecRef(fr) })
		for i := range opts.pages {
			writeMemoryFilePage(t, src, fr, i, byte(i+1))
		}
		var metaBuf bytes.Buffer
		if err := src.SaveTo(context.Background(), &metaBuf, &SaveOpts{PagesFile: apfs}); err != nil {
			t.Fatalf("SaveTo: %v", err)
		}
		metas = append(metas, metaBuf.Bytes())
		frs = append(frs, fr)
	}
	apfs.MemoryFilesDone()
	awaitSuccess(t, saveDone, "async pages file save")

	l := &decommitTestLoad{
		r: &decommitTestReader{
			r:        bytes.NewReader(pagesBuf.Bytes()),
			failOff:  opts.failOff,
			gated:    opts.gated,
			maxDelay: opts.maxDelay,
			started:  make(chan int64, opts.numFiles*opts.pages),
			release:  make(chan struct{}),
			rng:      rand.New(rand.NewSource(opts.seed)),
		},
		frs:      frs,
		released: make([][]bool, opts.numFiles),
		done:     make(chan error, 1),
	}
	ar := stateio.NewIOReader(l.r, uint64(opts.maxReadPages)*uint64(hostarch.PageSize), opts.maxReadPages, opts.maxParallel)
	apfl, err := StartAsyncPagesFileLoad(ar, func(err error) { l.done <- err }, nil, AsyncPagesFileLoadOpts{Throttled: opts.throttled})
	if err != nil {
		t.Fatalf("StartAsyncPagesFileLoad: %v", err)
	}
	l.apfl = apfl
	lopts := LoadOpts{PagesFile: apfl}
	for i, meta := range metas {
		f := newSaveTestMemoryFile(t, "", false)
		l.released[i] = make([]bool, opts.pages)
		done := make(chan error, 1)
		l.fileDone = append(l.fileDone, done)
		lopts.DoneCallback = func(err error) { done <- err }
		if err := f.LoadFrom(context.Background(), bytes.NewReader(meta), &lopts); err != nil {
			t.Fatalf("LoadFrom: %v", err)
		}
		fr := frs[i]
		// Registered after newSaveTestMemoryFile's cleanup, so this runs
		// first. Unblock reads and let async page loading finish before
		// releasing pages.
		t.Cleanup(func() {
			l.releaseReads()
			l.releaseClose()
			l.apfl.MemoryFilesDone()
			l.wait(t)
			for page, released := range l.released[i] {
				if !released {
					f.DecRef(decommitTestPage(fr, page))
				}
			}
		})
		l.fs = append(l.fs, f)
	}
	if !opts.withholdDone {
		apfl.MemoryFilesDone()
	}
	return l
}

func decommitTestPage(fr memmap.FileRange, i int) memmap.FileRange {
	pageSize := uint64(hostarch.PageSize)
	start := fr.Start + uint64(i)*pageSize
	return memmap.FileRange{start, start + pageSize}
}

func decommitTestPages(fr memmap.FileRange, i, j int) memmap.FileRange {
	return memmap.FileRange{decommitTestPage(fr, i).Start, decommitTestPage(fr, j).Start}
}

func closeDecommitTestGate(gate chan struct{}) {
	if gate == nil {
		return
	}
	select {
	case <-gate:
	default:
		close(gate)
	}
}

func (l *decommitTestLoad) releaseReads() {
	closeDecommitTestGate(l.r.release)
}

func (l *decommitTestLoad) releaseClose() {
	closeDecommitTestGate(l.r.closeRelease)
}

// dropRef drops the fixture's references to fr, as PMA invalidation does.
func (l *decommitTestLoad) dropRef(t *testing.T, file int, fr memmap.FileRange) {
	t.Helper()
	pageSize := uint64(hostarch.PageSize)
	start := int((fr.Start - l.frs[file].Start) / pageSize)
	end := int((fr.End - l.frs[file].Start) / pageSize)
	for i := start; i < end; i++ {
		if l.released[file][i] {
			t.Fatalf("page %d of file %d was already released", i, file)
		}
		l.released[file][i] = true
	}
	l.fs[file].DecRef(fr)
}

// awaitReadStart waits for a read at the given page index in the pages file
// to start.
func (l *decommitTestLoad) awaitReadStart(t *testing.T, page int) {
	t.Helper()
	select {
	case off := <-l.r.started:
		if want := int64(page) * int64(hostarch.PageSize); off != want {
			t.Fatalf("read started at offset %#x, want %#x", off, want)
		}
	case <-time.After(decommitTestTimeout):
		t.Fatalf("read of page %d did not start", page)
	}
}

// wait waits for async page loading to finish, and returns its error.
func (l *decommitTestLoad) wait(t *testing.T) error {
	t.Helper()
	select {
	case err := <-l.done:
		// Allow later calls to wait() to observe the same result.
		l.done <- err
		return err
	case <-time.After(decommitTestTimeout):
		t.Fatalf("async page loading did not finish")
		return nil
	}
}

func (l *decommitTestLoad) waitForSuccess(t *testing.T) {
	t.Helper()
	if err := l.wait(t); err != nil {
		t.Fatalf("async page loading failed: %v", err)
	}
}

// checkPages checks that page i of l.fs[file] contains either i+1 or 0
// (if its index is in [zeroStart, zeroEnd)).
func (l *decommitTestLoad) checkPages(t *testing.T, file, zeroStart, zeroEnd int) {
	t.Helper()
	want := make([]byte, l.frs[file].Length()/uint64(hostarch.PageSize))
	for i := range want {
		if i < zeroStart || i >= zeroEnd {
			want[i] = byte(i + 1)
		}
	}
	checkMemoryFilePages(t, l.fs[file], l.frs[file], want)
}

// checkMemoryFilePages checks that every byte of page i of fr in f is want[i].
func checkMemoryFilePages(t *testing.T, f *MemoryFile, fr memmap.FileRange, want []byte) {
	t.Helper()
	for i, w := range want {
		page := decommitTestPage(fr, i)
		if _, err := f.MapInternal(page, hostarch.Read); err != nil {
			t.Fatalf("MapInternal(page %d): %v", i, err)
		}
		f.forEachMappingSlice(page, func(bs []byte) {
			if !bytes.Equal(bs, bytes.Repeat([]byte{w}, len(bs))) {
				t.Errorf("page %d: got bytes %#x..., want %#x", i, bs[:4], w)
			}
		})
	}
}

// writeMemoryFilePage fills page i of fr in f with b, waiting for it to be
// loaded first.
func writeMemoryFilePage(t *testing.T, f *MemoryFile, fr memmap.FileRange, i int, b byte) {
	t.Helper()
	page := decommitTestPage(fr, i)
	if _, err := f.MapInternal(page, hostarch.Write); err != nil {
		t.Fatalf("MapInternal(page %d): %v", i, err)
	}
	f.forEachMappingSlice(page, func(bs []byte) {
		for j := range bs {
			bs[j] = b
		}
	})
}

// checkCommitted checks the number of allocated base pages when the host's
// shmem policy allows per-page accounting for a memfd without MADV_HUGEPAGE.
func checkCommitted(t *testing.T, f *MemoryFile, minPages, maxPages int) {
	t.Helper()
	policy, err := os.ReadFile("/sys/kernel/mm/transparent_hugepage/shmem_enabled")
	switch {
	case os.IsNotExist(err):
		// The host does not support shmem THP.
	case err != nil:
		// An unreadable or masked policy does not prove that shmem THP is
		// unsupported.
		t.Logf("Skipping TotalUsage check: %v", err)
		return
	default:
		mode := string(policy)
		if !strings.Contains(mode, "[never]") && !strings.Contains(mode, "[deny]") && !strings.Contains(mode, "[advise]") {
			t.Logf("Skipping TotalUsage check with shmem_enabled=%s", strings.TrimSpace(mode))
			return
		}
	}
	usage, err := f.TotalUsage()
	if err != nil {
		t.Fatalf("TotalUsage: %v", err)
	}
	pageSize := uint64(hostarch.PageSize)
	if usage < uint64(minPages)*pageSize || usage > uint64(maxPages)*pageSize {
		t.Errorf("TotalUsage: got %d bytes, want %d-%d pages", usage, minPages, maxPages)
	}
}

// saveAndRestore saves f synchronously and restores it to a new MemoryFile.
func saveAndRestore(t *testing.T, f *MemoryFile, fr memmap.FileRange) *MemoryFile {
	t.Helper()
	var buf bytes.Buffer
	if err := f.SaveTo(context.Background(), &buf, &SaveOpts{}); err != nil {
		t.Fatalf("SaveTo: %v", err)
	}
	return restoreTestMemory(t, &buf, fr)
}

func restoreTestMemory(t *testing.T, buf *bytes.Buffer, fr memmap.FileRange) *MemoryFile {
	t.Helper()
	restored := newSaveTestMemoryFile(t, "", false)
	if err := restored.LoadFrom(context.Background(), buf, &LoadOpts{}); err != nil {
		t.Fatalf("LoadFrom: %v", err)
	}
	t.Cleanup(func() { restored.DecRef(fr) })
	return restored
}

// checkDecommit requires Decommit to return without waiting for a gated read.
func checkDecommit(t *testing.T, f *MemoryFile, fr memmap.FileRange, wantInPlace bool) {
	t.Helper()
	done := make(chan bool, 1)
	go func() { done <- f.Decommit(fr) }()
	select {
	case got := <-done:
		if got != wantInPlace {
			t.Fatalf("Decommit(%v) = %t, want %t", fr, got, wantInPlace)
		}
	case <-time.After(decommitTestTimeout):
		t.Fatalf("Decommit(%v) waited for a checkpoint read", fr)
	}
}

// startMapInternal calls f.MapInternal(fr, hostarch.Read) in a new goroutine
// and returns a channel that receives its error.
func startMapInternal(f *MemoryFile, fr memmap.FileRange) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := f.MapInternal(fr, hostarch.Read)
		done <- err
	}()
	return done
}

func expectBlocked[T any](t *testing.T, done <-chan T, what string) {
	t.Helper()
	select {
	case <-done:
		t.Fatalf("%s returned while reads were still blocked", what)
	case <-time.After(100 * time.Millisecond):
	}
}

// awaitLoadWaiter waits for a goroutine to wait for async page loading of f.
func awaitLoadWaiter(t *testing.T, f *MemoryFile) {
	t.Helper()
	apfl := f.asyncPageLoad.Load().pf
	for deadline := time.Now().Add(decommitTestTimeout); ; {
		apfl.mu.Lock()
		n := apfl.numWaiters
		apfl.mu.Unlock()
		if n != 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no goroutine waited for async page loading")
		}
		time.Sleep(time.Millisecond)
	}
}

func awaitSuccess(t *testing.T, done <-chan error, op string) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s: %v", op, err)
		}
	case <-time.After(decommitTestTimeout):
		t.Fatalf("%s did not return", op)
	}
}

// TestDecommitCancelsUnstartedLoads checks that Decommit doesn't wait for or
// load unloaded pages whose read hasn't started, and that those pages are
// zero afterwards.
func TestDecommitCancelsUnstartedLoads(t *testing.T) {
	l := startDecommitTestLoad(t, 1, -1)
	f, fr := l.fs[0], l.frs[0]
	l.awaitReadStart(t, 0)

	// Page 0 is being read; pages 4-7 are unstarted.
	checkDecommit(t, f, decommitTestPages(fr, 4, 8), true)
	l.releaseReads()
	l.waitForSuccess(t)
	l.r.checkSkipped(t, 4, 8)
	checkCommitted(t, f, 12, 12)
	f.mu.Lock()
	known := f.knownCommittedBytes
	f.mu.Unlock()
	if want := 12 * uint64(hostarch.PageSize); known != want {
		t.Errorf("knownCommittedBytes: got %d, want %d", known, want)
	}
	l.checkPages(t, 0, 4, 8)
}

// TestDecommitDuringInflightLoad checks that Decommit returns without
// cancelling unstarted reads on either side of an in-flight read.
func TestDecommitDuringInflightLoad(t *testing.T) {
	l := startDecommitTestLoad(t, 2, -1)
	f, fr := l.fs[1], l.frs[1]
	l.awaitReadStart(t, 0)

	// Prioritize page 1 of the second file while the reader is gated on
	// the first file. Pages 0 and 2 of the second file remain unstarted.
	mapped := startMapInternal(f, decommitTestPage(fr, 1))
	awaitLoadWaiter(t, f)
	l.r.release <- struct{}{}
	l.awaitReadStart(t, 17)
	checkDecommit(t, f, decommitTestPages(fr, 0, 3), false)
	l.releaseReads()
	awaitSuccess(t, mapped, "MapInternal")
	l.waitForSuccess(t)
	l.checkPages(t, 1, 0, 0)
}

// TestDecommitFallbackMultiPageRead checks that dropping references after
// fallback does not let a multi-page read overwrite replacement allocations.
func TestDecommitFallbackMultiPageRead(t *testing.T) {
	l := startDecommitTestLoadOpts(t, decommitTestOpts{
		numFiles:     1,
		pages:        16,
		failOff:      -1,
		gated:        true,
		maxReadPages: 4,
		maxParallel:  1,
	})
	f, fr := l.fs[0], l.frs[0]
	l.awaitReadStart(t, 0)

	// The same in-flight operation reads pages 0-3. Discard the middle pages
	// and allocate replacements while the old backing is still being read.
	discard := decommitTestPages(fr, 1, 3)
	checkDecommit(t, f, discard, false)
	l.dropRef(t, 0, discard)
	replacement, err := f.Allocate(discard.Length(), AllocOpts{Mode: AllocateUncommitted})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	t.Cleanup(func() { f.DecRef(replacement) })
	checkMemoryFilePages(t, f, replacement, []byte{0, 0})
	l.releaseReads()
	l.waitForSuccess(t)
	checkMemoryFilePages(t, f, replacement, []byte{0, 0})
}

// TestDecommitFallbackFinishesAsyncLoad checks that waste cancellation after
// the last read completion finishes the MemoryFile even while an unrelated
// MemoryFile still has an in-flight read.
func TestDecommitFallbackFinishesAsyncLoad(t *testing.T) {
	l := startDecommitTestLoadOpts(t, decommitTestOpts{
		numFiles:     2,
		pages:        16,
		failOff:      -1,
		gated:        true,
		throttled:    true,
		withholdDone: true,
		maxReadPages: 1,
		maxParallel:  2,
	})
	f, fr := l.fs[0], l.frs[0]
	l.awaitReadStart(t, 0)

	// Leave only page 0 being read and page 1 unstarted in the first file.
	checkDecommit(t, f, decommitTestPages(fr, 2, 16), true)
	otherMapped := startMapInternal(l.fs[1], decommitTestPage(l.frs[1], 0))
	awaitLoadWaiter(t, l.fs[1])
	checkDecommit(t, f, decommitTestPages(fr, 0, 2), false)

	// Complete page 0 of the first file. The prioritized read of the second
	// file then blocks, preventing further background reads. Later reads remain
	// gated.
	l.r.release <- struct{}{}
	l.awaitReadStart(t, 16)
	l.dropRef(t, 0, decommitTestPages(fr, 0, 2))
	if f.IsAsyncLoading() {
		t.Fatalf("MemoryFile remained in async loading after its last unloaded page was cancelled")
	}
	awaitSuccess(t, l.fileDone[0], "first MemoryFile completion")
	if !l.fs[1].IsAsyncLoading() {
		t.Fatalf("unrelated MemoryFile finished while its read was blocked")
	}

	l.releaseReads()
	awaitSuccess(t, otherMapped, "MapInternal")
	l.apfl.MemoryFilesDone()
	l.waitForSuccess(t)
}

// TestDecommitDuringAwaitedLoad checks that Decommit cancels awaited loads of
// decommitted pages whose read hasn't started, and wakes their waiters, which
// observe zeroed pages.
func TestDecommitDuringAwaitedLoad(t *testing.T) {
	l := startDecommitTestLoad(t, 1, -1)
	f, fr := l.fs[0], l.frs[0]
	l.awaitReadStart(t, 0)

	// Page 0 is being read. Wait for page 5 in another goroutine.
	page5 := decommitTestPage(fr, 5)
	mapped := startMapInternal(f, page5)
	awaitLoadWaiter(t, f)

	checkDecommit(t, f, page5, true)
	// Page 0 is still being read, so only Decommit can wake the waiter.
	awaitSuccess(t, mapped, "MapInternal")
	checkMemoryFilePages(t, f, page5, []byte{0})
	l.releaseReads()
	l.waitForSuccess(t)
	l.r.checkSkipped(t, 5, 6)
	l.checkPages(t, 0, 5, 6)
}

// TestDecommitDuringPartlyInflightAwaitedLoad checks that completing a read
// cannot wake a waiter that is also waiting for a page to be decommitted.
func TestDecommitDuringPartlyInflightAwaitedLoad(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := startDecommitTestLoadOpts(t, decommitTestOpts{
			numFiles:     1,
			pages:        2,
			failOff:      -1,
			gated:        true,
			maxReadPages: 1,
			maxParallel:  1,
		})
		f, fr := l.fs[0], l.frs[0]
		amfl := f.asyncPageLoad.Load()
		l.awaitReadStart(t, 0)

		page1 := decommitTestPage(fr, 1)
		writeMappedPage(f, fr, 1, 2)
		mapped := make(chan error, 1)
		go func() {
			bs, err := f.MapInternal(fr, hostarch.Read)
			if err == nil {
				page := bs.DropFirst64(page1.Start - fr.Start).Head().ToSlice()
				if !bytes.Equal(page, make([]byte, len(page))) {
					err = fmt.Errorf("page 1 is nonzero after MapInternal returned")
				}
			}
			mapped <- err
		}()
		synctest.Wait() // MapInternal has registered for both pages.

		zeroStarted, releaseZero := make(chan struct{}), make(chan struct{})
		defer closeDecommitTestGate(releaseZero)
		decommitted := make(chan bool, 1)
		go func() {
			decommitted <- f.decommit(page1, func(fr memmap.FileRange) {
				close(zeroStarted)
				<-releaseZero
				f.decommitOrManuallyZero(fr)
			})
		}()
		select {
		case <-zeroStarted:
		case <-time.After(decommitTestTimeout):
			t.Fatal("Decommit did not reach zeroing")
		}
		l.r.release <- struct{}{} // Release only the in-flight read of page 0.
		synctest.Wait()
		l.apfl.mu.Lock()
		readComplete := amfl.unloaded.IsEmptyRange(decommitTestPage(fr, 0))
		var decommitting bool
		var pending uint64
		if seg := amfl.unloaded.FindSegment(page1.Start); seg.Ok() {
			ul := seg.ValuePtr()
			decommitting = ul.state == aplDecommitting
			if len(ul.waiters) == 1 {
				pending = ul.waiters[0].pending
			}
		}
		l.apfl.mu.Unlock()
		if !readComplete || !decommitting || pending != page1.Length() {
			t.Fatalf("before zeroing: page 0 read complete = %t, page 1 decommitting = %t, waiter pending = %d, want true, true, %d", readComplete, decommitting, pending, page1.Length())
		}
		checkDecommit(t, f, page1, false)

		dataFD := make(chan error, 1)
		go func() {
			_, err := f.DataFD(page1)
			dataFD <- err
		}()
		synctest.Wait()
		select {
		case err := <-dataFD:
			t.Fatalf("DataFD returned before zeroing: %v", err)
		case err := <-l.fileDone[0]:
			t.Fatalf("MemoryFile completed before zeroing: %v", err)
		case err := <-l.done:
			l.done <- err // Preserve the result for cleanup.
			t.Fatalf("async loader exited before zeroing: %v", err)
		default:
		}

		closeDecommitTestGate(releaseZero)
		l.releaseReads()
		awaitSuccess(t, mapped, "MapInternal")
		awaitSuccess(t, dataFD, "DataFD")
		if !<-decommitted {
			t.Fatal("Decommit declined an in-place decommit")
		}
		l.waitForSuccess(t)
		l.r.checkSkipped(t, 1, 2)
		l.checkPages(t, 0, 1, 2)
	})
}

// TestDecommitFinishesAsyncLoad checks that async page loading of a
// MemoryFile completes when Decommit cancels loading of its remaining
// unloaded pages, even if no read for that MemoryFile is in flight.
func TestDecommitFinishesAsyncLoad(t *testing.T) {
	l := startDecommitTestLoad(t, 2, -1)
	l.awaitReadStart(t, 0)

	// Page 0 of the first MemoryFile is being read; no page of the second
	// MemoryFile can be read before all pages of the first are.
	f, fr := l.fs[1], l.frs[1]
	amfl := f.asyncPageLoad.Load()
	if amfl == nil {
		t.Fatalf("second MemoryFile is not async loading")
	}
	checkMinUnloaded := func(page int) {
		t.Helper()
		if got, want := amfl.minUnloaded.Load(), decommitTestPage(fr, page).Start; got != want {
			t.Errorf("minUnloaded = %#x, want %#x", got, want)
		}
	}
	checkDecommit(t, f, decommitTestPage(fr, 0), true)
	checkMinUnloaded(1)
	l.dropRef(t, 1, decommitTestPage(fr, 1))
	checkMinUnloaded(2)
	checkDecommit(t, f, decommitTestPages(fr, 2, 16), true)
	if f.IsAsyncLoading() {
		t.Errorf("second MemoryFile is still async loading after all of its unloaded pages were decommitted")
	}
	awaitSuccess(t, l.fileDone[1], "second MemoryFile completion")
	l.releaseReads()
	l.waitForSuccess(t)
	l.r.checkSkipped(t, 16, 32)
	l.checkPages(t, 0, 0, 0)
	checkMemoryFilePages(t, f, decommitTestPage(fr, 0), []byte{0})
	checkMemoryFilePages(t, f, decommitTestPages(fr, 2, 16), make([]byte, 14))
}

// TestDecommitFallbackDuringAsyncLoadFailure checks that cancellation after
// another MemoryFile has failed doesn't report successful completion before the
// loader's error cleanup runs.
func TestDecommitFallbackDuringAsyncLoadFailure(t *testing.T) {
	l := startDecommitTestLoadOpts(t, decommitTestOpts{
		numFiles:     2,
		pages:        16,
		failOff:      0,
		gated:        true,
		throttled:    true,
		maxReadPages: 1,
		maxParallel:  1,
	})
	l.awaitReadStart(t, 0)
	l.r.closeStarted = make(chan struct{})
	l.r.closeRelease = make(chan struct{})
	l.releaseReads()
	select {
	case <-l.r.closeStarted:
	case <-time.After(decommitTestTimeout):
		t.Fatalf("reader Close did not start after the read failure")
	}

	// The first file's failure is already published, and reader Close is
	// blocked. Cancel all unstarted loads in the second file.
	l.dropRef(t, 1, l.frs[1])
	select {
	case err := <-l.fileDone[1]:
		t.Fatalf("second MemoryFile completed during reader Close with err %v", err)
	default:
	}
	l.releaseClose()
	if err := l.wait(t); err == nil {
		t.Fatalf("async page loading succeeded, want failure")
	}
	for i := range l.fs {
		select {
		case err := <-l.fileDone[i]:
			if err == nil {
				t.Errorf("MemoryFile %d reported success after a loader failure", i)
			}
		case <-time.After(decommitTestTimeout):
			t.Fatalf("MemoryFile %d completion callback did not run", i)
		}
	}
}

// TestDecommitAfterAsyncLoadFailure checks that, after async page loading
// fails, Decommit zeroes pages that were loaded, and pages that were never
// loaded stay inaccessible.
func TestDecommitAfterAsyncLoadFailure(t *testing.T) {
	l := startDecommitTestLoad(t, 1, 2*int64(hostarch.PageSize))
	f, fr := l.fs[0], l.frs[0]
	l.releaseReads()
	if err := l.wait(t); err == nil {
		t.Fatalf("async page loading succeeded, want failure")
	}
	// Pages 0-1 were loaded before the read of page 2 failed.
	if !f.Decommit(decommitTestPages(fr, 0, 4)) {
		t.Fatalf("Decommit declined an in-place decommit after async loading failed")
	}
	checkMemoryFilePages(t, f, decommitTestPages(fr, 0, 2), []byte{0, 0})
	for _, i := range []int{2, 3} {
		if _, err := f.MapInternal(decommitTestPage(fr, i), hostarch.Read); err == nil {
			t.Errorf("MapInternal(page %d) succeeded after async page loading failed", i)
		}
	}
}

// TestDecommitDuringFailingInflightLoad checks that Decommit declines in-place
// decommit while a read is in flight, even if that read later fails. Pages
// whose reads failed remain inaccessible.
func TestDecommitDuringFailingInflightLoad(t *testing.T) {
	l := startDecommitTestLoad(t, 1, 0)
	f, fr := l.fs[0], l.frs[0]
	l.awaitReadStart(t, 0)

	// Page 0 is being read, and the read will fail.
	checkDecommit(t, f, decommitTestPage(fr, 0), false)
	l.releaseReads()
	if err := l.wait(t); err == nil {
		t.Fatalf("async page loading succeeded, want failure")
	}
	if _, err := f.MapInternal(decommitTestPage(fr, 0), hostarch.Read); err == nil {
		t.Errorf("MapInternal(page 0) succeeded after async page loading failed")
	}
}

// TestDecommitAfterAsyncLoad checks that Decommit behaves normally after async
// page loading completes.
func TestDecommitAfterAsyncLoad(t *testing.T) {
	l := startDecommitTestLoad(t, 1, -1)
	f, fr := l.fs[0], l.frs[0]
	l.releaseReads()
	l.waitForSuccess(t)
	if f.IsAsyncLoading() {
		t.Fatalf("MemoryFile is still async loading")
	}
	if !f.Decommit(decommitTestPage(fr, 5)) {
		t.Fatalf("Decommit declined an in-place decommit after async loading completed")
	}
	l.checkPages(t, 0, 5, 6)
}

// TestDecommitThenSaveDuringLoad checks that saving a MemoryFile during async
// page loading saves cancelled pages as zeroed.
func TestDecommitThenSaveDuringLoad(t *testing.T) {
	l := startDecommitTestLoad(t, 1, -1)
	f, fr := l.fs[0], l.frs[0]
	l.awaitReadStart(t, 0)

	// Page 0 is being read; pages 4-7 are unstarted.
	checkDecommit(t, f, decommitTestPages(fr, 4, 8), true)
	var buf bytes.Buffer
	saved := make(chan error, 1)
	go func() { saved <- f.SaveTo(context.Background(), &buf, &SaveOpts{}) }()
	awaitLoadWaiter(t, f)
	expectBlocked(t, saved, "SaveTo")
	l.releaseReads()
	awaitSuccess(t, saved, "SaveTo")
	restored := restoreTestMemory(t, &buf, fr)
	if !restored.HasUniqueRef(fr) {
		t.Errorf("restored pages include a temporary read reference")
	}
	want := make([]byte, 16)
	for i := range want {
		if i < 4 || i >= 8 {
			want[i] = byte(i + 1)
		}
	}
	checkMemoryFilePages(t, restored, fr, want)
	checkMemoryFilePages(t, f, fr, want)
}

// TestSaveToWaitsForAsyncReadRefs covers the interval after read completion is
// visible but before the loader releases its temporary reference.
func TestSaveToWaitsForAsyncReadRefs(t *testing.T) {
	f := newSaveTestMemoryFile(t, "", false)
	fr, err := f.Allocate(uint64(hostarch.PageSize), AllocOpts{Mode: AllocateUncommitted})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	t.Cleanup(func() { f.DecRef(fr) })
	f.IncRef(fr, 0)

	var buf bytes.Buffer
	synctest.Test(t, func(t *testing.T) {
		f.asyncReadRefs.Add(1)
		saved := make(chan error, 1)
		go func() { saved <- f.SaveTo(context.Background(), &buf, &SaveOpts{}) }()
		synctest.Wait()
		f.DecRef(fr)
		f.asyncReadRefs.Done()
		if err := <-saved; err != nil {
			t.Fatalf("SaveTo: %v", err)
		}
	})
	if restored := restoreTestMemory(t, &buf, fr); !restored.HasUniqueRef(fr) {
		t.Errorf("restored page includes a temporary read reference")
	}
}

// TestDecommitStress races random decommits, writes and reads of a MemoryFile
// against its async page loading (with multi-page reads, several in flight,
// and random read latencies), then checks the MemoryFile's contents and
// committed pages, and those of a saved copy.
func TestDecommitStress(t *testing.T) {
	const pages = 128
	for seed := range int64(20) {
		t.Run(fmt.Sprintf("seed%d", seed), func(t *testing.T) {
			l := startDecommitTestLoadOpts(t, decommitTestOpts{
				numFiles:     1,
				pages:        pages,
				failOff:      -1,
				maxDelay:     5 * time.Millisecond,
				seed:         seed,
				maxReadPages: 4,
				maxParallel:  4,
			})
			l.releaseReads()
			f, fr := l.fs[0], l.frs[0]
			want := make([]byte, pages)
			for i := range want {
				want[i] = byte(i + 1)
			}
			readZero := make([]bool, pages)
			rng := rand.New(rand.NewSource(seed))
			for range 200 {
				i := rng.Intn(pages)
				switch rng.Intn(3) {
				case 0:
					j := min(i+1+rng.Intn(5), pages)
					if f.Decommit(decommitTestPages(fr, i, j)) {
						for k := i; k < j; k++ {
							want[k] = 0
							readZero[k] = false
						}
					}
					// If Decommit returned false, an mm caller would invalidate
					// the PMA instead. This MemoryFile-only test leaves it intact.
				case 1:
					b := byte(0x80 + rng.Intn(0x80))
					writeMemoryFilePage(t, f, fr, i, b)
					want[i] = b
				case 2:
					checkMemoryFilePages(t, f, decommitTestPage(fr, i), want[i:i+1])
					if want[i] == 0 {
						// Reading a decommitted page may commit it.
						readZero[i] = true
					}
				}
				if rng.Intn(16) == 0 {
					time.Sleep(time.Duration(rng.Int63n(int64(time.Millisecond))))
				}
			}
			restored := saveAndRestore(t, f, fr)
			l.waitForSuccess(t)
			// Decommitted pages must not be committed, unless they were read
			// after being decommitted.
			minCommitted, maxCommitted := 0, 0
			for i, b := range want {
				if b != 0 {
					minCommitted++
					maxCommitted++
				} else if readZero[i] {
					maxCommitted++
				}
			}
			checkCommitted(t, f, minCommitted, maxCommitted)
			checkMemoryFilePages(t, f, fr, want)
			checkMemoryFilePages(t, restored, fr, want)
		})
	}
}
