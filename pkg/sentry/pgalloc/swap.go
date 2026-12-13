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
	"compress/zlib"
	"io"
	"time"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

// Bound both compressed data and metadata, even for a stream of zero pages.
const (
	maxSwapBytes = 64 << 20
	maxSwapPages = 64 << 10
)

func (f *MemoryFile) SwapSpace() (total, free uint64) {
	if f.opts.DiskBackedFile {
		return 0, 0
	}
	f.mu.Lock()
	used := f.swap.pages
	f.mu.Unlock()
	page := uint64(hostarch.PageSize)
	return maxSwapPages * page, uint64(maxSwapPages-used) * page
}

// SwapAccount tracks uncompressed pages charged to a memory cgroup. The
// first three methods run under MemoryFile.mu and must not enter the VFS or
// take cgroup hierarchy locks. SwapDelay runs on the faulting task instead.
type SwapAccount interface {
	SwapFull() bool
	ChargeSwap()
	UnchargeSwap()
	SwapDelay(context.Context) time.Duration
}

// SetSwapAccount binds a non-root controller at creation and after restore.
// ReparentCgroupCharges removes the binding when the controller retires.
func (f *MemoryFile) SetSwapAccount(id uint32, account SwapAccount) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.swap.accounts == nil {
		f.swap.accounts = make(map[uint32]SwapAccount)
	}
	f.swap.accounts[id] = account
	f.swap.hasAccounts.Store(true)
}

func (f *MemoryFile) SwapDelay(ctx context.Context, id uint32) time.Duration {
	if !f.swap.hasAccounts.Load() || (id == 0 && !f.swap.active.Load()) {
		return 0
	}
	f.mu.Lock()
	account := f.swap.accounts[id]
	f.mu.Unlock()
	if account == nil {
		return 0
	}
	return account.SwapDelay(ctx)
}

// swapStore belongs to one MemoryFile. Its mutex also serializes reuse of the
// codec workspace. Slots live with the corresponding memory accounting entries.
type swapStore struct {
	accounts    map[uint32]SwapAccount
	hasAccounts atomicbitops.Bool
	active      atomicbitops.Bool
	bytes       int
	pages       int
	out         bytes.Buffer
	in          bytes.Reader
	enc         *zlib.Writer
	dec         io.ReadCloser
}

// Each slot has its own identity so that equal adjacent pages remain distinct.
//
// +stateify savable
type swapPage struct {
	data []byte
	refs uint64
}

func (s *swapStore) reserve(data []byte) (*swapPage, error) {
	if len(data) == 0 || len(data) > int(hostarch.PageSize)*3/4 {
		return nil, linuxerr.E2BIG
	}
	if s.pages >= maxSwapPages || len(data) > maxSwapBytes-s.bytes {
		return nil, linuxerr.ENOSPC
	}
	s.bytes += len(data)
	s.pages++
	if s.pages == 1 {
		s.active.Store(true)
	}
	return &swapPage{data: data, refs: 1}, nil
}

func (s *swapStore) put(page []byte) (*swapPage, error) {
	if len(page) != int(hostarch.PageSize) {
		return nil, linuxerr.EINVAL
	}
	if s.pages >= maxSwapPages || s.bytes >= maxSwapBytes {
		return nil, linuxerr.ENOSPC
	}
	s.out.Reset()
	if s.enc == nil {
		w, err := zlib.NewWriterLevel(&s.out, zlib.BestSpeed)
		if err != nil {
			return nil, err
		}
		s.enc = w
	} else {
		s.enc.Reset(&s.out)
	}
	if _, err := s.enc.Write(page); err != nil {
		return nil, err
	}
	if err := s.enc.Close(); err != nil {
		return nil, err
	}
	slot, err := s.reserve(s.out.Bytes())
	if err != nil {
		return nil, err
	}
	slot.data = bytes.Clone(slot.data)
	return slot, nil
}

// read verifies the checksum and exact page length before the caller can
// publish the mapping. On failure the slot still owns the original data.
func (s *swapStore) read(slot *swapPage, dst []byte) error {
	if len(dst) != int(hostarch.PageSize) {
		return linuxerr.EINVAL
	}
	s.in.Reset(slot.data)
	defer s.in.Reset(nil)
	if s.dec == nil {
		r, err := zlib.NewReader(&s.in)
		if err != nil {
			return err
		}
		s.dec = r
	} else if err := s.dec.(zlib.Resetter).Reset(&s.in, nil); err != nil {
		return err
	}
	if _, err := io.ReadFull(s.dec, dst); err != nil {
		return err
	}
	var extra [1]byte
	if n, err := s.dec.Read(extra[:]); n != 0 || err != io.EOF || s.in.Len() != 0 {
		return linuxerr.EIO
	}
	return s.dec.Close()
}

func (s *swapStore) release(slot *swapPage) {
	s.bytes -= len(slot.data)
	s.pages--
	if s.pages == 0 {
		s.active.Store(false)
	}
}

func (s *swapStore) drop(ma *memAcctInfo) {
	if account := s.accounts[ma.memCgID]; account != nil {
		account.UnchargeSwap()
	}
	s.release(ma.swap)
	ma.swap = nil
}

func (f *MemoryFile) SwapPSS(off uint64) uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	refs := uint64(1)
	if slot := f.memAcct.FindSegment(off).ValuePtr().swap; slot != nil {
		refs = slot.refs
	}
	return uint64(hostarch.PageSize) << PSSShift / refs
}

func (f *MemoryFile) IncSwapRef(fr memmap.FileRange) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.incRefLocked(fr)
	if slot := f.memAcct.FindSegment(fr.Start).ValuePtr().swap; slot != nil {
		slot.refs++
	}
}

// +checklocks:f.mu
func (f *MemoryFile) putSwapRefLocked(seg memAcctIterator) {
	ma := seg.ValuePtr()
	ma.swap.refs--
	if ma.swap.refs == 0 {
		f.swap.drop(ma)
		f.memAcct.Unisolate(seg)
	}
}

func (f *MemoryFile) DecSwapRef(fr memmap.FileRange) {
	f.mu.Lock()
	defer f.mu.Unlock()
	seg := f.memAcct.FindSegment(fr.Start)
	if seg.ValuePtr().swap != nil {
		f.putSwapRefLocked(seg)
	}
	f.decRefLocked(fr)
}

// +checklocks:f.mu
func (f *MemoryFile) discardSwapCacheLocked(fr memmap.FileRange) {
	for seg := f.memAcct.LowerBoundSegment(fr.Start); seg.Ok() && seg.Start() < fr.End; seg = seg.NextSegment() {
		ma := seg.ValuePtr()
		if ma.swap == nil || !ma.knownCommitted {
			continue
		}
		unfree := &f.unfreeSmall
		if f.chunksLoad()[seg.Start()/chunkSize].huge {
			unfree = &f.unfreeHuge
		}
		if unfree.FindSegment(seg.Start()).ValuePtr().refs != ma.swap.refs {
			continue
		}
		if err := f.decommitFile(seg.Range()); err != nil {
			log.Debugf("retaining resident swap cache at %v: %v", seg.Range(), err)
			continue
		}
		if apl := f.asyncPageLoad.Load(); apl != nil {
			apl.cancelUnusedLoad(seg.Range())
		}
		f.unchargeResidentLocked(ma, seg.Range().Length())
	}
}

// +checklocks:f.mu
func (f *MemoryFile) unchargeResidentLocked(ma *memAcctInfo, size uint64) {
	ma.knownCommitted = false
	ma.commitSeq = f.commitSeq
	f.knownCommittedBytes -= size
	if !f.opts.DisableMemoryAccounting {
		usage.MemoryAccounting.Dec(size, ma.kind, ma.memCgID)
	}
}

type SwapSelection int

const (
	SwapAny SwapSelection = iota
	SwapCacheOnly
)

// NextSwapCandidate reports whether the first page of fr is committed
// anonymous memory charged to id with one resident reference and eligible
// under selection. On success it returns fr.Start, true. On a miss it returns
// the first unchecked offset (or fr.End), false. Each call examines at most
// one accounting segment and one reference-count segment.
//
// Preconditions: The caller must hold a reference on all pages in fr.
func (f *MemoryFile) NextSwapCandidate(fr memmap.FileRange, id uint32, selection SwapSelection) (uint64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	seg, off := f.nextSwapCandidateLocked(fr, id, selection)
	return off, seg.Ok()
}

// +checklocks:f.mu
func (f *MemoryFile) nextSwapCandidateLocked(fr memmap.FileRange, id uint32, selection SwapSelection) (memAcctIterator, uint64) {
	if f.opts.DiskBackedFile || f.isSaving || f.asyncPageLoad.Load() != nil || fr.Length() == 0 {
		return memAcctIterator{}, fr.End
	}
	seg := f.memAcct.FindSegment(fr.Start)
	end := min(fr.End, seg.End())
	ma := seg.ValuePtr()
	if !ma.knownCommitted || ma.memCgID != id || ma.kind != usage.Anonymous {
		return memAcctIterator{}, end
	}
	wantRefs := uint64(1)
	if ma.swap != nil {
		wantRefs += ma.swap.refs
	} else if selection == SwapCacheOnly {
		return memAcctIterator{}, end
	}
	unfree := &f.unfreeSmall
	if f.chunksLoad()[fr.Start/chunkSize].huge {
		unfree = &f.unfreeHuge
	}
	ufseg := unfree.FindSegment(fr.Start)
	if ufseg.ValuePtr().refs != wantRefs {
		return memAcctIterator{}, min(end, ufseg.End())
	}
	return seg, fr.Start
}

// SwapOut replaces one resident reference with a swap reference. The caller
// has revoked its address space mappings and excludes new users of them.
// A failed admission leaves the original backing intact.
func (f *MemoryFile) SwapOut(off uint64, id uint32) error {
	fr := memmap.FileRange{Start: off, End: off + uint64(hostarch.PageSize)}
	f.mu.Lock()
	defer f.mu.Unlock()
	seg, _ := f.nextSwapCandidateLocked(fr, id, SwapAny)
	if !seg.Ok() {
		return linuxerr.EAGAIN
	}
	ma := seg.ValuePtr()
	if ma.swap != nil {
		if err := f.decommitFile(fr); err != nil {
			return err
		}
		ma.swap.refs++
		f.unchargeResidentLocked(ma, fr.Length())
		return nil
	}
	account := f.swap.accounts[id]
	if account != nil && account.SwapFull() {
		return linuxerr.EDQUOT
	}
	page := f.chunksLoad()[off/chunkSize].sliceAt(fr)
	slot, err := f.swap.put(page)
	if err != nil {
		return err
	}
	if err := f.decommitFile(fr); err != nil {
		f.swap.release(slot)
		return err
	}
	ma = f.memAcct.Isolate(seg, fr).ValuePtr()
	ma.swap = slot
	if account != nil {
		account.ChargeSwap()
	}
	f.unchargeResidentLocked(ma, fr.Length())
	return nil
}

// SwapIn restores the contents before the caller makes the page accessible.
// A sibling after fork may have already restored the shared backing.
func (f *MemoryFile) SwapIn(off uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	seg := f.memAcct.FindSegment(off)
	ma := seg.ValuePtr()
	if ma.swap == nil {
		return nil
	}
	if ma.knownCommitted {
		f.putSwapRefLocked(seg)
		return nil
	}
	fr := seg.Range()
	if err := f.commitFile(fr); err != nil {
		return err
	}
	if err := f.swap.read(ma.swap, f.chunksLoad()[off/chunkSize].sliceAt(fr)); err != nil {
		return err
	}
	ma.knownCommitted = true
	ma.commitSeq = 0
	f.knownCommittedBytes += fr.Length()
	if !f.opts.DisableMemoryAccounting {
		usage.MemoryAccounting.Inc(fr.Length(), ma.kind, ma.memCgID)
	}
	f.putSwapRefLocked(seg)
	return nil
}
