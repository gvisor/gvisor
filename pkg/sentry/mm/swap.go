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
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
)

type swapFaultWindow struct {
	ip       hostarch.Addr
	pageEnds [4]hostarch.Addr
	waiting  bool
	scanned  bool
}

// +checklocks:mm.activeMu
func (mm *MemoryManager) recordSwapFaultLocked(task int64, ip, end hostarch.Addr) {
	if mm.swapFaults == nil {
		mm.swapFaults = make(map[int64]*swapFaultWindow)
	}
	w := mm.swapFaults[task]
	if w == nil || w.ip != ip {
		w = &swapFaultWindow{ip: ip}
		mm.swapFaults[task] = w
	}
	copy(w.pageEnds[1:], w.pageEnds[:])
	w.pageEnds[0] = end
	w.scanned = false
}

// +checklocks:mm.activeMu
func (mm *MemoryManager) protectSwapFaultsLocked(pages map[hostarch.Addr]struct{}) {
	for task, w := range mm.swapFaults {
		if w.scanned && !w.waiting {
			delete(mm.swapFaults, task)
			continue
		}
		w.scanned = true
		for _, end := range w.pageEnds {
			if end != 0 {
				pages[end] = struct{}{}
			}
		}
	}
}

// SwapOut reclaims up to target bytes of private anonymous memory charged to
// id. The caller must hold a user reference. The scan releases its locks
// every 256 steps, including steps that find no candidate. Each step
// examines at most one accounting and one reference-count segment, even
// when a single PMA spans many of each.
//
// +checklocksexclude:mm.mappingMu
// +checklocksexclude:mm.activeMu
func (mm *MemoryManager) SwapOut(id uint32, target uint64) (uint64, error) {
	mm.mappingMu.RLock()
	defer mm.mappingMu.RUnlock()
	mm.activeMu.Lock()
	defer mm.activeMu.Unlock()

	var reclaimed uint64
	var lastErr error
	selection := pgalloc.SwapAny
	last := mm.pmas.LastSegment()
	if !last.Ok() {
		return 0, nil
	}
	protected := make(map[hostarch.Addr]struct{})
	mm.protectSwapFaultsLocked(protected)
	var deferred bool
	endScan := last.End()
	start := mm.swapCursor
	if start >= endScan {
		start = 0
	}
	addr := start
	budget := mm.curRSS / uint64(hostarch.PageSize)
	for steps := 1; budget != 0 && reclaimed < target; steps++ {
		if steps%256 == 0 {
			mm.activeMu.Unlock()
			mm.mappingMu.RUnlock()
			mm.mappingMu.RLock()
			mm.activeMu.Lock()
			mm.protectSwapFaultsLocked(protected)
		}
		pseg := mm.pmas.LowerBoundSegment(addr)
		if !pseg.Ok() || pseg.Start() >= endScan || addr >= endScan {
			addr = 0
			if start == 0 || endScan == start {
				break
			}
			endScan = start
			continue
		}
		if p := pseg.ValuePtr(); !p.private || p.nonresident || p.swapRefused {
			addr = pseg.End()
			continue
		}
		addr = max(addr, pseg.Start())
		vseg := mm.vmas.FindSegment(addr)
		end := min(pseg.End(), vseg.End(), endScan)
		v := vseg.ValuePtr()
		if v.mappable != nil || v.mlockMode != memmap.MLockNone || v.eagerForkCopy {
			addr = end
			continue
		}
		fr := pseg.fileRangeOf(hostarch.AddrRange{Start: addr, End: end})
		off, ok := mm.mf.NextSwapCandidate(fr, id, selection)
		addr += hostarch.Addr(off - fr.Start)
		if !ok {
			continue
		}
		ar := hostarch.AddrRange{Start: addr, End: addr + hostarch.Addr(hostarch.PageSize)}
		addr = ar.End
		if _, ok := protected[ar.End]; ok {
			deferred = true
			continue
		}
		budget--
		mm.unmapASLocked(ar)
		if err := mm.mf.SwapOut(off, id); err != nil {
			lastErr = err
			switch err {
			case linuxerr.ENOSPC, linuxerr.EDQUOT:
				selection = pgalloc.SwapCacheOnly
			case linuxerr.E2BIG:
				refused := mm.pmas.Isolate(pseg, ar)
				refused.ValuePtr().swapRefused = true
				mm.pmas.Unisolate(refused)
			}
			continue
		}
		p := mm.pmas.Isolate(pseg, ar).ValuePtr()
		p.nonresident = true
		p.internalMappings = safemem.BlockSeq{}
		mm.removeRSSLocked(ar)
		mm.swappedBytes += uint64(ar.Length())
		reclaimed += uint64(ar.Length())
	}
	mm.swapCursor = addr
	if reclaimed >= target {
		return reclaimed, nil
	}
	if deferred && (lastErr == nil || lastErr == linuxerr.E2BIG) {
		return reclaimed, linuxerr.EBUSY
	}
	return reclaimed, lastErr
}

// +checklocks:mm.activeMu
func (mm *MemoryManager) swapInLocked(pseg pmaIterator) error {
	p := pseg.ValuePtr()
	if err := mm.mf.SwapIn(p.off); err != nil {
		return err
	}
	p.nonresident = false
	mm.swappedBytes -= uint64(pseg.Range().Length())
	mm.addRSSLocked(pseg.Range())
	return nil
}

// OOMMemorySize returns the sum of resident and swapped bytes for OOM scoring.
//
// +checklocksexclude:mm.activeMu
func (mm *MemoryManager) OOMMemorySize() uint64 {
	mm.activeMu.RLock()
	defer mm.activeMu.RUnlock()
	return mm.curRSS + mm.swappedBytes
}

// SwappedBytes returns the size of private mappings awaiting page-in.
//
// +checklocksexclude:mm.activeMu
func (mm *MemoryManager) SwappedBytes() uint64 {
	mm.activeMu.RLock()
	defer mm.activeMu.RUnlock()
	return mm.swappedBytes
}

// +checklocks:mm.activeMu
func (mm *MemoryManager) dropPMALocked(pseg pmaIterator) pmaIterator {
	p := pseg.ValuePtr()
	if p.nonresident {
		mm.swappedBytes -= uint64(pseg.Range().Length())
		mm.mf.DecSwapRef(pseg.fileRange())
	} else {
		mm.removeRSSLocked(pseg.Range())
		p.file.DecRef(pseg.fileRange())
	}
	return mm.pmas.Remove(pseg).NextSegment()
}
