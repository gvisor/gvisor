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

package cgroup2fs

import (
	"bytes"
	"fmt"
	"math"
	"strings"
	"time"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
)

// +stateify savable
type swapAccounting struct {
	maxBytes, highBytes atomicbitops.Int64
	current atomicbitops.Int64
	high, max, fail atomicbitops.Uint64
	eventsFile *eventFile

	// Peak updates can run under MemoryFile.mu. Never acquire other locks
	// here. Keep one watermark since the last reset so charging is constant
	// time even with many open peak descriptors.
	mu sync.Mutex `state:"nosave"`
	// +checklocks:mu
	peak int64
	// +checklocks:mu
	window int64
	// +checklocks:mu
	resets map[*memorySwapPeak]int64
}

// SwapFull implements pgalloc.SwapAccount.SwapFull. MemoryFile serializes
// admissions and releases across all owners in the hierarchy.
func (m *memory) SwapFull() bool {
	for p := m; p.parent != nil; p = p.parent {
		if !p.isActive() || p.swap.current.Load() >= p.swap.maxBytes.Load() {
			return true
		}
	}
	return false
}

// ChargeSwap implements pgalloc.SwapAccount.ChargeSwap.
func (m *memory) ChargeSwap() {
	for p := m; p.parent != nil; p = p.parent {
		s := &p.swap
		s.mu.Lock()
		current := s.current.Add(int64(hostarch.PageSize))
		s.peak = max(s.peak, current)
		s.window = max(s.window, current)
		s.mu.Unlock()
	}
}

// UnchargeSwap implements pgalloc.SwapAccount.UnchargeSwap.
func (m *memory) UnchargeSwap() {
	for p := m; p.parent != nil; p = p.parent {
		p.swap.current.Add(-int64(hostarch.PageSize))
	}
}

func highDelay(current, high uint64) time.Duration {
	if current <= high {
		return 0
	}
	denom := max(high, uint64(hostarch.PageSize))
	ratio := 32 * min(current-high, denom) / denom
	return time.Millisecond + time.Duration(ratio*ratio)*time.Millisecond/10
}

// SwapDelay implements pgalloc.SwapAccount.SwapDelay.
func (m *memory) SwapDelay(ctx context.Context) time.Duration {
	var delay time.Duration
	var memoryDelay time.Duration
	var over *memory
	for p := m; p.parent != nil; p = p.parent {
		if !p.isActive() {
			continue
		}
		if p.pendingHigh.Load() != 0 {
			if d := highDelay(p.pendingHigh.Swap(0), uint64(p.highBytes.Load())); d != 0 {
				p.recordMemoryEvent(ctx, memoryHitHigh)
				memoryDelay = max(memoryDelay, d)
			}
		}
		d := highDelay(uint64(p.swap.current.Load()), uint64(p.swap.highBytes.Load()))
		if d > delay {
			delay, over = d, p
		}
	}
	if over != nil {
		for p := over; p.parent != nil; p = p.parent {
			p.swap.high.Add(1)
			if f := p.swap.eventsFile; f != nil {
				f.Notify(ctx)
			}
		}
	}
	return max(delay, memoryDelay)
}

func (m *memory) recordSwapFailure(ctx context.Context, err error) {
	for p := m; p.parent != nil; p = p.parent {
		if err == linuxerr.EDQUOT {
			p.swap.max.Add(1)
		}
		p.swap.fail.Add(1)
		if f := p.swap.eventsFile; f != nil {
			f.Notify(ctx)
		}
	}
}

// +stateify savable
type memorySwapCurrent struct {
	m *memory
}

func (s *memorySwapCurrent) Generate(_ context.Context, buf *bytes.Buffer) error {
	fmt.Fprintf(buf, "%d\n", s.m.swap.current.Load())
	return nil
}

// +stateify savable
type memorySwapEvents struct {
	m *memory
}

func (s *memorySwapEvents) Generate(_ context.Context, buf *bytes.Buffer) error {
	a := &s.m.swap
	fmt.Fprintf(buf, "high %d\nmax %d\nfail %d\n", a.high.Load(), a.max.Load(), a.fail.Load())
	return nil
}

// +stateify savable
type memorySwapLimit struct {
	limit *atomicbitops.Int64
}

func (s *memorySwapLimit) Generate(_ context.Context, buf *bytes.Buffer) error {
	if v := s.limit.Load(); v == math.MaxInt64 {
		buf.WriteString("max\n")
	} else {
		fmt.Fprintf(buf, "%d\n", v)
	}
	return nil
}

func (s *memorySwapLimit) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, _ int64) (int64, error) {
	if src.NumBytes() > 1024 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]byte, src.NumBytes())
	if _, err := src.CopyIn(ctx, buf); err != nil {
		return 0, err
	}
	v, err := parseMemoryLimit(strings.TrimSpace(string(buf)))
	if err != nil {
		return 0, linuxerr.EINVAL
	}
	s.limit.Store(v)
	return src.NumBytes(), nil
}

// +stateify savable
type memorySwapPeak struct {
	m *memory
}

func (p *memorySwapPeak) Generate(_ context.Context, buf *bytes.Buffer) error {
	s := &p.m.swap
	s.mu.Lock()
	peak := s.peak
	if baseline, ok := s.resets[p]; ok {
		peak = max(baseline, s.window)
	}
	s.mu.Unlock()
	fmt.Fprintf(buf, "%d\n", peak)
	return nil
}

func (p *memorySwapPeak) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, _ int64) (int64, error) {
	if src.NumBytes() == 0 {
		return 0, nil
	}
	if src.NumBytes() > int64(hostarch.PageSize) {
		return 0, linuxerr.EINVAL
	}
	if _, err := src.CopyIn(ctx, make([]byte, src.NumBytes())); err != nil {
		return 0, err
	}
	s := &p.m.swap
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resets == nil {
		s.resets = make(map[*memorySwapPeak]int64)
	}
	for fd, peak := range s.resets {
		s.resets[fd] = max(peak, s.window)
	}
	s.window = s.current.Load()
	s.resets[p] = s.window
	return src.NumBytes(), nil
}

func (p *memorySwapPeak) release() {
	s := &p.m.swap
	s.mu.Lock()
	delete(s.resets, p)
	s.mu.Unlock()
}
