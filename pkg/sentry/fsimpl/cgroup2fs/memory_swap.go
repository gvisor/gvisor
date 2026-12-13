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
	current             atomicbitops.Int64
	high, max, fail     atomicbitops.Uint64
	eventsFile          *eventFile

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

// Linux throttles the task that charges each batch of MEMCG_CHARGE_BATCH
// pages while swap usage exceeds swap.high. It clamps the batch penalty to two
// seconds and skips penalties of 10ms or less. A fault stands for one page of
// such a batch and sleeps for that page's share of the batch penalty.
const (
	swapChargeBatch    = 64
	minSwapHighPenalty = 10 * time.Millisecond
	maxSwapHighPenalty = 2 * time.Second
)

// swapOverage returns the excess of usage over high in pages as a fraction of
// high with 20 fractional bits, treating a limit below one page as one page.
// It saturates at 1, where the penalty already exceeds maxSwapHighPenalty.
func swapOverage(usage, high uint64) uint64 {
	page := uint64(hostarch.PageSize)
	usage, high = usage/page, max(high/page, 1)
	if usage <= high {
		return 0
	}
	if excess := usage - high; excess < high {
		return excess << 20 / high
	}
	return 1 << 20
}

// SwapDelay implements pgalloc.SwapAccount.SwapDelay.
func (m *memory) SwapDelay(ctx context.Context) time.Duration {
	var delay time.Duration
	var overage, highEvents uint64
	for p := m; p.parent != nil; p = p.parent {
		if !p.isActive() {
			continue
		}
		if p.pendingHighDelay.Load() != 0 {
			if d := time.Duration(p.pendingHighDelay.Swap(0)); d != 0 {
				p.recordMemoryEvent(ctx, memoryHitHigh)
				delay = max(delay, d)
			}
		}
		if o := swapOverage(uint64(p.swap.current.Load()), uint64(p.swap.highBytes.Load())); o != 0 {
			highEvents++
			overage = max(overage, o)
		}
		if highEvents != 0 {
			p.swap.high.Add(highEvents)
			if f := p.swap.eventsFile; f != nil {
				f.Notify(ctx)
			}
		}
	}
	// The batch penalty grows with the square of the overage, reaching one
	// second at 1/8 over the limit.
	penalty := min(time.Duration(overage*overage>>14)*time.Second>>20, maxSwapHighPenalty)
	if penalty > minSwapHighPenalty {
		delay = max(delay, penalty/swapChargeBatch)
	}
	return delay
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

func parseSwapLimit(text string) (int64, error) {
	text, _, _ = strings.Cut(text, "\x00")
	text = strings.Trim(text, " \t\n\r\v\f")
	if text == "max" {
		return math.MaxInt64, nil
	}
	base := uint64(10)
	switch {
	case strings.HasPrefix(text, "0x"), strings.HasPrefix(text, "0X"):
		base = 16
		text = text[2:]
	case strings.HasPrefix(text, "0"):
		base = 8
	}
	var value uint64
	i := 0
	for i < len(text) {
		c := text[i]
		var digit uint64
		switch {
		case c >= '0' && c <= '9':
			digit = uint64(c - '0')
		case c|0x20 >= 'a' && c|0x20 <= 'f':
			digit = uint64(c|0x20-'a') + 10
		default:
			digit = base
		}
		if digit >= base {
			break
		}
		if value > (math.MaxUint64-digit)/base {
			value = math.MaxUint64
		} else {
			value = value*base + digit
		}
		i++
	}
	if base == 16 && i == 0 {
		return 0, linuxerr.EINVAL
	}
	if i < len(text) {
		suffix := strings.IndexByte("kmgtpe", text[i]|0x20)
		if i+1 != len(text) || suffix < 0 {
			return 0, linuxerr.EINVAL
		}
		shift := 10 * (suffix + 1)
		if value > math.MaxUint64>>shift {
			return math.MaxInt64, nil
		}
		value <<= shift
	}
	page := uint64(hostarch.PageSize)
	if value/page >= math.MaxInt64/page {
		return math.MaxInt64, nil
	}
	return int64(value / page * page), nil
}

func (s *memorySwapLimit) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, _ int64) (int64, error) {
	if src.NumBytes() == 0 {
		return 0, nil
	}
	if src.NumBytes() > int64(hostarch.PageSize) {
		return 0, linuxerr.EINVAL
	}
	buf := make([]byte, src.NumBytes())
	if _, err := src.CopyIn(ctx, buf); err != nil {
		return 0, err
	}
	v, err := parseSwapLimit(string(buf))
	if err != nil {
		return 0, err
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
