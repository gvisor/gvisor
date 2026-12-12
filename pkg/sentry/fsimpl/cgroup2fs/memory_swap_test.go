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
	"os"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/usermem"
)

func TestSwapLimitAndReparent(t *testing.T) {
	if err := usage.Init(); err != nil {
		t.Fatal(err)
	}
	fd, err := memutil.CreateMemFD("cgroup-swap", 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "cgroup-swap")
	mf, err := pgalloc.NewMemoryFile(file, pgalloc.MemoryFileOpts{})
	if err != nil {
		file.Close()
		t.Fatal(err)
	}
	t.Cleanup(mf.Destroy)
	ctx := context.Background()
	page := uint64(hostarch.PageSize)
	parent := &memory{id: 12, parent: &memory{}}
	child := &memory{id: 13, parent: parent}
	parent.swap.maxBytes.Store(int64(page))
	parent.swap.highBytes.Store(0)
	child.swap.maxBytes.Store(math.MaxInt64)
	child.swap.highBytes.Store(math.MaxInt64)
	mf.SetSwapAccount(parent.id, parent)
	mf.SetSwapAccount(child.id, child)
	fr, err := mf.Allocate(2*page, pgalloc.AllocOpts{
		Kind: usage.Anonymous,
		Mode: pgalloc.AllocateAndCommit,
		Charge: pgalloc.MemoryCgroupChargeFromContext(context.WithValue(ctx, pgalloc.CtxMemoryCgroupID, child.id)),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		mf.DecRef(fr)
		if got := parent.swap.current.Load(); got != 0 {
			t.Errorf("after final release: parent still charged %d bytes", got)
		}
	}()
	if _, err := file.WriteAt([]byte{17}, int64(fr.Start)); err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte{42}, int64(fr.Start+page)); err != nil {
		t.Fatal(err)
	}
	if _, err := mf.CgroupUsage(nil); err != nil {
		t.Fatal(err)
	}
	if err := mf.SwapOut(fr.Start, child.id); err != nil {
		t.Fatal(err)
	}
	if err := mf.SwapOut(fr.Start+page, child.id); err != linuxerr.EDQUOT {
		t.Fatalf("second page: got %v, want ancestor quota refusal", err)
	}
	var value [1]byte
	if _, err := file.ReadAt(value[:], int64(fr.Start+page)); err != nil || value[0] != 42 {
		t.Fatalf("refused page changed: %v, %v", value, err)
	}
	if delay := mf.SwapDelay(ctx, child.id); delay <= 0 || parent.swap.high.Load() != 1 {
		t.Fatalf("fault exceeding ancestor swap.high: delay %v, events %d", delay, parent.swap.high.Load())
	}
	for _, m := range []*memory{child, parent} {
		if got := m.swap.current.Load(); got != int64(page) {
			t.Errorf("cgroup %d charged %d, want one uncompressed page", m.id, got)
		}
	}
	mf.ReparentCgroupCharges(child.id, parent.id)
	if err := mf.SwapIn(fr.Start); err != nil {
		t.Fatal(err)
	}
	if _, err := file.ReadAt(value[:], int64(fr.Start)); err != nil || value[0] != 17 {
		t.Fatalf("reparented page changed: %v, %v", value, err)
	}
	if got := parent.swap.current.Load(); got != 0 || mf.SwapDelay(ctx, parent.id) != 0 {
		t.Errorf("after page-in: parent swap %d, want no charge or delay", got)
	}
	if err := mf.SwapOut(fr.Start+page, parent.id); err != nil {
		t.Fatalf("slot could not be reused: %v", err)
	}
}

func TestSwapPeakPerOpen(t *testing.T) {
	ctx := context.Background()
	m := &memory{parent: &memory{}}
	first, second, global := &memorySwapPeak{m}, &memorySwapPeak{m}, &memorySwapPeak{m}
	defer first.release()
	defer second.release()
	check := func(p *memorySwapPeak, pages int64) {
		t.Helper()
		var buf bytes.Buffer
		if err := p.Generate(ctx, &buf); err != nil {
			t.Fatal(err)
		}
		if want := fmt.Sprintf("%d\n", pages*int64(hostarch.PageSize)); buf.String() != want {
			t.Errorf("peak = %q, want %q", buf.String(), want)
		}
	}
	reset := func(p *memorySwapPeak) {
		t.Helper()
		if _, err := p.Write(ctx, nil, usermem.BytesIOSequence([]byte("reset")), 0); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		m.ChargeSwap()
	}
	m.UnchargeSwap()
	m.UnchargeSwap()
	reset(first)
	check(first, 1)
	check(second, 3)
	m.ChargeSwap()
	m.UnchargeSwap()
	reset(second)
	check(first, 2)
	check(second, 1)
	check(global, 3)
	m.UnchargeSwap()
	reset(first)
	check(first, 0)
	check(second, 1)
}

func TestSwapHighCountsEachExceededThreshold(t *testing.T) {
	ctx := context.Background()
	parent := &memory{parent: &memory{}}
	child := &memory{parent: parent}
	child.swap.highBytes.Store(3 * int64(hostarch.PageSize))
	for range 4 {
		child.ChargeSwap()
	}
	delay := child.SwapDelay(ctx)
	if got := child.swap.high.Load(); got != 1 {
		t.Errorf("child high = %d, want one local event", got)
	}
	if got := parent.swap.high.Load(); got != 2 {
		t.Errorf("parent high = %d, want local and child events", got)
	}
	child.swap.highBytes.Store(math.MaxInt64)
	if parentOnly := child.SwapDelay(ctx); parentOnly <= 0 || delay != parentOnly {
		t.Errorf("combined delay %v, want larger parent delay %v", delay, parentOnly)
	}
	for range 4 {
		child.UnchargeSwap()
	}
}

func TestSwapLimitsAndEvents(t *testing.T) {
	ctx := context.Background()
	parent := &memory{parent: &memory{}}
	child := &memory{parent: parent}
	limit := &memorySwapLimit{limit: &child.swap.maxBytes}
	for _, value := range []string{"max", "12M", "-1", "junk", "0"} {
		_, err := limit.Write(ctx, nil, usermem.BytesIOSequence([]byte(value)), 0)
		if value == "-1" || value == "junk" {
			if err != linuxerr.EINVAL || limit.limit.Load() != 12<<20 {
				t.Fatalf("invalid %q: err %v, limit %d", value, err, limit.limit.Load())
			}
			continue
		}
		if err != nil {
			t.Fatalf("writing %q: %v", value, err)
		}
	}
	child.recordSwapFailure(ctx, linuxerr.ENOSPC)
	child.recordSwapFailure(ctx, linuxerr.EDQUOT)
	for _, m := range []*memory{child, parent} {
		var buf bytes.Buffer
		if err := (&memorySwapEvents{m}).Generate(ctx, &buf); err != nil {
			t.Fatal(err)
		}
		if got := buf.String(); got != "high 0\nmax 1\nfail 2\n" {
			t.Errorf("swap events = %q; want one quota refusal and two failures", got)
		}
	}
}
