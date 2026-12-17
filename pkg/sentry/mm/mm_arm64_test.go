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
	"encoding/binary"
	"os"
	"os/exec"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/rand"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

func inARM64MmapTestChild(t *testing.T) bool {
	t.Helper()
	const child = "GVISOR_TEST_ARM64_MMAP"
	if os.Getenv(child) == "1" {
		return true
	}
	cmd := exec.CommandContext(t.Context(), "/proc/self/exe", "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), child+"=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("testing arm64 mmap: %v\n%s", err, out)
	}
	return false
}

type fixedRandReader uint64

func (r fixedRandReader) Read(p []byte) (int, error) {
	binary.NativeEndian.PutUint64(p, uint64(r))
	return 8, nil
}

func TestARM64MmapSearchBounds(t *testing.T) {
	if !inARM64MmapTestChild(t) {
		return
	}
	defer hostarch.SetPageShiftForTesting(14)()
	const (
		page    = 16 << 10
		mmapRnd = 1 << 30
	)
	savedRand := rand.Reader
	rand.Reader = fixedRandReader(mmapRnd)
	defer func() { rand.Reader = savedRand }()
	for _, tc := range []struct {
		name       string
		taskSize   uintptr
		stackLimit uint64
		hint       hostarch.Addr
		length     uint64
		want       hostarch.Addr
	}{
		{"VA52Legacy", 1 << 52, limits.Infinity, 0, (64 << 40) + page, (32 << 40) + mmapRnd},
		{"VA36TopDownRetry", 1 << 36, 56 << 30, 0, (16 << 30) + page, 16 << 30},
		{"VA52HighHintRetry", 1 << 52, 1 << 47, 1 << 52, (1 << 52) - (32 << 40), 32 << 40},
	} {
		t.Run(tc.name, func(t *testing.T) {
			arch.ConfigureAddressSpace(tc.taskSize)
			ls := limits.NewLimitSet()
			ls.SetUnchecked(limits.Stack, limits.Limit{Cur: tc.stackLimit, Max: tc.stackLimit})
			var ac arch.Context64
			layout, err := ac.NewMmapLayout(1<<16, hostarch.Addr(tc.taskSize), ls)
			if err != nil {
				t.Fatal(err)
			}
			if layout.BottomUpBase != tc.want {
				t.Errorf("BottomUpBase = %#x, want %#x", layout.BottomUpBase, tc.want)
			}
			mm := &MemoryManager{layout: layout}
			ctx := contexttest.WithLimitSet(context.Background(), ls)
			got, err := mm.MMap(ctx, memmap.MMapOpts{Addr: tc.hint, Length: tc.length, Private: true})
			if err != nil || got != tc.want {
				t.Errorf("mmap = (%#x, %v), want %#x", got, err, tc.want)
			}
		})
	}
}

func TestVA52DefaultMapWindow(t *testing.T) {
	if !inARM64MmapTestChild(t) {
		return
	}
	defer hostarch.SetPageShiftForTesting(14)()
	arch.ConfigureAddressSpace(1 << 48)
	ls := limits.NewLimitSet()
	ls.SetUnchecked(limits.Stack, limits.Limit{Cur: 8 << 20, Max: 8 << 20})
	var ac arch.Context64
	saved, err := ac.NewMmapLayout(1<<16, 1<<48, ls)
	if err != nil {
		t.Fatal(err)
	}
	arch.ConfigureAddressSpace(1 << 52)
	const (
		window = 1 << 47
		high   = 1 << 49
		page   = 16 << 10
	)
	restored := &MemoryManager{layout: saved}
	ctx := contexttest.WithLimitSet(context.Background(), ls)
	for _, hint := range []hostarch.Addr{0, high} {
		got, err := restored.MMap(ctx, memmap.MMapOpts{Addr: hint, Length: page, Private: true})
		end := saved.MaxAddr
		if hint == 0 {
			end = window
		}
		if err != nil || got > end-page {
			t.Errorf("fallback for hint %#x = (%#x, %v), want a page below %#x", hint, got, err, end)
		}
	}
	for _, tc := range []struct {
		shift  uint
		window hostarch.Addr
	}{
		{12, 1 << 48},
		{14, 1 << 47},
		{16, 1 << 48},
	} {
		checkVA52Mappings(t, tc.shift, tc.window)
	}
}

func checkVA52Mappings(t *testing.T, shift uint, window hostarch.Addr) {
	t.Helper()
	defer hostarch.SetPageShiftForTesting(shift)()
	arch.ConfigureAddressSpace(1 << 52)
	const high = 1 << 49
	page := uint64(1) << shift
	for _, stackLimit := range []uint64{8 << 20, limits.Infinity} {
		ls := limits.NewLimitSet()
		ls.SetUnchecked(limits.Stack, limits.Limit{Cur: stackLimit, Max: stackLimit})
		ctx := contexttest.WithLimitSet(context.Background(), ls)
		var ac arch.Context64
		layout, err := ac.NewMmapLayout(1<<16, (1<<52)-(1<<45), ls)
		if err != nil {
			t.Fatal(err)
		}
		mm := &MemoryManager{layout: layout}
		addr, err := mm.MMap(ctx, memmap.MMapOpts{Length: page, Private: true})
		if err != nil || addr >= window {
			t.Errorf("unhinted mmap with page size %d and stack limit %#x = (%#x, %v), want below %#x", page, stackLimit, addr, err, window)
		}
		stack, err := mm.MapStack(ctx)
		if err != nil || stack.End > window {
			t.Errorf("stack with page size %d and stack limit %#x = (%v, %v), want end at or below %#x", page, stackLimit, stack, err, window)
		}
		if got, err := mm.MMap(ctx, memmap.MMapOpts{Addr: window, Length: page, Private: true}); err != nil || got > window-hostarch.Addr(page) {
			t.Errorf("mmap at window %#x = (%#x, %v), want a page below the window", window, got, err)
		}
		for _, opts := range []memmap.MMapOpts{
			{Addr: window, Length: page, Private: true, Fixed: true},
			{Addr: window + hostarch.Addr(page), Length: page, Private: true},
			{Addr: high, Length: page, Private: true},
			{Addr: high + hostarch.Addr(page), Length: page, Private: true, Fixed: true},
		} {
			if got, err := mm.MMap(ctx, opts); err != nil || got != opts.Addr {
				t.Errorf("high mmap = (%#x, %v), want %#x", got, err, opts.Addr)
			}
		}
		if got, err := mm.MMap(ctx, memmap.MMapOpts{Length: uint64(window), Private: true}); !linuxerr.Equals(linuxerr.ENOMEM, err) {
			t.Errorf("unhinted mmap larger than default window = (%#x, %v), want ENOMEM", got, err)
		}
	}
}
