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
	"os/exec"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

func TestVA52DefaultMapWindow(t *testing.T) {
	const child = "GVISOR_TEST_VA52_MAP_WINDOW"
	if os.Getenv(child) != "1" {
		cmd := exec.CommandContext(t.Context(), "/proc/self/exe", "-test.run=^TestVA52DefaultMapWindow$")
		cmd.Env = append(os.Environ(), child+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("testing 16 KiB guest: %v\n%s", err, out)
		}
		return
	}
	defer hostarch.SetPageShiftForTesting(14)()
	arch.ConfigureAddressSpace(1 << 52)
	const (
		window = 1 << 47
		high   = 1 << 49
		page   = 16 << 10
	)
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
			t.Errorf("unhinted mmap with stack limit %#x = (%#x, %v), want below %#x", stackLimit, addr, err, window)
		}
		stack, err := mm.MapStack(ctx)
		if err != nil || stack.End > window {
			t.Errorf("stack with limit %#x = (%v, %v), want end at or below %#x", stackLimit, stack, err, window)
		}
		for _, opts := range []memmap.MMapOpts{
			{Addr: high, Length: page, Private: true},
			{Addr: high + page, Length: page, Private: true, Fixed: true},
		} {
			if got, err := mm.MMap(ctx, opts); err != nil || got != opts.Addr {
				t.Errorf("high mmap = (%#x, %v), want %#x", got, err, opts.Addr)
			}
		}
		if got, err := mm.MMap(ctx, memmap.MMapOpts{Length: window, Private: true}); !linuxerr.Equals(linuxerr.ENOMEM, err) {
			t.Errorf("unhinted mmap larger than default window = (%#x, %v), want ENOMEM", got, err)
		}
	}
}
