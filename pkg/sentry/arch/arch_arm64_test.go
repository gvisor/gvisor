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

package arch

import (
	"fmt"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/limits"
)

func TestARM64MmapLayout(t *testing.T) {
	for _, tc := range []struct {
		pageSize  uintptr
		vaBits    uint
		guestBits uint
		pieBits   uint
	}{
		{16 << 10, 36, 36, 36},
		{16 << 10, 47, 47, 47},
		{16 << 10, 48, 48, 48},
		{16 << 10, 52, 52, 47},
		{4 << 10, 39, 39, 39},
		{4 << 10, 48, 48, 48},
		{4 << 10, 52, 52, 48},
		{64 << 10, 42, 39, 39},
		{64 << 10, 48, 48, 48},
		{64 << 10, 52, 52, 48},
	} {
		t.Run(fmt.Sprintf("%dKiB/%dVA", tc.pageSize>>10, tc.vaBits), func(t *testing.T) {
			taskSize := uintptr(1) << tc.guestBits
			a := layoutForTaskSize(1<<tc.vaBits, tc.pageSize)
			guestLimit := hostarch.Addr(taskSize) - (hostarch.Addr(taskSize) >> 7)
			stackLimits := limits.NewLimitSet()
			for _, scenario := range []struct {
				maxAddr   hostarch.Addr
				stackSize uint64
			}{
				{1 << 53, 8 << 20},
				{1 << 53, limits.Infinity},
				{guestLimit, 8 << 20},
				{guestLimit, limits.Infinity},
			} {
				stackLimits.SetUnchecked(limits.Stack, limits.Limit{Cur: scenario.stackSize, Max: scenario.stackSize})
				l, err := a.newMmapLayout(1<<16, scenario.maxAddr, stackLimits)
				if err != nil {
					t.Fatalf("newMmapLayout(max=%#x, stack=%#x): %v", scenario.maxAddr, scenario.stackSize, err)
				}
				if want := min(scenario.maxAddr, hostarch.Addr(taskSize)); l.MaxAddr != want || !l.Valid() {
					t.Fatalf("newMmapLayout(max=%#x, stack=%#x) = %+v, want a valid layout with MaxAddr %#x", scenario.maxAddr, scenario.stackSize, l, want)
				}
				pieWindow := min(l.MaxAddr, hostarch.Addr(1)<<tc.pieBits)
				if tc.pageSize == 16<<10 && (l.BottomUpBase >= pieWindow || l.TopDownBase >= pieWindow) {
					t.Errorf("mmap bases %#x and %#x must be below %#x", l.BottomUpBase, l.TopDownBase, pieWindow)
				}
				if pie := a.pieLoadAddress(l); pie < l.MinAddr || pie >= pieWindow {
					t.Errorf("PIE address %#x outside [%#x, %#x)", pie, l.MinAddr, pieWindow)
				}
			}
		})
	}
}

func TestARM64VA52MmapRandomization16K(t *testing.T) {
	const (
		window  = 1 << 47
		pieBase = window / 3 * 2
		maxRand = 32 << 40
	)
	a := layoutForTaskSize(1<<52, 16<<10)
	if a.maxMmapRand != maxRand {
		t.Errorf("mmap randomization bound = %#x, want %#x", a.maxMmapRand, maxRand)
	}
	if a.mapWindow != window || pieBase+maxRand > a.mapWindow {
		t.Fatalf("VA52 map window = %#x, want a 47-bit window covering the full PIE range", a.mapWindow)
	}
	l, err := a.newMmapLayout(1<<16, 1<<52, limits.NewLimitSet())
	if err != nil {
		t.Fatal(err)
	}
	if got := a.pieLoadAddress(l); got < pieBase || got >= pieBase+maxRand {
		t.Errorf("PIE address = %#x, want [%#x, %#x)", got, pieBase, pieBase+maxRand)
	}
}

func TestARM64MmapLayoutWithSmallerPlatformLimit(t *testing.T) {
	a := layoutForTaskSize(1<<48, 16<<10)
	const maxAddr = 1 << 36
	stackLimits := limits.NewLimitSet()
	for _, stackSize := range []uint64{8 << 20, limits.Infinity} {
		stackLimits.SetUnchecked(limits.Stack, limits.Limit{Cur: stackSize, Max: stackSize})
		l, err := a.newMmapLayout(1<<16, maxAddr, stackLimits)
		if err != nil {
			t.Fatal(err)
		}
		if l.MaxAddr != maxAddr || !l.Valid() {
			t.Fatalf("newMmapLayout = %+v, want valid layout below %#x", l, maxAddr)
		}
		if pie := a.pieLoadAddress(l); pie < l.MinAddr || pie >= l.MaxAddr {
			t.Errorf("PIE address %#x outside [%#x, %#x)", pie, l.MinAddr, l.MaxAddr)
		}
	}
}

func TestConfigureAddressSpaceNative(t *testing.T) {
	saved := activeAddressSpaceLayout
	t.Cleanup(func() { activeAddressSpaceLayout = saved })
	taskSize := linux.TaskSize()
	ConfigureAddressSpace(taskSize)
	var c Context64
	l, err := c.NewMmapLayout(hostarch.Addr(hostarch.PageSize), 1<<53, limits.NewLimitSet())
	if err != nil {
		t.Fatal(err)
	}
	want := taskSize
	if hostarch.PageSize == 64<<10 && taskSize == 1<<42 {
		want = 1 << 39
	}
	if got := uintptr(l.MaxAddr); got != want {
		t.Errorf("guest MaxAddr = %#x, want %#x on native task size %#x", got, want, taskSize)
	}
}

func TestConfigureAddressSpaceRejectsUnknownTaskSize(t *testing.T) {
	saved := activeAddressSpaceLayout
	t.Cleanup(func() { activeAddressSpaceLayout = saved })
	defer func() {
		if recover() == nil {
			t.Error("ConfigureAddressSpace accepted a 46-bit task size")
		}
	}()
	ConfigureAddressSpace(1 << 46)
}
