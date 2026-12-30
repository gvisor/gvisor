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

package kernel

import (
	"bytes"
	"reflect"
	"sync"
	"testing"

	"gvisor.dev/gvisor/pkg/gomaxprocs"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/platform/ptrace"
	"gvisor.dev/gvisor/pkg/state"
)

// fixedCPUPlatform fakes a fixed vCPU pool, like KVM.
type fixedCPUPlatform struct {
	platform.Platform
}

// HasCPUNumbers overrides the wrapped platform's implementation.
func (fixedCPUPlatform) HasCPUNumbers() bool { return true }

func newCoresTestKernel(t *testing.T, cores uint32, fixedCPUs bool) *Kernel {
	t.Helper()
	var p platform.Platform
	p, err := ptrace.New()
	if err != nil {
		t.Fatalf("ptrace.New: %v", err)
	}
	if fixedCPUs {
		p = fixedCPUPlatform{p}
	}
	base := gomaxprocs.Base()
	t.Cleanup(func() { gomaxprocs.SetBase(base) })
	// As at boot; the test process's own GOMAXPROCS would hide raises below it.
	gomaxprocs.SetBase(int(cores))
	_, params := stateTestClocklessTimekeeper(t)
	tk := NewTimekeeper()
	tk.SetClocks(&mockClocks{}, params)
	k := &Kernel{Platform: p, timekeeper: tk}
	k.applicationCores.Store(cores)
	return k
}

type resizablePlatform struct {
	platform.Platform
	raises []uint
}

func (p *resizablePlatform) RaiseConcurrency(n uint) {
	p.raises = append(p.raises, n)
}

func TestRaisePlatformConcurrency(t *testing.T) {
	k := newCoresTestKernel(t, 1, false)
	p := &resizablePlatform{Platform: k.Platform}
	k.Platform = p
	for _, n := range []uint{1, 2, 4, 2, 4} {
		if err := k.RaiseApplicationCores(n); err != nil {
			t.Fatal(err)
		}
	}
	if len(p.raises) != 2 || p.raises[0] != 2 || p.raises[1] != 4 {
		t.Errorf("platform raises = %v, want [2 4]", p.raises)
	}
}

func TestRaiseApplicationCores(t *testing.T) {
	for _, test := range []struct {
		name      string
		fixedCPUs bool
		n         uint
		want      uint
		wantErr   bool
	}{
		{name: "raise", n: 8, want: 8},
		{name: "same", n: 4, want: 4},
		// A shrinking cgroup must not fail runsc update.
		{name: "lower is ignored", n: 2, want: 4},
		{name: "fixed vCPU pool is ignored", fixedCPUs: true, n: 8, want: 4},
		{name: "zero", n: 0, want: 4, wantErr: true},
		// Includes a negative int32 that wrapped.
		{name: "too many", n: MaxApplicationCores + 1, want: 4, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			k := newCoresTestKernel(t, 4, test.fixedCPUs)
			if err := k.RaiseApplicationCores(test.n); (err != nil) != test.wantErr {
				t.Errorf("RaiseApplicationCores(%d) = %v, want error %t", test.n, err, test.wantErr)
			}
			if got := k.ApplicationCores(); got != test.want {
				t.Errorf("ApplicationCores() = %d, want %d", got, test.want)
			}
		})
	}
}

func TestRaiseApplicationCoresConcurrent(t *testing.T) {
	const maxCores = 17
	k := newCoresTestKernel(t, 1, false)

	var wg sync.WaitGroup
	for n := uint(2); n <= maxCores; n++ {
		wg.Go(func() {
			if err := k.RaiseApplicationCores(n); err != nil {
				t.Errorf("RaiseApplicationCores(%d) failed: %v", n, err)
			}
		})
	}
	wg.Wait()

	if got := k.ApplicationCores(); got != maxCores {
		t.Errorf("ApplicationCores() = %d, want %d", got, maxCores)
	}
	// A raise that lost the race must not leave GOMAXPROCS behind the count.
	if got := gomaxprocs.Base(); got != maxCores {
		t.Errorf("gomaxprocs.Base() = %d, want %d", got, maxCores)
	}
}

// A restored kernel can hold a count above the boot GOMAXPROCS.
func TestRaiseApplicationCoresRaisesSchedulerAfterRestore(t *testing.T) {
	k := newCoresTestKernel(t, 8, false)
	gomaxprocs.SetBase(2)

	k.raiseApplicationCores(4, at(0))
	if got := gomaxprocs.Base(); got != 4 {
		t.Errorf("gomaxprocs.Base() after a raise below the count = %d, want 4", got)
	}
	k.raiseApplicationCores(8, at(0))
	if got := gomaxprocs.Base(); got != 8 {
		t.Errorf("gomaxprocs.Base() after a raise to the count = %d, want 8", got)
	}
	if got := k.ApplicationCores(); got != 8 {
		t.Errorf("ApplicationCores() = %d, want 8", got)
	}
	k.raiseApplicationCores(4, at(0))
	if got := gomaxprocs.Base(); got != 8 {
		t.Errorf("gomaxprocs.Base() after a lower raise = %d, want 8", got)
	}
}

func at(sec int64) func() ktime.Time {
	return func() ktime.Time { return ktime.FromSeconds(sec) }
}

func TestCPUTicksAcrossRaise(t *testing.T) {
	k := newCoresTestKernel(t, 2, false)
	// 100s of user time over 100s of uptime on 2 CPUs.
	k.userCPUClock.Store(100e9)
	k.userSysCPUClock.Store(100e9)
	_, before := k.cpuTicks(at(100))

	k.raiseApplicationCores(8, at(100))
	// One more second, all 8 CPUs busy, half of it in the kernel.
	k.userCPUClock.Add(4e9)
	k.userSysCPUClock.Add(8e9)
	total, after := k.cpuTicks(at(101))

	if len(after) != 8 {
		t.Fatalf("got %d CPUs, want 8", len(after))
	}
	for c, b := range before {
		if a := after[c]; a.User < b.User || a.System < b.System || a.Idle < b.Idle {
			t.Errorf("cpu%d went backwards across the raise: %+v -> %+v", c, b, a)
		}
	}
	for c := len(before); c < len(after); c++ {
		if after[c].Idle != 0 {
			t.Errorf("cpu%d idle = %d, want 0 for a CPU added while busy", c, after[c].Idle)
		}
	}
	if want := (CPUTicks{User: 10400, System: 400, Idle: 10000}); total != want {
		t.Errorf("total = %+v, want %+v", total, want)
	}
}

// A read whose clock predates the baseline, as after a CLOCK_REALTIME step
// back, must not wrap into huge idle counts.
func TestCPUTicksBeforeBaseline(t *testing.T) {
	k := newCoresTestKernel(t, 2, false)
	k.raiseApplicationCores(8, at(100))
	_, atBase := k.cpuTicks(at(100))
	_, early := k.cpuTicks(at(99))
	if !reflect.DeepEqual(early, atBase) {
		t.Errorf("ticks before the baseline = %+v, want %+v", early, atBase)
	}
}

func TestClockSampledUnderLock(t *testing.T) {
	k := newCoresTestKernel(t, 2, false)
	now := func() ktime.Time {
		if k.applicationCoresMu.TryLock() {
			k.applicationCoresMu.Unlock()
			t.Errorf("clock sampled without applicationCoresMu held")
		}
		return ktime.FromSeconds(100)
	}
	k.cpuTicks(now)
	k.raiseApplicationCores(8, now)
}

func TestCPUTicksBaseSaveRestore(t *testing.T) {
	k := newCoresTestKernel(t, 2, false)
	k.userCPUClock.Store(100e9)
	k.userSysCPUClock.Store(100e9)
	k.raiseApplicationCores(8, at(100))

	k.applicationCoresMu.Lock()
	saved := k.cpuTicksBase
	k.applicationCoresMu.Unlock()
	if len(saved.perCPU) == 0 {
		t.Fatalf("raise left no per-CPU baseline")
	}
	ctx := contexttest.Context(t)
	var buf bytes.Buffer
	if _, err := state.Save(ctx, &buf, &saved); err != nil {
		t.Fatalf("state.Save failed: %v", err)
	}
	var restored cpuTicksBase
	if _, err := state.Load(ctx, &buf, &restored); err != nil {
		t.Fatalf("state.Load failed: %v", err)
	}
	if !reflect.DeepEqual(restored, saved) {
		t.Errorf("restored %+v, want %+v", restored, saved)
	}
}
