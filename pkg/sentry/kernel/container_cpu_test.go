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
	"context"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/state"
)

func TestContainerCPUAccounting(t *testing.T) {
	t.Run("only new host CPU follows new guest CPU", func(t *testing.T) {
		k := &Kernel{}
		first := k.AccountContainerCPU(map[string]uint64{"app": 10, "side": 90}, "cgroup", 100, true, true)
		if first["app"] != 10 || first["side"] != 90 {
			t.Fatalf("initial allocation = %v, want app=10 side=90", first)
		}
		second := k.AccountContainerCPU(map[string]uint64{"app": 30, "side": 90}, "cgroup", 110, true, true)
		if second["app"] != 20 || second["side"] != 90 {
			t.Fatalf("second allocation = %v, want app=20 side=90", second)
		}
		failed := k.AccountContainerCPU(map[string]uint64{"app": 40, "side": 90}, "cgroup", 0, false, true)
		if failed["app"] != 20 || failed["side"] != 90 {
			t.Fatalf("invalid host read changed allocation: %v", failed)
		}
		recovered := k.AccountContainerCPU(map[string]uint64{"app": 40, "side": 90}, "cgroup", 120, true, true)
		if recovered["app"] != 30 || recovered["side"] != 90 || k.containerCPU.overhead != 0 {
			t.Fatalf("recovery allocation = %v, overhead=%d; want app=30 side=90 overhead=0", recovered, k.containerCPU.overhead)
		}
		stale := k.AccountContainerCPU(map[string]uint64{"app": 40, "side": 90}, "cgroup", 119, true, true)
		if stale["app"] != 30 || stale["side"] != 90 {
			t.Fatalf("stale host snapshot changed allocation: %v", stale)
		}
	})

	t.Run("retired container before first sample", func(t *testing.T) {
		k := &Kernel{}
		k.containerCPU.lifetime = map[string]uint64{"old": 50, "app": 50}
		k.RetireContainerCPU("old")
		got := k.AccountContainerCPU(map[string]uint64{"app": 50}, "cgroup", 100, true, true)
		if got["app"] != 50 || k.containerCPU.retiredAllocated != 50 {
			t.Fatalf("allocation = %v, retired=%d; want app=50 retired=50", got, k.containerCPU.retiredAllocated)
		}
		if _, ok := k.containerCPU.lifetime["old"]; ok {
			t.Fatal("retired container kept per-container lifetime state")
		}
	})

	t.Run("configured host read error freezes initial total", func(t *testing.T) {
		k := &Kernel{}
		first := k.AccountContainerCPU(map[string]uint64{"app": 30}, "cgroup", 0, false, true)
		if first["app"] != 0 {
			t.Fatalf("invalid initial host read allocated %v, want zero", first)
		}
		valid := k.AccountContainerCPU(map[string]uint64{"app": 30}, "cgroup", 10, true, true)
		if valid["app"] != 10 {
			t.Fatalf("first valid host allocated %v, want app=10", valid)
		}
	})

	t.Run("explicitly hostless sandbox follows guest deltas", func(t *testing.T) {
		k := &Kernel{}
		first := k.AccountContainerCPU(map[string]uint64{"app": 30}, "sentry", 0, false, false)
		second := k.AccountContainerCPU(map[string]uint64{"app": 40}, "sentry", 50, true, false)
		if first["app"] != 30 || second["app"] != 40 || k.containerCPU.overhead != 0 {
			t.Fatalf("hostless allocations = %v then %v, overhead=%d; want app=30 then 40 and no overhead", first, second, k.containerCPU.overhead)
		}
	})

	t.Run("successful zero host sample establishes host mode", func(t *testing.T) {
		k := &Kernel{}
		first := k.AccountContainerCPU(map[string]uint64{"app": 0}, "cgroup", 0, true, true)
		second := k.AccountContainerCPU(map[string]uint64{"app": 10}, "cgroup", 10, true, true)
		if first["app"] != 0 || second["app"] != 10 || k.containerCPU.overhead != 0 {
			t.Fatalf("zero-host allocations = %v then %v, overhead=%d; want 0 then 10 and no overhead", first, second, k.containerCPU.overhead)
		}
	})

	t.Run("guest growth waits for host growth", func(t *testing.T) {
		k := &Kernel{}
		k.AccountContainerCPU(map[string]uint64{"app": 10, "side": 90}, "cgroup", 100, true, true)
		unchangedHost := k.AccountContainerCPU(map[string]uint64{"app": 30, "side": 90}, "cgroup", 100, true, true)
		if unchangedHost["app"] != 10 || unchangedHost["side"] != 90 {
			t.Fatalf("unchanged host allocation = %v, want app=10 side=90", unchangedHost)
		}
		got := k.AccountContainerCPU(map[string]uint64{"app": 30, "side": 90}, "cgroup", 110, true, true)
		if got["app"] != 20 || got["side"] != 90 || k.containerCPU.overhead != 0 {
			t.Fatalf("delayed host allocation = %v, overhead=%d; want app=20 side=90 overhead=0", got, k.containerCPU.overhead)
		}
	})

	t.Run("initial zero guest usage remains overhead", func(t *testing.T) {
		k := &Kernel{}
		first := k.AccountContainerCPU(map[string]uint64{"app": 0}, "cgroup", 100, true, true)
		second := k.AccountContainerCPU(map[string]uint64{"app": 10}, "cgroup", 110, true, true)
		if first["app"] != 0 || second["app"] != 10 || k.containerCPU.overhead != 100 {
			t.Fatalf("allocations = %v then %v, overhead=%d; want 0 then 10 and overhead=100", first, second, k.containerCPU.overhead)
		}
	})

	t.Run("missing guest IDs remain overhead", func(t *testing.T) {
		k := &Kernel{}
		first := k.AccountContainerCPU(nil, "cgroup", 100, true, true)
		second := k.AccountContainerCPU(map[string]uint64{"app": 10}, "cgroup", 110, true, true)
		if len(first) != 0 || second["app"] != 10 || k.containerCPU.overhead != 100 {
			t.Fatalf("allocations = %v then %v, overhead=%d; want empty then app=10, overhead=100", first, second, k.containerCPU.overhead)
		}
	})

	t.Run("source switch with idle peer charges unmatched host to overhead", func(t *testing.T) {
		k := &Kernel{}
		k.AccountContainerCPU(map[string]uint64{"app": 10, "side": 90}, "cgroup", 100, true, true)
		switched := k.AccountContainerCPU(map[string]uint64{"app": 20, "side": 90}, "sentry", 110, true, true)
		idle := k.AccountContainerCPU(map[string]uint64{"app": 20, "side": 90}, "sentry", 120, true, true)
		active := k.AccountContainerCPU(map[string]uint64{"app": 30, "side": 90}, "sentry", 130, true, true)
		if switched["side"] != 90 || idle["side"] != 90 || active["side"] != 90 || active["app"] != 20 || k.containerCPU.overhead != 20 {
			t.Fatalf("switch=%v idle=%v active=%v overhead=%d; want side=90 app=20 overhead=20", switched, idle, active, k.containerCPU.overhead)
		}
	})

	t.Run("retirement after sample retains allocations", func(t *testing.T) {
		k := &Kernel{}
		k.AccountContainerCPU(map[string]uint64{"app": 50, "old": 50}, "cgroup", 100, true, true)
		k.RetireContainerCPU("old")
		got := k.AccountContainerCPU(map[string]uint64{"app": 60}, "cgroup", 110, true, true)
		if got["app"] != 60 || k.containerCPU.retiredAllocated != 50 || k.containerCPU.overhead != 0 {
			t.Fatalf("post-retirement allocation = %v, retired=%d overhead=%d; want app=60 retired=50 overhead=0", got, k.containerCPU.retiredAllocated, k.containerCPU.overhead)
		}
	})

	t.Run("restore remaps live container IDs", func(t *testing.T) {
		k := &Kernel{containerNames: map[string]string{"old": "workload"}}
		k.containerCPU.lifetime = map[string]uint64{"old": 30}
		k.AccountContainerCPU(map[string]uint64{"old": 30}, "cgroup", 60, true, true)
		k.RestoreContainerMapping(map[string]string{"workload": "new"})
		if got := k.ContainerCPUUsage()["new"]; got != 30 {
			t.Fatalf("restored container lifetime = %d, want 30", got)
		}
		if _, old := k.ContainerCPUUsage()["old"]; old {
			t.Fatal("old container ID retained after restore")
		}
		if got := k.containerCPU.allocated["new"]; got != 60 {
			t.Fatalf("restored host allocation = %d, want 60", got)
		}
	})

	t.Run("checkpoint persists allocation and guest baselines", func(t *testing.T) {
		k := &Kernel{}
		k.AccountContainerCPU(map[string]uint64{"app": 10, "side": 90}, "cgroup", 100, true, true)
		var buf bytes.Buffer
		if _, err := state.Save(context.Background(), &buf, &k.containerCPU); err != nil {
			t.Fatalf("saving CPU accounting: %v", err)
		}
		var restored containerCPUAccounting
		if _, err := state.Load(context.Background(), &buf, &restored); err != nil {
			t.Fatalf("loading CPU accounting: %v", err)
		}
		if restored.allocated["side"] != 90 || restored.guestPrev["app"] != 10 || restored.hostPrev != 100 {
			t.Fatalf("restored accounting = %+v, missing allocation or baselines", restored)
		}
	})

	t.Run("hostless restore retains pre-Event guest growth", func(t *testing.T) {
		k := &Kernel{}
		k.AccountContainerCPU(map[string]uint64{"old": 30}, "sentry", 0, false, false)
		var buf bytes.Buffer
		if _, err := state.Save(context.Background(), &buf, &k.containerCPU); err != nil {
			t.Fatalf("saving CPU accounting: %v", err)
		}
		restored := &Kernel{containerNames: map[string]string{"old": "workload"}}
		if _, err := state.Load(context.Background(), &buf, &restored.containerCPU); err != nil {
			t.Fatalf("loading CPU accounting: %v", err)
		}
		restored.afterLoad(context.Background())
		restored.RestoreContainerMapping(map[string]string{"workload": "new"})
		first := restored.AccountContainerCPU(map[string]uint64{"new": 40}, "sentry", 0, false, false)
		second := restored.AccountContainerCPU(map[string]uint64{"new": 50}, "sentry", 0, false, false)
		if first["new"] != 40 || second["new"] != 50 {
			t.Fatalf("restored guest-only allocations = %v then %v, want new=40 then 50", first, second)
		}
	})

	t.Run("host-backed restore to hostless retains comparable guest growth", func(t *testing.T) {
		k := &Kernel{}
		k.AccountContainerCPU(map[string]uint64{"old": 30}, "cgroup", 20, true, true)
		var buf bytes.Buffer
		if _, err := state.Save(context.Background(), &buf, &k.containerCPU); err != nil {
			t.Fatalf("saving CPU accounting: %v", err)
		}
		restored := &Kernel{containerNames: map[string]string{"old": "workload"}}
		if _, err := state.Load(context.Background(), &buf, &restored.containerCPU); err != nil {
			t.Fatalf("loading CPU accounting: %v", err)
		}
		restored.afterLoad(context.Background())
		restored.RestoreContainerMapping(map[string]string{"workload": "new"})
		first := restored.AccountContainerCPU(map[string]uint64{"new": 40}, "cgroup", 0, false, false)
		second := restored.AccountContainerCPU(map[string]uint64{"new": 50}, "cgroup", 0, false, false)
		if first["new"] != 30 || second["new"] != 40 {
			t.Fatalf("host-backed to hostless allocations = %v then %v, want new=30 then 40", first, second)
		}
	})

	t.Run("hostless restore rebases guest clock", func(t *testing.T) {
		k := &Kernel{}
		k.AccountContainerCPU(map[string]uint64{"app": 30}, "sentry", 0, false, false)
		k.afterLoad(context.Background())
		first := k.AccountContainerCPU(map[string]uint64{"app": 5}, "sentry", 0, false, false)
		second := k.AccountContainerCPU(map[string]uint64{"app": 15}, "sentry", 0, false, false)
		if first["app"] != 30 || second["app"] != 40 {
			t.Fatalf("restored guest-only allocations = %v then %v, want app=30 then 40", first, second)
		}
	})

	t.Run("restore can change from guest to host clock", func(t *testing.T) {
		k := &Kernel{}
		k.AccountContainerCPU(map[string]uint64{"app": 30}, "sentry", 0, false, false)
		k.afterLoad(context.Background())
		first := k.AccountContainerCPU(map[string]uint64{"app": 5}, "cgroup", 10, true, true)
		second := k.AccountContainerCPU(map[string]uint64{"app": 15}, "cgroup", 20, true, true)
		if first["app"] != 30 || second["app"] != 40 || k.containerCPU.overhead != 10 {
			t.Fatalf("restored guest-to-host allocations = %v then %v, overhead=%d; want app=30 then 40 overhead=10", first, second, k.containerCPU.overhead)
		}
	})

	t.Run("restore handles swapped IDs", func(t *testing.T) {
		k := &Kernel{containerNames: map[string]string{"a": "first", "b": "second"}}
		k.containerCPU.lifetime = map[string]uint64{"a": 10, "b": 20}
		k.RestoreContainerMapping(map[string]string{"first": "b", "second": "a"})
		got := k.ContainerCPUUsage()
		if got["a"] != 20 || got["b"] != 10 {
			t.Fatalf("swapped container lifetimes = %v, want a=20 b=10", got)
		}
	})

	t.Run("omitted idle ID keeps prior allocation", func(t *testing.T) {
		k := &Kernel{}
		k.AccountContainerCPU(map[string]uint64{"app": 10, "idle": 90}, "cgroup", 100, true, true)
		got := k.AccountContainerCPU(map[string]uint64{"app": 20}, "sentry", 110, true, true)
		if got["idle"] != 90 || got["app"] != 10 || k.containerCPU.overhead != 10 {
			t.Fatalf("allocation = %v, overhead=%d; want idle=90 app=10 overhead=10", got, k.containerCPU.overhead)
		}
	})

	t.Run("source switch and restore preserve allocations", func(t *testing.T) {
		k := &Kernel{}
		k.AccountContainerCPU(map[string]uint64{"app": 10}, "cgroup", 100, true, true)
		got := k.AccountContainerCPU(map[string]uint64{"app": 20}, "sentry", 120, true, true)
		if got["app"] != 100 || k.containerCPU.overhead != 20 {
			t.Fatalf("source switch = %v, overhead=%d; want app=100 overhead=20", got, k.containerCPU.overhead)
		}
		k.afterLoad(context.Background())
		got = k.AccountContainerCPU(map[string]uint64{"app": 30}, "sentry", 5, true, true)
		if got["app"] != 100 || k.containerCPU.overhead != 25 {
			t.Fatalf("restore = %v, overhead=%d; want app=100 overhead=25", got, k.containerCPU.overhead)
		}
	})
}

func TestContainerCPUUnreadableCgroup(t *testing.T) {
	for _, host := range []bool{false, true} {
		name := "hostless"
		if host {
			name = "host-backed"
		}
		t.Run(name, func(t *testing.T) {
			k := &Kernel{}
			k.containerCPU.lifetime = map[string]uint64{"app": 10, "side": 10}
			first := k.ContainerCPUUsageWithFallback(map[string]uint64{"app": 1000, "side": 1000}, nil)
			k.AccountContainerCPU(first, "cgroup", 2000, true, host)
			failed := k.ContainerCPUUsageWithFallback(map[string]uint64{"side": 1010}, []string{"app"})
			if failed["app"] != 1000 {
				t.Errorf("unreadable cgroup snapshot = %v, want app=1000", failed)
			}
			got := k.AccountContainerCPU(failed, "cgroup", 2010, true, host)
			if got["app"] != 1000 || got["side"] != 1010 {
				t.Errorf("failed-read allocation = %v, want app=1000 side=1010", got)
			}
			recovered := k.ContainerCPUUsageWithFallback(map[string]uint64{"app": 1010, "side": 1020}, nil)
			got = k.AccountContainerCPU(recovered, "cgroup", 2030, true, host)
			if got["app"] != 1010 || got["side"] != 1020 {
				t.Errorf("recovery allocation = %v, want app=1010 side=1020", got)
			}
		})
	}
}

func TestContainerCPUAlwaysSentryFallback(t *testing.T) {
	k := &Kernel{}
	k.containerCPU.lifetime = map[string]uint64{"pause": 1}
	first := k.ContainerCPUUsageWithFallback(make(map[string]uint64), []string{"pause"})
	k.AccountContainerCPU(first, "cgroup", 0, false, false)
	k.containerCPU.lifetime["pause"] = 2
	second := k.ContainerCPUUsageWithFallback(make(map[string]uint64), []string{"pause"})
	got := k.AccountContainerCPU(second, "cgroup", 0, false, false)
	if got["pause"] != 2 {
		t.Fatalf("sentry-only container stopped accruing CPU: %v, want pause=2", got)
	}
}

func TestContainerCPUFirstCgroupReadRebasesSentry(t *testing.T) {
	k := &Kernel{}
	k.containerCPU.lifetime = map[string]uint64{"app": 10}
	first := k.ContainerCPUUsageWithFallback(make(map[string]uint64), []string{"app"})
	k.AccountContainerCPU(first, "cgroup", 0, false, false)
	for _, sample := range []struct{ value, want uint64 }{{1000, 10}, {1010, 20}} {
		guest := k.ContainerCPUUsageWithFallback(map[string]uint64{"app": sample.value}, nil)
		if got := k.AccountContainerCPU(guest, "cgroup", 0, false, false)["app"]; got != sample.want {
			t.Errorf("cgroup=%d allocated=%d, want %d", sample.value, got, sample.want)
		}
	}
}

func TestContainerCPUFallbackAfterRestoreAndRetirement(t *testing.T) {
	k := &Kernel{containerNames: map[string]string{"old": "workload"}}
	k.containerCPU.lifetime = map[string]uint64{"old": 10}
	guest := k.ContainerCPUUsageWithFallback(map[string]uint64{"old": 1000}, nil)
	k.AccountContainerCPU(guest, "cgroup", 0, false, false)
	var buf bytes.Buffer
	if _, err := state.Save(context.Background(), &buf, &k.containerCPU); err != nil {
		t.Fatal(err)
	}
	restored := &Kernel{containerNames: k.containerNames}
	if _, err := state.Load(context.Background(), &buf, &restored.containerCPU); err != nil {
		t.Fatal(err)
	}
	restored.afterLoad(context.Background())
	restored.RestoreContainerMapping(map[string]string{"workload": "new"})
	guest = restored.ContainerCPUUsageWithFallback(make(map[string]uint64), []string{"new"})
	if guest["new"] != 1000 {
		t.Errorf("restored cgroup fallback = %v, want new=1000", guest)
	}
	restored.RetireContainerCPU("new")
	restored.containerCPU.lifetime["new"] = 7
	guest = restored.ContainerCPUUsageWithFallback(make(map[string]uint64), []string{"new"})
	if guest["new"] != 7 {
		t.Errorf("retired cgroup history leaked into a new lifetime: %v, want new=7", guest)
	}
}

func TestContainerCPURetirementIncludesUnallocatedCgroupSample(t *testing.T) {
	k := &Kernel{}
	k.containerCPU.lifetime = map[string]uint64{"old": 10}
	guest := k.ContainerCPUUsageWithFallback(map[string]uint64{"old": 50, "app": 50}, nil)
	k.AccountContainerCPU(guest, "cgroup", 0, false, true)
	k.RetireContainerCPU("old")
	got := k.AccountContainerCPU(map[string]uint64{"app": 50}, "cgroup", 100, true, true)
	if got["app"] != 50 || k.containerCPU.retiredAllocated != 50 {
		t.Fatalf("allocation=%v retired=%d, want app=50 retired=50", got, k.containerCPU.retiredAllocated)
	}
}

func TestContainerCgroupIDs(t *testing.T) {
	k := &Kernel{containerNames: make(map[string]string)}
	k.RegisterContainerName("old", "workload")
	if err := k.RegisterContainerCgroup("old"); err != nil {
		t.Fatal(err)
	}
	k.RestoreContainerMapping(map[string]string{"workload": "new"})
	k.RestoreContainerMapping(map[string]string{"workload": "newer"})
	if got, ok := k.ContainerCgroupID("newer"); !ok || got != "old" {
		t.Fatalf("restored cgroup = %q, %t; want old, true", got, ok)
	}
	if _, ok := k.ContainerCgroupID("old"); ok {
		t.Fatal("old runtime ID still owns the cgroup")
	}
	if err := k.RegisterContainerCgroup("old"); err == nil {
		t.Fatal("new container reused a live restored cgroup directory")
	}
	k.UnregisterContainerCgroup("newer")
	if err := k.RegisterContainerCgroup("old"); err != nil {
		t.Fatalf("reusing a retired cgroup directory: %v", err)
	}

	k = &Kernel{containerNames: map[string]string{"a": "first", "b": "second"}}
	for _, id := range []string{"a", "b"} {
		if err := k.RegisterContainerCgroup(id); err != nil {
			t.Fatal(err)
		}
	}
	k.RestoreContainerMapping(map[string]string{"first": "b", "second": "a"})
	for id, want := range map[string]string{"a": "b", "b": "a"} {
		if got, ok := k.ContainerCgroupID(id); !ok || got != want {
			t.Errorf("swapped cgroup for %q = %q, %t; want %q, true", id, got, ok, want)
		}
	}
	if _, ok := k.ContainerCgroupID("without-cgroup"); ok {
		t.Fatal("container without a cgroup owns a directory")
	}
}

func TestContainerCPUReusedCgroup(t *testing.T) {
	for _, host := range []bool{false, true} {
		name := "hostless"
		if host {
			name = "host"
		}
		t.Run(name, func(t *testing.T) {
			k := &Kernel{}
			k.containerCPUMu.Lock()
			k.containerCPU.lifetime = map[string]uint64{"reused": 520, "peer": 80}
			k.containerCPU.taskTotal = 600
			k.containerCPUMu.Unlock()
			guest := k.ContainerCPUUsageWithFallback(map[string]uint64{"reused": 520, "peer": 80}, nil)
			k.AccountContainerCPU(guest, "cgroup", 600, true, host)
			k.RetireContainerCPU("reused")
			k.SetContainerCPUFromTasks("reused", true)

			check := func(raw, hostCPU, want uint64, missing bool) {
				t.Helper()
				guest := map[string]uint64{"peer": 100}
				var unreadable []string
				if missing {
					unreadable = []string{"reused"}
				} else {
					guest["reused"] = raw
				}
				k.containerCPUMu.Lock()
				k.containerCPU.taskTotal = hostCPU
				k.containerCPUMu.Unlock()
				guest = k.ContainerCPUUsageWithFallback(guest, unreadable)
				if guest["reused"] != want {
					t.Fatalf("replacement guest CPU = %d, want %d (retained cgroup=%d)", guest["reused"], want, raw)
				}
				allocated := k.AccountContainerCPU(guest, "cgroup", hostCPU, true, host)
				if allocated["reused"] != want || allocated["peer"] != 100 {
					t.Fatalf("allocation = %v, want reused=%d peer=100", allocated, want)
				}
			}
			check(540, 620, 0, false)
			// Own and foreign CPU arrive in the same host observation window.
			k.containerCPUMu.Lock()
			k.containerCPU.lifetime["reused"] = 3
			k.containerCPUMu.Unlock()
			check(573, 653, 3, false)
			// Foreign tasks can continue burning CPU while the replacement is idle.
			check(603, 683, 3, false)
			k.containerCPUMu.Lock()
			k.containerCPU.lifetime["reused"] = 10
			k.containerCPUMu.Unlock()
			check(610, 690, 10, false)
			check(0, 690, 10, true)
			k.containerCPUMu.Lock()
			retired := k.containerCPU.retiredAllocated
			k.containerCPUMu.Unlock()
			if retired != 520 {
				t.Errorf("retired allocation = %d, want 520", retired)
			}
		})
	}
}

func TestContainerCPUReusedCgroupRestore(t *testing.T) {
	k := &Kernel{containerNames: map[string]string{"old": "workload"}}
	k.SetContainerCPUFromTasks("old", true)
	k.containerCPU.lifetime = map[string]uint64{"old": 7}
	guest := k.ContainerCPUUsageWithFallback(map[string]uint64{"old": 540}, nil)
	k.AccountContainerCPU(guest, "cgroup", 0, false, false)
	var buf bytes.Buffer
	if _, err := state.Save(context.Background(), &buf, &k.containerCPU); err != nil {
		t.Fatal(err)
	}
	restored := &Kernel{containerNames: k.containerNames}
	if _, err := state.Load(context.Background(), &buf, &restored.containerCPU); err != nil {
		t.Fatal(err)
	}
	restored.afterLoad(context.Background())
	restored.RestoreContainerMapping(map[string]string{"workload": "new"})
	guest = restored.ContainerCPUUsageWithFallback(map[string]uint64{"new": 900}, nil)
	if guest["new"] != 7 {
		t.Fatalf("restored replacement CPU = %v, want new=7", guest)
	}
	if got := restored.AccountContainerCPU(guest, "cgroup", 0, false, false)["new"]; got != 7 {
		t.Fatalf("restored allocation = %d, want 7", got)
	}
	restored.containerCPU.lifetime["new"] = 12
	guest = restored.ContainerCPUUsageWithFallback(map[string]uint64{"new": 1200}, nil)
	if got := restored.AccountContainerCPU(guest, "cgroup", 0, false, false)["new"]; got != 12 {
		t.Fatalf("replacement's own CPU stopped growing after restore: %d, want 12", got)
	}
	restored.RetireContainerCPU("new")
	guest = restored.ContainerCPUUsageWithFallback(map[string]uint64{"new": 15}, nil)
	if guest["new"] != 15 {
		t.Fatalf("new lifetime kept the previous source policy: %v, want new=15", guest)
	}
}

func TestContainerCPUReusedCgroupFirstHostSample(t *testing.T) {
	k := &Kernel{}
	k.containerCPU.lifetime = map[string]uint64{"old": 520, "peer": 80}
	k.RetireContainerCPU("old")
	k.SetContainerCPUFromTasks("old", true)
	k.containerCPU.lifetime["old"] = 3
	k.containerCPU.taskTotal = 633
	guest := k.ContainerCPUUsageWithFallback(map[string]uint64{"old": 553, "peer": 80}, nil)
	got := k.AccountContainerCPU(guest, "cgroup", 633, true, true)
	if got["old"] != 3 || got["peer"] != 80 || k.containerCPU.retiredAllocated != 520 || k.containerCPU.overhead != 30 {
		t.Fatalf("first host allocation=%v retired=%d overhead=%d, want old=3 peer=80 retired=520 overhead=30", got, k.containerCPU.retiredAllocated, k.containerCPU.overhead)
	}
}

func TestContainerCPUReusedCgroupHostReadGaps(t *testing.T) {
	for _, gap := range []string{"zero", "invalid", "stale", "zero source change"} {
		t.Run(gap, func(t *testing.T) {
			k := &Kernel{}
			k.containerCPU.lifetime = map[string]uint64{"app": 10}
			k.containerCPU.taskTotal = 10
			k.SetContainerCPUFromTasks("app", true)
			k.AccountContainerCPU(map[string]uint64{"app": 10}, "cgroup", 10, true, true)
			// Leave room below the task-clock ceiling so it cannot hide a
			// denominator that forgets foreign CPU during the read gap.
			k.containerCPU.lifetime["app"] = 20
			k.containerCPU.taskTotal = 20
			if got := k.AccountContainerCPU(map[string]uint64{"app": 20}, "cgroup", 15, true, true)["app"]; got != 15 {
				t.Fatalf("initial skewed allocation=%d, want 15", got)
			}
			k.containerCPU.taskTotal = 50
			host, valid := uint64(15), true
			switch gap {
			case "invalid":
				host, valid = 0, false
			case "stale":
				host = 14
			}
			source := "cgroup"
			if gap == "zero source change" {
				source = "sentry"
			}
			k.AccountContainerCPU(map[string]uint64{"app": 20}, source, host, valid, true)
			k.containerCPU.lifetime["app"] = 23
			k.containerCPU.taskTotal = 53
			got := k.AccountContainerCPU(map[string]uint64{"app": 23}, source, 48, true, true)
			if got["app"] != 18 || k.containerCPU.overhead != 30 {
				t.Fatalf("after %s host read allocation=%v overhead=%d, want app=18 overhead=30", gap, got, k.containerCPU.overhead)
			}
		})
	}
}

func TestContainerCPUReusedCgroupRefreshesTaskSample(t *testing.T) {
	k := &Kernel{}
	k.SetContainerCPUFromTasks("app", true)
	k.containerCPU.lifetime = map[string]uint64{"app": 3}
	k.containerCPU.taskTotal = 3
	guest := k.ContainerCPUUsageWithFallback(map[string]uint64{"app": 500}, nil)
	// The ticker can run after guest selection but before host allocation.
	k.containerCPU.lifetime["app"] = 5
	k.containerCPU.taskTotal = 5
	first := k.AccountContainerCPU(guest, "cgroup", 5, true, true)
	if guest["app"] != 5 || first["app"] != 5 {
		t.Fatalf("incoherent task sample: guest=%v allocation=%v, want app=5", guest, first)
	}
	k.containerCPU.taskTotal = 35
	guest = k.ContainerCPUUsageWithFallback(map[string]uint64{"app": 530}, nil)
	if got := k.AccountContainerCPU(guest, "cgroup", 35, true, true)["app"]; got != 5 {
		t.Fatalf("idle replacement received the next foreign host interval: %d, want 5", got)
	}
}

func TestContainerCPUFreshCgroupClearsTaskPolicy(t *testing.T) {
	k := &Kernel{}
	k.SetContainerCPUFromTasks("app", true)
	k.SetContainerCPUFromTasks("app", false)
	if len(k.containerCPU.taskOnly) != 0 {
		t.Fatal("fresh cgroup retained the failed attempt's task-only policy")
	}
	guest := k.ContainerCPUUsageWithFallback(map[string]uint64{"app": 10}, nil)
	k.containerCPU.taskTotal = 100
	if got := k.AccountContainerCPU(guest, "cgroup", 100, true, true)["app"]; got != 100 {
		t.Fatalf("fresh cgroup host allocation=%d, want unchanged cgroup allocation 100", got)
	}
}

func TestContainerCPUIgnoresReapedTaskTick(t *testing.T) {
	k := &Kernel{}
	old := &Task{containerID: "reused"}
	old.gostate.Store(uint64(TaskGoroutineRunningSys))
	old.exitState.Store(uint32(TaskExitDead))
	k.RetireContainerCPU("reused")
	k.containerCPUMu.Lock()
	k.accountTaskContainerCPU(old)
	k.containerCPUMu.Unlock()
	if got := k.ContainerCPUUsage()["reused"]; got != 0 || k.containerCPU.taskTotal != 0 {
		t.Fatalf("reaped task charged after retirement: lifetime=%d total=%d", got, k.containerCPU.taskTotal)
	}
	live := &Task{containerID: "reused"}
	live.gostate.Store(uint64(TaskGoroutineRunningSys))
	k.containerCPUMu.Lock()
	k.accountTaskContainerCPU(live)
	k.containerCPUMu.Unlock()
	want := uint64(linux.ClockTick.Nanoseconds())
	if got := k.ContainerCPUUsage()["reused"]; got != want || k.containerCPU.taskTotal != want {
		t.Fatalf("live replacement tick: lifetime=%d total=%d, want %d", got, k.containerCPU.taskTotal, want)
	}
}

func TestContainerCPUReusedCgroupHostRestore(t *testing.T) {
	k := &Kernel{containerNames: map[string]string{"old": "workload"}}
	k.SetContainerCPUFromTasks("old", true)
	k.containerCPU.lifetime = map[string]uint64{"old": 10}
	k.containerCPU.taskTotal = 10
	k.AccountContainerCPU(map[string]uint64{"old": 10}, "cgroup", 10, true, true)
	var buf bytes.Buffer
	if _, err := state.Save(context.Background(), &buf, &k.containerCPU); err != nil {
		t.Fatal(err)
	}
	restored := &Kernel{containerNames: k.containerNames}
	if _, err := state.Load(context.Background(), &buf, &restored.containerCPU); err != nil {
		t.Fatal(err)
	}
	if restored.containerCPU.taskTotal != 10 || restored.containerCPU.taskPrev != 10 {
		t.Fatalf("task clocks did not survive checkpoint: total=%d previous=%d", restored.containerCPU.taskTotal, restored.containerCPU.taskPrev)
	}
	restored.afterLoad(context.Background())
	restored.RestoreContainerMapping(map[string]string{"workload": "new"})
	restored.containerCPU.lifetime["new"] = 13
	restored.containerCPU.taskTotal = 43
	guest := restored.ContainerCPUUsageWithFallback(map[string]uint64{"new": 900}, nil)
	if got := restored.AccountContainerCPU(guest, "cgroup", 5, true, true)["new"]; got != 10 {
		t.Fatalf("restore changed old allocation: %d, want 10", got)
	}
	restored.containerCPU.lifetime["new"] = 16
	restored.containerCPU.taskTotal = 76
	guest = restored.ContainerCPUUsageWithFallback(map[string]uint64{"new": 1000}, nil)
	got := restored.AccountContainerCPU(guest, "cgroup", 38, true, true)
	if got["new"] != 13 || restored.containerCPU.overhead != 35 {
		t.Fatalf("post-restore mixed interval allocation=%v overhead=%d, want new=13 overhead=35", got, restored.containerCPU.overhead)
	}
}

func TestContainerCPUReusedCgroupPreservesLargerGuestWeight(t *testing.T) {
	k := &Kernel{}
	k.SetContainerCPUFromTasks("app", true)
	k.containerCPU.lifetime = map[string]uint64{"app": 3}
	k.containerCPU.taskTotal = 3
	guest := k.ContainerCPUUsageWithFallback(map[string]uint64{"app": 500, "peer": 30}, nil)
	got := k.AccountContainerCPU(guest, "cgroup", 33, true, true)
	if got["app"] != 3 || got["peer"] != 30 {
		t.Fatalf("guest weight was replaced by the smaller task clock: %v, want app=3 peer=30", got)
	}
}

func TestContainerCPUReusedCgroupRetainsOwnCPUAcrossSourceChange(t *testing.T) {
	for _, host := range []bool{false, true} {
		for _, zero := range []bool{false, true} {
			k := &Kernel{}
			k.SetContainerCPUFromTasks("app", true)
			k.containerCPU.lifetime = map[string]uint64{"app": 10}
			k.containerCPU.taskTotal = 10
			k.AccountContainerCPU(map[string]uint64{"app": 10}, "cgroup", 10, true, host)
			k.containerCPU.lifetime["app"] = 13
			k.containerCPU.taskTotal = 43
			hostCPU := uint64(43)
			if zero {
				hostCPU = 10
			}
			k.AccountContainerCPU(map[string]uint64{"app": 13}, "sentry", hostCPU, true, host)
			got := k.AccountContainerCPU(map[string]uint64{"app": 13}, "sentry", 43, true, host)
			if got["app"] != 13 {
				t.Fatalf("host=%t zero=%t lost own CPU across source change: %v, want app=13", host, zero, got)
			}
		}
	}
}

func TestContainerCPUReusedCgroupHostSampleSkew(t *testing.T) {
	k := &Kernel{}
	k.SetContainerCPUFromTasks("app", true)
	k.containerCPU.lifetime = map[string]uint64{"app": 10}
	k.containerCPU.taskTotal = 10
	k.AccountContainerCPU(map[string]uint64{"app": 10}, "cgroup", 10, true, true)
	// Host sees own +10 before the guest snapshot also sees foreign +90.
	k.containerCPU.lifetime["app"] = 20
	k.containerCPU.taskTotal = 110
	first := k.AccountContainerCPU(map[string]uint64{"app": 20}, "cgroup", 20, true, true)
	if first["app"] != 11 {
		t.Fatalf("first skewed sample=%v, want app=11", first)
	}
	// The next host sample catches up while the replacement uses another +10.
	k.containerCPU.lifetime["app"] = 30
	k.containerCPU.taskTotal = 120
	second := k.AccountContainerCPU(map[string]uint64{"app": 30}, "cgroup", 120, true, true)
	if second["app"] != 30 {
		t.Fatalf("second skewed sample=%v, want app=30", second)
	}
}

func TestContainerCPUReusedCgroupDoesNotRepayIdleTasks(t *testing.T) {
	for _, visiblePeer := range []bool{false, true} {
		name := "migrated peer"
		if visiblePeer {
			name = "visible peer"
		}
		t.Run(name, func(t *testing.T) {
			k := &Kernel{}
			k.SetContainerCPUFromTasks("app", true)
			k.containerCPU.lifetime = map[string]uint64{"app": 10}
			k.containerCPU.taskTotal = 10
			k.AccountContainerCPU(map[string]uint64{"app": 10, "peer": 0}, "cgroup", 10, true, true)
			// The task clock can lead the host clock, leaving CPU unallocated.
			k.containerCPU.lifetime["app"] = 20
			k.containerCPU.taskTotal = 20
			first := k.AccountContainerCPU(map[string]uint64{"app": 20, "peer": 0}, "cgroup", 15, true, true)
			if first["app"] != 15 {
				t.Fatalf("first allocation=%v, want app=15", first)
			}
			// Only the peer runs in the next interval. Outstanding task CPU
			// is a cumulative ceiling, not a weight for this idle interval.
			k.containerCPU.taskTotal = 50
			peer := uint64(0)
			if visiblePeer {
				peer = 30
			}
			second := k.AccountContainerCPU(map[string]uint64{"app": 20, "peer": peer}, "cgroup", 45, true, true)
			if second["app"] != 15 || second["peer"] != peer {
				t.Fatalf("idle allocation=%v, want app=15 peer=%d", second, peer)
			}
			if got, want := k.containerCPU.overhead, uint64(30)-peer; got != want {
				t.Fatalf("overhead=%d, want %d", got, want)
			}
		})
	}
}

func TestContainerCPUReusedCgroupCapsFirstHostSample(t *testing.T) {
	k := &Kernel{}
	k.RetireContainerCPU("app")
	k.SetContainerCPUFromTasks("app", true)
	k.containerCPU.lifetime = map[string]uint64{"app": 10}
	k.containerCPU.taskTotal = 10
	// The old instance used host CPU without being observed by the task ticker.
	guest := k.ContainerCPUUsageWithFallback(map[string]uint64{"app": 15}, nil)
	got := k.AccountContainerCPU(guest, "cgroup", 15, true, true)
	if got["app"] != 10 || k.containerCPU.overhead != 5 {
		t.Fatalf("replacement inherited prior host CPU: allocation=%v overhead=%d, want app=10 overhead=5", got, k.containerCPU.overhead)
	}
}

func TestContainerCPUCommonTaskOwnership(t *testing.T) {
	for name, host := range map[string]bool{"hostless": false, "host": true} {
		t.Run(name, func(t *testing.T) {
			k := &Kernel{}
			k.SetContainerCPUFromTasks("reused", true)
			k.containerCPUMu.Lock()
			k.containerCPU.lifetime = map[string]uint64{"reused": 100, "peer": 50}
			k.containerCPU.taskTotal = 150
			k.containerCPUMu.Unlock()
			k.AccountContainerCPU(map[string]uint64{"reused": 100, "peer": 50}, ContainerCPUSourceTasks, 150, true, host)
			// The replacement runs in the peer's cgroup, then the peer runs
			// in the replacement's. Physical counters cannot identify owners.
			for _, sample := range []struct {
				reused, peer, physicalReused, physicalPeer uint64
			}{
				{130, 50, 100, 80},
				{130, 70, 120, 80},
			} {
				k.containerCPUMu.Lock()
				k.containerCPU.lifetime["reused"] = sample.reused
				k.containerCPU.lifetime["peer"] = sample.peer
				k.containerCPU.taskTotal = sample.reused + sample.peer
				k.containerCPUMu.Unlock()
				guest := map[string]uint64{"reused": sample.physicalReused, "peer": sample.physicalPeer}
				got := k.AccountContainerCPU(guest, ContainerCPUSourceTasks, sample.reused+sample.peer, true, host)
				if got["reused"] != sample.reused || got["peer"] != sample.peer || guest["reused"] != sample.reused || guest["peer"] != sample.peer {
					t.Fatalf("overlapping physical clocks changed ownership: guest=%v allocated=%v, want reused=%d peer=%d", guest, got, sample.reused, sample.peer)
				}
			}
			k.RetireContainerCPU("reused")
			k.containerCPUMu.Lock()
			k.containerCPU.lifetime["peer"] = 80
			k.containerCPU.taskTotal = 210
			k.containerCPUMu.Unlock()
			guest := map[string]uint64{"peer": 110}
			got := k.AccountContainerCPU(guest, ContainerCPUSourceTasks, 210, true, host)
			if got["peer"] != 80 || guest["peer"] != 80 {
				t.Fatalf("retiring reused CID changed surviving owner's clock: %v, want peer=80", got)
			}
		})
	}
}

func TestContainerCPUReusedCgroupRestoreToHostless(t *testing.T) {
	for name, mode := range map[string]struct {
		before, after string
		peer          uint64
	}{
		"common task source": {ContainerCPUSourceTasks, ContainerCPUSourceTasks, 100},
		"same source":        {"cgroup", "cgroup", 100},
		"changed source":     {"cgroup", "sentry", 100},
		"decreased peer":     {"cgroup", "cgroup", 50},
	} {
		t.Run(name, func(t *testing.T) {
			for first, growth := range map[string]uint64{"idle": 0, "already advanced": 10} {
				t.Run(first, func(t *testing.T) {
					k := &Kernel{containerNames: map[string]string{"old": "workload"}}
					k.SetContainerCPUFromTasks("old", true)
					k.containerCPUMu.Lock()
					k.containerCPU.lifetime = map[string]uint64{"old": 200, "peer": 100}
					k.containerCPU.taskTotal = 300
					k.containerCPUMu.Unlock()
					if got := k.AccountContainerCPU(map[string]uint64{"old": 200, "peer": 100}, mode.before, 225, true, true)["old"]; got != 150 {
						t.Fatalf("saved host allocation = %d, want 150", got)
					}
					var buf bytes.Buffer
					k.containerCPUMu.Lock()
					_, err := state.Save(context.Background(), &buf, &k.containerCPU)
					k.containerCPUMu.Unlock()
					if err != nil {
						t.Fatal(err)
					}
					restored := &Kernel{containerNames: k.containerNames}
					restored.containerCPUMu.Lock()
					_, err = state.Load(context.Background(), &buf, &restored.containerCPU)
					restored.containerCPUMu.Unlock()
					if err != nil {
						t.Fatal(err)
					}
					restored.afterLoad(context.Background())
					restored.RestoreContainerMapping(map[string]string{"workload": "new"})
					for _, delta := range []uint64{growth, growth + 10, growth + 10} {
						restored.containerCPUMu.Lock()
						restored.containerCPU.lifetime["new"] = 200 + delta
						restored.containerCPU.taskTotal = 300 + delta
						restored.containerCPUMu.Unlock()
						guest := map[string]uint64{"new": 9000, "peer": mode.peer}
						got := restored.AccountContainerCPU(guest, mode.after, 0, false, false)
						if got["new"] != 150+delta || guest["new"] != 200+delta {
							t.Fatalf("restore invented or lost CPU: guest=%v allocated=%v, want guest=%d allocated=%d", guest, got, 200+delta, 150+delta)
						}
					}
				})
			}
		})
	}
}
