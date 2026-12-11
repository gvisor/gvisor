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
	"fmt"
	"maps"
	"reflect"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/state"
)

// +checklocks:k.containerCPUMu
func (k *Kernel) fillContainerCPUUsageForTest(guest map[string]uint64) {
	for id := range guest {
		guest[id] = k.containerCPU.lifetime(id)
	}
}

// +checklocks:k.containerCPUMu
func (k *Kernel) accountContainerCPULocked(guest map[string]uint64, host uint64, valid, configured bool, now time.Time) {
	k.fillContainerCPUUsageForTest(guest)
	k.accountContainerCPUWithPolicyLocked(guest, host, valid, configured, now, false)
}

func (k *Kernel) accountContainerCPUAt(guest map[string]uint64, host uint64, hostValid, hostConfigured bool, now time.Time) map[string]uint64 {
	k.containerCPUMu.Lock()
	defer k.containerCPUMu.Unlock()
	k.accountContainerCPULocked(guest, host, hostValid, hostConfigured, now)
	return k.containerCPU.currentAllocations(guest)
}

func (a *containerCPUAccounting) currentAllocations(guest map[string]uint64) map[string]uint64 {
	result := make(map[string]uint64, len(a.allocated)+len(guest))
	for id, value := range a.allocated {
		result[id] = value
	}
	for id := range guest {
		if _, ok := result[id]; !ok {
			result[id] = 0
		}
	}
	return result
}

func TestContainerCgroupIDs(t *testing.T) {
	k := &Kernel{containerNames: make(map[string]string)}
	k.RegisterContainerName("old", "workload")
	if err := k.RegisterContainerCgroup("old", CgroupCtrls...); err != nil {
		t.Fatal(err)
	}
	if err := k.RestoreContainerMapping(map[string]string{"workload": "new"}); err != nil {
		t.Fatal(err)
	}
	if err := k.RestoreContainerMapping(map[string]string{"workload": "newer"}); err != nil {
		t.Fatal(err)
	}
	if got, ok := k.ContainerCgroupID("newer"); !ok || got != "old" {
		t.Fatalf("restored cgroup = %q, %t; want old, true", got, ok)
	}
	if _, ok := k.ContainerCgroupID("old"); ok {
		t.Fatal("old runtime ID still owns the cgroup")
	}
	if id, mapped := k.ContainerCgroupIDsForExec("newer", CgroupControllerCPUAcct); !reflect.DeepEqual(id, []string{"old"}) || !mapped {
		t.Fatalf("restored exec path = %v, mapped=%t; want old, true", id, mapped)
	}
	if id, mapped := k.ContainerCgroupIDsForExec("old", CgroupControllerCPUAcct); len(id) != 0 || mapped {
		t.Fatalf("mapless exec reused foreign physical path %v, mapped=%t", id, mapped)
	}
	if err := k.RegisterContainerCgroup("old", CgroupCtrls...); err == nil {
		t.Fatal("new container reused a live restored cgroup directory")
	}
	k.UnregisterContainerCgroup("newer")
	if id, mapped := k.ContainerCgroupIDsForExec("old", CgroupControllerCPUAcct); !reflect.DeepEqual(id, []string{"old"}) || mapped {
		t.Fatalf("unreserved exec candidate = %v, mapped=%t; want old, false", id, mapped)
	}
	if err := k.RegisterContainerCgroup("old", CgroupCtrls...); err != nil {
		t.Fatalf("reusing a retired cgroup directory: %v", err)
	}

	k = &Kernel{containerNames: map[string]string{"a": "first", "b": "second"}}
	for _, id := range []string{"a", "b"} {
		if err := k.RegisterContainerCgroup(id, CgroupCtrls...); err != nil {
			t.Fatal(err)
		}
	}
	if err := k.RestoreContainerMapping(map[string]string{"first": "b", "second": "a"}); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"a": "b", "b": "a"} {
		if got, ok := k.ContainerCgroupID(id); !ok || got != want {
			t.Errorf("swapped cgroup for %q = %q, %t; want %q, true", id, got, ok, want)
		}
	}
	if _, ok := k.ContainerCgroupID("without-cgroup"); ok {
		t.Fatal("container without a cgroup owns a directory")
	}
}

func TestContainerCgroupV1Provenance(t *testing.T) {
	for _, runtimeV1 := range []bool{false, true} {
		t.Run(fmt.Sprintf("runtimeV1=%t", runtimeV1), func(t *testing.T) {
			k := &Kernel{containerNames: make(map[string]string)}
			k.RegisterContainerName("old", "workload")
			var controllers []CgroupControllerType
			if runtimeV1 {
				controllers = []CgroupControllerType{CgroupControllerCPUAcct}
			}
			if err := k.RegisterContainerCgroup("old", controllers...); err != nil {
				t.Fatal(err)
			}
			if k.ContainerCgroupV1Matches("old", CgroupControllerCPUAcct, InvalidCgroupID) {
				t.Fatal("an unrecorded runtime group authorized attachment")
			}
			if err := k.SetContainerCgroupV1ID("old", CgroupControllerCPUAcct, 42); (err == nil) != runtimeV1 {
				t.Fatalf("recording runtime identity: %v, runtimeV1=%t", err, runtimeV1)
			}
			if err := k.SetContainerCgroupV1ID("old", CgroupControllerCPUAcct, InvalidCgroupID); err == nil {
				t.Fatal("invalid group identity accepted")
			}
			for _, cid := range []string{"new", "newer"} {
				if err := k.RestoreContainerMapping(map[string]string{"workload": cid}); err != nil {
					t.Fatal(err)
				}
			}
			for _, ctrl := range CgroupCtrls {
				ids, mapped := k.ContainerCgroupIDsForExec("newer", ctrl)
				wantMapped := runtimeV1 && ctrl == CgroupControllerCPUAcct
				wantIDs := []string{"old", "newer"}
				if wantMapped {
					wantIDs = wantIDs[:1]
				}
				if mapped != wantMapped || !reflect.DeepEqual(ids, wantIDs) {
					t.Errorf("controller=%s ids=%v mapped=%t, want %v/%t", ctrl, ids, mapped, wantIDs, wantMapped)
				}
			}
			if got := k.ContainerCgroupV1Matches("newer", CgroupControllerCPUAcct, 42); got != runtimeV1 {
				t.Fatalf("restored identity match=%t, want %t", got, runtimeV1)
			}
			if k.ContainerCgroupV1Matches("newer", CgroupControllerCPUAcct, 43) || k.ContainerCgroupV1Matches("newer", CgroupControllerMemory, 42) {
				t.Fatal("a replacement or different controller inherited runtime authority")
			}
			var saved bytes.Buffer
			k.extMu.Lock()
			_, err := state.Save(context.Background(), &saved, &k.containerCgroupV1)
			k.extMu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			k.extMu.Lock()
			k.containerCgroupV1 = nil
			_, err = state.Load(context.Background(), &saved, &k.containerCgroupV1)
			k.extMu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			if got := k.ContainerCgroupV1Matches("newer", CgroupControllerCPUAcct, 42); got != runtimeV1 {
				t.Fatalf("saved identity match=%t, want %t", got, runtimeV1)
			}
			k.UnregisterContainerCgroup("newer")
			if k.ContainerCgroupV1Matches("newer", CgroupControllerCPUAcct, 42) {
				t.Fatal("cleanup retained runtime group identity")
			}
			if _, mapped := k.ContainerCgroupIDsForExec("newer", CgroupControllerCPUAcct); mapped {
				t.Fatal("cleanup retained runtime v1 authority")
			}
		})
	}
}

func TestCgroupIDsStopAtExhaustion(t *testing.T) {
	r := &CgroupRegistry{}
	r.lastCgroupID.Store(^uint32(0) - 1)
	if id, err := r.NextCgroupID(); err != nil || id != ^uint32(0) {
		t.Fatalf("last valid cgroup ID = %d, %v", id, err)
	}
	for range 3 {
		if id, err := r.NextCgroupID(); err == nil || id != InvalidCgroupID {
			t.Fatalf("exhausted cgroup ID = %d, %v", id, err)
		}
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
	k.containerCPUMu.Lock()
	got, total := k.containerCPU.lifetime("reused"), k.containerCPU.taskTotal
	k.containerCPUMu.Unlock()
	if got != 0 || total != 0 {
		t.Fatalf("reaped task charged after retirement: lifetime=%d total=%d", got, total)
	}
	k.RegisterContainerCPU("reused")
	owner, err := k.ContainerCPUOwner("reused")
	if err != nil {
		t.Fatal(err)
	}
	live := &Task{containerID: "reused", containerCPUOwner: owner}
	live.gostate.Store(uint64(TaskGoroutineRunningSys))
	k.containerCPUMu.Lock()
	k.accountTaskContainerCPU(live)
	k.containerCPUMu.Unlock()
	want := uint64(linux.ClockTick.Nanoseconds())
	k.containerCPUMu.Lock()
	got, total = k.containerCPU.lifetime("reused"), k.containerCPU.taskTotal
	k.containerCPUMu.Unlock()
	if got != want || total != want {
		t.Fatalf("live replacement tick: lifetime=%d total=%d, want %d", got, total, want)
	}
}

func TestContainerCPUCommonTaskOwnership(t *testing.T) {
	for name, host := range map[string]bool{"hostless": false, "host": true} {
		t.Run(name, func(t *testing.T) {
			k := &Kernel{}

			k.containerCPUMu.Lock()
			k.registerContainerCPUOwnerLocked("reused").lifetime = 100
			k.registerContainerCPUOwnerLocked("peer").lifetime = 50
			k.containerCPU.taskTotal = 150
			k.containerCPUMu.Unlock()
			at := time.Unix(1, 0)
			k.accountContainerCPUAt(map[string]uint64{"reused": 100, "peer": 50}, 150, true, host, at)
			// The replacement runs in the peer's cgroup, then the peer runs
			// in the replacement's. Physical counters cannot identify owners.
			for i, sample := range []struct {
				reused, peer, physicalReused, physicalPeer uint64
			}{
				{130, 50, 100, 80},
				{130, 70, 120, 80},
			} {
				k.containerCPUMu.Lock()
				k.registerContainerCPUOwnerLocked("reused").lifetime = sample.reused
				k.registerContainerCPUOwnerLocked("peer").lifetime = sample.peer
				k.containerCPU.taskTotal = sample.reused + sample.peer
				k.containerCPUMu.Unlock()
				guest := map[string]uint64{"reused": sample.physicalReused, "peer": sample.physicalPeer}
				got := k.accountContainerCPUAt(guest, sample.reused+sample.peer, true, host, at.Add(time.Duration(i+1)*linux.ClockTick))
				if got["reused"] != sample.reused || got["peer"] != sample.peer || guest["reused"] != sample.reused || guest["peer"] != sample.peer {
					t.Fatalf("overlapping physical clocks changed ownership: guest=%v allocated=%v, want reused=%d peer=%d", guest, got, sample.reused, sample.peer)
				}
			}
			k.RetireContainerCPU("reused")
			k.containerCPUMu.Lock()
			k.registerContainerCPUOwnerLocked("peer").lifetime = 80
			k.containerCPU.taskTotal = 210
			k.containerCPUMu.Unlock()
			guest := map[string]uint64{"peer": 110}
			got := k.accountContainerCPUAt(guest, 210, true, host, at.Add(3*linux.ClockTick))
			if got["peer"] != 80 || guest["peer"] != 80 {
				t.Fatalf("retiring reused CID changed surviving owner's clock: %v, want peer=80", got)
			}
		})
	}
}

func setTaskCPUObservation(k *Kernel, lifetime map[string]uint64, total uint64) {
	k.containerCPUMu.Lock()
	defer k.containerCPUMu.Unlock()
	for _, owner := range k.containerCPU.owners {
		owner.lifetime = 0
	}
	for id, value := range lifetime {
		k.registerContainerCPUOwnerLocked(id).lifetime = value
	}
	k.containerCPU.taskTotal = total
}

func TestContainerCPUObservationWindows(t *testing.T) {
	const ms = uint64(time.Millisecond)
	for _, retirement := range []bool{false, true} {
		for _, tickAt := range []int{1, 10} {
			t.Run(fmt.Sprintf("retirement=%t/tick=%dms", retirement, tickAt), func(t *testing.T) {
				at := time.Unix(1, 0)
				k := &Kernel{}
				if retirement {
					k.RetireContainerCPU("retired")
				}
				setTaskCPUObservation(k, map[string]uint64{"app": 0}, 0)
				k.accountContainerCPUAt(map[string]uint64{"app": 0}, 0, true, true, at)
				for step := 1; step <= 10; step++ {
					var task uint64
					if step >= tickAt {
						task = 10 * ms
					}
					setTaskCPUObservation(k, map[string]uint64{"app": task}, task)
					guest := map[string]uint64{"app": 0}
					got := k.accountContainerCPUAt(guest, uint64(step)*ms, true, true, at.Add(time.Duration(step)*time.Millisecond))
					want := uint64(0)
					if step == 10 {
						want = 10 * ms
					}
					if got["app"] != want || guest["app"] != task {
						t.Fatalf("sample %d: allocated=%v guest=%v, want app=%d guest=%d", step, got, guest, want, task)
					}
					if step < 10 {
						k.containerCPUMu.Lock()
						host, guest, task := k.containerCPU.hostPrev, k.containerCPU.guestPrev["app"], k.containerCPU.taskPrev
						retired, overhead, acceptedAt := k.containerCPU.retiredPrev, k.containerCPU.overhead, k.containerCPU.hostSampleTime
						k.containerCPUMu.Unlock()
						if host != 0 || guest != 0 || task != 0 || retired != 0 || overhead != 0 || !acceptedAt.Equal(at) {
							t.Fatalf("sample %d consumed a deferred observation: host=%d guest=%d task=%d retired=%d overhead=%d accepted=%v", step, host, guest, task, retired, overhead, acceptedAt)
						}
					}
				}
				coarse := &Kernel{}
				if retirement {
					coarse.RetireContainerCPU("retired")
				}
				setTaskCPUObservation(coarse, map[string]uint64{"app": 0}, 0)
				coarse.accountContainerCPUAt(map[string]uint64{"app": 0}, 0, true, true, at)
				setTaskCPUObservation(coarse, map[string]uint64{"app": 10 * ms}, 10*ms)
				if got := coarse.accountContainerCPUAt(map[string]uint64{"app": 0}, 10*ms, true, true, at.Add(linux.ClockTick)); got["app"] != 10*ms {
					t.Fatalf("single observation=%v, want the same 10ms as frequent observations", got)
				}
				// Close an idle window; later peer CPU must not repay the app.
				idle := k.accountContainerCPUAt(map[string]uint64{"app": 0}, 11*ms, true, true, at.Add(2*linux.ClockTick))
				setTaskCPUObservation(k, map[string]uint64{"app": 10 * ms, "peer": 10 * ms}, 20*ms)
				deferred := k.accountContainerCPUAt(map[string]uint64{"app": 0, "peer": 0}, 21*ms, true, true, at.Add(21*time.Millisecond))
				active := k.accountContainerCPUAt(map[string]uint64{"app": 0, "peer": 0}, 21*ms, true, true, at.Add(3*linux.ClockTick))
				k.containerCPUMu.Lock()
				overhead := k.containerCPU.overhead
				k.containerCPUMu.Unlock()
				if idle["app"] != 10*ms || deferred["app"] != 10*ms || deferred["peer"] != 0 || active["app"] != 10*ms || active["peer"] != 10*ms || overhead != ms {
					t.Fatalf("idle=%v deferred=%v active=%v overhead=%d; want app=10ms, peer=10ms, overhead=1ms", idle, deferred, active, overhead)
				}
			})
		}
	}
}

func TestContainerCPUObservationWindowEpochs(t *testing.T) {
	const ms = uint64(time.Millisecond)
	at := time.Unix(1, 0)
	t.Run("invalid and zero host retain the interval", func(t *testing.T) {
		k := &Kernel{}
		setTaskCPUObservation(k, map[string]uint64{"app": 0}, 0)
		k.accountContainerCPUAt(map[string]uint64{"app": 0}, 0, true, true, at)
		setTaskCPUObservation(k, map[string]uint64{"app": 10 * ms}, 10*ms)
		invalid := k.accountContainerCPUAt(map[string]uint64{"app": 0}, 0, false, true, at.Add(9*time.Millisecond))
		zero := k.accountContainerCPUAt(map[string]uint64{"app": 0}, 0, true, true, at.Add(linux.ClockTick))
		valid := k.accountContainerCPUAt(map[string]uint64{"app": 0}, 10*ms, true, true, at.Add(11*time.Millisecond))
		if invalid["app"] != 0 || zero["app"] != 0 || valid["app"] != 10*ms {
			t.Fatalf("invalid=%v zero=%v recovered=%v, want app=0,0,10ms", invalid, zero, valid)
		}
	})
	t.Run("stale host cannot postpone a valid endpoint", func(t *testing.T) {
		k := &Kernel{}
		setTaskCPUObservation(k, map[string]uint64{"app": 100 * ms}, 100*ms)
		k.accountContainerCPUAt(map[string]uint64{"app": 0}, 100*ms, true, true, at)
		setTaskCPUObservation(k, map[string]uint64{"app": 110 * ms}, 110*ms)
		stale := k.accountContainerCPUAt(map[string]uint64{"app": 0}, 99*ms, true, true, at.Add(11*time.Millisecond))
		valid := k.accountContainerCPUAt(map[string]uint64{"app": 0}, 110*ms, true, true, at.Add(12*time.Millisecond))
		if stale["app"] != 100*ms || valid["app"] != 110*ms {
			t.Fatalf("stale=%v recovered=%v, want app=100ms,110ms", stale, valid)
		}
	})
	t.Run("retired CPU stays out of a live peer", func(t *testing.T) {
		k := &Kernel{}
		setTaskCPUObservation(k, map[string]uint64{"app": 10 * ms}, 10*ms)
		k.accountContainerCPUAt(map[string]uint64{"app": 0}, 10*ms, true, true, at)
		setTaskCPUObservation(k, map[string]uint64{"app": 20 * ms}, 20*ms)
		k.accountContainerCPUAt(map[string]uint64{"app": 0}, 20*ms, true, true, at.Add(5*time.Millisecond))
		k.RetireContainerCPU("app")
		setTaskCPUObservation(k, map[string]uint64{"peer": 10 * ms}, 30*ms)
		valid := k.accountContainerCPUAt(map[string]uint64{"peer": 0}, 30*ms, true, true, at.Add(linux.ClockTick))
		k.containerCPUMu.Lock()
		retired, overhead := k.containerCPU.retiredAllocated, k.containerCPU.overhead
		k.containerCPUMu.Unlock()
		if _, present := valid["app"]; present || valid["peer"] != 10*ms || retired != 20*ms || overhead != 0 {
			t.Fatalf("retired allocation=%v retired=%d overhead=%d, want peer=10ms retired=20ms", valid, retired, overhead)
		}
	})
	t.Run("restore discards the old monotonic observation epoch", func(t *testing.T) {
		k := &Kernel{}
		setTaskCPUObservation(k, map[string]uint64{"app": 10 * ms}, 10*ms)
		k.accountContainerCPUAt(map[string]uint64{"app": 0}, 10*ms, true, true, at)
		setTaskCPUObservation(k, map[string]uint64{"app": 20 * ms}, 20*ms)
		deferred := k.accountContainerCPUAt(map[string]uint64{"app": 0}, 90*ms, true, true, at.Add(5*time.Millisecond))
		if deferred["app"] != 10*ms {
			t.Fatalf("pre-save observation did not remain open: %v", deferred)
		}
		var buf bytes.Buffer
		k.containerCPUMu.Lock()
		_, err := state.Save(context.Background(), &buf, &k.containerCPU)
		k.containerCPUMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		restored := &Kernel{}
		restored.containerCPUMu.Lock()
		_, err = state.Load(context.Background(), &buf, &restored.containerCPU)
		loadedAt, loadedObserved := restored.containerCPU.hostSampleTime, restored.containerCPU.hostObserved
		restored.containerCPUMu.Unlock()
		if err != nil || !loadedAt.IsZero() || loadedObserved != 0 {
			t.Fatalf("loading observation state: err=%v saved host timestamp=%v observed=%d", err, loadedAt, loadedObserved)
		}
		restored.afterLoad(context.Background())
		first := restored.accountContainerCPUAt(map[string]uint64{"app": 0}, 5*ms, true, true, at.Add(time.Millisecond))
		setTaskCPUObservation(restored, map[string]uint64{"app": 30 * ms}, 30*ms)
		early := restored.accountContainerCPUAt(map[string]uint64{"app": 0}, 15*ms, true, true, at.Add(2*time.Millisecond))
		valid := restored.accountContainerCPUAt(map[string]uint64{"app": 0}, 15*ms, true, true, at.Add(11*time.Millisecond))
		if first["app"] != 10*ms || early["app"] != 10*ms || valid["app"] != 20*ms {
			t.Fatalf("restore epoch: first=%v early=%v valid=%v, want app=10ms,10ms,20ms", first, early, valid)
		}
	})
	t.Run("hostless task accounting is immediate", func(t *testing.T) {
		k := &Kernel{}
		setTaskCPUObservation(k, map[string]uint64{"app": 10 * ms}, 10*ms)
		first := k.accountContainerCPUAt(map[string]uint64{"app": 0}, 0, false, false, at)
		setTaskCPUObservation(k, map[string]uint64{"app": 20 * ms}, 20*ms)
		second := k.accountContainerCPUAt(map[string]uint64{"app": 0}, 0, false, false, at.Add(time.Millisecond))
		if first["app"] != 10*ms || second["app"] != 20*ms {
			t.Fatalf("hostless allocated=%v then %v, want app=10ms then20ms", first, second)
		}
	})
}

func TestContainerCPUObservationWindowStaleRead(t *testing.T) {
	const ms = uint64(time.Millisecond)
	for _, retirement := range []bool{false, true} {
		t.Run(fmt.Sprintf("retirement=%t", retirement), func(t *testing.T) {
			at := time.Unix(1, 0)
			k := &Kernel{}
			if retirement {
				k.RetireContainerCPU("retired")
			}
			setTaskCPUObservation(k, map[string]uint64{"app": 100 * ms}, 100*ms)
			k.accountContainerCPUAt(map[string]uint64{"app": 0}, 100*ms, true, true, at)
			setTaskCPUObservation(k, map[string]uint64{"app": 110 * ms}, 110*ms)
			newer := k.accountContainerCPUAt(map[string]uint64{"app": 0}, 109*ms, true, true, at.Add(9*time.Millisecond))
			stale := k.accountContainerCPUAt(map[string]uint64{"app": 0}, 101*ms, true, true, at.Add(linux.ClockTick))
			k.containerCPUMu.Lock()
			host, observed, acceptedAt := k.containerCPU.hostPrev, k.containerCPU.hostObserved, k.containerCPU.hostSampleTime
			k.containerCPUMu.Unlock()
			if newer["app"] != 100*ms || stale["app"] != 100*ms || host != 100*ms || observed != 109*ms || !acceptedAt.Equal(at) {
				t.Fatalf("deferred=%v stale=%v host=%d observed=%d time=%v; stale read consumed the window", newer, stale, host, observed, acceptedAt)
			}
			// An equal counter remains usable when no newer physical CPU was observed.
			equal := k.accountContainerCPUAt(map[string]uint64{"app": 0}, 109*ms, true, true, at.Add(11*time.Millisecond))
			if equal["app"] != 109*ms {
				t.Fatalf("equal host counter was rejected: %v, want app=109ms", equal)
			}
		})
	}
}

func TestContainerCPUObservationWindowDoesNotRepayIdle(t *testing.T) {
	const ms = uint64(time.Millisecond)
	for _, retirement := range []bool{false, true} {
		t.Run(fmt.Sprintf("retirement=%t", retirement), func(t *testing.T) {
			at := time.Unix(1, 0)
			k := &Kernel{}
			if retirement {
				k.RetireContainerCPU("retired")
			}
			setTaskCPUObservation(k, map[string]uint64{"app": 0, "peer": 0}, 0)
			k.accountContainerCPUAt(map[string]uint64{"app": 0, "peer": 0}, 0, true, true, at)
			setTaskCPUObservation(k, map[string]uint64{"app": 10 * ms, "peer": 0}, 10*ms)
			first := k.accountContainerCPUAt(map[string]uint64{"app": 0, "peer": 0}, 5*ms, true, true, at.Add(linux.ClockTick))
			setTaskCPUObservation(k, map[string]uint64{"app": 10 * ms, "peer": 30 * ms}, 40*ms)
			second := k.accountContainerCPUAt(map[string]uint64{"app": 0, "peer": 0}, 35*ms, true, true, at.Add(2*linux.ClockTick))
			if first["app"] != 5*ms || second["app"] != 5*ms || second["peer"] != 30*ms {
				t.Fatalf("idle owner repaid: first=%v second=%v; want app=5ms peer=30ms", first, second)
			}
		})
	}
}

func TestContainerCPUSnapshotReturnsRequestedOwner(t *testing.T) {
	k := &Kernel{}
	setTaskCPUObservation(k, map[string]uint64{"app": 20, "peer": 30}, 50)
	guest, got, stale := k.SnapshotContainerCPU("peer", 0, false, false, "", 0, 0)
	if got != 30 || stale || guest["app"] != 20 || guest["peer"] != 30 {
		t.Fatalf("requested owner=%d guest=%v stale=%t, want peer=30 and both fresh guest values", got, guest, stale)
	}
	if _, got, _ := k.SnapshotContainerCPU("missing", 0, false, false, "", 0, 0); got != 0 {
		t.Fatalf("unknown owner returned %d, want zero", got)
	}
}

func TestContainerCPUReusedOwnerEstablishedHostShares(t *testing.T) {
	const ms = uint64(time.Millisecond)
	at := time.Unix(1, 0)
	k := &Kernel{}

	setTaskCPUObservation(k, map[string]uint64{"fresh": 100 * ms, "reused": 100 * ms}, 200*ms)
	k.accountContainerCPUAt(map[string]uint64{"fresh": 0, "reused": 0}, 200*ms, true, true, at)
	for interval := uint64(1); interval <= 3; interval++ {
		value := (100 + 10*interval) * ms
		setTaskCPUObservation(k, map[string]uint64{"fresh": value, "reused": value}, 2*value)
		got := k.accountContainerCPUAt(map[string]uint64{"fresh": 0, "reused": 0}, (200+30*interval)*ms, true, true, at.Add(time.Duration(interval)*linux.ClockTick))
		want := (100 + 15*interval) * ms
		if got["fresh"] != want || got["reused"] != want {
			t.Fatalf("interval %d: allocation=%v, want both owners=%d", interval, got, want)
		}
	}
}

func TestContainerCPUFirstZeroHostPreservesGuestHistory(t *testing.T) {
	const ms = uint64(time.Millisecond)
	for _, retire := range []string{"none", "before zero", "after zero"} {
		t.Run(retire, func(t *testing.T) {
			at := time.Unix(1, 0)
			k := &Kernel{}
			setTaskCPUObservation(k, map[string]uint64{"app": 10 * ms, "peer": 10 * ms}, 20*ms)
			guest := map[string]uint64{"app": 0, "peer": 0}
			if retire == "before zero" {
				k.RetireContainerCPU("app")
				delete(guest, "app")
			}
			zero := k.accountContainerCPUAt(guest, 0, true, true, at)
			if zero["app"] != 0 || zero["peer"] != 0 {
				t.Fatalf("zero host allocated CPU: %v", zero)
			}
			if retire == "after zero" {
				k.RetireContainerCPU("app")
				delete(guest, "app")
			}
			got := k.accountContainerCPUAt(guest, 20*ms, true, true, at.Add(linux.ClockTick))
			k.containerCPUMu.Lock()
			retired, overhead := k.containerCPU.retiredAllocated, k.containerCPU.overhead
			k.containerCPUMu.Unlock()
			wantApp, wantRetired := uint64(10*ms), uint64(0)
			if retire != "none" {
				wantApp, wantRetired = 0, 10*ms
			}
			if got["app"] != wantApp || got["peer"] != 10*ms || retired != wantRetired || overhead != 0 {
				t.Fatalf("positive sample=%v retired=%d overhead=%d, want app=%d peer=10ms retired=%d overhead=0", got, retired, overhead, wantApp, wantRetired)
			}
		})
	}
}

func TestContainerCPURetirementBoundary(t *testing.T) {
	const ms = uint64(time.Millisecond)
	for _, intervening := range []string{"none", "invalid", "zero", "stale", "deferred", "accepted"} {
		t.Run(intervening, func(t *testing.T) {
			at := time.Unix(1, 0)
			k := &Kernel{}
			setTaskCPUObservation(k, map[string]uint64{"old": 0, "peer": 100 * ms}, 100*ms)
			k.accountContainerCPUAt(map[string]uint64{"old": 0, "peer": 0}, 100*ms, true, true, at)
			k.RetireContainerCPU("old")
			host := uint64(100 * ms)
			if intervening != "accepted" {
				setTaskCPUObservation(k, map[string]uint64{"fresh": 10 * ms, "old": 10 * ms, "peer": 100 * ms}, 120*ms)
			}
			keys := map[string]uint64{"fresh": 0, "old": 0, "peer": 0}
			switch intervening {
			case "invalid":
				k.accountContainerCPUAt(keys, 140*ms, false, true, at.Add(11*time.Millisecond))
			case "zero":
				k.accountContainerCPUAt(keys, host, true, true, at.Add(11*time.Millisecond))
			case "stale":
				k.accountContainerCPUAt(keys, 99*ms, true, true, at.Add(11*time.Millisecond))
			case "deferred":
				k.accountContainerCPUAt(keys, 140*ms, true, true, at.Add(time.Millisecond))
			case "accepted":
				// Close the old host interval before either new owner appears.
				setTaskCPUObservation(k, map[string]uint64{"peer": 100 * ms}, 100*ms)
				host = 105 * ms
				k.accountContainerCPUAt(map[string]uint64{"peer": 0}, host, true, true, at.Add(linux.ClockTick))
				setTaskCPUObservation(k, map[string]uint64{"fresh": 10 * ms, "old": 10 * ms, "peer": 100 * ms}, 120*ms)
			}
			first := k.accountContainerCPUAt(keys, host+40*ms, true, true, at.Add(20*time.Millisecond))
			wantFirst, wantOverhead := uint64(10*ms), uint64(20*ms)
			if intervening == "accepted" {
				wantFirst, wantOverhead = 20*ms, 5*ms
			}
			if first["fresh"] != wantFirst || first["old"] != wantFirst || first["peer"] != 100*ms {
				t.Fatalf("first new-owner interval=%v, want fresh=old=%d peer=100ms", first, wantFirst)
			}
			setTaskCPUObservation(k, map[string]uint64{"fresh": 20 * ms, "old": 20 * ms, "peer": 100 * ms}, 140*ms)
			second := k.accountContainerCPUAt(keys, host+80*ms, true, true, at.Add(30*time.Millisecond))
			k.containerCPUMu.Lock()
			overhead := k.containerCPU.overhead
			k.containerCPUMu.Unlock()
			if second["fresh"] != wantFirst+20*ms || second["old"] != wantFirst+20*ms || overhead != wantOverhead {
				t.Fatalf("established owners=%v overhead=%d, want fresh=old=%d overhead=%d", second, overhead, wantFirst+20*ms, wantOverhead)
			}
			// Retirement re-arms only the new instance's mixed interval.
			k.RetireContainerCPU("old")
			setTaskCPUObservation(k, map[string]uint64{"fresh": 20 * ms, "old": 10 * ms, "peer": 100 * ms}, 150*ms)
			third := k.accountContainerCPUAt(keys, host+95*ms, true, true, at.Add(40*time.Millisecond))
			if third["old"] != 10*ms || third["fresh"] != second["fresh"] {
				t.Fatalf("second retirement crossed instances: previous=%v new=%v", second, third)
			}
		})
	}
}

func TestContainerCPURestoreEndsOldHostBoundary(t *testing.T) {
	const ms = uint64(time.Millisecond)
	for _, firstHost := range []uint64{0, 5 * ms} {
		t.Run(fmt.Sprintf("host=%d", firstHost), func(t *testing.T) {
			at := time.Unix(1, 0)
			k := &Kernel{containerNames: map[string]string{"old": "workload"}}
			setTaskCPUObservation(k, map[string]uint64{"old": 10 * ms}, 10*ms)
			k.accountContainerCPUAt(map[string]uint64{"old": 0}, 10*ms, true, true, at)
			k.RetireContainerCPU("unobserved")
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
			pending := restored.containerCPU.retirementPending
			restored.containerCPUMu.Unlock()
			if err != nil || !pending {
				t.Fatalf("loading pending retirement: pending=%t err=%v", pending, err)
			}
			restored.afterLoad(context.Background())
			if err := restored.RestoreContainerMapping(map[string]string{"workload": "new"}); err != nil {
				t.Fatal(err)
			}
			first := restored.accountContainerCPUAt(map[string]uint64{"new": 0}, firstHost, true, true, at)
			setTaskCPUObservation(restored, map[string]uint64{"new": 20 * ms}, 20*ms)
			second := restored.accountContainerCPUAt(map[string]uint64{"new": 0}, firstHost+30*ms, true, true, at.Add(linux.ClockTick))
			if first["new"] != 10*ms || second["new"] != 40*ms {
				t.Fatalf("restored epoch: first=%v second=%v, want new=10ms then40ms", first, second)
			}
		})
	}
}

func TestContainerCPURestoreDropsUnmappedReapedOwner(t *testing.T) {
	for _, host := range []bool{false, true} {
		t.Run(fmt.Sprintf("host=%t", host), func(t *testing.T) {
			at := time.Unix(1, 0)
			k := &Kernel{containerNames: map[string]string{"same": "removed-name", "old-peer": "peer"}}
			setTaskCPUObservation(k, map[string]uint64{"same": 2000, "old-peer": 1000}, 3000)
			k.accountContainerCPUAt(map[string]uint64{"same": 0, "old-peer": 0}, 3000, true, host, at)
			k.afterLoad(context.Background())
			if err := k.RestoreContainerMapping(map[string]string{"new-name": "same", "peer": "new-peer"}); err != nil {
				t.Fatal(err)
			}
			first := k.accountContainerCPUAt(map[string]uint64{"same": 0, "new-peer": 0}, 5, true, host, at)
			if first["same"] != 0 || first["new-peer"] != 1000 {
				t.Fatalf("unmapped owner inherited saved CPU: %v", first)
			}
			setTaskCPUObservation(k, map[string]uint64{"same": 10, "new-peer": 1000}, 3010)
			second := k.accountContainerCPUAt(map[string]uint64{"same": 0, "new-peer": 0}, 15, true, host, at.Add(linux.ClockTick))
			if second["same"] != 10 || second["new-peer"] != 1000 {
				t.Fatalf("new owner did not start its own CPU lifetime: %v", second)
			}
			k.containerCPUMu.Lock()
			retired := k.containerCPU.retiredAllocated
			k.containerCPUMu.Unlock()
			if retired != 2000 {
				t.Fatalf("unmapped allocated history=%d, want retired=2000", retired)
			}
		})
	}
}

func TestContainerCPUHostlessRestoreRetainsNewGuestTicks(t *testing.T) {
	k := &Kernel{containerNames: map[string]string{"old": "workload"}}
	setTaskCPUObservation(k, map[string]uint64{"old": 10}, 10)
	k.accountContainerCPUAt(map[string]uint64{"old": 0}, 0, false, false, time.Time{})
	k.afterLoad(context.Background())
	if err := k.RestoreContainerMapping(map[string]string{"workload": "new"}); err != nil {
		t.Fatal(err)
	}
	setTaskCPUObservation(k, map[string]uint64{"new": 30}, 30)
	got := k.accountContainerCPUAt(map[string]uint64{"new": 0}, 0, false, false, time.Time{})
	if got["new"] != 30 {
		t.Fatalf("hostless restored owner lost saved or new CPU: %v", got)
	}
}

func TestContainerCPUPrivateGuestBaseline(t *testing.T) {
	at := time.Unix(1, 0)
	k := &Kernel{}
	setTaskCPUObservation(k, map[string]uint64{"app": 10}, 10)
	guest := map[string]uint64{"app": 0}
	k.accountContainerCPUAt(guest, 10, true, true, at)
	guest["app"] = 999
	setTaskCPUObservation(k, map[string]uint64{"app": 20}, 20)
	got := k.accountContainerCPUAt(map[string]uint64{"app": 0}, 20, true, true, at.Add(linux.ClockTick))
	if got["app"] != 20 {
		t.Fatalf("caller mutated the accepted guest baseline: %v", got)
	}
}

func TestContainerCPUHostIntervals(t *testing.T) {
	at := time.Unix(1, 0)
	k := &Kernel{}
	setTaskCPUObservation(k, map[string]uint64{"app": 10, "peer": 90}, 100)
	first := k.accountContainerCPUAt(map[string]uint64{"app": 0, "peer": 0}, 100, true, true, at)
	setTaskCPUObservation(k, map[string]uint64{"app": 30, "peer": 90}, 120)
	invalid := k.accountContainerCPUAt(map[string]uint64{"app": 0, "peer": 0}, 0, false, true, at.Add(linux.ClockTick))
	recovered := k.accountContainerCPUAt(map[string]uint64{"app": 0, "peer": 0}, 110, true, true, at.Add(2*linux.ClockTick))
	if first["app"] != 10 || invalid["app"] != 10 || recovered["app"] != 20 || recovered["peer"] != 90 {
		t.Fatalf("host intervals: first=%v invalid=%v recovered=%v", first, invalid, recovered)
	}
}

func TestContainerCPUConfiguredInitialReadFailure(t *testing.T) {
	at := time.Unix(1, 0)
	k := &Kernel{}
	setTaskCPUObservation(k, map[string]uint64{"app": 10}, 10)
	invalid := k.accountContainerCPUAt(map[string]uint64{"app": 0}, 0, false, true, at)
	valid := k.accountContainerCPUAt(map[string]uint64{"app": 0}, 15, true, true, at.Add(linux.ClockTick))
	if invalid["app"] != 0 || valid["app"] != 15 {
		t.Fatalf("initial host failure exposed guest or consumed history: invalid=%v recovered=%v", invalid, valid)
	}
}

func TestContainerCPUInitialOverhead(t *testing.T) {
	at := time.Unix(1, 0)
	k := &Kernel{}
	k.accountContainerCPUAt(map[string]uint64{}, 9, true, true, at)
	setTaskCPUObservation(k, map[string]uint64{"app": 10}, 10)
	got := k.accountContainerCPUAt(map[string]uint64{"app": 0}, 19, true, true, at.Add(linux.ClockTick))
	k.containerCPUMu.Lock()
	overhead := k.containerCPU.overhead
	k.containerCPUMu.Unlock()
	if got["app"] != 10 || overhead != 9 {
		t.Fatalf("startup overhead reached later owner: allocated=%v overhead=%d", got, overhead)
	}
}

func TestContainerCPUMissingOwnerRemainsOverhead(t *testing.T) {
	at := time.Unix(1, 0)
	k := &Kernel{}
	setTaskCPUObservation(k, map[string]uint64{"app": 10, "unregistered": 90}, 100)
	first := k.accountContainerCPUAt(map[string]uint64{"app": 0}, 100, true, true, at)
	setTaskCPUObservation(k, map[string]uint64{"app": 10, "unregistered": 190}, 200)
	idle := k.accountContainerCPUAt(map[string]uint64{"app": 0}, 200, true, true, at.Add(linux.ClockTick))
	k.containerCPUMu.Lock()
	overhead := k.containerCPU.overhead
	k.containerCPUMu.Unlock()
	if first["app"] != 10 || idle["app"] != 10 || overhead != 190 {
		t.Fatalf("unregistered task CPU reached live peer: first=%v idle=%v overhead=%d", first, idle, overhead)
	}
}

func TestContainerCPURetiredBeforeFirstHostSample(t *testing.T) {
	at := time.Unix(1, 0)
	k := &Kernel{}
	setTaskCPUObservation(k, map[string]uint64{"old": 30, "peer": 10}, 40)
	k.RetireContainerCPU("old")
	got := k.accountContainerCPUAt(map[string]uint64{"peer": 0}, 40, true, true, at)
	k.containerCPUMu.Lock()
	retired, overhead := k.containerCPU.retiredAllocated, k.containerCPU.overhead
	k.containerCPUMu.Unlock()
	if got["peer"] != 10 || retired != 30 || overhead != 0 {
		t.Fatalf("retired lifetime reached live peer: allocated=%v retired=%d overhead=%d", got, retired, overhead)
	}
}

func TestContainerCPUFullWidthHostProduct(t *testing.T) {
	const host = ^uint64(0)
	const weight = host / 2
	k := &Kernel{}
	setTaskCPUObservation(k, map[string]uint64{"one": weight, "two": weight}, 2*weight)
	got := k.accountContainerCPUAt(map[string]uint64{"one": 0, "two": 0}, host, true, true, time.Unix(1, 0))
	k.containerCPUMu.Lock()
	overhead := k.containerCPU.overhead
	k.containerCPUMu.Unlock()
	if got["one"] != weight || got["two"] != weight || overhead != 1 {
		t.Fatalf("full-width allocation=%v overhead=%d, want equal weights=%d overhead=1", got, overhead, weight)
	}
}

func TestContainerCPURestoreHostModes(t *testing.T) {
	for _, beforeHost := range []bool{false, true} {
		for _, afterHost := range []bool{false, true} {
			t.Run(fmt.Sprintf("host=%t->%t", beforeHost, afterHost), func(t *testing.T) {
				at := time.Unix(1, 0)
				k := &Kernel{containerNames: map[string]string{"old": "workload"}}
				setTaskCPUObservation(k, map[string]uint64{"old": 10}, 10)
				k.accountContainerCPUAt(map[string]uint64{"old": 0}, 10, beforeHost, beforeHost, at)
				k.afterLoad(context.Background())
				if err := k.RestoreContainerMapping(map[string]string{"workload": "new"}); err != nil {
					t.Fatal(err)
				}
				setTaskCPUObservation(k, map[string]uint64{"new": 20}, 20)
				first := k.accountContainerCPUAt(map[string]uint64{"new": 0}, 5, afterHost, afterHost, at)
				setTaskCPUObservation(k, map[string]uint64{"new": 30}, 30)
				second := k.accountContainerCPUAt(map[string]uint64{"new": 0}, 15, afterHost, afterHost, at.Add(linux.ClockTick))
				wantFirst, wantSecond := uint64(20), uint64(30)
				if afterHost {
					wantFirst, wantSecond = 10, 20
				}
				if first["new"] != wantFirst || second["new"] != wantSecond {
					t.Fatalf("mode transition: first=%v second=%v, want %d then%d", first, second, wantFirst, wantSecond)
				}
			})
		}
	}
}

func TestContainerCPURestoreSwappedIDs(t *testing.T) {
	at := time.Unix(1, 0)
	k := &Kernel{containerNames: map[string]string{"a": "first", "b": "second"}}
	setTaskCPUObservation(k, map[string]uint64{"a": 10, "b": 20}, 30)
	k.accountContainerCPUAt(map[string]uint64{"a": 0, "b": 0}, 30, true, true, at)
	k.afterLoad(context.Background())
	if err := k.RestoreContainerMapping(map[string]string{"first": "b", "second": "a"}); err != nil {
		t.Fatal(err)
	}
	if err := k.RestoreContainerMapping(map[string]string{"first": "c", "second": "d"}); err != nil {
		t.Fatal(err)
	}
	got := k.accountContainerCPUAt(map[string]uint64{"c": 0, "d": 0}, 0, true, true, at)
	if len(got) != 2 || got["c"] != 10 || got["d"] != 20 {
		t.Fatalf("swapped IDs lost logical histories: %v", got)
	}
}

func TestContainerCPULegacySnapshotDoesNotConsumeHostWindow(t *testing.T) {
	at := time.Unix(1, 0)
	k := &Kernel{}
	k.RegisterContainerCPU("app")
	setTaskCPUObservation(k, map[string]uint64{"app": 10}, 10)
	k.accountContainerCPUAt(map[string]uint64{"app": 0}, 100, true, true, at)
	usage := k.ContainerCPUUsage()
	if usage["app"] != 10 {
		t.Fatalf("legacy snapshot=%v, want raw task CPU=10", usage)
	}
	usage["app"] = 999
	setTaskCPUObservation(k, map[string]uint64{"app": 20}, 20)
	got := k.accountContainerCPUAt(map[string]uint64{"app": 0}, 110, true, true, at.Add(linux.ClockTick))
	if got["app"] != 110 {
		t.Fatalf("legacy read consumed the host window: %v, want app=110", got)
	}
}

func TestContainerCPUOwnerFencesCreationAndTicks(t *testing.T) {
	k := &Kernel{containerNames: make(map[string]string)}
	k.RegisterContainerName("same", "workload")
	old, err := k.ContainerCPUOwner("same")
	if err != nil {
		t.Fatal(err)
	}
	args := CreateProcessArgs{ContainerID: "same", Origin: OriginExec, ContainerCPUOwner: old}
	validate := func() error {
		k.extMu.Lock()
		defer k.extMu.Unlock()
		_, err := k.containerCPUOwnerForProcessLocked(&args)
		return err
	}
	if err := validate(); err != nil {
		t.Fatal(err)
	}
	k.BeginContainerCPURetirement("same")
	if err := validate(); err == nil {
		t.Fatal("exec accepted after retirement began, before task scan")
	}
	if _, err := k.ContainerCPUOwner("same"); err == nil {
		t.Fatal("new exec pinned a destroying owner")
	}
	// Existing tasks still accrue their last ticks until destroy finishes waiting.
	task := &Task{containerID: "same", containerCPUOwner: old, taskNode: taskNode{tg: &ThreadGroup{}}}
	k.containerCPUMu.Lock()
	accepted := k.accountTaskCPU(task, TaskGoroutineRunningSys)
	k.containerCPUMu.Unlock()
	if !accepted {
		t.Fatal("retiring task lost its final tick")
	}
	k.RetireContainerCPU("same")
	k.RegisterContainerName("same", "replacement")
	fresh, err := k.ContainerCPUOwner("same")
	if err != nil || fresh == old {
		t.Fatalf("replacement owner=%p old=%p err=%v", fresh, old, err)
	}
	if err := validate(); err == nil {
		t.Fatal("old async exec accepted by same-CID replacement")
	}
	k.containerCPUMu.Lock()
	accepted = k.accountTaskCPU(task, TaskGoroutineRunningSys)
	k.containerCPUMu.Unlock()
	if !accepted {
		t.Fatal("live retired task lost physical CPU eligibility")
	}
	k.containerCPUMu.Lock()
	logical, retired, total := k.containerCPU.lifetime("same"), k.containerCPU.retiredGuest, k.containerCPU.taskTotal
	k.containerCPUMu.Unlock()
	if tick := uint64(linux.ClockTick.Nanoseconds()); logical != 0 || retired != 2*tick || total != 2*tick {
		t.Fatalf("old live task charged replacement: logical=%d retired=%d total=%d", logical, retired, total)
	}
	args.ContainerCPUOwner = fresh
	if err := validate(); err != nil {
		t.Fatalf("replacement exec rejected: %v", err)
	}
}

func TestContainerCPUTickerEligibility(t *testing.T) {
	for _, ownerState := range []string{"live", "retired", "unowned"} {
		for _, dead := range []bool{false, true} {
			for _, mode := range []TaskGoroutineState{TaskGoroutineRunningApp, TaskGoroutineRunningSys, TaskGoroutineNonexistent} {
				t.Run(fmt.Sprintf("owner=%s/dead=%t/state=%v", ownerState, dead, mode), func(t *testing.T) {
					k := &Kernel{}
					var owner *ContainerCPUOwner
					if ownerState != "unowned" {
						k.RegisterContainerCPU("app")
						var err error
						owner, err = k.ContainerCPUOwner("app")
						if err != nil {
							t.Fatal(err)
						}
						if ownerState == "retired" {
							k.RetireContainerCPU("app")
							k.RegisterContainerCPU("app")
						}
					}
					task := &Task{containerID: "app", containerCPUOwner: owner, taskNode: taskNode{tg: &ThreadGroup{}}}
					if dead {
						task.exitState.Store(uint32(TaskExitDead))
					}
					k.containerCPUMu.Lock()
					charged := k.accountTaskCPU(task, mode)
					logical, retired, total := k.containerCPU.lifetime("app"), k.containerCPU.retiredGuest, k.containerCPU.taskTotal
					k.containerCPUMu.Unlock()
					if charged {
						task.accountPhysicalCPU(mode)
					}
					want := int64(0)
					if !dead && (mode == TaskGoroutineRunningApp || mode == TaskGoroutineRunningSys) {
						want = linux.ClockTick.Nanoseconds()
					}
					wantApp, wantLogical, wantRetired := int64(0), uint64(0), uint64(0)
					if mode == TaskGoroutineRunningApp {
						wantApp = want
					}
					if ownerState == "live" {
						wantLogical = uint64(want)
					} else {
						wantRetired = uint64(want)
					}
					if charged != (want != 0) || logical != wantLogical || retired != wantRetired || total != uint64(want) || task.appSysCPUClock.Now().Nanoseconds() != want || task.tg.appSysCPUClock.Now().Nanoseconds() != want || task.appCPUClock.Now().Nanoseconds() != wantApp || task.tg.appCPUClock.Now().Nanoseconds() != wantApp {
						t.Fatalf("charged=%t logical=%d retired=%d total=%d task=%d/%d group=%d/%d, want sys=%d app=%d logical=%d retired=%d", charged, logical, retired, total, task.appSysCPUClock.Now().Nanoseconds(), task.appCPUClock.Now().Nanoseconds(), task.tg.appSysCPUClock.Now().Nanoseconds(), task.tg.appCPUClock.Now().Nanoseconds(), want, wantApp, wantLogical, wantRetired)
					}
				})
			}
		}
	}
}

func TestContainerCPURejectsHostReadBeforePeerRetirement(t *testing.T) {
	at := time.Unix(1, 0)
	k := &Kernel{}
	setTaskCPUObservation(k, map[string]uint64{"old": 100, "peer": 0}, 100)
	k.accountContainerCPUAt(map[string]uint64{"old": 0, "peer": 0}, 100, true, true, at)
	id, generation, issuedAt, _ := k.ContainerCPUObservation("peer") // peer reads H1=110, then stalls.
	setTaskCPUObservation(k, map[string]uint64{"old": 200, "peer": 0}, 200)
	k.BeginContainerCPURetirement("old")
	k.RetireContainerCPU("old")
	keys := map[string]uint64{"peer": 0, "replacement": 0}
	value, stale := k.accountObservedForTest("peer", keys, 110, id, generation, issuedAt)
	if !stale || value != 0 {
		t.Fatalf("delayed surviving peer accepted: total=%d stale=%t", value, stale)
	}
	k.containerCPUMu.Lock()
	prev, retired, pending, baseline := k.containerCPU.hostPrev, k.containerCPU.retiredPrev, k.containerCPU.retirementPending, k.containerCPU.guestPrev["replacement"]
	_, established := k.containerCPU.guestPrev["replacement"]
	k.containerCPUMu.Unlock()
	// Retirement transfers the accepted old-container baseline into retiredPrev.
	if prev != 100 || retired != 100 || !pending || baseline != 0 || established {
		t.Fatalf("stale read consumed endpoints: host=%d retired=%d pending=%t new=%d/%t", prev, retired, pending, baseline, established)
	}
	setTaskCPUObservation(k, map[string]uint64{"peer": 0, "replacement": 10}, 210)
	id, generation, issuedAt, _ = k.ContainerCPUObservation("replacement")
	value, stale = k.accountObservedForTest("replacement", keys, 210, id, generation, issuedAt)
	if stale || value != 10 {
		t.Fatalf("replacement inherited old host CPU: total=%d stale=%t, want10", value, stale)
	}
	// Kernel restore changes epoch even if the numeric generation is unchanged.
	k.afterLoad(context.Background())
	if _, stale := k.accountObservedForTest("replacement", keys, 220, id, generation, issuedAt); !stale {
		t.Fatal("pre-restore host read accepted")
	}
}

func TestContainerCPURestoreOwnerIdentity(t *testing.T) {
	k := &Kernel{containerNames: make(map[string]string)}
	k.RegisterContainerName("old", "workload")
	owner, err := k.ContainerCPUOwner("old")
	if err != nil {
		t.Fatal(err)
	}
	k.containerCPUMu.Lock()
	owner.lifetime = uint64(3 * linux.ClockTick.Nanoseconds())
	k.containerCPUMu.Unlock()
	k.RememberContainerCgroupForExec("old", owner, CgroupControllerCPUAcct, "selected")
	// Check that owner identity and its lifetime survive save and CID remap.
	var buf bytes.Buffer
	k.containerCPUMu.Lock()
	_, err = state.Save(context.Background(), &buf, &k.containerCPU)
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
	restoredOwner, err := restored.ContainerCPUOwner("old")
	if err != nil || restoredOwner == nil {
		t.Fatalf("saved owner missing: %v", err)
	}
	if err := restored.RestoreContainerMapping(map[string]string{"workload": "new"}); err != nil {
		t.Fatal(err)
	}
	if err := restored.ValidateContainerCPUOwner("new", restoredOwner); err != nil {
		t.Fatal(err)
	}
	if ids, mapped := restored.ContainerCgroupIDsForExec("new", CgroupControllerCPUAcct); mapped || !reflect.DeepEqual(ids, []string{"selected", "old", "new"}) {
		t.Fatalf("saved mapless guest candidates=%v mapped=%t, want [selected old new]/false", ids, mapped)
	}
	if usage := restored.ContainerCPUUsage(); len(usage) != 1 || usage["new"] != uint64(3*linux.ClockTick.Nanoseconds()) {
		t.Fatalf("restored owner lost its saved lifetime: %v", usage)
	}
	if err := k.RestoreContainerMapping(map[string]string{"workload": "new"}); err != nil {
		t.Fatal(err)
	}
	current, err := k.ContainerCPUOwner("new")
	if err != nil || current != owner {
		t.Fatalf("restore remap replaced identity: old=%p new=%p err=%v", owner, current, err)
	}
	if err := k.ValidateContainerCPUOwner("old", owner); err == nil {
		t.Fatal("old runtime CID retained its owner")
	}
}

func TestContainerCPURestoreRejectsAmbiguousNames(t *testing.T) {
	k := &Kernel{containerNames: make(map[string]string)}
	k.RegisterContainerName("reaped", "shared")
	k.RegisterContainerName("live", "shared")
	setTaskCPUObservation(k, map[string]uint64{"reaped": 100, "live": 20}, 120)
	ids := map[string]string{"shared": "destination", "unused": "placeholder"}
	if err := k.ValidateContainerMapping(ids); err == nil {
		t.Fatal("relaxed restore accepted duplicate saved owner names")
	}
	if err := k.RestoreContainerMapping(ids); err == nil {
		t.Fatal("ambiguous remap committed")
	}
	usage := k.ContainerCPUUsage()
	if usage["reaped"] != 100 || usage["live"] != 20 || len(usage) != 2 {
		t.Fatalf("failed restore changed history: %v", usage)
	}
	if err := k.ValidateContainerMapping(map[string]string{"first": "same", "second": "same"}); err == nil {
		t.Fatal("duplicate destination IDs accepted")
	}
}

func TestContainerCPUHostObservationAge(t *testing.T) {
	for _, tc := range []struct {
		name            string
		issued, elapsed int64
		stale           bool
	}{
		{"fresh", 0, 0, false},
		{"boundary", 0, linux.ClockTick.Nanoseconds(), false},
		{"aged", 0, linux.ClockTick.Nanoseconds() + 1, false},
		{"negative", -1, 0, true},
		{"future", 2, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := &Kernel{}
			setTaskCPUObservation(k, map[string]uint64{"app": 10}, 10)
			id, generation, _, _ := k.ContainerCPUObservation("app")
			keys := map[string]uint64{"app": 0}
			k.containerCPUMu.Lock()
			before := k.containerCPU
			before.owners = make(map[string]*ContainerCPUOwner, len(k.containerCPU.owners))
			for id, owner := range k.containerCPU.owners {
				copy := *owner
				before.owners[id] = &copy
			}
			before.guestPrev, before.allocated = maps.Clone(before.guestPrev), maps.Clone(before.allocated)
			k.fillContainerCPUUsageForTest(keys)
			total, stale := k.accountContainerCPUObservedLocked("app", keys, 10, true, id, generation, tc.issued, k.containerCPU.observationStart.Add(time.Duration(tc.elapsed)))
			after := k.containerCPU
			k.containerCPUMu.Unlock()
			if stale != tc.stale {
				t.Fatalf("total=%d stale=%t, want stale=%t", total, stale, tc.stale)
			}
			if stale {
				if total != 0 || !reflect.DeepEqual(before, after) {
					t.Fatalf("stale observation consumed accounting endpoints: before=%+v after=%+v", before, after)
				}
				id, generation, issued, _ := k.ContainerCPUObservation("app")
				if got, stale := k.accountObservedForTest("app", keys, 10, id, generation, issued); stale || got != 10 {
					t.Fatalf("fresh retry lost work: total=%d stale=%t", got, stale)
				}
			} else if total != 10 {
				t.Fatalf("fresh total=%d, want10", total)
			}
		})
	}
}

func (k *Kernel) accountObservedForTest(cid string, guest map[string]uint64, host uint64, id string, generation uint64, issued int64) (uint64, bool) {
	k.containerCPUMu.Lock()
	defer k.containerCPUMu.Unlock()
	k.fillContainerCPUUsageForTest(guest)
	return k.accountContainerCPUObservedLocked(cid, guest, host, true, id, generation, issued, k.containerCPU.observationStart.Add(time.Duration(issued)))
}

func TestContainerCPURestoreDropsInFlightRetirementGate(t *testing.T) {
	for _, complete := range []bool{false, true} {
		t.Run(fmt.Sprintf("retirementCompleted=%t", complete), func(t *testing.T) {
			k := &Kernel{containerNames: make(map[string]string)}
			k.RegisterContainerName("old", "workload")
			owner, err := k.ContainerCPUOwner("old")
			if err != nil {
				t.Fatal(err)
			}
			k.BeginContainerCPURetirement("old")
			if complete {
				k.RetireContainerCPU("old")
			}
			var buf bytes.Buffer
			k.containerCPUMu.Lock()
			_, err = state.Save(context.Background(), &buf, &k.containerCPU)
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
			if err := restored.RestoreContainerMapping(map[string]string{"workload": "new"}); err != nil {
				t.Fatal(err)
			}
			got, err := restored.ContainerCPUOwner("new")
			if complete {
				if err == nil || got != nil {
					t.Fatal("fully retired owner resurrected on restore")
				}
			} else if err != nil || got == nil || got.id != owner.id {
				t.Fatalf("mapped owner retained transient gate or lost identity: owner=%v err=%v", got, err)
			}
			if _, err := k.ContainerCPUOwner("old"); err == nil {
				t.Fatal("restoring changed the original kernel's gate")
			}
		})
	}
}

func TestCreatedBaselineDoesNotEstablishMixedHostShare(t *testing.T) {
	k := &Kernel{containerNames: make(map[string]string)}
	k.RegisterContainerName("old", "old")
	k.RegisterContainerCPU("created")
	keys := map[string]uint64{"old": 0, "created": 0}
	now := time.Now()
	k.containerCPUMu.Lock()
	k.registerContainerCPUOwnerLocked("old").lifetime = 10
	k.containerCPU.taskTotal = 10
	k.accountContainerCPULocked(keys, 100, true, true, now)
	k.containerCPUMu.Unlock()
	k.RetireContainerCPU("old")
	k.RegisterContainerName("created", "created")
	delete(keys, "old")
	k.containerCPUMu.Lock()
	k.registerContainerCPUOwnerLocked("created").lifetime = 10
	k.containerCPU.taskTotal += 10
	k.accountContainerCPULocked(keys, 1000, true, true, now.Add(2*linux.ClockTick))
	got := k.containerCPU.allocated["created"]
	k.containerCPUMu.Unlock()
	if got != 10 {
		t.Fatalf("Created baseline inherited retired host CPU: total=%d want10", got)
	}
	if usage := k.ContainerCPUUsage(); len(usage) != 1 || usage["created"] != 10 {
		t.Fatalf("owner snapshot retained retired principal: %v", usage)
	}
}

func TestAgedHostCPUObservationsAdvanceWithoutAmplifyingAdjacentIntervals(t *testing.T) {
	k := &Kernel{}
	k.RegisterContainerCPU("a")
	k.RegisterContainerCPU("b")
	id, generation, _, _ := k.ContainerCPUObservation("a")
	guest := map[string]uint64{"a": 0, "b": 0}
	for _, tc := range []struct {
		issued, elapsed   time.Duration
		a, b, host, wantB uint64
		aged              bool
	}{
		{0, 0, 1, 0, 1, 0, false},
		{20 * time.Millisecond, 40 * time.Millisecond, 1101, 0, 101, 0, true},
		{60 * time.Millisecond, 60 * time.Millisecond, 1101, 1, 1102, 1, false},
		{80 * time.Millisecond, 101 * time.Millisecond, 1101, 11, 1202, 11, true},
		{120 * time.Millisecond, 120 * time.Millisecond, 1101, 12, 1203, 12, false},
		{140 * time.Millisecond, 140 * time.Millisecond, 1101, 13, 1213, 22, false},
	} {
		setTaskCPUObservation(k, map[string]uint64{"a": tc.a, "b": tc.b}, tc.a+tc.b)
		k.containerCPUMu.Lock()
		k.fillContainerCPUUsageForTest(guest)
		got, stale := k.accountContainerCPUObservedLocked("b", guest, tc.host, true, id, generation, tc.issued.Nanoseconds(), k.containerCPU.observationStart.Add(tc.elapsed))
		if stale || got != tc.wantB || k.containerCPU.lastEndpointAged != tc.aged {
			t.Errorf("host=%d: total=%d stale=%t aged=%t, want total=%d aged=%t", tc.host, got, stale, k.containerCPU.lastEndpointAged, tc.wantB, tc.aged)
		}
		if conserved := k.containerCPU.allocated["a"] + k.containerCPU.allocated["b"] + k.containerCPU.overhead + k.containerCPU.retiredAllocated; conserved != tc.host {
			t.Errorf("host budget=%d, accounted=%d", tc.host, conserved)
		}
		k.containerCPUMu.Unlock()
	}
	k.containerCPUMu.Lock()
	previousHost, previousTask := k.containerCPU.hostPrev, k.containerCPU.taskPrev
	k.fillContainerCPUUsageForTest(guest)
	_, stale := k.accountContainerCPUObservedLocked("a", guest, 1300, true, id, generation, (100 * time.Millisecond).Nanoseconds(), k.containerCPU.observationStart.Add(160*time.Millisecond))
	if !stale || k.containerCPU.hostPrev != previousHost || k.containerCPU.taskPrev != previousTask {
		t.Error("an earlier prepare consumed newer endpoints")
	}
	k.containerCPUMu.Unlock()
}

func TestRestoreRejectsSharedPhysicalCgroup(t *testing.T) {
	k := &Kernel{containerNames: map[string]string{"a": "first", "b": "second"}, containerCgroupIDs: map[string]string{"a": "shared", "b": "shared"}}
	if err := k.RestoreContainerMapping(map[string]string{"first": "new-a", "second": "new-b"}); err == nil {
		t.Fatal("restore accepted two owners for one physical guest cgroup")
	}
	if id, ok := k.ContainerCgroupID("a"); !ok || id != "shared" {
		t.Fatalf("rejected remap changed source: %q %t", id, ok)
	}
}
