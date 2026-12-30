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
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/kernel/sched"
	"gvisor.dev/gvisor/pkg/sentry/platform/ptrace"
)

// A grow across a 64-CPU boundary between sched_setaffinity's two reads used
// to panic the sentry.
func TestSetCPUMaskToleratesGrowthAcrossSizeBoundary(t *testing.T) {
	p, err := ptrace.New()
	if err != nil {
		t.Fatalf("ptrace.New: %v", err)
	}
	// useHostCores returns right after the size check, so no full Task needed.
	k := &Kernel{Platform: p, useHostCores: true, timekeeper: &Timekeeper{}}
	k.applicationCores.Store(32) // CPUSetSize(32) == 8 bytes.

	mask := sched.NewFullCPUSet(32)
	k.raiseApplicationCores(96, at(0)) // CPUSetSize(96) == 16 bytes.

	task := &Task{k: k}
	if err := task.SetCPUMask(mask); err != nil {
		t.Errorf("SetCPUMask: %v", err)
	}
}

func TestSetCPUMaskRejectsOversizedMask(t *testing.T) {
	p, err := ptrace.New()
	if err != nil {
		t.Fatalf("ptrace.New: %v", err)
	}
	k := &Kernel{Platform: p, useHostCores: true, timekeeper: &Timekeeper{}}
	k.applicationCores.Store(32)

	defer func() {
		if recover() == nil {
			t.Error("SetCPUMask with an oversized mask did not panic")
		}
	}()
	task := &Task{k: k}
	task.SetCPUMask(sched.NewFullCPUSet(96))
}

func newCPUMaskTestTask(t *testing.T, cores uint32) (*Kernel, *Task) {
	t.Helper()
	p, err := ptrace.New()
	if err != nil {
		t.Fatalf("ptrace.New: %v", err)
	}
	k := &Kernel{Platform: p, timekeeper: &Timekeeper{}}
	k.applicationCores.Store(cores)
	ts := &TaskSet{}
	ts.Root = &PIDNamespace{owner: ts, tids: make(map[*Task]ThreadID)}
	tg := &ThreadGroup{}
	tg.pidns = ts.Root
	task := &Task{k: k, tg: tg, allowedCPUMask: sched.NewFullCPUSet(uint(cores))}
	ts.Root.tids[task] = 1
	return k, task
}

func TestCPUMaskFollowsGrowthUntilPinned(t *testing.T) {
	k, task := newCPUMaskTestTask(t, 2)

	k.raiseApplicationCores(8, at(0))
	if mask, pinned := task.cpuMaskState(); mask.NumCPUs() != 8 || pinned {
		t.Errorf("after grow to 8: mask %v pinned %v, want all 8 CPUs unpinned", mask, pinned)
	}

	narrow := sched.NewCPUSet(8)
	narrow.Set(0)
	narrow.Set(1)
	if err := task.SetCPUMask(narrow); err != nil {
		t.Fatalf("SetCPUMask(0-1): %v", err)
	}
	k.raiseApplicationCores(16, at(0))
	if mask, pinned := task.cpuMaskState(); mask.NumCPUs() != 2 || !pinned {
		t.Errorf("pinned to 0-1 then grown to 16: mask %v pinned %v, want 2 CPUs pinned", mask, pinned)
	}

	// Asking for every CPU again is how a task gives up its pin.
	if err := task.SetCPUMask(sched.NewFullCPUSet(16)); err != nil {
		t.Fatalf("SetCPUMask(all): %v", err)
	}
	k.raiseApplicationCores(32, at(0))
	if got := task.CPUMask().NumCPUs(); got != 32 {
		t.Errorf("unpinned then grown to 32: CPUMask has %d CPUs, want 32", got)
	}
}

func TestPinnedCPUMaskWidensOnRaise(t *testing.T) {
	k, task := newCPUMaskTestTask(t, 32) // CPUSetSize(32) == 8 bytes.

	cpu0 := sched.NewCPUSet(32)
	cpu0.Set(0)
	if err := task.SetCPUMask(cpu0); err != nil {
		t.Fatalf("SetCPUMask(0): %v", err)
	}
	k.raiseApplicationCores(96, at(0))

	mask := task.CPUMask()
	if want := sched.CPUSetSize(96); mask.Size() != want {
		t.Errorf("pinned mask is %d bytes after raise to 96, want %d", mask.Size(), want)
	}
	var cpus []uint
	mask.ForEachCPU(func(cpu uint) { cpus = append(cpus, cpu) })
	if len(cpus) != 1 || cpus[0] != 0 {
		t.Errorf("pinned mask has CPUs %v after raise, want only cpu0", cpus)
	}
}
