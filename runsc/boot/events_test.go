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

package boot

import (
	"runtime"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/config"
)

func TestEventReleasesSaveMuWhileWaitingForContainer(t *testing.T) {
	for _, cpuOnly := range []bool{false, true} {
		name := "initial PID check"
		if cpuOnly {
			name = "CPU snapshot"
		}
		t.Run(name, func(t *testing.T) {
			l := &Loader{}
			l.mu.Lock()
			cm := &containerManager{l: l}
			started := make(chan struct{})
			eventDone := make(chan error, 1)
			go func() {
				close(started)
				var out sentryapi.EventOut
				if cpuOnly {
					eventDone <- cm.cpuStats(&sentryapi.EventArgs{CID: "removed"}, &out)
				} else {
					eventDone <- cm.Event(&sentryapi.EventArgs{CID: "removed"}, &out)
				}
			}()
			<-started
			runtime.Gosched()

			checkpointDone := make(chan struct{})
			go func() {
				for i := 0; i < 32; {
					l.saveMu.Lock()
					i++
					l.saveMu.Unlock()
					runtime.Gosched()
				}
				close(checkpointDone)
			}()
			select {
			case <-checkpointDone:
			case <-time.After(2 * time.Second):
				t.Error("saveMu remained held while Event waited for the container lifecycle lock")
			}
			l.mu.Unlock()
			select {
			case err := <-eventDone:
				if err == nil {
					t.Error("Event succeeded for a removed container")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Event did not finish after releasing the container lock")
			}
			<-checkpointDone
		})
	}
}

func TestEventFullReleasesSaveMuWhileWaitingForCPU(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("creating loader: %v", err)
	}
	defer cleanup()
	defer l.Destroy()

	const cid = "foo"
	cm := &containerManager{l: l}
	eventDone := make(chan error, 1)
	saveLocked, lifecycleLocked, eventFinished := true, false, false
	l.saveMu.Lock()
	go func() {
		var out sentryapi.EventOut
		eventDone <- cm.Event(&sentryapi.EventArgs{CID: cid}, &out)
	}()
	defer func() {
		if saveLocked {
			l.saveMu.Unlock()
		}
		if lifecycleLocked {
			l.mu.Unlock()
		}
		if !eventFinished {
			select {
			case <-eventDone:
			case <-time.After(5 * time.Second):
				t.Error("Event did not finish during cleanup")
			}
		}
	}()

	waitForEventMutex := func(cpuSnapshot bool) {
		t.Helper()
		timeout := time.NewTimer(5 * time.Second)
		defer timeout.Stop()
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for {
			stacks := string(log.Stacks(true))
			for _, stack := range strings.Split(stacks, "\n\n") {
				header := strings.SplitN(stack, "\n", 2)[0]
				if !strings.Contains(header, "Mutex.Lock") && !strings.Contains(header, "semacquire") {
					continue
				}
				if strings.Contains(stack, "(*containerManager).Event(") &&
					strings.Contains(stack, "(*containerManager).cpuStats(") == cpuSnapshot &&
					!strings.Contains(stack, "(*Loader).pidsCount(") &&
					!strings.Contains(stack, "(*Loader).containerCount(") {
					return
				}
			}
			select {
			case err := <-eventDone:
				eventFinished = true
				t.Fatalf("Event finished before mutex wait (CPU snapshot=%t): %v", cpuSnapshot, err)
			case <-tick.C:
			case <-timeout.C:
				t.Fatalf("Event did not reach mutex wait (CPU snapshot=%t):\n%s", cpuSnapshot, stacks)
			}
		}
	}

	// The memory snapshot is after all initial lifecycle checks. Trap Event
	// there before taking mu, so the next lifecycle wait must be in cpuStats.
	waitForEventMutex(false)
	t.Log("full Event reached the memory snapshot mutex")
	if l.eventMu.TryLock() {
		l.eventMu.Unlock()
		t.Error("full Event did not exclude kernel replacement while reading memory")
	}
	l.mu.Lock()
	lifecycleLocked = true
	l.saveMu.Unlock()
	saveLocked = false
	waitForEventMutex(true)
	t.Log("full Event reached the CPU snapshot lifecycle wait")
	if l.saveMu.TryLock() {
		l.saveMu.Unlock()
	} else {
		t.Error("full Event held saveMu while waiting for the CPU snapshot lifecycle lock")
	}
	l.k.RetireContainerCPU(cid)
	delete(l.processes, execID{cid: cid})
	l.mu.Unlock()
	lifecycleLocked = false
	select {
	case err := <-eventDone:
		eventFinished = true
		if err == nil || err.Error() != `container "foo" not found` {
			t.Errorf("Event after retirement returned %v, want container not found", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Event did not finish after releasing the container lock")
	}
	if l.eventMu.TryLock() {
		l.eventMu.Unlock()
	} else {
		t.Error("full Event retained its kernel replacement guard after returning")
	}
}

func TestEventCPURejectsRetiredContainer(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatalf("creating loader: %v", err)
	}
	defer cleanup()
	defer l.Destroy()
	const cid = "foo"
	if _, err := l.pidsCount(cid); err != nil {
		t.Fatalf("initial Event existence check: %v", err)
	}
	l.k.AccountContainerCPU(map[string]uint64{cid: 100}, "sentry", 0, false, false)
	l.mu.Lock()
	l.k.RetireContainerCPU(cid)
	delete(l.processes, execID{cid: cid})
	l.mu.Unlock()
	cm := &containerManager{l: l}
	var out sentryapi.EventOut
	if err := cm.cpuStats(&sentryapi.EventArgs{CID: cid}, &out); err == nil {
		t.Fatalf("CPU snapshot succeeded after retirement, total=%d", out.Event.Data.CPU.Usage.Total)
	}
}

func TestEventRejectsRestoreStates(t *testing.T) {
	const cid = "restoring"
	for _, state := range []loaderState{restoringUnstarted, restoreFailed} {
		t.Run(state.String(), func(t *testing.T) {
			for _, full := range []bool{false, true} {
				name := "CPU snapshot"
				if full {
					name = "Event"
				}
				t.Run(name, func(t *testing.T) {
					// A registered container can outlive the kernel being replaced.
					l := &Loader{state: state, processes: map[execID]*execProcess{{cid: cid}: {}}}
					cm := &containerManager{l: l}
					var out sentryapi.EventOut
					var err error
					if full {
						err = cm.Event(&sentryapi.EventArgs{CID: cid}, &out)
					} else {
						err = cm.cpuStats(&sentryapi.EventArgs{CID: cid}, &out)
					}
					if err == nil || !strings.Contains(err.Error(), state.String()) {
						t.Fatalf("stats in state %s returned %v", state, err)
					}
				})
			}
		})
	}
}

func TestV2CPUKeysAndSourceBeforeAndAfterMount(t *testing.T) {
	conf := testConfig()
	conf.InSandboxCgroup = config.InSandboxCgroupV2
	l, cleanup, err := createLoader(conf, testSpec())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	defer l.Destroy()
	if l.k.Cgroup2FS().EverMounted() {
		t.Fatal("created container already mounted its v2 hierarchy")
	}
	l.mu.Lock()
	// Restore can retain a registered container after its init was reaped.
	l.processes[execID{cid: "reaped"}] = &execProcess{}
	l.processes[execID{cid: "created"}] = &execProcess{}
	l.processes[execID{cid: "exec-only", pid: 7}] = &execProcess{}
	// The name index can contain only the latest CID for a repeated name.
	l.containerIDs["shared-name"] = "created"
	l.containerSpecs["shared-name"] = testSpec()
	l.mu.Unlock()
	cm := &containerManager{l: l}
	for _, mounted := range []bool{false, true} {
		cm.l.mu.Lock()
		if mounted {
			err = l.setupCgroup2()
		}
		guest, source, readErr := cm.getCPUUsageLocked()
		cm.l.mu.Unlock()
		if err != nil || readErr != nil {
			t.Fatalf("selecting CPU owners (mounted=%t): setup=%v read=%v", mounted, err, readErr)
		}
		if source != kernel.ContainerCPUSourceTasks {
			t.Fatalf("v2 CPU source (mounted=%t) = %q, want %q", mounted, source, kernel.ContainerCPUSourceTasks)
		}
		for _, cid := range []string{"foo", "reaped", "created"} {
			if _, present := guest[cid]; !present {
				t.Errorf("registered owner %q missing (mounted=%t): %v", cid, mounted, guest)
			}
		}
		if _, exec := guest["exec-only"]; exec {
			t.Fatalf("exec entry created a separate container owner (mounted=%t): %v", mounted, guest)
		}
	}
}
