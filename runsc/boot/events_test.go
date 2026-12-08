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
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	controlserver "gvisor.dev/gvisor/pkg/control/server"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fd"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/control"
	"gvisor.dev/gvisor/pkg/sentry/control/controlapi"
	"gvisor.dev/gvisor/pkg/sentry/fscheckpoint"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/state"
	"gvisor.dev/gvisor/pkg/sentry/state/checkpointfiles"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
	"gvisor.dev/gvisor/pkg/sentry/state/stateipc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/state/statefile"
	"gvisor.dev/gvisor/pkg/timing"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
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
			eventDone := make(chan error, 1)
			go func() {
				var out sentryapi.EventOut
				if cpuOnly {
					eventDone <- cm.cpuStats(&sentryapi.EventArgs{CID: "removed"}, &out, nil, true)
				} else {
					eventDone <- cm.EventV2(&sentryapi.EventArgs{CID: "removed"}, &out)
				}
			}()
			// Confirm the Event goroutine is waiting for mu before probing
			// saveMu; scheduling the goroutine alone does not establish this.
			deadline := time.Now().Add(5 * time.Second)
			for {
				waiting := false
				for _, stack := range strings.Split(string(log.Stacks(true)), "\n\n") {
					header := strings.SplitN(stack, "\n", 2)[0]
					if !strings.Contains(header, "Mutex.Lock") && !strings.Contains(header, "semacquire") {
						continue
					}
					if cpuOnly {
						waiting = strings.Contains(stack, "(*containerManager).cpuStats(")
					} else {
						waiting = strings.Contains(stack, "(*containerManager).event(")
					}
					if waiting {
						break
					}
				}
				if waiting {
					break
				}
				if time.Now().After(deadline) {
					l.mu.Unlock()
					select {
					case <-eventDone:
					case <-time.After(5 * time.Second):
						t.Error("Event did not finish during cleanup")
					}
					t.Fatal("Event did not reach the container lifecycle mutex wait")
				}
				time.Sleep(time.Millisecond)
			}

			if l.saveMu.TryLock() {
				l.saveMu.Unlock()
			} else {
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
		})
	}
}

func TestEventFullReleasesSaveMuWhileWaitingForCPU(t *testing.T) {
	for name, replacement := range map[string]bool{"removed": false, "same CID replacement": true} {
		t.Run(name, func(t *testing.T) {
			l, cleanup, err := createLoader(testConfig(), testSpec())
			if err != nil {
				t.Fatalf("creating loader: %v", err)
			}
			defer cleanup()
			defer l.Destroy()

			const cid = "foo"
			l.mu.Lock()
			original := l.processes[execID{cid: cid}]
			l.mu.Unlock()
			cm := &containerManager{l: l}
			eventDone := make(chan error, 1)
			saveLocked, lifecycleLocked, eventFinished := true, false, false
			l.saveMu.Lock()
			go func() {
				var out sentryapi.EventOut
				eventDone <- cm.EventV2(&sentryapi.EventArgs{CID: cid}, &out)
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
				l.mu.Lock()
				l.processes[execID{cid: cid}] = original
				l.mu.Unlock()
			}()

			waitForEventMutex := func(lifecycleWait bool) {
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
						if strings.Contains(stack, "(*containerManager).event(") &&
							strings.Contains(stack, "(*containerManager).cpuStats(") &&
							strings.Contains(stack, "(*containerManager).waitCPUContainer(") == lifecycleWait {
							return
						}
					}
					select {
					case err := <-eventDone:
						eventFinished = true
						t.Fatalf("Event finished before mutex wait (lifecycle wait=%t): %v", lifecycleWait, err)
					case <-tick.C:
					case <-timeout.C:
						t.Fatalf("Event did not reach mutex wait (lifecycle wait=%t):\n%s", lifecycleWait, stacks)
					}
				}
			}

			// Trap the CPU checkpoint wait after the initial instance check, then
			// require the retry to wait for the lifecycle mutex without saveMu.
			waitForEventMutex(false)
			t.Log("full Event reached the CPU checkpoint mutex")
			if l.eventMu.TryLock() {
				l.eventMu.Unlock()
				t.Error("full Event did not exclude kernel replacement while sampling CPU")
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
			if replacement {
				l.processes[execID{cid: cid}] = &execProcess{}
			} else {
				delete(l.processes, execID{cid: cid})
			}
			l.mu.Unlock()
			lifecycleLocked = false
			select {
			case err := <-eventDone:
				eventFinished = true
				want := `container "foo" not found`
				if replacement {
					want = `container "foo" was replaced during Event`
				}
				if err == nil || err.Error() != want {
					t.Errorf("Event after retirement returned %v, want %s", err, want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Event did not finish after releasing the container lock")
			}
			if l.eventMu.TryLock() {
				l.eventMu.Unlock()
			} else {
				t.Error("full Event retained its kernel replacement guard after returning")
			}
		})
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
	l.mu.Lock()
	l.k.RetireContainerCPU(cid)
	delete(l.processes, execID{cid: cid})
	l.mu.Unlock()
	cm := &containerManager{l: l}
	var out sentryapi.EventOut
	if err := cm.cpuStats(&sentryapi.EventArgs{CID: cid}, &out, nil, true); err == nil {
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
						err = cm.EventV2(&sentryapi.EventArgs{CID: cid}, &out)
					} else {
						err = cm.cpuStats(&sentryapi.EventArgs{CID: cid}, &out, nil, true)
					}
					if err == nil || !strings.Contains(err.Error(), state.String()) {
						t.Fatalf("stats in state %s returned %v", state, err)
					}
				})
			}
		})
	}
}

func TestCPUOwnerKeysBeforeAndAfterV2Mount(t *testing.T) {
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
		guest := cm.cpuOwnersLocked()
		cm.l.mu.Unlock()
		if err != nil {
			t.Fatalf("selecting CPU owners (mounted=%t): setup=%v", mounted, err)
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

func TestEventCPUSnapshotWaitsForCheckpoint(t *testing.T) {
	conf := testConfig()
	conf.InSandboxCgroup = config.InSandboxCgroupV1
	l, cleanup, err := createLoader(conf, testSpec())
	if err != nil {
		t.Fatalf("creating loader: %v", err)
	}
	defer cleanup()
	defer l.Destroy()
	cm := &containerManager{l: l}
	eventDone := make(chan error, 1)
	saveLocked, finished := true, false
	l.saveMu.Lock()
	defer func() {
		if saveLocked {
			l.saveMu.Unlock()
		}
		if !finished {
			select {
			case <-eventDone:
			case <-time.After(5 * time.Second):
				t.Error("CPU snapshot did not finish during cleanup")
			}
		}
	}()
	go func() {
		var out sentryapi.EventOut
		eventDone <- cm.cpuStats(&sentryapi.EventArgs{CID: "foo"}, &out, nil, true)
	}()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
wait:
	for {
		for _, stack := range strings.Split(string(log.Stacks(true)), "\n\n") {
			header := strings.SplitN(stack, "\n", 2)[0]
			if (strings.Contains(header, "Mutex.Lock") || strings.Contains(header, "semacquire")) && strings.Contains(stack, "(*containerManager).cpuStats(") {
				break wait
			}
		}
		select {
		case err := <-eventDone:
			finished = true
			t.Fatalf("CPU snapshot bypassed the checkpoint mutex: %v", err)
		case <-tick.C:
		case <-deadline.C:
			t.Fatal("CPU snapshot did not reach the checkpoint mutex wait")
		}
	}
	if l.mu.TryLock() {
		l.mu.Unlock()
	} else {
		t.Error("CPU snapshot held the lifecycle mutex while waiting for checkpoint")
	}
	l.saveMu.Unlock()
	saveLocked = false
	select {
	case err := <-eventDone:
		finished = true
		if err != nil {
			t.Fatalf("CPU snapshot after checkpoint: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("CPU snapshot did not finish after checkpoint")
	}
}

func TestV1CPUOwnerKeys(t *testing.T) {
	conf := testConfig()
	conf.InSandboxCgroup = config.InSandboxCgroupV1
	l, cleanup, err := createLoader(conf, testSpec())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	defer l.Destroy()
	l.k.RegisterContainerCPU("reaped")
	l.k.RegisterContainerCPU("created")
	l.mu.Lock()
	l.processes[execID{cid: "reaped"}] = &execProcess{}
	l.processes[execID{cid: "created"}] = &execProcess{}
	l.processes[execID{cid: "exec-only", pid: 7}] = &execProcess{}
	l.containerIDs["shared-name"] = "created"
	l.containerSpecs["shared-name"] = testSpec()
	cm := &containerManager{l: l}
	guest := cm.cpuOwnersLocked()
	l.mu.Unlock()

	for _, cid := range []string{"foo", "reaped", "created"} {
		if _, present := guest[cid]; !present {
			t.Errorf("registered owner %q missing: %v", cid, guest)
		}
	}
	if _, exec := guest["exec-only"]; exec {
		t.Fatalf("exec entry created a separate container owner: %v", guest)
	}
}

func TestLegacyAndV2EventRPC(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	defer l.Destroy()
	sock := fmt.Sprintf("\x00ctrl-event-test.%010d", rand.Int())
	controlFD, err := controlserver.CreateSocket(sock)
	if err != nil {
		t.Fatal(err)
	}
	ctrl, err := newController(controlFD, l)
	if err != nil {
		unix.Close(controlFD)
		t.Fatal(err)
	}
	ctrl.srv.StartServing()
	defer ctrl.stop()
	conn, err := unet.Connect(sock, false)
	if err != nil {
		t.Fatal(err)
	}
	client := urpc.NewClient(conn)
	defer client.Close()
	cid := "foo"
	var legacy sentryapi.EventOut
	if err := client.Call(sentryapi.ContMgrEvent, &cid, &legacy); err != nil {
		t.Fatalf("legacy string Event RPC: %v", err)
	}
	if _, ok := legacy.ContainerUsage[cid]; !ok || legacy.Event.Data.CPU.Usage.Total != 0 {
		t.Fatalf("legacy Event must supply a raw snapshot for client scaling: %+v", legacy)
	}
	var observation sentryapi.CPUObservation
	if err := client.Call(sentryapi.ContMgrPrepareEvent, &cid, &observation); err != nil {
		t.Fatalf("preflight RPC: %v", err)
	}
	if observation.EpochID == "" {
		t.Fatal("preflight did not identify kernel epoch")
	}
	l.k.BeginContainerCPURetirement("other-owner")
	var stale sentryapi.EventOut
	if err := client.Call(sentryapi.ContMgrEventV2, &sentryapi.EventArgs{CID: cid, HostConfigured: true, HostValid: true, HostCPU: 100, Observation: observation}, &stale); err != nil {
		t.Fatal(err)
	}
	if !stale.CPUObservationStale {
		t.Fatal("wire Event accepted a host read preceding another owner's retirement")
	}
	// Exercise a successful configured-host sample over the same wire API.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if err := client.Call(sentryapi.ContMgrPrepareEvent, &cid, &observation); err != nil {
			t.Fatal(err)
		}
		var sampled sentryapi.EventOut
		if err := client.Call(sentryapi.ContMgrEventV2, &sentryapi.EventArgs{CID: cid, HostConfigured: true, HostValid: true, HostCPU: 100, Observation: observation}, &sampled); err != nil {
			t.Fatal(err)
		}
		if !sampled.CPUObservationStale {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no fresh configured-host sample crossed the RPC boundary")
		}
	}
	var current sentryapi.EventOut
	if err := client.Call(sentryapi.ContMgrEventV2, &sentryapi.EventArgs{CID: cid}, &current); err != nil {
		t.Fatalf("versioned host-observation Event RPC: %v", err)
	}
	if _, ok := current.ContainerUsage[cid]; !ok {
		t.Fatalf("V2 owner missing: %+v", current)
	}
}

func TestDelayedCheckpointExecCannotCrossOwnerRetirement(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	defer l.Destroy()
	owner, err := l.k.ContainerCPUOwner("foo")
	if err != nil {
		t.Fatal(err)
	}
	unpinned := &control.ExecArgs{}
	unpinned.ContainerID = "foo"
	if _, _, _, err := control.ExecAsync(&control.Proc{Kernel: l.k}, unpinned, nil); err == nil || !strings.Contains(err.Error(), "requires a pinned") {
		t.Fatalf("unpinned internal helper accepted: %v", err)
	}
	// The helper has already pinned the old leader's owner before it waits.
	args := &control.ExecArgs{}
	args.ContainerID = "foo"
	l.k.BeginContainerCPURetirement("foo")
	if _, _, _, err := control.ExecAsync(&control.Proc{Kernel: l.k}, args, owner); err == nil || !strings.Contains(err.Error(), "instance no longer accepts") {
		t.Fatalf("checkpoint helper after begin-destroy: %v", err)
	}
	l.k.RetireContainerCPU("foo")
	l.k.RegisterContainerName("foo", "replacement")
	if _, _, _, err := control.ExecAsync(&control.Proc{Kernel: l.k}, args, owner); err == nil || !strings.Contains(err.Error(), "instance no longer accepts") {
		t.Fatalf("checkpoint helper on replacement: %v", err)
	}
	args.PIDNamespace = l.k.RootPIDNamespace()
	var status uint32
	if err := (&control.Proc{Kernel: l.k}).Exec(args, &status); err == nil || !strings.Contains(err.Error(), "requires a pinned") {
		t.Fatalf("direct Proc.Exec on replacement: %v", err)
	}
}

type eventBlockingNetworkStack struct {
	inet.Stack
	entered chan struct{}
	release chan struct{}
}

func (s *eventBlockingNetworkStack) Interfaces() map[int32]inet.Interface {
	close(s.entered)
	<-s.release
	return s.Stack.Interfaces()
}

func TestEventRejectsLateReplacementAfterCPUSnapshot(t *testing.T) {
	for _, replacement := range []bool{false, true} {
		t.Run(fmt.Sprintf("replacement=%t", replacement), func(t *testing.T) {
			l, cleanup, err := createLoader(testConfig(), testSpec())
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			defer l.Destroy()
			ns := l.k.RootNetworkNamespace()
			originalStack := ns.Stack()
			stack := &eventBlockingNetworkStack{Stack: originalStack, entered: make(chan struct{}), release: make(chan struct{})}
			ns.ResetStack()
			ns.RestoreRootStack(stack)
			defer func() { ns.ResetStack(); ns.RestoreRootStack(originalStack) }()
			l.mu.Lock()
			original := l.processes[execID{cid: "foo"}]
			// Keep another registration so removal reaches the final identity check.
			l.processes[execID{cid: "peer"}] = &execProcess{}
			l.mu.Unlock()
			defer func() {
				l.mu.Lock()
				l.processes[execID{cid: "foo"}] = original
				delete(l.processes, execID{cid: "peer"})
				l.mu.Unlock()
			}()
			done := make(chan error, 1)
			go func() {
				var out sentryapi.EventOut
				done <- (&containerManager{l: l}).EventV2(&sentryapi.EventArgs{CID: "foo"}, &out)
			}()
			released, finished := false, false
			defer func() {
				if !released {
					close(stack.release)
				}
				if !finished {
					select {
					case <-done:
					case <-time.After(5 * time.Second):
						t.Error("late Event did not finish during cleanup")
					}
				}
			}()
			select {
			case <-stack.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("Event did not reach network after CPU")
			}
			if l.eventMu.TryLock() {
				l.eventMu.Unlock()
				t.Error("kernel replacement not excluded during slow stats")
			}
			l.mu.Lock()
			if replacement {
				l.processes[execID{cid: "foo"}] = &execProcess{}
			} else {
				delete(l.processes, execID{cid: "foo"})
			}
			l.mu.Unlock()
			close(stack.release)
			released = true
			select {
			case err := <-done:
				finished = true
				want := `container "foo" not found`
				if replacement {
					want = `container "foo" was replaced during Event`
				}
				if err == nil || err.Error() != want {
					t.Fatalf("late lifecycle check=%v, want %s", err, want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Event did not finish after slow stats")
			}
		})
	}
}

func TestSaveRestoreHelperSkipsRetiredOwner(t *testing.T) {
	spec := testSpec()
	spec.Process.Args = []string{"/bin/sleep", "100"}
	l, cleanup, err := createLoader(testConfig(), spec)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	defer l.Destroy()
	result := make(chan error, 1)
	go func() { result <- <-l.ctrl.manager.startResultChan }()
	if err := l.Run(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	defer func() {
		l.k.Kill(linux.WaitStatusTerminationSignal(linux.SIGKILL))
		l.WaitExit()
	}()
	leader := l.k.GlobalInit().Leader()
	l.k.SaveRestoreExecConfig = &kernel.SaveRestoreExecConfig{Argv: []string{"/bin/false"}, Timeout: time.Second, LeaderTask: leader}
	// The same helper fails when it is actually launched against a live owner.
	if err := control.SaveRestoreExec(l.k, control.SaveRestoreExecResume); err == nil {
		t.Fatal("live failing helper unexpectedly succeeded")
	}
	createArgs := l.root.procArgs
	createArgs.ContainerID = "foo"
	createArgs.ContainerCPUOwner = leader.ContainerCPUOwner()
	createArgs.Origin = kernel.OriginExec
	createArgs.Start = true
	createArgs.InitialSyscallFilter = nil
	createArgs.Filename = "/bin/sleep"
	createArgs.Argv = []string{"/bin/sleep", "100"}
	createArgs.FDTable = l.k.NewFDTable()
	defer createArgs.FDTable.DecRef(l.k.SupervisorContext())
	createArgs.MountNamespace = leader.MountNamespace()
	createArgs.MountNamespace.IncRef()
	created, _, err := l.k.CreateProcess(createArgs)
	if err != nil {
		t.Fatalf("valid atomic external creation: %v", err)
	}
	started := created.Leader().TaskGoroutineState() != kernel.TaskGoroutineNonexistent
	if !started {
		l.k.StartProcess(created)
	} // Ensure a failed assertion still cleans up.
	if err := l.k.SendExternalSignalThreadGroup(created, &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatal(err)
	}
	created.WaitExited()
	if !started {
		t.Fatal("CreateProcess(Start=true) returned before task startup")
	}
	// Keep old namespaces live while the CPU registry changes to a replacement.
	l.k.BeginContainerCPURetirement("foo")
	l.k.RetireContainerCPU("foo")
	l.k.RegisterContainerName("foo", "replacement")
	createArgs.MountNamespace.IncRef()
	if unexpected, _, err := l.k.CreateProcess(createArgs); err == nil {
		l.k.SendExternalSignalThreadGroup(unexpected, &linux.SignalInfo{Signo: int32(linux.SIGKILL)})
		unexpected.WaitExited()
		t.Fatal("Kernel.CreateProcess admitted stale owner after CID reuse")
	} else if !strings.Contains(err.Error(), "instance no longer accepts") {
		t.Fatalf("stale owner was not checked at creation: %v", err)
	}
	if err := control.SaveRestoreExec(l.k, control.SaveRestoreExecSave); err == nil {
		t.Fatal("pre-save accepted a retired checkpoint participant")
	}
	for _, mode := range []control.SaveRestoreExecMode{control.SaveRestoreExecResume, control.SaveRestoreExecRestore} {
		if err := control.SaveRestoreExec(l.k, mode); err != nil {
			t.Fatalf("retired helper became post-%s failure: %v", mode, err)
		}
	}
	if err := control.PostResume(l.k, nil); err != nil {
		t.Fatalf("post-resume rejected expected retired helper: %v", err)
	}
	if !l.k.HasNonExitingContainerTasks("foo") {
		t.Fatal("expected helper skip killed the live sandbox task")
	}
}

func TestEventRejectsReplacedCreatedContainer(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	defer l.Destroy()
	cm := &containerManager{l: l}
	const cid = "not-started"
	if err := l.createSubcontainer(cid, nil); err != nil {
		t.Fatal(err)
	}
	var before sentryapi.CPUObservation
	requestCID := cid
	if err := cm.PrepareEvent(&requestCID, &before); err != nil {
		t.Fatal(err)
	}
	if before.OwnerID == 0 {
		t.Fatal("Created registration has no incarnation")
	}
	// Start's registration must retain the identity assigned at Create.
	l.k.RegisterContainerName(cid, "created-name")
	_, startedGeneration, _, startedID := l.k.ContainerCPUObservation(cid)
	if startedGeneration == before.Generation {
		t.Fatal("Start did not invalidate pre-start host observation")
	}
	if startedID != before.OwnerID {
		t.Fatal("Start changed the target incarnation")
	}
	var preStart sentryapi.EventOut
	if err := cm.EventV2(&sentryapi.EventArgs{CID: cid, HostConfigured: true, HostValid: true, HostCPU: 100, Observation: before}, &preStart); err != nil || !preStart.CPUObservationStale {
		t.Fatalf("pre-start observation accepted: stale=%t err=%v", preStart.CPUObservationStale, err)
	}
	if err := l.destroySubcontainer(cid); err != nil {
		t.Fatal(err)
	}
	if err := l.createSubcontainer(cid, nil); err != nil {
		t.Fatal(err)
	}
	defer l.destroySubcontainer(cid)
	var after sentryapi.CPUObservation
	if err := cm.PrepareEvent(&requestCID, &after); err != nil {
		t.Fatal(err)
	}
	if after.OwnerID == 0 || after.OwnerID == before.OwnerID {
		t.Fatalf("replacement identity: before=%+v after=%+v", before, after)
	}
	var out sentryapi.EventOut
	args := sentryapi.EventArgs{CID: cid, HostConfigured: true, HostValid: true, HostCPU: 100, Observation: before}
	if err := cm.EventV2(&args, &out); err == nil || !strings.Contains(err.Error(), "was replaced during Event") {
		t.Fatalf("Event accepted a replacement Created registration: %v", err)
	}
}

type lifecycleCheckpointSaver struct {
	*Loader
	entered chan struct{}
	proceed chan bool
	result  chan error
}

func (s *lifecycleCheckpointSaver) SaveAsync() error {
	close(s.entered)
	if !<-s.proceed {
		return fmt.Errorf("checkpoint test aborted")
	}
	err := s.Loader.SaveAsync()
	s.result <- err
	return err
}

func TestDestroyReapedInitDoesNotBlockGuestSaveAsync(t *testing.T) {
	spec := testSpec()
	spec.Annotations = map[string]string{annotationCheckpointEnable: "true"}
	spec.Mounts = append(spec.Mounts, specs.Mount{Type: "proc", Destination: "/proc"})
	spec.Process.Args = []string{"/bin/sh", "-c", "echo 1 > /proc/gvisor/checkpoint; sleep 100"}
	l, cleanup, err := createLoader(testConfig(), spec)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	defer l.Destroy()
	saver := &lifecycleCheckpointSaver{Loader: l, entered: make(chan struct{}), proceed: make(chan bool, 1), result: make(chan error, 1)}
	l.k.SetSaver(saver)
	result := make(chan error, 1)
	go func() { result <- <-l.ctrl.manager.startResultChan }()
	if err := l.Run(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	released := false
	defer func() {
		if !released {
			saver.proceed <- false
		}
		l.k.Kill(linux.WaitStatusTerminationSignal(linux.SIGKILL))
		l.WaitExit()
	}()
	select {
	case <-saver.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("guest did not enter checkpoint syscall")
	}
	l.mu.Lock()
	l.processes[execID{cid: "foo"}].tg = nil
	l.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- l.destroySubcontainer("foo") }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		waiting := false
		for _, stack := range strings.Split(string(log.Stacks(true)), "\n\n") {
			if strings.Contains(stack, "(*Kernel).Pause(") && strings.Contains(stack, "(*Loader).destroySubcontainer(") {
				waiting = true
				break
			}
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("destroy did not reach Pause while guest syscall was active")
		}
		time.Sleep(time.Millisecond)
	}
	available := l.mu.TryLock()
	if available {
		l.mu.Unlock()
	} else {
		t.Error("destroy held Loader.mu while Pause waited for a guest checkpoint")
	}
	saver.proceed <- available
	released = true
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("destroy did not finish after releasing checkpoint syscall")
	}
	if available {
		select {
		case err := <-saver.result:
			if err != linuxerr.ENXIO {
				t.Fatalf("unconfigured guest checkpoint=%v, want ENXIO", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("SaveAsync remained blocked")
		}
	}
}

// startLifecycleTestContainer retains a live root peer while a separate
// container's helper and teardown paths are exercised.
func startLifecycleTestContainer(t *testing.T) (*Loader, *kernel.ThreadGroup, func()) {
	t.Helper()
	return startLifecycleTestContainerWithConfig(t, testConfig())
}

func startLifecycleTestContainerWithConfig(t *testing.T, conf *config.Config, writableRoots ...string) (*Loader, *kernel.ThreadGroup, func()) {
	t.Helper()
	spec := testSpec()
	spec.Process.Args = []string{"/bin/sleep", "100"}
	for _, root := range writableRoots {
		spec.Mounts = append(spec.Mounts, specs.Mount{Type: "bind", Source: root, Destination: root, Options: []string{"bind", "rw"}})
	}
	return startLifecycleTestContainerWithSpec(t, conf, spec, writableRoots...)
}

func startLifecycleTestContainerWithSpec(t *testing.T, conf *config.Config, spec *specs.Spec, writableRoots ...string) (*Loader, *kernel.ThreadGroup, func()) {
	t.Helper()
	l, cleanup, err := createLoader(conf, spec, writableRoots...)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan error, 1)
	go func() { started <- <-l.ctrl.manager.startResultChan }()
	if err := l.Run(); err != nil {
		l.Destroy()
		cleanup()
		t.Fatal(err)
	}
	if err := <-started; err != nil {
		l.Destroy()
		cleanup()
		t.Fatal(err)
	}
	const cid = "hook-container"
	l.k.RegisterContainerName(cid, "hook-owner")
	args := l.root.procArgs
	args.ContainerID = cid
	args.Start = true
	args.Filename = "/bin/sleep"
	args.Argv = []string{"/bin/sleep", "100"}
	args.MountNamespace = l.k.GlobalInit().Leader().MountNamespace()
	args.MountNamespace.IncRef()
	pidns := l.k.RootPIDNamespace().NewChild(l.k.SupervisorContext(), l.k, l.k.RootUserNamespace())
	args.PIDNamespace = pidns
	tg, _, err := l.k.CreateProcess(args)
	finish := func() {
		done := make(chan struct{})
		go func() {
			l.pauseMu.Lock()
			for _, stop := range l.operatorPauses {
				stop.active = false
				if !stop.suspended {
					l.k.Unpause()
				}
			}
			l.operatorPauses = nil
			l.notifyPauseChangedLocked()
			l.pauseMu.Unlock()
			l.k.Kill(linux.WaitStatusTerminationSignal(linux.SIGKILL))
			l.WaitExit()
			pidns.DecRef(l.k.SupervisorContext())
			l.Destroy()
			cleanup()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("lifecycle fixture cleanup blocked")
		}
	}
	if err != nil {
		finish()
		t.Fatal(err)
	}
	l.mu.Lock()
	l.processes[execID{cid: cid}] = &execProcess{tg: tg}
	l.registerContainerNameLocked(spec, cid, "hook-owner")
	l.mu.Unlock()
	l.k.SaveRestoreExecConfig = &kernel.SaveRestoreExecConfig{Argv: []string{"/bin/sleep", "100"}, Timeout: 10 * time.Second, LeaderTask: tg.Leader()}
	return l, tg, finish
}

func waitLifecycleHelper(t *testing.T, l *Loader, cid string) *kernel.ThreadGroup {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, task := range l.k.TaskSet().Root.Tasks() {
			if task.ContainerID() == cid && task.Origin == kernel.OriginExec && task.ExitState() == kernel.TaskExitNone {
				return task.ThreadGroup()
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("checkpoint helper did not start")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestHelperCancellationRecordsFirstExitCause(t *testing.T) {
	for _, mode := range []control.SaveRestoreExecMode{control.SaveRestoreExecSave, control.SaveRestoreExecResume, control.SaveRestoreExecRestore} {
		for _, teardownFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/teardownFirst=%t", mode, teardownFirst), func(t *testing.T) {
				l, tg, cleanup := startLifecycleTestContainer(t)
				defer cleanup()
				cid := tg.Leader().ContainerID()
				done := make(chan error, 1)
				go func() { done <- control.SaveRestoreExec(l.k, mode) }()
				helper := waitLifecycleHelper(t, l, cid)
				if !teardownFirst {
					if err := l.k.SendExternalSignalThreadGroup(helper, &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
						t.Fatal(err)
					}
				}
				l.k.BeginContainerCPURetirement(cid)
				if err := l.k.KillContainerTasks(cid); err != nil {
					t.Fatal(err)
				}
				if got := helper.KilledByContainerTeardown(); got != teardownFirst {
					t.Fatalf("cause=%t want%t", got, teardownFirst)
				}
				select {
				case err := <-done:
					wantError := !teardownFirst || mode == control.SaveRestoreExecSave
					if (err != nil) != wantError {
						t.Fatalf("helper result=%v wantError=%t", err, wantError)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("helper result was not returned")
				}
				if !l.k.HasNonExitingContainerTasks("foo") {
					t.Fatal("helper cancellation killed peer")
				}
			})
		}
	}
}

func TestPostHooksAllowDestroy(t *testing.T) {
	for _, phase := range []string{"explicit resume", "restore"} {
		t.Run(phase, func(t *testing.T) {
			l, tg, cleanup := startLifecycleTestContainer(t)
			defer cleanup()
			cid := tg.Leader().ContainerID()
			postDone := make(chan error, 1)
			switch phase {
			case "explicit resume":
				cm := &containerManager{l: l}
				if err := cm.Pause(nil, nil); err != nil {
					t.Fatal(err)
				}
				l.eventMu.RLock()
				l.checkpointMu.Lock()
				phase := l.newCheckpointPost()
				go func() {
					defer l.eventMu.RUnlock()
					defer l.checkpointMu.Unlock()
					l.postResumeLocked(phase, nil) // +checklocksforce: transferred leases.
				}()
				go func() { postDone <- cm.Resume(nil, nil) }()
			case "restore":
				r := &restorer{cm: &containerManager{l: l}}
				timer := timing.New("post restore cancellation", time.Now())
				l.eventMu.RLock()
				l.checkpointMu.Lock()
				unlock := func() { l.checkpointMu.Unlock(); l.eventMu.RUnlock() }
				phase := l.newCheckpointPost()
				go func() { postDone <- r.postRestore(l.k, timer.Fork("post restore"), timer, phase, unlock) }()
			}
			waitLifecycleHelper(t, l, cid)
			destroyDone := make(chan error, 1)
			go func() { destroyDone <- l.destroySubcontainer(cid) }()
			select {
			case err := <-destroyDone:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("destroy blocked behind running helper")
			}
			select {
			case err := <-postDone:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("post hook did not handle teardown")
			}
			if !l.k.HasNonExitingContainerTasks("foo") {
				t.Fatal("intentional destroy failed peer sandbox")
			}
		})
	}
}

// checkpointErrorWriter keeps the snapshot open until the next attempt is
// queued. Failing the header exercises the real resume handoff without saving
// host filesystem state in this in-process fixture.
type checkpointErrorWriter struct {
	entered chan struct{}
	proceed chan struct{}
}

func (w *checkpointErrorWriter) Write([]byte) (int, error) {
	close(w.entered)
	if w.proceed != nil {
		<-w.proceed
	}
	return 0, linuxerr.EIO
}

func TestSaveWithOptsTransfersPostPhase(t *testing.T) {
	l, tg, cleanup := startLifecycleTestContainer(t)
	defer cleanup()
	cid := tg.Leader().ContainerID()
	first := &checkpointErrorWriter{entered: make(chan struct{}), proceed: make(chan struct{})}
	defer func() {
		select {
		case <-first.proceed:
		default:
			close(first.proceed)
		}
	}()
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- l.saveWithOpts(&state.SaveOpts{Resume: true, Destination: first}, &controlapi.SaveRestoreExecOpts{
			Argv:        "/bin/sh -c [${IFS}$GVISOR_SAVE_RESTORE_AUTO_EXEC_MODE${IFS}=${IFS}save${IFS}]||sleep${IFS}100",
			ContainerID: cid, Timeout: 10 * time.Second,
		})
	}()
	select {
	case <-first.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first checkpoint did not enter snapshot")
	}
	assertCheckpointBusy := func() {
		t.Helper()
		writer := &checkpointErrorWriter{entered: make(chan struct{})}
		done := make(chan error, 1)
		go func() {
			done <- l.saveWithOpts(&state.SaveOpts{Resume: true, Destination: writer}, &controlapi.SaveRestoreExecOpts{Argv: "/bin/false", ContainerID: cid, Timeout: time.Second})
		}()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "phase is in progress") {
				t.Fatalf("conflicting checkpoint=%v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("conflicting checkpoint blocked")
		}
		select {
		case <-writer.entered:
			t.Fatal("conflicting checkpoint reached snapshot")
		default:
		}
		// Standalone filesystem saving must not terminate the kernel or
		// consume its output descriptors during an accepted full attempt.
		fsArgs := &sentryapi.FSSaveArgs{ExitAfterSaving: true}
		for i := 0; i < 4; i++ {
			file, err := os.OpenFile("/dev/null", os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			fsArgs.Files = append(fsArgs.Files, file)
		}
		defer fsArgs.FilePayload.Close()
		fsDone := make(chan error, 1)
		go func() { fsDone <- (&containerManager{l: l}).FSSave(fsArgs, nil) }()
		select {
		case err := <-fsDone:
			if !errors.Is(err, sentryapi.ErrCheckpointBusy) {
				t.Fatalf("conflicting filesystem checkpoint=%v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("conflicting filesystem checkpoint blocked")
		}
		for _, file := range fsArgs.Files {
			if _, err := file.Stat(); err != nil {
				t.Fatalf("busy filesystem checkpoint consumed an output: %v", err)
			}
		}
		if l.k.TaskSet().IsExiting() {
			t.Fatal("busy filesystem checkpoint terminated the kernel")
		}
	}
	assertCheckpointBusy()
	close(first.proceed)
	select {
	case err := <-firstDone:
		if err == nil || !strings.Contains(err.Error(), "statefile.NewWriter") {
			t.Fatalf("snapshot result=%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("snapshot did not return")
	}
	waitLifecycleHelper(t, l, cid)
	assertCheckpointBusy()
	cm := &containerManager{l: l}
	paused := make(chan error, 1)
	go func() { paused <- cm.Pause(nil, nil) }()
	select {
	case err := <-paused:
		if err == nil || !strings.Contains(err.Error(), "helper is running") {
			t.Fatalf("Pause during active helper=%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Pause blocked behind active helper")
	}
	resumed := make(chan error, 1)
	go func() { resumed <- cm.Resume(nil, nil) }()
	destroyDone := make(chan error, 1)
	go func() { destroyDone <- l.destroySubcontainer(cid) }()
	select {
	case err := <-destroyDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("destroy blocked behind helper")
	}
	select {
	case err := <-resumed:
		if err != nil {
			t.Fatalf("Resume repeated recoverable snapshot error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Resume did not finish after helper teardown")
	}
	if !l.k.HasNonExitingContainerTasks("foo") {
		t.Fatal("recoverable snapshot error killed peer")
	}
}

func TestCheckpointRejectsReplacementUnderStableName(t *testing.T) {
	conf := testConfig()
	conf.FileAccess = config.FileAccessShared
	conf.FileAccessMounts = config.FileAccessShared
	dir := t.TempDir()
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	ready, release := filepath.Join(dir, "ready"), filepath.Join(dir, "release")
	hook := filepath.Join(dir, "hook.sh")
	script := fmt.Sprintf("#!/bin/sh\nif [ \"$GVISOR_SAVE_RESTORE_AUTO_EXEC_MODE\" = save ]; then\n: > %q\nwhile [ ! -e %q ]; do sleep 0.01; done\nfi\n", ready, release)
	if err := os.WriteFile(hook, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	l, tg, cleanup := startLifecycleTestContainerWithConfig(t, conf, dir)
	defer cleanup()
	defer os.WriteFile(release, nil, 0644)
	writer := &checkpointErrorWriter{entered: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		done <- l.saveWithOpts(&state.SaveOpts{Resume: true, Destination: writer}, &controlapi.SaveRestoreExecOpts{Argv: "/bin/sh " + hook, ContainerID: tg.Leader().ContainerID(), Timeout: 10 * time.Second})
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatal("pre-save hook did not reach gate")
		}
		time.Sleep(time.Millisecond)
	}
	const replacement = "replacement-cid"
	l.k.RegisterContainerName(replacement, "hook-owner")
	args := l.root.procArgs
	args.ContainerID, args.Start = replacement, true
	args.Filename, args.Argv = "/bin/sleep", []string{"/bin/sleep", "100"}
	args.MountNamespace = tg.Leader().MountNamespace()
	args.MountNamespace.IncRef()
	pidns := l.k.RootPIDNamespace().NewChild(l.k.SupervisorContext(), l.k, l.k.RootUserNamespace())
	defer pidns.DecRef(l.k.SupervisorContext())
	args.PIDNamespace = pidns
	replacementTG, _, err := l.k.CreateProcess(args)
	if err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	l.processes[execID{cid: replacement}] = &execProcess{tg: replacementTG}
	l.registerContainerNameLocked(testSpec(), replacement, "hook-owner")
	l.mu.Unlock()
	if err := os.WriteFile(release, nil, 0644); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "membership changed") {
			t.Fatalf("replacement checkpoint=%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("checkpoint did not return after hook gate")
	}
	select {
	case <-writer.entered:
		t.Fatal("unprepared replacement reached snapshot")
	default:
	}
}

func TestCheckpointRejectsChangedParticipant(t *testing.T) {
	for _, test := range []struct {
		name                   string
		startDuringPreparation bool
		useCheckpointGofer     bool
		destroyHookOwner       bool
		transientParticipant   bool
	}{
		{name: "removed participant"},
		{name: "init started in the same process registration", startDuringPreparation: true},
		{name: "removed participant with checkpoint gofer", useCheckpointGofer: true},
		{name: "removed SAVE hook owner with checkpoint gofer", useCheckpointGofer: true, destroyHookOwner: true},
		{name: "transient participant with checkpoint gofer", useCheckpointGofer: true, transientParticipant: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			conf := testConfig()
			conf.FileAccess = config.FileAccessShared
			conf.FileAccessMounts = config.FileAccessShared
			dir := t.TempDir()
			if err := os.Chmod(dir, 0755); err != nil {
				t.Fatal(err)
			}
			ready, release := filepath.Join(dir, "ready"), filepath.Join(dir, "release")
			hook := filepath.Join(dir, "hook.sh")
			script := fmt.Sprintf("#!/bin/sh\nif [ \"$GVISOR_SAVE_RESTORE_AUTO_EXEC_MODE\" = save ]; then\n: > %q\nwhile [ ! -e %q ]; do sleep 0.01; done\nfi\n", ready, release)
			if err := os.WriteFile(hook, []byte(script), 0755); err != nil {
				t.Fatal(err)
			}
			l, owner, cleanup := startLifecycleTestContainerWithConfig(t, conf, dir)
			defer cleanup()
			defer func() { _ = os.WriteFile(release, nil, 0644) }()

			// The other participant can be removed or started without disturbing
			// the SAVE hook. When its owner is removed, this peer survives.
			const cid = "changed-participant"
			l.k.RegisterContainerName(cid, "changed-owner")
			pidns := l.k.RootPIDNamespace().NewChild(l.k.SupervisorContext(), l.k, l.k.RootUserNamespace())
			defer pidns.DecRef(l.k.SupervisorContext())
			createInit := func() *kernel.ThreadGroup {
				t.Helper()
				args := l.root.procArgs
				args.ContainerID, args.Start = cid, true
				args.Filename, args.Argv = "/bin/sleep", []string{"/bin/sleep", "100"}
				args.MountNamespace = owner.Leader().MountNamespace()
				args.MountNamespace.IncRef()
				args.PIDNamespace = pidns
				tg, _, err := l.k.CreateProcess(args)
				if err != nil {
					t.Fatal(err)
				}
				return tg
			}
			process := &execProcess{}
			if !test.startDuringPreparation {
				process.tg = createInit()
			}
			l.mu.Lock()
			l.processes[execID{cid: cid}] = process
			l.registerContainerNameLocked(testSpec(), cid, "changed-owner")
			l.mu.Unlock()

			execOpts := controlapi.SaveRestoreExecOpts{
				Argv:        "/bin/sh " + hook,
				ContainerID: owner.Leader().ContainerID(),
				Timeout:     10 * time.Second,
			}
			saved := make(chan error, 1)
			var writer *checkpointErrorWriter
			var gofer checkpointGoferTestServer
			if test.useCheckpointGofer {
				gofer = checkpointGoferTestServer{
					checkpointfiles.StateFileName:         {},
					checkpointfiles.PagesMetadataFileName: {},
					checkpointfiles.PagesFileName:         {},
				}
				socket := startCheckpointGoferTestServer(t, gofer)
				opts := &controlapi.SaveOpts{
					UseCheckpointGofer: true,
					HavePagesFile:      true,
					Resume:             true,
					ExecOpts:           execOpts,
					FilePayload:        urpc.FilePayload{Files: []*os.File{socket}},
				}
				go func() { saved <- l.save(opts) }()
			} else {
				writer = &checkpointErrorWriter{entered: make(chan struct{})}
				go func() {
					saved <- l.saveWithOpts(&state.SaveOpts{Resume: true, Destination: writer}, &execOpts)
				}()
			}
			waitForCheckpointHook(t, ready)
			beforeChurn := l.GetContainerSpecs()
			if test.startDuringPreparation {
				// A failed Start can leave its name and wrapper registered. A
				// later successful retry assigns init without replacing either.
				func() {
					deadline := time.Now().Add(5 * time.Second)
					for !l.saveMu.TryLock() {
						if time.Now().After(deadline) {
							t.Fatal("starting the participant blocked during checkpoint preparation")
						}
						time.Sleep(time.Millisecond)
					}
					defer l.saveMu.Unlock()
					tg := createInit()
					l.mu.Lock()
					process.tg = tg
					l.mu.Unlock()
				}()
			} else {
				victim := cid
				if test.destroyHookOwner {
					victim = owner.Leader().ContainerID()
				}
				if test.transientParticipant {
					victim = "transient-participant"
				}
				destroyed := make(chan error, 1)
				go func() {
					if test.transientParticipant {
						// Restore the original participant set before the hook
						// returns, so a final identity comparison misses the change.
						if err := l.createSubcontainer(victim, nil); err != nil {
							destroyed <- fmt.Errorf("creating transient participant: %w", err)
							return
						}
						l.saveMu.Lock()
						l.mu.Lock()
						l.k.RegisterContainerName(victim, victim)
						l.registerContainerNameLocked(testSpec(), victim, victim)
						l.mu.Unlock()
						l.saveMu.Unlock()
					}
					destroyed <- l.destroySubcontainer(victim)
				}()
				select {
				case err := <-destroyed:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("participant deletion blocked during checkpoint preparation")
				}
			}
			if test.transientParticipant && !maps.Equal(l.GetContainerSpecs(), beforeChurn) {
				t.Fatal("transient participant changed the final participant set")
			}
			if err := os.WriteFile(release, nil, 0644); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-saved:
				if !errors.Is(err, sentryapi.ErrCheckpointMembershipChanged) {
					t.Fatalf("checkpoint after participant change=%v", err)
				}
				if test.useCheckpointGofer && !errors.Is(err, sentryapi.ErrCheckpointRejectedBeforeWrite) {
					t.Fatalf("checkpoint did not report rejection before writing: %v", err)
				}
				if test.destroyHookOwner {
					want := fmt.Sprintf("failed to exec save/restore binary: /bin/sh exited with non-zero status %d", linux.WaitStatusTerminationSignal(linux.SIGKILL))
					if !strings.Contains(err.Error(), want) {
						t.Fatalf("checkpoint error=%v, want SAVE hook failure %q", err, want)
					}
				}
			case <-time.After(5 * time.Second):
				t.Fatal("checkpoint did not return after hook gate")
			}
			waitCheckpointAdmission(t, l)
			if test.useCheckpointGofer {
				for path := range gofer {
					gofer.checkWriterCalls(t, path, 0 /* opens */, 0 /* closes */)
				}
			} else {
				select {
				case <-writer.entered:
					t.Fatal("checkpoint with a changed participant reached snapshot")
				default:
				}
			}
			if !l.k.HasNonExitingContainerTasks("foo") {
				t.Fatal("checkpoint killed the root participant")
			}
			if alive := l.k.HasNonExitingContainerTasks(owner.Leader().ContainerID()); alive == test.destroyHookOwner {
				t.Fatalf("SAVE hook owner alive=%t after destroyHookOwner=%t", alive, test.destroyHookOwner)
			}
			if (test.destroyHookOwner || test.transientParticipant) && !l.k.HasNonExitingContainerTasks(cid) {
				t.Fatal("checkpoint killed the unrelated participant")
			}
		})
	}
}

func waitForCheckpointHook(t *testing.T, ready string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			return
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatal("checkpoint hook did not reach gate")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestFSSaveGoferOpenAllowsStatsAndDestroy(t *testing.T) {
	l, owner, cleanup := startLifecycleTestContainer(t)
	t.Cleanup(cleanup)

	openGate := &checkpointGoferGate{entered: make(chan struct{}, 1), proceed: make(chan struct{})}
	const openFailure = "test manifest open failure"
	gofer := checkpointGoferTestServer{
		checkpointfiles.FSCheckpointManifestFileName: {openGate: openGate, openErr: errors.New(openFailure)},
	}
	socket := startCheckpointGoferTestServer(t, gofer)
	args := &sentryapi.FSSaveArgs{UseCheckpointGofer: true, FilePayload: urpc.FilePayload{Files: []*os.File{socket}}}
	saved := make(chan error, 1)
	var lifecycle chan error
	go func(done chan<- error) { done <- l.ctrl.manager.FSSave(args, nil) }(saved)
	defer func() {
		openGate.release()
		for _, pending := range []<-chan error{saved, lifecycle} {
			if pending == nil {
				continue
			}
			select {
			case <-pending:
			case <-time.After(5 * time.Second):
				t.Error("operation did not finish during cleanup")
			}
		}
	}()

	select {
	case <-openGate.entered:
	case err := <-saved:
		saved = nil
		t.Fatalf("filesystem checkpoint returned before opening manifest: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("filesystem checkpoint did not open the manifest")
	}

	victim := owner.Leader().ContainerID()
	lifecycle = make(chan error, 1)
	go func(done chan<- error) {
		cid := l.sandboxID
		var out sentryapi.EventOut
		if err := l.ctrl.manager.Event(&cid, &out); err != nil {
			done <- fmt.Errorf("reading sandbox stats: %w", err)
			return
		}
		if err := l.destroySubcontainer(victim); err != nil {
			done <- fmt.Errorf("destroying filesystem checkpoint participant: %w", err)
			return
		}
		done <- nil
	}(lifecycle)
	select {
	case err := <-lifecycle:
		lifecycle = nil
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stats or participant destruction blocked while opening filesystem checkpoint output")
	}
	if release, err := l.admitCheckpoint(true /* guest */); !linuxerr.Equals(linuxerr.EBUSY, err) {
		if release != nil {
			release()
		}
		t.Fatalf("checkpoint admission during filesystem checkpoint setup = %v, want EBUSY", err)
	}

	openGate.release()
	select {
	case err := <-saved:
		saved = nil
		if err == nil || !strings.Contains(err.Error(), "failed to open manifest file: "+openFailure) {
			t.Fatalf("filesystem checkpoint output setup returned %v, want manifest open failure", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("filesystem checkpoint did not return after manifest open failure")
	}
	waitCheckpointAdmission(t, l)
	gofer.checkWriterCalls(t, checkpointfiles.FSCheckpointManifestFileName, 1 /* opens */, 0 /* closes */)
}

func TestCheckpointInvalidMetadataDoesNotOpenGoferOutputs(t *testing.T) {
	l, _, cleanup := startLifecycleTestContainer(t)
	defer cleanup()
	gofer := checkpointGoferTestServer{
		checkpointfiles.StateFileName:         {},
		checkpointfiles.PagesMetadataFileName: {},
		checkpointfiles.PagesFileName:         {},
	}
	socket := startCheckpointGoferTestServer(t, gofer)
	err := l.save(&controlapi.SaveOpts{
		UseCheckpointGofer: true,
		HavePagesFile:      true,
		Resume:             true,
		Metadata:           map[string]string{"_reserved": "invalid"},
		FilePayload:        urpc.FilePayload{Files: []*os.File{socket}},
	})
	if !errors.Is(err, statefile.ErrMetadataInvalid) || !errors.Is(err, sentryapi.ErrCheckpointRejectedBeforeWrite) {
		t.Fatalf("checkpoint metadata error=%v, want invalid metadata rejected before write", err)
	}
	waitCheckpointAdmission(t, l)
	for path := range gofer {
		gofer.checkWriterCalls(t, path, 0 /* opens */, 0 /* closes */)
	}
}

func TestFSSaveGoferFailureAbortsUnusedWriters(t *testing.T) {
	for _, test := range []struct {
		name        string
		pages       *checkpointGoferTestWriterCalls
		wantError   string
		pagesCloses int32
	}{
		{
			name:      "pages open failure",
			pages:     &checkpointGoferTestWriterCalls{openErr: errors.New("test pages open failure")},
			wantError: "failed to open pages file: test pages open failure",
		},
		{
			name:        "pages startup failure",
			pages:       &checkpointGoferTestWriterCalls{maxWriteBytes: 1},
			wantError:   "failed to start async page saving: stateio.AsyncWriter.MaxWriteBytes() (1)",
			pagesCloses: 1,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			l, _, cleanup := startLifecycleTestContainer(t)
			t.Cleanup(cleanup)
			gofer := checkpointGoferTestServer{
				checkpointfiles.FSCheckpointManifestFileName: {},
				checkpointfiles.FSCheckpointMultiTarFileName: {},
				checkpointfiles.PagesMetadataFileName:        {},
				checkpointfiles.PagesFileName:                test.pages,
			}
			socket := startCheckpointGoferTestServer(t, gofer)
			args := &sentryapi.FSSaveArgs{UseCheckpointGofer: true, FilePayload: urpc.FilePayload{Files: []*os.File{socket}}}
			if err := l.ctrl.manager.FSSave(args, nil); err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("FSSave error=%v, want %q", err, test.wantError)
			}
			gofer.checkWriterCalls(t, checkpointfiles.FSCheckpointManifestFileName, 1 /* opens */, 1 /* closes */)
			gofer.checkWriterCalls(t, checkpointfiles.FSCheckpointMultiTarFileName, 1 /* opens */, 1 /* closes */)
			gofer.checkWriterCalls(t, checkpointfiles.PagesMetadataFileName, 1 /* opens */, 1 /* closes */)
			gofer.checkWriterCalls(t, checkpointfiles.PagesFileName, 1 /* opens */, test.pagesCloses)
		})
	}
}

func TestFSSaveGoferFailureAfterWriteClosesRemainingWriters(t *testing.T) {
	l, _, cleanup := startLifecycleTestContainer(t)
	t.Cleanup(cleanup)
	ctx := l.k.SupervisorContext()

	// A tmpfs with its own MemoryFile emits tar and pages metadata even
	// when it has no file contents to save to the pages file.
	id := checkpoint.ResourceID{Path: "/checkpoint-tmpfs"}
	file, err := os.CreateTemp(t.TempDir(), "tmpfs-filestore")
	if err != nil {
		t.Fatal(err)
	}
	mf, _, err := createPrivateMemoryFile(file, id, l.sandboxID, nil /* fsRestore */)
	if err != nil {
		t.Fatal(err)
	}
	mnt, err := l.k.VFS().MountDisconnected(ctx, l.root.procArgs.Credentials, "", tmpfs.Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalMount: true,
			InternalData:  tmpfs.FilesystemOpts{MemoryFile: mf},
		},
	})
	if err != nil {
		mf.Destroy()
		t.Fatal(err)
	}
	t.Cleanup(func() { mnt.DecRef(ctx) })

	gofer := checkpointGoferTestServer{
		checkpointfiles.FSCheckpointManifestFileName: {finalizeErr: unix.EIO},
		checkpointfiles.FSCheckpointMultiTarFileName: {},
		checkpointfiles.PagesMetadataFileName:        {},
		checkpointfiles.PagesFileName:                {maxWriteBytes: uint64(os.Getpagesize())},
	}
	socket := startCheckpointGoferTestServer(t, gofer)
	args := &sentryapi.FSSaveArgs{
		UseCheckpointGofer: true,
		Paths:              []fscheckpoint.Bundle{{Paths: []checkpoint.ResourceID{id}}},
		FilePayload:        urpc.FilePayload{Files: []*os.File{socket}},
	}
	if err := l.ctrl.manager.FSSave(args, nil); !errors.Is(err, unix.EIO) || !strings.Contains(err.Error(), "failed to close manifest file") {
		t.Fatalf("FSSave error = %v, want manifest close error wrapping EIO", err)
	}
	for path, calls := range gofer {
		if got := calls.opens.Load(); got != 1 {
			t.Errorf("%s Open calls = %d, want 1", path, got)
		}
		wantWrite := path != checkpointfiles.PagesFileName
		if got := calls.writes.Load(); (got != 0) != wantWrite {
			t.Errorf("%s Write calls = %d, want writes=%t", path, got, wantWrite)
		}
		if got := calls.finalizes.Load(); got != 1 {
			t.Errorf("%s Finalize calls = %d, want 1", path, got)
		}
		if got := calls.closes.Load(); got != 1 {
			t.Errorf("%s Close calls = %d, want 1", path, got)
		}
	}
}

func TestCheckpointGoferSetupFailureAbortsOpenedWriters(t *testing.T) {
	l, _, cleanup := startLifecycleTestContainer(t)
	defer cleanup()
	gate := &checkpointGoferGate{entered: make(chan struct{}, 1), proceed: make(chan struct{})}
	defer gate.release()
	// Reject the pages data file after opening the state and pages metadata.
	gofer := checkpointGoferTestServer{
		checkpointfiles.StateFileName:         {closeGate: gate},
		checkpointfiles.PagesMetadataFileName: {},
		checkpointfiles.PagesFileName:         {openErr: errors.New("test pages open failure")},
	}
	socket := startCheckpointGoferTestServer(t, gofer)
	request := &controlapi.SaveOpts{
		UseCheckpointGofer: true,
		HavePagesFile:      true,
		Resume:             true,
		FilePayload:        urpc.FilePayload{Files: []*os.File{socket}},
	}
	before := l.k.CheckpointGen()
	saved := make(chan error, 1)
	go func() { saved <- l.save(request) }()
	select {
	case <-gate.entered:
	case err := <-saved:
		t.Fatalf("checkpoint returned before closing the gofer writer: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("checkpoint did not close the gofer writer")
	}
	if gen := l.k.CheckpointGen(); gen != before {
		t.Fatalf("checkpoint completed while closing a gofer writer: before=%+v after=%+v", before, gen)
	}
	if release, err := l.admitCheckpoint(true /* guest */); !linuxerr.Equals(linuxerr.EBUSY, err) {
		if release != nil {
			release()
		}
		t.Fatalf("checkpoint admission while closing a gofer writer=%v, want EBUSY", err)
	}
	select {
	case err := <-saved:
		t.Fatalf("checkpoint returned while closing the gofer writer: %v", err)
	default:
	}
	gate.release()
	select {
	case err := <-saved:
		const want = "failed to open pages file: test pages open failure"
		if !errors.Is(err, sentryapi.ErrCheckpointRejectedBeforeWrite) || !strings.Contains(err.Error(), want) {
			t.Fatalf("checkpoint setup error=%v, want pre-write rejection with %q", err, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("checkpoint gofer setup did not return")
	}
	waitCheckpointAdmission(t, l)
	gofer.checkWriterCalls(t, checkpointfiles.StateFileName, 1 /* opens */, 1 /* closes */)
	gofer.checkWriterCalls(t, checkpointfiles.PagesMetadataFileName, 1 /* opens */, 1 /* closes */)
	gofer.checkWriterCalls(t, checkpointfiles.PagesFileName, 1 /* opens */, 0 /* closes */)
}

func TestCheckpointMembershipChangeDuringGoferOpen(t *testing.T) {
	t.Run("host", func(t *testing.T) {
		testCheckpointMembershipChangeDuringGoferOpen(t, false /* guest */)
	})
	t.Run("guest", func(t *testing.T) {
		testCheckpointMembershipChangeDuringGoferOpen(t, true /* guest */)
	})
}

func testCheckpointMembershipChangeDuringGoferOpen(t *testing.T, guest bool) {
	t.Helper()
	spec := testSpec()
	spec.Process.Args = []string{"/bin/sleep", "100"}
	if guest {
		spec.Annotations = map[string]string{
			annotationCheckpointEnable:                "true",
			annotationCheckpointResume:                "true",
			sentryapi.AnnotationCheckpointCompression: statefile.CompressionLevelNone.String(),
		}
		spec.Mounts = append(spec.Mounts, specs.Mount{Type: "proc", Destination: "/proc"})
	}
	l, owner, cleanup := startLifecycleTestContainerWithSpec(t, testConfig(), spec)
	t.Cleanup(cleanup)

	openGate := &checkpointGoferGate{entered: make(chan struct{}, 1), proceed: make(chan struct{})}
	closeGate := &checkpointGoferGate{entered: make(chan struct{}, 1), proceed: make(chan struct{})}
	gofer := checkpointGoferTestServer{
		checkpointfiles.StateFileName:         {},
		checkpointfiles.PagesMetadataFileName: {},
		checkpointfiles.PagesFileName:         {closeGate: closeGate},
	}
	if guest {
		gofer[checkpointfiles.StateFileName].openGate = openGate
	} else {
		gofer[checkpointfiles.PagesFileName].openGate = openGate
	}
	socket := startCheckpointGoferTestServer(t, gofer)
	before := l.k.CheckpointGen()
	var saved <-chan error
	var lifecycle chan error
	defer func() {
		openGate.release()
		closeGate.release()
		for _, pending := range []<-chan error{saved, lifecycle} {
			if pending == nil {
				continue
			}
			select {
			case <-pending:
			case <-time.After(5 * time.Second):
				t.Error("operation did not finish during cleanup")
			}
		}
	}()

	done := make(chan error, 1)
	var donated *fd.FD
	checkDonationConsumed := func() {
		t.Helper()
		l.mu.Lock()
		consumed := len(l.saveFDs) == 0
		probe, err := donated.File()
		l.mu.Unlock()
		if probe != nil {
			probe.Close()
		}
		if !consumed || !errors.Is(err, unix.EBADF) {
			t.Fatalf("original donation after output initialization: consumed=%t err=%v, want consumed and EBADF", consumed, err)
		}
	}
	var guestCheckpoint *vfs.FileDescription
	if guest {
		var err error
		donated, err = fd.NewFromFile(socket)
		socket.Close()
		if err != nil {
			t.Fatalf("duplicating the checkpoint gofer socket: %v", err)
		}
		t.Cleanup(func() { _ = donated.Close() })
		l.mu.Lock()
		l.saveFDs = []*fd.FD{donated}
		l.saveCheckpointGofer = true
		l.mu.Unlock()

		guestCheckpoint = openCheckpointProc(t, l)
		key := l.k.CheckpointWait.Register(func(_ kernel.CheckpointGeneration, err error) {
			done <- err
		}, before.Count+1)
		t.Cleanup(func() { l.k.CheckpointWait.Unregister(key) })
		saved = done
		if n, err := writeCheckpointProc(t, l, guestCheckpoint); n != 1 || err != nil {
			t.Fatalf("triggering the guest checkpoint: n=%d err=%v", n, err)
		}
	} else {
		request := &controlapi.SaveOpts{
			UseCheckpointGofer: true,
			HavePagesFile:      true,
			Resume:             true,
			FilePayload:        urpc.FilePayload{Files: []*os.File{socket}},
		}
		saved = done
		go func() { done <- l.save(request) }()
	}
	select {
	case <-openGate.entered:
	case err := <-saved:
		saved = nil
		t.Fatalf("checkpoint returned before the gated output open: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("checkpoint did not reach the gated output open")
	}

	victim := owner.Leader().ContainerID()
	lifecycle = make(chan error, 1)
	go func(done chan<- error) {
		cid := l.sandboxID
		var out sentryapi.EventOut
		if err := l.ctrl.manager.Event(&cid, &out); err != nil {
			done <- fmt.Errorf("reading sandbox stats: %w", err)
			return
		}
		if err := l.destroySubcontainer(victim); err != nil {
			done <- fmt.Errorf("destroying checkpoint participant: %w", err)
			return
		}
		done <- nil
	}(lifecycle)
	select {
	case err := <-lifecycle:
		lifecycle = nil
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stats or participant destruction blocked while opening checkpoint output")
	}
	if guest {
		checkDonationConsumed()
	}
	openGate.release()

	select {
	case <-closeGate.entered:
	case err := <-saved:
		saved = nil
		t.Fatalf("checkpoint returned before aborting its opened writers: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("checkpoint did not close the opened pages writer")
	}
	if gen := l.k.CheckpointGen(); gen != before {
		t.Fatalf("checkpoint published completion during writer cleanup: before=%+v after=%+v", before, gen)
	}
	if release, err := l.admitCheckpoint(true /* guest */); !linuxerr.Equals(linuxerr.EBUSY, err) {
		if release != nil {
			release()
		}
		t.Fatalf("checkpoint admission during writer cleanup = %v, want EBUSY", err)
	}

	select {
	case err := <-saved:
		saved = nil
		t.Fatalf("checkpoint reported a result while closing the pages writer: %v", err)
	default:
	}

	closeGate.release()
	select {
	case err := <-saved:
		saved = nil
		if !errors.Is(err, sentryapi.ErrCheckpointMembershipChanged) || !errors.Is(err, sentryapi.ErrCheckpointRejectedBeforeWrite) {
			t.Fatalf("checkpoint after participant destruction = %v, want rejection before writing with changed membership", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("checkpoint did not return after closing its writers")
	}
	waitCheckpointAdmission(t, l)
	if gen := l.k.CheckpointGen(); gen.Count != before.Count+1 {
		t.Fatalf("checkpoint completion generation = %+v, previous = %+v", gen, before)
	}
	for path := range gofer {
		gofer.checkWriterCalls(t, path, 1 /* opens */, 1 /* closes */)
	}
	if guest {
		waitCheckpointProcError(t, l, guestCheckpoint)
		checkDonationConsumed()
		if n, err := writeCheckpointProc(t, l, guestCheckpoint); n != 0 || !linuxerr.Equals(linuxerr.ENXIO, err) {
			t.Fatalf("guest checkpoint with consumed donation: n=%d err=%v", n, err)
		}
	}
}

type checkpointGoferTestServer map[string]*checkpointGoferTestWriterCalls

func (s checkpointGoferTestServer) OpenRead(path string) (stateio.AsyncReader, error) {
	return nil, fmt.Errorf("unexpected read of %q", path)
}

func (s checkpointGoferTestServer) OpenWrite(path string) (stateio.AsyncWriter, error) {
	calls, ok := s[path]
	if !ok {
		return nil, fmt.Errorf("no test writer for %q", path)
	}
	calls.opens.Add(1)
	calls.openGate.block()
	if calls.openErr != nil {
		return nil, calls.openErr
	}
	maxWriteBytes := calls.maxWriteBytes
	if maxWriteBytes == 0 {
		maxWriteBytes = 4096
	}
	return &checkpointGoferTestWriter{
		IOWriter: stateio.NewIOWriter(calls, maxWriteBytes, 1, 1),
		calls:    calls,
	}, nil
}

func (s checkpointGoferTestServer) Destroy() {}

func (s checkpointGoferTestServer) checkWriterCalls(t *testing.T, path string, opens, closes int32) {
	t.Helper()
	calls := s[path]
	if got := calls.opens.Load(); got != opens {
		t.Errorf("%s Open calls = %d, want %d", path, got, opens)
	}
	if got := calls.closes.Load(); got != closes {
		t.Errorf("%s Close calls = %d, want %d", path, got, closes)
	}
	if got := calls.writes.Load(); got != 0 {
		t.Errorf("%s Write calls = %d, want 0", path, got)
	}
	if got := calls.finalizes.Load(); got != 0 {
		t.Errorf("%s Finalize calls = %d, want 0", path, got)
	}
}

type checkpointGoferGate struct {
	entered chan struct{}
	proceed chan struct{}
}

func (g *checkpointGoferGate) block() {
	if g == nil {
		return
	}
	select {
	case g.entered <- struct{}{}:
	default:
	}
	<-g.proceed
}

func (g *checkpointGoferGate) release() {
	select {
	case <-g.proceed:
	default:
		close(g.proceed)
	}
}

type checkpointGoferTestWriterCalls struct {
	opens         atomic.Int32
	writes        atomic.Int32
	finalizes     atomic.Int32
	closes        atomic.Int32
	openErr       error
	finalizeErr   error
	openGate      *checkpointGoferGate
	closeGate     *checkpointGoferGate
	maxWriteBytes uint64
}

func (c *checkpointGoferTestWriterCalls) Write(p []byte) (int, error) {
	c.writes.Add(1)
	return len(p), nil
}

type checkpointGoferTestWriter struct {
	*stateio.IOWriter
	calls *checkpointGoferTestWriterCalls
}

func (w *checkpointGoferTestWriter) Finalize() error {
	w.calls.finalizes.Add(1)
	if w.calls.finalizeErr != nil {
		return w.calls.finalizeErr
	}
	return w.IOWriter.Finalize()
}

func (w *checkpointGoferTestWriter) Close() error {
	w.calls.closeGate.block()
	err := w.IOWriter.Close()
	w.calls.closes.Add(1)
	return err
}

func startCheckpointGoferTestServer(t *testing.T, impl checkpointGoferTestServer) *os.File {
	t.Helper()
	clientSock, serverSock, err := unet.SocketPair(false /* packet */)
	if err != nil {
		t.Fatalf("create checkpoint gofer socket pair: %v", err)
	}
	clientFD, err := clientSock.Release()
	if err != nil {
		clientSock.Close()
		serverSock.Close()
		t.Fatalf("release checkpoint gofer client socket: %v", err)
	}
	clientFile := os.NewFile(uintptr(clientFD), "test checkpoint gofer client")
	afs, err := stateipc.NewAsyncFileServer(impl)
	if err != nil {
		clientFile.Close()
		serverSock.Close()
		t.Fatalf("create checkpoint gofer file server: %v", err)
	}
	server := urpc.NewServer()
	server.Register(afs)
	server.StartHandling(serverSock)
	t.Cleanup(func() {
		clientFile.Close()
		server.Stop(0)
	})
	return clientFile
}

func TestPausedHooklessCheckpointCompletesWithoutResume(t *testing.T) {
	l, _, cleanup := startLifecycleTestContainer(t)
	defer cleanup()
	cm := &containerManager{l: l}
	if err := cm.Pause(nil, nil); err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		deadline := time.Now().Add(5 * time.Second)
		for {
			writer := &checkpointErrorWriter{entered: make(chan struct{})}
			err := l.saveWithOpts(&state.SaveOpts{Resume: true, Destination: writer}, &controlapi.SaveRestoreExecOpts{})
			if err != nil && strings.Contains(err.Error(), "statefile.NewWriter") {
				break
			}
			if err == nil || !strings.Contains(err.Error(), "phase is in progress") {
				t.Fatalf("attempt %d: %v", attempt, err)
			}
			if time.Now().After(deadline) {
				t.Fatal("hookless post phase waited for Resume")
			}
			time.Sleep(time.Millisecond)
		}
	}
	if !l.k.IsPaused() {
		t.Fatal("hookless checkpoint consumed operator stop")
	}
	if err := cm.Resume(nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareSavePreservesOperatorPauseWithoutHelpers(t *testing.T) {
	l, tg, cleanup := startLifecycleTestContainer(t)
	defer cleanup()
	cm := &containerManager{l: l}
	if err := cm.Pause(nil, nil); err != nil {
		t.Fatal(err)
	}
	locked, release := make(chan struct{}), make(chan struct{})
	go tg.Leader().WithMuLocked(func(*kernel.Task) { close(locked); <-release })
	select {
	case <-locked:
	case <-time.After(5 * time.Second):
		t.Fatal("participant mutex was not acquired")
	}
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	done := make(chan error, 1)
	go func() { done <- l.prepareSave(&state.SaveOpts{}, &controlapi.SaveRestoreExecOpts{}) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		waiting := false
		for _, stack := range strings.Split(string(log.Stacks(true)), "\n\n") {
			if strings.Contains(stack, "(*Loader).prepareSave(") && strings.Contains(stack, "findTPUTasks(") {
				waiting = true
				break
			}
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("prepare did not reach blocked participant scan")
		}
		time.Sleep(time.Millisecond)
	}
	if !l.k.IsPaused() {
		t.Error("helperless checkpoint released the operator stop")
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("helperless preparation did not return")
	}
	if l.k.SaveRestoreExecConfig != nil {
		t.Error("hookless checkpoint retained an earlier attempt's application hook")
	}
	if err := cm.Resume(nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareSaveDoesNotBorrowTemporaryKernelStop(t *testing.T) {
	l, tg, cleanup := startLifecycleTestContainer(t)
	defer cleanup()
	l.k.Pause()
	released := false
	defer func() {
		if !released && l.k.IsPaused() {
			l.k.Unpause()
		}
	}()
	done := make(chan error, 1)
	go func() {
		done <- l.prepareSave(&state.SaveOpts{}, &controlapi.SaveRestoreExecOpts{Argv: "/bin/true", ContainerID: tg.Leader().ContainerID(), Timeout: 5 * time.Second})
	}()
	waitLifecycleHelper(t, l, tg.Leader().ContainerID())
	if !l.k.IsPaused() {
		t.Fatal("preparation consumed another operation's stop")
	}
	l.k.Unpause()
	released = true
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("preparation did not finish after the stop owner resumed")
	}
}

func TestPausedDestroyRequiresResumeBeforeRetirement(t *testing.T) {
	l, tg, cleanup := startLifecycleTestContainer(t)
	defer cleanup()
	cid := tg.Leader().ContainerID()
	l.k.SaveRestoreExecConfig = nil
	cm := &containerManager{l: l}
	if err := cm.Pause(nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := l.destroySubcontainer(cid); !errors.Is(err, errDestroyWhilePaused) {
		t.Fatalf("paused destroy=%v, want retry after Resume", err)
	}
	if _, err := l.k.ContainerCPUOwner(cid); err != nil {
		t.Fatalf("paused rejection retired the owner: %v", err)
	}
	if err := cm.Resume(nil, nil); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- l.destroySubcontainer(cid) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("destroy blocked after Resume")
	}
	if !l.k.HasNonExitingContainerTasks("foo") {
		t.Fatal("destroy killed the root peer")
	}
}

type countingEventNetworkStack struct {
	inet.Stack
	reads int
}

func (s *countingEventNetworkStack) Interfaces() map[int32]inet.Interface {
	s.reads++
	return s.Stack.Interfaces()
}

func TestStaleEventSkipsStatsOnlyWhenRetrying(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	defer l.Destroy()
	ns := l.k.RootNetworkNamespace()
	original := ns.Stack()
	stack := &countingEventNetworkStack{Stack: original}
	ns.ResetStack()
	ns.RestoreRootStack(stack)
	defer func() { ns.ResetStack(); ns.RestoreRootStack(original) }()
	cm := &containerManager{l: l}
	cid := "foo"
	var observation sentryapi.CPUObservation
	if err := cm.PrepareEvent(&cid, &observation); err != nil {
		t.Fatal(err)
	}
	l.k.BeginContainerCPURetirement("other-owner")
	for _, retry := range []bool{true, false} {
		previous := stack.reads
		var out sentryapi.EventOut
		args := sentryapi.EventArgs{CID: "foo", HostConfigured: true, HostValid: true, HostCPU: 100, RetryIfStale: retry, Observation: observation}
		if err := cm.EventV2(&args, &out); err != nil {
			t.Fatal(err)
		}
		if !out.CPUObservationStale {
			t.Fatal("missing token was accepted")
		}
		want := previous + 1
		if retry {
			want = previous
		}
		if stack.reads != want {
			t.Fatalf("retry=%t network reads=%d want %d", retry, stack.reads, want)
		}
	}
}

func TestGuestCheckpointBusyKeepsDonatedDescriptors(t *testing.T) {
	l, _, cleanup := startLifecycleTestContainer(t)
	defer cleanup()
	file, err := os.CreateTemp(t.TempDir(), "checkpoint")
	if err != nil {
		t.Fatal(err)
	}
	donated, err := fd.NewFromFile(file)
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer donated.Close()
	l.mu.Lock()
	l.saveFDs = []*fd.FD{donated}
	l.mu.Unlock()
	before := l.k.CheckpointGen()
	for _, restoreBusy := range []bool{true, false} {
		t.Run(fmt.Sprintf("restore=%t", restoreBusy), func(t *testing.T) {
			if restoreBusy {
				l.eventMu.Lock()
				defer l.eventMu.Unlock()
			} else {
				l.checkpointMu.Lock()
				defer l.checkpointMu.Unlock()
			}
			done := make(chan error, 1)
			go func() { done <- l.SaveAsync() }()
			select {
			case err := <-done:
				if !linuxerr.Equals(linuxerr.EBUSY, err) {
					t.Fatalf("guest checkpoint=%v, want EBUSY", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("guest checkpoint waited on admission")
			}
			l.mu.Lock()
			preserved := len(l.saveFDs) == 1 && l.saveFDs[0] == donated
			l.mu.Unlock()
			if !preserved {
				t.Fatal("busy checkpoint consumed the donation")
			}
			copyFile, err := donated.File()
			if err != nil {
				t.Fatalf("donation was closed: %v", err)
			}
			copyFile.Close()
			if got := l.k.CheckpointGen(); got != before {
				t.Fatalf("busy request completed another attempt: before=%v after=%v", before, got)
			}
		})
	}
}

func waitCheckpointAdmission(t *testing.T, l *Loader) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !l.checkpointMu.TryLock() {
		if time.Now().After(deadline) {
			t.Fatal("checkpoint attempt did not release admission")
		}
		time.Sleep(time.Millisecond)
	}
	l.checkpointMu.Unlock()
}

func TestTerminalFailedCheckpointDoesNotWaitForResume(t *testing.T) {
	l, tg, cleanup := startLifecycleTestContainer(t)
	defer cleanup()
	if err := (&containerManager{l: l}).Pause(nil, nil); err != nil {
		t.Fatal(err)
	}
	writer := &checkpointErrorWriter{entered: make(chan struct{}), proceed: make(chan struct{})}
	defer func() {
		select {
		case <-writer.proceed:
		default:
			close(writer.proceed)
		}
	}()
	done := make(chan error, 1)
	go func() {
		done <- l.saveWithOpts(&state.SaveOpts{Resume: false, Destination: writer}, &controlapi.SaveRestoreExecOpts{Argv: "/bin/true", ContainerID: tg.Leader().ContainerID(), Timeout: 5 * time.Second})
	}()
	select {
	case <-writer.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("checkpoint did not reach snapshot")
	}
	l.pauseMu.Lock()
	phase := l.pendingPost
	l.pauseMu.Unlock()
	if phase == nil {
		t.Fatal("accepted attempt has no completion phase")
	}
	close(writer.proceed)
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "statefile.NewWriter") {
			t.Fatalf("snapshot result=%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("terminal snapshot did not return")
	}
	select {
	case <-phase.done:
	case <-time.After(5 * time.Second):
		t.Fatal("terminal checkpoint waited for Resume")
	}
	waitCheckpointAdmission(t, l)
	if !l.k.TaskSet().IsExiting() {
		t.Fatal("non-resuming failure did not terminate the kernel")
	}
	if !l.k.IsPaused() {
		t.Fatal("terminal checkpoint consumed the operator stop")
	}
}

func TestResumeWaitsForAcceptedPreparation(t *testing.T) {
	for _, failPreparation := range []bool{false, true} {
		t.Run(fmt.Sprintf("preparationFailure=%t", failPreparation), func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0777); err != nil {
				t.Fatal(err)
			}
			ready, release := filepath.Join(dir, "ready"), filepath.Join(dir, "release")
			hook := filepath.Join(dir, "hook.sh")
			status := 0
			if failPreparation {
				status = 1
			}
			script := fmt.Sprintf("#!/bin/sh\nif [ \"$GVISOR_SAVE_RESTORE_AUTO_EXEC_MODE\" = save ]; then\n touch %s\n while [ ! -e %s ]; do sleep 0.01; done\n exit %d\nfi\n", ready, release, status)
			if err := os.WriteFile(hook, []byte(script), 0755); err != nil {
				t.Fatal(err)
			}
			conf := testConfig()
			conf.FileAccess = config.FileAccessShared
			conf.FileAccessMounts = config.FileAccessShared
			l, tg, cleanup := startLifecycleTestContainerWithConfig(t, conf, dir)
			defer cleanup()
			defer func() { _ = os.WriteFile(release, nil, 0666) }()
			cm := &containerManager{l: l}
			if err := cm.Pause(nil, nil); err != nil {
				t.Fatal(err)
			}
			saved := make(chan error, 1)
			go func() {
				saved <- l.saveWithOpts(&state.SaveOpts{Resume: true, Destination: &checkpointErrorWriter{entered: make(chan struct{})}}, &controlapi.SaveRestoreExecOpts{Argv: "/bin/sh " + hook, ContainerID: tg.Leader().ContainerID(), Timeout: 10 * time.Second})
			}()
			deadline := time.Now().Add(5 * time.Second)
			for {
				if _, err := os.Stat(ready); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("pre-save hook did not reach its gate")
				}
				time.Sleep(time.Millisecond)
			}
			l.pauseMu.Lock()
			pending := l.pendingPost != nil && len(l.operatorPauses) == 1 && l.operatorPauses[0].suspended
			l.pauseMu.Unlock()
			if !pending {
				t.Fatal("preparation suspended a stop without publishing completion")
			}
			resumed := make(chan error, 1)
			go func() { resumed <- cm.Resume(nil, nil) }()
			deadline = time.Now().Add(5 * time.Second)
			for {
				l.pauseMu.Lock()
				consumed := len(l.operatorPauses) == 0
				l.pauseMu.Unlock()
				if consumed {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("Resume did not consume the suspended stop")
				}
				time.Sleep(time.Millisecond)
			}
			select {
			case err := <-resumed:
				t.Fatalf("Resume returned before accepted preparation completed: %v", err)
			case <-time.After(100 * time.Millisecond):
			}
			if err := os.WriteFile(release, nil, 0666); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-saved:
				if err == nil {
					t.Fatal("failing checkpoint succeeded")
				}
				if !failPreparation && !strings.Contains(err.Error(), "statefile.NewWriter") {
					t.Fatalf("snapshot result=%v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("checkpoint did not finish after releasing preparation")
			}
			select {
			case err := <-resumed:
				if err != nil {
					t.Fatalf("Resume repeated checkpoint error: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Resume did not observe completion")
			}
			waitCheckpointAdmission(t, l)
			if l.k.IsPaused() {
				t.Fatal("Resume left the consumed operator stop active")
			}
		})
	}
}

func TestGuestCheckpointBusyRetryAndWaiter(t *testing.T) {
	spec := testSpec()
	spec.Process.Args = []string{"/bin/sleep", "100"}
	spec.Annotations = map[string]string{annotationCheckpointEnable: "true", annotationCheckpointResume: "true"}
	spec.Mounts = append(spec.Mounts, specs.Mount{Type: "proc", Destination: "/proc"})
	l, _, cleanup := startLifecycleTestContainerWithSpec(t, testConfig(), spec)
	t.Cleanup(cleanup)
	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	donated, err := fd.NewFromFile(full)
	full.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer donated.Close()
	l.mu.Lock()
	l.saveFDs = []*fd.FD{donated}
	l.mu.Unlock()
	first := openCheckpointProc(t, l)
	checkCheckpointProcPending(t, l, first)
	before := l.k.CheckpointGen()
	writer := &checkpointErrorWriter{entered: make(chan struct{}), proceed: make(chan struct{})}
	defer func() {
		select {
		case <-writer.proceed:
		default:
			close(writer.proceed)
		}
	}()
	external := make(chan error, 1)
	go func() {
		external <- l.saveWithOpts(&state.SaveOpts{Resume: true, Destination: writer}, &controlapi.SaveRestoreExecOpts{})
	}()
	select {
	case <-writer.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("external checkpoint did not enter snapshot")
	}
	if n, err := writeCheckpointProc(t, l, first); n != 0 || !linuxerr.Equals(linuxerr.EBUSY, err) {
		t.Fatalf("guest busy write: n=%d err=%v", n, err)
	}
	checkCheckpointProcPending(t, l, first)
	l.mu.Lock()
	preserved := len(l.saveFDs) == 1 && l.saveFDs[0] == donated
	l.mu.Unlock()
	if !preserved || l.k.CheckpointGen() != before {
		t.Fatal("busy write consumed donation or published completion")
	}
	close(writer.proceed)
	select {
	case err := <-external:
		if err == nil || !strings.Contains(err.Error(), "statefile.NewWriter") {
			t.Fatalf("external checkpoint=%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("external checkpoint did not finish")
	}
	waitCheckpointProcError(t, l, first)
	waitCheckpointAdmission(t, l)
	afterExternal := l.k.CheckpointGen()
	if afterExternal.Count != before.Count+1 {
		t.Fatalf("external generation=%+v before=%+v", afterExternal, before)
	}
	retry := openCheckpointProc(t, l)
	checkCheckpointProcPending(t, l, retry)
	if n, err := writeCheckpointProc(t, l, retry); err != nil || n != 1 {
		t.Fatalf("guest retry: n=%d err=%v", n, err)
	}
	waitCheckpointProcError(t, l, retry)
	waitCheckpointAdmission(t, l)
	l.mu.Lock()
	consumed := len(l.saveFDs) == 0
	l.mu.Unlock()
	if !consumed {
		t.Fatal("accepted retry did not consume donation")
	}
	if gen := l.k.CheckpointGen(); gen.Count != afterExternal.Count+1 {
		t.Fatalf("retry generation=%+v previous=%+v", gen, afterExternal)
	}
}

func TestGuestCheckpointRetryAfterRejectionBeforeWrite(t *testing.T) {
	t.Run("local file", func(t *testing.T) {
		testGuestCheckpointRetryAfterRejectionBeforeWrite(t, false /* useCheckpointGofer */)
	})
	t.Run("checkpoint gofer", func(t *testing.T) {
		testGuestCheckpointRetryAfterRejectionBeforeWrite(t, true /* useCheckpointGofer */)
	})
}

func testGuestCheckpointRetryAfterRejectionBeforeWrite(t *testing.T, useCheckpointGofer bool) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	hook := []byte(`#!/bin/sh
if [ "$GVISOR_SAVE_RESTORE_AUTO_EXEC_MODE" != save ] || [ -e /guest-checkpoint/retry ]; then
  exit 0
fi
: > /guest-checkpoint/ready
while [ ! -e /guest-checkpoint/release ]; do /bin/sleep 0.01; done
exit 23
`)
	if err := os.WriteFile(filepath.Join(dir, "hook.sh"), hook, 0755); err != nil {
		t.Fatal(err)
	}
	conf := testConfig()
	conf.FileAccess = config.FileAccessShared
	conf.FileAccessMounts = config.FileAccessShared
	spec := testSpec()
	spec.Process.Args = []string{"/bin/sleep", "100"}
	spec.Annotations = map[string]string{
		annotationCheckpointEnable:       "true",
		annotationCheckpointResume:       "true",
		annotationSaveRestoreExecArgv:    "/bin/sh /guest-checkpoint/hook.sh",
		annotationSaveRestoreExecTimeout: "20s",
	}
	spec.Mounts = append(spec.Mounts,
		specs.Mount{Type: "proc", Destination: "/proc"},
		specs.Mount{Type: "bind", Source: dir, Destination: "/guest-checkpoint", Options: []string{"bind", "rw"}},
	)
	var output *os.File
	var gofer checkpointGoferTestServer
	if useCheckpointGofer {
		spec.Annotations[sentryapi.AnnotationCheckpointCompression] = "flate-best-speed"
		gofer = checkpointGoferTestServer{
			checkpointfiles.StateFileName: {openErr: errors.New("test state open failure")},
		}
		output = startCheckpointGoferTestServer(t, gofer)
	} else {
		var err error
		output, err = os.OpenFile("/dev/full", os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
	}
	donated, err := fd.NewFromFile(output)
	_ = output.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = donated.Close() })

	l, _, cleanup := startLifecycleTestContainerWithSpec(t, conf, spec, dir)
	t.Cleanup(cleanup)
	release := filepath.Join(dir, "release")
	defer func() { _ = os.WriteFile(release, nil, 0644) }()
	l.mu.Lock()
	l.saveFDs = []*fd.FD{donated}
	l.saveCheckpointGofer = useCheckpointGofer
	l.mu.Unlock()

	checkDonation := func() {
		t.Helper()
		l.mu.Lock()
		preserved := len(l.saveFDs) == 1 && l.saveFDs[0] == donated
		l.mu.Unlock()
		if !preserved {
			t.Fatal("pre-write rejection or busy request consumed the donation")
		}
		probe, err := donated.File()
		if err != nil {
			t.Fatalf("original donation was closed: %v", err)
		}
		probe.Close()
	}
	watchAttempt := func(count uint32) <-chan error {
		result := make(chan error, 1)
		key := l.k.CheckpointWait.Register(func(_ kernel.CheckpointGeneration, err error) {
			result <- err
		}, count)
		t.Cleanup(func() { l.k.CheckpointWait.Unregister(key) })
		return result
	}
	awaitAttempt := func(result <-chan error) error {
		t.Helper()
		select {
		case err := <-result:
			return err
		case <-time.After(5 * time.Second):
			t.Fatal("checkpoint attempt did not publish completion")
			return nil
		}
	}

	first := openCheckpointProc(t, l)
	before := l.k.CheckpointGen()
	failedPreparation := watchAttempt(before.Count + 1)
	if n, err := writeCheckpointProc(t, l, first); n != 1 || err != nil {
		t.Fatalf("first guest checkpoint: n=%d err=%v", n, err)
	}
	waitForCheckpointHook(t, filepath.Join(dir, "ready"))
	if n, err := writeCheckpointProc(t, l, first); n != 0 || !linuxerr.Equals(linuxerr.EBUSY, err) {
		t.Fatalf("guest checkpoint during preparation: n=%d err=%v", n, err)
	}
	checkCheckpointProcPending(t, l, first)
	if got := l.k.CheckpointGen(); got != before {
		t.Fatalf("busy request published completion: before=%+v after=%+v", before, got)
	}
	checkDonation()
	if err := os.WriteFile(release, nil, 0644); err != nil {
		t.Fatal(err)
	}
	prepErr := awaitAttempt(failedPreparation)
	want := fmt.Sprintf("failed to exec save/restore binary: /bin/sh exited with non-zero status %d", linux.WaitStatusExit(23))
	if !errors.Is(prepErr, sentryapi.ErrCheckpointRejectedBeforeWrite) || errors.Is(prepErr, sentryapi.ErrCheckpointMembershipChanged) || !strings.Contains(prepErr.Error(), want) {
		t.Fatalf("guest preparation error=%v, want pre-write rejection with %q", prepErr, want)
	}
	waitCheckpointProcError(t, l, first)
	waitCheckpointAdmission(t, l)
	checkDonation()
	if useCheckpointGofer {
		gofer.checkWriterCalls(t, checkpointfiles.StateFileName, 0 /* opens */, 0 /* closes */)
	}
	afterPreparation := l.k.CheckpointGen()
	if afterPreparation.Count != before.Count+1 {
		t.Fatalf("pre-write rejection generation=%+v previous=%+v", afterPreparation, before)
	}

	if err := os.WriteFile(filepath.Join(dir, "retry"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	retry := openCheckpointProc(t, l)
	failedRetry := watchAttempt(afterPreparation.Count + 1)
	checkCheckpointProcPending(t, l, retry)
	if n, err := writeCheckpointProc(t, l, retry); n != 1 || err != nil {
		t.Fatalf("guest retry after pre-write rejection: n=%d err=%v", n, err)
	}
	retryErr := awaitAttempt(failedRetry)
	if useCheckpointGofer {
		// The same donated socket reached output setup on retry.
		const want = "failed to open state file: test state open failure"
		if !errors.Is(retryErr, sentryapi.ErrCheckpointRejectedBeforeWrite) || !strings.Contains(retryErr.Error(), want) {
			t.Fatalf("guest retry error=%v, want pre-write rejection with %q", retryErr, want)
		}
		gofer.checkWriterCalls(t, checkpointfiles.StateFileName, 1 /* opens */, 0 /* closes */)
	} else {
		// /dev/full rejects the first real statefile header write.
		if !errors.Is(retryErr, unix.ENOSPC) || errors.Is(retryErr, sentryapi.ErrCheckpointRejectedBeforeWrite) || !strings.Contains(retryErr.Error(), "statefile.NewWriter failed") {
			t.Fatalf("guest retry error=%v, want ENOSPC after entry into statefile writing", retryErr)
		}
	}
	waitCheckpointProcError(t, l, retry)
	waitCheckpointAdmission(t, l)
	if got := l.k.CheckpointGen(); got.Count != afterPreparation.Count+1 {
		t.Fatalf("failed retry generation=%+v previous=%+v", got, afterPreparation)
	}
	l.mu.Lock()
	consumed := len(l.saveFDs) == 0
	l.mu.Unlock()
	if !consumed {
		t.Fatal("entry into output setup did not consume the donation")
	}
	if probe, err := donated.File(); !errors.Is(err, unix.EBADF) {
		if probe != nil {
			probe.Close()
		}
		t.Fatalf("original donation after output setup: %v, want EBADF", err)
	}
	if n, err := writeCheckpointProc(t, l, retry); n != 0 || !linuxerr.Equals(linuxerr.ENXIO, err) {
		t.Fatalf("guest checkpoint with consumed donation: n=%d err=%v", n, err)
	}
}

func TestGuestFSSaveBusyKeepsDonatedSocket(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	hook := []byte(`#!/bin/sh
mode="$GVISOR_SAVE_RESTORE_AUTO_EXEC_MODE"
: > "/guest-fs-checkpoint/$mode.ready"
while [ ! -e "/guest-fs-checkpoint/$mode.release" ]; do /bin/sleep 0.01; done
`)
	if err := os.WriteFile(filepath.Join(dir, "hook.sh"), hook, 0755); err != nil {
		t.Fatal(err)
	}
	conf := testConfig()
	conf.FileAccess = config.FileAccessShared
	conf.FileAccessMounts = config.FileAccessShared
	spec := testSpec()
	spec.Process.Args = []string{"/bin/sleep", "100"}
	spec.Annotations = map[string]string{annotationFSCheckpointEnable: "true"}
	spec.Mounts = append(spec.Mounts,
		specs.Mount{Type: "proc", Destination: "/proc"},
		specs.Mount{Type: "bind", Source: dir, Destination: "/guest-fs-checkpoint", Options: []string{"bind", "rw"}},
	)
	l, owner, cleanup := startLifecycleTestContainerWithSpec(t, conf, spec, dir)
	t.Cleanup(cleanup)

	manifestGate := &checkpointGoferGate{entered: make(chan struct{}, 1), proceed: make(chan struct{})}
	manifestCloseGate := &checkpointGoferGate{entered: make(chan struct{}, 1), proceed: make(chan struct{})}
	gofer := checkpointGoferTestServer{
		checkpointfiles.FSCheckpointManifestFileName: {openGate: manifestGate, closeGate: manifestCloseGate},
		checkpointfiles.FSCheckpointMultiTarFileName: {},
		checkpointfiles.PagesMetadataFileName:        {},
		checkpointfiles.PagesFileName:                {maxWriteBytes: 1},
	}
	socket := startCheckpointGoferTestServer(t, gofer)
	donated, err := fd.NewFromFile(socket)
	_ = socket.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = donated.Close() })
	l.mu.Lock()
	l.fsSaveFDs = []*fd.FD{donated}
	l.fsSaveCheckpointGofer = true
	l.mu.Unlock()

	file := openCheckpointProcPath(t, l, "/proc/gvisor/fscheckpoint")
	const events = waiter.ReadableEvents | waiter.WritableEvents
	before := l.k.CheckpointGen()
	assertBusy := func(phase string) {
		t.Helper()
		entry, writable := waiter.NewChannelEntry(waiter.WritableEvents)
		if err := file.EventRegister(&entry); err != nil {
			t.Fatal(err)
		}
		defer file.EventUnregister(&entry)
		if n, err := writeCheckpointProc(t, l, file); n != 0 || !linuxerr.Equals(linuxerr.EBUSY, err) {
			t.Fatalf("%s: fscheckpoint write = (%d, %v), want (0, EBUSY)", phase, n, err)
		}
		select {
		case <-writable:
		default:
			t.Fatalf("%s: admission rollback did not notify writable waiters", phase)
		}
		if got := file.Readiness(events); got != waiter.WritableEvents {
			t.Fatalf("%s: fscheckpoint readiness = %v, want writable", phase, got)
		}
		checkCheckpointProcPending(t, l, file)
		l.mu.Lock()
		preserved := len(l.fsSaveFDs) == 1 && l.fsSaveFDs[0] == donated
		l.mu.Unlock()
		if !preserved {
			t.Fatalf("%s: busy write consumed the donation", phase)
		}
		probe, err := donated.File()
		if err != nil {
			t.Fatalf("%s: duplicating the donated socket: %v", phase, err)
		}
		_ = probe.Close()
		for path := range gofer {
			gofer.checkWriterCalls(t, path, 0 /* opens */, 0 /* closes */)
		}
		if got := l.k.CheckpointGen(); got != before {
			t.Fatalf("%s: busy write changed full-checkpoint generation: before=%+v after=%+v", phase, before, got)
		}
	}

	saveRelease, resumeRelease := filepath.Join(dir, "save.release"), filepath.Join(dir, "resume.release")
	var fullDone chan error
	defer func() {
		_ = os.WriteFile(saveRelease, nil, 0644)
		_ = os.WriteFile(resumeRelease, nil, 0644)
		manifestGate.release()
		manifestCloseGate.release()
		if fullDone != nil {
			select {
			case <-fullDone:
			case <-time.After(5 * time.Second):
				t.Error("full checkpoint did not finish during cleanup")
			}
		}
		waitFSSaveLeasesReleased(t, l)
		if file.Readiness(events) != waiter.WritableEvents {
			waitCheckpointProcError(t, l, file)
		}
	}()
	func() {
		l.eventMu.Lock()
		defer l.eventMu.Unlock()
		assertBusy("kernel replacement lease")
	}()

	fullDone = make(chan error, 1)
	go func(done chan<- error) {
		done <- l.saveWithOpts(
			&state.SaveOpts{Resume: true, Destination: &checkpointErrorWriter{entered: make(chan struct{})}},
			&controlapi.SaveRestoreExecOpts{
				Argv: "/bin/sh /guest-fs-checkpoint/hook.sh", ContainerID: owner.Leader().ContainerID(), Timeout: 20 * time.Second,
			},
		)
	}(fullDone)
	waitForCheckpointHook(t, filepath.Join(dir, "save.ready"))
	assertBusy("pre-save")
	if err := os.WriteFile(saveRelease, nil, 0644); err != nil {
		t.Fatal(err)
	}
	waitForCheckpointHook(t, filepath.Join(dir, "resume.ready"))
	assertBusy("post-resume")
	if err := os.WriteFile(resumeRelease, nil, 0644); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-fullDone:
		fullDone = nil
		if err == nil || !strings.Contains(err.Error(), "statefile.NewWriter") {
			t.Fatalf("full checkpoint = %v, want header write failure", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("full checkpoint did not return")
	}
	waitFSSaveLeasesReleased(t, l)

	if n, err := writeCheckpointProc(t, l, file); n != 1 || err != nil {
		t.Fatalf("fscheckpoint retry = (%d, %v), want (1, nil)", n, err)
	}
	select {
	case <-manifestGate.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("fscheckpoint retry did not open the Gofer manifest")
	}
	if got := file.Readiness(events); got != 0 {
		t.Fatalf("fscheckpoint readiness during output setup = %v, want 0", got)
	}
	l.mu.Lock()
	consumed := len(l.fsSaveFDs) == 0
	l.mu.Unlock()
	probe, err := donated.File()
	if probe != nil {
		_ = probe.Close()
	}
	if !consumed || !errors.Is(err, unix.EBADF) {
		t.Fatalf("donation after manifest open: consumed=%t err=%v, want consumed and EBADF", consumed, err)
	}
	checkFSSaveLeasesHeld(t, l, "output setup")
	manifestGate.release()
	select {
	case <-manifestCloseGate.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("fscheckpoint did not close the manifest after pages startup failed")
	}
	if got := file.Readiness(events); got != 0 {
		t.Fatalf("fscheckpoint readiness during output cleanup = %v, want 0", got)
	}
	checkCheckpointProcPending(t, l, file)
	checkFSSaveLeasesHeld(t, l, "output cleanup")
	manifestCloseGate.release()
	waitCheckpointProcError(t, l, file)
	waitFSSaveLeasesReleased(t, l)
	for path := range gofer {
		gofer.checkWriterCalls(t, path, 1 /* opens */, 1 /* closes */)
	}
}

func TestGuestFSSaveValidationKeepsDonatedSocket(t *testing.T) {
	for _, test := range []struct {
		name      string
		paths     string
		wantError string
	}{
		{name: "malformed path", paths: "relative", wantError: "checkpoint path must be an absolute, clean path"},
		{name: "unsupported Gofer prefix", paths: "prefix=/", wantError: "prefixed filesystem checkpoint is not supported with checkpoint gofer"},
	} {
		t.Run(test.name, func(t *testing.T) {
			gofer := checkpointGoferTestServer{
				checkpointfiles.FSCheckpointManifestFileName: {openErr: errors.New("unexpected manifest open")},
			}
			socket := startCheckpointGoferTestServer(t, gofer)
			donated, err := fd.NewFromFile(socket)
			_ = socket.Close()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = donated.Close() })

			spec := testSpec()
			spec.Annotations = map[string]string{sentryapi.AnnotationFSCheckpointPaths: test.paths}
			l := &Loader{
				k:                     &kernel.Kernel{},
				root:                  containerInfo{spec: spec},
				fsSaveFDs:             []*fd.FD{donated},
				fsSaveCheckpointGofer: true,
			}
			done := make(chan error, 1)
			callbackGate := &checkpointGoferGate{entered: make(chan struct{}, 1), proceed: make(chan struct{})}
			defer callbackGate.release()
			admission := make(chan error, 1)
			go func() {
				admission <- l.FSSaveAsync(func(err error) { done <- err; callbackGate.block() })
			}()
			select {
			case err := <-admission:
				if err != nil {
					t.Fatalf("fscheckpoint admission = %v, want the validation error in the callback", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("fscheckpoint admission waited for its asynchronous callback")
			}
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("fscheckpoint validation = %v, want %q", err, test.wantError)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("fscheckpoint validation did not complete")
			}
			checkFSSaveLeasesHeld(t, l, "completion callback")
			callbackGate.release()
			waitFSSaveLeasesReleased(t, l)
			l.mu.Lock()
			preserved := len(l.fsSaveFDs) == 1 && l.fsSaveFDs[0] == donated
			l.mu.Unlock()
			if !preserved {
				t.Fatal("fscheckpoint validation consumed the donation")
			}
			probe, err := donated.File()
			if err != nil {
				t.Fatalf("duplicating the retained socket: %v", err)
			}
			_ = probe.Close()
			gofer.checkWriterCalls(t, checkpointfiles.FSCheckpointManifestFileName, 0 /* opens */, 0 /* closes */)
		})
	}
}

func waitFSSaveLeasesReleased(t *testing.T, l *Loader) {
	t.Helper()
	waitCheckpointAdmission(t, l)
	deadline := time.Now().Add(5 * time.Second)
	for !l.eventMu.TryLock() {
		if time.Now().After(deadline) {
			t.Fatal("filesystem checkpoint did not release its kernel replacement lease")
		}
		time.Sleep(time.Millisecond)
	}
	l.eventMu.Unlock()
}

// checkFSSaveLeasesHeld checks each lease independently: a busy replacement
// lease alone must not hide an accidentally released checkpoint lease.
func checkFSSaveLeasesHeld(t *testing.T, l *Loader, phase string) {
	t.Helper()
	if l.eventMu.TryLock() {
		l.eventMu.Unlock()
		t.Fatalf("kernel replacement could acquire its lease during %s", phase)
	}
	if l.checkpointMu.TryLock() {
		l.checkpointMu.Unlock()
		t.Fatalf("another checkpoint could acquire admission during %s", phase)
	}
}

func TestGuestFSSaveBusyDoesNotWakeFSWaiter(t *testing.T) {
	for _, replacement := range []bool{false, true} {
		name := "checkpoint"
		if replacement {
			name = "kernel replacement"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &Loader{k: &kernel.Kernel{}}
				if replacement {
					l.eventMu.Lock()
					defer l.eventMu.Unlock()
				} else {
					l.checkpointMu.Lock()
					defer l.checkpointMu.Unlock()
				}
				result := make(chan error, 1)
				go func() { result <- l.k.WaitForFSSave() }()
				cleanupErr := errors.New("test waiter cleanup")
				defer l.k.SignalAllFSSaveWaiters(cleanupErr)
				// The waiter can durably block only after registering its
				// channel under fsSaveMu. No production test seam is needed.
				synctest.Wait()
				callback := make(chan error, 1)
				if err := l.FSSaveAsync(func(err error) { callback <- err }); !linuxerr.Equals(linuxerr.EBUSY, err) {
					t.Fatalf("fscheckpoint admission = %v, want EBUSY", err)
				}
				synctest.Wait()
				select {
				case err := <-result:
					t.Fatalf("busy request signaled filesystem waiter: %v", err)
				default:
				}
				select {
				case err := <-callback:
					t.Fatalf("busy request ran completion callback: %v", err)
				default:
				}
				l.k.SignalAllFSSaveWaiters(cleanupErr)
				synctest.Wait()
				if err := <-result; err != cleanupErr {
					t.Fatalf("filesystem waiter = %v, want cleanup sentinel", err)
				}
			})
		})
	}
}

func TestGuestFSSaveLocalDupFailureKeepsDonations(t *testing.T) {
	l := &Loader{k: &kernel.Kernel{}, root: containerInfo{spec: testSpec()}}
	for range 4 {
		file, err := os.OpenFile("/dev/null", os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		donated, err := fd.NewFromFile(file)
		_ = file.Close()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = donated.Close() })
		l.fsSaveFDs = append(l.fsSaveFDs, donated)
	}
	originals := append([]*fd.FD(nil), l.fsSaveFDs...)
	// Conversion duplicates the manifest before the second duplicate fails.
	_ = originals[1].Close()
	done := make(chan error, 1)
	if err := l.FSSaveAsync(func(err error) { done <- err }); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, unix.EBADF) {
			t.Fatalf("fscheckpoint preparation = %v, want EBADF", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("fscheckpoint preparation did not complete")
	}
	waitFSSaveLeasesReleased(t, l)
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.fsSaveFDs) != len(originals) {
		t.Fatal("partial preparation consumed local donations")
	}
	for i, donated := range originals {
		if l.fsSaveFDs[i] != donated {
			t.Fatalf("donation %d was replaced", i)
		}
		if i == 1 {
			continue
		}
		probe, err := donated.File()
		if err != nil {
			t.Fatalf("donation %d was closed: %v", i, err)
		}
		_ = probe.Close()
	}
}

func openCheckpointProc(t *testing.T, l *Loader) *vfs.FileDescription {
	t.Helper()
	return openCheckpointProcPath(t, l, "/proc/gvisor/checkpoint")
}

func openCheckpointProcPath(t *testing.T, l *Loader, path string) *vfs.FileDescription {
	t.Helper()
	leader := l.k.GlobalInit().Leader()
	ctx := leader.AsyncContext()
	root := vfs.RootFromContext(ctx)
	defer root.DecRef(ctx)
	file, err := l.k.VFS().OpenAt(ctx, leader.Credentials(), &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path), FollowFinalSymlink: true}, &vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.DecRef(ctx) })
	return file
}

func writeCheckpointProc(t *testing.T, l *Loader, file *vfs.FileDescription) (int64, error) {
	t.Helper()
	ctx := l.k.GlobalInit().Leader().AsyncContext()
	type result struct {
		n   int64
		err error
	}
	done := make(chan result, 1)
	file.IncRef()
	go func() {
		defer file.DecRef(ctx)
		n, err := file.Write(ctx, usermem.BytesIOSequence([]byte("1")), vfs.WriteOptions{})
		done <- result{n: n, err: err}
	}()
	select {
	case got := <-done:
		return got.n, got.err
	case <-time.After(5 * time.Second):
		t.Fatal("writing the guest checkpoint request blocked")
		return 0, nil
	}
}

func checkCheckpointProcPending(t *testing.T, l *Loader, file *vfs.FileDescription) {
	t.Helper()
	ctx := l.k.GlobalInit().Leader().AsyncContext()
	if n, err := file.PRead(ctx, usermem.BytesIOSequence(make([]byte, 16)), 0, vfs.ReadOptions{}); n != 0 || !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
		t.Fatalf("premature waiter result: n=%d err=%v", n, err)
	}
}

func waitCheckpointProcError(t *testing.T, l *Loader, file *vfs.FileDescription) {
	t.Helper()
	ctx := l.k.GlobalInit().Leader().AsyncContext()
	deadline := time.Now().Add(5 * time.Second)
	buf := make([]byte, 16)
	for {
		n, err := file.PRead(ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{})
		if err == nil {
			if string(buf[:n]) != "error\n" {
				t.Fatalf("waiter result=%q", buf[:n])
			}
			return
		}
		if !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			t.Fatalf("waiter read=%v", err)
		}
		if time.Now().After(deadline) {
			t.Fatal("waiter did not observe accepted attempt")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestCheckpointHostLeaseSurvivesClientClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lease")
	client, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := unix.Flock(int(client.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	duplicate, err := unix.Dup(int(client.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	donated := os.NewFile(uintptr(duplicate), "donated-lease")
	defer donated.Close()
	output, err := os.CreateTemp(t.TempDir(), "state")
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	payload := urpc.FilePayload{Files: []*os.File{output, donated}}
	entered, release := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	done := make(chan error, 1)
	expected := errors.New("snapshot failed")
	go func() {
		done <- withHostCheckpointLease(&payload, func() error { close(entered); <-release; return expected })
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("snapshot callback did not enter")
	}
	if len(payload.Files) != 1 || payload.Files[0] != output {
		t.Fatal("snapshot payload still includes host lease")
	}
	client.Close()
	probe, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	if err := unix.Flock(int(probe.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("client exit released active snapshot lease: %v", err)
	}
	close(release)
	select {
	case err := <-done:
		if !errors.Is(err, expected) {
			t.Fatalf("snapshot result=%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("snapshot callback did not finish")
	}
	if err := unix.Flock(int(probe.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatalf("completed snapshot retained lease: %v", err)
	}
}
