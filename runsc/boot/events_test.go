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
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	controlserver "gvisor.dev/gvisor/pkg/control/server"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fd"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/control"
	"gvisor.dev/gvisor/pkg/sentry/control/controlapi"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/state"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/pkg/urpc"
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
	l.k.RegisterContainerCPU("reaped")
	l.k.RegisterContainerCPU("created")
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
		guest := cm.l.k.ContainerCPUUsage()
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
	guest := cm.l.k.ContainerCPUUsage()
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

type mountNamespaceReleaseCounter struct {
	releases int
}

func (*mountNamespaceReleaseCounter) IncRef()                  {}
func (*mountNamespaceReleaseCounter) TryIncRef() bool          { return true }
func (r *mountNamespaceReleaseCounter) DecRef(context.Context) { r.releases++ }

func TestV1ExecCgroupProvenance(t *testing.T) {
	for _, tc := range []struct {
		name                                           string
		guestCreator, foreignCreator, member, retire   bool
		mapped, v2Mapped, remap, midway, unownedMemory bool
		hintMissing, controlCID                        bool
		runtimeMount, replaceRuntime                   bool
		replacementOwner, replacementMember            bool
		want                                           string
	}{
		{name: "guest directory with unowned memory directory", guestCreator: true, unownedMemory: true, want: "/foo"},
		{name: "live member without creator", member: true, want: "/foo"},
		{name: "empty directory without creator", want: "/"},
		{name: "foreign creator", guestCreator: true, foreignCreator: true, want: "/"},
		{name: "foreign creator with current member", guestCreator: true, foreignCreator: true, member: true, want: "/foo"},
		{name: "retired creator", guestCreator: true, retire: true, want: "/"},
		{name: "retired creator and member", guestCreator: true, member: true, retire: true, want: "/"},
		{name: "explicit runtime mapping", mapped: true, unownedMemory: true, want: "/foo"},
		{name: "restored runtime v1 mapping", mapped: true, remap: true, want: "/foo"},
		{name: "restored runtime mount identity", mapped: true, runtimeMount: true, remap: true, want: "/foo"},
		{name: "runtime directory replaced by peer", mapped: true, runtimeMount: true, remap: true, replaceRuntime: true, want: "/"},
		{name: "runtime replacement with current creator", mapped: true, runtimeMount: true, remap: true, replaceRuntime: true, replacementOwner: true, want: "/foo"},
		{name: "runtime replacement with current member", mapped: true, runtimeMount: true, remap: true, replaceRuntime: true, replacementMember: true, want: "/foo"},
		{name: "restored guest creator", guestCreator: true, remap: true, want: "/foo"},
		{name: "missing selected hint retains original", guestCreator: true, remap: true, hintMissing: true, want: "/foo"},
		{name: "guest directory selected between restores", remap: true, midway: true, want: "/new"},
		{name: "restored control-file CID", controlCID: true, remap: true, midway: true, want: "/new"},
		{name: "restored live member", member: true, remap: true, want: "/foo"},
		{name: "restored foreign creator", guestCreator: true, foreignCreator: true, remap: true, want: "/"},
		{name: "restored retired creator", guestCreator: true, retire: true, remap: true, want: "/"},
		{name: "v2 mapping with foreign v1 directory", guestCreator: true, foreignCreator: true, v2Mapped: true, remap: true, want: "/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := testConfig()
			conf.InSandboxCgroup = config.InSandboxCgroupV1
			spec := testSpec()
			spec.Process.Args = []string{"/bin/sleep", "100"}
			if tc.runtimeMount {
				spec.Mounts = append(spec.Mounts, specs.Mount{Type: "cgroup", Destination: "/sys/fs/cgroup"})
			}
			initialCID := "foo"
			if tc.controlCID {
				initialCID = "cgroup.procs"
			}
			l, cleanup, err := createLoaderWithID(initialCID, conf, spec)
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
			sctx := l.k.SupervisorContext()
			leader := l.k.GlobalInit().Leader()
			newProcess := func(cid string) *kernel.ThreadGroup {
				t.Helper()
				owner, err := l.k.ContainerCPUOwner(cid)
				if err != nil {
					t.Fatal(err)
				}
				args := l.root.procArgs
				args.ContainerID = cid
				args.ContainerCPUOwner = owner
				args.Origin = kernel.OriginExec
				args.Start = true
				args.InitialSyscallFilter = nil
				args.InitialCgroups = nil
				args.FDTable = l.k.NewFDTable()
				defer args.FDTable.DecRef(sctx)
				args.MountNamespace = leader.MountNamespace()
				args.MountNamespace.IncRef()
				args.Filename = "/bin/sleep"
				args.Argv = []string{"/bin/sleep", "100"}
				tg, _, err := l.k.CreateProcess(args)
				if err != nil {
					t.Fatal(err)
				}
				return tg
			}
			if _, ok := l.k.ContainerCgroupID(initialCID); ok != tc.runtimeMount {
				t.Fatalf("runtime cgroup mapping present=%t, want %t", ok, tc.runtimeMount)
			}
			mount := l.k.GetCgroupMount(string(kernel.CgroupControllerCPUAcct))
			if mount == nil {
				t.Fatal("cpuacct hierarchy missing")
			}
			createCtx := sctx
			if tc.guestCreator {
				creator := leader
				if tc.foreignCreator {
					l.k.RegisterContainerName("peer", "peer")
					creator = newProcess("peer").Leader()
				}
				// Task.Value requires its task goroutine; only the creation
				// provenance is needed from this fixture's guest context.
				createCtx = context.WithValue(sctx, kernel.CtxTask, creator)
			}
			root := vfs.MakeVirtualDentry(mount.Mount, mount.Root)
			pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(initialCID)}
			var cg kernel.Cgroup
			if !tc.controlCID {
				if !tc.runtimeMount {
					if err := l.k.VFS().MkdirAt(createCtx, auth.CredentialsFromContext(createCtx), &pop, &vfs.MkdirOptions{Mode: 0755}); err != nil {
						t.Fatal(err)
					}
				}
				cg, err = l.k.CgroupRegistry().FindCgroup(sctx, kernel.CgroupControllerCPUAcct, "/"+initialCID)
				if err != nil {
					t.Fatal(err)
				}
				defer cg.DecRef(sctx)
			}
			if tc.unownedMemory {
				mount := l.k.GetCgroupMount(string(kernel.CgroupControllerMemory))
				if mount == nil {
					t.Fatal("memory hierarchy missing")
				}
				root := vfs.MakeVirtualDentry(mount.Mount, mount.Root)
				pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(initialCID)}
				if err := l.k.VFS().MkdirAt(sctx, auth.CredentialsFromContext(sctx), &pop, &vfs.MkdirOptions{Mode: 0755}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.member {
				if err := leader.ThreadGroup().MigrateCgroup(cg); err != nil {
					t.Fatal(err)
				}
			}
			if tc.retire {
				name := l.k.ContainerName(initialCID)
				l.k.BeginContainerCPURetirement(initialCID)
				l.k.RetireContainerCPU(initialCID)
				l.k.RegisterContainerName(initialCID, name)
				replacement := newProcess(initialCID)
				l.mu.Lock()
				l.processes[execID{cid: initialCID}].tg = replacement
				l.mu.Unlock()
			}
			if tc.mapped && !tc.runtimeMount {
				if err := l.k.RegisterContainerCgroup(initialCID, kernel.CgroupControllerCPUAcct); err != nil {
					t.Fatal(err)
				}
				if err := l.k.SetContainerCgroupV1ID(initialCID, kernel.CgroupControllerCPUAcct, cg.ID()); err != nil {
					t.Fatal(err)
				}
			} else if !tc.runtimeMount {
				if _, ok := l.k.ContainerCgroupID(initialCID); ok {
					t.Fatal("guest creation unexpectedly populated the runtime map")
				}
			}
			if tc.runtimeMount && !l.k.ContainerCgroupV1Matches(initialCID, kernel.CgroupControllerCPUAcct, cg.ID()) {
				t.Fatal("runtime setup did not retain the mounted cpuacct group identity")
			}
			if tc.v2Mapped {
				if err := l.k.RegisterContainerCgroup(initialCID); err != nil {
					t.Fatal(err)
				}
			}
			cid := initialCID
			if tc.remap {
				name := l.k.ContainerName(cid)
				remap := func(next string) {
					l.k.Pause()
					defer l.k.Unpause()
					// Synchronize with any ticker charge captured before Pause.
					// Later charges recheck stopped task state under this mutex.
					_ = l.k.ContainerCPUUsage()
					for _, task := range l.k.TaskSet().Root.Tasks() {
						if task.ContainerID() == cid {
							task.RestoreContainerID(next)
						}
					}
					if err := l.k.RestoreContainerMapping(map[string]string{name: next, "peer": "peer"}); err != nil {
						t.Fatal(err)
					}
					l.mu.Lock()
					l.processes[execID{cid: next}] = l.processes[execID{cid: cid}]
					delete(l.processes, execID{cid: cid})
					l.root.cid = next
					l.mu.Unlock()
					cid = next
				}
				for _, next := range []string{"new", "newer"} {
					remap(next)
					if tc.midway && next == "new" {
						root := vfs.MakeVirtualDentry(mount.Mount, mount.Root)
						pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(next)}
						ctx := context.WithValue(sctx, kernel.CtxTask, leader)
						if err := l.k.VFS().MkdirAt(ctx, auth.CredentialsFromContext(ctx), &pop, &vfs.MkdirOptions{Mode: 0755}); err != nil {
							t.Fatal(err)
						}
						args := &control.ExecArgs{}
						args.ContainerID, args.Filename = cid, "/bin/sleep"
						args.Argv = []string{"/bin/sleep", "100"}
						pid, err := l.executeAsync(args)
						if err != nil {
							t.Fatal(err)
						}
						found := false
						for _, entry := range l.k.RootPIDNamespace().ThreadGroupWithID(pid).Leader().GetCgroupEntries() {
							if entry.Controllers == string(kernel.CgroupControllerCPUAcct) && entry.Path == "/new" {
								found = true
							}
						}
						if !found {
							t.Fatal("intermediate exec did not select /new")
						}
					}
				}
			}
			if tc.hintMissing {
				owner, err := l.k.ContainerCPUOwner(cid)
				if err != nil {
					t.Fatal(err)
				}
				l.k.RememberContainerCgroupForExec(cid, owner, kernel.CgroupControllerCPUAcct, "removed")
			}
			if tc.replaceRuntime {
				rootCG, err := l.k.CgroupRegistry().FindCgroup(sctx, kernel.CgroupControllerCPUAcct, "/")
				if err != nil {
					t.Fatal(err)
				}
				if err := leader.ThreadGroup().MigrateCgroup(rootCG); err != nil {
					t.Fatal(err)
				}
				if err := l.k.VFS().RmdirAt(sctx, auth.CredentialsFromContext(sctx), &pop); err != nil {
					t.Fatal(err)
				}
				creatorCtx := sctx
				if tc.replacementOwner {
					creatorCtx = context.WithValue(sctx, kernel.CtxTask, leader)
				} else if !tc.replacementMember {
					l.k.RegisterContainerName("peer", "peer")
					creatorCtx = context.WithValue(sctx, kernel.CtxTask, newProcess("peer").Leader())
				}
				if err := l.k.VFS().MkdirAt(creatorCtx, auth.CredentialsFromContext(creatorCtx), &pop, &vfs.MkdirOptions{Mode: 0755}); err != nil {
					t.Fatal(err)
				}
				replacement, err := l.k.CgroupRegistry().FindCgroup(sctx, kernel.CgroupControllerCPUAcct, "/"+initialCID)
				if err != nil {
					t.Fatal(err)
				}
				defer replacement.DecRef(sctx)
				if replacement.ID() == cg.ID() {
					t.Fatal("replacement reused the runtime group identity")
				}
				if l.k.ContainerCgroupV1Matches(cid, kernel.CgroupControllerCPUAcct, replacement.ID()) {
					t.Fatal("replacement inherited runtime attachment authority")
				}
				if tc.replacementMember {
					if err := leader.ThreadGroup().MigrateCgroup(replacement); err != nil {
						t.Fatal(err)
					}
				}
				func() {
					l.k.Pause()
					defer l.k.Unpause()
					_ = l.k.ContainerCPUUsage()
					cpuCG, err := l.k.CgroupRegistry().FindCgroup(sctx, kernel.CgroupControllerCPU, "/"+initialCID)
					if err != nil {
						t.Fatal(err)
					}
					defer cpuCG.DecRef(sctx)
					cpuRefs, replacementRefs := cpuCG.Dentry.LeakMessage(), replacement.Dentry.LeakMessage()
					counter := &mountNamespaceReleaseCounter{}
					initialArgs := &kernel.CreateProcessArgs{MountNamespace: &vfs.MountNamespace{Refs: counter}}
					err = assignInitialContainerV1Cgroups(sctx, l.k, cid, initialArgs)
					if err == nil || !strings.Contains(err.Error(), "cpuacct changed") {
						t.Fatalf("initial placement returned %v, want cpuacct identity mismatch", err)
					}
					if initialArgs.MountNamespace != nil || initialArgs.InitialCgroups != nil || counter.releases != 1 {
						t.Fatalf("failed initial placement retained state: namespace=%p groups=%v releases=%d", initialArgs.MountNamespace, initialArgs.InitialCgroups, counter.releases)
					}
					if cpuCG.Dentry.LeakMessage() != cpuRefs || replacement.Dentry.LeakMessage() != replacementRefs {
						t.Fatal("failed initial placement leaked an earlier or mismatched group reference")
					}
				}()
			}
			args := &control.ExecArgs{}
			args.ContainerID = cid
			args.Filename = "/bin/sleep"
			args.Argv = []string{"/bin/sleep", "100"}
			tgid, err := l.executeAsync(args)
			if err != nil {
				t.Fatalf("exec: %v", err)
			}
			tg := l.k.RootPIDNamespace().ThreadGroupWithID(tgid)
			if tg == nil {
				t.Fatal("exec thread group missing")
			}
			want := map[string]string{string(kernel.CgroupControllerCPUAcct): tc.want}
			if tc.unownedMemory {
				want[string(kernel.CgroupControllerMemory)] = "/"
			}
			entries := tg.Leader().GetCgroupEntries()
			for _, entry := range entries {

				if path, ok := want[entry.Controllers]; ok {
					if entry.Path != path {
						t.Errorf("exec %s path = %q, want %q; entries=%+v", entry.Controllers, entry.Path, path, entries)
					}
					delete(want, entry.Controllers)
				}
			}
			if len(want) != 0 {
				t.Fatalf("exec has missing controller memberships %v: %+v", want, entries)
			}
		})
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
	entered, release chan struct{}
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

func TestGuestCheckpointRejectsUnreadyRestoreWithoutConsumingDonation(t *testing.T) {
	l, cleanup, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	defer l.Destroy()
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
	l.state = restoringStarted
	l.saveFDs = []*fd.FD{donated}
	l.mu.Unlock()
	before := l.k.CheckpointGen()
	type result struct {
		gen kernel.CheckpointGeneration
		err error
	}
	completed := make(chan result, 1)
	key := l.k.CheckpointWait.Register(func(gen kernel.CheckpointGeneration, err error) {
		completed <- result{gen, err}
	}, before.Count+1)
	defer l.k.CheckpointWait.Unregister(key)
	if err := l.SaveAsync(); !linuxerr.Equals(linuxerr.EBUSY, err) {
		t.Fatalf("checkpoint during post-restore = %v, want EBUSY", err)
	}
	l.mu.Lock()
	preserved := len(l.saveFDs) == 1 && l.saveFDs[0] == donated
	l.mu.Unlock()
	if !preserved {
		t.Fatal("unready checkpoint consumed its donation")
	}
	copy, err := donated.File()
	if err != nil {
		t.Fatalf("donation was closed: %v", err)
	}
	copy.Close()
	if got := l.k.CheckpointGen(); got != before {
		t.Fatalf("rejection completed another generation: before=%v after=%v", before, got)
	}
	select {
	case got := <-completed:
		t.Fatalf("rejection poisoned the pending restore callback: %+v", got)
	default:
	}
	l.k.IncCheckpointGenOnRestore()
	select {
	case got := <-completed:
		if got.err != nil || !got.gen.Restore || got.gen.Count != before.Count+1 {
			t.Fatalf("pending restore callback = %+v", got)
		}
	default:
		t.Fatal("pending restore callback was lost")
	}
}

type cpuCheckpointWriter struct {
	entered chan struct{}
	release chan struct{}
}

func (w *cpuCheckpointWriter) Write([]byte) (int, error) {
	close(w.entered)
	<-w.release
	return 0, linuxerr.EIO
}

func TestCheckpointCPUAndMetadataFollowPreparationAndExcludeDestroy(t *testing.T) {
	conf := testConfig()
	conf.FileAccess, conf.FileAccessMounts = config.FileAccessShared, config.FileAccessShared
	dir := t.TempDir()
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	releaseHook := filepath.Join(dir, "release")
	hook := filepath.Join(dir, "hook.sh")
	if err := os.WriteFile(hook, []byte(fmt.Sprintf("#!/bin/sh\nwhile [ ! -e %q ]; do sleep 0.01; done\n", releaseHook)), 0755); err != nil {
		t.Fatal(err)
	}
	spec := testSpec()
	spec.Process.Args = []string{"/bin/sleep", "100"}
	spec.Mounts = append(spec.Mounts, specs.Mount{Type: "bind", Source: dir, Destination: dir, Options: []string{"bind", "ro"}})
	l, cleanup, err := createLoader(conf, spec)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	defer l.Destroy()
	started := make(chan error, 1)
	go func() { started <- <-l.ctrl.manager.startResultChan }()
	if err := l.Run(); err != nil {
		t.Fatal(err)
	}
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	defer func() {
		l.k.Kill(linux.WaitStatusTerminationSignal(linux.SIGKILL))
		l.WaitExit()
	}()
	register := func(cid string) {
		t.Helper()
		if err := l.createSubcontainer(cid, nil); err != nil {
			t.Fatal(err)
		}
		l.mu.Lock()
		l.k.RegisterContainerName(cid, cid)
		l.registerContainerNameLocked(testSpec(), cid, cid)
		l.mu.Unlock()
	}
	register("before-hook")
	writer := &cpuCheckpointWriter{entered: make(chan struct{}), release: make(chan struct{})}
	saved, destroyed := make(chan error, 1), make(chan error, 1)
	saveFinished, destroyStarted, destroyFinished := false, false, false
	defer func() {
		_ = os.WriteFile(releaseHook, nil, 0644)
		select {
		case <-writer.release:
		default:
			close(writer.release)
		}
		if !saveFinished {
			select {
			case <-saved:
			case <-time.After(5 * time.Second):
				t.Error("checkpoint did not finish during cleanup")
			}
		}
		if destroyStarted && !destroyFinished {
			select {
			case <-destroyed:
			case <-time.After(5 * time.Second):
				t.Error("destroy did not finish during cleanup")
			}
		}
	}()
	opts := &state.SaveOpts{Resume: true, Destination: writer}
	go func() {
		saved <- l.saveWithOpts(opts, &controlapi.SaveRestoreExecOpts{Argv: "/bin/sh " + hook, Timeout: 10 * time.Second})
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		helper := false
		for _, task := range l.k.TaskSet().Root.Tasks() {
			if task.Origin == kernel.OriginExec && task.ExitState() == kernel.TaskExitNone {
				helper = true
				break
			}
		}
		if helper {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("SAVE hook did not start")
		}
		time.Sleep(time.Millisecond)
	}
	removed := make(chan error, 1)
	go func() { removed <- l.destroySubcontainer("before-hook") }()
	select {
	case err := <-removed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("preparation blocked container removal")
	}
	register("after-hook")
	if err := os.WriteFile(releaseHook, nil, 0644); err != nil {
		t.Fatal(err)
	}
	select {
	case <-writer.entered:
	case err := <-saved:
		saveFinished = true
		t.Fatalf("checkpoint failed before output: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("checkpoint did not enter snapshot")
	}
	if count := opts.Metadata[ContainerCountKey]; count != "2" {
		t.Fatalf("saved participant count=%s, want 2", count)
	}
	specsJSON := opts.Metadata[ContainerSpecsKey]
	if strings.Contains(specsJSON, "before-hook") || !strings.Contains(specsJSON, "after-hook") {
		t.Fatalf("saved specs do not match post-hook participants: %s", specsJSON)
	}
	usage := l.k.ContainerCPUUsage()
	if _, present := usage["before-hook"]; present {
		t.Fatal("CPU snapshot retained the removed pre-hook owner")
	}
	if _, present := usage["after-hook"]; !present {
		t.Fatal("CPU snapshot lost the post-hook owner")
	}
	destroyStarted = true
	go func() { destroyed <- l.destroySubcontainer("after-hook") }()
	deadline = time.Now().Add(5 * time.Second)
	for {
		waiting := false
		for _, stack := range strings.Split(string(log.Stacks(true)), "\n\n") {
			header := strings.SplitN(stack, "\n", 2)[0]
			if strings.Contains(stack, "(*Loader).destroySubcontainer(") && (strings.Contains(header, "Mutex.Lock") || strings.Contains(header, "semacquire")) {
				waiting = true
				break
			}
		}
		if waiting {
			break
		}
		select {
		case err := <-destroyed:
			destroyFinished = true
			t.Fatalf("destroy crossed the live snapshot: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("destroy did not reach the snapshot lock")
		}
		time.Sleep(time.Millisecond)
	}
	close(writer.release)
	select {
	case err := <-saved:
		saveFinished = true
		if err == nil || !strings.Contains(err.Error(), "statefile.NewWriter") {
			t.Fatalf("injected output failure=%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("checkpoint did not release its snapshot")
	}
	select {
	case err := <-destroyed:
		destroyFinished = true
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("destroy did not finish after snapshot")
	}
}

func TestHostCheckpointRejectsUnreadySandboxAndNotifiesWaiter(t *testing.T) {
	for _, st := range []loaderState{created, restoringUnstarted} {
		t.Run(st.String(), func(t *testing.T) {
			l, cleanup, err := createLoader(testConfig(), testSpec())
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			defer l.Destroy()
			file, err := os.CreateTemp(t.TempDir(), "checkpoint")
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			l.mu.Lock()
			l.state = st
			l.mu.Unlock()
			before := l.k.CheckpointGen()
			cm := &containerManager{l: l}
			synctest.Test(t, func(t *testing.T) {
				completed := make(chan error, 1)
				go func() { completed <- cm.WaitCheckpoint(nil, nil) }()
				// The real host wait entry is now blocked on its registered
				// checkpoint callback, rather than a scheduling delay.
				synctest.Wait()
				opts := &controlapi.SaveOpts{FilePayload: urpc.FilePayload{Files: []*os.File{file}}}
				checkpointErr := cm.Checkpoint(opts, nil)
				if checkpointErr == nil {
					l.k.OnCheckpointAttempt(fmt.Errorf("test cleanup"))
					<-completed
					t.Fatal("checkpoint accepted an unready sandbox")
				}
				if st != created {
					if got := l.k.CheckpointGen(); got != before {
						t.Errorf("host rejection consumed restore generation: before=%v after=%v", before, got)
					}
					select {
					case got := <-completed:
						t.Fatalf("host rejection notified pending restore: %v", got)
					default:
					}
					l.k.IncCheckpointGenOnRestore()
				}
				select {
				case got := <-completed:
					if st == created && got != checkpointErr {
						t.Fatalf("wait error=%v, checkpoint error=%v; want same failure", got, checkpointErr)
					}
					if st != created && got != nil {
						t.Fatalf("restore notification=%v, want success", got)
					}
				case <-time.After(5 * time.Second):
					l.k.OnCheckpointAttempt(fmt.Errorf("test cleanup"))
					<-completed
					t.Fatal("host checkpoint waiter did not complete")
				}
			})
		})
	}
}

func TestAsyncResumeRetainsCPUBoundary(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("helperFails=%t", fail), func(t *testing.T) {
			conf := testConfig()
			conf.FileAccess, conf.FileAccessMounts = config.FileAccessShared, config.FileAccessShared
			dir := t.TempDir()
			if err := os.Chmod(dir, 0755); err != nil {
				t.Fatal(err)
			}
			releaseHook := filepath.Join(dir, "release")
			hook := filepath.Join(dir, "resume.sh")
			exitCode := 0
			if fail {
				exitCode = 1
			}
			if err := os.WriteFile(hook, []byte(fmt.Sprintf("#!/bin/sh\nif [ \"$GVISOR_SAVE_RESTORE_AUTO_EXEC_MODE\" = save ]; then exit 0; fi\nwhile [ ! -e %q ]; do sleep 0.01; done\nexit %d\n", releaseHook, exitCode)), 0755); err != nil {
				t.Fatal(err)
			}
			spec := testSpec()
			spec.Process.Args = []string{"/bin/sleep", "100"}
			spec.Mounts = append(spec.Mounts, specs.Mount{Type: "bind", Source: dir, Destination: dir, Options: []string{"bind", "ro"}})
			l, cleanup, err := createLoader(conf, spec)
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			defer l.Destroy()
			started := make(chan error, 1)
			go func() { started <- <-l.ctrl.manager.startResultChan }()
			if err := l.Run(); err != nil {
				t.Fatal(err)
			}
			if err := <-started; err != nil {
				t.Fatal(err)
			}
			defer func() {
				l.k.Kill(linux.WaitStatusTerminationSignal(linux.SIGKILL))
				l.WaitExit()
			}()
			opts := &state.SaveOpts{Resume: true, Destination: io.Discard}
			defer func() { _ = opts.Close() }()
			if err := l.saveWithOpts(opts, &controlapi.SaveRestoreExecOpts{Argv: "/bin/sh " + hook, Timeout: 10 * time.Second}); err != nil {
				t.Fatal(err)
			}
			resumeDone := make(chan struct{})
			go func() {
				l.resumeWG.Wait()
				close(resumeDone)
			}()
			defer func() {
				_ = os.WriteFile(releaseHook, nil, 0644)
				select {
				case <-resumeDone:
				case <-time.After(5 * time.Second):
					t.Error("resume did not release its lifecycle guards during cleanup")
				}
			}()
			deadline := time.Now().Add(5 * time.Second)
			for {
				helper := false
				for _, task := range l.k.TaskSet().Root.Tasks() {
					if task.Origin == kernel.OriginExec && task.ExitState() == kernel.TaskExitNone {
						helper = true
						break
					}
				}
				if helper {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("resume helper did not start")
				}
				time.Sleep(time.Millisecond)
			}
			select {
			case <-resumeDone:
				t.Error("lifecycle guards released while resume helper was blocked")
			default:
			}
			if l.checkpointMu.TryLock() {
				l.checkpointMu.Unlock()
				t.Error("another checkpoint crossed the active resume")
			}
			if l.eventMu.TryLock() {
				l.eventMu.Unlock()
				t.Error("kernel replacement crossed the active resume")
			}
			if err := os.WriteFile(releaseHook, nil, 0644); err != nil {
				t.Fatal(err)
			}
			resumed := make(chan error, 1)
			go func() { resumed <- l.waitResume() }()
			select {
			case err := <-resumed:
				if (err != nil) != fail || (fail && !strings.Contains(err.Error(), "non-zero status")) {
					t.Errorf("waitResume() = %v, want helper failure=%t", err, fail)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("WaitResume did not observe the released helper")
			}
			select {
			case <-resumeDone:
			case <-time.After(5 * time.Second):
				t.Fatal("completed resume retained lifecycle guards")
			}
			if !l.checkpointMu.TryLock() {
				t.Error("checkpoint boundary remained locked after resume")
			} else {
				l.checkpointMu.Unlock()
			}
			if !l.eventMu.TryLock() {
				t.Error("kernel boundary remained locked after resume")
			} else {
				l.eventMu.Unlock()
			}
		})
	}
}

func TestHostMalformedCheckpointWaitsForRestoreResult(t *testing.T) {
	for _, restoreFails := range []bool{false, true} {
		name := "success"
		if restoreFails {
			name = "failure"
		}
		t.Run(name, func(t *testing.T) {
			l, cleanup, err := createLoader(testConfig(), testSpec())
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			defer l.Destroy()
			l.mu.Lock()
			l.state = restoringStarted
			l.mu.Unlock()
			l.startupHeapReleasePending.Store(true)
			cm := &containerManager{l: l}
			before := l.k.CheckpointGen()

			synctest.Test(t, func(t *testing.T) {
				restoreNotification := make(chan error, 1)
				if !restoreFails {
					go func() { restoreNotification <- cm.WaitCheckpoint(nil, nil) }()
					synctest.Wait()
				}

				saveResult := make(chan error, 1)
				go func() { saveResult <- cm.Checkpoint(&controlapi.SaveOpts{}, nil) }()
				synctest.Wait()
				if len(saveResult) != 0 {
					t.Errorf("checkpoint returned before restore completed")
				}
				if got := l.k.CheckpointGen(); got != before {
					t.Errorf("checkpoint changed pending restore generation: before=%v after=%v", before, got)
				}

				if restoreFails {
					wantErr := fmt.Errorf("restore failed")
					cm.onRestoreFailed(wantErr)
					if err := <-saveResult; err != wantErr {
						t.Errorf("checkpoint = %v, want original restore error %v", err, wantErr)
					}
					if got := l.k.CheckpointGen(); got != before {
						t.Errorf("checkpoint changed failed restore generation: before=%v after=%v", before, got)
					}
					return
				}

				l.k.IncCheckpointGenOnRestore()
				cm.onRestoreDone(sentryapi.Savings{})
				if err := <-saveResult; err == nil || !strings.Contains(err.Error(), "got 0 files, wanted 1") {
					t.Errorf("checkpoint = %v, want malformed payload error after restore", err)
				}
				if got := l.k.CheckpointGen(); got.Count != before.Count+2 || got.Restore {
					t.Errorf("generation after restore and rejected payload = %v, want checkpoint %d", got, before.Count+2)
				}
				if err := <-restoreNotification; err != nil {
					t.Errorf("restore notification = %v, want success", err)
				}
			})
		})
	}
}

func TestHostMalformedCheckpointReturnsRestoreFailure(t *testing.T) {
	l, stop := startTestLoader(t)
	defer stop()
	wantErr := fmt.Errorf("restore failed")
	l.mu.Lock()
	l.state = restoreFailed
	l.restoreErr = wantErr
	l.mu.Unlock()
	before := l.k.CheckpointGen()
	cm := &containerManager{l: l}
	if err := cm.Checkpoint(&controlapi.SaveOpts{}, nil); err != wantErr {
		t.Errorf("malformed checkpoint = %v, want original restore failure %v", err, wantErr)
	}
	if got := l.k.CheckpointGen(); got != before {
		t.Errorf("malformed checkpoint changed failed restore generation: before=%v after=%v", before, got)
	}
	origK := l.k
	l.k = &kernel.Kernel{Platform: origK.Platform}
	defer func() { l.k = origK }()
	if err := cm.Checkpoint(&controlapi.SaveOpts{}, nil); err != wantErr {
		t.Fatalf("partial-kernel checkpoint = %v, want original restore failure %v", err, wantErr)
	}
}
