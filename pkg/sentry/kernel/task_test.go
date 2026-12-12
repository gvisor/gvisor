// Copyright 2018 The gVisor Authors.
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
	"errors"
	"runtime"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/goid"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/kernel/sched"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

type accountingFaultTask struct {
	*Task
	counter  interface{ FaultCaptureCount() uint64 }
	captures uint64
}

// Sample each capture at the first accounting boundary after it, or at
// Switch return if the platform did not account for it.
func (t *accountingFaultTask) tickCapture() {
	if n := t.counter.FaultCaptureCount(); n != t.captures {
		t.k.accountCPUClockTick([]*Task{t.Task}, false)
		t.captures = n
	}
}

func (t *accountingFaultTask) PlatformFaultFinish() {
	t.tickCapture()
	t.Task.PlatformFaultFinish()
}

type accountingFaultResolver struct {
	*mm.MemoryManager
	state   TaskGoroutineState
	resolve bool
}

func (r *accountingFaultResolver) ResolveAnonymousUserFault(ctx context.Context, addr hostarch.Addr, at hostarch.AccessType) bool {
	task := ctx.(*accountingFaultTask).Task
	r.state = task.TaskGoroutineState()
	task.k.accountCPUClockTick([]*Task{task}, false)
	return r.resolve
}

func TestPtraceFaultResolverCPUAccounting(t *testing.T) {
	cpuid.Initialize()
	ctx := contexttest.Context(t)
	p := platform.FromContext(ctx)
	memory, err := mm.NewMemoryManager(p, pgalloc.MemoryFileFromContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	defer memory.DecUsers(ctx)
	execution := p.NewContext(context.WithValue(ctx, cpuid.CtxFeatureSet, cpuid.HostFeatureSet()))
	defer execution.Release()
	counter := memory.AddressSpace().(interface{ FaultCaptureCount() uint64 })
	for _, tc := range []struct {
		name string
		mm   platform.MemoryManager
	}{
		{"resolved", &accountingFaultResolver{MemoryManager: memory, resolve: true}},
		{"fallback", &accountingFaultResolver{MemoryManager: memory}},
		{"capture", struct{ platform.MemoryManager }{memory}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task := &accountingFaultTask{
				Task:     &Task{k: &Kernel{}},
				counter:  counter,
				captures: counter.FaultCaptureCount(),
			}
			task.tg = &ThreadGroup{}
			task.setGostate(TaskGoroutineRunningSys)
			regs := arch.New(arch.Host)
			regs.SetIP(uintptr(p.MinUserAddress().MustHugeRoundUp()))
			task.accountTaskGoroutineEnter(TaskGoroutineRunningApp)
			_, fault, err := execution.Switch(task, tc.mm, regs, -1)
			task.tickCapture()
			task.accountTaskGoroutineLeave(TaskGoroutineRunningApp)
			resolver, hasResolver := tc.mm.(*accountingFaultResolver)
			wantResolved := hasResolver && resolver.resolve
			wantCapture := !wantResolved
			if err != platform.ErrContextSignal || fault.Resolved != wantResolved || fault.Hardware.Valid != wantCapture {
				t.Fatalf("Switch returned (%+v, %v), want resolved=%t and hardware valid=%t", fault, err, wantResolved, wantCapture)
			}
			if hasResolver && resolver.state != TaskGoroutineRunningSys {
				t.Errorf("resolver ran in state %v, want TaskGoroutineRunningSys", resolver.state)
			}
			wantSys := linux.ClockTick
			if hasResolver && wantCapture {
				wantSys += linux.ClockTick
			}
			if stats := task.CPUStats(); stats.UserTime != 0 || stats.SysTime != wantSys {
				t.Errorf("fault CPU stats = %+v, want %v system time and no user time", stats, wantSys)
			}
			if user := task.tg.UserCPUClock().Now().Nanoseconds(); user != 0 {
				t.Errorf("thread group user clock advanced by %d ns during fault handling", user)
			}
		})
	}
}

type heldFaultResolver struct {
	platform.MemoryManager
	entered chan struct{}
	release chan struct{}
}

func (r *heldFaultResolver) ResolveAnonymousUserFault(context.Context, hostarch.Addr, hostarch.AccessType) bool {
	close(r.entered)
	<-r.release
	return true
}

func TestPtraceFaultCaptureWaitCPUAccounting(t *testing.T) {
	cpuid.Initialize()
	ctx := contexttest.Context(t)
	p := platform.FromContext(ctx)
	memory, err := mm.NewMemoryManager(p, pgalloc.MemoryFileFromContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	defer memory.DecUsers(ctx)
	native := struct{ platform.MemoryManager }{memory}
	resolver := &heldFaultResolver{memory, make(chan struct{}), make(chan struct{})}
	var k Kernel
	k.runningTasks.Store(3)
	var tg ThreadGroup
	var workers sync.WaitGroup
	start := func(m platform.MemoryManager, want linux.Signal) *Task {
		task := &Task{k: &k, p: p.NewContext(context.WithValue(ctx, cpuid.CtxFeatureSet, cpuid.HostFeatureSet()))}
		task.tg = &tg
		task.setGostate(TaskGoroutineRunningApp)
		workers.Go(func() {
			defer task.p.Release()
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			task.goid.Store(goid.Get())
			regs := arch.New(arch.Host)
			regs.SetIP(uintptr(p.MinUserAddress().MustHugeRoundUp()))
			info, fault, err := task.p.Switch(task, m, regs, -1)
			if err != platform.ErrContextSignal || info.Signo != int32(want) {
				t.Errorf("Switch returned (%+v, %v), want signal %v", info, err, want)
			}
			if state := task.TaskGoroutineState(); state != TaskGoroutineRunningApp {
				t.Errorf("Switch returned in state %v, want TaskGoroutineRunningApp", state)
			}
			if fault.Resolved {
				info, _, err = task.p.Switch(context.Background(), native, regs, -1)
				if err != platform.ErrContextSignal || info.Signo != int32(platform.SignalInterrupt) {
					t.Errorf("draining capture interrupt: got (%+v, %v)", info, err)
				}
			}
		})
		return task
	}
	defer func() {
		close(resolver.release)
		workers.Wait()
		if running, blocked := k.RunningTasks(), k.BlockedTasks(); running != 3 || blocked != 0 {
			t.Errorf("after capture: %d running, %d blocked, want 3 running and 0 blocked", running, blocked)
		}
	}()

	start(resolver, linux.SIGSEGV)
	select {
	case <-resolver.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first task did not reach the fault resolver")
	}
	counter := memory.AddressSpace().(interface{ FaultCaptureCount() uint64 })
	before := counter.FaultCaptureCount()
	capturer := start(native, linux.SIGSEGV)
	deadline := time.Now().Add(5 * time.Second)
	poll := time.NewTicker(time.Millisecond)
	defer poll.Stop()
	for counter.FaultCaptureCount() == before {
		if time.Now().After(deadline) {
			t.Fatal("second task did not start native capture")
		}
		<-poll.C
	}
	sibling := start(native, platform.SignalInterrupt)
	for k.BlockedTasks() != 2 && time.Now().Before(deadline) {
		<-poll.C
	}
	sibling.p.Interrupt()
	waiting := []*Task{capturer, sibling}
	k.accountCPUClockTick(waiting, false)
	for _, task := range waiting {
		if state := task.TaskGoroutineState(); state != TaskGoroutineBlockedUninterruptible {
			t.Errorf("waiting task state = %v, want TaskGoroutineBlockedUninterruptible", state)
		}
		if stats := task.CPUStats(); stats.UserTime != 0 || stats.SysTime != 0 {
			t.Errorf("waiting task CPU stats = %+v, want no user or system time", stats)
		}
	}
	if user := tg.UserCPUClock().Now().Nanoseconds(); user != 0 {
		t.Errorf("ITIMER_VIRTUAL clock advanced by %d ns while waiting for capture", user)
	}
}

func TestTaskCPU(t *testing.T) {
	for _, test := range []struct {
		mask sched.CPUSet
		tid  ThreadID
		cpu  int32
	}{
		{
			mask: []byte{0xff},
			tid:  1,
			cpu:  1,
		},
		{
			mask: []byte{0xff},
			tid:  10,
			cpu:  2,
		},
		{
			// more than 8 cpus.
			mask: []byte{0xff, 0xff},
			tid:  10,
			cpu:  10,
		},
		{
			// missing the first cpu.
			mask: []byte{0xfe},
			tid:  1,
			cpu:  2,
		},
		{
			mask: []byte{0xfe},
			tid:  10,
			cpu:  4,
		},
		{
			// missing the fifth cpu.
			mask: []byte{0xef},
			tid:  10,
			cpu:  3,
		},
		{
			// only the fifth cpu.
			mask: []byte{0x10},
			tid:  10,
			cpu:  4,
		},
	} {
		assigned := assignCPU(test.mask, test.tid)
		if test.cpu != assigned {
			t.Errorf("assignCPU(%v, %v) got %v, want %v", test.mask, test.tid, assigned, test.cpu)
		}
	}
}

func TestFSCheckpointedMemoryFilesFromContext(t *testing.T) {
	if got := FSCheckpointedMemoryFilesFromContext(nil); got != nil {
		t.Errorf("FSCheckpointedMemoryFilesFromContext(nil) = %v, want nil", got)
	}
	ctx := context.Background()
	if got := FSCheckpointedMemoryFilesFromContext(ctx); got != nil {
		t.Errorf("FSCheckpointedMemoryFilesFromContext(ctx) = %v, want nil", got)
	}
	mfs := make(map[checkpoint.ResourceID]struct{})
	ctx = WithFSRestore(ctx, mfs)
	if got := FSCheckpointedMemoryFilesFromContext(ctx); got == nil {
		t.Errorf("FSCheckpointedMemoryFilesFromContext(ctx) = nil, want non-nil")
	}
}

func TestMatchesPaths(t *testing.T) {
	pathsMap := map[checkpoint.ResourceID]struct{}{
		{ContainerName: "c1", Path: "/data"}: {},
	}
	rid := checkpoint.ResourceID{ContainerName: "c1", Path: "/data"}
	if !matchesPaths(rid, pathsMap, true /* isTmpfs */) {
		t.Errorf("matchesPaths(%+v, isTmpfs=true) = false, want true", rid)
	}
	if matchesPaths(rid, pathsMap, false /* isTmpfs */) {
		t.Errorf("matchesPaths(%+v, isTmpfs=false) = true, want false", rid)
	}
}

func TestMatchesPathsDefaultRoot(t *testing.T) {
	pathsMap := map[checkpoint.ResourceID]struct{}{
		{Path: "/"}: {},
	}
	rid := checkpoint.ResourceID{Path: "/"}
	if !matchesPaths(rid, pathsMap, true /* isTmpfs */) {
		t.Errorf("matchesPaths(%+v, isTmpfs=true) = false, want true", rid)
	}
}

func TestPIDNamespaceLastTID(t *testing.T) {
	ns := newTaskSet(NewRootPIDNamespace(nil)).Root
	if got := ns.LastTID(); got != 0 {
		t.Errorf("ns.LastTID() = %d, want 0", got)
	}
	ns.ReserveInitTID()
	if got := ns.LastTID(); got != initTID {
		t.Errorf("ns.LastTID() = %d, want %d", got, initTID)
	}
	ns.owner.mu.Lock()
	tid, err := ns.allocateTID()
	ns.owner.mu.Unlock()
	if err != nil {
		t.Fatalf("ns.allocateTID() failed: %v", err)
	}
	if got := ns.LastTID(); got != tid {
		t.Errorf("ns.LastTID() = %d, want %d", got, tid)
	}
}

func TestHasNonExitingContainerTasks(t *testing.T) {
	ts := newTaskSet(NewRootPIDNamespace(nil))
	k := &Kernel{tasks: ts}

	if k.HasNonExitingContainerTasks("c1") {
		t.Fatal(`HasNonExitingContainerTasks("c1") = true on empty kernel, want false`)
	}

	// Container c1 has a task still registered in Root.tgids that has already
	// entered TaskExitInitiated (e.g., mid-teardown in MountNamespace.Destroy).
	c1Leader := &Task{containerID: "c1"}
	c1Leader.exitState.Store(uint32(TaskExitInitiated))
	c1TG := &ThreadGroup{threadGroupNode: threadGroupNode{pidns: ts.Root, leader: c1Leader}}
	c1Leader.tg = c1TG

	// Container c2 has an exiting leader plus a non-exiting worker thread.
	c2Leader := &Task{containerID: "c2"}
	c2Leader.exitState.Store(uint32(TaskExitInitiated))
	c2Worker := &Task{containerID: "c2"}
	c2TG := &ThreadGroup{threadGroupNode: threadGroupNode{pidns: ts.Root, leader: c2Leader}}
	c2Leader.tg = c2TG
	c2Worker.tg = c2TG

	ts.mu.Lock()
	c1TG.tasks.PushBack(c1Leader)
	c2TG.tasks.PushBack(c2Leader)
	c2TG.tasks.PushBack(c2Worker)
	ts.Root.tgids[c1TG] = 1
	ts.Root.tgids[c2TG] = 2
	ts.mu.Unlock()

	if k.HasNonExitingContainerTasks("c1") {
		t.Fatal(`HasNonExitingContainerTasks("c1") = true with only TaskExitInitiated task, want false`)
	}
	if !k.HasNonExitingContainerTasks("c2") {
		t.Fatal(`HasNonExitingContainerTasks("c2") = false with a non-exiting worker thread, want true`)
	}
	if k.HasNonExitingContainerTasks("other") {
		t.Fatal(`HasNonExitingContainerTasks("other") = true for unknown container, want false`)
	}

	ts.mu.Lock()
	c2Worker.exitState.Store(uint32(TaskExitInitiated))
	ts.mu.Unlock()

	if k.HasNonExitingContainerTasks("c2") {
		t.Fatal(`HasNonExitingContainerTasks("c2") = true after all tasks initiated exit, want false`)
	}
}

type stubCgroup2FS struct {
	vfs.FilesystemImpl
	Cgroup2FS
	vfsfs    vfs.Filesystem
	rlocks   int
	runlocks int
}

func (*stubCgroup2FS) Release(context.Context) {}
func (f *stubCgroup2FS) RLockTree()            { f.rlocks++ }
func (f *stubCgroup2FS) RUnlockTree()          { f.runlocks++ }

type stubCgroup2 struct {
	kernfs.Inode
	Cgroup2
	watches        vfs.Watches
	canEnterCalled bool
	canEnterErr    error
}

func (*stubCgroup2) Mode() linux.FileMode            { return linux.ModeDirectory | 0o755 }
func (*stubCgroup2) RegisterDentry(*kernfs.Dentry)   {}
func (*stubCgroup2) UnregisterDentry(*kernfs.Dentry) {}
func (*stubCgroup2) IncRef()                         {}
func (*stubCgroup2) DecRef(context.Context)          {}
func (*stubCgroup2) Anonymous() bool                 { return true }
func (c *stubCgroup2) Watches() *vfs.Watches         { return &c.watches }
func (*stubCgroup2) CanCloneInto(context.Context, *auth.Credentials, *CgroupNamespace) error {
	return nil
}
func (*stubCgroup2) KillSeq() uint64 { return 0 }
func (c *stubCgroup2) CanEnter(context.Context, *Task) (func(), func(), error) {
	c.canEnterCalled = true
	return nil, nil, c.canEnterErr
}

func TestNewTaskKilledCallerRejected(t *testing.T) {
	errCanEnterReached := errors.New("CanEnter reached unexpectedly")

	for _, cloneIntoCgroup := range []bool{false, true} {
		name := "StandardClone"
		if cloneIntoCgroup {
			name = "CloneIntoCgroup"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			vfsObj := &vfs.VirtualFilesystem{}
			if err := vfsObj.Init(ctx); err != nil {
				t.Fatalf("vfs.Init: %v", err)
			}
			defer vfsObj.Release(ctx)
			ts := newTaskSet(NewRootPIDNamespace(nil))
			cgFS := &stubCgroup2FS{}
			cgFS.vfsfs.Init(vfsObj, nil, cgFS)
			defer cgFS.vfsfs.DecRef(ctx)
			cg := &stubCgroup2{canEnterErr: errCanEnterReached}
			k := &Kernel{
				tasks:          ts,
				cgroupRegistry: &CgroupRegistry{v2fs: &cgFS.vfsfs},
			}
			k.MaxFDLimit.Store(16)

			creds := auth.NewRootCredentials(nil)
			srcTG := &ThreadGroup{
				threadGroupNode: threadGroupNode{pidns: ts.Root},
				signalHandlers:  &SignalHandlers{},
			}
			srcT := &Task{
				taskNode: taskNode{tg: srcTG},
				k:        k,
				cgroup2:  cg,
			}
			srcT.creds.Store(creds)
			srcT.pendingSignals.enqueue(&linux.SignalInfo{Signo: int32(linux.SIGKILL)}, nil)

			var cgroupFD uint64
			if cloneIntoCgroup {
				var d kernfs.Dentry
				d.Init(nil, cg)
				defer d.DecRef(ctx)

				vd := vfsObj.NewAnonVirtualDentry("stub-cg2")
				defer vd.DecRef(ctx)
				var tfd testFD
				if err := tfd.vfsfd.Init(&tfd, 0, creds, vd.Mount(), d.VFSDentry(), &vfs.FileDescriptionOptions{}); err != nil {
					t.Fatalf("vfsfd.Init: %v", err)
				}
				defer tfd.vfsfd.DecRef(ctx)

				fdTable := k.NewFDTable()
				defer fdTable.DecRef(ctx)
				fdNum, err := fdTable.NewFD(ctx, 0, &tfd.vfsfd, FDFlags{})
				if err != nil {
					t.Fatalf("fdTable.NewFD: %v", err)
				}
				srcT.fdTable = fdTable
				cgroupFD = uint64(fdNum)
			}

			childTG := &ThreadGroup{
				threadGroupNode: threadGroupNode{pidns: ts.Root},
				signalHandlers:  &SignalHandlers{},
			}
			cfg := &TaskConfig{
				Kernel:          k,
				ThreadGroup:     childTG,
				TaskImage:       &TaskImage{},
				Credentials:     creds,
				cloneIntoCgroup: cloneIntoCgroup,
				cgroupFD:        cgroupFD,
			}

			gotTask, err := ts.newTask(srcT.AsyncContext(), cfg)
			if err != linuxerr.EINTR {
				t.Fatalf("newTask(cloneIntoCgroup=%v) = (%v, %v), want (nil, EINTR)", cloneIntoCgroup, gotTask, err)
			}
			if cg.canEnterCalled {
				t.Fatalf("CanEnter was called for a SIGKILL'd caller (cloneIntoCgroup=%v)", cloneIntoCgroup)
			}
			if cloneIntoCgroup && (cgFS.rlocks != 1 || cgFS.runlocks != 1) {
				t.Fatalf("cgroup2fs tree lock counts = (%d locks, %d unlocks), want (1, 1)", cgFS.rlocks, cgFS.runlocks)
			}
		})
	}
}
