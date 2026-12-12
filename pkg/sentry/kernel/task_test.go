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
	"testing"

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
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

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

type aioTestAccountant struct {
	Cgroup2
	read, written uint64
}

func (a *aioTestAccountant) IOAccountant() CgroupIOAccountant { return a }

func (a *aioTestAccountant) AccountRead(_, _ uint32, n uint64) { a.read += n }

func (a *aioTestAccountant) AccountWrite(_, _ uint32, n uint64) { a.written += n }

type ptraceOutputMapping struct {
	*mm.SpecialMappable
	ts       *TaskSet
	admitted bool
}

func (m *ptraceOutputMapping) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	if !m.admitted {
		return nil, m
	}
	return m.SpecialMappable.Translate(ctx, required, optional, at)
}

func (*ptraceOutputMapping) Error() string { return "ptrace output fault" }

func (m *ptraceOutputMapping) WaitForBackingIO(ctx context.Context) (context.Context, func(), error) {
	if !m.ts.mu.mu.TryLock() {
		return nil, nil, linuxerr.EBUSY
	}
	m.ts.mu.mu.Unlock()
	m.admitted = true
	return ctx, func() { m.admitted = false }, nil
}

func TestPtraceCopyOutReleasesTaskSet(t *testing.T) {
	cpuid.Initialize()
	ctx := contexttest.Context(t)
	p := platform.FromContext(ctx)
	mf := pgalloc.MemoryFileFromContext(ctx)
	mem, err := mm.NewMemoryManager(p, mf)
	if err != nil {
		t.Fatal(err)
	}
	defer mem.DecUsers(ctx)
	if _, err := mem.SetMmapLayout(&arch.Context64{}, limits.FromContext(ctx)); err != nil {
		t.Fatal(err)
	}
	ts := newTaskSet(NewRootPIDNamespace(nil))
	k := &Kernel{tasks: ts, mf: mf, featureSet: cpuid.HostFeatureSet()}
	k.runningTasks.Store(2)
	tg := &ThreadGroup{threadGroupNode: threadGroupNode{pidns: ts.Root}, signalHandlers: NewSignalHandlers()}
	tracer := newSignalTestTask(k, tg)
	tracer.goid.Store(goid.Get())
	tracer.setGostate(TaskGoroutineRunningSys)
	tracer.p = p.NewContext(tracer.AsyncContext())
	defer tracer.p.Release()
	tracer.image.MemoryManager = mem
	target := newSignalTestTask(k, tg)
	target.ptraceTracer.Store(tracer)
	ts.mu.Lock()
	ts.Root.tasks[2] = target
	target.ptraceSiginfo = &linux.SignalInfo{Signo: int32(linux.SIGUSR1)}
	target.ptraceEventMsg = 123
	ts.mu.Unlock()
	tg.signalHandlers.mu.Lock()
	target.stop = &ptraceStop{}
	tg.signalHandlers.mu.Unlock()
	for _, req := range []int64{linux.PTRACE_GETSIGINFO, linux.PTRACE_GETEVENTMSG} {
		fr, err := mf.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{})
		if err != nil {
			t.Fatal(err)
		}
		m := &ptraceOutputMapping{SpecialMappable: mm.NewSpecialMappable("ptrace", mf, fr), ts: ts}
		defer m.DecRef(ctx)
		addr, err := mem.MMap(ctx, memmap.MMapOpts{
			Length: fr.Length(), Mappable: m, MappingIdentity: m, Private: true,
			Perms: hostarch.ReadWrite, MaxPerms: hostarch.AnyAccess,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := tracer.Ptrace(req, 2, 0, addr); err != nil {
			t.Fatalf("ptrace request %#x with cold output: %v", req, err)
		}
		var got [8]byte
		if _, err := tracer.CopyInBytes(addr, got[:]); err != nil {
			t.Fatal(err)
		}
		want := uint64(linux.SIGUSR1)
		if req == linux.PTRACE_GETEVENTMSG {
			want = 123
		}
		if value := hostarch.ByteOrder.Uint64(got[:]); value != want {
			t.Errorf("ptrace request %#x copied %d, want %d", req, value, want)
		}
	}
}

func TestQueueAIODrainFollowsExternalStops(t *testing.T) {
	ts := newTaskSet(NewRootPIDNamespace(nil))
	tg := &ThreadGroup{threadGroupNode: threadGroupNode{pidns: ts.Root}}
	task := &Task{taskNode: taskNode{tg: tg}}
	submit := func() <-chan struct{} {
		t.Helper()
		var drain <-chan struct{}
		task.QueueAIO(func(ctx context.Context) {
			drain, _ = ctx.Value(CtxAIODrain).(<-chan struct{})
		})
		ts.aioGoroutines.Wait()
		if drain == nil {
			t.Fatal("AIO has no checkpoint notification")
		}
		return drain
	}
	syncDrain := task.contextValue(CtxAIODrain, true).(<-chan struct{})
	before := submit()
	ts.BeginExternalStop()
	ts.BeginExternalStop()
	ts.EndExternalStop()
	for _, ch := range []<-chan struct{}{syncDrain, before, submit()} {
		select {
		case <-ch:
		default:
			t.Fatal("paused I/O is still waiting for service")
		}
	}
	ts.EndExternalStop()
	select {
	case <-submit():
		t.Fatal("new AIO bypassed service after resume")
	default:
	}
}

func TestQueueAIOUsesSubmissionAccountingAfterMigration(t *testing.T) {
	for _, tc := range []struct {
		name           string
		haveController bool
	}{
		{name: "captured source", haveController: true},
		{name: "captured absence"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := newTaskSet(NewRootPIDNamespace(nil))
			tg := &ThreadGroup{threadGroupNode: threadGroupNode{pidns: ts.Root}}
			task := &Task{taskNode: taskNode{tg: tg}, ioUsage: &usage.IO{}}
			from, to := &aioTestAccountant{}, &aioTestAccountant{}
			if tc.haveController {
				task.SetCgroup2(from)
			}

			migrated := make(chan struct{})
			task.QueueAIO(func(ctx context.Context) {
				<-migrated
				account := TaskIOAccountingFromContext(ctx)
				account.AccountRead(0, 7, 37)
				account.AccountWrite(0, 7, 19)
			})
			task.SetCgroup2(to)
			close(migrated)
			ts.aioGoroutines.Wait()

			if to.read != 0 || to.written != 0 {
				t.Errorf("destination accounting = read %d, written %d; want neither", to.read, to.written)
			}
			if tc.haveController && (from.read != 37 || from.written != 19) {
				t.Errorf("source accounting = read %d, written %d; want 37, 19", from.read, from.written)
			}
			if r, w := task.IOUsage().BytesRead.Load(), task.IOUsage().BytesWritten.Load(); r != 37 || w != 19 {
				t.Errorf("submitting task accounting = read %d, written %d; want 37, 19", r, w)
			}
		})
	}
}

func TestQueueAIORetainsProcessIOAfterExitFold(t *testing.T) {
	ts := newTaskSet(NewRootPIDNamespace(nil))
	tg := &ThreadGroup{
		threadGroupNode: threadGroupNode{pidns: ts.Root},
		ioUsage:         &usage.IO{},
	}
	task := &Task{taskNode: taskNode{tg: tg}, ioUsage: &usage.IO{}}
	task.tg.pidns.owner.mu.Lock()
	task.tg.tasks.PushBack(task)
	task.tg.pidns.owner.mu.Unlock()

	beforeFold, afterFold := make(chan struct{}), make(chan struct{})
	task.QueueAIO(func(ctx context.Context) {
		account := TaskIOAccountingFromContext(ctx)
		account.AccountRead(0, 7, 31)
		account.AccountWrite(0, 7, 17)
		close(beforeFold)
		<-afterFold
		account.AccountRead(0, 7, 43)
		account.AccountWrite(0, 7, 29)
	})
	<-beforeFold
	if io := tg.IOUsage(); io.BytesRead.Load() != 31 || io.BytesWritten.Load() != 17 {
		t.Errorf("live process totals = %d read, %d written; want 31, 17", io.BytesRead.Load(), io.BytesWritten.Load())
	}

	task.tg.pidns.owner.mu.Lock()
	task.tg.tasks.Remove(task)
	task.foldIOUsageLocked()
	task.tg.pidns.owner.mu.Unlock()
	close(afterFold)
	ts.aioGoroutines.Wait()

	if io := tg.IOUsage(); io.BytesRead.Load() != 74 || io.BytesWritten.Load() != 46 {
		t.Errorf("process totals after exit and AIO completion = %d read, %d written; want 74, 46", io.BytesRead.Load(), io.BytesWritten.Load())
	}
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
