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
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/goid"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/nsfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/kernel/sched"
	"gvisor.dev/gvisor/pkg/sentry/kernel/shm"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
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

// testShmPID is a process with the same ID in every PID namespace.
type testShmPID int32

// IDIn implements shm.PID.IDIn.
func (p testShmPID) IDIn(context.Context) int32 {
	return int32(p)
}

type shmAttachmentTest struct {
	ctx       context.Context
	ns        *IPCNamespace
	nsfsMount *vfs.Mount
	mm        *mm.MemoryManager
	seg       *shm.Shm
}

func newShmAttachmentTest(t *testing.T, size uint64) *shmAttachmentTest {
	t.Helper()
	ctx := context.WithValue(contexttest.Context(t), shm.CtxDeviceID, uint32(1))
	mf := pgalloc.MemoryFileFromContext(ctx)
	t.Cleanup(mf.Destroy)
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	fs, err := nsfs.NewFilesystem(&vfsObj)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fs.DecRef(ctx) })
	mnt := vfsObj.NewDisconnectedMount(fs, nil, &vfs.MountOptions{Internal: true})
	t.Cleanup(func() { mnt.DecRef(ctx) })
	ns := NewIPCNamespace(auth.CredentialsFromContext(ctx).UserNamespace)
	ns.SetInode(nsfs.NewInode(ctx, mnt, ns))
	t.Cleanup(func() { ns.DecRef(ctx) })

	r := ns.ShmRegistry()
	if err := r.SetRmidForced(ctx, true); err != nil {
		t.Fatal(err)
	}
	seg, err := r.FindOrCreate(ctx, r, &Task{}, 1, linux.IPC_PRIVATE, size, 0600, true, true, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { seg.DecRef(ctx) })
	memory, err := mm.NewMemoryManager(platform.FromContext(ctx), mf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { memory.DecUsers(ctx) })
	if _, err := memory.SetMmapLayout(&arch.Context64{}, limits.FromContext(ctx)); err != nil {
		t.Fatal(err)
	}
	return &shmAttachmentTest{ctx: ctx, ns: ns, nsfsMount: mnt, mm: memory, seg: seg}
}

func (s *shmAttachmentTest) attach(ctx context.Context, addr hostarch.Addr, opts shm.AttachOpts) (hostarch.Addr, error) {
	mopts, err := s.seg.BeginAttach(ctx, s.ns, addr, opts)
	if err != nil {
		return 0, err
	}
	defer s.seg.EndAttach(ctx)
	return s.mm.MMap(ctx, mopts)
}

// TestShmLastPIDInCallerPIDNamespace checks that IPC_STAT names the process
// that split an attachment by its ID in the caller's PID namespace.
func TestShmLastPIDInCallerPIDNamespace(t *testing.T) {
	page := uint64(hostarch.PageSize)
	s := newShmAttachmentTest(t, 2*page)
	ts := newTaskSet(NewRootPIDNamespace(nil))
	childNS := newPIDNamespace(ts, ts.Root, nil)
	siblingNS := newPIDNamespace(ts, ts.Root, nil)
	for _, ns := range []*PIDNamespace{ts.Root, childNS, siblingNS} {
		ns.inode = nsfs.NewInode(s.ctx, s.nsfsMount, ns)
		t.Cleanup(func() { ns.DecRef(s.ctx) })
	}
	newProcess := func(pidns *PIDNamespace) *Task {
		task := &Task{}
		task.tg = &ThreadGroup{threadGroupNode: threadGroupNode{pidns: pidns}}
		ts.mu.Lock()
		defer ts.mu.Unlock()
		if err := ts.assignTIDsLocked(task); err != nil {
			t.Fatal(err)
		}
		return task
	}
	parent := newProcess(ts.Root)
	child := newProcess(childNS)

	addr, err := s.attach(context.WithValue(s.ctx, shm.CtxPID, parent.tg.pids), 0, shm.AttachOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.mm.MProtect(context.WithValue(s.ctx, shm.CtxPID, child.tg.pids), addr, page, hostarch.Read, false); err != nil {
		t.Fatal(err)
	}
	ts.mu.Lock()
	childNS.deleteTask(child)
	ts.Root.deleteTask(child)
	ts.mu.Unlock()
	for _, test := range []struct {
		name  string
		pidns *PIDNamespace
		want  int32
	}{
		{"root", ts.Root, 2},
		{"child", childNS, 1},
		{"sibling", siblingNS, 0},
	} {
		ds, err := s.seg.IPCStat(context.WithValue(s.ctx, CtxPIDNamespace, test.pidns))
		if err != nil {
			t.Fatal(err)
		}
		if ds.ShmLpid != test.want {
			t.Errorf("IPC_STAT in the %s PID namespace: lpid = %d, want %d", test.name, ds.ShmLpid, test.want)
		}
	}
}

// TestShmGrowInPlace checks that shmdt removes the entire grown attachment.
func TestShmGrowInPlace(t *testing.T) {
	page := uint64(hostarch.PageSize)
	for _, advice := range []string{"DONTFORK", "DONTDUMP"} {
		t.Run(advice, func(t *testing.T) {
			s := newShmAttachmentTest(t, page)
			ctx := context.WithValue(s.ctx, shm.CtxPID, testShmPID(1))
			addr, err := s.attach(ctx, 0, shm.AttachOpts{})
			if err != nil {
				t.Fatal(err)
			}
			advise := s.mm.SetDontFork
			if advice == "DONTDUMP" {
				advise = s.mm.SetDontDump
			}
			if err := advise(ctx, addr, page, true); err != nil {
				t.Fatal(err)
			}
			other := context.WithValue(ctx, shm.CtxPID, testShmPID(2))
			if got, err := s.mm.MRemap(other, addr, page, 2*page, mm.MRemapOpts{}); err != nil || got != addr {
				t.Fatalf("MRemap = (%#x, %v), want (%#x, nil)", got, err, addr)
			}
			ds, err := s.seg.IPCStat(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if ds.ShmNattach != 1 || ds.ShmLpid != 1 {
				t.Errorf("after growth: nattch = %d, lpid = %d, want 1, 1", ds.ShmNattach, ds.ShmLpid)
			}
			if err := s.mm.DetachShm(ctx, addr); err != nil {
				t.Fatal(err)
			}
			if got := s.mm.VirtualMemorySize(); got != 0 {
				t.Errorf("mapped bytes after shmdt = %d, want 0", got)
			}
			if got := s.ns.ShmRegistry().FindByID(s.seg.ID()); got != nil {
				got.DecRef(ctx)
				t.Error("segment still registered after shmdt")
			}
			if got := s.ns.GetInode().ReadRefs(); got != 1 {
				t.Errorf("IPC namespace refs after shmdt = %d, want 1", got)
			}
		})
	}
}

// TestShmMProtectBoundaryShift checks attachment counts when either neighbor grows.
func TestShmMProtectBoundaryShift(t *testing.T) {
	page := hostarch.Addr(hostarch.PageSize)
	for _, test := range []struct {
		name      string
		first     hostarch.Addr
		remaining hostarch.Addr
	}{
		{"grow left", 0, 2 * page},
		{"grow right", 2 * page, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := newShmAttachmentTest(t, 3*uint64(page))
			ctx := context.WithValue(s.ctx, shm.CtxPID, testShmPID(1))
			addr, err := s.attach(ctx, 0, shm.AttachOpts{})
			if err != nil {
				t.Fatal(err)
			}
			protect := func(ctx context.Context, target hostarch.Addr, want [3]byte) {
				t.Helper()
				for i, b := range want {
					p := addr + hostarch.Addr(i)*page
					opts := usermem.IOOpts{IgnorePermissions: p != target}
					if _, err := s.mm.CopyOut(ctx, p, []byte{b}, opts); err != nil {
						t.Fatalf("write page %d: %v", i, err)
					}
				}
				if err := s.mm.MProtect(ctx, target, uint64(page), hostarch.Read, false); err != nil {
					t.Fatal(err)
				}
				if _, err := s.mm.CopyOut(ctx, target, []byte{0}, usermem.IOOpts{}); !linuxerr.Equals(linuxerr.EFAULT, err) {
					t.Errorf("write to protected page = %v, want EFAULT", err)
				}
				s.mm.Invalidate(hostarch.AddrRange{Start: addr, End: addr + 3*page}, memmap.InvalidateOpts{})
				for i, b := range want {
					var got [1]byte
					if _, err := s.mm.CopyIn(ctx, addr+hostarch.Addr(i)*page, got[:], usermem.IOOpts{}); err != nil || got[0] != b {
						t.Errorf("page %d = (%d, %v), want (%d, nil)", i, got[0], err, b)
					}
				}
			}
			protect(ctx, addr+test.first, [3]byte{1, 2, 3})
			other := context.WithValue(ctx, shm.CtxPID, testShmPID(2))
			protect(other, addr+page, [3]byte{4, 5, 6})
			ds, err := s.seg.IPCStat(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if ds.ShmNattach != 2 || ds.ShmLpid != 1 {
				t.Errorf("after boundary shift: nattch = %d, lpid = %d, want 2, 1", ds.ShmNattach, ds.ShmLpid)
			}
			remaining := addr + test.remaining
			protect(other, remaining, [3]byte{7, 8, 9})
			ds, err = s.seg.IPCStat(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if ds.ShmNattach != 2 {
				t.Errorf("after protecting an entire VMA: nattch = %d, want 2", ds.ShmNattach)
			}
			if err := s.mm.MUnmap(other, remaining, uint64(page)); err != nil {
				t.Fatal(err)
			}
			ds, err = s.seg.IPCStat(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if ds.ShmNattach != 1 || ds.ShmLpid != 2 {
				t.Errorf("after munmap: nattch = %d, lpid = %d, want 1, 2", ds.ShmNattach, ds.ShmLpid)
			}
			if err := s.mm.DetachShm(ctx, addr); err != nil {
				t.Fatalf("shmdt after boundary shift: %v", err)
			}
		})
	}
}

// TestShmRemapAttachmentMetadata checks when copying or moving opens a new VMA.
func TestShmRemapAttachmentMetadata(t *testing.T) {
	page := uint64(hostarch.PageSize)
	for _, test := range []struct {
		name        string
		oldSize     uint64
		holeSize    uint64
		wantNattach uint64
		wantLpid    int32
		wantAtime   linux.TimeT
		wantDtime   linux.TimeT
	}{
		{"copy", 0, 2 * page, 2, 1, 2, 1},
		{"move", page, 2 * page, 1, 1, 2, 2},
		{"merged copy", 0, page, 2, 2, 1, 1},
		{"merged move", page, page, 1, 1, 1, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := newShmAttachmentTest(t, 2*page)
			var clock ktime.SyntheticClock
			clock.Add(time.Second)
			ctx := context.WithValue(s.ctx, ktime.CtxRealtimeClock, &clock)
			ctx = context.WithValue(ctx, shm.CtxPID, testShmPID(1))
			src, err := s.attach(ctx, 0, shm.AttachOpts{})
			if err != nil {
				t.Fatal(err)
			}
			dst, err := s.mm.MRemap(ctx, src, 0, 2*page, mm.MRemapOpts{Move: mm.MRemapMayMove})
			if err != nil {
				t.Fatal(err)
			}
			other := context.WithValue(ctx, shm.CtxPID, testShmPID(2))
			if err := s.mm.MUnmap(other, src+hostarch.Addr(page), page); err != nil {
				t.Fatal(err)
			}
			if err := s.mm.MUnmap(other, dst, test.holeSize); err != nil {
				t.Fatal(err)
			}

			clock.Add(time.Second)
			got, err := s.mm.MRemap(ctx, src, test.oldSize, page, mm.MRemapOpts{Move: mm.MRemapMustMove, NewAddr: dst})
			if err != nil || got != dst {
				t.Fatalf("MRemap = (%#x, %v), want (%#x, nil)", got, err, dst)
			}
			ds, err := s.seg.IPCStat(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if ds.ShmNattach != test.wantNattach || ds.ShmLpid != test.wantLpid {
				t.Errorf("nattch = %d, lpid = %d, want %d, %d", ds.ShmNattach, ds.ShmLpid, test.wantNattach, test.wantLpid)
			}
			if ds.ShmAtime != test.wantAtime || ds.ShmDtime != test.wantDtime {
				t.Errorf("atime = %d, dtime = %d, want %d, %d", ds.ShmAtime, ds.ShmDtime, test.wantAtime, test.wantDtime)
			}
		})
	}
}

// TestShmRemapMemlockCharge checks the prospective MCL_FUTURE charge.
func TestShmRemapMemlockCharge(t *testing.T) {
	page := uint64(hostarch.PageSize)
	s := newShmAttachmentTest(t, page)
	ctx := s.ctx
	limits.FromContext(ctx).SetUnchecked(limits.MemoryLocked, limits.Limit{Cur: page, Max: page})
	if err := s.mm.MLockAll(ctx, mm.MLockAllOpts{Future: true, Mode: memmap.MLockEager}); err != nil {
		t.Fatal(err)
	}
	addr, err := s.mm.MMap(ctx, memmap.MMapOpts{
		Length:   page,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.mm.CopyOut(ctx, addr, []byte{'x'}, usermem.IOOpts{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.attach(ctx, addr, shm.AttachOpts{Fixed: true, Remap: true}); !linuxerr.Equals(linuxerr.EAGAIN, err) {
		t.Errorf("shmat(SHM_REMAP) = %v, want EAGAIN", err)
	}
	var buf [1]byte
	if _, err := s.mm.CopyIn(ctx, addr, buf[:], usermem.IOOpts{}); err != nil || buf[0] != 'x' {
		t.Errorf("old mapping = (%q, %v), want ('x', nil)", buf[0], err)
	}
	if got := s.ns.ShmRegistry().FindByID(s.seg.ID()); got != nil {
		got.DecRef(ctx)
		t.Error("failed shmat retained the segment")
	}
}

// TestShmGetAfterOwnershipTransfer checks the creator's access to an existing key.
func TestShmGetAfterOwnershipTransfer(t *testing.T) {
	ctx := context.WithValue(contexttest.Context(t), shm.CtxDeviceID, uint32(1))
	t.Cleanup(pgalloc.MemoryFileFromContext(ctx).Destroy)
	r := shm.NewRegistry(auth.CredentialsFromContext(ctx).UserNamespace)
	t.Cleanup(func() { r.Release(ctx) })
	creator := &Task{}
	const key = 42
	seg, err := r.FindOrCreate(ctx, r, creator, 1, key, 1, 0600, false, true, true)
	if err != nil {
		t.Fatal(err)
	}
	defer seg.DecRef(ctx)

	for _, test := range []struct {
		mode      uint16
		request   linux.FileMode
		create    bool
		exclusive bool
		want      error
	}{
		{mode: 0400, request: 0444},
		{mode: 0400, request: 0204, want: linuxerr.EACCES},
		{mode: 0400, request: 0024, want: linuxerr.EACCES},
		{mode: 0400, request: 0402, want: linuxerr.EACCES},
		{mode: 0004, request: 0004, create: true, exclusive: true, want: linuxerr.EEXIST},
		{mode: 0004, request: 0004, create: true, want: linuxerr.EACCES},
		{mode: 0004, request: 0004, exclusive: true, want: linuxerr.EACCES},
	} {
		ds := linux.ShmidDS{ShmPerm: linux.IPCPerm{UID: 1001, GID: 1001, Mode: test.mode}}
		if err := seg.Set(ctx, &ds); err != nil {
			t.Fatal(err)
		}
		got, err := r.FindOrCreate(ctx, r, creator, 1, key, 1, test.request, false, test.create, test.exclusive)
		if got != nil {
			got.DecRef(ctx)
		}
		if !errors.Is(err, test.want) {
			t.Errorf("shmget with mode %#o, request %#o, create=%t, exclusive=%t: got %v, want %v", test.mode, test.request, test.create, test.exclusive, err, test.want)
		}
	}
}

// TestShmAttachAfterOwnershipTransfer checks creator classes after IPC_SET.
func TestShmAttachAfterOwnershipTransfer(t *testing.T) {
	s := newShmAttachmentTest(t, uint64(hostarch.PageSize))
	ctx := s.ctx
	creator := auth.CredentialsFromContext(ctx)
	ds := linux.ShmidDS{ShmPerm: linux.IPCPerm{UID: 1001, GID: 1001, Mode: 0600}}
	if err := s.seg.Set(ctx, &ds); err != nil {
		t.Fatal(err)
	}
	if _, err := s.attach(ctx, 0, shm.AttachOpts{}); err != nil {
		t.Errorf("creator shmat with mode 0600: %v", err)
	}

	ds.ShmPerm.Mode = 0060
	if err := s.seg.Set(ctx, &ds); err != nil {
		t.Fatal(err)
	}
	if _, err := s.attach(ctx, 0, shm.AttachOpts{}); !linuxerr.Equals(linuxerr.EACCES, err) {
		t.Errorf("creator shmat with mode 0060 = %v, want EACCES", err)
	}
	member := auth.NewUserCredentials(1002, 1002, []auth.KGID{creator.EffectiveKGID}, nil, creator.UserNamespace)
	if _, err := s.attach(auth.ContextWithCredentials(ctx, member), 0, shm.AttachOpts{}); err != nil {
		t.Errorf("creator group shmat with mode 0060: %v", err)
	}
	other := auth.NewUserCredentials(1002, 1002, nil, nil, creator.UserNamespace)
	if _, err := s.attach(auth.ContextWithCredentials(ctx, other), 0, shm.AttachOpts{}); !linuxerr.Equals(linuxerr.EACCES, err) {
		t.Errorf("unrelated shmat with mode 0060 = %v, want EACCES", err)
	}
}

func TestUnshareIPCQueueInitFailurePreservesSegment(t *testing.T) {
	testFailedUnsharePreservesSegment(t, func(task *Task) {
		for {
			if _, err := task.k.VFS().GetAnonBlockDevMinor(); err != nil {
				if !linuxerr.Equals(linuxerr.EMFILE, err) {
					t.Fatalf("GetAnonBlockDevMinor: %v", err)
				}
				break
			}
		}
		if err := task.Unshare(linux.CLONE_NEWIPC); !linuxerr.Equals(linuxerr.EMFILE, err) {
			t.Errorf("Unshare(CLONE_NEWIPC) = %v, want EMFILE", err)
		}
	})
}

func TestUnsharePIDLevelLimitPreservesSegment(t *testing.T) {
	testFailedUnsharePreservesSegment(t, func(task *Task) {
		userns := task.Credentials().UserNamespace
		ns := newTaskSet(NewRootPIDNamespace(userns)).Root
		for range 32 {
			ns = newPIDNamespace(ns.owner, ns, userns)
		}
		task.tg = &ThreadGroup{threadGroupNode: threadGroupNode{pidns: ns}}
		if err := task.Unshare(linux.CLONE_NEWPID | linux.CLONE_NEWIPC); !linuxerr.Equals(linuxerr.ENOSPC, err) {
			t.Errorf("Unshare(CLONE_NEWPID|CLONE_NEWIPC) = %v, want ENOSPC", err)
		}
	})
}

func TestUnsharePIDOwnerMismatchPreservesSegment(t *testing.T) {
	testFailedUnsharePreservesSegment(t, func(task *Task) {
		creds := task.Credentials()
		owner, err := creds.NewChildUserNamespace()
		if err != nil {
			t.Fatal(err)
		}
		defer owner.Destroy(task)
		root := newTaskSet(NewRootPIDNamespace(creds.UserNamespace)).Root
		ns := newPIDNamespace(root.owner, root, owner)
		task.tg = &ThreadGroup{threadGroupNode: threadGroupNode{pidns: ns}}
		if err := task.Unshare(linux.CLONE_NEWPID | linux.CLONE_NEWIPC); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("Unshare(CLONE_NEWPID|CLONE_NEWIPC) = %v, want EINVAL", err)
		}
	})
}

func testFailedUnsharePreservesSegment(t *testing.T, unshare func(*Task)) {
	t.Helper()
	ctx := contexttest.RootContext(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	defer mf.Destroy()
	fr, err := mf.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatal(err)
	}
	defer mf.DecRef(fr)
	tk := NewTimekeeper()
	tk.SetClocks(&mockClocks{}, NewVDSOParamPage(mf, fr))
	defer tk.Destroy()
	creds := auth.CredentialsFromContext(ctx)
	ns := NewIPCNamespace(creds.UserNamespace)
	k := &Kernel{mf: mf, timekeeper: tk, cgroupRegistry: sharedFakeRegistry, rootIPCNamespace: ns}
	if err := k.VFS().Init(ctx); err != nil {
		t.Fatal(err)
	}
	defer k.VFS().Release(ctx)
	fs, err := nsfs.NewFilesystem(k.VFS())
	if err != nil {
		t.Fatal(err)
	}
	defer fs.DecRef(ctx)
	k.nsfsMount = k.VFS().NewDisconnectedMount(fs, nil, &vfs.MountOptions{Internal: true})
	defer k.nsfsMount.DecRef(ctx)
	ns.SetInode(nsfs.NewInode(ctx, k.nsfsMount, ns))
	defer ns.DecRef(ctx)
	if err := ns.InitPosixQueues(ctx, k.VFS(), creds); err != nil {
		t.Fatal(err)
	}
	ns.IncRef()
	task := &Task{k: k, ipcns: ns}
	task.goid.Store(goid.Get())
	task.creds.Store(creds)
	defer func() { task.IPCNamespace().DecRef(ctx) }()

	r := ns.ShmRegistry()
	if err := r.SetRmidForced(ctx, true); err != nil {
		t.Fatal(err)
	}
	const key = 42
	seg, err := r.FindOrCreate(task, r, task, 1, key, 1, 0600, false, true, true)
	if err != nil {
		t.Fatal(err)
	}
	id := seg.ID()
	seg.DecRef(ctx)

	unshare(task)
	if task.childPIDNamespace != nil {
		task.childPIDNamespace.DecRef(ctx)
		t.Error("failed unshare changed the PID namespace for children")
	}
	if task.IPCNamespace() != ns {
		t.Error("failed unshare changed the IPC namespace")
	}
	got, err := r.FindOrCreate(task, r, task, 1, key, 1, 0600, false, false, false)
	if err != nil {
		t.Fatalf("looking up original segment: %v", err)
	}
	defer got.DecRef(ctx)
	if got.ID() != id {
		t.Errorf("segment ID = %d, want %d", got.ID(), id)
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
