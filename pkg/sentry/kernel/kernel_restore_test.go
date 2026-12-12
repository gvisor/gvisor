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
	"errors"
	"io"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/state/stateio"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

func TestAsyncMFLoaderStartupError(t *testing.T) {
	// The bubble detects a missing mainMFStartWg completion as a deadlock,
	// without a timeout. This test does not depend on virtual time.
	synctest.Test(t, func(t *testing.T) {
		// A sub-page read limit fails before metadata or mainMF is loaded.
		pages := stateio.NewIOReader(bytes.NewReader(nil), 1, 1, 1)
		metadata := io.NopCloser(bytes.NewReader(nil))
		loader := NewAsyncMFLoader(metadata, pages, nil, nil, pgalloc.AsyncPagesFileLoadOpts{Throttled: true})
		defer loader.Unthrottle()

		startErr := loader.WaitMainMFStart()
		if startErr == nil {
			t.Fatal("WaitMainMFStart() succeeded with a sub-page read limit")
		}
		if err := loader.WaitMetadata(); err != startErr {
			t.Errorf("WaitMetadata() = %v, want %v", err, startErr)
		}
		if err := loader.Wait(); err != startErr {
			t.Errorf("Wait() = %v, want %v", err, startErr)
		}
	})
}

func TestCheckpointRegistrationDuringNotification(t *testing.T) {
	var k Kernel
	w := &k.CheckpointWait
	w.k = &k
	gen := CheckpointGeneration{Count: 1}
	wantErr := errors.New("checkpoint failed")
	type result struct {
		gen CheckpointGeneration
		err error
	}
	results := make(chan result, 2)
	registered := make(chan any, 1)
	notified := make(chan struct{})

	// Hold the generation lock as a checkpoint producer does. Registration
	// must not hold the waiters lock while waiting to read this generation.
	k.checkpointMu.Lock()
	k.checkpointGen = gen
	go func() {
		registered <- w.Register(func(gen CheckpointGeneration, err error) {
			results <- result{gen, err}
		}, gen.Count)
	}()
	go func() {
		for {
			w.mu.Lock()
			pending := len(w.waiters) != 0
			w.mu.Unlock()
			if pending {
				break
			}
			runtime.Gosched()
		}
		w.signal(gen, wantErr)
		close(notified)
	}()

	// Mutex contention is not durably blocking in synctest, so its clock
	// cannot advance a watchdog when the original lock inversion occurs.
	// Use a real-time deadline to release both goroutines on that failure.
	var blocked bool
	select {
	case <-notified:
	case <-time.After(5 * time.Second):
		blocked = true
	}
	// Release the generation lock even on failure, so the original lock
	// inversion cannot strand either goroutine during test cleanup.
	k.checkpointMu.Unlock()
	key := <-registered
	<-notified
	w.Unregister(key)
	if blocked {
		t.Fatal("checkpoint notification blocked on registration")
	}
	if len(results) != 1 {
		t.Fatalf("got %d callbacks, want 1", len(results))
	}
	if got := <-results; got.gen != gen || got.err != wantErr {
		t.Fatalf("callback = (%+v, %v), want (%+v, %v)", got.gen, got.err, gen, wantErr)
	}
}

// WaitForCheckpoint is a next-generation API, not a completion query for a
// checkpoint that the caller may have already triggered.
func TestWaitForNextCheckpoint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var k Kernel
		k.CheckpointWait.k = &k
		k.OnCheckpointAttempt(nil)

		result := make(chan error, 1)
		go func() {
			result <- k.WaitForCheckpoint()
		}()
		synctest.Wait()
		select {
		case err := <-result:
			t.Fatalf("WaitForCheckpoint returned for an earlier generation: %v", err)
		default:
		}

		wantErr := errors.New("next checkpoint failed")
		k.OnCheckpointAttempt(wantErr)
		if got, want := <-result, wantErr; got != want {
			t.Errorf("WaitForCheckpoint() = %v, want %v", got, want)
		}
	})
}

type countingInvalidateMappable struct {
	*mm.SpecialMappable
	calls int
	err   error
}

func (m *countingInvalidateMappable) InvalidateUnsavable(ctx context.Context) error {
	m.calls++
	return m.err
}

func TestInvalidateUnsavableMappingsDeduplicates(t *testing.T) {
	ctx := contexttest.Context(t)
	p := platform.FromContext(ctx)
	mf := pgalloc.MemoryFileFromContext(ctx)
	lim := limits.FromContext(ctx)
	pageSize := uint64(hostarch.PageSize)

	newMM := func() *mm.MemoryManager {
		t.Helper()
		m, err := mm.NewMemoryManager(p, mf)
		if err != nil {
			t.Fatalf("NewMemoryManager: %v", err)
		}
		if _, err := m.SetMmapLayout(&arch.Context64{}, lim); err != nil {
			m.DecUsers(ctx)
			t.Fatalf("SetMmapLayout: %v", err)
		}
		return m
	}
	newMappable := func(name string) *countingInvalidateMappable {
		t.Helper()
		fr, err := mf.Allocate(pageSize, pgalloc.AllocOpts{})
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		return &countingInvalidateMappable{
			SpecialMappable: mm.NewSpecialMappable(name, mf, fr),
		}
	}
	mapPage := func(memMgr *mm.MemoryManager, m *countingInvalidateMappable, perms hostarch.AccessType) {
		t.Helper()
		opts := memmap.MMapOpts{
			Length:   pageSize,
			Private:  true,
			Perms:    perms,
			MaxPerms: hostarch.AnyAccess,
		}
		if m != nil {
			opts.MappingIdentity = m
			opts.Mappable = m
		}
		if _, err := memMgr.MMap(ctx, opts); err != nil {
			t.Fatalf("MMap: %v", err)
		}
	}

	mShared := newMappable("shared")
	defer mShared.DecRef(ctx)
	mOnly1 := newMappable("only1")
	defer mOnly1.DecRef(ctx)
	mOnly2 := newMappable("only2")
	defer mOnly2.DecRef(ctx)
	mOnlyExec := newMappable("only_exec")
	defer mOnlyExec.DecRef(ctx)

	mm1 := newMM()
	defer mm1.DecUsers(ctx)
	// Exercise consecutive duplicates (m == prev), an interleaved anonymous
	// VMA (m == nil), and non-adjacent duplicates separated by mOnly1
	// (invalidated map lookup).
	mapPage(mm1, mShared, hostarch.Read)
	mapPage(mm1, mShared, hostarch.ReadWrite)
	mapPage(mm1, nil, hostarch.ReadWrite)
	mapPage(mm1, mShared, hostarch.Read)
	mapPage(mm1, mOnly1, hostarch.Read)
	mapPage(mm1, mShared, hostarch.ReadWrite)

	mm2 := newMM()
	defer mm2.DecUsers(ctx)
	mapPage(mm2, mShared, hostarch.Read)
	mapPage(mm2, mShared, hostarch.ReadWrite)
	mapPage(mm2, mOnly2, hostarch.Read)

	mmExec := newMM()
	defer mmExec.DecUsers(ctx)
	mapPage(mmExec, mShared, hostarch.Read)
	mapPage(mmExec, mOnlyExec, hostarch.Read)

	t1 := &Task{image: TaskImage{MemoryManager: mm1}}
	t1Sibling := &Task{image: TaskImage{MemoryManager: mm1}}
	t2 := &Task{
		image:    TaskImage{MemoryManager: mm2},
		runState: &runExecveAfterSiblingExitStop{image: &TaskImage{MemoryManager: mmExec}},
	}
	tZombie := &Task{}

	k := &Kernel{
		tasks: &TaskSet{
			Root: &PIDNamespace{
				tids: map[*Task]ThreadID{
					t1:        1,
					t1Sibling: 2,
					t2:        3,
					tZombie:   4,
				},
			},
		},
	}

	if err := k.invalidateUnsavableMappings(ctx); err != nil {
		t.Fatalf("invalidateUnsavableMappings got err %v want nil", err)
	}
	if mShared.calls != 1 || mOnly1.calls != 1 || mOnly2.calls != 1 || mOnlyExec.calls != 1 {
		t.Fatalf("calls = (shared=%d, only1=%d, only2=%d, exec=%d), want (1, 1, 1, 1)",
			mShared.calls, mOnly1.calls, mOnly2.calls, mOnlyExec.calls)
	}

	wantErr := errors.New("invalidate failed")
	mOnlyExec.err = wantErr
	if err := k.invalidateUnsavableMappings(ctx); err != wantErr {
		t.Fatalf("invalidateUnsavableMappings with failing mappable got err %v want %v", err, wantErr)
	}

	emptyKernel := &Kernel{tasks: &TaskSet{}}
	if err := emptyKernel.invalidateUnsavableMappings(ctx); err != nil {
		t.Fatalf("invalidateUnsavableMappings with nil Root got err %v want nil", err)
	}
}

type tarTestFSType struct {
	serializable bool
}

func (ft tarTestFSType) GetFilesystem(_ context.Context, vfsObj *vfs.VirtualFilesystem, _ *auth.Credentials, source string, _ vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	d := &tarTestDentry{}
	d.refs.Store(1)
	d.vfsd.Init(d)
	if ft.serializable {
		fs := &tarTestSerializableFS{tag: source}
		fs.vfsfs.Init(vfsObj, ft, fs)
		return &fs.vfsfs, &d.vfsd, nil
	}
	fs := &tarTestPlainFS{}
	fs.vfsfs.Init(vfsObj, ft, fs)
	return &fs.vfsfs, &d.vfsd, nil
}

func (ft tarTestFSType) Name() string {
	if ft.serializable {
		return "tartest"
	}
	return "plaintest"
}

func (tarTestFSType) Release(context.Context) {}

type tarTestSerializableFS struct {
	vfs.FilesystemImpl
	vfsfs vfs.Filesystem
	tag   string
}

func (*tarTestSerializableFS) Release(context.Context) {}

func (fs *tarTestSerializableFS) TarUpperLayer(_ context.Context, outFD *os.File) error {
	_, err := outFD.WriteString(fs.tag)
	return err
}

type tarTestPlainFS struct {
	vfs.FilesystemImpl
	vfsfs vfs.Filesystem
}

func (*tarTestPlainFS) Release(context.Context) {}

type tarTestDentry struct {
	vfs.DentryImpl
	vfsd vfs.Dentry
	refs atomic.Int64
}

func (d *tarTestDentry) IncRef() { d.refs.Add(1) }

func (d *tarTestDentry) TryIncRef() bool {
	for {
		r := d.refs.Load()
		if r == 0 {
			return false
		}
		if d.refs.CompareAndSwap(r, r+1) {
			return true
		}
	}
}

func (d *tarTestDentry) DecRef(context.Context) { d.refs.Add(-1) }

func TestTarContainerRootfsUpperLayer(t *testing.T) {
	ctx := context.Background()
	creds := auth.NewAnonymousCredentials()

	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("vfs.Init() failed: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	vfsObj.MustRegisterFilesystemType("tartest", tarTestFSType{serializable: true}, &vfs.RegisterFilesystemTypeOptions{
		AllowUserMount: true,
	})
	vfsObj.MustRegisterFilesystemType("plaintest", tarTestFSType{serializable: false}, &vfs.RegisterFilesystemTypeOptions{
		AllowUserMount: true,
	})

	newMntNS := func(fsName, source string) *vfs.MountNamespace {
		t.Helper()
		mntns, err := vfsObj.NewMountNamespace(ctx, creds, source, fsName, &vfs.MountOptions{}, nil)
		if err != nil {
			t.Fatalf("NewMountNamespace(%q, %q) failed: %v", fsName, source, err)
		}
		t.Cleanup(func() { mntns.DecRef(ctx) })
		return mntns
	}

	rootMntNS := newMntNS("tartest", "root-upper")
	subMntNS := newMntNS("tartest", "sub-upper")
	nonInitMntNS := newMntNS("tartest", "non-init-upper")
	plainMntNS := newMntNS("plaintest", "plain-upper")

	ts := newTaskSet(NewRootPIDNamespace(auth.NewRootUserNamespace()))
	addTG := func(tid ThreadID, cid string, containerInit bool, mntns *vfs.MountNamespace) *ThreadGroup {
		tg := &ThreadGroup{
			threadGroupNode: threadGroupNode{
				pidns: ts.Root,
				leader: &Task{
					containerID:    cid,
					mountNamespace: mntns,
				},
			},
			containerInit: containerInit,
		}
		ts.Root.tgids[tg] = tid
		return tg
	}

	k := &Kernel{tasks: ts}
	k.globalInit = addTG(1, "root", true, rootMntNS)
	// Non-container-init task with the same containerID must be skipped.
	addTG(2, "sub", false, nonInitMntNS)
	addTG(3, "sub", true, subMntNS)
	addTG(4, "plain", true, plainMntNS)
	addTG(5, "non-init-only", false, nonInitMntNS)

	extractToString := func(containerID string) (string, error) {
		f, err := os.CreateTemp(t.TempDir(), "upper-*.tar")
		if err != nil {
			t.Fatalf("os.CreateTemp() failed: %v", err)
		}
		defer f.Close()
		if err := k.tarContainerRootfsUpperLayer(ctx, containerID, f); err != nil {
			return "", err
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			t.Fatalf("Seek() failed: %v", err)
		}
		data, err := io.ReadAll(f)
		if err != nil {
			t.Fatalf("ReadAll() failed: %v", err)
		}
		return string(data), nil
	}

	// Empty containerID extracts GlobalInit's mount namespace.
	if got, err := extractToString(""); err != nil || got != "root-upper" {
		t.Errorf("tarContainerRootfsUpperLayer(\"\") = (%q, %v), want (\"root-upper\", nil)", got, err)
	}

	// Non-empty containerID extracts the matching container-init's mount namespace
	// (ignoring non-container-init thread groups sharing the same containerID).
	if got, err := extractToString("sub"); err != nil || got != "sub-upper" {
		t.Errorf("tarContainerRootfsUpperLayer(\"sub\") = (%q, %v), want (\"sub-upper\", nil)", got, err)
	}

	// Container ID with only non-init thread groups returns a missing-namespace error.
	if _, err := extractToString("non-init-only"); err == nil || !strings.Contains(err.Error(), `failed to find mount namespace for container "non-init-only"`) {
		t.Errorf("tarContainerRootfsUpperLayer(\"non-init-only\") = %v, want container not found error", err)
	}

	// Unknown containerID returns a descriptive error.
	if _, err := extractToString("unknown"); err == nil || !strings.Contains(err.Error(), `failed to find mount namespace for container "unknown"`) {
		t.Errorf("tarContainerRootfsUpperLayer(\"unknown\") = %v, want container not found error", err)
	}

	// Non-TarSerializer rootfs returns an error.
	if _, err := extractToString("plain"); err == nil || !strings.Contains(err.Error(), "rootfs is not an overlayfs") {
		t.Errorf("tarContainerRootfsUpperLayer(\"plain\") = %v, want non-overlayfs error", err)
	}
}
