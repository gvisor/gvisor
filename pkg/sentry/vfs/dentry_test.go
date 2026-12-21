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

package vfs

import (
	"errors"
	"fmt"
	"math"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
)

type dentryTestFilesystemType struct{}

// GetFilesystem implements FilesystemType.GetFilesystem.
func (fstype dentryTestFilesystemType) GetFilesystem(ctx context.Context, vfsObj *VirtualFilesystem, creds *auth.Credentials, source string, opts GetFilesystemOptions) (*Filesystem, *Dentry, error) {
	fs := &dentryTestFilesystem{}
	fs.vfsfs.Init(vfsObj, fstype, fs)
	return &fs.vfsfs, newDentryTestDentry().dentry(), nil
}

// Name implements FilesystemType.Name.
func (dentryTestFilesystemType) Name() string {
	return "dentrytest"
}

// Release implements FilesystemType.Release.
func (dentryTestFilesystemType) Release(ctx context.Context) {}

type dentryTestFilesystem struct {
	FilesystemImpl

	vfsfs Filesystem
}

// Release implements FilesystemImpl.Release.
func (*dentryTestFilesystem) Release(ctx context.Context) {}

// IsDescendant implements FilesystemImpl.IsDescendant.
func (*dentryTestFilesystem) IsDescendant(vfsroot, vd VirtualDentry) bool {
	return true
}

type dentryTestDentry struct {
	vfsd    Dentry
	watches Watches

	refs atomicbitops.Int64
}

func newDentryTestDentry() *dentryTestDentry {
	d := &dentryTestDentry{refs: atomicbitops.FromInt64(1)}
	d.vfsd.Init(d)
	return d
}

func (d *dentryTestDentry) dentry() *Dentry {
	return &d.vfsd
}

func (d *dentryTestDentry) IncRef() {
	d.refs.Add(1)
}

func (d *dentryTestDentry) TryIncRef() bool {
	for {
		r := d.refs.Load()
		if r <= 0 {
			return false
		}
		if d.refs.CompareAndSwap(r, r+1) {
			return true
		}
	}
}

func (d *dentryTestDentry) DecRef(ctx context.Context) {
	d.refs.Add(-1)
}

func (d *dentryTestDentry) InotifyWithParent(ctx context.Context, events, cookie uint32, et EventType) {
}

func (d *dentryTestDentry) Watches() *Watches {
	return &d.watches
}

func (d *dentryTestDentry) OnZeroWatches(context.Context) {}

func (d *dentryTestDentry) LandlockSlot() LandlockSlot {
	return nil
}

type dentryTestSystem struct {
	ctx      context.Context
	creds    *auth.Credentials
	vfsObj   *VirtualFilesystem
	mntns    *MountNamespace
	rootVD   VirtualDentry
	childD   *dentryTestDentry
	renameD1 *dentryTestDentry
	renameD2 *dentryTestDentry
}

func newDentryTestSystem(t *testing.T) *dentryTestSystem {
	t.Helper()
	ctx := contexttest.Context(t)
	creds := auth.CredentialsFromContext(ctx)
	vfsObj := &VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType("dentrytest", dentryTestFilesystemType{}, &RegisterFilesystemTypeOptions{
		AllowUserMount: true,
	})
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", "dentrytest", &MountOptions{}, nil)
	if err != nil {
		t.Fatalf("failed to create mount namespace: %v", err)
	}
	ctx = WithMountNamespace(ctx, mntns)

	return &dentryTestSystem{
		ctx:      ctx,
		creds:    creds,
		vfsObj:   vfsObj,
		mntns:    mntns,
		rootVD:   mntns.Root(ctx),
		childD:   newDentryTestDentry(),
		renameD1: newDentryTestDentry(),
		renameD2: newDentryTestDentry(),
	}
}

func (s *dentryTestSystem) destroy() {
	s.renameD2.DecRef(s.ctx)
	s.renameD1.DecRef(s.ctx)
	s.childD.DecRef(s.ctx)
	s.rootVD.DecRef(s.ctx)
	s.mntns.DecRef(s.ctx)
}

func (s *dentryTestSystem) newResolvingPath() *ResolvingPath {
	pop := &PathOperation{
		Root:         s.rootVD,
		Start:        s.rootVD,
		Path:         fspath.Parse("dir/.."),
		ResolveFlags: linux.RESOLVE_BENEATH,
	}
	return s.vfsObj.getResolvingPath(s.creds, pop)
}

func (s *dentryTestSystem) walk(rp *ResolvingPath) error {
	return walkDirDotDot(s.ctx, rp, s.rootVD, s.childD)
}

// +checklocksignore
func (s *dentryTestSystem) beginRename(t *testing.T) RenameHandle {
	t.Helper()
	handle, err := s.vfsObj.PrepareRenameDentry(s.mntns, s.renameD1.dentry(), s.renameD2.dentry())
	if err != nil {
		t.Fatalf("PrepareRenameDentry failed: %v", err)
	}
	s.vfsObj.RenameBegin(&handle)
	return handle
}

// +checklocksignore
func (s *dentryTestSystem) endRename(handle *RenameHandle) {
	s.vfsObj.AbortRenameDentry(handle, s.renameD1.dentry(), s.renameD2.dentry())
}

// +checklocksignore
func (s *dentryTestSystem) completeRename(t *testing.T) {
	t.Helper()
	handle := s.beginRename(t)
	s.endRename(&handle)
}

func walkDirDotDot(ctx context.Context, rp *ResolvingPath, rootVD VirtualDentry, childD *dentryTestDentry) error {
	// Advance past "dir" to childD.
	if rp.Done() {
		return errors.New("rp unexpectedly done at start")
	}
	if got, want := rp.Component(), "dir"; got != want {
		return fmt.Errorf("rp.Component(): got %q, want %q", got, want)
	}
	if err := rp.CheckMount(ctx, childD.dentry()); err != nil {
		return fmt.Errorf("CheckMount failed on child: %w", err)
	}
	rp.Advance()

	// Advance past ".." back to rootVD.Dentry().
	if rp.Done() {
		return errors.New("rp unexpectedly done before '..'")
	}
	if got, want := rp.Component(), ".."; got != want {
		return fmt.Errorf("rp.Component(): got %q, want %q", got, want)
	}
	isRoot, err := rp.CheckRoot(ctx, childD.dentry())
	if err != nil {
		return err
	}
	if isRoot {
		return errors.New("CheckRoot returned isRoot=true for child dentry")
	}
	if err := rp.CheckMount(ctx, rootVD.Dentry()); err != nil {
		return fmt.Errorf("CheckMount failed on parent: %w", err)
	}
	rp.Advance()

	if !rp.Done() {
		return errors.New("rp not done after traversing all components")
	}
	if err := rp.finalizeScoped(ctx, rootVD); err != nil {
		return fmt.Errorf("finalizeScoped failed: %w", err)
	}
	return nil
}

func TestRenameState(t *testing.T) {
	ctx := contexttest.Context(t)
	vfsObj := &VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}

	// Beginning a rename operation should increment both the sequence counter and the
	// number of in-progress renames.
	fakeRenameHandle := &RenameHandle{}
	oldSeq, oldInProgress := unpackRenameState(vfsObj.renameState.Load())
	vfsObj.RenameBegin(fakeRenameHandle)
	seq, inProgress := unpackRenameState(vfsObj.renameState.Load())
	if seq != oldSeq+1 {
		t.Fatalf("renameState seq not incremented by rename begin")
	}
	if inProgress != oldInProgress+1 {
		t.Fatalf("renameState inProgress not incremented by rename begin")
	}

	// Ending a rename operation should decrement the number of in-progress renames.
	_, oldInProgress = seq, inProgress
	vfsObj.renameEnd()
	_, inProgress = unpackRenameState(vfsObj.renameState.Load())
	if inProgress != oldInProgress-1 {
		t.Fatalf("renameState inProgress not decremented by rename end")
	}

	// Calling RenameBegin() with seq = MaxUint32 should overflow.
	fakeRenameHandle = &RenameHandle{}
	vfsObj.renameState.Store(packRenameState(math.MaxUint32, 0))
	vfsObj.RenameBegin(fakeRenameHandle)
	seq, _ = unpackRenameState(vfsObj.renameState.Load())
	if seq != 0 {
		t.Fatalf("renameState seq did not overflow")
	}

	// Calling RenameBegin() with MaxUint32 renames in-progress should panic.
	func() {
		fakeRenameHandle = &RenameHandle{}
		vfsObj.renameState.Store(packRenameState(10, math.MaxUint32))
		defer func() {
			if r := recover(); r == nil {
				t.Fatalf("RenameBegin() did not panic when in-progress count reached max")
			}
		}()
		vfsObj.RenameBegin(fakeRenameHandle)
	}()

	// Calling renameEnd() with 0 renames in-progress should panic.
	func() {
		vfsObj.renameState.Store(packRenameState(10, 0))
		defer func() {
			if r := recover(); r == nil {
				t.Fatalf("renameEnd() did not panic when called with in-progress count = 0")
			}
		}()
		vfsObj.renameEnd()
	}()
}

// The below tests exercise RESOLVE_BENEATH and verify the correctness of
// the rename-race detection logic.

func TestDotDotBeneathRaceWithRename(t *testing.T) {
	t.Run("NoConcurrentRename", func(t *testing.T) {
		s := newDentryTestSystem(t)
		defer s.destroy()

		rp := s.newResolvingPath()
		defer rp.Release(s.ctx)

		if err := s.walk(rp); err != nil {
			t.Fatalf("walk failed: %v", err)
		}
	})

	t.Run("RenameCompletedBeforeSnapshot", func(t *testing.T) {
		s := newDentryTestSystem(t)
		defer s.destroy()

		// Rename completes entirely before getResolvingPath() snapshots renameState.
		s.completeRename(t)

		rp := s.newResolvingPath()
		defer rp.Release(s.ctx)

		if err := s.walk(rp); err != nil {
			t.Fatalf("walk failed: %v", err)
		}
	})

	t.Run("RenameBeginsAndEndsBetweenSnapshotAndCheck", func(t *testing.T) {
		s := newDentryTestSystem(t)
		defer s.destroy()

		rp := s.newResolvingPath()
		defer rp.Release(s.ctx)

		// Rename begins and ends between the snapshot and check in checkRoot().
		s.completeRename(t)

		if err := s.walk(rp); !errors.Is(err, linuxerr.EAGAIN) {
			t.Fatalf("walk: got error %v, want %v", err, linuxerr.EAGAIN)
		}
	})

	t.Run("RenameBeginsAfterSnapshotInProgressAtCheck", func(t *testing.T) {
		s := newDentryTestSystem(t)
		defer s.destroy()

		rp := s.newResolvingPath()
		defer rp.Release(s.ctx)

		// Rename begins after snapshot, still in progress at the check in checkRoot().
		handle := s.beginRename(t)
		defer s.endRename(&handle)

		if err := s.walk(rp); !errors.Is(err, linuxerr.EAGAIN) {
			t.Fatalf("walk: got error %v, want %v", err, linuxerr.EAGAIN)
		}
	})

	t.Run("RenameInProgressAtSnapshotAndCheck", func(t *testing.T) {
		s := newDentryTestSystem(t)
		defer s.destroy()

		// Rename in progress at snapshot, still in progress at check.
		handle := s.beginRename(t)
		defer s.endRename(&handle)

		rp := s.newResolvingPath()
		defer rp.Release(s.ctx)

		if err := s.walk(rp); !errors.Is(err, linuxerr.EAGAIN) {
			t.Fatalf("walk: got error %v, want %v", err, linuxerr.EAGAIN)
		}
	})

	t.Run("RenameInProgressAtSnapshotEndsBeforeCheck", func(t *testing.T) {
		s := newDentryTestSystem(t)
		defer s.destroy()

		// Rename in progress at snapshot, ends before check.
		handle := s.beginRename(t)

		rp := s.newResolvingPath()
		defer rp.Release(s.ctx)

		s.endRename(&handle)

		if err := s.walk(rp); !errors.Is(err, linuxerr.EAGAIN) {
			t.Fatalf("walk: got error %v, want %v", err, linuxerr.EAGAIN)
		}
	})
}

type statDentryTestFS struct {
	dentryTestFilesystem
	statAtCalls     int
	statDentryCalls int
	root            *dentryTestDentry
	child           *dentryTestDentry
}

func (fs *statDentryTestFS) GetDentryAt(_ context.Context, rp *ResolvingPath, _ GetDentryOptions) (*Dentry, error) {
	if rp.Done() {
		rp.Start().IncRef()
		return rp.Start(), nil
	}
	if rp.Component() == "child" {
		rp.Advance()
		fs.child.IncRef()
		return fs.child.dentry(), nil
	}
	return nil, linuxerr.ENOENT
}

func (fs *statDentryTestFS) StatAt(ctx context.Context, rp *ResolvingPath, opts StatOptions) (linux.Statx, error) {
	fs.statAtCalls++
	if rp.MustBeDir() && rp.Start() == fs.child.dentry() {
		return linux.Statx{}, linuxerr.ENOTDIR
	}
	stat, err := fs.StatDentry(ctx, rp.Start(), opts)
	if err != nil {
		return linux.Statx{}, err
	}
	rp.AddMountRootAttr(rp.Start(), &stat)
	return stat, nil
}

func (fs *statDentryTestFS) StatDentry(_ context.Context, d *Dentry, _ StatOptions) (linux.Statx, error) {
	fs.statDentryCalls++
	mode := uint16(linux.S_IFDIR | 0755)
	if d == fs.child.dentry() {
		mode = linux.S_IFREG | 0644
	}
	return linux.Statx{
		Mask: linux.STATX_TYPE | linux.STATX_MODE,
		Mode: mode,
	}, nil
}

type statDentryTestFD struct {
	vfsfd FileDescription
	FileDescriptionDefaultImpl
	DentryMetadataFileDescriptionImpl
	NoLockFD
}

func (fd *statDentryTestFD) Release(context.Context) {}

type statDentryTestFSType struct {
	dentryTestFilesystemType
	lastFS *statDentryTestFS
}

func (fstype *statDentryTestFSType) GetFilesystem(ctx context.Context, vfsObj *VirtualFilesystem, creds *auth.Credentials, source string, opts GetFilesystemOptions) (*Filesystem, *Dentry, error) {
	fs := &statDentryTestFS{
		root:  newDentryTestDentry(),
		child: newDentryTestDentry(),
	}
	fs.vfsfs.Init(vfsObj, fstype, fs)
	fstype.lastFS = fs
	return &fs.vfsfs, fs.root.dentry(), nil
}

func TestStatDentryFastPath(t *testing.T) {
	ctx := contexttest.Context(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	t.Cleanup(func() { mf.Destroy() })
	creds := auth.CredentialsFromContext(ctx)
	vfsObj := &VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS.Init: %v", err)
	}
	defer vfsObj.Release(ctx)

	fsType := &statDentryTestFSType{}
	vfsObj.MustRegisterFilesystemType("statdentrytest", fsType, &RegisterFilesystemTypeOptions{
		AllowUserMount: true,
	})
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", "statdentrytest", &MountOptions{}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	defer mntns.DecRef(ctx)
	ctx = WithMountNamespace(ctx, mntns)

	fs := fsType.lastFS
	defer fs.child.DecRef(ctx)
	rootVD := mntns.Root(ctx)
	defer rootVD.DecRef(ctx)
	mnt := rootVD.Mount()
	childVD := MakeVirtualDentry(mnt, fs.child.dentry())
	opts := StatOptions{Mask: linux.STATX_TYPE | linux.STATX_MNT_ID}

	// 1. Empty-path StatAt uses StatDentry and sets mount-root and MntID.
	rootStat, err := vfsObj.StatAt(ctx, creds, &PathOperation{Root: rootVD, Start: rootVD}, &opts)
	if err != nil {
		t.Fatalf("StatAt(root): %v", err)
	}
	if rootStat.Attributes&linux.STATX_ATTR_MOUNT_ROOT == 0 || rootStat.AttributesMask&linux.STATX_ATTR_MOUNT_ROOT == 0 || rootStat.MntID != mnt.ID {
		t.Errorf("StatAt(root) = (attrs=%#x mask=%#x mnt=%d), want MOUNT_ROOT and mnt %d", rootStat.Attributes, rootStat.AttributesMask, rootStat.MntID, mnt.ID)
	}
	childStat, err := vfsObj.StatAt(ctx, creds, &PathOperation{Root: rootVD, Start: childVD}, &opts)
	if err != nil {
		t.Fatalf("StatAt(child): %v", err)
	}
	if childStat.Attributes&linux.STATX_ATTR_MOUNT_ROOT != 0 || childStat.AttributesMask&linux.STATX_ATTR_MOUNT_ROOT == 0 || childStat.MntID != mnt.ID {
		t.Errorf("StatAt(child) = (attrs=%#x mask=%#x mnt=%d), want !MOUNT_ROOT and mnt %d", childStat.Attributes, childStat.AttributesMask, childStat.MntID, mnt.ID)
	}
	if fs.statAtCalls != 0 || fs.statDentryCalls != 2 {
		t.Fatalf("after empty-path StatAt: StatAt=%d StatDentry=%d, want 0 and 2", fs.statAtCalls, fs.statDentryCalls)
	}

	// 2. FileDescription.Stat (UseDentryMetadata) and opathFD.Stat use StatDentry.
	var metaFD statDentryTestFD
	if err := metaFD.vfsfd.Init(&metaFD, linux.O_RDONLY, creds, mnt, fs.root.dentry(), &FileDescriptionOptions{UseDentryMetadata: true}); err != nil {
		t.Fatalf("metaFD.Init: %v", err)
	}
	defer metaFD.vfsfd.DecRef(ctx)
	fdStat, err := metaFD.vfsfd.Stat(ctx, opts)
	if err != nil || fdStat.Attributes&linux.STATX_ATTR_MOUNT_ROOT == 0 || fdStat.MntID != mnt.ID {
		t.Fatalf("UseDentryMetadata Stat = (attrs=%#x mnt=%d err=%v)", fdStat.Attributes, fdStat.MntID, err)
	}
	opathFD, err := vfsObj.OpenAt(ctx, creds, &PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse("child")}, &OpenOptions{Flags: linux.O_PATH})
	if err != nil {
		t.Fatalf("OpenAt(O_PATH): %v", err)
	}
	defer opathFD.DecRef(ctx)
	opathStat, err := opathFD.Stat(ctx, opts)
	if err != nil || opathStat.Attributes&linux.STATX_ATTR_MOUNT_ROOT != 0 || opathStat.MntID != mnt.ID {
		t.Fatalf("O_PATH Stat = (attrs=%#x mnt=%d err=%v)", opathStat.Attributes, opathStat.MntID, err)
	}
	if fs.statAtCalls != 0 || fs.statDentryCalls != 4 {
		t.Fatalf("after FD Stat: StatAt=%d StatDentry=%d, want 0 and 4", fs.statAtCalls, fs.statDentryCalls)
	}

	// 3. Trailing slash (Path.Dir == true) falls back to StatAt for ENOTDIR check.
	if _, err := vfsObj.StatAt(ctx, creds, &PathOperation{Root: rootVD, Start: childVD, Path: fspath.Path{Dir: true}}, &opts); !errors.Is(err, linuxerr.ENOTDIR) {
		t.Fatalf("StatAt(child, Dir=true) = %v, want ENOTDIR", err)
	}
	if fs.statAtCalls != 1 {
		t.Fatalf("after Dir=true StatAt: StatAt=%d, want 1", fs.statAtCalls)
	}

	// 4. Mount promise on Start falls back to StatAt so the promise is honored.
	overFS := &statDentryTestFS{root: newDentryTestDentry(), child: newDentryTestDentry()}
	overFS.vfsfs.Init(vfsObj, fsType, overFS)
	overMnt := vfsObj.NewDisconnectedMount(&overFS.vfsfs, overFS.root.dentry(), &MountOptions{})
	overFS.vfsfs.DecRef(ctx)
	defer overMnt.DecRef(ctx)
	defer overFS.child.DecRef(ctx)
	if err := vfsObj.RegisterMountPromise(rootVD, MountPromiseOptions{}); err != nil {
		t.Fatalf("RegisterMountPromise: %v", err)
	}
	rootVD.IncRef()
	vfsObj.mountMu.Lock()
	vfsObj.mounts.seq.BeginWrite()
	rootVD.dentry.mu.Lock()
	vfsObj.connectLocked(overMnt, rootVD, mntns)
	rootVD.dentry.mu.Unlock()
	vfsObj.mounts.seq.EndWrite()
	vfsObj.mountMu.Unlock()

	mpStat, err := vfsObj.StatAt(ctx, creds, &PathOperation{Root: rootVD, Start: rootVD}, &opts)
	if err != nil {
		t.Fatalf("StatAt(mount promise): %v", err)
	}
	if mpStat.MntID != overMnt.ID || overFS.statAtCalls != 1 {
		t.Errorf("StatAt(mount promise): MntID=%d (want %d), overFS.statAtCalls=%d (want 1)", mpStat.MntID, overMnt.ID, overFS.statAtCalls)
	}
}
