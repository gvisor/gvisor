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

package overlay

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

type perFDStub struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
	memmap.MappableNoHugepages

	configureCalls int
	configureErr   error
	addCalls       int
	removeCalls    int
	released       bool
}

func (fd *perFDStub) Release(context.Context) { fd.released = true }

func (fd *perFDStub) ConfigureMMap(_ context.Context, opts *memmap.MMapOpts) error {
	fd.configureCalls++
	if fd.configureErr != nil {
		return fd.configureErr
	}
	return vfs.GenericConfigureMMap(&fd.vfsfd, fd, opts)
}

func (fd *perFDStub) AddMapping(context.Context, memmap.MappingSpace, hostarch.AddrRange, uint64, bool) error {
	fd.addCalls++
	return nil
}

func (fd *perFDStub) RemoveMapping(context.Context, memmap.MappingSpace, hostarch.AddrRange, uint64, bool) {
	fd.removeCalls++
}

func (*perFDStub) CopyMapping(context.Context, memmap.MappingSpace, hostarch.AddrRange, hostarch.AddrRange, uint64, bool) error {
	return nil
}

func (*perFDStub) Translate(context.Context, memmap.MappableRange, memmap.MappableRange, hostarch.AccessType) ([]memmap.Translation, error) {
	return nil, nil
}

func (*perFDStub) InvalidateUnsavable(context.Context) error { return nil }

func TestMappableStateOrthogonalSentryOwned(t *testing.T) {
	roSentry := mappableState(memmap.PlatformEffectDefault, false, false /* sharedWrite */, true /* sentryOwned */)
	if !canUseCachedMappable(roSentry, false /* sharedWrite */) || roSentry&dentryMappableSentryOwnedBit == 0 {
		t.Fatalf("read mapping on sentry-owned state: got (ok=%v, sentryOwned=%v), want (true, true)",
			canUseCachedMappable(roSentry, false), roSentry&dentryMappableSentryOwnedBit != 0)
	}
	if canUseCachedMappable(roSentry, true /* sharedWrite */) {
		t.Fatalf("sharedWrite mapping unexpectedly bypassed validation on read-only sentry-owned state")
	}
	rwSentry := mergeMappableState(roSentry, mappableState(memmap.PlatformEffectDefault, false, true /* sharedWrite */, false))
	if !canUseCachedMappable(rwSentry, true /* sharedWrite */) || rwSentry&dentryMappableSentryOwnedBit == 0 {
		t.Fatalf("merged sharedWrite+sentryOwned state: got (ok=%v, sentryOwned=%v), want (true, true)",
			canUseCachedMappable(rwSentry, true), rwSentry&dentryMappableSentryOwnedBit != 0)
	}

	opts := memmap.MMapOpts{
		PlatformEffect:        memmap.PlatformEffectPopulate,
		RequirePlatformEffect: true,
		SentryOwnedContent:    true,
	}
	applyLayerMMapOpts(&opts, memmap.PlatformEffectDefault, false, false)
	if opts.PlatformEffect != memmap.PlatformEffectPopulate || !opts.RequirePlatformEffect || !opts.SentryOwnedContent {
		t.Fatalf("applyLayerMMapOpts downgraded caller opts: %+v", opts)
	}
	opts = memmap.MMapOpts{}
	applyLayerMMapOpts(&opts, memmap.PlatformEffectCommit, true, true)
	if opts.PlatformEffect != memmap.PlatformEffectCommit || !opts.RequirePlatformEffect || !opts.SentryOwnedContent {
		t.Fatalf("applyLayerMMapOpts did not propagate layer opts: %+v", opts)
	}
}

func TestEnsureMappableRevalidatesPinnedLowerFD(t *testing.T) {
	ctx := contexttest.Context(t)
	creds := auth.CredentialsFromContext(ctx)
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	defer vfsObj.Release(ctx)

	vd := vfsObj.NewAnonVirtualDentry("lower")
	defer vd.DecRef(ctx)

	newStub := func() *perFDStub {
		s := &perFDStub{}
		if err := s.vfsfd.Init(s, linux.O_RDONLY, creds, vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
			t.Fatalf("stub Init: %v", err)
		}
		return s
	}
	pinned := newStub()
	other := newStub()

	fs := &filesystem{stackDepth: 1}
	fs.vfsfs.Init(&vfsObj, &FilesystemType{}, fs)
	defer fs.vfsfs.DecRef(ctx)

	// Construct d directly (without fs.newDentry's refs.Register) so
	// d.afterLoad performs the sole registration, matching stateify restore.
	d := &dentry{fs: fs}
	d.lowerVDs = d.inlineLowerVDs[:0]
	d.vfsd.Init(d)
	d.refs = atomicbitops.FromInt64(1)
	d.mode = atomicbitops.FromUint32(linux.S_IFREG | 0444)
	mapsIdx := d.mapsLockIndex()
	dataIdx := d.dataLockIndex()
	d.mapsMu.NestedLock(mapsIdx)
	d.dataMu.NestedLock(dataIdx)
	d.wrappedMappable = pinned
	d.wrappedMappingIdentity = &pinned.vfsfd
	d.dataMu.NestedUnlock(dataIdx)
	d.mapsMu.NestedUnlock(mapsIdx)
	// Simulate afterLoad restoring a dentry with a pinned lower per-FD Mappable.
	d.afterLoad(ctx)
	if got := d.isMappable.Load(); got != dentryMappableValidate {
		t.Fatalf("afterLoad isMappable = %d, want %d", got, dentryMappableValidate)
	}
	defer d.DecRef(ctx)

	mnt := vfsObj.NewDisconnectedMount(&fs.vfsfs, &d.vfsd, &vfs.MountOptions{})
	defer mnt.DecRef(ctx)

	ovlFD := &regularFileFD{
		cachedFD:    &other.vfsfd,
		cachedFlags: linux.O_RDONLY,
	}
	ovlFD.LockFD.Init(&d.locks)
	if err := ovlFD.vfsfd.Init(ovlFD, linux.O_RDONLY, creds, mnt, &d.vfsd, &vfs.FileDescriptionOptions{}); err != nil {
		t.Fatalf("ovlFD Init: %v", err)
	}
	defer ovlFD.vfsfd.DecRef(ctx)

	// Post-restore re-validation must consult pinned (not other) and propagate
	// its error when pinned fails ConfigureMMap.
	pinned.configureErr = linuxerr.ENODEV
	opts := memmap.MMapOpts{Length: uint64(hostarch.PageSize), Private: true, Perms: hostarch.Read, MaxPerms: hostarch.Read}
	if _, err := ovlFD.ensureMappable(ctx, &opts); !linuxerr.Equals(linuxerr.ENODEV, err) {
		t.Fatalf("ensureMappable(failing pinned FD) = %v, want ENODEV", err)
	}
	if pinned.configureCalls != 1 || other.configureCalls != 0 {
		t.Fatalf("configureCalls = (pinned=%d, other=%d), want (1, 0)", pinned.configureCalls, other.configureCalls)
	}

	pinned.configureErr = nil
	if m, err := ovlFD.ensureMappable(ctx, &opts); err != nil || m != d {
		t.Fatalf("ensureMappable(healthy pinned FD) = (%v, %v), want (%v, nil)", m, err, d)
	}
	if pinned.configureCalls != 2 || other.configureCalls != 0 {
		t.Fatalf("configureCalls = (pinned=%d, other=%d), want (2, 0)", pinned.configureCalls, other.configureCalls)
	}
	if got := d.isMappable.Load(); got != dentryMappableRead {
		t.Fatalf("isMappable after revalidation = %d, want %d", got, dentryMappableRead)
	}
}

type testMappingSpace struct {
	invalidated bool
}

func (ms *testMappingSpace) Invalidate(hostarch.AddrRange, memmap.InvalidateOpts) {
	ms.invalidated = true
}

type upperMappableStub struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
	mappable memmap.Mappable
}

func (*upperMappableStub) Release(context.Context) {}

func (fd *upperMappableStub) ConfigureMMap(_ context.Context, opts *memmap.MMapOpts) error {
	return vfs.GenericConfigureMMap(&fd.vfsfd, fd.mappable, opts)
}

func TestEnsureMappableDeferredSwitchToUpper(t *testing.T) {
	ctx := contexttest.Context(t)
	creds := auth.CredentialsFromContext(ctx)
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	defer vfsObj.Release(ctx)

	vd := vfsObj.NewAnonVirtualDentry("layer")
	defer vd.DecRef(ctx)

	lowerStub := &perFDStub{}
	if err := lowerStub.vfsfd.Init(lowerStub, linux.O_RDONLY, creds, vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
		t.Fatalf("lowerStub Init: %v", err)
	}
	upperMappable := &perFDStub{}

	fs := &filesystem{stackDepth: 1}
	fs.vfsfs.Init(&vfsObj, &FilesystemType{}, fs)
	defer fs.vfsfs.DecRef(ctx)

	d := &dentry{fs: fs}
	d.lowerVDs = d.inlineLowerVDs[:0]
	d.vfsd.Init(d)
	d.refs = atomicbitops.FromInt64(1)
	d.mode = atomicbitops.FromUint32(linux.S_IFREG | 0644)
	d.copiedUp = atomicbitops.FromUint32(1)
	mapsIdx := d.mapsLockIndex()
	dataIdx := d.dataLockIndex()
	d.mapsMu.NestedLock(mapsIdx)
	d.dataMu.NestedLock(dataIdx)
	d.wrappedMappable = lowerStub
	d.wrappedMappingIdentity = &lowerStub.vfsfd
	d.lowerMappingsActive = true
	d.dataMu.NestedUnlock(dataIdx)
	d.mapsMu.NestedUnlock(mapsIdx)
	d.afterLoad(ctx)
	defer d.DecRef(ctx)

	mnt := vfsObj.NewDisconnectedMount(&fs.vfsfs, &d.vfsd, &vfs.MountOptions{})
	defer mnt.DecRef(ctx)

	upperFD := &upperMappableStub{mappable: upperMappable}
	if err := upperFD.vfsfd.Init(upperFD, linux.O_RDONLY, creds, vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
		t.Fatalf("upperFD Init: %v", err)
	}

	ovlFD := &regularFileFD{
		copiedUp:    true,
		cachedFD:    &upperFD.vfsfd,
		cachedFlags: linux.O_RDONLY,
	}
	ovlFD.LockFD.Init(&d.locks)
	if err := ovlFD.vfsfd.Init(ovlFD, linux.O_RDONLY, creds, mnt, &d.vfsd, &vfs.FileDescriptionOptions{}); err != nil {
		t.Fatalf("ovlFD Init: %v", err)
	}
	defer ovlFD.vfsfd.DecRef(ctx)

	var ms testMappingSpace
	ar := hostarch.AddrRange{Start: 0, End: hostarch.Addr(hostarch.PageSize)}
	if err := d.AddMapping(ctx, &ms, ar, 0, false); err != nil {
		t.Fatalf("AddMapping: %v", err)
	}
	defer d.RemoveMapping(ctx, &ms, ar, 0, false)

	// A per-FD upper Mappable must still be rejected with ENODEV when a lower
	// shared Mappable is awaiting a deferred switch, leaving the lower
	// MappingIdentity pinned.
	upperPerFD := &perFDStub{}
	if err := upperPerFD.vfsfd.Init(upperPerFD, linux.O_RDONLY, creds, vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
		t.Fatalf("upperPerFD Init: %v", err)
	}
	perFDOvlFD := &regularFileFD{
		copiedUp:    true,
		cachedFD:    &upperPerFD.vfsfd,
		cachedFlags: linux.O_RDONLY,
	}
	perFDOvlFD.LockFD.Init(&d.locks)
	if err := perFDOvlFD.vfsfd.Init(perFDOvlFD, linux.O_RDONLY, creds, mnt, &d.vfsd, &vfs.FileDescriptionOptions{}); err != nil {
		upperPerFD.vfsfd.DecRef(ctx)
		t.Fatalf("perFDOvlFD Init: %v", err)
	}
	defer perFDOvlFD.vfsfd.DecRef(ctx)

	opts := memmap.MMapOpts{Length: uint64(hostarch.PageSize), Private: true, Perms: hostarch.Read, MaxPerms: hostarch.Read}
	if _, err := perFDOvlFD.ensureMappable(ctx, &opts); !linuxerr.Equals(linuxerr.ENODEV, err) {
		t.Fatalf("ensureMappable(deferred switch onto per-FD upper) = %v, want ENODEV", err)
	}
	if lowerStub.released {
		t.Fatalf("rejected deferred switch released pinned lower MappingIdentity")
	}

	if m, err := ovlFD.ensureMappable(ctx, &opts); err != nil || m != d {
		t.Fatalf("ensureMappable(deferred upper switch) = (%v, %v), want (%v, nil)", m, err, d)
	}
	if !lowerStub.released {
		t.Fatalf("deferred switch did not release pinned lower MappingIdentity")
	}
	if d.wrappedMappable != upperMappable {
		t.Fatalf("wrappedMappable = %T, want upperMappable", d.wrappedMappable)
	}
	d.mapsMu.NestedLock(mapsIdx)
	stillActive := d.lowerMappingsActive
	pinned := d.wrappedMappingIdentity
	d.mapsMu.NestedUnlock(mapsIdx)
	if stillActive || pinned != nil {
		t.Fatalf("after deferred switch: lowerMappingsActive=%v, pinned=%v, want (false, nil)", stillActive, pinned)
	}
	if !ms.invalidated {
		t.Fatalf("deferred switch did not invalidate pre-copy-up lower mappings")
	}
	if upperMappable.addCalls != 1 || lowerStub.removeCalls != 1 {
		t.Fatalf("mapping migration = (upperAdd=%d, lowerRemove=%d), want (1, 1)", upperMappable.addCalls, lowerStub.removeCalls)
	}
}
