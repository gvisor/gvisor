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
	"fmt"
	"os"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	erofsabi "gvisor.dev/gvisor/pkg/erofs"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/erofs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

const testEROFSMtimeSec = 1700000000

func newTestEROFSImage() []byte {
	const (
		rootNid = 96
		fileNid = 127
	)
	data := make([]byte, 10*hostarch.PageSize)
	sb := erofsabi.SuperBlock{
		Magic:         erofsabi.SuperBlockMagicV1,
		BlockSizeBits: uint8(hostarch.PageShift),
		RootNid:       rootNid,
		Blocks:        10,
		BuildTime:     testEROFSMtimeSec,
	}
	sb.MarshalUnsafe(data[erofsabi.SuperBlockOffset:])
	rootOff := rootNid << erofsabi.InodeSlotBits
	root := erofsabi.InodeCompact{
		Format: erofsabi.InodeDataLayoutFlatInline << erofsabi.InodeDataLayoutBit,
		Mode:   linux.S_IFDIR | 0755,
		Size:   16,
		Nlink:  2,
	}
	root.MarshalUnsafe(data[rootOff:])
	dirent := erofsabi.Dirent{
		NidLow:   fileNid,
		NameOff:  erofsabi.DirentSize,
		FileType: 1,
	}
	dirent.MarshalUnsafe(data[rootOff+erofsabi.InodeCompactSize:])
	copy(data[rootOff+erofsabi.InodeCompactSize+erofsabi.DirentSize:], "file")

	file := erofsabi.InodeCompact{
		Format: erofsabi.InodeDataLayoutFlatInline << erofsabi.InodeDataLayoutBit,
		Mode:   linux.S_IFREG | 0644,
		Size:   12,
		Nlink:  1,
	}
	file.MarshalUnsafe(data[fileNid<<erofsabi.InodeSlotBits:])
	copy(data[fileNid<<erofsabi.InodeSlotBits+erofsabi.InodeCompactSize:], "hello erofs\n")
	return data
}

type erofsOverlayEnv struct {
	ctx    context.Context
	creds  *auth.Credentials
	vfsObj *vfs.VirtualFilesystem
	rootVD vfs.VirtualDentry
}

func newEROFSOverlayEnv(tb testing.TB) *erofsOverlayEnv {
	tb.Helper()
	f, err := os.CreateTemp(tb.TempDir(), "erofs-image")
	if err != nil {
		tb.Fatal(err)
	}
	if _, err := f.Write(newTestEROFSImage()); err != nil {
		f.Close()
		tb.Fatal(err)
	}
	imageFD, err := unix.Dup(int(f.Fd()))
	f.Close()
	if err != nil {
		tb.Fatal(err)
	}
	fdOwned := true
	tb.Cleanup(func() {
		if fdOwned {
			unix.Close(imageFD)
		}
	})

	ctx := contexttest.RootContext(tb)
	mf := pgalloc.MemoryFileFromContext(ctx)
	tb.Cleanup(func() { mf.Destroy() })
	creds := auth.CredentialsFromContext(ctx)

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		tb.Fatalf("vfs.Init: %v", err)
	}
	tb.Cleanup(func() { vfsObj.Release(ctx) })
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(erofs.Name, &erofs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	upperMnt, err := vfsObj.MountDisconnected(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{})
	if err != nil {
		tb.Fatalf("MountDisconnected(tmpfs): %v", err)
	}
	// EROFS takes ownership of imageFD and closes it on failure.
	fdOwned = false
	lowerMnt, err := vfsObj.MountDisconnected(ctx, creds, "", erofs.Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data: fmt.Sprintf("ifd=%d", imageFD),
		},
	})
	if err != nil {
		upperMnt.DecRef(ctx)
		tb.Fatalf("MountDisconnected(erofs): %v", err)
	}

	upperRoot := vfs.MakeVirtualDentry(upperMnt, upperMnt.Root())
	lowerRoot := vfs.MakeVirtualDentry(lowerMnt, lowerMnt.Root())
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalMount: true,
			InternalData: FilesystemOptions{
				UpperRoot:  upperRoot,
				LowerRoots: []vfs.VirtualDentry{lowerRoot},
			},
		},
	}, nil)
	upperMnt.DecRef(ctx)
	lowerMnt.DecRef(ctx)
	if err != nil {
		tb.Fatalf("NewMountNamespace(overlay): %v", err)
	}

	ctx = vfs.WithMountNamespace(ctx, mntns)
	rootVD := mntns.Root(ctx)
	tb.Cleanup(func() {
		rootVD.DecRef(ctx)
		mntns.DecRef(ctx)
	})
	return &erofsOverlayEnv{
		ctx:    ctx,
		creds:  creds,
		vfsObj: vfsObj,
		rootVD: rootVD,
	}
}

func TestOverlayStatTmpfsAndEROFS(t *testing.T) {
	env := newEROFSOverlayEnv(t)

	// Create an upper tmpfs file, directory, and symlink in the overlay.
	upperFD, err := env.vfsObj.OpenAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:  env.rootVD,
		Start: env.rootVD,
		Path:  fspath.Parse("upper"),
	}, &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
		Mode:  0644,
	})
	if err != nil {
		t.Fatalf("create upper: %v", err)
	}
	defer upperFD.DecRef(env.ctx)

	if err := env.vfsObj.MkdirAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:  env.rootVD,
		Start: env.rootVD,
		Path:  fspath.Parse("sub"),
	}, &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("MkdirAt(sub): %v", err)
	}
	if err := env.vfsObj.SymlinkAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:  env.rootVD,
		Start: env.rootVD,
		Path:  fspath.Parse("link"),
	}, "file"); err != nil {
		t.Fatalf("SymlinkAt(link): %v", err)
	}

	opts := vfs.StatOptions{Mask: linux.STATX_ALL | linux.STATX_MNT_ID}

	// Overlay root reports STATX_ATTR_MOUNT_ROOT and overlay mount ID.
	rootStat, err := env.vfsObj.StatAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:  env.rootVD,
		Start: env.rootVD,
	}, &opts)
	if err != nil {
		t.Fatalf("StatAt(root): %v", err)
	}
	if rootStat.Attributes&linux.STATX_ATTR_MOUNT_ROOT == 0 {
		t.Errorf("root stat missing STATX_ATTR_MOUNT_ROOT: %+v", rootStat)
	}
	if rootStat.Mask&linux.STATX_MNT_ID == 0 || rootStat.MntID != env.rootVD.Mount().ID {
		t.Errorf("root stat MntID = (%#x, %d), want STATX_MNT_ID with %d", rootStat.Mask, rootStat.MntID, env.rootVD.Mount().ID)
	}

	// Upper tmpfs file StatAt matches FileDescription.Stat identically.
	upperStat, err := env.vfsObj.StatAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:  env.rootVD,
		Start: env.rootVD,
		Path:  fspath.Parse("upper"),
	}, &opts)
	if err != nil {
		t.Fatalf("StatAt(upper): %v", err)
	}
	upperFDStat, err := upperFD.Stat(env.ctx, opts)
	if err != nil {
		t.Fatalf("upperFD.Stat: %v", err)
	}
	if upperStat.Attributes&linux.STATX_ATTR_MOUNT_ROOT != 0 || upperStat.AttributesMask&linux.STATX_ATTR_MOUNT_ROOT == 0 {
		t.Errorf("upper stat mount root attrs = (%#x, %#x)", upperStat.Attributes, upperStat.AttributesMask)
	}
	if upperStat.Mask&linux.STATX_MNT_ID == 0 || upperStat.MntID != env.rootVD.Mount().ID {
		t.Errorf("upper stat MntID = (%#x, %d), want %d", upperStat.Mask, upperStat.MntID, env.rootVD.Mount().ID)
	}
	if !reflect.DeepEqual(upperStat, upperFDStat) {
		t.Errorf("upper StatAt = %+v, want %+v", upperStat, upperFDStat)
	}

	// Directory and symlink (no-follow) stats succeed via ResolvedDentryStater.
	subStat, err := env.vfsObj.StatAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:  env.rootVD,
		Start: env.rootVD,
		Path:  fspath.Parse("sub"),
	}, &opts)
	if err != nil || subStat.Mode&linux.S_IFMT != linux.S_IFDIR {
		t.Fatalf("StatAt(sub) = (mode=%#o, err=%v), want directory", subStat.Mode, err)
	}
	linkStat, err := env.vfsObj.StatAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:  env.rootVD,
		Start: env.rootVD,
		Path:  fspath.Parse("link"),
	}, &opts)
	if err != nil || linkStat.Mode&linux.S_IFMT != linux.S_IFLNK || linkStat.Size != 4 {
		t.Fatalf("StatAt(link) = (mode=%#o, size=%d, err=%v), want symlink size 4", linkStat.Mode, linkStat.Size, err)
	}

	// Lower EROFS file StatAt matches FileDescription.Stat identically.
	lowerFD, err := env.vfsObj.OpenAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:  env.rootVD,
		Start: env.rootVD,
		Path:  fspath.Parse("file"),
	}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt(file): %v", err)
	}
	defer lowerFD.DecRef(env.ctx)

	lowerStat, err := env.vfsObj.StatAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:  env.rootVD,
		Start: env.rootVD,
		Path:  fspath.Parse("file"),
	}, &opts)
	if err != nil {
		t.Fatalf("StatAt(file): %v", err)
	}
	lowerFDStat, err := lowerFD.Stat(env.ctx, opts)
	if err != nil {
		t.Fatalf("lowerFD.Stat: %v", err)
	}
	if lowerStat.Size != 12 || lowerStat.Mtime.Sec != testEROFSMtimeSec {
		t.Errorf("lower EROFS file = (size=%d, mtime=%d), want (12, %d)", lowerStat.Size, lowerStat.Mtime.Sec, testEROFSMtimeSec)
	}
	if !reflect.DeepEqual(lowerStat, lowerFDStat) {
		t.Errorf("lower EROFS StatAt = %+v, want %+v", lowerStat, lowerFDStat)
	}

	// Copy-up of lower EROFS file exercises statLayerDentry on both lowerVDs[0]
	// (preserving Mtime) and upperVD (updating Ino/DevMinor).
	rwFD, err := env.vfsObj.OpenAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:  env.rootVD,
		Start: env.rootVD,
		Path:  fspath.Parse("file"),
	}, &vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		t.Fatalf("OpenAt(O_RDWR, file): %v", err)
	}
	defer rwFD.DecRef(env.ctx)
	copiedStat, err := env.vfsObj.StatAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:  env.rootVD,
		Start: env.rootVD,
		Path:  fspath.Parse("file"),
	}, &opts)
	if err != nil {
		t.Fatalf("StatAt(copied file): %v", err)
	}
	if copiedStat.Mtime.Sec != testEROFSMtimeSec {
		t.Errorf("copied-up Mtime.Sec = %d, want %d", copiedStat.Mtime.Sec, testEROFSMtimeSec)
	}
	if copiedStat.DevMinor == lowerStat.DevMinor && copiedStat.Ino == lowerStat.Ino {
		t.Errorf("copied-up (dev=%d, ino=%d) unchanged from lower layer", copiedStat.DevMinor, copiedStat.Ino)
	}

	// SetStatAt clearing S_ISUID|S_ISGID on truncate exercises setStatLocked's
	// statLayerDentry refresh.
	if err := env.vfsObj.SetStatAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:  env.rootVD,
		Start: env.rootVD,
		Path:  fspath.Parse("upper"),
	}, &vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: linux.S_ISUID | linux.S_ISGID | 0755},
	}); err != nil {
		t.Fatalf("SetStatAt(setid): %v", err)
	}
	if err := env.vfsObj.SetStatAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:  env.rootVD,
		Start: env.rootVD,
		Path:  fspath.Parse("upper"),
	}, &vfs.SetStatOptions{
		Stat:       linux.Statx{Mask: linux.STATX_SIZE, Size: 0},
		ClearPrivs: true,
	}); err != nil {
		t.Fatalf("SetStatAt(truncate): %v", err)
	}
	afterSetStat, err := env.vfsObj.StatAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:  env.rootVD,
		Start: env.rootVD,
		Path:  fspath.Parse("upper"),
	}, &vfs.StatOptions{Mask: linux.STATX_MODE})
	if err != nil {
		t.Fatalf("StatAt(upper after setstat): %v", err)
	}
	if afterSetStat.Mode&(linux.S_ISUID|linux.S_ISGID) != 0 {
		t.Errorf("setid bits not cleared after truncate: mode = %#o", afterSetStat.Mode)
	}
}

// fastStatStubDentry wraps stubLayerDentry and implements vfs.ResolvedDentryStater
// so tests can verify that overlay takes the fast path without re-entering StatAt.
type fastStatStubDentry struct {
	stubLayerDentry
	statDentryCalls int
}

var _ vfs.ResolvedDentryStater = (*fastStatStubDentry)(nil)

func (d *fastStatStubDentry) StatDentry(_ context.Context, _ vfs.StatOptions) (linux.Statx, error) {
	d.statDentryCalls++
	return linux.Statx{
		Mask:     fullStatMask | linux.STATX_SIZE,
		Mode:     d.mode,
		Ino:      d.ino,
		Size:     77,
		DevMajor: linux.UNNAMED_MAJOR,
		DevMinor: 1,
	}, nil
}

func TestOverlayStatFallbackAndFastPath(t *testing.T) {
	t.Run("fallback_non_stater_layer", func(t *testing.T) {
		ctx, creds, vfsObj := newTestVFS(t)
		vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

		root := newStubDentry(1, linux.S_IFDIR|0755)
		root.children = map[string]*stubLayerDentry{
			"f": newStubDentry(55, linux.S_IFREG|0644),
		}
		layerFS := &stubLayerFS{devMinor: 1, returnMask: fullStatMask | linux.STATX_SIZE}
		layerFS.vfsfs.Init(vfsObj, stubLayerFSType{}, layerFS)
		mnt := vfsObj.NewDisconnectedMount(&layerFS.vfsfs, &root.vfsd, &vfs.MountOptions{})
		layerFS.vfsfs.DecRef(ctx)
		defer mnt.DecRef(ctx)
		layerRoot := vfs.MakeVirtualDentry(mnt, &root.vfsd)

		ovlMnt, err := vfsObj.MountDisconnected(ctx, creds, "", Name, &vfs.MountOptions{
			GetFilesystemOptions: vfs.GetFilesystemOptions{
				InternalMount: true,
				InternalData:  FilesystemOptions{LowerRoots: []vfs.VirtualDentry{layerRoot, layerRoot}},
			},
		})
		if err != nil {
			t.Fatalf("MountDisconnected(overlay): %v", err)
		}
		defer ovlMnt.DecRef(ctx)
		ovlRoot := vfs.MakeVirtualDentry(ovlMnt, ovlMnt.Root())

		// Pin "f" so the StatAt below skips lookupLocked and only exercises
		// overlay.StatAt's fallback path.
		fVD, err := vfsObj.GetDentryAt(ctx, creds, &vfs.PathOperation{
			Root:  ovlRoot,
			Start: ovlRoot,
			Path:  fspath.Parse("f"),
		}, &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt(f): %v", err)
		}
		defer fVD.DecRef(ctx)
		layerFS.gotSync = 0

		stat, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
			Root:  ovlRoot,
			Start: ovlRoot,
			Path:  fspath.Parse("f"),
		}, &vfs.StatOptions{
			Mask: linux.STATX_BASIC_STATS,
			Sync: linux.AT_STATX_DONT_SYNC,
		})
		if err != nil {
			t.Fatalf("StatAt(f): %v", err)
		}
		if stat.Ino != 55 {
			t.Errorf("StatAt(f).Ino = %d, want 55", stat.Ino)
		}
		if layerFS.gotSync != linux.AT_STATX_DONT_SYNC {
			t.Errorf("fallback StatAt Sync = %d, want AT_STATX_DONT_SYNC", layerFS.gotSync)
		}
		if stat.Attributes&linux.STATX_ATTR_MOUNT_ROOT != 0 {
			t.Errorf("non-root file leaked STATX_ATTR_MOUNT_ROOT: %+v", stat)
		}
	})

	t.Run("complete_restore_fast_path_tmpfs_erofs", func(t *testing.T) {
		env := newEROFSOverlayEnv(t)
		upperFD, err := env.vfsObj.OpenAt(env.ctx, env.creds, &vfs.PathOperation{
			Root:  env.rootVD,
			Start: env.rootVD,
			Path:  fspath.Parse("upper"),
		}, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL, Mode: 0644})
		if err != nil {
			t.Fatalf("OpenAt(upper): %v", err)
		}
		defer upperFD.DecRef(env.ctx)
		lowerFD, err := env.vfsObj.OpenAt(env.ctx, env.creds, &vfs.PathOperation{
			Root:  env.rootVD,
			Start: env.rootVD,
			Path:  fspath.Parse("file"),
		}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(file): %v", err)
		}
		defer lowerFD.DecRef(env.ctx)

		ovlFS := env.rootVD.Mount().Filesystem().Impl().(*filesystem)
		upperD := upperFD.Dentry().Impl().(*dentry)
		lowerD := lowerFD.Dentry().Impl().(*dentry)
		wantUpperIno := upperD.ino.Load()
		wantLowerIno := lowerD.ino.Load()
		if wantUpperIno == 0 || wantLowerIno == 0 {
			t.Fatalf("unexpected initial inos: upper=%d lower=%d", wantUpperIno, wantLowerIno)
		}
		upperD.ino.Store(0)
		lowerD.ino.Store(0)
		ovlFS.restoredDentries = []*dentry{upperD, lowerD}

		if err := ovlFS.CompleteRestore(env.ctx, vfs.CompleteRestoreOptions{}); err != nil {
			t.Fatalf("CompleteRestore: %v", err)
		}
		if got := upperD.ino.Load(); got != wantUpperIno {
			t.Errorf("upper dentry ino after CompleteRestore = %d, want %d", got, wantUpperIno)
		}
		if got := lowerD.ino.Load(); got != wantLowerIno {
			t.Errorf("lower dentry ino after CompleteRestore = %d, want %d", got, wantLowerIno)
		}
	})

	t.Run("fast_path_skips_vfs_statat", func(t *testing.T) {
		ctx, creds, vfsObj := newTestVFS(t)
		vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

		child := &fastStatStubDentry{
			stubLayerDentry: stubLayerDentry{ino: 99, mode: linux.S_IFREG | 0644},
		}
		child.vfsd.Init(child)

		root := newStubDentry(1, linux.S_IFDIR|0755)
		fs := &fastStatCheckFS{
			stubLayerFS: stubLayerFS{devMinor: 1, returnMask: fullStatMask},
			child:       child,
		}
		fs.vfsfs.Init(vfsObj, stubLayerFSType{}, fs)
		mnt := vfsObj.NewDisconnectedMount(&fs.vfsfs, &root.vfsd, &vfs.MountOptions{})
		fs.vfsfs.DecRef(ctx)
		layerRoot := vfs.MakeVirtualDentry(mnt, &root.vfsd)
		defer mnt.DecRef(ctx)

		ovlMnt, err := vfsObj.MountDisconnected(ctx, creds, "", Name, &vfs.MountOptions{
			GetFilesystemOptions: vfs.GetFilesystemOptions{
				InternalMount: true,
				InternalData:  FilesystemOptions{LowerRoots: []vfs.VirtualDentry{layerRoot, layerRoot}},
			},
		})
		if err != nil {
			t.Fatalf("MountDisconnected(overlay): %v", err)
		}
		defer ovlMnt.DecRef(ctx)

		ovlRoot := vfs.MakeVirtualDentry(ovlMnt, ovlMnt.Root())
		// First call runs lookupLocked + StatAt; neither should enter fs.StatAt for child.
		stat, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
			Root:  ovlRoot,
			Start: ovlRoot,
			Path:  fspath.Parse("fast"),
		}, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if err != nil {
			t.Fatalf("StatAt(fast): %v", err)
		}
		if stat.Size != 77 {
			t.Errorf("StatAt(fast).Size = %d, want 77", stat.Size)
		}
		if child.statDentryCalls < 2 {
			t.Errorf("StatDentry called %d times, want >= 2 (lookupLocked + StatAt)", child.statDentryCalls)
		}
		if fs.childStatAtCalls != 0 {
			t.Errorf("fallback StatAt called %d times for ResolvedDentryStater child, want 0", fs.childStatAtCalls)
		}
	})
}

type fastStatCheckFS struct {
	stubLayerFS
	child            *fastStatStubDentry
	childStatAtCalls int
}

func (fs *fastStatCheckFS) GetDentryAt(_ context.Context, rp *vfs.ResolvingPath, _ vfs.GetDentryOptions) (*vfs.Dentry, error) {
	if !rp.Done() && rp.Component() == "fast" {
		rp.Advance()
		return &fs.child.vfsd, nil
	}
	return nil, linuxerr.ENOENT
}

func (fs *fastStatCheckFS) StatAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.StatOptions) (linux.Statx, error) {
	if rp.Start() == &fs.child.vfsd {
		fs.childStatAtCalls++
		return linux.Statx{}, linuxerr.EIO
	}
	return fs.stubLayerFS.StatAt(ctx, rp, opts)
}

func BenchmarkOverlayStatTmpfsUpper(b *testing.B) {
	env := newEROFSOverlayEnv(b)
	fd, err := env.vfsObj.OpenAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:  env.rootVD,
		Start: env.rootVD,
		Path:  fspath.Parse("upper"),
	}, &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
		Mode:  0644,
	})
	if err != nil {
		b.Fatalf("create upper: %v", err)
	}
	b.Cleanup(func() { fd.DecRef(env.ctx) })

	pop := vfs.PathOperation{Root: env.rootVD, Start: env.rootVD, Path: fspath.Parse("upper")}
	opts := vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := env.vfsObj.StatAt(env.ctx, env.creds, &pop, &opts); err != nil {
			b.Fatalf("StatAt: %v", err)
		}
	}
}

func BenchmarkOverlayStatEROFSLower(b *testing.B) {
	env := newEROFSOverlayEnv(b)
	fd, err := env.vfsObj.OpenAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:  env.rootVD,
		Start: env.rootVD,
		Path:  fspath.Parse("file"),
	}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		b.Fatalf("open file: %v", err)
	}
	b.Cleanup(func() { fd.DecRef(env.ctx) })

	pop := vfs.PathOperation{Root: env.rootVD, Start: env.rootVD, Path: fspath.Parse("file")}
	opts := vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := env.vfsObj.StatAt(env.ctx, env.creds, &pop, &opts); err != nil {
			b.Fatalf("StatAt: %v", err)
		}
	}
}

// BenchmarkOverlayStatEROFSLowerCold stats an unpinned lower EROFS file so
// each iteration resolves and looks up the overlay dentry from the lower layer.
func BenchmarkOverlayStatEROFSLowerCold(b *testing.B) {
	env := newEROFSOverlayEnv(b)
	pop := vfs.PathOperation{Root: env.rootVD, Start: env.rootVD, Path: fspath.Parse("file")}
	opts := vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := env.vfsObj.StatAt(env.ctx, env.creds, &pop, &opts); err != nil {
			b.Fatalf("StatAt: %v", err)
		}
	}
}
