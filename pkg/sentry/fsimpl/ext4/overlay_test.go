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

package ext4

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/overlay"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

func buildLowerLayer(t *testing.T, ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem) vfs.VirtualDentry {
	t.Helper()
	lowerMnt, err := vfsObj.MountDisconnected(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{})
	if err != nil {
		t.Fatalf("MountDisconnected(lower tmpfs): %v", err)
	}
	lowerVD := vfs.MakeVirtualDentry(lowerMnt, lowerMnt.Root())
	lowerVD.IncRef()
	lowerMnt.DecRef(ctx)

	writeFile := func(path, content string) {
		pop := &vfs.PathOperation{Root: lowerVD, Start: lowerVD, Path: fspath.Parse(path)}
		fd, err := vfsObj.OpenAt(ctx, creds, pop, &vfs.OpenOptions{
			Flags: linux.O_CREAT | linux.O_WRONLY,
			Mode:  0644,
		})
		if err != nil {
			t.Fatalf("lower OpenAt(%s): %v", path, err)
		}
		defer fd.DecRef(ctx)
		if _, err := fd.Write(ctx, usermem.BytesIOSequence([]byte(content)), vfs.WriteOptions{}); err != nil {
			t.Fatalf("lower Write(%s): %v", path, err)
		}
	}

	writeFile("base.txt", "immutable-lower")
	writeFile("to_delete.txt", "will-be-whited-out")
	if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{Root: lowerVD, Start: lowerVD, Path: fspath.Parse("dir")}, &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("lower MkdirAt(dir): %v", err)
	}
	writeFile("dir/old.txt", "hidden-by-opaque")
	return lowerVD
}

func mountOverlayWithExt4Upper(t *testing.T, imgPath string) (ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, mntns *vfs.MountNamespace, rootVD vfs.VirtualDentry, upperFS *filesystem, cleanup func()) {
	t.Helper()
	f, err := os.OpenFile(imgPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open upper image: %v", err)
	}
	ifd, err := unix.Dup(int(f.Fd()))
	f.Close()
	if err != nil {
		t.Fatalf("dup upper fd: %v", err)
	}

	baseCtx := contexttest.Context(t)
	mf := pgalloc.MemoryFileFromContext(baseCtx)
	creds = auth.NewRootCredentials(auth.NewRootUserNamespace())
	vfsObj = &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(baseCtx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, &tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(Name, &FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(overlay.Name, &overlay.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	lowerVD := buildLowerLayer(t, baseCtx, creds, vfsObj)

	upperMnt, err := vfsObj.MountDisconnected(baseCtx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data:          fmt.Sprintf("ifd=%d", ifd),
			InternalMount: true,
		},
	})
	if err != nil {
		t.Fatalf("MountDisconnected(upper ext4): %v", err)
	}
	upperVD := vfs.MakeVirtualDentry(upperMnt, upperMnt.Root())
	upperVD.IncRef()
	upperMnt.DecRef(baseCtx)
	upperFS = upperMnt.Filesystem().Impl().(*filesystem)

	mntns, err = vfsObj.NewMountNamespace(baseCtx, creds, "", overlay.Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: overlay.FilesystemOptions{
				UpperRoot:  upperVD,
				LowerRoots: []vfs.VirtualDentry{lowerVD},
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace(overlay): %v", err)
	}
	// overlay takes its own refs on upperVD and lowerVD.
	upperVD.DecRef(baseCtx)
	lowerVD.DecRef(baseCtx)

	rootVD = mntns.Root(baseCtx)
	ctx = vfs.WithMountNamespace(baseCtx, mntns)
	cleanup = func() {
		rootVD.DecRef(baseCtx)
		mntns.DecRef(baseCtx)
		vfsObj.Release(baseCtx)
		mf.Destroy()
	}
	return ctx, creds, vfsObj, mntns, rootVD, upperFS, cleanup
}

func readAllVFS(t *testing.T, ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, rootVD vfs.VirtualDentry, path string) string {
	t.Helper()
	pop := &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse(path)}
	fd, err := vfsObj.OpenAt(ctx, creds, pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt(%s): %v", path, err)
	}
	defer fd.DecRef(ctx)
	buf := make([]byte, 4096)
	n, err := fd.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
	if err != nil && err != io.EOF {
		t.Fatalf("Read(%s): %v", path, err)
	}
	return string(buf[:n])
}

func TestOverlayWithJournaledExt4UpperAndCrashRecovery(t *testing.T) {
	imgPath := createExt4Image(t)
	crashedPath := filepath.Join(t.TempDir(), "crashed_upper.ext4")

	// Phase 1: Mount gVisor overlayfs over (immutable lower, journaled ext4 upper).
	// Committed JBD2 transactions remain uncheckpointed until the journal ring
	// fills or unmount runs, so snapshotting the raw file before unmount
	// simulates a sudden SIGKILL before checkpoint.
	ctx, creds, vfsObj, _, rootVD, _, cleanup1 := mountOverlayWithExt4Upper(t, imgPath)

	pop := func(p string) *vfs.PathOperation {
		return &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse(p)}
	}

	// 1. Copy-up on append to lower file.
	fd, err := vfsObj.OpenAt(ctx, creds, pop("base.txt"), &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_APPEND})
	if err != nil {
		t.Fatalf("overlay OpenAt(base.txt, O_RDWR|O_APPEND): %v", err)
	}
	if _, err := fd.Write(ctx, usermem.BytesIOSequence([]byte("+copied-up")), vfs.WriteOptions{}); err != nil {
		t.Fatalf("overlay Write(base.txt): %v", err)
	}
	fd.DecRef(ctx)

	// 2. Delete lower file -> creates char(0,0) whiteout in ext4 upper.
	if err := vfsObj.UnlinkAt(ctx, creds, pop("to_delete.txt")); err != nil {
		t.Fatalf("overlay UnlinkAt(to_delete.txt): %v", err)
	}

	// 3. Replace lower dir -> creates opaque directory (trusted.overlay.opaque="y") in ext4 upper.
	if err := vfsObj.UnlinkAt(ctx, creds, pop("dir/old.txt")); err != nil {
		t.Fatalf("overlay UnlinkAt(dir/old.txt): %v", err)
	}
	if err := vfsObj.RmdirAt(ctx, creds, pop("dir")); err != nil {
		t.Fatalf("overlay RmdirAt(dir): %v", err)
	}
	if err := vfsObj.MkdirAt(ctx, creds, pop("dir"), &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("overlay MkdirAt(dir): %v", err)
	}
	newFD, err := vfsObj.OpenAt(ctx, creds, pop("dir/new.txt"), &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0644})
	if err != nil {
		t.Fatalf("overlay OpenAt(dir/new.txt): %v", err)
	}
	if _, err := newFD.Write(ctx, usermem.BytesIOSequence([]byte("opaque-dir-data")), vfs.WriteOptions{}); err != nil {
		t.Fatalf("overlay Write(dir/new.txt): %v", err)
	}
	newFD.DecRef(ctx)

	// Simulate sudden SIGKILL BEFORE unmount/checkpoint by snapshotting raw image bytes.
	crashedBytes, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatalf("snapshot crashed image: %v", err)
	}
	if err := os.WriteFile(crashedPath, crashedBytes, 0644); err != nil {
		t.Fatalf("write crashed image: %v", err)
	}
	cleanup1()

	// Phase 2: Mount a fresh overlay over the SAME immutable lower + CRASHED ext4 upper.
	// ext4.Open must replay the JBD2 journal automatically!
	ctx2, creds2, vfsObj2, _, rootVD2, upperFS2, cleanup2 := mountOverlayWithExt4Upper(t, crashedPath)
	if upperFS2.image.ReplayedTransactions() == 0 {
		t.Fatalf("expected JBD2 journal replay on crashed upper image, got 0 replayed txs")
	}
	t.Logf("Recovered overlay upper layer via JBD2 replay (%d transactions)", upperFS2.image.ReplayedTransactions())

	pop2 := func(p string) *vfs.PathOperation {
		return &vfs.PathOperation{Root: rootVD2, Start: rootVD2, Path: fspath.Parse(p)}
	}

	if got := readAllVFS(t, ctx2, creds2, vfsObj2, rootVD2, "base.txt"); got != "immutable-lower+copied-up" {
		t.Fatalf("recovered base.txt = %q, want %q", got, "immutable-lower+copied-up")
	}
	if _, err := vfsObj2.StatAt(ctx2, creds2, pop2("to_delete.txt"), &vfs.StatOptions{}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("recovered to_delete.txt stat = %v, want ENOENT (whiteout)", err)
	}
	if _, err := vfsObj2.StatAt(ctx2, creds2, pop2("dir/old.txt"), &vfs.StatOptions{}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("recovered dir/old.txt stat = %v, want ENOENT (opaque dir)", err)
	}
	if got := readAllVFS(t, ctx2, creds2, vfsObj2, rootVD2, "dir/new.txt"); got != "opaque-dir-data" {
		t.Fatalf("recovered dir/new.txt = %q, want %q", got, "opaque-dir-data")
	}

	cleanup2()

	// Phase 3: Verify host e2fsck -fn approves the recovered overlay upper ext4 image.
	runE2fsck(t, crashedPath)
}
