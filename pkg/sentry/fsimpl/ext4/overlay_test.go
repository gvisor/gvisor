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

func pathOp(rootVD vfs.VirtualDentry, p string) *vfs.PathOperation {
	return &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse(p)}
}

func writeLowerFile(t *testing.T, ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, lowerVD vfs.VirtualDentry, path, content string) {
	t.Helper()
	fd, err := vfsObj.OpenAt(ctx, creds, pathOp(lowerVD, path), &vfs.OpenOptions{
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

func buildLowerLayer(t *testing.T, ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem) vfs.VirtualDentry {
	t.Helper()
	lowerMnt, err := vfsObj.MountDisconnected(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{})
	if err != nil {
		t.Fatalf("MountDisconnected(lower tmpfs): %v", err)
	}
	lowerVD := vfs.MakeVirtualDentry(lowerMnt, lowerMnt.Root())
	lowerVD.IncRef()
	lowerMnt.DecRef(ctx)

	writeLowerFile(t, ctx, creds, vfsObj, lowerVD, "base.txt", "immutable-lower")
	writeLowerFile(t, ctx, creds, vfsObj, lowerVD, "to_delete.txt", "will-be-whited-out")
	if err := vfsObj.MkdirAt(ctx, creds, pathOp(lowerVD, "dir"), &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("lower MkdirAt(dir): %v", err)
	}
	writeLowerFile(t, ctx, creds, vfsObj, lowerVD, "dir/old.txt", "hidden-by-opaque")
	return lowerVD
}

type mountedOverlay struct {
	baseCtx context.Context
	ctx     context.Context
	creds   *auth.Credentials
	vfsObj  *vfs.VirtualFilesystem
	mntns   *vfs.MountNamespace
	rootVD  vfs.VirtualDentry
	upperFS *filesystem
	mf      *pgalloc.MemoryFile
}

func (m *mountedOverlay) pop(p string) *vfs.PathOperation {
	return pathOp(m.rootVD, p)
}

func (m *mountedOverlay) close() {
	m.rootVD.DecRef(m.baseCtx)
	m.mntns.DecRef(m.baseCtx)
	m.vfsObj.Release(m.baseCtx)
	m.mf.Destroy()
}

func mountOverlayWithExt4Upper(t *testing.T, imgPath string) *mountedOverlay {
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
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	vfsObj := &vfs.VirtualFilesystem{}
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
	upperFS := upperMnt.Filesystem().Impl().(*filesystem)

	mntns, err := vfsObj.NewMountNamespace(baseCtx, creds, "", overlay.Name, &vfs.MountOptions{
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

	rootVD := mntns.Root(baseCtx)
	ctx := vfs.WithMountNamespace(baseCtx, mntns)
	return &mountedOverlay{
		baseCtx: baseCtx,
		ctx:     ctx,
		creds:   creds,
		vfsObj:  vfsObj,
		mntns:   mntns,
		rootVD:  rootVD,
		upperFS: upperFS,
		mf:      mf,
	}
}

func readAllVFS(t *testing.T, ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, rootVD vfs.VirtualDentry, path string) string {
	t.Helper()
	fd, err := vfsObj.OpenAt(ctx, creds, pathOp(rootVD, path), &vfs.OpenOptions{Flags: linux.O_RDONLY})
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
	ovl1 := mountOverlayWithExt4Upper(t, imgPath)

	// 1. Copy-up on append to lower file.
	fd, err := ovl1.vfsObj.OpenAt(ovl1.ctx, ovl1.creds, ovl1.pop("base.txt"), &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_APPEND})
	if err != nil {
		t.Fatalf("overlay OpenAt(base.txt, O_RDWR|O_APPEND): %v", err)
	}
	if _, err := fd.Write(ovl1.ctx, usermem.BytesIOSequence([]byte("+copied-up")), vfs.WriteOptions{}); err != nil {
		t.Fatalf("overlay Write(base.txt): %v", err)
	}
	fd.DecRef(ovl1.ctx)

	// 2. Delete lower file -> creates char(0,0) whiteout in ext4 upper.
	if err := ovl1.vfsObj.UnlinkAt(ovl1.ctx, ovl1.creds, ovl1.pop("to_delete.txt")); err != nil {
		t.Fatalf("overlay UnlinkAt(to_delete.txt): %v", err)
	}

	// 3. Replace lower dir -> creates opaque directory (trusted.overlay.opaque="y") in ext4 upper.
	if err := ovl1.vfsObj.UnlinkAt(ovl1.ctx, ovl1.creds, ovl1.pop("dir/old.txt")); err != nil {
		t.Fatalf("overlay UnlinkAt(dir/old.txt): %v", err)
	}
	if err := ovl1.vfsObj.RmdirAt(ovl1.ctx, ovl1.creds, ovl1.pop("dir")); err != nil {
		t.Fatalf("overlay RmdirAt(dir): %v", err)
	}
	if err := ovl1.vfsObj.MkdirAt(ovl1.ctx, ovl1.creds, ovl1.pop("dir"), &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("overlay MkdirAt(dir): %v", err)
	}
	newFD, err := ovl1.vfsObj.OpenAt(ovl1.ctx, ovl1.creds, ovl1.pop("dir/new.txt"), &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0644})
	if err != nil {
		t.Fatalf("overlay OpenAt(dir/new.txt): %v", err)
	}
	if _, err := newFD.Write(ovl1.ctx, usermem.BytesIOSequence([]byte("opaque-dir-data")), vfs.WriteOptions{}); err != nil {
		t.Fatalf("overlay Write(dir/new.txt): %v", err)
	}
	newFD.DecRef(ovl1.ctx)

	// Simulate sudden SIGKILL BEFORE unmount/checkpoint by snapshotting raw image bytes.
	crashedBytes, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatalf("snapshot crashed image: %v", err)
	}
	if err := os.WriteFile(crashedPath, crashedBytes, 0644); err != nil {
		t.Fatalf("write crashed image: %v", err)
	}
	ovl1.close()

	// Phase 2: Mount a fresh overlay over the SAME immutable lower + CRASHED ext4 upper.
	// ext4.Open must replay the JBD2 journal automatically!
	ovl2 := mountOverlayWithExt4Upper(t, crashedPath)
	if ovl2.upperFS.image.ReplayedTransactions() == 0 {
		t.Fatalf("expected JBD2 journal replay on crashed upper image, got 0 replayed txs")
	}
	t.Logf("Recovered overlay upper layer via JBD2 replay (%d transactions)", ovl2.upperFS.image.ReplayedTransactions())

	if got := readAllVFS(t, ovl2.ctx, ovl2.creds, ovl2.vfsObj, ovl2.rootVD, "base.txt"); got != "immutable-lower+copied-up" {
		t.Fatalf("recovered base.txt = %q, want %q", got, "immutable-lower+copied-up")
	}
	if _, err := ovl2.vfsObj.StatAt(ovl2.ctx, ovl2.creds, ovl2.pop("to_delete.txt"), &vfs.StatOptions{}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("recovered to_delete.txt stat = %v, want ENOENT (whiteout)", err)
	}
	if _, err := ovl2.vfsObj.StatAt(ovl2.ctx, ovl2.creds, ovl2.pop("dir/old.txt"), &vfs.StatOptions{}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("recovered dir/old.txt stat = %v, want ENOENT (opaque dir)", err)
	}
	if got := readAllVFS(t, ovl2.ctx, ovl2.creds, ovl2.vfsObj, ovl2.rootVD, "dir/new.txt"); got != "opaque-dir-data" {
		t.Fatalf("recovered dir/new.txt = %q, want %q", got, "opaque-dir-data")
	}

	ovl2.close()

	// Phase 3: Verify host e2fsck -fn approves the recovered overlay upper ext4 image.
	runE2fsck(t, crashedPath)
}

