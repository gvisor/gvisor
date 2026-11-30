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
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

func findTool(t *testing.T, name string) string {
	t.Helper()
	for _, candidate := range []string{"/usr/sbin/" + name, "/sbin/" + name, name} {
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	t.Skipf("%s not found in environment", name)
	return ""
}

func createExt4Image(t *testing.T) string {
	t.Helper()
	mkfs := findTool(t, "mkfs.ext4")
	imgPath := filepath.Join(t.TempDir(), "vfs.ext4")
	cmd := exec.Command(mkfs, "-q", "-b", "4096", imgPath, "16M")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("mkfs.ext4 failed: %v\n%s", err, out)
	}
	return imgPath
}

func runE2fsck(t *testing.T, imgPath string) {
	t.Helper()
	fsck := findTool(t, "e2fsck")
	cmd := exec.Command(fsck, "-fn", imgPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("e2fsck -fn failed: %v\n%s", err, out)
	}
}

type mountedExt4 struct {
	ctx    context.Context
	creds  *auth.Credentials
	vfsObj *vfs.VirtualFilesystem
	mntns  *vfs.MountNamespace
	rootVD vfs.VirtualDentry
	mf     *pgalloc.MemoryFile
}

func mountExt4(t *testing.T, imgPath string, readOnly bool) *mountedExt4 {
	t.Helper()
	flags := os.O_RDWR
	mopt := ""
	if readOnly {
		flags = os.O_RDONLY
		mopt = ",ro"
	}
	f, err := os.OpenFile(imgPath, flags, 0)
	if err != nil {
		t.Fatalf("open image: %v", err)
	}
	ifd, err := unix.Dup(int(f.Fd()))
	f.Close()
	if err != nil {
		t.Fatalf("dup image fd: %v", err)
	}

	ctx := contexttest.Context(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType(Name, &FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
		ReadOnly: readOnly,
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data: fmt.Sprintf("ifd=%d%s", ifd, mopt),
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	rootVD := mntns.Root(ctx)
	return &mountedExt4{
		ctx:    ctx,
		creds:  creds,
		vfsObj: vfsObj,
		mntns:  mntns,
		rootVD: rootVD,
		mf:     mf,
	}
}

func (m *mountedExt4) close() {
	m.rootVD.DecRef(m.ctx)
	m.mntns.DecRef(m.ctx)
	m.vfsObj.Release(m.ctx)
	m.mf.Destroy()
}

func (m *mountedExt4) pop(path string) *vfs.PathOperation {
	return &vfs.PathOperation{
		Root:  m.rootVD,
		Start: m.rootVD,
		Path:  fspath.Parse(path),
	}
}

func TestVFSExt4EndToEnd(t *testing.T) {
	imgPath := createExt4Image(t)

	// Phase 1: Mount RW and exercise POSIX operations through VFS2.
	m := mountExt4(t, imgPath, false)
	ctx := vfs.WithMountNamespace(m.ctx, m.mntns)

	// Mkdir + Create + Write + Read.
	if err := m.vfsObj.MkdirAt(ctx, m.creds, m.pop("work"), &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("MkdirAt(work): %v", err)
	}
	fd, err := m.vfsObj.OpenAt(ctx, m.creds, m.pop("work/data.txt"), &vfs.OpenOptions{
		Flags: linux.O_CREAT | linux.O_RDWR,
		Mode:  0644,
	})
	if err != nil {
		t.Fatalf("OpenAt(work/data.txt): %v", err)
	}
	want := bytes.Repeat([]byte("hello-gvisor-ext4!"), 400) // 7200 bytes (>1 page)
	n, err := fd.Write(ctx, usermem.BytesIOSequence(want), vfs.WriteOptions{})
	if err != nil || n != int64(len(want)) {
		t.Fatalf("Write: n=%d err=%v", n, err)
	}

	// Test page-cached MAP_SHARED Translate + write + Sync!
	r := memmap.MappableRange{Start: 0, End: hostarch.PageSize}
	ino := fd.Dentry().Impl().(*dentry).inode
	ts, err := ino.Translate(ctx, r, r, hostarch.ReadWrite)
	if err != nil {
		t.Fatalf("Translate(RW): %v", err)
	}
	if err := memmap.CheckTranslateResult(r, r, hostarch.ReadWrite, ts, err); err != nil {
		t.Fatalf("CheckTranslateResult: %v", err)
	}
	// Mutate first 5 bytes directly through the mapped MemoryFile page.
	ims, err := ts[0].File.MapInternal(memmap.FileRange{Start: ts[0].Offset, End: ts[0].Offset + hostarch.PageSize}, hostarch.ReadWrite)
	if err != nil {
		t.Fatalf("MapInternal: %v", err)
	}
	patch := []byte("HELLO")
	copy(ims.Head().ToSlice()[:len(patch)], patch)
	copy(want[:len(patch)], patch)

	if err := fd.Sync(ctx); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	got := make([]byte, len(want))
	rn, err := fd.PRead(ctx, usermem.BytesIOSequence(got), 0, vfs.ReadOptions{})
	if (err != nil && err != io.EOF) || rn != int64(len(want)) || !bytes.Equal(got, want) {
		t.Fatalf("PRead after mmap write + Sync mismatch: rn=%d err=%v prefix=%q", rn, err, got[:10])
	}
	fd.DecRef(ctx)

	// Open-unlinked file semantics: unlink while open, still readable until closed.
	unlinkedFD, err := m.vfsObj.OpenAt(ctx, m.creds, m.pop("work/ephemeral.txt"), &vfs.OpenOptions{
		Flags: linux.O_CREAT | linux.O_RDWR,
		Mode:  0600,
	})
	if err != nil {
		t.Fatalf("OpenAt(ephemeral): %v", err)
	}
	if _, err := unlinkedFD.Write(ctx, usermem.BytesIOSequence([]byte("still-alive")), vfs.WriteOptions{}); err != nil {
		t.Fatalf("Write(ephemeral): %v", err)
	}
	if err := m.vfsObj.UnlinkAt(ctx, m.creds, m.pop("work/ephemeral.txt")); err != nil {
		t.Fatalf("UnlinkAt(ephemeral): %v", err)
	}
	ephBuf := make([]byte, 11)
	if rn, err := unlinkedFD.PRead(ctx, usermem.BytesIOSequence(ephBuf), 0, vfs.ReadOptions{}); err != nil || string(ephBuf[:rn]) != "still-alive" {
		t.Fatalf("PRead(open-unlinked): got %q err=%v", ephBuf[:rn], err)
	}
	unlinkedFD.DecRef(ctx) // releases last ref -> frees on-disk inode!

	// Symlink, Hard link, Rename, SetStat, StatFS.
	if err := m.vfsObj.SymlinkAt(ctx, m.creds, m.pop("work/sym"), "data.txt"); err != nil {
		t.Fatalf("SymlinkAt: %v", err)
	}
	if target, err := m.vfsObj.ReadlinkAt(ctx, m.creds, m.pop("work/sym")); err != nil || target != "data.txt" {
		t.Fatalf("ReadlinkAt = (%q, %v)", target, err)
	}
	if err := m.vfsObj.LinkAt(ctx, m.creds, m.pop("work/data.txt"), m.pop("work/hard.txt")); err != nil {
		t.Fatalf("LinkAt: %v", err)
	}
	if err := m.vfsObj.RenameAt(ctx, m.creds, m.pop("work/hard.txt"), m.pop("renamed.txt"), &vfs.RenameOptions{}); err != nil {
		t.Fatalf("RenameAt: %v", err)
	}
	if err := m.vfsObj.SetStatAt(ctx, m.creds, m.pop("renamed.txt"), &vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0600},
	}); err != nil {
		t.Fatalf("SetStatAt: %v", err)
	}
	stfs, err := m.vfsObj.StatFSAt(ctx, m.creds, m.pop("/"))
	if err != nil || stfs.Type != linux.EXT_SUPER_MAGIC {
		t.Fatalf("StatFSAt = (%+v, %v)", stfs, err)
	}

	m.close()

	// Phase 2: Validate the persisted image with host e2fsck!
	runE2fsck(t, imgPath)

	// Phase 3: Remount read-only, verify persisted data, and verify EROFS on writes.
	mRO := mountExt4(t, imgPath, true)
	defer mRO.close()
	ctxRO := vfs.WithMountNamespace(mRO.ctx, mRO.mntns)

	roFD, err := mRO.vfsObj.OpenAt(ctxRO, mRO.creds, mRO.pop("renamed.txt"), &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("RO OpenAt(renamed.txt): %v", err)
	}
	defer roFD.DecRef(ctxRO)

	st, err := roFD.Stat(ctxRO, vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil {
		t.Fatalf("RO Stat: %v", err)
	}
	if st.Mode&0777 != 0600 || st.Size != uint64(len(want)) || st.Nlink != 2 {
		t.Fatalf("RO Stat unexpected: mode=%#o size=%d nlink=%d", st.Mode, st.Size, st.Nlink)
	}

	roBuf := make([]byte, len(want))
	rn, err = roFD.PRead(ctxRO, usermem.BytesIOSequence(roBuf), 0, vfs.ReadOptions{})
	if (err != nil && err != io.EOF) || rn != int64(len(want)) || !bytes.Equal(roBuf, want) {
		t.Fatalf("RO PRead mismatch: rn=%d err=%v", rn, err)
	}

	if err := mRO.vfsObj.MkdirAt(ctxRO, mRO.creds, mRO.pop("should-fail"), &vfs.MkdirOptions{Mode: 0755}); !linuxerr.Equals(linuxerr.EROFS, err) {
		t.Fatalf("RO MkdirAt = %v, want EROFS", err)
	}
}

func TestPageCacheCoherenceAndBoundedEviction(t *testing.T) {
	imgPath := createExt4Image(t)

	// Mount with batched commit mode and a tiny 4-page (16 KiB) page cache cap.
	f, err := os.OpenFile(imgPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	ifd, err := unix.Dup(int(f.Fd()))
	f.Close()
	if err != nil {
		t.Fatalf("dup: %v", err)
	}

	ctx := contexttest.Context(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType(Name, &FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data: fmt.Sprintf("ifd=%d,commit=batched,sync=nofsync,page_cache_pages=4", ifd),
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	rootVD := mntns.Root(ctx)
	fs := rootVD.Mount().Filesystem().Impl().(*filesystem)
	mctx := vfs.WithMountNamespace(ctx, mntns)

	pop := func(p string) *vfs.PathOperation {
		return &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse(p)}
	}

	// 1. Coherence: PWrite -> mmap Translate sees bytes WITHOUT Sync;
	//    mmap MapInternal write -> PRead sees bytes WITHOUT Sync!
	fd, err := vfsObj.OpenAt(mctx, creds, pop("coherent.bin"), &vfs.OpenOptions{
		Flags: linux.O_CREAT | linux.O_RDWR,
		Mode:  0644,
	})
	if err != nil {
		t.Fatalf("OpenAt(coherent.bin): %v", err)
	}
	initData := bytes.Repeat([]byte("abcd"), 1024) // 4 KiB
	if _, err := fd.PWrite(mctx, usermem.BytesIOSequence(initData), 0, vfs.WriteOptions{}); err != nil {
		t.Fatalf("PWrite: %v", err)
	}
	ino := fd.Dentry().Impl().(*dentry).inode
	r := memmap.MappableRange{Start: 0, End: hostarch.PageSize}
	ts, err := ino.Translate(mctx, r, r, hostarch.ReadWrite)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	ims, err := ts[0].File.MapInternal(memmap.FileRange{Start: ts[0].Offset, End: ts[0].Offset + hostarch.PageSize}, hostarch.ReadWrite)
	if err != nil {
		t.Fatalf("MapInternal: %v", err)
	}
	if !bytes.Equal(ims.Head().ToSlice()[:8], []byte("abcdabcd")) {
		t.Fatalf("mmap did not see un-synced PWrite bytes: got %q", ims.Head().ToSlice()[:8])
	}
	copy(ims.Head().ToSlice()[:8], []byte("WXYZ1234"))
	readBack := make([]byte, 8)
	if _, err := fd.PRead(mctx, usermem.BytesIOSequence(readBack), 0, vfs.ReadOptions{}); err != nil {
		t.Fatalf("PRead: %v", err)
	}
	if string(readBack) != "WXYZ1234" {
		t.Fatalf("PRead did not see un-synced mmap write: got %q", readBack)
	}
	fd.DecRef(mctx)

	// 2. Bounded eviction: write 10 files x 16 KiB (= 40 pages > 4-page cap).
	for i := 0; i < 10; i++ {
		name := fmt.Sprintf("evict-%d.bin", i)
		ffd, err := vfsObj.OpenAt(mctx, creds, pop(name), &vfs.OpenOptions{
			Flags: linux.O_CREAT | linux.O_RDWR,
			Mode:  0644,
		})
		if err != nil {
			t.Fatalf("OpenAt(%s): %v", name, err)
		}
		payload := bytes.Repeat([]byte{byte('A' + i)}, 16*1024)
		if _, err := ffd.PWrite(mctx, usermem.BytesIOSequence(payload), 0, vfs.WriteOptions{}); err != nil {
			t.Fatalf("PWrite(%s): %v", name, err)
		}
		ffd.DecRef(mctx)
	}

	// Verify eviction kept cached pages bounded well below the 40 written pages.
	if got := fs.cachedPages.Load(); got > 8 {
		t.Fatalf("cachedPages = %d, expected bounded eviction (<= 8)", got)
	}

	rootVD.DecRef(ctx)
	mntns.DecRef(ctx)
	vfsObj.Release(ctx)
	mf.Destroy()

	// Verify image passes e2fsck -fn and all 10 files persisted accurately!
	runE2fsck(t, imgPath)

	mRO := mountExt4(t, imgPath, true)
	defer mRO.close()
	ctxRO := vfs.WithMountNamespace(mRO.ctx, mRO.mntns)
	for i := 0; i < 10; i++ {
		name := fmt.Sprintf("evict-%d.bin", i)
		rfd, err := mRO.vfsObj.OpenAt(ctxRO, mRO.creds, mRO.pop(name), &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("RO OpenAt(%s): %v", name, err)
		}
		got := make([]byte, 16*1024)
		n, err := rfd.PRead(ctxRO, usermem.BytesIOSequence(got), 0, vfs.ReadOptions{})
		rfd.DecRef(ctxRO)
		want := bytes.Repeat([]byte{byte('A' + i)}, 16*1024)
		if (err != nil && err != io.EOF) || n != int64(len(want)) || !bytes.Equal(got, want) {
			t.Fatalf("RO verify %s failed: n=%d err=%v", name, n, err)
		}
	}
}
