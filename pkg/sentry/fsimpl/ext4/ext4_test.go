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
	"errors"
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
	ext4pkg "gvisor.dev/gvisor/pkg/ext4"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/checkpoint"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/socket/unix/transport"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
)

func createExt4Image(t *testing.T) string {
	t.Helper()
	imgPath := filepath.Join(t.TempDir(), "vfs.ext4")
	f, err := os.OpenFile(imgPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatalf("create %s: %v", imgPath, err)
	}
	defer f.Close()
	if err := ext4pkg.FormatFile(f, ext4pkg.FormatOptions{SizeBytes: 16 * 1024 * 1024}); err != nil {
		t.Fatalf("ext4.FormatFile: %v", err)
	}
	return imgPath
}

func runE2fsck(t *testing.T, imgPath string) {
	t.Helper()
	var fsck string
	for _, candidate := range []string{"/usr/sbin/e2fsck", "/sbin/e2fsck", "e2fsck"} {
		if path, err := exec.LookPath(candidate); err == nil {
			fsck = path
			break
		}
	}
	if fsck == "" {
		return
	}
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
	return mountExt4WithOpts(t, imgPath, readOnly, "")
}

func mountExt4WithOpts(t *testing.T, imgPath string, readOnly bool, extraMopts string) *mountedExt4 {
	t.Helper()
	flags := os.O_RDWR
	mopt := ""
	if readOnly {
		flags = os.O_RDONLY
		mopt = ",ro"
	}
	if extraMopts != "" {
		mopt += "," + extraMopts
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

	ctx := contexttest.RootContext(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	creds := auth.CredentialsFromContext(ctx)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType(Name, &FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
		ReadOnly: readOnly,
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data:          fmt.Sprintf("ifd=%d%s", ifd, mopt),
			InternalMount: true,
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
	r := memmap.MappableRange{Start: 0, End: uint64(hostarch.PageSize)}
	ino := fd.Dentry().Impl().(*dentry).inode
	ts, err := ino.Translate(ctx, r, r, hostarch.ReadWrite)
	if err != nil {
		t.Fatalf("Translate(RW): %v", err)
	}
	if err := memmap.CheckTranslateResult(r, r, hostarch.ReadWrite, ts, err); err != nil {
		t.Fatalf("CheckTranslateResult: %v", err)
	}
	// Mutate first 5 bytes directly through the mapped MemoryFile page.
	ims, err := ts[0].File.MapInternal(memmap.FileRange{Start: ts[0].Offset, End: ts[0].Offset + uint64(hostarch.PageSize)}, hostarch.ReadWrite)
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

	ctx := contexttest.RootContext(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	creds := auth.CredentialsFromContext(ctx)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType(Name, &FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data:          fmt.Sprintf("ifd=%d,commit=batched,sync=nofsync,page_cache_pages=4", ifd),
			InternalMount: true,
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	rootVD := mntns.Root(ctx)
	fs := rootVD.Mount().Filesystem().Impl().(*filesystem)
	mctx := vfs.WithMountNamespace(ctx, mntns)

	// 1. Coherence: PWrite -> mmap Translate sees bytes WITHOUT Sync;
	//    mmap MapInternal write -> PRead sees bytes WITHOUT Sync!
	fd, err := vfsObj.OpenAt(mctx, creds, pathOp(rootVD, "coherent.bin"), &vfs.OpenOptions{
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
	r := memmap.MappableRange{Start: 0, End: uint64(hostarch.PageSize)}
	ts, err := ino.Translate(mctx, r, r, hostarch.ReadWrite)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	ims, err := ts[0].File.MapInternal(memmap.FileRange{Start: ts[0].Offset, End: ts[0].Offset + uint64(hostarch.PageSize)}, hostarch.ReadWrite)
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
		ffd, err := vfsObj.OpenAt(mctx, creds, pathOp(rootVD, name), &vfs.OpenOptions{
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

func TestSecurityAndCoherenceRegressions(t *testing.T) {
	imgPath := createExt4Image(t)
	m := mountExt4(t, imgPath, false)
	defer m.close()
	ctx := vfs.WithMountNamespace(m.ctx, m.mntns)

	// Make root world-writable sticky directory (01777) for sticky-bit tests.
	if err := m.vfsObj.SetStatAt(ctx, m.creds, m.pop("/"), &vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 01777},
	}); err != nil {
		t.Fatalf("chmod root 01777: %v", err)
	}

	userNS := m.creds.UserNamespace
	unprivA := auth.NewUserCredentials(1000, 1000, nil, nil, userNS)
	unprivB := auth.NewUserCredentials(2000, 2000, nil, nil, userNS)

	// 1. Unprivileged user cannot set security.capability xattr (CAP_SETFCAP check).
	fdA, err := m.vfsObj.OpenAt(ctx, unprivA, m.pop("owned_by_a"), &vfs.OpenOptions{
		Flags: linux.O_CREAT | linux.O_RDWR,
		Mode:  0755,
	})
	if err != nil {
		t.Fatalf("OpenAt(owned_by_a): %v", err)
	}
	// Construct a valid VFS_CAP_REVISION_2 payload (magic = 0x02000001 LE).
	fakeCapBytes := make([]byte, 20)
	fakeCapBytes[0] = 0x01
	fakeCapBytes[3] = 0x02
	fakeCap := string(fakeCapBytes)
	if err := m.vfsObj.SetXattrAt(ctx, unprivA, m.pop("owned_by_a"), &vfs.SetXattrOptions{
		Name:  linux.XATTR_SECURITY_CAPABILITY,
		Value: fakeCap,
	}); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Fatalf("unpriv SetXattrAt(security.capability) = %v, want EPERM", err)
	}
	if err := fdA.SetXattr(auth.ContextWithCredentials(ctx, unprivA), &vfs.SetXattrOptions{
		Name:  linux.XATTR_SECURITY_CAPABILITY,
		Value: fakeCap,
	}); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Fatalf("unpriv fsetxattr(security.capability) = %v, want EPERM", err)
	}

	// 2. Unprivileged owner setting S_ISGID on file owned by another group has S_ISGID stripped.
	if err := m.vfsObj.SetStatAt(ctx, m.creds, m.pop("owned_by_a"), &vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_GID, GID: 0},
	}); err != nil {
		t.Fatalf("chown gid=0: %v", err)
	}
	if err := m.vfsObj.SetStatAt(ctx, unprivA, m.pop("owned_by_a"), &vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 02755},
	}); err != nil {
		t.Fatalf("unpriv chmod 02755: %v", err)
	}
	st, err := m.vfsObj.StatAt(ctx, m.creds, m.pop("owned_by_a"), &vfs.StatOptions{Mask: linux.STATX_MODE})
	if err != nil {
		t.Fatalf("StatAt: %v", err)
	}
	if st.Mode&linux.S_ISGID != 0 {
		t.Fatalf("S_ISGID was NOT stripped on unprivileged chmod (mode=%#o)", st.Mode)
	}

	// 3. Sticky bit prevents user B from unlinking or renaming user A's file.
	if err := m.vfsObj.UnlinkAt(ctx, unprivB, m.pop("owned_by_a")); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Fatalf("unprivB UnlinkAt in sticky dir = %v, want EPERM", err)
	}
	if err := m.vfsObj.RenameAt(ctx, unprivB, m.pop("owned_by_a"), m.pop("stolen"), &vfs.RenameOptions{}); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Fatalf("unprivB RenameAt in sticky dir = %v, want EPERM", err)
	}

	// 4. Buffered write must NOT be truncated by SetXattr/LinkAt refreshing metadata.
	if _, err := fdA.PWrite(ctx, usermem.BytesIOSequence([]byte("buffered-bytes")), 0, vfs.WriteOptions{}); err != nil {
		t.Fatalf("PWrite: %v", err)
	}
	if err := m.vfsObj.SetXattrAt(ctx, unprivA, m.pop("owned_by_a"), &vfs.SetXattrOptions{
		Name:  "user.k",
		Value: "v",
	}); err != nil {
		t.Fatalf("SetXattrAt(user.k): %v", err)
	}
	if err := fdA.Sync(ctx); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	gotBuf := make([]byte, 32)
	n, err := fdA.PRead(ctx, usermem.BytesIOSequence(gotBuf), 0, vfs.ReadOptions{})
	if (err != nil && err != io.EOF) || string(gotBuf[:n]) != "buffered-bytes" {
		t.Fatalf("buffered data lost after SetXattr: got %q err=%v", gotBuf[:n], err)
	}
	fdA.DecRef(ctx)

	// 5. InternalMount is required by GetFilesystem.
	if _, _, err := (FilesystemType{}).GetFilesystem(ctx, m.vfsObj, m.creds, "", vfs.GetFilesystemOptions{
		Data: "ifd=0",
	}); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Fatalf("non-InternalMount GetFilesystem = %v, want EPERM", err)
	}
}

func TestMultiBlockDirectoryStatAndDirtyAtimeFlush(t *testing.T) {
	imgPath := createExt4Image(t)

	m := mountExt4(t, imgPath, false)
	ctx := m.ctx
	if err := m.vfsObj.MkdirAt(ctx, m.creds, m.pop("bigdir"), &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("MkdirAt(bigdir): %v", err)
	}
	// Create enough entries to force bigdir to allocate a second 4 KiB block.
	for i := 0; i < 200; i++ {
		name := fmt.Sprintf("bigdir/entry-%04d-padding-filename", i)
		fd, err := m.vfsObj.OpenAt(ctx, m.creds, m.pop(name), &vfs.OpenOptions{
			Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
			Mode:  0644,
		})
		if err != nil {
			t.Fatalf("OpenAt(%s): %v", name, err)
		}
		fd.DecRef(ctx)
	}
	// Verify cached stat reflects the grown multi-block directory immediately.
	st, err := m.vfsObj.StatAt(ctx, m.creds, m.pop("bigdir"), &vfs.StatOptions{Mask: linux.STATX_SIZE | linux.STATX_BLOCKS})
	if err != nil {
		t.Fatalf("StatAt(bigdir): %v", err)
	}
	if st.Size < 8192 {
		t.Fatalf("grown dir st_size = %d, want >= 8192", st.Size)
	}
	if st.Blocks < 16 {
		t.Fatalf("grown dir st_blocks = %d, want >= 16", st.Blocks)
	}

	// Verify syncDirtyPages persists dirtyAtime when a file is written then read
	// before close/remount.
	fd, err := m.vfsObj.OpenAt(ctx, m.creds, m.pop("atime_file"), &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
		Mode:  0644,
	})
	if err != nil {
		t.Fatalf("OpenAt(atime_file): %v", err)
	}
	if _, err := fd.PWrite(ctx, usermem.BytesIOSequence([]byte("hello-atime")), 0, vfs.WriteOptions{}); err != nil {
		t.Fatalf("PWrite: %v", err)
	}
	// Set an explicit older atime via SetStat, then read to dirty atime again.
	oldAtime := linux.StatxTimestamp{Sec: 1700000000, Nsec: 0}
	if err := fd.SetStat(ctx, vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_ATIME, Atime: oldAtime},
	}); err != nil {
		t.Fatalf("SetStat(old atime): %v", err)
	}
	buf := make([]byte, 16)
	if _, err := fd.PRead(ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{}); err != nil && err != io.EOF {
		t.Fatalf("PRead: %v", err)
	}
	stBefore, err := fd.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_ATIME})
	if err != nil {
		t.Fatalf("Stat before close: %v", err)
	}
	if stBefore.Atime.Sec == oldAtime.Sec {
		t.Fatalf("expected PRead to update atime from %d", oldAtime.Sec)
	}
	fd.DecRef(ctx)
	m.close()

	// Remount and confirm the updated atime persisted on disk.
	m2 := mountExt4(t, imgPath, false)
	defer m2.close()
	stAfter, err := m2.vfsObj.StatAt(m2.ctx, m2.creds, m2.pop("atime_file"), &vfs.StatOptions{Mask: linux.STATX_ATIME})
	if err != nil {
		t.Fatalf("StatAt after remount: %v", err)
	}
	if stAfter.Atime.Sec != stBefore.Atime.Sec {
		t.Fatalf("atime after remount = %d, want %d", stAfter.Atime.Sec, stBefore.Atime.Sec)
	}
}

type stubBoundEndpoint struct {
	transport.BoundEndpoint
}

func TestDentryCacheLRUEvictionAndDrain(t *testing.T) {
	imgPath := createExt4Image(t)
	m := mountExt4WithOpts(t, imgPath, false, "dentry_cache_size=8")
	defer m.close()
	ctx := vfs.WithMountNamespace(m.ctx, m.mntns)
	fs := m.rootVD.Mount().Filesystem().Impl().(*filesystem)

	if err := m.vfsObj.MkdirAt(ctx, m.creds, m.pop("a"), &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("MkdirAt(a): %v", err)
	}
	if err := m.vfsObj.MkdirAt(ctx, m.creds, m.pop("a/b"), &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("MkdirAt(a/b): %v", err)
	}
	// Create a bound Unix domain socket; its in-memory BoundEndpoint must never
	// be evicted by LRU pressure or DrainDentryCache.
	sockEP := &stubBoundEndpoint{}
	if err := m.vfsObj.MknodAt(ctx, m.creds, m.pop("a/b/service.sock"), &vfs.MknodOptions{
		Mode:     linux.S_IFSOCK | 0755,
		Endpoint: sockEP,
	}); err != nil {
		t.Fatalf("MknodAt(service.sock): %v", err)
	}
	// Pin one file with an open FD so it (and its ancestor chain a, a/b) cannot be evicted.
	pinnedFD, err := m.vfsObj.OpenAt(ctx, m.creds, m.pop("a/b/pinned"), &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
		Mode:  0644,
	})
	if err != nil {
		t.Fatalf("OpenAt(pinned): %v", err)
	}
	if _, err := pinnedFD.PWrite(ctx, usermem.BytesIOSequence([]byte("pinned-data")), 0, vfs.WriteOptions{}); err != nil {
		t.Fatalf("PWrite(pinned): %v", err)
	}

	const totalFiles = 40
	for i := 0; i < totalFiles; i++ {
		name := fmt.Sprintf("a/b/f-%02d", i)
		fd, err := m.vfsObj.OpenAt(ctx, m.creds, m.pop(name), &vfs.OpenOptions{
			Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
			Mode:  0644,
		})
		if err != nil {
			t.Fatalf("OpenAt(%s): %v", name, err)
		}
		payload := fmt.Sprintf("payload-%02d", i)
		if _, err := fd.PWrite(ctx, usermem.BytesIOSequence([]byte(payload)), 0, vfs.WriteOptions{}); err != nil {
			fd.DecRef(ctx)
			t.Fatalf("PWrite(%s): %v", name, err)
		}
		fd.DecRef(ctx)
	}

	fs.mu.Lock()
	lruBeforeDrain := fs.lruCount
	fs.mu.Unlock()
	// Bound is 8; allow +1 for the just-inserted kept entry.
	if lruBeforeDrain > 9 {
		t.Fatalf("LRU dentry cache exceeded bound: lruCount=%d, want <= 9", lruBeforeDrain)
	}

	// DrainDentryCache must evict all unpinned entries while keeping pinned chain
	// (a, a/b, pinned) AND the bound socket (service.sock).
	if err := fs.DrainDentryCache(ctx); err != nil {
		t.Fatalf("DrainDentryCache: %v", err)
	}
	fs.mu.Lock()
	lruWithPinned := fs.lruCount
	fs.mu.Unlock()
	if lruWithPinned != 4 {
		t.Fatalf("lruCount after drain with pinned FD + bound socket = %d, want 4 (a, a/b, pinned, service.sock)", lruWithPinned)
	}

	// Bound socket endpoint must still be reachable after LRU churn and drain.
	gotEP, err := m.vfsObj.BoundEndpointAt(ctx, m.creds, m.pop("a/b/service.sock"), &vfs.BoundEndpointOptions{})
	if err != nil || gotEP != sockEP {
		t.Fatalf("BoundEndpointAt(service.sock) = (%v, %v), want (%v, nil)", gotEP, err, sockEP)
	}

	// Close the pinned FD and unlink the socket, then drain again: all non-root
	// dentries must be evicted bottom-up.
	pinnedFD.DecRef(ctx)
	if err := m.vfsObj.UnlinkAt(ctx, m.creds, m.pop("a/b/service.sock")); err != nil {
		t.Fatalf("UnlinkAt(service.sock): %v", err)
	}
	if err := fs.DrainDentryCache(ctx); err != nil {
		t.Fatalf("DrainDentryCache (all unpinned): %v", err)
	}
	fs.mu.Lock()
	lruEmpty := fs.lruCount
	rootChildren := len(fs.root.childMap)
	fs.mu.Unlock()
	if lruEmpty != 0 || rootChildren != 0 {
		t.Fatalf("expected empty dentry cache after drain, got lruCount=%d rootChildren=%d", lruEmpty, rootChildren)
	}

	// Re-lookup an evicted file from disk and confirm its data is intact.
	fd, err := m.vfsObj.OpenAt(ctx, m.creds, m.pop("a/b/f-00"), &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("re-open a/b/f-00: %v", err)
	}
	buf := make([]byte, 32)
	n, err := fd.PRead(ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{})
	fd.DecRef(ctx)
	if err != nil && err != io.EOF {
		t.Fatalf("re-read a/b/f-00: %v", err)
	}
	if string(buf[:n]) != "payload-00" {
		t.Fatalf("re-read a/b/f-00 = %q, want %q", string(buf[:n]), "payload-00")
	}
}

type vfsNamespaceWorker struct {
	m     *mountedExt4
	ctx   context.Context
	id    int
	iters int
	wg    *sync.WaitGroup
	errCh chan<- error
}

func (w *vfsNamespaceWorker) run() {
	defer w.wg.Done()
	payload := bytes.Repeat([]byte{byte('A' + w.id)}, 512)
	buf := make([]byte, 512)
	for i := 0; i < w.iters; i++ {
		priv := fmt.Sprintf("c%d/w%d_%02d", i%2, w.id, i%8)
		shared := fmt.Sprintf("c%d/shared_%d", (i+1)%2, i%4)

		fd, err := w.m.vfsObj.OpenAt(w.ctx, w.m.creds, w.m.pop(priv), &vfs.OpenOptions{
			Flags: linux.O_RDWR | linux.O_CREAT | linux.O_TRUNC,
			Mode:  0o644,
		})
		if err != nil {
			w.errCh <- fmt.Errorf("worker %d OpenAt(%s): %v", w.id, priv, err)
			return
		}
		if _, err := fd.PWrite(w.ctx, usermem.BytesIOSequence(payload), 0, vfs.WriteOptions{}); err != nil {
			fd.DecRef(w.ctx)
			w.errCh <- fmt.Errorf("worker %d PWrite(%s): %v", w.id, priv, err)
			return
		}
		if _, err := fd.PRead(w.ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{}); err != nil && err != io.EOF {
			fd.DecRef(w.ctx)
			w.errCh <- fmt.Errorf("worker %d PRead(%s): %v", w.id, priv, err)
			return
		}
		fd.DecRef(w.ctx)

		// Race renames and unlinks across shared paths to trigger concurrent
		// LRU eviction and dying-inode teardown/reload waits.
		if err := w.m.vfsObj.RenameAt(w.ctx, w.m.creds, w.m.pop(priv), w.m.pop(shared), &vfs.RenameOptions{}); err != nil &&
			!linuxerr.Equals(linuxerr.ENOENT, err) {
			w.errCh <- fmt.Errorf("worker %d RenameAt(%s -> %s): %v", w.id, priv, shared, err)
			return
		}
		if _, err := w.m.vfsObj.StatAt(w.ctx, w.m.creds, w.m.pop(shared), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}); err != nil &&
			!linuxerr.Equals(linuxerr.ENOENT, err) {
			w.errCh <- fmt.Errorf("worker %d StatAt(%s): %v", w.id, shared, err)
			return
		}
		if i%3 == 0 {
			if err := w.m.vfsObj.UnlinkAt(w.ctx, w.m.creds, w.m.pop(shared)); err != nil &&
				!linuxerr.Equals(linuxerr.ENOENT, err) {
				w.errCh <- fmt.Errorf("worker %d UnlinkAt(%s): %v", w.id, shared, err)
				return
			}
		}
	}
}

type vfsDrainWorker struct {
	fs    *filesystem
	ctx   context.Context
	iters int
	wg    *sync.WaitGroup
	errCh chan<- error
}

func (w *vfsDrainWorker) run() {
	defer w.wg.Done()
	for i := 0; i < w.iters; i++ {
		if err := w.fs.DrainDentryCache(w.ctx); err != nil {
			w.errCh <- fmt.Errorf("DrainDentryCache iter %d: %v", i, err)
			return
		}
	}
}

// TestVFSConcurrentDentryEvictionAndNamespace stresses concurrent VFS create,
// lookup, stat, rename, unlink, bounded LRU dentry eviction, DrainDentryCache,
// and dying-inode teardown/reload synchronization.
func TestVFSConcurrentDentryEvictionAndNamespace(t *testing.T) {
	imgPath := createExt4Image(t)
	m := mountExt4WithOpts(t, imgPath, false, "commit=batched,sync=nofsync,dentry_cache_size=12,page_cache_pages=8")
	ctx := vfs.WithMountNamespace(m.ctx, m.mntns)
	fs := m.rootVD.Mount().Filesystem().Impl().(*filesystem)

	for _, dir := range []string{"c0", "c1"} {
		if err := m.vfsObj.MkdirAt(ctx, m.creds, m.pop(dir), &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			m.close()
			t.Fatalf("MkdirAt(%s): %v", dir, err)
		}
	}

	const workers = 6
	var wg sync.WaitGroup
	errCh := make(chan error, workers+1)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		worker := &vfsNamespaceWorker{m: m, ctx: ctx, id: w, iters: 50, wg: &wg, errCh: errCh}
		go worker.run()
	}
	wg.Add(1)
	drainer := &vfsDrainWorker{fs: fs, ctx: ctx, iters: 40, wg: &wg, errCh: errCh}
	go drainer.run()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		m.close()
		t.Fatal(err)
	}

	m.close()
	runE2fsck(t, imgPath)
}

type vfsMmapWriteWorker struct {
	m     *mountedExt4
	ctx   context.Context
	files []string
	id    int
	iters int
	wg    *sync.WaitGroup
	errCh chan<- error
}

func (w *vfsMmapWriteWorker) run() {
	defer w.wg.Done()
	data := bytes.Repeat([]byte{byte('a' + w.id)}, 4096)
	for i := 0; i < w.iters; i++ {
		path := w.files[(w.id+i)%len(w.files)]
		fd, err := w.m.vfsObj.OpenAt(w.ctx, w.m.creds, w.m.pop(path), &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			w.errCh <- fmt.Errorf("writer %d OpenAt(%s): %v", w.id, path, err)
			return
		}
		off := int64((i % 4) * 4096)
		if _, err := fd.PWrite(w.ctx, usermem.BytesIOSequence(data), off, vfs.WriteOptions{}); err != nil {
			fd.DecRef(w.ctx)
			w.errCh <- fmt.Errorf("writer %d PWrite(%s): %v", w.id, path, err)
			return
		}
		if i%5 == 0 {
			newSize := uint64(((i%3)+1)*4096 + 512)
			if err := fd.SetStat(w.ctx, vfs.SetStatOptions{
				Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: newSize},
			}); err != nil {
				fd.DecRef(w.ctx)
				w.errCh <- fmt.Errorf("writer %d Truncate(%s): %v", w.id, path, err)
				return
			}
		}
		if i%4 == 0 {
			if err := fd.Sync(w.ctx); err != nil {
				fd.DecRef(w.ctx)
				w.errCh <- fmt.Errorf("writer %d Sync(%s): %v", w.id, path, err)
				return
			}
		}
		fd.DecRef(w.ctx)
	}
}

type vfsMmapReadWorker struct {
	m     *mountedExt4
	ctx   context.Context
	files []string
	id    int
	iters int
	wg    *sync.WaitGroup
	errCh chan<- error
}

func (w *vfsMmapReadWorker) run() {
	defer w.wg.Done()
	buf := make([]byte, 4096)
	tag := bytes.Repeat([]byte{byte('0' + w.id)}, 64)
	for i := 0; i < w.iters; i++ {
		path := w.files[(w.id+i)%len(w.files)]
		fd, err := w.m.vfsObj.OpenAt(w.ctx, w.m.creds, w.m.pop(path), &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			w.errCh <- fmt.Errorf("reader %d OpenAt(%s): %v", w.id, path, err)
			return
		}
		if _, err := fd.PRead(w.ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{}); err != nil && err != io.EOF {
			fd.DecRef(w.ctx)
			w.errCh <- fmt.Errorf("reader %d PRead(%s): %v", w.id, path, err)
			return
		}
		// Exercise MAP_SHARED Translate + MapInternal dirty write concurrently
		// with PWrite/Truncate/Sync on the same inode.
		ino := fd.Dentry().Impl().(*dentry).inode
		mr := memmap.MappableRange{Start: 0, End: uint64(hostarch.PageSize)}
		ts, err := ino.Translate(w.ctx, mr, mr, hostarch.ReadWrite)
		if err != nil {
			var be *memmap.BusError
			if !errors.As(err, &be) || be.Err != io.EOF {
				fd.DecRef(w.ctx)
				w.errCh <- fmt.Errorf("reader %d Translate(%s): %v", w.id, path, err)
				return
			}
		}
		if len(ts) > 0 {
			fr := memmap.FileRange{Start: ts[0].Offset, End: ts[0].Offset + uint64(len(tag))}
			ims, err := ts[0].File.MapInternal(fr, hostarch.ReadWrite)
			if err != nil {
				fd.DecRef(w.ctx)
				w.errCh <- fmt.Errorf("reader %d MapInternal(%s): %v", w.id, path, err)
				return
			}
			if !ims.IsEmpty() {
				copy(ims.Head().ToSlice(), tag)
			}
		}
		fd.DecRef(w.ctx)
	}
}

// TestVFSConcurrentMmapPWriteTruncateFsync stresses concurrent PWrite, PRead,
// MAP_SHARED page-cache writes, Truncate, and fsync on shared inodes under
// tight page-cache eviction pressure.
func TestVFSConcurrentMmapPWriteTruncateFsync(t *testing.T) {
	imgPath := createExt4Image(t)
	m := mountExt4WithOpts(t, imgPath, false, "commit=batched,sync=nofsync,page_cache_pages=6")
	ctx := vfs.WithMountNamespace(m.ctx, m.mntns)

	files := []string{"shared-0.bin", "shared-1.bin", "shared-2.bin", "shared-3.bin"}
	seed := bytes.Repeat([]byte("S"), 16*1024)
	for _, name := range files {
		fd, err := m.vfsObj.OpenAt(ctx, m.creds, m.pop(name), &vfs.OpenOptions{
			Flags: linux.O_RDWR | linux.O_CREAT | linux.O_TRUNC,
			Mode:  0o644,
		})
		if err != nil {
			m.close()
			t.Fatalf("seed OpenAt(%s): %v", name, err)
		}
		if _, err := fd.PWrite(ctx, usermem.BytesIOSequence(seed), 0, vfs.WriteOptions{}); err != nil {
			fd.DecRef(ctx)
			m.close()
			t.Fatalf("seed PWrite(%s): %v", name, err)
		}
		fd.DecRef(ctx)
	}

	const numWriters = 4
	const numReaders = 4
	var wg sync.WaitGroup
	errCh := make(chan error, numWriters+numReaders)
	for w := 0; w < numWriters; w++ {
		wg.Add(1)
		worker := &vfsMmapWriteWorker{m: m, ctx: ctx, files: files, id: w, iters: 40, wg: &wg, errCh: errCh}
		go worker.run()
	}
	for r := 0; r < numReaders; r++ {
		wg.Add(1)
		worker := &vfsMmapReadWorker{m: m, ctx: ctx, files: files, id: r, iters: 40, wg: &wg, errCh: errCh}
		go worker.run()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		m.close()
		t.Fatal(err)
	}

	m.close()
	runE2fsck(t, imgPath)
}

// TestVFSBatchedWriteENOSPCAndRecovery verifies that commit=batched writes
// return (0, ENOSPC) without inflating i_size or leaking dirty pages when the
// backing ext4 image fills, allow overwriting existing blocks when full, and
// reclaim space cleanly after unlink.
func TestVFSBatchedWriteENOSPCAndRecovery(t *testing.T) {
	imgPath := createExt4Image(t)
	m := mountExt4WithOpts(t, imgPath, false, "commit=batched,sync=nofsync")
	ctx := vfs.WithMountNamespace(m.ctx, m.mntns)

	chunk := bytes.Repeat([]byte("N"), 256*1024)
	var firstENOSPCFile string
	for i := 0; i < 60; i++ {
		name := fmt.Sprintf("fill_%02d.bin", i)
		fd, err := m.vfsObj.OpenAt(ctx, m.creds, m.pop(name), &vfs.OpenOptions{
			Flags: linux.O_RDWR | linux.O_CREAT | linux.O_TRUNC,
			Mode:  0o644,
		})
		if err != nil {
			m.close()
			t.Fatalf("OpenAt(%s): %v", name, err)
		}
		n, err := fd.PWrite(ctx, usermem.BytesIOSequence(chunk), 0, vfs.WriteOptions{})
		if linuxerr.Equals(linuxerr.ENOSPC, err) {
			if n != 0 {
				fd.DecRef(ctx)
				m.close()
				t.Fatalf("PWrite(%s) on full image returned n=%d with ENOSPC, want n=0", name, n)
			}
			st, stErr := fd.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_SIZE})
			fd.DecRef(ctx)
			if stErr != nil {
				m.close()
				t.Fatalf("Stat(%s): %v", name, stErr)
			}
			if st.Size != 0 {
				m.close()
				t.Fatalf("failed file %s size=%d after ENOSPC, want 0", name, st.Size)
			}
			if firstENOSPCFile == "" {
				firstENOSPCFile = name
			}
			continue
		}
		fd.DecRef(ctx)
		if err != nil {
			m.close()
			t.Fatalf("PWrite(%s): unexpected err %v", name, err)
		}
	}
	if firstENOSPCFile == "" {
		m.close()
		t.Fatalf("expected ENOSPC when writing 15 MiB into 16 MiB batched ext4 image")
	}

	// Overwriting already-allocated blocks on a full filesystem must succeed.
	overFD, err := m.vfsObj.OpenAt(ctx, m.creds, m.pop("fill_00.bin"), &vfs.OpenOptions{
		Flags: linux.O_RDWR,
	})
	if err != nil {
		m.close()
		t.Fatalf("OpenAt(fill_00.bin): %v", err)
	}
	overwrite := bytes.Repeat([]byte("O"), 4096)
	if n, err := overFD.PWrite(ctx, usermem.BytesIOSequence(overwrite), 0, vfs.WriteOptions{}); err != nil || n != int64(len(overwrite)) {
		overFD.DecRef(ctx)
		m.close()
		t.Fatalf("in-place overwrite on full image = (%d, %v), want (%d, nil)", n, err, len(overwrite))
	}
	overFD.DecRef(ctx)

	// Reclaim space and verify a single open FD also surfaces (0, ENOSPC) when
	// streaming past free capacity without closing.
	for i := 0; i < 60; i++ {
		_ = m.vfsObj.UnlinkAt(ctx, m.creds, m.pop(fmt.Sprintf("fill_%02d.bin", i)))
	}
	bigFD, err := m.vfsObj.OpenAt(ctx, m.creds, m.pop("big.bin"), &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_TRUNC,
		Mode:  0o644,
	})
	if err != nil {
		m.close()
		t.Fatalf("OpenAt(big.bin): %v", err)
	}
	sawStreamENOSPC := false
	for i := 0; i < 60; i++ {
		n, err := bigFD.PWrite(ctx, usermem.BytesIOSequence(chunk), int64(i)*int64(len(chunk)), vfs.WriteOptions{})
		if linuxerr.Equals(linuxerr.ENOSPC, err) {
			if n == 0 {
				sawStreamENOSPC = true
				break
			}
		} else if err != nil {
			bigFD.DecRef(ctx)
			m.close()
			t.Fatalf("big.bin PWrite chunk %d: %v", i, err)
		}
	}
	bigFD.DecRef(ctx)
	if !sawStreamENOSPC {
		m.close()
		t.Fatalf("expected (0, ENOSPC) when streaming 15 MiB into single open file")
	}

	m.close()
	runE2fsck(t, imgPath)
}

func TestCheckpointSaveRestoreRoundTrip(t *testing.T) {
	imgPath := createExt4Image(t)
	uid := checkpoint.ResourceID{ContainerName: "c0", Path: "ext4-upper:/"}

	f, err := os.OpenFile(imgPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open image: %v", err)
	}
	ifd, err := unix.Dup(int(f.Fd()))
	f.Close()
	if err != nil {
		t.Fatalf("dup image fd: %v", err)
	}

	ctx := contexttest.RootContext(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	creds := auth.CredentialsFromContext(ctx)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType(Name, &FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mnt, err := vfsObj.MountDisconnected(ctx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data:          fmt.Sprintf("ifd=%d,commit=batched,sync=nofsync", ifd),
			InternalMount: true,
			InternalData:  FilesystemOpts{UniqueID: uid},
		},
	})
	if err != nil {
		t.Fatalf("MountDisconnected: %v", err)
	}
	mnt.IncRef()
	mnt.Root().IncRef()
	rootVD := vfs.MakeVirtualDentry(mnt, mnt.Root())

	// UnlinkAt queries MountNamespaceFromContext to check mountpoints; attach an
	// ephemeral MountNamespace to ctx without linking mnt.ns (since
	// namespaceDefaultRefs without nsfs is unsavable).
	dummyMntns, err := vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data:          fmt.Sprintf("ifd=%d", openDupExt4ImageFD(t, createExt4Image(t), os.O_RDWR)),
			InternalMount: true,
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace(dummy): %v", err)
	}
	unlinkCtx := vfs.WithMountNamespace(ctx, dummyMntns)

	// 1. Create a regular file, write data, set a post-2262 timestamp (year 2300)
	// to verify savedTime avoids int64 UnixNano overflow, and seek to offset 6.
	fileFD, err := vfsObj.OpenAt(ctx, creds, pathOp(rootVD, "hello.txt"), &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
		Mode:  0644,
	})
	if err != nil {
		t.Fatalf("OpenAt(hello.txt): %v", err)
	}
	if _, err := fileFD.Write(ctx, usermem.BytesIOSequence([]byte("hello world!")), vfs.WriteOptions{}); err != nil {
		t.Fatalf("Write(hello.txt): %v", err)
	}
	futureMtime := linux.StatxTimestamp{Sec: 10413792000, Nsec: 123456789} // year 2300
	if err := fileFD.SetStat(ctx, vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MTIME, Mtime: futureMtime},
	}); err != nil {
		t.Fatalf("SetStat(future mtime): %v", err)
	}
	if _, err := fileFD.Seek(ctx, 6, linux.SEEK_SET); err != nil {
		t.Fatalf("Seek(hello.txt): %v", err)
	}

	// 2. Create a subdirectory and hold an open directoryFD.
	if err := vfsObj.MkdirAt(ctx, creds, pathOp(rootVD, "sub"), &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("MkdirAt(sub): %v", err)
	}
	dirFD, err := vfsObj.OpenAt(ctx, creds, pathOp(rootVD, "sub"), &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
	if err != nil {
		t.Fatalf("OpenAt(sub): %v", err)
	}

	// 3. Create an open-unlinked file (recorded on s_last_orphan on disk) and
	// verify non-resume checkpoint teardown + CompleteRestore preserves it in place.
	orphanFD, err := vfsObj.OpenAt(ctx, creds, pathOp(rootVD, "orphan.txt"), &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
		Mode:  0600,
	})
	if err != nil {
		t.Fatalf("OpenAt(orphan.txt): %v", err)
	}
	if _, err := orphanFD.PWrite(ctx, usermem.BytesIOSequence([]byte("orphan-alive")), 0, vfs.WriteOptions{}); err != nil {
		t.Fatalf("PWrite(orphan.txt): %v", err)
	}
	if err := vfsObj.UnlinkAt(unlinkCtx, creds, pathOp(rootVD, "orphan.txt")); err != nil {
		t.Fatalf("UnlinkAt(orphan.txt): %v", err)
	}
	dummyMntns.DecRef(ctx)

	// Release rootVD before state.Save so mnt has no unreferenced extra ref
	// leaked across the checkpoint boundary.
	rootVD.DecRef(ctx)

	// PrepareSave + state.Save WITHOUT BeforeResume (simulating default
	// `runsc checkpoint` exit teardown where FDs close before process exit).
	if err := vfsObj.PrepareSave(ctx, vfs.PrepareSaveOptions{}); err != nil {
		t.Fatalf("PrepareSave: %v", err)
	}
	var saved bytes.Buffer
	objs := []any{vfsObj, mnt, fileFD, dirFD, orphanFD}
	if _, err := state.Save(ctx, &saved, &objs); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	// Tear down the checkpointed mount directly on imgPath (no BeforeResume);
	// savedFrozen must prevent orphanFD.DecRef from freeing the open-unlinked inode!
	fileFD.DecRef(ctx)
	dirFD.DecRef(ctx)
	orphanFD.DecRef(ctx)
	mnt.DecRef(ctx)
	vfsObj.Release(ctx)
	mf.Destroy()

	// Verify UUID mismatch rejection on restore leaves the mismatched image
	// byte-for-byte untouched on disk (ExpectedUUID checked before RW writes).
	wrongImgPath := createExt4Image(t)
	wrongBefore, err := os.ReadFile(wrongImgPath)
	if err != nil {
		t.Fatalf("ReadFile(wrongImgPath before): %v", err)
	}
	wrongF, err := os.OpenFile(wrongImgPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open wrong image: %v", err)
	}
	wrongFD, err := unix.Dup(int(wrongF.Fd()))
	wrongF.Close()
	if err != nil {
		t.Fatalf("dup wrong image fd: %v", err)
	}
	rCtxWrong := contexttest.RootContext(t)
	rMFWrong := pgalloc.MemoryFileFromContext(rCtxWrong)
	rCtxWrong = context.WithValues(rCtxWrong, map[any]any{
		vfs.CtxRestoreFilesystemFDMap: map[checkpoint.ResourceID]int{uid: wrongFD},
	})
	var loadedWrong []any
	if _, err := state.Load(rCtxWrong, bytes.NewReader(saved.Bytes()), &loadedWrong); err != nil {
		t.Fatalf("state.Load (wrong UUID): %v", err)
	}
	wrongVFS := loadedWrong[0].(*vfs.VirtualFilesystem)
	wrongMnt := loadedWrong[1].(*vfs.Mount)
	wrongFileFD := loadedWrong[2].(*vfs.FileDescription)
	wrongDirFD := loadedWrong[3].(*vfs.FileDescription)
	wrongOrphanFD := loadedWrong[4].(*vfs.FileDescription)
	if err := wrongVFS.CompleteRestore(rCtxWrong, &vfs.CompleteRestoreOptions{}); err == nil {
		t.Fatalf("CompleteRestore unexpectedly succeeded with mismatched image UUID")
	}
	wrongFileFD.DecRef(rCtxWrong)
	wrongDirFD.DecRef(rCtxWrong)
	wrongOrphanFD.DecRef(rCtxWrong)
	wrongMnt.DecRef(rCtxWrong)
	wrongVFS.Release(rCtxWrong)
	rMFWrong.Destroy()

	wrongAfter, err := os.ReadFile(wrongImgPath)
	if err != nil {
		t.Fatalf("ReadFile(wrongImgPath after): %v", err)
	}
	if !bytes.Equal(wrongBefore, wrongAfter) {
		t.Fatalf("mismatched ext4 image was modified on disk during failed CompleteRestore")
	}

	// Restore in place from the SAME imgPath after non-resume teardown.
	rf, err := os.OpenFile(imgPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open imgPath for restore: %v", err)
	}
	rfd, err := unix.Dup(int(rf.Fd()))
	rf.Close()
	if err != nil {
		t.Fatalf("dup restore fd: %v", err)
	}
	rCtx := contexttest.RootContext(t)
	rMF := pgalloc.MemoryFileFromContext(rCtx)
	rCreds := auth.CredentialsFromContext(rCtx)
	rCtx = context.WithValues(rCtx, map[any]any{
		vfs.CtxRestoreFilesystemFDMap: map[checkpoint.ResourceID]int{uid: rfd},
	})

	var loaded []any
	if _, err := state.Load(rCtx, bytes.NewReader(saved.Bytes()), &loaded); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	rVFS := loaded[0].(*vfs.VirtualFilesystem)
	rMnt := loaded[1].(*vfs.Mount)
	rFileFD := loaded[2].(*vfs.FileDescription)
	rDirFD := loaded[3].(*vfs.FileDescription)
	rOrphanFD := loaded[4].(*vfs.FileDescription)
	if err := rVFS.CompleteRestore(rCtx, &vfs.CompleteRestoreOptions{}); err != nil {
		t.Fatalf("CompleteRestore: %v", err)
	}
	rMnt.IncRef()
	rMnt.Root().IncRef()
	rRoot := vfs.MakeVirtualDentry(rMnt, rMnt.Root())

	// Verify restored fileFD kept offset 6, reads "world!", and kept year-2300 mtime.
	stRestored, err := rFileFD.Stat(rCtx, vfs.StatOptions{Mask: linux.STATX_MTIME})
	if err != nil {
		t.Fatalf("restored Stat(hello.txt): %v", err)
	}
	if stRestored.Mtime.Sec != futureMtime.Sec {
		t.Fatalf("restored mtime.Sec = %d, want %d", stRestored.Mtime.Sec, futureMtime.Sec)
	}
	buf := make([]byte, 32)
	n, err := rFileFD.Read(rCtx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
	if err != nil && err != io.EOF {
		t.Fatalf("restored Read(hello.txt): %v", err)
	}
	if string(buf[:n]) != "world!" {
		t.Fatalf("restored Read(hello.txt) = %q, want %q", string(buf[:n]), "world!")
	}

	// Verify restored open-unlinked orphanFD still reads its payload in place.
	n, err = rOrphanFD.PRead(rCtx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{})
	if err != nil && err != io.EOF {
		t.Fatalf("restored PRead(orphan.txt): %v", err)
	}
	if string(buf[:n]) != "orphan-alive" {
		t.Fatalf("restored PRead(orphan.txt) = %q, want %q", string(buf[:n]), "orphan-alive")
	}

	// Verify continued RW mutations after restore.
	newFD, err := rVFS.OpenAt(rCtx, rCreds, &vfs.PathOperation{
		Root:  rRoot,
		Start: rRoot,
		Path:  fspath.Parse("sub/after_restore.txt"),
	}, &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
		Mode:  0644,
	})
	if err != nil {
		t.Fatalf("OpenAt(sub/after_restore.txt): %v", err)
	}
	if _, err := newFD.Write(rCtx, usermem.BytesIOSequence([]byte("post-restore")), vfs.WriteOptions{}); err != nil {
		t.Fatalf("Write(after_restore.txt): %v", err)
	}
	newFD.DecRef(rCtx)

	// Closing rOrphanFD should now reclaim the unlinked inode from s_last_orphan cleanly.
	rFileFD.DecRef(rCtx)
	rDirFD.DecRef(rCtx)
	rOrphanFD.DecRef(rCtx)
	rRoot.DecRef(rCtx)
	rMnt.DecRef(rCtx)
	rVFS.Release(rCtx)
	rMF.Destroy()

	runE2fsck(t, imgPath)
}
