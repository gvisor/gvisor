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
	"sync"
	"sync/atomic"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

func cachedLen(fs *filesystem) uint64 {
	fs.cacheMu.Lock()
	defer fs.cacheMu.Unlock()
	return fs.cachedDentriesLen
}

func assertCacheIntegrity(t *testing.T, fs *filesystem) {
	t.Helper()
	fs.cacheMu.Lock()
	defer fs.cacheMu.Unlock()
	var count uint64
	for d := fs.cachedDentries.Front(); d != nil; d = d.Next() {
		if !d.cached.Load() || d.refs.Load() < 0 {
			t.Fatalf("invalid cached dentry %q: cached=%v refs=%d", d.name, d.cached.Load(), d.refs.Load())
		}
		count++
	}
	if count != fs.cachedDentriesLen || fs.cachedDentriesLen > fs.maxCachedDentries {
		t.Fatalf("cache walked=%d len=%d max=%d", count, fs.cachedDentriesLen, fs.maxCachedDentries)
	}
}

func newTmpfsOverlay(t *testing.T, maxCached uint64, setupLower func(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, lowerRoot vfs.VirtualDentry)) (context.Context, *auth.Credentials, *vfs.VirtualFilesystem, *filesystem, vfs.VirtualDentry) {
	t.Helper()
	ctx := contexttest.Context(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	t.Cleanup(func() { mf.Destroy() })
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	ctx = auth.ContextWithCredentials(ctx, creds)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	upperMnt, err := vfsObj.MountDisconnected(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{})
	if err != nil {
		vfsObj.Release(ctx)
		t.Fatalf("MountDisconnected(upper): %v", err)
	}
	lowerMnt, err := vfsObj.MountDisconnected(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{})
	if err != nil {
		upperMnt.DecRef(ctx)
		vfsObj.Release(ctx)
		t.Fatalf("MountDisconnected(lower): %v", err)
	}
	upperRoot := vfs.MakeVirtualDentry(upperMnt, upperMnt.Root())
	lowerRoot := vfs.MakeVirtualDentry(lowerMnt, lowerMnt.Root())
	if setupLower != nil {
		setupLower(ctx, vfsObj, creds, lowerRoot)
	}

	ovlMnt, err := vfsObj.MountDisconnected(ctx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalMount: true,
			InternalData: FilesystemOptions{
				UpperRoot:  upperRoot,
				LowerRoots: []vfs.VirtualDentry{lowerRoot},
			},
		},
	})
	if err != nil {
		upperMnt.DecRef(ctx)
		lowerMnt.DecRef(ctx)
		vfsObj.Release(ctx)
		t.Fatalf("MountDisconnected(overlay): %v", err)
	}
	fs := ovlMnt.Filesystem().Impl().(*filesystem)
	fs.maxCachedDentries = maxCached
	ovlRoot := vfs.MakeVirtualDentry(ovlMnt, ovlMnt.Root())

	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{}, nil)
	if err != nil {
		ovlMnt.DecRef(ctx)
		upperMnt.DecRef(ctx)
		lowerMnt.DecRef(ctx)
		vfsObj.Release(ctx)
		t.Fatalf("NewMountNamespace: %v", err)
	}
	ctx = vfs.WithMountNamespace(ctx, mntns)

	t.Cleanup(func() {
		mntns.DecRef(ctx)
		ovlMnt.DecRef(ctx)
		upperMnt.DecRef(ctx)
		lowerMnt.DecRef(ctx)
		vfsObj.Release(ctx)
	})
	return ctx, creds, vfsObj, fs, ovlRoot
}

func createFile(t *testing.T, ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry, relPath string) {
	t.Helper()
	fd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{
		Root: root, Start: root, Path: fspath.Parse(relPath),
	}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0644})
	if err != nil {
		t.Fatalf("OpenAt(%q, O_CREAT): %v", relPath, err)
	}
	fd.DecRef(ctx)
}

func createDir(t *testing.T, ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry, relPath string) {
	t.Helper()
	if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{
		Root: root, Start: root, Path: fspath.Parse(relPath),
	}, &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("MkdirAt(%q): %v", relPath, err)
	}
}

func TestDentryCacheCLOCKAndLifecycle(t *testing.T) {
	t.Run("reuse_clock_revived_and_copyup", func(t *testing.T) {
		ctx, creds, vfsObj, fs, rootVD := newTmpfsOverlay(t, 3, func(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, lowerRoot vfs.VirtualDentry) {
			for i := range 5 {
				createFile(t, ctx, vfsObj, creds, lowerRoot, fmt.Sprintf("f%d", i))
			}
		})
		stat := func(name string) {
			t.Helper()
			if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
				Root: rootVD, Start: rootVD, Path: fspath.Parse(name),
			}, &vfs.StatOptions{Mask: linux.STATX_INO}); err != nil {
				t.Fatalf("StatAt(%q): %v", name, err)
			}
		}

		// Populate f0..f2, touch f0 for second chance, then insert f3: f0 survives, f1 evicted.
		for i := range 3 {
			stat(fmt.Sprintf("f%d", i))
		}
		rootD := rootVD.Dentry().Impl().(*dentry)
		f0 := rootD.children["f0"]
		stat("f0")
		if rootD.children["f0"] != f0 || !f0.cacheUsed.Load() {
			t.Fatalf("re-access did not reuse cached f0 or set cacheUsed")
		}
		stat("f3")
		if rootD.children["f0"] != f0 || f0.cacheUsed.Load() {
			t.Fatalf("f0 not rotated cleanly on CLOCK eviction")
		}
		if _, ok := rootD.children["f1"]; ok {
			t.Fatalf("cold tail f1 was not evicted")
		}

		// Copy-up + revived scrubbing: open f0 O_RDWR, trigger eviction with f4.
		fd0, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{
			Root: rootVD, Start: rootVD, Path: fspath.Parse("f0"),
		}, &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			t.Fatalf("OpenAt(f0, O_RDWR): %v", err)
		}
		if fd0.Dentry().Impl().(*dentry) != f0 || !f0.isCopiedUp() {
			fd0.DecRef(ctx)
			t.Fatalf("copy-up did not reuse cached f0")
		}
		stat("f4")
		if f0.refs.Load() <= 0 {
			fd0.DecRef(ctx)
			t.Fatalf("open f0 was destroyed during eviction")
		}
		fd0.DecRef(ctx)
		if !f0.cached.Load() || cachedLen(fs) > 3 {
			t.Fatalf("after close: f0.cached=%v len=%d", f0.cached.Load(), cachedLen(fs))
		}
		assertCacheIntegrity(t, fs)
	})

	t.Run("mutations_watches_and_disabled", func(t *testing.T) {
		ctx, creds, vfsObj, fs, rootVD := newTmpfsOverlay(t, 8, func(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, lowerRoot vfs.VirtualDentry) {
			createDir(t, ctx, vfsObj, creds, lowerRoot, "dir")
			for _, name := range []string{"del", "src", "dst", "evictme", "watchme"} {
				createFile(t, ctx, vfsObj, creds, lowerRoot, name)
			}
		})
		pop := func(name string) *vfs.PathOperation {
			return &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse(name)}
		}
		for _, name := range []string{"dir", "del", "src", "dst", "evictme", "watchme"} {
			if _, err := vfsObj.StatAt(ctx, creds, pop(name), &vfs.StatOptions{Mask: linux.STATX_INO}); err != nil {
				t.Fatalf("StatAt(%q): %v", name, err)
			}
		}
		rootD := rootVD.Dentry().Impl().(*dentry)
		dirD, delD, dstD := rootD.children["dir"], rootD.children["del"], rootD.children["dst"]

		if err := vfsObj.RmdirAt(ctx, creds, pop("dir")); err != nil {
			t.Fatalf("RmdirAt: %v", err)
		}
		if err := vfsObj.UnlinkAt(ctx, creds, pop("del")); err != nil {
			t.Fatalf("UnlinkAt: %v", err)
		}
		if err := vfsObj.RenameAt(ctx, creds, pop("src"), pop("dst"), &vfs.RenameOptions{}); err != nil {
			t.Fatalf("RenameAt: %v", err)
		}
		for name, d := range map[string]*dentry{"dir": dirD, "del": delD, "dst": dstD} {
			if d.cached.Load() || d.refs.Load() != -1 {
				t.Fatalf("%s after removal: cached=%v refs=%d", name, d.cached.Load(), d.refs.Load())
			}
		}

		// MarkEvictable destroys immediately on DecRef.
		vd, err := vfsObj.GetDentryAt(ctx, creds, pop("evictme"), &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt(evictme): %v", err)
		}
		evD := vd.Dentry().Impl().(*dentry)
		vd.Dentry().MarkEvictable()
		vd.DecRef(ctx)
		if evD.cached.Load() || evD.refs.Load() != -1 {
			t.Fatalf("evictable dentry: cached=%v refs=%d", evD.cached.Load(), evD.refs.Load())
		}

		// Inotify watch scrubs dentry from cache until watch is removed.
		inotifyFD, err := vfs.NewInotifyFD(ctx, vfsObj, 0)
		if err != nil {
			t.Fatalf("NewInotifyFD: %v", err)
		}
		defer inotifyFD.DecRef(ctx)
		inotify := inotifyFD.Impl().(*vfs.Inotify)
		wVD, err := vfsObj.GetDentryAt(ctx, creds, pop("watchme"), &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt(watchme): %v", err)
		}
		wD := wVD.Dentry().Impl().(*dentry)
		wd, err := inotify.AddWatch(wVD.Dentry(), linux.IN_ATTRIB)
		wVD.DecRef(ctx)
		if err != nil {
			t.Fatalf("AddWatch: %v", err)
		}
		if wD.cached.Load() || wD.refs.Load() != 0 {
			t.Fatalf("watched dentry: cached=%v refs=%d", wD.cached.Load(), wD.refs.Load())
		}
		if err := inotify.RmWatch(ctx, wd); err != nil {
			t.Fatalf("RmWatch: %v", err)
		}
		if !wD.cached.Load() {
			t.Fatalf("watchme not re-cached after RmWatch")
		}

		// DrainDentryCache + maxCached=0 + SetDentryCacheSize.
		if err := fs.DrainDentryCache(ctx); err != nil || cachedLen(fs) != 0 {
			t.Fatalf("DrainDentryCache: err=%v len=%d", err, cachedLen(fs))
		}
		fs.maxCachedDentries = 0
		if _, err := vfsObj.StatAt(ctx, creds, pop("watchme"), &vfs.StatOptions{Mask: linux.STATX_INO}); err != nil {
			t.Fatalf("StatAt(watchme, maxCached=0): %v", err)
		}
		if cachedLen(fs) != 0 {
			t.Fatalf("maxCached=0 retained %d entries", cachedLen(fs))
		}

		prev := disableDentryCache.Load()
		t.Cleanup(func() { disableDentryCache.Store(prev) })
		SetDentryCacheDisabled(true)
		if defaultCacheLimit() != 0 {
			t.Fatalf("defaultCacheLimit() = %d after SetDentryCacheDisabled(true), want 0", defaultCacheLimit())
		}
		SetDentryCacheDisabled(false)
		if defaultCacheLimit() != defaultMaxCachedDentries {
			t.Fatalf("defaultCacheLimit() = %d after SetDentryCacheDisabled(false), want %d", defaultCacheLimit(), defaultMaxCachedDentries)
		}
	})

	t.Run("hardlink_metadata_coherence", func(t *testing.T) {
		ctx, creds, vfsObj, fs, rootVD := newTmpfsOverlay(t, 16, nil)
		pop := func(p string) *vfs.PathOperation {
			return &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse(p)}
		}
		fd, err := vfsObj.OpenAt(ctx, creds, pop("a"), &vfs.OpenOptions{
			Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
			Mode:  0644,
		})
		if err != nil {
			t.Fatalf("OpenAt(a): %v", err)
		}
		fd.DecRef(ctx)
		if err := vfsObj.LinkAt(ctx, creds, pop("a"), pop("b")); err != nil {
			t.Fatalf("LinkAt(a, b): %v", err)
		}
		stB, err := vfsObj.StatAt(ctx, creds, pop("b"), &vfs.StatOptions{Mask: linux.STATX_MODE})
		if err != nil || stB.Mode&0777 != 0644 {
			t.Fatalf("initial StatAt(b) = (mode=%#o, err=%v), want 0644", stB.Mode&0777, err)
		}
		if err := vfsObj.SetStatAt(ctx, creds, pop("a"), &vfs.SetStatOptions{
			Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0664},
		}); err != nil {
			t.Fatalf("SetStatAt(a, 0664): %v", err)
		}
		stB, err = vfsObj.StatAt(ctx, creds, pop("b"), &vfs.StatOptions{Mask: linux.STATX_MODE})
		if err != nil || stB.Mode&0777 != 0664 {
			t.Fatalf("after chmod(a) StatAt(b) = (mode=%#o, err=%v), want 0664", stB.Mode&0777, err)
		}
		if cachedLen(fs) != 0 {
			t.Errorf("hard-linked dentries retained in cache: len=%d, want 0", cachedLen(fs))
		}
	})

	t.Run("renamed_dir_dotdot_and_dirent_release", func(t *testing.T) {
		ctx, creds, vfsObj, _, rootVD := newTmpfsOverlay(t, 32, func(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, lowerRoot vfs.VirtualDentry) {
			createDir(t, ctx, vfsObj, creds, lowerRoot, "old")
			createDir(t, ctx, vfsObj, creds, lowerRoot, "old/child")
			createFile(t, ctx, vfsObj, creds, lowerRoot, "old/child/f0")
			createDir(t, ctx, vfsObj, creds, lowerRoot, "new")
			createDir(t, ctx, vfsObj, creds, lowerRoot, "new/other")
		})
		pop := func(p string) *vfs.PathOperation {
			return &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse(p)}
		}
		readDotDot := func(p string) uint64 {
			t.Helper()
			fd, err := vfsObj.OpenAt(ctx, creds, pop(p), &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
			if err != nil {
				t.Fatalf("OpenAt(%q): %v", p, err)
			}
			defer fd.DecRef(ctx)
			var got uint64
			if err := fd.IterDirents(ctx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
				if d.Name == ".." {
					got = d.Ino
				}
				return nil
			})); err != nil {
				t.Fatalf("IterDirents(%q): %v", p, err)
			}
			return got
		}

		// List old/child, keep an open FD paused mid-iteration, and also verify
		// closing all FDs drops d.dirents while d stays cached.
		oldStat, err := vfsObj.StatAt(ctx, creds, pop("old"), &vfs.StatOptions{Mask: linux.STATX_INO})
		if err != nil {
			t.Fatalf("StatAt(old): %v", err)
		}
		newStat, err := vfsObj.StatAt(ctx, creds, pop("new"), &vfs.StatOptions{Mask: linux.STATX_INO})
		if err != nil {
			t.Fatalf("StatAt(new): %v", err)
		}
		if got := readDotDot("old/child"); got != oldStat.Ino {
			t.Fatalf("old/child .. = %d, want %d", got, oldStat.Ino)
		}

		// After closing directoryFD, cached dentry must not retain dirents.
		childVD, err := vfsObj.GetDentryAt(ctx, creds, pop("old/child"), &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt(old/child): %v", err)
		}
		childD := childVD.Dentry().Impl().(*dentry)
		childVD.DecRef(ctx)
		childD.dirMu.NestedLock(childD.dirLockIndex(dirLockD1))
		retained := len(childD.dirents)
		childD.dirMu.NestedUnlock(childD.dirLockIndex(dirLockD1))
		if retained != 0 {
			t.Errorf("closed cached directory retained %d dirents, want 0", retained)
		}

		// Open FD pauses after entry 0 before rename; after moving old/child ->
		// new/child, the in-progress FD must keep its snapshot while a fresh
		// open observes new's inode for "..".
		snapFD, err := vfsObj.OpenAt(ctx, creds, pop("old/child"), &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
		if err != nil {
			t.Fatalf("OpenAt(snap): %v", err)
		}
		defer snapFD.DecRef(ctx)
		stopErr := fmt.Errorf("pause")
		if err := snapFD.IterDirents(ctx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
			if d.Name == "." {
				return nil
			}
			return stopErr
		})); err != stopErr {
			t.Fatalf("snap initial IterDirents = %v, want %v", err, stopErr)
		}
		if err := vfsObj.RenameAt(ctx, creds, pop("old/child"), pop("new/child"), &vfs.RenameOptions{}); err != nil {
			t.Fatalf("RenameAt(old/child -> new/child): %v", err)
		}
		var snapDotDot uint64
		if err := snapFD.IterDirents(ctx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
			if d.Name == ".." {
				snapDotDot = d.Ino
			}
			return nil
		})); err != nil {
			t.Fatalf("snap resume IterDirents: %v", err)
		}
		if snapDotDot != oldStat.Ino {
			t.Errorf("in-progress FD after rename saw .. = %d, want preserved snapshot %d", snapDotDot, oldStat.Ino)
		}
		if got := readDotDot("new/child"); got != newStat.Ino {
			t.Errorf("after rename new/child .. = %d, want %d", got, newStat.Ino)
		}

		// Cross-parent RENAME_EXCHANGE updates .. for both moved directories.
		if got := readDotDot("new/other"); got != newStat.Ino {
			t.Fatalf("before exchange new/other .. = %d, want %d", got, newStat.Ino)
		}
		if err := vfsObj.MkdirAt(ctx, creds, pop("old/exch"), &vfs.MkdirOptions{Mode: 0755}); err != nil {
			t.Fatalf("MkdirAt(old/exch): %v", err)
		}
		if got := readDotDot("old/exch"); got != oldStat.Ino {
			t.Fatalf("before exchange old/exch .. = %d, want %d", got, oldStat.Ino)
		}
		if err := vfsObj.RenameAt(ctx, creds, pop("old/exch"), pop("new/other"), &vfs.RenameOptions{Flags: linux.RENAME_EXCHANGE}); err != nil {
			t.Fatalf("RenameAt(RENAME_EXCHANGE): %v", err)
		}
		if got := readDotDot("old/exch"); got != oldStat.Ino {
			t.Errorf("after exchange old/exch .. = %d, want %d", got, oldStat.Ino)
		}
		if got := readDotDot("new/other"); got != newStat.Ino {
			t.Errorf("after exchange new/other .. = %d, want %d", got, newStat.Ino)
		}

		// Cross-parent rename over an existing empty directory (lockdep check
		// for replaced holding dirLockD1Replaced while invalidating renamed).
		if err := vfsObj.MkdirAt(ctx, creds, pop("old/moveover"), &vfs.MkdirOptions{Mode: 0755}); err != nil {
			t.Fatalf("MkdirAt(old/moveover): %v", err)
		}
		if err := vfsObj.MkdirAt(ctx, creds, pop("new/emptydst"), &vfs.MkdirOptions{Mode: 0755}); err != nil {
			t.Fatalf("MkdirAt(new/emptydst): %v", err)
		}
		if got := readDotDot("old/moveover"); got != oldStat.Ino {
			t.Fatalf("before moveover .. = %d, want %d", got, oldStat.Ino)
		}
		if err := vfsObj.RenameAt(ctx, creds, pop("old/moveover"), pop("new/emptydst"), &vfs.RenameOptions{}); err != nil {
			t.Fatalf("RenameAt(old/moveover -> new/emptydst): %v", err)
		}
		if got := readDotDot("new/emptydst"); got != newStat.Ino {
			t.Errorf("after moveover new/emptydst .. = %d, want %d", got, newStat.Ino)
		}
	})

	t.Run("large_dir_and_copyup_dirent_bound", func(t *testing.T) {
		const numFiles = maxCachedDirentsPerDir + 16
		ctx, creds, vfsObj, _, rootVD := newTmpfsOverlay(t, 256, func(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, lowerRoot vfs.VirtualDentry) {
			createDir(t, ctx, vfsObj, creds, lowerRoot, "tree")
			createDir(t, ctx, vfsObj, creds, lowerRoot, "tree/big")
			for i := range numFiles {
				createFile(t, ctx, vfsObj, creds, lowerRoot, fmt.Sprintf("tree/big/f%03d", i))
			}
		})
		pop := func(p string) *vfs.PathOperation {
			return &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse(p)}
		}

		// Rename triggers recursive copy-up of tree/big; its cached children
		// keep tree/big referenced, yet it must retain zero dirents.
		if err := vfsObj.RenameAt(ctx, creds, pop("tree"), pop("moved"), &vfs.RenameOptions{}); err != nil {
			t.Fatalf("RenameAt(tree -> moved): %v", err)
		}
		bigVD, err := vfsObj.GetDentryAt(ctx, creds, pop("moved/big"), &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt(moved/big): %v", err)
		}
		defer bigVD.DecRef(ctx)
		bigD := bigVD.Dentry().Impl().(*dentry)
		bigD.dirMu.NestedLock(bigD.dirLockIndex(dirLockD1))
		retainedAfterCopyUp := len(bigD.dirents)
		bigD.dirMu.NestedUnlock(bigD.dirLockIndex(dirLockD1))
		if retainedAfterCopyUp != 0 {
			t.Errorf("recursive copy-up retained %d dirents on moved/big, want 0", retainedAfterCopyUp)
		}

		// Listing a directory larger than maxCachedDirentsPerDir must not store
		// its entries in d.dirents.
		fd, err := vfsObj.OpenAt(ctx, creds, pop("moved/big"), &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
		if err != nil {
			t.Fatalf("OpenAt(moved/big): %v", err)
		}
		var count int
		if err := fd.IterDirents(ctx, vfs.IterDirentsCallbackFunc(func(vfs.Dirent) error {
			count++
			return nil
		})); err != nil {
			fd.DecRef(ctx)
			t.Fatalf("IterDirents(moved/big): %v", err)
		}
		fd.DecRef(ctx)
		if count != numFiles+2 {
			t.Fatalf("IterDirents(moved/big) count = %d, want %d", count, numFiles+2)
		}
		bigD.dirMu.NestedLock(bigD.dirLockIndex(dirLockD1))
		retainedAfterList := len(bigD.dirents)
		bigD.dirMu.NestedUnlock(bigD.dirLockIndex(dirLockD1))
		if retainedAfterList != 0 {
			t.Errorf("large directory retained %d dirents after listing, want 0", retainedAfterList)
		}
	})
}

func TestDentryCacheStackedAndPrepareSave(t *testing.T) {
	ctx, creds, vfsObj, innerFS, innerRoot := newTmpfsOverlay(t, 4, func(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, lowerRoot vfs.VirtualDentry) {
		createDir(t, ctx, vfsObj, creds, lowerRoot, "sub")
		for i := range 6 {
			createFile(t, ctx, vfsObj, creds, lowerRoot, fmt.Sprintf("sub/f%d", i))
		}
	})
	outerUpperMnt, err := vfsObj.MountDisconnected(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{})
	if err != nil {
		t.Fatalf("MountDisconnected(outerUpper): %v", err)
	}
	defer outerUpperMnt.DecRef(ctx)

	outerMnt, err := vfsObj.MountDisconnected(ctx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalMount: true,
			InternalData: FilesystemOptions{
				UpperRoot:  vfs.MakeVirtualDentry(outerUpperMnt, outerUpperMnt.Root()),
				LowerRoots: []vfs.VirtualDentry{innerRoot},
			},
		},
	})
	if err != nil {
		t.Fatalf("MountDisconnected(outer): %v", err)
	}
	outerFS := outerMnt.Filesystem().Impl().(*filesystem)
	outerFS.maxCachedDentries = 4
	outerRoot := vfs.MakeVirtualDentry(outerMnt, outerMnt.Root())

	for i := range 6 {
		if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
			Root: outerRoot, Start: outerRoot, Path: fspath.Parse(fmt.Sprintf("sub/f%d", i)),
		}, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}); err != nil {
			outerMnt.DecRef(ctx)
			t.Fatalf("StatAt(sub/f%d): %v", i, err)
		}
	}
	assertCacheIntegrity(t, outerFS)
	assertCacheIntegrity(t, innerFS)

	if err := vfsObj.PrepareSave(ctx, vfs.PrepareSaveOptions{}); err != nil {
		outerMnt.DecRef(ctx)
		t.Fatalf("PrepareSave: %v", err)
	}
	if cachedLen(outerFS) != 0 || cachedLen(innerFS) != 0 {
		outerMnt.DecRef(ctx)
		t.Fatalf("after PrepareSave: outer=%d inner=%d", cachedLen(outerFS), cachedLen(innerFS))
	}
	outerFS.beforeSave()
	innerFS.beforeSave()

	// Repopulate and verify Release drains the nested tree cleanly.
	if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
		Root: outerRoot, Start: outerRoot, Path: fspath.Parse("sub/f0"),
	}, &vfs.StatOptions{Mask: linux.STATX_INO}); err != nil {
		outerMnt.DecRef(ctx)
		t.Fatalf("StatAt(sub/f0): %v", err)
	}
	outerMnt.DecRef(ctx)
	if outerFS.released.Load() == 0 || cachedLen(outerFS) != 0 {
		t.Fatalf("after outer Release: released=%d len=%d", outerFS.released.Load(), cachedLen(outerFS))
	}
}

func TestDentryCacheConcurrentStress(t *testing.T) {
	const numFiles = 12
	ctx, creds, vfsObj, fs, rootVD := newTmpfsOverlay(t, 4, func(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, lowerRoot vfs.VirtualDentry) {
		createDir(t, ctx, vfsObj, creds, lowerRoot, "d")
		for i := range numFiles {
			createFile(t, ctx, vfsObj, creds, lowerRoot, fmt.Sprintf("d/f%d", i))
		}
	})

	var workerWG, drainWG sync.WaitGroup
	var stop atomic.Bool
	for g := range 8 {
		workerWG.Add(1)
		go func(id int) {
			defer workerWG.Done()
			for i := range 250 {
				p := fmt.Sprintf("d/f%d", (id+i)%numFiles)
				pop := &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse(p)}
				if i%2 == 0 {
					if _, err := vfsObj.StatAt(ctx, creds, pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}); err != nil {
						t.Errorf("StatAt(%q): %v", p, err)
						return
					}
				} else {
					fd, err := vfsObj.OpenAt(ctx, creds, pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
					if err != nil {
						t.Errorf("OpenAt(%q): %v", p, err)
						return
					}
					fd.DecRef(ctx)
				}
			}
		}(g)
	}
	drainWG.Add(1)
	go func() {
		defer drainWG.Done()
		for !stop.Load() {
			_ = fs.DrainDentryCache(ctx)
		}
	}()
	workerWG.Wait()
	stop.Store(true)
	drainWG.Wait()

	if err := fs.DrainDentryCache(ctx); err != nil || cachedLen(fs) != 0 {
		t.Fatalf("final DrainDentryCache: err=%v len=%d", err, cachedLen(fs))
	}
	assertCacheIntegrity(t, fs)
}
