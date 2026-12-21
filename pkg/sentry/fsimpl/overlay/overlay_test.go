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
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

type tmpfsOverlayEnv struct {
	ctx    context.Context
	creds  *auth.Credentials
	vfsObj *vfs.VirtualFilesystem
	rootVD vfs.VirtualDentry
}

func newTmpfsOverlayEnv(tb testing.TB, initLower func(ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, lowerRoot vfs.VirtualDentry)) *tmpfsOverlayEnv {
	tb.Helper()
	ctx := contexttest.RootContext(tb)
	creds := auth.CredentialsFromContext(ctx)

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		tb.Fatalf("vfs.Init: %v", err)
	}
	tb.Cleanup(func() { vfsObj.Release(ctx) })

	vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{
		AllowUserMount: true,
	})
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{
		AllowUserMount: true,
	})

	upperMnt, err := vfsObj.MountDisconnected(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{})
	if err != nil {
		tb.Fatalf("MountDisconnected(upper): %v", err)
	}
	lowerMnt, err := vfsObj.MountDisconnected(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{})
	if err != nil {
		upperMnt.DecRef(ctx)
		tb.Fatalf("MountDisconnected(lower): %v", err)
	}

	upperRoot := vfs.MakeVirtualDentry(upperMnt, upperMnt.Root())
	lowerRoot := vfs.MakeVirtualDentry(lowerMnt, lowerMnt.Root())
	if initLower != nil {
		initLower(ctx, creds, vfsObj, lowerRoot)
	}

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
	return &tmpfsOverlayEnv{
		ctx:    ctx,
		creds:  creds,
		vfsObj: vfsObj,
		rootVD: rootVD,
	}
}

func (e *tmpfsOverlayEnv) pop(path string) *vfs.PathOperation {
	return &vfs.PathOperation{
		Root:               e.rootVD,
		Start:              e.rootVD,
		Path:               fspath.Parse(path),
		FollowFinalSymlink: true,
	}
}

func (e *tmpfsOverlayEnv) noFollowPop(path string) *vfs.PathOperation {
	return &vfs.PathOperation{
		Root:  e.rootVD,
		Start: e.rootVD,
		Path:  fspath.Parse(path),
	}
}

func (e *tmpfsOverlayEnv) mkdir(tb testing.TB, path string) {
	tb.Helper()
	if err := e.vfsObj.MkdirAt(e.ctx, e.creds, e.noFollowPop(path), &vfs.MkdirOptions{Mode: 0755}); err != nil {
		tb.Fatalf("MkdirAt(%q): %v", path, err)
	}
}

func (e *tmpfsOverlayEnv) createFile(tb testing.TB, path string) *vfs.FileDescription {
	tb.Helper()
	fd, err := e.vfsObj.OpenAt(e.ctx, e.creds, e.noFollowPop(path), &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
		Mode:  0644,
	})
	if err != nil {
		tb.Fatalf("OpenAt(O_CREAT, %q): %v", path, err)
	}
	return fd
}

func populateDirFile(tb testing.TB, ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, root vfs.VirtualDentry, path string) {
	tb.Helper()
	fd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse(path),
	}, &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
		Mode:  0644,
	})
	if err != nil {
		tb.Fatalf("create %q: %v", path, err)
	}
	fd.DecRef(ctx)
}

// TestConcurrentCachedLookupsAndMutations verifies that concurrent cached
// lookups, cold misses, directory reads, opens, and CachedChild calls safely
// synchronize with concurrent mutations and copy-up on the same directory.
func TestConcurrentCachedLookupsAndMutations(t *testing.T) {
	const numLower = 4
	env := newTmpfsOverlayEnv(t, func(ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, lowerRoot vfs.VirtualDentry) {
		if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{
			Root: lowerRoot, Start: lowerRoot, Path: fspath.Parse("dir"),
		}, &vfs.MkdirOptions{Mode: 0755}); err != nil {
			t.Fatalf("lower MkdirAt(dir): %v", err)
		}
		if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{
			Root: lowerRoot, Start: lowerRoot, Path: fspath.Parse("dir/coldsub"),
		}, &vfs.MkdirOptions{Mode: 0755}); err != nil {
			t.Fatalf("lower MkdirAt(dir/coldsub): %v", err)
		}
		for i := range numLower {
			populateDirFile(t, ctx, creds, vfsObj, lowerRoot, fmt.Sprintf("dir/lower-%d", i))
		}
		populateDirFile(t, ctx, creds, vfsObj, lowerRoot, "dir/coldsub/leaf")
		populateDirFile(t, ctx, creds, vfsObj, lowerRoot, "dir/whiteout-target")
	})

	const numPinned = 8
	pinned := make([]*vfs.FileDescription, numPinned)
	for i := range numPinned {
		pinned[i] = env.createFile(t, fmt.Sprintf("dir/pinned-%d", i))
		defer pinned[i].DecRef(env.ctx)
	}
	pinned0Stat, err := env.vfsObj.StatAt(env.ctx, env.creds, env.pop("dir/pinned-0"), &vfs.StatOptions{Mask: linux.STATX_INO})
	if err != nil {
		t.Fatalf("StatAt(dir/pinned-0): %v", err)
	}

	// Pin a symlink and keep an unpinned cold lower file + symlink for miss tests.
	if err := env.vfsObj.SymlinkAt(env.ctx, env.creds, env.noFollowPop("dir/link"), "pinned-0"); err != nil {
		t.Fatalf("SymlinkAt: %v", err)
	}
	linkVD, err := env.vfsObj.GetDentryAt(env.ctx, env.creds, env.noFollowPop("dir/link"), &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(dir/link): %v", err)
	}
	defer linkVD.DecRef(env.ctx)

	dirVD, err := env.vfsObj.GetDentryAt(env.ctx, env.creds, env.pop("dir"), &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(dir): %v", err)
	}
	defer dirVD.DecRef(env.ctx)

	// White out a lower file to test ENOENT on non-creating open and recreation on O_CREAT.
	if err := env.vfsObj.UnlinkAt(env.ctx, env.creds, env.noFollowPop("dir/whiteout-target")); err != nil {
		t.Fatalf("UnlinkAt(whiteout-target): %v", err)
	}
	if _, err := env.vfsObj.OpenAt(env.ctx, env.creds, env.pop("dir/whiteout-target"), &vfs.OpenOptions{Flags: linux.O_RDONLY}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("OpenAt(whiteout-target) = %v, want ENOENT", err)
	}
	recreatedFD := env.createFile(t, "dir/whiteout-target")
	recreatedFD.DecRef(env.ctx)

	const (
		numReaders = 8
		numWriters = 2
		iters      = 150
	)
	var wg sync.WaitGroup
	errCh := make(chan error, numReaders+numWriters+2)

	for r := range numReaders {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range iters {
				name := fmt.Sprintf("dir/pinned-%d", (id+i)%numPinned)
				if _, err := env.vfsObj.StatAt(env.ctx, env.creds, env.pop(name), &vfs.StatOptions{
					Mask: linux.STATX_BASIC_STATS,
				}); err != nil {
					errCh <- fmt.Errorf("StatAt(%q): %w", name, err)
					return
				}
				fd, err := env.vfsObj.OpenAt(env.ctx, env.creds, env.pop(name), &vfs.OpenOptions{
					Flags: linux.O_RDONLY,
				})
				if err != nil {
					errCh <- fmt.Errorf("OpenAt(%q): %w", name, err)
					return
				}
				fd.DecRef(env.ctx)

				// Exercise cached symlink traversal (both StatAt and OpenAt) and dot/dotdot.
				st, err := env.vfsObj.StatAt(env.ctx, env.creds, env.pop("dir/./../dir/link"), &vfs.StatOptions{
					Mask: linux.STATX_INO,
				})
				if err != nil {
					errCh <- fmt.Errorf("StatAt(symlink): %w", err)
					return
				}
				if st.Ino != pinned0Stat.Ino {
					errCh <- fmt.Errorf("StatAt(symlink) ino = %d, want %d", st.Ino, pinned0Stat.Ino)
					return
				}
				sfd, err := env.vfsObj.OpenAt(env.ctx, env.creds, env.pop("dir/link"), &vfs.OpenOptions{Flags: linux.O_RDONLY})
				if err != nil {
					errCh <- fmt.Errorf("OpenAt(dir/link): %w", err)
					return
				}
				sfd.DecRef(env.ctx)

				// Exercise CachedChild on a pinned entry (must be found) and missing entry (must be nil).
				child := env.rootVD.Mount().Filesystem().Impl().CachedChild(dirVD.Dentry(), fmt.Sprintf("pinned-%d", (id+i)%numPinned))
				if child == nil {
					errCh <- fmt.Errorf("CachedChild(pinned-%d) = nil, want non-nil", (id+i)%numPinned)
					return
				}
				child.DecRef(env.ctx)
				if missing := env.rootVD.Mount().Filesystem().Impl().CachedChild(dirVD.Dentry(), "does-not-exist"); missing != nil {
					missing.DecRef(env.ctx)
					errCh <- fmt.Errorf("CachedChild(does-not-exist) = non-nil, want nil")
					return
				}

				// Exercise concurrent cold misses (unpinned multi-level lower path and lower files racing with copy-up).
				if _, err := env.vfsObj.StatAt(env.ctx, env.creds, env.pop("dir/coldsub/leaf"), &vfs.StatOptions{
					Mask: linux.STATX_INO,
				}); err != nil {
					errCh <- fmt.Errorf("StatAt(dir/coldsub/leaf): %w", err)
					return
				}
				lowerName := fmt.Sprintf("dir/lower-%d", (id+i)%numLower)
				if _, err := env.vfsObj.StatAt(env.ctx, env.creds, env.pop(lowerName), &vfs.StatOptions{
					Mask: linux.STATX_BASIC_STATS,
				}); err != nil {
					errCh <- fmt.Errorf("StatAt(%q): %w", lowerName, err)
					return
				}

				// Exercise concurrent cached getDirents under shared dirMu lock.
				dirFD, err := env.vfsObj.OpenAt(env.ctx, env.creds, env.pop("dir"), &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
				if err != nil {
					errCh <- fmt.Errorf("OpenAt(dir): %w", err)
					return
				}
				if err := dirFD.IterDirents(env.ctx, vfs.IterDirentsCallbackFunc(func(vfs.Dirent) error { return nil })); err != nil {
					dirFD.DecRef(env.ctx)
					errCh <- fmt.Errorf("IterDirents(dir): %w", err)
					return
				}
				dirFD.DecRef(env.ctx)
			}
		}(r)
	}

	for w := range numWriters {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range iters {
				name := fmt.Sprintf("dir/ephemeral-%d-%d", id, i)
				renamed := fmt.Sprintf("dir/renamed-%d-%d", id, i)
				fd, err := env.vfsObj.OpenAt(env.ctx, env.creds, env.noFollowPop(name), &vfs.OpenOptions{
					Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
					Mode:  0644,
				})
				if err != nil {
					errCh <- fmt.Errorf("create(%q): %w", name, err)
					return
				}
				fd.DecRef(env.ctx)
				if err := env.vfsObj.RenameAt(env.ctx, env.creds, env.noFollowPop(name), env.noFollowPop(renamed), &vfs.RenameOptions{}); err != nil {
					errCh <- fmt.Errorf("rename(%q -> %q): %w", name, renamed, err)
					return
				}
				if err := env.vfsObj.UnlinkAt(env.ctx, env.creds, env.noFollowPop(renamed)); err != nil {
					errCh <- fmt.Errorf("unlink(%q): %w", renamed, err)
					return
				}
				sub := fmt.Sprintf("dir/tmp-%d-%d", id, i)
				if err := env.vfsObj.MkdirAt(env.ctx, env.creds, env.noFollowPop(sub), &vfs.MkdirOptions{Mode: 0755}); err != nil {
					errCh <- fmt.Errorf("mkdir(%q): %w", sub, err)
					return
				}
				if err := env.vfsObj.RmdirAt(env.ctx, env.creds, env.noFollowPop(sub)); err != nil {
					errCh <- fmt.Errorf("rmdir(%q): %w", sub, err)
					return
				}
			}
		}(w)
	}

	// Trigger concurrent copy-up of lower files while readers stat them.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range numLower {
			name := fmt.Sprintf("dir/lower-%d", i)
			fd, err := env.vfsObj.OpenAt(env.ctx, env.creds, env.pop(name), &vfs.OpenOptions{Flags: linux.O_RDWR})
			if err != nil {
				errCh <- fmt.Errorf("copyUp OpenAt(O_RDWR, %q): %w", name, err)
				return
			}
			fd.DecRef(env.ctx)
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

// TestOpenAtSymlinkAndCreateEdgeCases verifies O_CREAT, O_EXCL, O_NOFOLLOW,
// dangling symlinks, symlink loops, and scoped path resolution across the
// shared and exclusive dirMu paths.
func TestOpenAtSymlinkAndCreateEdgeCases(t *testing.T) {
	env := newTmpfsOverlayEnv(t, nil)
	env.mkdir(t, "dir")
	targetFD := env.createFile(t, "dir/target")
	defer targetFD.DecRef(env.ctx)

	if err := env.vfsObj.SymlinkAt(env.ctx, env.creds, env.noFollowPop("dir/link"), "target"); err != nil {
		t.Fatalf("SymlinkAt(dir/link): %v", err)
	}
	linkVD, err := env.vfsObj.GetDentryAt(env.ctx, env.creds, env.noFollowPop("dir/link"), &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(dir/link): %v", err)
	}
	defer linkVD.DecRef(env.ctx)

	// O_CREAT|O_EXCL rejects an existing symlink with EEXIST.
	if _, err := env.vfsObj.OpenAt(env.ctx, env.creds, env.pop("dir/link"), &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
		Mode:  0644,
	}); !linuxerr.Equals(linuxerr.EEXIST, err) {
		t.Fatalf("OpenAt(O_CREAT|O_EXCL, dir/link) = %v, want EEXIST", err)
	}

	// O_NOFOLLOW rejects a cached symlink with ELOOP.
	if _, err := env.vfsObj.OpenAt(env.ctx, env.creds, env.noFollowPop("dir/link"), &vfs.OpenOptions{
		Flags: linux.O_RDONLY | linux.O_NOFOLLOW,
	}); !linuxerr.Equals(linuxerr.ELOOP, err) {
		t.Fatalf("OpenAt(O_NOFOLLOW, dir/link) = %v, want ELOOP", err)
	}

	// Dangling symlink with O_CREAT|O_EXCL returns EEXIST; with O_CREAT creates target.
	if err := env.vfsObj.SymlinkAt(env.ctx, env.creds, env.noFollowPop("dir/dangling"), "created-via-link"); err != nil {
		t.Fatalf("SymlinkAt(dir/dangling): %v", err)
	}
	if _, err := env.vfsObj.OpenAt(env.ctx, env.creds, env.pop("dir/dangling"), &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
		Mode:  0644,
	}); !linuxerr.Equals(linuxerr.EEXIST, err) {
		t.Fatalf("OpenAt(O_CREAT|O_EXCL, dir/dangling) = %v, want EEXIST", err)
	}
	fd, err := env.vfsObj.OpenAt(env.ctx, env.creds, env.pop("dir/dangling"), &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT,
		Mode:  0644,
	})
	if err != nil {
		t.Fatalf("OpenAt(O_CREAT, dir/dangling): %v", err)
	}
	fd.DecRef(env.ctx)

	// Symlink loop with O_CREAT returns ELOOP (not creating a file).
	if err := env.vfsObj.SymlinkAt(env.ctx, env.creds, env.noFollowPop("dir/loop"), "loop"); err != nil {
		t.Fatalf("SymlinkAt(dir/loop): %v", err)
	}
	if _, err := env.vfsObj.OpenAt(env.ctx, env.creds, env.pop("dir/loop"), &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT,
		Mode:  0644,
	}); !linuxerr.Equals(linuxerr.ELOOP, err) {
		t.Fatalf("OpenAt(O_CREAT, dir/loop) = %v, want ELOOP", err)
	}

	// Concurrent O_CREAT|O_EXCL race: exactly one caller must succeed.
	const racers = 8
	var wins atomic.Int32
	var wg sync.WaitGroup
	errCh := make(chan error, racers)
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rfd, err := env.vfsObj.OpenAt(env.ctx, env.creds, env.noFollowPop("dir/race-excl"), &vfs.OpenOptions{
				Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
				Mode:  0644,
			})
			if err == nil {
				wins.Add(1)
				rfd.DecRef(env.ctx)
				return
			}
			if !linuxerr.Equals(linuxerr.EEXIST, err) {
				errCh <- fmt.Errorf("unexpected error: %w", err)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if got := wins.Load(); got != 1 {
		t.Fatalf("O_CREAT|O_EXCL race winners = %d, want 1", got)
	}

	// Scoped resolution (RESOLVE_NO_SYMLINKS / RESOLVE_BENEATH) over cached entries.
	if _, err := env.vfsObj.OpenAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:               env.rootVD,
		Start:              env.rootVD,
		Path:               fspath.Parse("dir/link"),
		FollowFinalSymlink: true,
		ResolveFlags:       linux.RESOLVE_NO_SYMLINKS,
	}, &vfs.OpenOptions{Flags: linux.O_RDONLY}); !linuxerr.Equals(linuxerr.ELOOP, err) {
		t.Fatalf("OpenAt(RESOLVE_NO_SYMLINKS, dir/link) = %v, want ELOOP", err)
	}
	beneathFD, err := env.vfsObj.OpenAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:               env.rootVD,
		Start:              env.rootVD,
		Path:               fspath.Parse("dir/../dir/target"),
		FollowFinalSymlink: true,
		ResolveFlags:       linux.RESOLVE_BENEATH,
	}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt(RESOLVE_BENEATH, dir/../dir/target): %v", err)
	}
	beneathFD.DecRef(env.ctx)

	// EACCES takes precedence over EISDIR on O_CREAT with trailing slash.
	unpriv := auth.NewUserCredentials(1000, 1000, nil, nil, env.creds.UserNamespace)
	if err := env.vfsObj.MkdirAt(env.ctx, env.creds, env.noFollowPop("noexec"), &vfs.MkdirOptions{Mode: 0600}); err != nil {
		t.Fatalf("MkdirAt(noexec): %v", err)
	}
	if _, err := env.vfsObj.OpenAt(env.ctx, unpriv, &vfs.PathOperation{
		Root:  env.rootVD,
		Start: env.rootVD,
		Path:  fspath.Parse("noexec/sub/"),
	}, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_CREAT, Mode: 0644}); !linuxerr.Equals(linuxerr.EACCES, err) {
		t.Fatalf("OpenAt(noexec/sub/, O_CREAT) = %v, want EACCES", err)
	}
}

// TestStackedOverlayDirRWMutex verifies stacked overlays (stackDepth == 2),
// including cached lookups, cached symlink traversal, CachedChild, and deep
// directory copy-up via LockBypass/UnlockBypass.
func TestStackedOverlayDirRWMutex(t *testing.T) {
	inner := newTmpfsOverlayEnv(t, func(ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, lowerRoot vfs.VirtualDentry) {
		for _, p := range []string{"sub1", "sub1/sub2", "sub1/sub2/sub3", "inner1", "inner1/inner2", "inner1/inner2/inner3"} {
			if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{
				Root: lowerRoot, Start: lowerRoot, Path: fspath.Parse(p),
			}, &vfs.MkdirOptions{Mode: 0755}); err != nil {
				t.Fatalf("lower MkdirAt(%q): %v", p, err)
			}
		}
		populateDirFile(t, ctx, creds, vfsObj, lowerRoot, "sub1/sub2/sub3/file")
		populateDirFile(t, ctx, creds, vfsObj, lowerRoot, "inner1/inner2/inner3/file")
		if err := vfsObj.SymlinkAt(ctx, creds, &vfs.PathOperation{
			Root: lowerRoot, Start: lowerRoot, Path: fspath.Parse("sub1/link"),
		}, "sub2/sub3/file"); err != nil {
			t.Fatalf("lower SymlinkAt: %v", err)
		}
	})

	outerUpperMnt, err := inner.vfsObj.MountDisconnected(inner.ctx, inner.creds, "", tmpfs.Name, &vfs.MountOptions{})
	if err != nil {
		t.Fatalf("MountDisconnected(outerUpper): %v", err)
	}
	outerUpperRoot := vfs.MakeVirtualDentry(outerUpperMnt, outerUpperMnt.Root())
	outerMntns, err := inner.vfsObj.NewMountNamespace(inner.ctx, inner.creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalMount: true,
			InternalData: FilesystemOptions{
				UpperRoot:  outerUpperRoot,
				LowerRoots: []vfs.VirtualDentry{inner.rootVD},
			},
		},
	}, nil)
	outerUpperMnt.DecRef(inner.ctx)
	if err != nil {
		t.Fatalf("NewMountNamespace(outer): %v", err)
	}
	ctx := vfs.WithMountNamespace(inner.ctx, outerMntns)
	outerRoot := outerMntns.Root(ctx)
	t.Cleanup(func() {
		outerRoot.DecRef(ctx)
		outerMntns.DecRef(ctx)
	})

	pop := func(path string) *vfs.PathOperation {
		return &vfs.PathOperation{Root: outerRoot, Start: outerRoot, Path: fspath.Parse(path), FollowFinalSymlink: true}
	}

	// Pin sub1/link and sub1/sub2/sub3/file, then exercise cached lookups and CachedChild.
	fileFD, err := inner.vfsObj.OpenAt(ctx, inner.creds, pop("sub1/sub2/sub3/file"), &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt(outer file): %v", err)
	}
	defer fileFD.DecRef(ctx)

	linkVD, err := inner.vfsObj.GetDentryAt(ctx, inner.creds, &vfs.PathOperation{
		Root: outerRoot, Start: outerRoot, Path: fspath.Parse("sub1/link"),
	}, &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(outer sub1/link): %v", err)
	}
	defer linkVD.DecRef(ctx)

	if _, err := inner.vfsObj.StatAt(ctx, inner.creds, pop("sub1/link"), &vfs.StatOptions{Mask: linux.STATX_INO}); err != nil {
		t.Fatalf("StatAt(outer sub1/link): %v", err)
	}
	sub1VD, err := inner.vfsObj.GetDentryAt(ctx, inner.creds, pop("sub1"), &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(outer sub1): %v", err)
	}
	defer sub1VD.DecRef(ctx)
	child := outerRoot.Mount().Filesystem().Impl().CachedChild(sub1VD.Dentry(), "link")
	if child == nil {
		t.Fatalf("outer CachedChild(sub1, link) = nil, want non-nil")
	}
	child.DecRef(ctx)

	// Rename a deep lower directory on the outer overlay (stackDepth == 2) to
	// exercise copyUpDescendantsAtDepthLocked depth >= 1 (LockBypass/UnlockBypass).
	if err := inner.vfsObj.RenameAt(ctx, inner.creds, &vfs.PathOperation{
		Root: outerRoot, Start: outerRoot, Path: fspath.Parse("sub1"),
	}, &vfs.PathOperation{
		Root: outerRoot, Start: outerRoot, Path: fspath.Parse("sub1_moved"),
	}, &vfs.RenameOptions{}); err != nil {
		t.Fatalf("RenameAt(outer sub1): %v", err)
	}
	if _, err := inner.vfsObj.StatAt(ctx, inner.creds, pop("sub1_moved/sub2/sub3/file"), &vfs.StatOptions{Mask: linux.STATX_INO}); err != nil {
		t.Fatalf("StatAt(outer sub1_moved/sub2/sub3/file): %v", err)
	}

	// Rename a deep lower directory on the inner overlay (stackDepth == 1) as well.
	if err := inner.vfsObj.RenameAt(inner.ctx, inner.creds, &vfs.PathOperation{
		Root: inner.rootVD, Start: inner.rootVD, Path: fspath.Parse("inner1"),
	}, &vfs.PathOperation{
		Root: inner.rootVD, Start: inner.rootVD, Path: fspath.Parse("inner1_moved"),
	}, &vfs.RenameOptions{}); err != nil {
		t.Fatalf("RenameAt(inner inner1): %v", err)
	}
	if _, err := inner.vfsObj.StatAt(inner.ctx, inner.creds, inner.pop("inner1_moved/inner2/inner3/file"), &vfs.StatOptions{Mask: linux.STATX_INO}); err != nil {
		t.Fatalf("StatAt(inner inner1_moved/inner2/inner3/file): %v", err)
	}
}

// TestRenameLowerDirConcurrentCachedChild verifies that RenameAt holds
// renamed.dirMu for writing during copyUpDescendantsLocked so concurrent
// CachedChild readers do not race with child insertions into renamed.children.
func TestRenameLowerDirConcurrentCachedChild(t *testing.T) {
	const numChildren = 32
	env := newTmpfsOverlayEnv(t, func(ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, lowerRoot vfs.VirtualDentry) {
		if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{
			Root: lowerRoot, Start: lowerRoot, Path: fspath.Parse("dir"),
		}, &vfs.MkdirOptions{Mode: 0755}); err != nil {
			t.Fatalf("lower MkdirAt(dir): %v", err)
		}
		for i := range numChildren {
			populateDirFile(t, ctx, creds, vfsObj, lowerRoot, fmt.Sprintf("dir/f%d", i))
		}
	})

	dirVD, err := env.vfsObj.GetDentryAt(env.ctx, env.creds, env.pop("dir"), &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(dir): %v", err)
	}
	defer dirVD.DecRef(env.ctx)

	fsImpl := env.rootVD.Mount().Filesystem().Impl()
	var stop atomic.Bool
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				for i := range numChildren {
					if child := fsImpl.CachedChild(dirVD.Dentry(), fmt.Sprintf("f%d", i)); child != nil {
						child.DecRef(env.ctx)
					}
				}
			}
		}()
	}

	err = env.vfsObj.RenameAt(env.ctx, env.creds, env.noFollowPop("dir"), env.noFollowPop("dir_moved"), &vfs.RenameOptions{})
	stop.Store(true)
	wg.Wait()
	if err != nil {
		t.Fatalf("RenameAt(dir -> dir_moved): %v", err)
	}
}

func setupOverlayBenchTree(b *testing.B, depth, numFiles int) (*tmpfsOverlayEnv, []string) {
	b.Helper()
	env := newTmpfsOverlayEnv(b, nil)
	prefix := ""
	for d := range depth {
		if prefix == "" {
			prefix = fmt.Sprintf("d%d", d)
		} else {
			prefix = fmt.Sprintf("%s/d%d", prefix, d)
		}
		env.mkdir(b, prefix)
	}

	paths := make([]string, numFiles)
	fds := make([]*vfs.FileDescription, numFiles)
	for i := range numFiles {
		p := fmt.Sprintf("%s/f%d", prefix, i)
		paths[i] = p
		fds[i] = env.createFile(b, p)
	}
	b.Cleanup(func() {
		for _, fd := range fds {
			fd.DecRef(env.ctx)
		}
	})
	return env, paths
}

func BenchmarkOverlayStatParallel(b *testing.B) {
	for _, depth := range []int{1, 4} {
		b.Run(fmt.Sprintf("depth=%d", depth), func(b *testing.B) {
			const numFiles = 16
			env, paths := setupOverlayBenchTree(b, depth, numFiles)

			parsed := make([]fspath.Path, len(paths))
			for i, p := range paths {
				parsed[i] = fspath.Parse(p)
			}

			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				opts := vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}
				i := 0
				for pb.Next() {
					pop := vfs.PathOperation{
						Root:               env.rootVD,
						Start:              env.rootVD,
						Path:               parsed[i%len(parsed)],
						FollowFinalSymlink: true,
					}
					if _, err := env.vfsObj.StatAt(env.ctx, env.creds, &pop, &opts); err != nil {
						b.Errorf("StatAt: %v", err)
						return
					}
					i++
				}
			})
		})
	}
}

func BenchmarkOverlayOpenParallel(b *testing.B) {
	for _, depth := range []int{1, 4} {
		b.Run(fmt.Sprintf("depth=%d", depth), func(b *testing.B) {
			const numFiles = 16
			env, paths := setupOverlayBenchTree(b, depth, numFiles)

			parsed := make([]fspath.Path, len(paths))
			for i, p := range paths {
				parsed[i] = fspath.Parse(p)
			}

			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				opts := vfs.OpenOptions{Flags: linux.O_RDONLY}
				i := 0
				for pb.Next() {
					pop := vfs.PathOperation{
						Root:               env.rootVD,
						Start:              env.rootVD,
						Path:               parsed[i%len(parsed)],
						FollowFinalSymlink: true,
					}
					fd, err := env.vfsObj.OpenAt(env.ctx, env.creds, &pop, &opts)
					if err != nil {
						b.Errorf("OpenAt: %v", err)
						return
					}
					fd.DecRef(env.ctx)
					i++
				}
			})
		})
	}
}

func BenchmarkOverlayStatSequential(b *testing.B) {
	for _, depth := range []int{1, 4} {
		b.Run(fmt.Sprintf("depth=%d", depth), func(b *testing.B) {
			env, paths := setupOverlayBenchTree(b, depth, 1)

			pop := vfs.PathOperation{
				Root:               env.rootVD,
				Start:              env.rootVD,
				Path:               fspath.Parse(paths[0]),
				FollowFinalSymlink: true,
			}
			opts := vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}

			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if _, err := env.vfsObj.StatAt(env.ctx, env.creds, &pop, &opts); err != nil {
					b.Fatalf("StatAt: %v", err)
				}
			}
		})
	}
}

func BenchmarkOverlayStatMiss(b *testing.B) {
	env := newTmpfsOverlayEnv(b, nil)
	env.mkdir(b, "d0")
	// Pin d0 so each iteration measures a single-component cold lookup miss on d0/cold.
	d0VD, err := env.vfsObj.GetDentryAt(env.ctx, env.creds, env.pop("d0"), &vfs.GetDentryOptions{})
	if err != nil {
		b.Fatalf("GetDentryAt(d0): %v", err)
	}
	b.Cleanup(func() { d0VD.DecRef(env.ctx) })

	fd := env.createFile(b, "d0/cold")
	fd.DecRef(env.ctx)

	pop := vfs.PathOperation{
		Root:               env.rootVD,
		Start:              env.rootVD,
		Path:               fspath.Parse("d0/cold"),
		FollowFinalSymlink: true,
	}
	opts := vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := env.vfsObj.StatAt(env.ctx, env.creds, &pop, &opts); err != nil {
			b.Fatalf("StatAt: %v", err)
		}
	}
}

func BenchmarkOverlayStatMissParallel(b *testing.B) {
	const numFiles = 16
	env := newTmpfsOverlayEnv(b, nil)
	env.mkdir(b, "d0")
	// Pin d0 while leaving leaves unpinned so concurrent stats miss in d0.children.
	d0VD, err := env.vfsObj.GetDentryAt(env.ctx, env.creds, env.pop("d0"), &vfs.GetDentryOptions{})
	if err != nil {
		b.Fatalf("GetDentryAt(d0): %v", err)
	}
	b.Cleanup(func() { d0VD.DecRef(env.ctx) })

	parsed := make([]fspath.Path, numFiles)
	for i := range numFiles {
		p := fmt.Sprintf("d0/cold%d", i)
		fd := env.createFile(b, p)
		fd.DecRef(env.ctx)
		parsed[i] = fspath.Parse(p)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		opts := vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}
		i := 0
		for pb.Next() {
			pop := vfs.PathOperation{
				Root:               env.rootVD,
				Start:              env.rootVD,
				Path:               parsed[i%len(parsed)],
				FollowFinalSymlink: true,
			}
			if _, err := env.vfsObj.StatAt(env.ctx, env.creds, &pop, &opts); err != nil {
				b.Errorf("StatAt: %v", err)
				return
			}
			i++
		}
	})
}
