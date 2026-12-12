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
	"slices"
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

type limitedFSType struct{}

func (limitedFSType) Name() string            { return "limited" }
func (limitedFSType) Release(context.Context) {}

type limitedFSOpts struct {
	limit         uint64
	depth         int
	onPrepareSave func()
	deleted       func(*vfs.Dentry) bool
}

type limitedFS struct {
	vfsfs vfs.Filesystem
	vfs.FilesystemImpl
	inner         *vfs.Filesystem
	limit         uint64
	depth         int
	onPrepareSave func()
	deleted       func(*vfs.Dentry) bool
}

func (fstype limitedFSType) GetFilesystem(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, source string, opts vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	o := opts.InternalData.(limitedFSOpts)
	inner, root, err := (tmpfs.FilesystemType{}).GetFilesystem(ctx, vfsObj, creds, source, vfs.GetFilesystemOptions{})
	if err != nil {
		return nil, nil, err
	}
	fs := &limitedFS{FilesystemImpl: inner.Impl(), inner: inner, limit: o.limit, depth: o.depth, onPrepareSave: o.onPrepareSave, deleted: o.deleted}
	fs.vfsfs.Init(vfsObj, fstype, fs)
	return &fs.vfsfs, root, nil
}

func (fs *limitedFS) Release(ctx context.Context)                                       { fs.inner.DecRef(ctx) }
func (fs *limitedFS) OverlayDentryCacheLimit() uint64                                   { return fs.limit }
func (fs *limitedFS) StackDepth() int                                                   { return fs.depth }
func (fs *limitedFS) LandlockDetachDeletedOnSave() bool                                 { return fs.deleted != nil }
func (fs *limitedFS) LandlockFileDeletedOnSave(d *vfs.Dentry) bool                      { return fs.deleted(d) }
func (fs *limitedFS) LandlockStackDepth() int                                           { return fs.depth }
func (fs *limitedFS) BeforeResume(context.Context)                                      {}
func (fs *limitedFS) CompleteRestore(context.Context, vfs.CompleteRestoreOptions) error { return nil }
func (fs *limitedFS) PrepareSave(context.Context, vfs.PrepareSaveOptions) error {
	if fs.onPrepareSave != nil {
		fs.onPrepareSave()
	}
	return nil
}

type ovlEnv struct {
	t      *testing.T
	ctx    context.Context
	creds  *auth.Credentials
	vfsObj *vfs.VirtualFilesystem
	clean  []func()
}

func newOvlEnv(t *testing.T) *ovlEnv {
	t.Helper()
	ctx := contexttest.Context(t)
	v := &vfs.VirtualFilesystem{}
	if err := v.Init(ctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	v.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	v.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	v.MustRegisterFilesystemType("limited", limitedFSType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	e := &ovlEnv{t: t, ctx: ctx, creds: auth.CredentialsFromContext(ctx), vfsObj: v}
	if mf := pgalloc.MemoryFileFromContext(ctx); mf != nil {
		e.clean = append(e.clean, mf.Destroy)
	}
	e.clean = append(e.clean, func() { v.Release(ctx) })
	return e
}

func (e *ovlEnv) close() {
	for i := len(e.clean) - 1; i >= 0; i-- {
		e.clean[i]()
	}
	e.clean = nil
}

func (e *ovlEnv) must(op string, err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatalf("%s: %v", op, err)
	}
}

func (e *ovlEnv) pop(root vfs.VirtualDentry, p string) *vfs.PathOperation {
	return &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(p)}
}

func (e *ovlEnv) mount(fsType string, data any, internal bool) (*vfs.Mount, vfs.VirtualDentry) {
	e.t.Helper()
	mnt, err := e.vfsObj.MountDisconnected(e.ctx, e.creds, "", fsType, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{InternalMount: internal, InternalData: data},
	})
	e.must("mount "+fsType, err)
	e.clean = append(e.clean, func() { mnt.DecRef(e.ctx) })
	return mnt, vfs.MakeVirtualDentry(mnt, mnt.Root())
}

func (e *ovlEnv) mountOverlay(upper vfs.VirtualDentry, lowers []vfs.VirtualDentry, internal bool) (vfs.VirtualDentry, *filesystem, func()) {
	e.t.Helper()
	mnt, err := e.vfsObj.MountDisconnected(e.ctx, e.creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{InternalMount: internal, InternalData: FilesystemOptions{UpperRoot: upper, LowerRoots: lowers}},
	})
	e.must("mount overlay", err)
	root := vfs.MakeVirtualDentry(mnt, mnt.Root())
	root.IncRef()
	return root, mnt.Filesystem().Impl().(*filesystem), func() { root.DecRef(e.ctx); mnt.DecRef(e.ctx) }
}

func (e *ovlEnv) mknod(root vfs.VirtualDentry, mode linux.FileMode, names ...string) {
	for _, n := range names {
		e.must("MknodAt "+n, e.vfsObj.MknodAt(e.ctx, e.creds, e.pop(root, n), &vfs.MknodOptions{Mode: mode}))
	}
}

func (e *ovlEnv) stat(root vfs.VirtualDentry, p string) {
	_, err := e.vfsObj.StatAt(e.ctx, e.creds, e.pop(root, p), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	e.must("StatAt "+p, err)
}

func (e *ovlEnv) get(root vfs.VirtualDentry, p string) vfs.VirtualDentry {
	vd, err := e.vfsObj.GetDentryAt(e.ctx, e.creds, e.pop(root, p), &vfs.GetDentryOptions{})
	e.must("GetDentryAt "+p, err)
	return vd
}

func (e *ovlEnv) evictable(root vfs.VirtualDentry, p string) bool {
	vd := e.get(root, p)
	defer vd.DecRef(e.ctx)
	return vd.Dentry().IsEvictable()
}

func childOf(dir *dentry, name string) *dentry {
	dir.dirMu.NestedLock(dir.dirLockIndex(dirLockD1))
	defer dir.dirMu.NestedUnlock(dir.dirLockIndex(dirLockD1))
	return dir.children[name]
}

func cacheLen(fs *filesystem) uint64 {
	fs.dentryCache.mu.Lock()
	defer fs.dentryCache.mu.Unlock()
	return fs.dentryCache.dentriesLen
}

func TestOverlayDentryCacheLimit(t *testing.T) {
	for _, tc := range []struct {
		name             string
		lowerLimit, want uint64
		internal, evict  bool
		statN            int
		wantCached       uint64
	}{
		{"zero", 0, 0, true, false, 6, 0},
		{"user_mount", 1000, 0, false, false, 6, 0},
		{"limit_4", 4, 4, true, true, 5, 3},
		{"limit_10", 10, 10, true, false, 6, 6},
		{"limit_5000", 5000, 5000, true, false, 6, 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newOvlEnv(t)
			defer e.close()
			_, upper := e.mount(tmpfs.Name, nil, false)
			_, lower := e.mount("limited", limitedFSOpts{limit: tc.lowerLimit}, false)
			for i := range tc.statN {
				e.mknod(lower, linux.S_IFREG|0644, fmt.Sprintf("f%02d", i))
			}
			ovlVD, ovlFS, clean := e.mountOverlay(upper, []vfs.VirtualDentry{lower}, tc.internal)
			defer clean()
			if ovlFS.maxCachedDentries != tc.want {
				t.Fatalf("maxCachedDentries = %d, want %d", ovlFS.maxCachedDentries, tc.want)
			}
			for i := range tc.statN {
				e.stat(ovlVD, fmt.Sprintf("f%02d", i))
			}
			if tc.want == 0 {
				e.get(ovlVD, "f00").DecRef(e.ctx)
			}
			root := ovlVD.Dentry().Impl().(*dentry)
			root.dirMu.NestedLock(root.dirLockIndex(dirLockD1))
			nChildren := uint64(len(root.children))
			root.dirMu.NestedUnlock(root.dirLockIndex(dirLockD1))
			if cacheLen(ovlFS) != tc.wantCached || nChildren != tc.wantCached || e.evictable(lower, "f00") != tc.evict {
				t.Errorf("cached=%d children=%d evictable=%t, want %d %d %t", cacheLen(ovlFS), nChildren, e.evictable(lower, "f00"), tc.wantCached, tc.wantCached, tc.evict)
			}
		})
	}

	t.Run("bypasses", func(t *testing.T) {
		e := newOvlEnv(t)
		defer e.close()
		_, up := e.mount(tmpfs.Name, nil, false)
		_, l1 := e.mount("limited", limitedFSOpts{limit: 100}, false)
		_, l2 := e.mount("limited", limitedFSOpts{limit: 100}, false)
		_, l0 := e.mount("limited", limitedFSOpts{limit: 0}, false)
		innerVD, innerFS, cleanInner := e.mountOverlay(up, []vfs.VirtualDentry{l1}, true)
		defer cleanInner()
		if innerFS.maxCachedDentries != 100 {
			t.Errorf("inner maxCachedDentries = %d, want 100", innerFS.maxCachedDentries)
		}
		for _, tc := range []struct {
			name   string
			upper  vfs.VirtualDentry
			lowers []vfs.VirtualDentry
		}{
			{"multi_lower", up, []vfs.VirtualDentry{l1, l2}},
			{"limited_upper", l1, []vfs.VirtualDentry{l2}},
			{"zero_upper", l0, []vfs.VirtualDentry{l2}},
			{"stacked_outer", up, []vfs.VirtualDentry{innerVD}},
			{"tmpfs_lower", up, []vfs.VirtualDentry{up}},
		} {
			_, fs, clean := e.mountOverlay(tc.upper, tc.lowers, true)
			clean()
			if fs.maxCachedDentries != 0 {
				t.Errorf("%s: maxCachedDentries = %d, want 0", tc.name, fs.maxCachedDentries)
			}
		}
	})
}

func TestOverlayUpperNonDirNotCached(t *testing.T) {
	e := newOvlEnv(t)
	defer e.close()
	mntns, err := e.vfsObj.NewMountNamespace(e.ctx, e.creds, "", tmpfs.Name, &vfs.MountOptions{}, nil)
	e.must("NewMountNamespace", err)
	defer mntns.DecRef(e.ctx)
	e.ctx = vfs.WithMountNamespace(e.ctx, mntns)

	_, upper := e.mount(tmpfs.Name, nil, false)
	_, lower := e.mount("limited", limitedFSOpts{limit: 100}, false)
	e.mknod(lower, linux.S_IFREG|0644, "lower_reg", "copyup_open", "copyup_xattr", "copyup_rename")
	e.mknod(lower, linux.S_IFIFO|0644, "lower_fifo")
	e.must("SymlinkAt", e.vfsObj.SymlinkAt(e.ctx, e.creds, e.pop(lower, "lower_link"), "lower_reg"))

	ovlVD, ovlFS, clean := e.mountOverlay(upper, []vfs.VirtualDentry{lower}, true)
	defer clean()
	root := ovlVD.Dentry().Impl().(*dentry)
	has := func(n string) bool { return childOf(root, n) != nil }

	e.stat(ovlVD, "lower_reg")
	_, err = e.vfsObj.ReadlinkAt(e.ctx, e.creds, e.pop(ovlVD, "lower_link"))
	e.must("ReadlinkAt", err)
	e.stat(ovlVD, "lower_fifo")
	e.must("MkdirAt", e.vfsObj.MkdirAt(e.ctx, e.creds, e.pop(ovlVD, "upper_dir"), &vfs.MkdirOptions{Mode: 0755}))
	e.stat(ovlVD, "upper_dir")
	fd, err := e.vfsObj.OpenAt(e.ctx, e.creds, e.pop(ovlVD, "upper_reg"), &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0600})
	e.must("OpenAt(upper_reg)", err)
	fd.DecRef(e.ctx)
	if !has("lower_reg") || !has("lower_link") || has("lower_fifo") || !has("upper_dir") || has("upper_reg") {
		t.Fatalf("admission: reg=%t link=%t fifo=%t dir=%t upreg=%t", has("lower_reg"), has("lower_link"), has("lower_fifo"), has("upper_dir"), has("upper_reg"))
	}

	for _, n := range []string{"copyup_open", "copyup_xattr", "copyup_rename"} {
		e.stat(ovlVD, n)
	}
	rwFD, err := e.vfsObj.OpenAt(e.ctx, e.creds, e.pop(ovlVD, "copyup_open"), &vfs.OpenOptions{Flags: linux.O_RDWR})
	e.must("OpenAt(copyup_open)", err)
	rwFD.DecRef(e.ctx)
	e.must("SetXattrAt", e.vfsObj.SetXattrAt(e.ctx, e.creds, e.pop(ovlVD, "copyup_xattr"), &vfs.SetXattrOptions{Name: "user.k", Value: "v"}))
	e.must("RenameAt", e.vfsObj.RenameAt(e.ctx, e.creds, e.pop(ovlVD, "copyup_rename"), e.pop(ovlVD, "copyup_renamed"), &vfs.RenameOptions{}))
	for _, tc := range [][2]string{{"copyup_open", "copyup_open"}, {"copyup_xattr", "copyup_xattr"}, {"copyup_renamed", "copyup_rename"}} {
		if has(tc[0]) || !e.evictable(lower, tc[1]) {
			t.Errorf("%s: has=%t lowerEvictable=%t", tc[0], has(tc[0]), e.evictable(lower, tc[1]))
		}
	}
	if got := cacheLen(ovlFS); got != 3 {
		t.Errorf("cacheLen = %d, want 3", got)
	}
}

func TestOverlayReleaseAndMarkEvictable(t *testing.T) {
	e := newOvlEnv(t)
	defer e.close()
	_, upper := e.mount(tmpfs.Name, nil, false)
	_, lower := e.mount("limited", limitedFSOpts{limit: 100}, false)
	e.mknod(lower, linux.S_IFREG|0644, "cached", "evictable", "watched")
	ovlVD, ovlFS, clean := e.mountOverlay(upper, []vfs.VirtualDentry{lower}, true)
	root := ovlVD.Dentry().Impl().(*dentry)

	e.get(ovlVD, "cached").DecRef(e.ctx)
	evictVD := e.get(ovlVD, "evictable")
	evictVD.Dentry().MarkEvictable()
	evictVD.DecRef(e.ctx)
	if cacheLen(ovlFS) != 1 || childOf(root, "cached") == nil || childOf(root, "evictable") != nil {
		t.Fatalf("unwatched MarkEvictable: len=%d", cacheLen(ovlFS))
	}

	inotifyFD, err := vfs.NewInotifyFD(e.ctx, e.vfsObj, linux.O_NONBLOCK)
	e.must("NewInotifyFD", err)
	defer inotifyFD.DecRef(e.ctx)
	ino := inotifyFD.Impl().(*vfs.Inotify)
	watchedVD := e.get(ovlVD, "watched")
	wd := ino.AddWatch(watchedVD.Dentry(), linux.IN_ATTRIB)
	watchedVD.Dentry().MarkEvictable()
	watchedVD.DecRef(e.ctx)
	if childOf(root, "watched") == nil {
		t.Fatal("watched dentry dropped while watch active")
	}
	e.must("RmWatch", ino.RmWatch(e.ctx, wd))
	if cacheLen(ovlFS) != 1 || childOf(root, "watched") != nil {
		t.Fatalf("after RmWatch: len=%d watched=%t", cacheLen(ovlFS), childOf(root, "watched") != nil)
	}

	// Release drains cached leaves (marking them evictable) without marking lower root evictable.
	clean()
	if lower.Dentry().IsEvictable() || !e.evictable(lower, "cached") {
		t.Errorf("after Release: lowerRootEvictable=%t cachedEvictable=%t", lower.Dentry().IsEvictable(), e.evictable(lower, "cached"))
	}
}

func TestPrepareSaveDrainsOverlayBeforeLower(t *testing.T) {
	for iter := range 20 {
		func() {
			e := newOvlEnv(t)
			defer e.close()
			_, upper := e.mount(tmpfs.Name, nil, false)
			var (
				ovlFS        *filesystem
				ovlVD        vfs.VirtualDentry
				order        []int
				deletedLower *vfs.Dentry
			)
			e.mount("limited", limitedFSOpts{depth: 2, onPrepareSave: func() {
				order = append(order, 2)
				if cacheLen(ovlFS) == 0 {
					t.Errorf("iter %d: overlay drained before depth-2 PrepareSave", iter)
				}
			}}, false)
			_, lower := e.mount("limited", limitedFSOpts{
				limit:   1000,
				deleted: func(d *vfs.Dentry) bool { return d == deletedLower },
				onPrepareSave: func() {
					order = append(order, 0)
					root := ovlVD.Dentry().Impl().(*dentry)
					sub := childOf(root, "sub")
					if cacheLen(ovlFS) != 0 || childOf(root, "unpinned") != nil || sub == nil ||
						childOf(sub, "live") == nil || childOf(sub, "watched") == nil || childOf(sub, "cached") != nil || childOf(sub, "ruled") != nil {
						t.Errorf("iter %d: unexpected state during lower PrepareSave (cacheLen=%d)", iter, cacheLen(ovlFS))
					}
				},
			}, false)
			for _, d := range []string{"sub", "unpinned"} {
				e.must("MkdirAt "+d, e.vfsObj.MkdirAt(e.ctx, e.creds, e.pop(lower, d), &vfs.MkdirOptions{Mode: 0755}))
			}
			e.mknod(lower, linux.S_IFREG|0644, "sub/live", "sub/watched", "sub/cached", "sub/ruled", "unpinned/g00")
			var clean func()
			ovlVD, ovlFS, clean = e.mountOverlay(upper, []vfs.VirtualDentry{lower}, true)
			defer clean()

			liveVD := e.get(ovlVD, "sub/live")
			defer liveVD.DecRef(e.ctx)
			inotifyFD, err := vfs.NewInotifyFD(e.ctx, e.vfsObj, linux.O_NONBLOCK)
			e.must("NewInotifyFD", err)
			defer inotifyFD.DecRef(e.ctx)
			watchedVD := e.get(ovlVD, "sub/watched")
			_ = inotifyFD.Impl().(*vfs.Inotify).AddWatch(watchedVD.Dentry(), linux.IN_ATTRIB)
			watchedVD.DecRef(e.ctx)
			// A Landlock object holds the only reference on an overlay file
			// whose lower file counts as deleted; PrepareSave detaches it.
			ruledVD := e.get(ovlVD, "sub/ruled")
			obj, err := ovlVD.Mount().Filesystem().LandlockObject(ruledVD.Dentry())
			e.must("LandlockObject", err)
			defer obj.DecRef(e.ctx)
			deletedLower = ruledVD.Dentry().Impl().(*dentry).lowerVDs[0].Dentry()
			ruledVD.DecRef(e.ctx)
			e.stat(ovlVD, "sub/cached")
			e.stat(ovlVD, "unpinned/g00")

			e.must("PrepareSave", e.vfsObj.PrepareSave(e.ctx, vfs.PrepareSaveOptions{}))
			if !slices.Equal(order, []int{2, 0}) {
				t.Fatalf("iter %d: PrepareSave order = %v, want [2 0]", iter, order)
			}
			e.vfsObj.BeforeResume(e.ctx)
			e.stat(ovlVD, "unpinned/g00")
		}()
	}
}
