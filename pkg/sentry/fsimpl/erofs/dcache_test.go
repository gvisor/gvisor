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

package erofs

import (
	"fmt"
	"os"
	"sort"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/erofs"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

func newMultiFileTestImage(numFiles int) []byte {
	const (
		totalBlocks = 6
		rootNid     = 64
		firstFile   = 80
		dirBlock    = 4
	)
	data := make([]byte, totalBlocks*int(hostarch.PageSize))
	sb := erofs.SuperBlock{
		Magic:         erofs.SuperBlockMagicV1,
		BlockSizeBits: uint8(hostarch.PageShift),
		RootNid:       rootNid,
		Blocks:        totalBlocks,
	}
	sb.MarshalUnsafe(data[erofs.SuperBlockOffset:])

	type entry struct {
		name     string
		nid      uint64
		fileType uint8
	}
	entries := []entry{
		{name: ".", nid: rootNid, fileType: linux.FT_DIR},
		{name: "..", nid: rootNid, fileType: linux.FT_DIR},
	}
	for i := range numFiles {
		nid := uint64(firstFile + i)
		ino := erofs.InodeCompact{
			Format: erofs.InodeDataLayoutFlatPlain << erofs.InodeDataLayoutBit,
			Mode:   linux.S_IFREG | 0444,
			Nlink:  1,
		}
		ino.MarshalUnsafe(data[nid<<erofs.InodeSlotBits:])
		entries = append(entries, entry{name: fmt.Sprintf("f%02d", i), nid: nid, fileType: linux.FT_REG_FILE})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })

	blkOff := dirBlock * int(hostarch.PageSize)
	nameOff := uint16(len(entries) * erofs.DirentSize)
	for idx, e := range entries {
		de := erofs.Dirent{NidLow: uint32(e.nid), NameOff: nameOff, FileType: e.fileType}
		de.MarshalUnsafe(data[blkOff+idx*erofs.DirentSize:])
		copy(data[blkOff+int(nameOff):], e.name)
		nameOff += uint16(len(e.name))
	}
	rootIno := erofs.InodeCompact{
		Format:       erofs.InodeDataLayoutFlatPlain << erofs.InodeDataLayoutBit,
		Mode:         linux.S_IFDIR | 0755,
		Size:         uint32(nameOff),
		Nlink:        2,
		RawBlockAddr: dirBlock,
	}
	rootIno.MarshalUnsafe(data[rootNid<<erofs.InodeSlotBits:])
	return data
}

type erofsTestEnv struct {
	ctx    context.Context
	creds  *auth.Credentials
	vfsObj *vfs.VirtualFilesystem
	mntns  *vfs.MountNamespace
	rootVD vfs.VirtualDentry
	fs     *filesystem
}

func mountTestEROFS(t *testing.T, numFiles int) *erofsTestEnv {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "erofs-dcache")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(newMultiFileTestImage(numFiles)); err != nil {
		f.Close()
		t.Fatal(err)
	}
	imageFD, err := unix.Dup(int(f.Fd()))
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	fdOwned := true
	t.Cleanup(func() {
		if fdOwned {
			unix.Close(imageFD)
		}
	})

	ctx := contexttest.Context(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	t.Cleanup(func() { mf.Destroy() })
	creds := auth.CredentialsFromContext(ctx)

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	vfsObj.MustRegisterFilesystemType(Name, &FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	fdOwned = false
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{Data: fmt.Sprintf("ifd=%d", imageFD)},
	}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}

	rootVD := mntns.Root(ctx)
	fs := rootVD.Mount().Filesystem().Impl().(*filesystem)
	t.Cleanup(func() {
		rootVD.DecRef(ctx)
		mntns.DecRef(ctx)
	})
	return &erofsTestEnv{ctx: ctx, creds: creds, vfsObj: vfsObj, mntns: mntns, rootVD: rootVD, fs: fs}
}

func (e *erofsTestEnv) stat(t *testing.T, path string) {
	t.Helper()
	if _, err := e.vfsObj.StatAt(e.ctx, e.creds, &vfs.PathOperation{
		Root: e.rootVD, Start: e.rootVD, Path: fspath.Parse(path),
	}, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}); err != nil {
		t.Fatalf("StatAt(%q): %v", path, err)
	}
}

func (e *erofsTestEnv) hasChild(name string) bool {
	root := e.rootVD.Dentry().Impl().(*dentry)
	root.dirMu.RLock()
	_, ok := root.childMap[name]
	root.dirMu.RUnlock()
	return ok
}

func TestDentryCacheCLOCK(t *testing.T) {
	t.Run("second_chance_and_rotation_cap", func(t *testing.T) {
		env := mountTestEROFS(t, 6)
		env.fs.maxCachedDentries = 3
		for i := range 3 {
			env.stat(t, fmt.Sprintf("f%02d", i))
		}
		// Give f00 a second chance; f03 should evict f01 and keep f00.
		env.stat(t, "f00")
		env.stat(t, "f03")
		if !env.hasChild("f00") || env.hasChild("f01") || !env.hasChild("f03") {
			t.Fatalf("unexpected cache state: f00=%t f01=%t f03=%t", env.hasChild("f00"), env.hasChild("f01"), env.hasChild("f03"))
		}

		// Force all cached entries hot and verify eviction still terminates.
		var entries []*dentry
		env.fs.cacheMu.Lock()
		for d := env.fs.cachedDentries.Front(); d != nil; d = d.Next() {
			entries = append(entries, d)
		}
		env.fs.maxCachedDentries = 2
		env.fs.cacheMu.Unlock()
		for _, d := range entries {
			d.cachingMu.Lock()
			d.cacheUsed = true
			d.cachingMu.Unlock()
		}
		if !env.fs.evictCachedDentry(env.ctx, false) {
			t.Fatal("evictCachedDentry failed when all entries were hot")
		}
	})

	t.Run("revived_scrubbed_on_eviction", func(t *testing.T) {
		env := mountTestEROFS(t, 4)
		env.fs.maxCachedDentries = 2
		env.stat(t, "f00")
		env.stat(t, "f01")

		fd, err := env.vfsObj.OpenAt(env.ctx, env.creds, &vfs.PathOperation{
			Root: env.rootVD, Start: env.rootVD, Path: fspath.Parse("f00"),
		}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(f00): %v", err)
		}
		isCached := func(d *dentry) bool {
			d.cachingMu.Lock()
			defer d.cachingMu.Unlock()
			return d.cached
		}
		// Accessing f02 scrubs revived f00 without evicting f01.
		env.stat(t, "f02")
		if isCached(fd.Dentry().Impl().(*dentry)) || !env.hasChild("f01") || !env.hasChild("f02") {
			fd.DecRef(env.ctx)
			t.Fatalf("revived f00 was not scrubbed cleanly")
		}
		// Closing f00 re-caches it and evicts f01.
		fd.DecRef(env.ctx)
		if !isCached(fd.Dentry().Impl().(*dentry)) || env.hasChild("f01") {
			t.Fatalf("closing f00 did not re-cache and evict f01")
		}
	})

	t.Run("mark_evictable_watch_and_max_zero", func(t *testing.T) {
		env := mountTestEROFS(t, 4)
		env.fs.maxCachedDentries = 1

		// Watched dentry stays pinned across evictions until watch is removed.
		env.stat(t, "f00")
		env.stat(t, "f00")
		inotifyFD, err := vfs.NewInotifyFD(env.ctx, env.vfsObj, 0)
		if err != nil {
			t.Fatalf("NewInotifyFD: %v", err)
		}
		defer inotifyFD.DecRef(env.ctx)
		ino := inotifyFD.Impl().(*vfs.Inotify)
		vd, err := env.vfsObj.GetDentryAt(env.ctx, env.creds, &vfs.PathOperation{
			Root: env.rootVD, Start: env.rootVD, Path: fspath.Parse("f00"),
		}, &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt(f00): %v", err)
		}
		wd, err := ino.AddWatch(vd.Dentry(), linux.IN_ATTRIB)
		vd.DecRef(env.ctx)
		if err != nil {
			t.Fatalf("AddWatch: %v", err)
		}
		env.stat(t, "f01")
		env.stat(t, "f02")
		if !env.hasChild("f00") {
			t.Fatal("watched f00 was evicted")
		}
		if err := ino.RmWatch(env.ctx, wd); err != nil {
			t.Fatalf("RmWatch: %v", err)
		}
		env.stat(t, "f03")
		if env.hasChild("f00") {
			t.Error("f00 was not evicted after RmWatch")
		}

		// MarkEvictable removes cached dentry on DecRef.
		fd, err := env.vfsObj.OpenAt(env.ctx, env.creds, &vfs.PathOperation{
			Root: env.rootVD, Start: env.rootVD, Path: fspath.Parse("f03"),
		}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(f03): %v", err)
		}
		fd.Dentry().MarkEvictable()
		fd.DecRef(env.ctx)
		if env.hasChild("f03") {
			t.Error("f03 remained cached after MarkEvictable + DecRef")
		}

		// maxCachedDentries == 0 disables caching.
		env.fs.maxCachedDentries = 0
		env.stat(t, "f01")
		if env.hasChild("f01") {
			t.Error("f01 remained cached with maxCachedDentries == 0")
		}
	})
}

func TestDentryCacheConcurrentRevivalAndRelease(t *testing.T) {
	env := mountTestEROFS(t, 8)
	env.fs.maxCachedDentries = 2

	inotifyFD, err := vfs.NewInotifyFD(env.ctx, env.vfsObj, 0)
	if err != nil {
		t.Fatalf("NewInotifyFD: %v", err)
	}
	ino := inotifyFD.Impl().(*vfs.Inotify)

	var wg sync.WaitGroup
	errCh := make(chan error, 9)
	for w := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 200 {
				pop := &vfs.PathOperation{
					Root: env.rootVD, Start: env.rootVD,
					Path: fspath.Parse(fmt.Sprintf("f%02d", (id+i)%8)),
				}
				if i%2 == 0 {
					fd, err := env.vfsObj.OpenAt(env.ctx, env.creds, pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
					if err != nil {
						errCh <- err
						return
					}
					fd.DecRef(env.ctx)
				} else if _, err := env.vfsObj.StatAt(env.ctx, env.creds, pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}); err != nil {
					errCh <- err
					return
				}
			}
		}(w)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		pop := &vfs.PathOperation{Root: env.rootVD, Start: env.rootVD, Path: fspath.Parse("f00")}
		for range 50 {
			vd, err := env.vfsObj.GetDentryAt(env.ctx, env.creds, pop, &vfs.GetDentryOptions{})
			if err != nil {
				errCh <- err
				return
			}
			wd, err := ino.AddWatch(vd.Dentry(), linux.IN_ATTRIB)
			vd.DecRef(env.ctx)
			if err != nil {
				errCh <- err
				return
			}
			if err := ino.RmWatch(env.ctx, wd); err != nil {
				errCh <- err
				return
			}
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	inotifyFD.DecRef(env.ctx)

	var listed []*dentry
	env.fs.cacheMu.Lock()
	for d := env.fs.cachedDentries.Front(); d != nil; d = d.Next() {
		listed = append(listed, d)
	}
	if uint64(len(listed)) != env.fs.cachedDentriesLen || env.fs.cachedDentriesLen > env.fs.maxCachedDentries {
		t.Errorf("cache list walked=%d len=%d max=%d", len(listed), env.fs.cachedDentriesLen, env.fs.maxCachedDentries)
	}
	env.fs.cacheMu.Unlock()
	for _, d := range listed {
		d.cachingMu.Lock()
		if !d.cached {
			t.Errorf("cachedDentries entry %q has cached == false", d.name)
		}
		d.cachingMu.Unlock()
	}

	// Verify no zero-ref, unwatched child fell off cachedDentries.
	root := env.rootVD.Dentry().Impl().(*dentry)
	var children []*dentry
	root.dirMu.RLock()
	for _, child := range root.childMap {
		children = append(children, child)
	}
	root.dirMu.RUnlock()
	for _, child := range children {
		child.cachingMu.Lock()
		if child.refs.Load() == 0 && child.inode.watches.Size() == 0 && !child.cached {
			t.Errorf("unreferenced child %q is still in root.childMap with cached == false", child.name)
		}
		child.cachingMu.Unlock()
	}
}
