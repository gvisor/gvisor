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

// dirEntrySpec describes an entry to write into a synthetic EROFS directory block.
type dirEntrySpec struct {
	name     string
	nid      uint64
	fileType uint8
}

// writeDirInode writes a flat-plain directory inode at dirNid whose dirents
// live in block dirBlock. Entries are sorted lexicographically as EROFS requires.
func writeDirInode(data []byte, dirNid uint64, dirBlock uint32, entries []dirEntrySpec) {
	sorted := append([]dirEntrySpec(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].name < sorted[j].name })

	blkOff := int(dirBlock) * int(hostarch.PageSize)
	nameOff := uint16(len(sorted) * erofs.DirentSize)
	for idx, e := range sorted {
		de := erofs.Dirent{
			NidLow:   uint32(e.nid),
			NameOff:  nameOff,
			FileType: e.fileType,
		}
		de.MarshalUnsafe(data[blkOff+idx*erofs.DirentSize:])
		copy(data[blkOff+int(nameOff):], e.name)
		nameOff += uint16(len(e.name))
	}

	ino := erofs.InodeCompact{
		Format:       erofs.InodeDataLayoutFlatPlain << erofs.InodeDataLayoutBit,
		Mode:         linux.S_IFDIR | 0755,
		Size:         uint32(nameOff),
		Nlink:        2,
		RawBlockAddr: dirBlock,
	}
	ino.MarshalUnsafe(data[dirNid<<erofs.InodeSlotBits:])
}

// newMultiFileTestImage constructs an EROFS image with:
//   - /f00 .. /f{numFiles-1} (regular files)
//   - /d0/d1/d2/f00 .. /d0/d1/d2/f{numFiles-1} (nested regular files)
//   - /link -> "f00" (symlink)
func newMultiFileTestImage(numFiles int) []byte {
	// Block 0 holds the superblock and inode slots 64..127; blocks 1..3 hold
	// slots 128..511; directory data blocks start at block 4.
	const (
		totalBlocks = 10
		rootNid     = 64
		d0Nid       = 65
		d1Nid       = 66
		d2Nid       = 67
		linkNid     = 68
		firstFile   = 80
	)
	data := make([]byte, totalBlocks*hostarch.PageSize)
	sb := erofs.SuperBlock{
		Magic:         erofs.SuperBlockMagicV1,
		BlockSizeBits: uint8(hostarch.PageShift),
		RootNid:       rootNid,
		Blocks:        totalBlocks,
	}
	sb.MarshalUnsafe(data[erofs.SuperBlockOffset:])

	// Write symlink inode "link" -> "f00".
	linkIno := erofs.InodeCompact{
		Format: erofs.InodeDataLayoutFlatInline << erofs.InodeDataLayoutBit,
		Mode:   linux.S_IFLNK | 0777,
		Size:   3,
		Nlink:  1,
	}
	linkOff := linkNid << erofs.InodeSlotBits
	linkIno.MarshalUnsafe(data[linkOff:])
	copy(data[linkOff+erofs.InodeCompactSize:], "f00")

	rootEntries := []dirEntrySpec{
		{name: ".", nid: rootNid, fileType: linux.FT_DIR},
		{name: "..", nid: rootNid, fileType: linux.FT_DIR},
		{name: "d0", nid: d0Nid, fileType: linux.FT_DIR},
		{name: "link", nid: linkNid, fileType: linux.FT_SYMLINK},
	}
	d2Entries := []dirEntrySpec{
		{name: ".", nid: d2Nid, fileType: linux.FT_DIR},
		{name: "..", nid: d1Nid, fileType: linux.FT_DIR},
	}

	for i := range numFiles {
		nid := uint64(firstFile + i)
		fileIno := erofs.InodeCompact{
			Format: erofs.InodeDataLayoutFlatPlain << erofs.InodeDataLayoutBit,
			Mode:   linux.S_IFREG | 0444,
			Size:   0,
			Nlink:  1,
		}
		fileIno.MarshalUnsafe(data[nid<<erofs.InodeSlotBits:])
		name := fmt.Sprintf("f%02d", i)
		rootEntries = append(rootEntries, dirEntrySpec{name: name, nid: nid, fileType: linux.FT_REG_FILE})

		nestedNid := uint64(firstFile + numFiles + i)
		fileIno.MarshalUnsafe(data[nestedNid<<erofs.InodeSlotBits:])
		d2Entries = append(d2Entries, dirEntrySpec{name: name, nid: nestedNid, fileType: linux.FT_REG_FILE})
	}

	writeDirInode(data, rootNid, 4, rootEntries)
	writeDirInode(data, d0Nid, 5, []dirEntrySpec{
		{name: ".", nid: d0Nid, fileType: linux.FT_DIR},
		{name: "..", nid: rootNid, fileType: linux.FT_DIR},
		{name: "d1", nid: d1Nid, fileType: linux.FT_DIR},
	})
	writeDirInode(data, d1Nid, 6, []dirEntrySpec{
		{name: ".", nid: d1Nid, fileType: linux.FT_DIR},
		{name: "..", nid: d0Nid, fileType: linux.FT_DIR},
		{name: "d2", nid: d2Nid, fileType: linux.FT_DIR},
	})
	writeDirInode(data, d2Nid, 7, d2Entries)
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

func mountTestEROFS(tb testing.TB, numFiles int) *erofsTestEnv {
	tb.Helper()
	f, err := os.CreateTemp(tb.TempDir(), "erofs-dcache")
	if err != nil {
		tb.Fatal(err)
	}
	if _, err := f.Write(newMultiFileTestImage(numFiles)); err != nil {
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

	ctx := contexttest.Context(tb)
	mf := pgalloc.MemoryFileFromContext(ctx)
	tb.Cleanup(func() { mf.Destroy() })
	creds := auth.CredentialsFromContext(ctx)

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		tb.Fatalf("vfs.Init: %v", err)
	}
	tb.Cleanup(func() { vfsObj.Release(ctx) })
	vfsObj.MustRegisterFilesystemType(Name, &FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	// GetFilesystem takes ownership of imageFD and closes it on failure.
	fdOwned = false
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data: fmt.Sprintf("ifd=%d", imageFD),
		},
	}, nil)
	if err != nil {
		tb.Fatalf("NewMountNamespace: %v", err)
	}

	rootVD := mntns.Root(ctx)
	fs := rootVD.Mount().Filesystem().Impl().(*filesystem)
	tb.Cleanup(func() {
		rootVD.DecRef(ctx)
		mntns.DecRef(ctx)
	})
	return &erofsTestEnv{
		ctx:    ctx,
		creds:  creds,
		vfsObj: vfsObj,
		mntns:  mntns,
		rootVD: rootVD,
		fs:     fs,
	}
}

func (e *erofsTestEnv) stat(tb testing.TB, path string) {
	tb.Helper()
	if _, err := e.vfsObj.StatAt(e.ctx, e.creds, &vfs.PathOperation{
		Root:               e.rootVD,
		Start:              e.rootVD,
		Path:               fspath.Parse(path),
		FollowFinalSymlink: true,
	}, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}); err != nil {
		tb.Fatalf("StatAt(%q): %v", path, err)
	}
}

func TestDentryCacheSecondChanceEviction(t *testing.T) {
	env := mountTestEROFS(t, 8)
	env.fs.maxCachedDentries = 4

	// Populate cache: f00 (oldest) -> f01 -> f02 -> f03 (newest).
	for i := range 4 {
		env.stat(t, fmt.Sprintf("f%02d", i))
	}
	// Re-access f00 so it is promoted / given a second chance.
	env.stat(t, "f00")

	// Access f04 to trigger eviction: f00 must survive and f01 must be evicted.
	env.stat(t, "f04")

	root := env.rootVD.Dentry().Impl().(*dentry)
	root.dirMu.RLock()
	_, hasF00 := root.childMap["f00"]
	_, hasF01 := root.childMap["f01"]
	_, hasF04 := root.childMap["f04"]
	root.dirMu.RUnlock()

	if !hasF00 {
		t.Errorf("f00 was evicted despite recent re-access")
	}
	if hasF01 {
		t.Errorf("f01 was not evicted as the least recently used entry")
	}
	if !hasF04 {
		t.Errorf("f04 not cached after lookup")
	}
}

func TestDentryCacheMarkEvictable(t *testing.T) {
	env := mountTestEROFS(t, 6)

	// Populate cache with f00 and set cacheUsed = true via re-access.
	env.stat(t, "f00")
	env.stat(t, "f00")

	// Open f00 (refs: 0 -> 1), mark it evictable, and close (refs: 1 -> 0).
	fd, err := env.vfsObj.OpenAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:  env.rootVD,
		Start: env.rootVD,
		Path:  fspath.Parse("f00"),
	}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt(f00): %v", err)
	}
	fd.Dentry().MarkEvictable()
	fd.DecRef(env.ctx)

	root := env.rootVD.Dentry().Impl().(*dentry)
	root.dirMu.RLock()
	_, exists := root.childMap["f00"]
	root.dirMu.RUnlock()
	if exists {
		t.Errorf("f00 remained in childMap after MarkEvictable + DecRef")
	}

	// Verify evictCachedDentry skips second-chance rotation for an evictable dentry.
	env.fs.maxCachedDentries = 2
	env.stat(t, "f01")
	env.stat(t, "f01") // cacheUsed = true
	env.stat(t, "f02")
	root.dirMu.RLock()
	f01 := root.childMap["f01"]
	root.dirMu.RUnlock()
	f01.vfsd.MarkEvictable()
	env.stat(t, "f03") // triggers eviction; f01 must be evicted despite cacheUsed == true.
	root.dirMu.RLock()
	_, f01Exists := root.childMap["f01"]
	_, f02Exists := root.childMap["f02"]
	root.dirMu.RUnlock()
	if f01Exists {
		t.Errorf("evictable f01 was rotated instead of evicted")
	}
	if !f02Exists {
		t.Errorf("f02 was evicted instead of evictable f01")
	}
}

func TestDentryCacheRevivedEntryScrubbedOnEviction(t *testing.T) {
	env := mountTestEROFS(t, 6)
	env.fs.maxCachedDentries = 2

	// Cache f00 (back) and f01 (front).
	env.stat(t, "f00")
	env.stat(t, "f01")

	// Revive f00 by opening it; it stays on cachedDentries lazily with refs > 0.
	fd, err := env.vfsObj.OpenAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:  env.rootVD,
		Start: env.rootVD,
		Path:  fspath.Parse("f00"),
	}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt(f00): %v", err)
	}
	f00 := fd.Dentry().Impl().(*dentry)

	// Access f02: cachedDentriesLen becomes 3 > 2. Eviction scrubs revived f00
	// (remaining == 2 <= maxCachedDentries), returning early without evicting f01.
	env.stat(t, "f02")

	if f00.cached.Load() {
		t.Errorf("revived f00 remained on cachedDentries after eviction sweep")
	}
	root := env.rootVD.Dentry().Impl().(*dentry)
	root.dirMu.RLock()
	_, hasF00 := root.childMap["f00"]
	_, hasF01 := root.childMap["f01"]
	_, hasF02 := root.childMap["f02"]
	root.dirMu.RUnlock()
	if !hasF00 || !hasF01 || !hasF02 {
		t.Fatalf("childMap state = (f00=%t, f01=%t, f02=%t), want all true", hasF00, hasF01, hasF02)
	}

	// Closing f00 (now cached == false) takes checkCaching slow path and re-caches it,
	// evicting f01.
	fd.DecRef(env.ctx)
	if !f00.cached.Load() {
		t.Errorf("f00 was not re-cached after DecRef")
	}
	root.dirMu.RLock()
	_, hasF01After := root.childMap["f01"]
	root.dirMu.RUnlock()
	if hasF01After {
		t.Errorf("f01 was not evicted after f00 re-entered cache")
	}
}

func TestDentryCacheAllHotRotationCap(t *testing.T) {
	env := mountTestEROFS(t, 8)
	env.fs.maxCachedDentries = 3

	// Populate f00, f01, f02 and touch all three so cacheUsed == true on each.
	for i := range 3 {
		p := fmt.Sprintf("f%02d", i)
		env.stat(t, p)
		env.stat(t, p)
	}

	// Accessing a one-hit file f03 rotates all three hot entries (clearing their
	// cacheUsed) and evicts f03 (scan-resistant CLOCK behavior).
	env.stat(t, "f03")
	root := env.rootVD.Dentry().Impl().(*dentry)
	root.dirMu.RLock()
	for i := range 3 {
		name := fmt.Sprintf("f%02d", i)
		d, ok := root.childMap[name]
		if !ok {
			t.Errorf("hot entry %s was evicted by one-hit scan", name)
		} else if d.cacheUsed.Load() {
			t.Errorf("hot entry %s still has cacheUsed == true after rotation", name)
		}
	}
	_, hasF03 := root.childMap["f03"]
	root.dirMu.RUnlock()
	if hasF03 {
		t.Errorf("one-hit f03 was not evicted when all prior entries were hot")
	}

	// Verify maxRotations cap terminates even if every entry on cachedDentries
	// has cacheUsed == true simultaneously.
	env.fs.cacheMu.Lock()
	for d := env.fs.cachedDentries.Front(); d != nil; d = d.Next() {
		d.cacheUsed.Store(true)
	}
	env.fs.maxCachedDentries = 2
	env.fs.cacheMu.Unlock()
	if !env.fs.evictCachedDentry(env.ctx, false) {
		t.Fatalf("evictCachedDentry failed to evict when all entries had cacheUsed == true")
	}
	env.fs.cacheMu.Lock()
	gotLen := env.fs.cachedDentriesLen
	env.fs.cacheMu.Unlock()
	if gotLen != 2 {
		t.Errorf("cachedDentriesLen = %d, want 2", gotLen)
	}
}

func TestDentryCacheReleaseNoLeaks(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "erofs-release")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(newMultiFileTestImage(8)); err != nil {
		f.Close()
		t.Fatal(err)
	}
	imageFD, err := unix.Dup(int(f.Fd()))
	f.Close()
	if err != nil {
		t.Fatal(err)
	}

	ctx := contexttest.Context(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	defer mf.Destroy()
	creds := auth.CredentialsFromContext(ctx)

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType(Name, &FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	// GetFilesystem takes ownership of imageFD and closes it on failure.
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data: fmt.Sprintf("ifd=%d", imageFD),
		},
	}, nil)
	if err != nil {
		vfsObj.Release(ctx)
		t.Fatalf("NewMountNamespace: %v", err)
	}
	rootVD := mntns.Root(ctx)
	fs := rootVD.Mount().Filesystem().Impl().(*filesystem)
	root := rootVD.Dentry().Impl().(*dentry)

	stat := func(path string) {
		t.Helper()
		if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
			Root: rootVD, Start: rootVD, Path: fspath.Parse(path),
		}, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}); err != nil {
			t.Fatalf("StatAt(%q): %v", path, err)
		}
	}

	// Cache d0/d1/d2 (leaving parent dirs cached), then revive them with a child
	// and mark leaves hot (cacheUsed == true).
	stat("d0/d1/d2")
	stat("d0/d1/d2/f00")
	stat("d0/d1/d2/f00")
	stat("f00")
	stat("f00")

	rootVD.DecRef(ctx)
	mntns.DecRef(ctx)
	vfsObj.Release(ctx)

	fs.cacheMu.Lock()
	cacheLen := fs.cachedDentriesLen
	cacheEmpty := fs.cachedDentries.Empty()
	fs.cacheMu.Unlock()
	if cacheLen != 0 || !cacheEmpty {
		t.Errorf("after Release: cachedDentriesLen = %d, empty = %t; want 0, true", cacheLen, cacheEmpty)
	}
	if r := root.refs.Load(); r != -1 {
		t.Errorf("after Release: root.refs = %d, want -1", r)
	}
	root.dirMu.RLock()
	rootChildren := len(root.childMap)
	root.dirMu.RUnlock()
	if rootChildren != 0 {
		t.Errorf("after Release: root.childMap has %d entries, want 0", rootChildren)
	}
	for i := range fs.inodeBuckets {
		fs.inodeBuckets[i].mu.Lock()
		n := len(fs.inodeBuckets[i].inodeMap)
		fs.inodeBuckets[i].mu.Unlock()
		if n != 0 {
			t.Errorf("after Release: inodeBuckets[%d] has %d entries, want 0", i, n)
		}
	}
}

func TestDentryCacheMaxZero(t *testing.T) {
	env := mountTestEROFS(t, 4)
	env.fs.maxCachedDentries = 0

	env.stat(t, "f00")

	env.fs.cacheMu.Lock()
	cacheLen := env.fs.cachedDentriesLen
	env.fs.cacheMu.Unlock()
	if cacheLen != 0 {
		t.Errorf("cachedDentriesLen = %d, want 0", cacheLen)
	}
	root := env.rootVD.Dentry().Impl().(*dentry)
	root.dirMu.RLock()
	_, exists := root.childMap["f00"]
	root.dirMu.RUnlock()
	if exists {
		t.Errorf("f00 remained in childMap when maxCachedDentries == 0")
	}
}

func TestDentryCacheInotifyWatchPinned(t *testing.T) {
	env := mountTestEROFS(t, 6)
	env.fs.maxCachedDentries = 1

	// Cache f00 first (and mark cacheUsed == true) so AddWatch + DecRef exercises
	// bypassing the DecRef fast path on watches.Size() != 0 and removing f00 from
	// cachedDentries in checkCaching.
	env.stat(t, "f00")
	env.stat(t, "f00")

	inotifyFD, err := vfs.NewInotifyFD(env.ctx, env.vfsObj, 0)
	if err != nil {
		t.Fatalf("NewInotifyFD: %v", err)
	}
	defer inotifyFD.DecRef(env.ctx)
	ino := inotifyFD.Impl().(*vfs.Inotify)

	vd, err := env.vfsObj.GetDentryAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:  env.rootVD,
		Start: env.rootVD,
		Path:  fspath.Parse("f00"),
	}, &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(f00): %v", err)
	}
	wd, err := ino.AddWatch(vd.Dentry(), linux.IN_ATTRIB)
	if err != nil {
		vd.DecRef(env.ctx)
		t.Fatalf("AddWatch: %v", err)
	}
	vd.DecRef(env.ctx)

	// Access other files to force evictions; watched f00 must stay pinned.
	for i := 1; i < 6; i++ {
		env.stat(t, fmt.Sprintf("f%02d", i))
	}
	root := env.rootVD.Dentry().Impl().(*dentry)
	root.dirMu.RLock()
	_, pinned := root.childMap["f00"]
	root.dirMu.RUnlock()
	if !pinned {
		t.Fatalf("watched dentry f00 was evicted")
	}

	// Removing the watch triggers OnZeroWatches, allowing f00 to be cached and evicted.
	if err := ino.RmWatch(env.ctx, wd); err != nil {
		t.Fatalf("RmWatch: %v", err)
	}
	env.stat(t, "f01")
	env.stat(t, "f02")
	root.dirMu.RLock()
	_, stillPresent := root.childMap["f00"]
	root.dirMu.RUnlock()
	if stillPresent {
		t.Errorf("f00 was not evicted after watch removal")
	}
}

func TestDentryCacheConcurrentRevivalAndEviction(t *testing.T) {
	const numFiles = 32
	env := mountTestEROFS(t, numFiles)
	// Tight cache budget forces continuous eviction racing with revivals.
	env.fs.maxCachedDentries = 8

	const (
		numWorkers = 12
		iters      = 250
	)
	var wg sync.WaitGroup
	errCh := make(chan error, numWorkers)
	for w := range numWorkers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range iters {
				// Mix hot files (0..7) and cold files (8..31) plus nested paths and symlinks.
				var path string
				switch (id + i) % 4 {
				case 0:
					path = fmt.Sprintf("f%02d", (id+i)%8)
				case 1:
					path = fmt.Sprintf("f%02d", (id*7+i)%numFiles)
				case 2:
					path = fmt.Sprintf("d0/d1/d2/f%02d", (id*5+i)%numFiles)
				default:
					path = "link"
				}
				pop := &vfs.PathOperation{
					Root:               env.rootVD,
					Start:              env.rootVD,
					Path:               fspath.Parse(path),
					FollowFinalSymlink: true,
				}
				if _, err := env.vfsObj.StatAt(env.ctx, env.creds, pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}); err != nil {
					errCh <- fmt.Errorf("StatAt(%q): %w", path, err)
					return
				}
				switch (id + i) % 3 {
				case 0:
					fd, err := env.vfsObj.OpenAt(env.ctx, env.creds, pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
					if err != nil {
						errCh <- fmt.Errorf("OpenAt(%q): %w", path, err)
						return
					}
					fd.DecRef(env.ctx)
				case 1:
					if err := env.vfsObj.AccessAt(env.ctx, env.creds, vfs.MayRead, pop); err != nil {
						errCh <- fmt.Errorf("AccessAt(%q): %w", path, err)
						return
					}
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	assertCacheInvariants(t, env.fs, env.rootVD.Dentry().Impl().(*dentry))
}

func assertCacheInvariants(t *testing.T, fs *filesystem, dir *dentry) {
	t.Helper()
	fs.cacheMu.Lock()
	var walked uint64
	for d := fs.cachedDentries.Front(); d != nil; d = d.Next() {
		walked++
		if !d.cached.Load() {
			t.Errorf("dentry %q on cachedDentries has cached == false", d.name)
		}
	}
	if walked != fs.cachedDentriesLen {
		t.Errorf("cachedDentries walked = %d, cachedDentriesLen = %d", walked, fs.cachedDentriesLen)
	}
	if fs.cachedDentriesLen > fs.maxCachedDentries {
		t.Errorf("cachedDentriesLen = %d > maxCachedDentries = %d", fs.cachedDentriesLen, fs.maxCachedDentries)
	}
	fs.cacheMu.Unlock()

	var checkTree func(*dentry)
	checkTree = func(d *dentry) {
		d.dirMu.RLock()
		children := make([]*dentry, 0, len(d.childMap))
		for _, c := range d.childMap {
			children = append(children, c)
		}
		d.dirMu.RUnlock()
		for _, c := range children {
			if c.refs.Load() == 0 && c.inode.watches.Size() == 0 && !c.cached.Load() {
				t.Errorf("orphaned zero-ref unwatched dentry %q with cached == false", c.name)
			}
			checkTree(c)
		}
	}
	checkTree(dir)
}

func TestDentryCacheTightDekkerRaceAndInvariants(t *testing.T) {
	env := mountTestEROFS(t, 4)
	env.fs.maxCachedDentries = 1

	inotifyFD, err := vfs.NewInotifyFD(env.ctx, env.vfsObj, 0)
	if err != nil {
		t.Fatalf("NewInotifyFD: %v", err)
	}
	defer inotifyFD.DecRef(env.ctx)
	ino := inotifyFD.Impl().(*vfs.Inotify)

	const (
		numWorkers = 8
		iters      = 400
	)
	var wg sync.WaitGroup
	errCh := make(chan error, numWorkers+1)
	for w := range numWorkers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range iters {
				path := fmt.Sprintf("f%02d", (id+i)%2)
				pop := &vfs.PathOperation{Root: env.rootVD, Start: env.rootVD, Path: fspath.Parse(path)}
				if i%2 == 0 {
					fd, err := env.vfsObj.OpenAt(env.ctx, env.creds, pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
					if err != nil {
						errCh <- fmt.Errorf("OpenAt(%q): %w", path, err)
						return
					}
					fd.DecRef(env.ctx)
				} else {
					if _, err := env.vfsObj.StatAt(env.ctx, env.creds, pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}); err != nil {
						errCh <- fmt.Errorf("StatAt(%q): %w", path, err)
						return
					}
				}
			}
		}(w)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		pop := &vfs.PathOperation{Root: env.rootVD, Start: env.rootVD, Path: fspath.Parse("f00")}
		for range 100 {
			vd, err := env.vfsObj.GetDentryAt(env.ctx, env.creds, pop, &vfs.GetDentryOptions{})
			if err != nil {
				errCh <- fmt.Errorf("GetDentryAt(f00): %w", err)
				return
			}
			wd, err := ino.AddWatch(vd.Dentry(), linux.IN_ATTRIB)
			vd.DecRef(env.ctx)
			if err != nil {
				errCh <- fmt.Errorf("AddWatch: %w", err)
				return
			}
			if err := ino.RmWatch(env.ctx, wd); err != nil {
				errCh <- fmt.Errorf("RmWatch: %w", err)
				return
			}
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	assertCacheInvariants(t, env.fs, env.rootVD.Dentry().Impl().(*dentry))
}

func BenchmarkEROFSStatParallel(b *testing.B) {
	const numFiles = 16
	for _, tc := range []struct {
		name   string
		prefix string
	}{
		{name: "depth=1", prefix: ""},
		{name: "depth=3", prefix: "d0/d1/d2/"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			env := mountTestEROFS(b, numFiles)
			parsed := make([]fspath.Path, numFiles)
			for i := range numFiles {
				p := fmt.Sprintf("%sf%02d", tc.prefix, i)
				parsed[i] = fspath.Parse(p)
				// Warm the dentry cache (leaves remain unpinned with refs == 0).
				env.stat(b, p)
			}
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				opts := vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}
				i := 0
				for pb.Next() {
					pop := vfs.PathOperation{
						Root:  env.rootVD,
						Start: env.rootVD,
						Path:  parsed[i%len(parsed)],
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

func BenchmarkEROFSOpenParallel(b *testing.B) {
	const numFiles = 16
	for _, tc := range []struct {
		name   string
		prefix string
	}{
		{name: "depth=1", prefix: ""},
		{name: "depth=3", prefix: "d0/d1/d2/"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			env := mountTestEROFS(b, numFiles)
			parsed := make([]fspath.Path, numFiles)
			for i := range numFiles {
				p := fmt.Sprintf("%sf%02d", tc.prefix, i)
				parsed[i] = fspath.Parse(p)
				env.stat(b, p)
			}
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				opts := vfs.OpenOptions{Flags: linux.O_RDONLY}
				i := 0
				for pb.Next() {
					pop := vfs.PathOperation{
						Root:  env.rootVD,
						Start: env.rootVD,
						Path:  parsed[i%len(parsed)],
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

func BenchmarkEROFSAccessParallel(b *testing.B) {
	const numFiles = 16
	env := mountTestEROFS(b, numFiles)
	parsed := make([]fspath.Path, numFiles)
	for i := range numFiles {
		p := fmt.Sprintf("d0/d1/d2/f%02d", i)
		parsed[i] = fspath.Parse(p)
		env.stat(b, p)
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			pop := vfs.PathOperation{
				Root:  env.rootVD,
				Start: env.rootVD,
				Path:  parsed[i%len(parsed)],
			}
			if err := env.vfsObj.AccessAt(env.ctx, env.creds, vfs.MayRead, &pop); err != nil {
				b.Errorf("AccessAt: %v", err)
				return
			}
			i++
		}
	})
}

func BenchmarkEROFSStatSequential(b *testing.B) {
	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "depth=1", path: "f00"},
		{name: "depth=3", path: "d0/d1/d2/f00"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			env := mountTestEROFS(b, 4)
			env.stat(b, tc.path)
			pop := vfs.PathOperation{
				Root:  env.rootVD,
				Start: env.rootVD,
				Path:  fspath.Parse(tc.path),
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

func BenchmarkEROFSStatEviction(b *testing.B) {
	const numFiles = 40
	env := mountTestEROFS(b, numFiles)
	env.fs.maxCachedDentries = 16
	parsed := make([]fspath.Path, numFiles)
	for i := range numFiles {
		parsed[i] = fspath.Parse(fmt.Sprintf("f%02d", i))
	}
	opts := vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}

	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		pop := vfs.PathOperation{
			Root:  env.rootVD,
			Start: env.rootVD,
			Path:  parsed[i%len(parsed)],
		}
		if _, err := env.vfsObj.StatAt(env.ctx, env.creds, &pop, &opts); err != nil {
			b.Fatalf("StatAt: %v", err)
		}
	}
}

// BenchmarkEROFSStatMixedEvictionParallel mixes concurrent hot-set hits with
// cold misses that force CLOCK rotations and evictions under cache contention.
func BenchmarkEROFSStatMixedEvictionParallel(b *testing.B) {
	const (
		numFiles = 40
		hotFiles = 12
	)
	env := mountTestEROFS(b, numFiles)
	env.fs.maxCachedDentries = 16
	parsed := make([]fspath.Path, numFiles)
	for i := range numFiles {
		parsed[i] = fspath.Parse(fmt.Sprintf("f%02d", i))
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		opts := vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}
		i := 0
		for pb.Next() {
			var idx int
			if i%4 == 0 {
				idx = hotFiles + (i/4)%(numFiles-hotFiles)
			} else {
				idx = i % hotFiles
			}
			pop := vfs.PathOperation{
				Root:  env.rootVD,
				Start: env.rootVD,
				Path:  parsed[idx],
			}
			if _, err := env.vfsObj.StatAt(env.ctx, env.creds, &pop, &opts); err != nil {
				b.Errorf("StatAt: %v", err)
				return
			}
			i++
		}
	})
}
