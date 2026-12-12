// Copyright 2020 The gVisor Authors.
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

package gofer

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/pkg/usermem"
)

func TestDestroyIdempotent(t *testing.T) {
	ctx := contexttest.Context(t)
	fs := filesystem{
		mf:         pgalloc.MemoryFileFromContext(ctx),
		inoByKey:   make(map[inoKey]uint64),
		inodeByKey: make(map[inoKey]*inode),
		clock:      ktime.RealtimeClockFromContext(ctx),
		// There is no VFS to allocate device numbers from.
		devMinorByHostDev: map[uint64]uint32{0: 1},
		// Test relies on no dentry being held in the cache.
		dentryCache: &dentryCache{maxCachedDentries: 0},
		client:      &lisafs.Client{},
	}

	parentInode := lisafs.Inode{
		ControlFD: 1,
		Stat: lisafs.Statx{
			Mask: linux.STATX_TYPE | linux.STATX_MODE,
			Mode: linux.S_IFDIR | 0666,
		},
	}
	parent, err := fs.newLisafsDentry(ctx, &parentInode)
	if err != nil {
		t.Fatalf("fs.newDentry(): %v", err)
	}

	childInode := lisafs.Inode{
		ControlFD: 2,
		Stat: lisafs.Statx{
			Mask: linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_SIZE,
			Mode: linux.S_IFREG | 0666,
			Size: 0,
		},
	}

	child, err := fs.newLisafsDentry(ctx, &childInode)
	if err != nil {
		t.Fatalf("fs.newDentry(): %v", err)
	}
	parent.opMu.Lock()
	parent.childrenMu.Lock()
	parent.cacheNewChildLocked(child, "child")
	parent.childrenMu.Unlock()
	parent.opMu.Unlock()

	fs.renameMu.Lock()
	defer fs.renameMu.Unlock()
	child.checkCachingLocked(ctx, true /* renameMuWriteLocked */, false /* keepRenameMu */)
	if got := child.refs.Load(); got != -1 {
		t.Fatalf("child.refs=%d, want: -1", got)
	}
	// Parent will also be destroyed when child reference is removed.
	if got := parent.refs.Load(); got != -1 {
		t.Fatalf("parent.refs=%d, want: -1", got)
	}
	child.checkCachingLocked(ctx, true /* renameMuWriteLocked */, false /* keepRenameMu */)
	child.checkCachingLocked(ctx, true /* renameMuWriteLocked */, false /* keepRenameMu */)
}

func TestStringFixedCache(t *testing.T) {
	names := []string{"a", "b", "c"}
	cache := stringFixedCache{}

	cache.init(uint64(len(names)))
	if inited := cache.isInited(); !inited {
		t.Fatalf("cache.isInited(): %v, want: true", inited)
	}
	for _, s := range names {
		victim := cache.add(s)
		if victim != "" {
			t.Fatalf("cache.add(): %v, want: \"\"", victim)
		}
	}
	for _, s := range names {
		victim := cache.add("something")
		if victim != s {
			t.Fatalf("cache.add(): %v, want: %v", victim, s)
		}
	}
}

func TestXattrCacheValues(t *testing.T) {
	ino := &inode{}

	// 1. Initial state
	if _, _, found := ino.xattrCache.get("user.foo"); found {
		t.Errorf("get(user.foo) got found=true, want false")
	}

	// 2. Cache present xattr
	ino.xattrCache.add("user.foo", "bar")
	val, negative, found := ino.xattrCache.get("user.foo")
	if !found || negative || val != "bar" {
		t.Errorf("get(user.foo) = (%q, %v, %v), want (%q, false, true)", val, negative, found, "bar")
	}

	// 3. Cache negative xattr
	ino.xattrCache.addNegative("user.neg")
	val, negative, found = ino.xattrCache.get("user.neg")
	if !found || !negative || val != "" {
		t.Errorf("get(user.neg) = (%q, %v, %v), want (%q, true, true)", val, negative, found, "")
	}

	// Overwrite negative xattr with present xattr
	ino.xattrCache.add("user.neg", "baz")
	val, negative, found = ino.xattrCache.get("user.neg")
	if !found || negative || val != "baz" {
		t.Errorf("get(user.neg) = (%q, %v, %v), want (%q, false, true)", val, negative, found, "baz")
	}

	// 4. Overlay opaque xattr
	ino.xattrCache.addNegative(xattrOverlayOpaque)
	val, negative, found = ino.xattrCache.get(xattrOverlayOpaque)
	if !found || !negative || val != "" {
		t.Errorf("get(xattrOverlayOpaque) = (%q, %v, %v), want (%q, true, true)", val, negative, found, "")
	}

	// Overwrite overlay opaque xattr with present xattr
	ino.xattrCache.add(xattrOverlayOpaque, "y")
	val, negative, found = ino.xattrCache.get(xattrOverlayOpaque)
	if !found || negative || val != "y" {
		t.Errorf("get(xattrOverlayOpaque) = (%q, %v, %v), want (%q, false, true)", val, negative, found, "y")
	}
}

func TestXattrCacheList(t *testing.T) {
	ino := &inode{}

	// 1. Initial state
	if _, found := ino.xattrCache.getList(); found {
		t.Errorf("getList() got found=true, want false")
	}

	// 2. Cache empty list
	ino.xattrCache.setList([]string{})
	list, found := ino.xattrCache.getList()
	if !found || len(list) != 0 {
		t.Errorf("getList() = (%v, %v), want ([], true)", list, found)
	}

	// 3. Cache non-empty list
	initialList := []string{"user.foo", "user.bar"}
	ino.xattrCache.setList(initialList)
	list, found = ino.xattrCache.getList()
	if !found || !slices.Equal(list, initialList) {
		t.Errorf("getList() = (%v, %v), want (%v, true)", list, found, initialList)
	}

	// 4. Cache new xattr updates list
	ino.xattrCache.add("user.baz", "val")
	wantList := []string{"user.foo", "user.bar", "user.baz"}
	list, found = ino.xattrCache.getList()
	if !found || !slices.Equal(list, wantList) {
		t.Errorf("getList() = (%v, %v), want (%v, true)", list, found, wantList)
	}

	// 5. Cache existing xattr does not duplicate in list
	ino.xattrCache.add("user.foo", "val2")
	list, found = ino.xattrCache.getList()
	if !found || !slices.Equal(list, wantList) {
		t.Errorf("getList() = (%v, %v), want (%v, true)", list, found, wantList)
	}

	// 6. Cache negative xattr removes from list
	ino.xattrCache.addNegative("user.bar")
	wantList = []string{"user.foo", "user.baz"}
	list, found = ino.xattrCache.getList()
	if !found || !slices.Equal(list, wantList) {
		t.Errorf("getList() = (%v, %v), want (%v, true)", list, found, wantList)
	}
}

type recycledInoConnImpl struct {
	mu         sync.Mutex
	rootStat   lisafs.Statx
	targetStat lisafs.Statx
	unmount    func()
}

func (s *recycledInoConnImpl) getTargetStat() lisafs.Statx {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.targetStat
}

func (s *recycledInoConnImpl) setTargetStat(st lisafs.Statx) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.targetStat = st
}

// +checklocksread:c.server.renameMu
// +checklocksexclude:c.fdsMu
func (s *recycledInoConnImpl) Mount(c *lisafs.Connection, mountNode *lisafs.Node) (*lisafs.ControlFD, lisafs.Statx, int, error) {
	mountNode.IncRef()
	fd := &recycledInoControlFD{connImpl: s, isRoot: true, stat: s.rootStat}
	fd.Init(c, mountNode, linux.ModeDirectory, fd)
	return fd.FD(), s.rootStat, -1, nil
}

func (s *recycledInoConnImpl) MaxMessageSize() uint32 {
	return lisafs.MaxMessageSize()
}

func (s *recycledInoConnImpl) SupportedMessages() []lisafs.MID {
	return []lisafs.MID{
		lisafs.Mount,
		lisafs.Channel,
		lisafs.FStat,
		lisafs.Walk,
		lisafs.WalkStat,
		lisafs.OpenAt,
		lisafs.Close,
		lisafs.Flush,
	}
}

type recycledInoControlFD struct {
	lisafs.ControlFD
	lisafs.ControlFDImpl
	connImpl *recycledInoConnImpl
	isRoot   bool
	stat     lisafs.Statx
}

func (fd *recycledInoControlFD) FD() *lisafs.ControlFD { return &fd.ControlFD }
func (fd *recycledInoControlFD) Close()                {}

func (fd *recycledInoControlFD) Stat() (lisafs.Statx, error) {
	if fd.isRoot {
		return fd.connImpl.rootStat, nil
	}
	return fd.stat, nil
}

// +checklocksread:fd.ControlFD.conn.server.renameMu
// +checklocksexclude:fd.ControlFD.conn.fdsMu
func (fd *recycledInoControlFD) Walk(name string) (*lisafs.ControlFD, lisafs.Statx, error) {
	if !fd.isRoot || (name != "target" && name != "target_link") {
		return nil, lisafs.Statx{}, unix.ENOENT
	}
	st := fd.connImpl.getTargetStat()
	var childNode *lisafs.Node
	parentNode := fd.Node()
	parentNode.WithChildrenMu(func() {
		// WithChildrenMu holds childrenMu throughout this callback; checklocks
		// cannot propagate that lock state through the callback.
		childNode = parentNode.LookupChildLocked(name) // +checklocksignore
		if childNode == nil {
			childNode = &lisafs.Node{}
			childNode.InitLocked(name, parentNode) // +checklocksignore
		} else {
			childNode.IncRef()
		}
	})
	child := &recycledInoControlFD{connImpl: fd.connImpl, stat: st}
	// Conn returns fd.ControlFD.conn, whose server rename lock is required
	// on entry; checklocks does not retain that identity across the getter.
	child.Init(fd.Conn(), childNode, linux.FileMode(st.Mode), child) // +checklocksignore
	return child.FD(), st, nil
}

func (fd *recycledInoControlFD) WalkStat(path lisafs.StringArray, recordStat func(lisafs.Statx)) error {
	curIsRoot := fd.isRoot
	for i, comp := range path {
		if i == 0 && comp == "" {
			if curIsRoot {
				recordStat(fd.connImpl.rootStat)
			} else {
				recordStat(fd.stat)
			}
			continue
		}
		if curIsRoot && (comp == "target" || comp == "target_link") {
			recordStat(fd.connImpl.getTargetStat())
			curIsRoot = false
			continue
		}
		break
	}
	return nil
}

func (fd *recycledInoControlFD) Open(flags uint32) (*lisafs.OpenFD, int, error) {
	ofd := &recycledInoOpenFD{stat: fd.stat}
	ofd.Init(fd.FD(), flags, ofd)
	return &ofd.OpenFD, -1, nil
}

type recycledInoOpenFD struct {
	lisafs.OpenFD
	lisafs.OpenFDImpl
	stat lisafs.Statx
}

func (fd *recycledInoOpenFD) FD() *lisafs.OpenFD          { return &fd.OpenFD }
func (fd *recycledInoOpenFD) Close()                      {}
func (fd *recycledInoOpenFD) Stat() (lisafs.Statx, error) { return fd.stat, nil }

func mountTestLisafsFS(t *testing.T, targetStat lisafs.Statx) (context.Context, *auth.Credentials, *recycledInoConnImpl, *vfs.VirtualFilesystem, vfs.VirtualDentry) {
	t.Helper()
	return mountTestLisafsFSWithOpts(t, targetStat, "")
}

func mountTestLisafsFSWithOpts(t *testing.T, targetStat lisafs.Statx, extraOpts string) (context.Context, *auth.Credentials, *recycledInoConnImpl, *vfs.VirtualFilesystem, vfs.VirtualDentry) {
	t.Helper()
	ctx := contexttest.Context(t)
	creds := auth.CredentialsFromContext(ctx)

	serverSock, clientSock, err := unet.SocketPair(false)
	if err != nil {
		t.Fatalf("unet.SocketPair: %v", err)
	}

	srv := lisafs.NewServer()
	t.Cleanup(func() { srv.Destroy() })

	connImpl := &recycledInoConnImpl{
		rootStat: lisafs.Statx{
			Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO,
			Mode:     linux.S_IFDIR | 0755,
			DevMajor: 0,
			DevMinor: 1,
			Ino:      1,
		},
		targetStat: targetStat,
	}
	conn, err := srv.CreateConnection(serverSock, "/", lisafs.ConnectionOpts{WalkStatSupported: true}, connImpl)
	if err != nil {
		clientSock.Close()
		serverSock.Close()
		t.Fatalf("srv.CreateConnection: %v", err)
	}
	srv.StartConnection(conn)
	t.Cleanup(func() { srv.Wait() })

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		clientSock.Close()
		t.Fatalf("vfsObj.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{
		AllowUserMount: true,
	})

	sockFD, err := clientSock.Release()
	if err != nil {
		t.Fatalf("clientSock.Release: %v", err)
	}
	data := fmt.Sprintf("trans=fd,rfdno=%d,wfdno=%d,cache=remote_revalidating", sockFD, sockFD)
	if extraOpts != "" {
		data += "," + extraOpts
	}
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data: data,
		},
	}, nil)
	if err != nil {
		_ = unix.Close(sockFD)
		t.Fatalf("NewMountNamespace: %v", err)
	}
	root := mntns.Root(ctx)
	connImpl.unmount = sync.OnceFunc(func() {
		root.DecRef(ctx)
		mntns.DecRef(ctx)
	})
	t.Cleanup(connImpl.unmount)
	return ctx, creds, connImpl, vfsObj, root
}

// TestOpenAtRecycledInoTypeChange reproduces host inode number recycling across
// file types end-to-end through vfs.VirtualFilesystem.OpenAt with zero open FDs
// held by the application.
func TestOpenAtRecycledInoTypeChange(t *testing.T) {
	ctx, creds, connImpl, vfsObj, root := mountTestLisafsFS(t, lisafs.Statx{
		Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO,
		Mode:     linux.S_IFSOCK | 0777,
		DevMajor: 0,
		DevMinor: 1,
		Ino:      42,
	})

	pop := vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse("target"),
	}

	// 1. Stat "/target" while it is a Unix domain socket (ino=42). Even
	// with no open FD, dcache retains the dentry and fs.inodeByKey retains
	// the socket inode.
	st, err := vfsObj.StatAt(ctx, creds, &pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil {
		t.Fatalf("StatAt(socket): %v", err)
	}
	if got := st.Mode & linux.S_IFMT; got != linux.S_IFSOCK {
		t.Fatalf("StatAt(socket) mode = %#o, want %#o", got, linux.S_IFSOCK)
	}

	// 2. Host unlinks "/target" and creates a regular file at "/target"
	// that reuses host st_ino=42.
	connImpl.setTargetStat(lisafs.Statx{
		Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
		Mode:     linux.S_IFREG | 0644,
		DevMajor: 0,
		DevMinor: 1,
		Ino:      42,
		Size:     64,
	})

	// 3. OpenAt("/target"): doRevalidationLisafs invalidates the old socket
	// dentry (deferring its destruction in ds until OpenAt returns), and
	// stepLocked -> newLisafsDentry immediately walks the new regular file
	// and hits the still-cached socket inode in fs.inodeByKey.
	fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt(regular): %v", err)
	}
	defer fd.DecRef(ctx)

	regStat, err := fd.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil {
		t.Fatalf("fd.Stat(regular): %v", err)
	}
	if got := regStat.Mode & linux.S_IFMT; got != linux.S_IFREG {
		t.Fatalf("fd.Stat(regular) mode = %#o, want %#o", got, linux.S_IFREG)
	}
	if regStat.Size != 64 {
		t.Fatalf("fd.Stat(regular) size = %d, want 64", regStat.Size)
	}

	// 4. Verify that destroying the superseded socket dentry at the end of
	// OpenAt did not evict the new regular inode from fs.inodeByKey, and
	// that walking a second hard link refreshes the shared inode's size.
	connImpl.setTargetStat(lisafs.Statx{
		Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
		Mode:     linux.S_IFREG | 0644,
		DevMajor: 0,
		DevMinor: 1,
		Ino:      42,
		Size:     256,
	})
	linkPop := vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse("target_link"),
	}
	linkFD, err := vfsObj.OpenAt(ctx, creds, &linkPop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt(target_link): %v", err)
	}
	defer linkFD.DecRef(ctx)

	regInode := fd.Dentry().Impl().(*dentry).inode
	linkInode := linkFD.Dentry().Impl().(*dentry).inode
	if linkInode != regInode {
		t.Fatalf("hard link did not share replacement *gofer.inode")
	}
	if got := regInode.size.Load(); got != 256 {
		t.Fatalf("regInode.size = %d, want 256", got)
	}
}

type recordingMappingSpace struct {
	inv []hostarch.AddrRange
}

func (ms *recordingMappingSpace) Invalidate(ar hostarch.AddrRange, opts memmap.InvalidateOpts) {
	ms.inv = append(ms.inv, ar)
}

func TestGoferCacheReclaimabilityTracksMappedRanges(t *testing.T) {
	fd, err := memutil.CreateMemFD("gofer-cache-test", 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "gofer-cache-test")
	mf, err := pgalloc.NewMemoryFile(file, pgalloc.MemoryFileOpts{
		DelayedEviction:         pgalloc.DelayedEvictionManual,
		DisableMemoryAccounting: true,
	})
	if err != nil {
		file.Close()
		t.Fatal(err)
	}
	defer mf.Destroy()
	i := &inode{fs: &filesystem{mf: mf}}
	defer i.cache.DropAll(mf)
	page := uint64(hostarch.PageSize)
	cached := memmap.MappableRange{Start: 16 * page, End: 18 * page}
	ar := hostarch.AddrRange{Start: hostarch.Addr(32 * page), End: hostarch.Addr(33 * page)}
	ms := &recordingMappingSpace{}
	i.addMapping(ms, ar, cached.Start+page, false)
	i.dataMu.Lock()
	_, err = i.cache.Fill(context.Background(), cached, cached, cached.End, mf, pgalloc.AllocOpts{
		Kind:       usage.PageCache,
		ReaderFunc: safemem.ZeroSeq,
	}, nil)
	if err == nil {
		i.updateCacheReclaimabilityLocked(cached)
	}
	i.dataMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	check := func(wantPinned uint64) {
		t.Helper()
		usageByID := map[uint32]pgalloc.CgroupMemoryStats{0: {}}
		if _, err := mf.CgroupUsage(usageByID); err != nil {
			t.Fatal(err)
		}
		got := usageByID[0]
		if got.PageCache != 2*page || got.UnevictablePageCache != wantPinned {
			t.Errorf("cache = %d bytes, pinned = %d bytes; want %d, %d", got.PageCache, got.UnevictablePageCache, 2*page, wantPinned)
		}
	}
	check(page)
	i.removeMapping(ms, ar, cached.Start+page, false)
	check(0)
	i.addMapping(ms, ar, cached.Start, false)
	check(page)
	i.removeMapping(ms, ar, cached.Start, false)
}

func TestGoferReclaimByChargeAcrossCacheOffsets(t *testing.T) {
	if err := usage.Init(); err != nil {
		t.Fatal(err)
	}
	fd, err := memutil.CreateMemFD("gofer-reclaim-test", 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "gofer-reclaim-test")
	mf, err := pgalloc.NewMemoryFile(file, pgalloc.MemoryFileOpts{DelayedEviction: pgalloc.DelayedEvictionManual})
	if err != nil {
		file.Close()
		t.Fatal(err)
	}
	defer mf.Destroy()
	i := &inode{fs: &filesystem{mf: mf}}
	defer i.cache.DropAll(mf)
	page := uint64(hostarch.PageSize)
	start := 16 * page
	i.size.Store(start + 4*page)
	for j, id := range []uint32{11, 12, 12, 11} {
		off := start + uint64(j)*page
		mr := memmap.MappableRange{Start: off, End: off + page}
		ctx := context.WithValue(context.Background(), pgalloc.CtxMemoryCgroupID, id)
		i.dataMu.Lock()
		_, err := i.cache.Fill(ctx, mr, mr, i.size.Load(), mf, pgalloc.AllocOpts{
			Kind:       usage.PageCache,
			Charge:     pgalloc.MemoryCgroupChargeFromContext(ctx),
			ReaderFunc: safemem.ZeroSeq,
		}, nil)
		if err == nil {
			i.updateCacheReclaimabilityLocked(mr)
		}
		i.dataMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	mf.SetReclaimPolicy(func(r *pgalloc.Reclaim) {
		remaining := page
		r.Evict(func(id uint32, bytes uint64) uint64 {
			if id != 12 {
				return 0
			}
			return min(bytes, remaining)
		}, func(_ uint32, bytes uint64) {
			remaining -= bytes
		})
	})
	mf.StartReclaim(pgalloc.ReclaimPressure, 0)
	mf.WaitForEvictions()
	for j, want := range []bool{true, false, true, true} {
		if got := i.cache.FindSegment(start + uint64(j)*page).Ok(); got != want {
			t.Errorf("page %d still cached = %t, want %t", j, got, want)
		}
	}
	if err := mf.DrainEvictions(); err != nil {
		t.Fatal(err)
	}
	if !i.cache.IsEmpty() {
		t.Fatal("checkpoint did not drain the remaining cache ranges")
	}
}

func TestGoferDirtyPageSurvivesFailedEviction(t *testing.T) {
	if err := usage.Init(); err != nil {
		t.Fatal(err)
	}
	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer full.Close()
	fd, err := memutil.CreateMemFD("gofer-dirty-cache", 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "gofer-dirty-cache")
	mf, err := pgalloc.NewMemoryFile(file, pgalloc.MemoryFileOpts{DelayedEviction: pgalloc.DelayedEvictionDisabled})
	if err != nil {
		file.Close()
		t.Fatal(err)
	}
	defer mf.Destroy()
	i := &inode{fs: &filesystem{mf: mf}, impl: &directfsInode{}}
	defer i.cache.DropAll(mf)
	defer i.dirty.RemoveAllAndAccount()
	i.writeFD.Store(int32(full.Fd()))
	page := uint64(hostarch.PageSize)
	i.size.Store(page)
	mr := memmap.MappableRange{End: page}
	fr, err := mf.Allocate(page, pgalloc.AllocOpts{Kind: usage.PageCache, ReaderFunc: safemem.ZeroSeq})
	if err != nil {
		t.Fatal(err)
	}
	data, err := mf.MapInternal(fr, hostarch.Write)
	if err != nil {
		t.Fatal(err)
	}
	data.Head().ToSlice()[0] = 42
	mf.SetReclaimPolicy(func(*pgalloc.Reclaim) {})
	i.dataMu.Lock()
	i.cache.InsertRange(mr, fr.Start)
	i.dirty.KeepDirty(mr)
	i.dirty.AllowClean(mr)
	i.updateCacheReclaimabilityLocked(mr)
	i.dataMu.Unlock()
	mf.WaitForEvictions()
	mf.SetReclaimPolicy(nil)
	mf.WaitForEvictions()
	if i.cache.IsEmpty() || i.dirty.IsEmpty() {
		t.Fatal("removing protection lost a dirty page after failed writeback")
	}
	if err := mf.DrainEvictions(); !errors.Is(err, unix.ENOSPC) {
		t.Fatalf("checkpoint drain: got %v, want ENOSPC", err)
	}
	if i.cache.IsEmpty() || i.dirty.IsEmpty() {
		t.Fatal("checkpoint lost a dirty page after failed writeback")
	}
	dst, err := os.CreateTemp(t.TempDir(), "writeback")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	i.writeFD.Store(int32(dst.Fd()))
	if err := mf.DrainEvictions(); err != nil {
		t.Fatal(err)
	}
	var got [1]byte
	if _, err := dst.ReadAt(got[:], 0); err != nil || got[0] != 42 || !i.cache.IsEmpty() || !i.dirty.IsEmpty() {
		t.Fatalf("retry: first byte = %d, err = %v, want persisted data and empty cache", got[0], err)
	}
}

func openDirtyCachedFile(t *testing.T, opts string) (context.Context, *vfs.FileDescription, *inode, func()) {
	t.Helper()
	page := uint64(hostarch.PageSize)
	ctx, creds, conn, vfsObj, root := mountTestLisafsFSWithOpts(t, lisafs.Statx{
		Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
		Mode:     linux.S_IFREG | 0666,
		DevMinor: 1,
		Ino:      100,
		Size:     page,
	}, "cache=fscache,force_page_cache,"+opts)
	pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
	fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		t.Fatal(err)
	}
	i := fd.Dentry().Impl().(*dentry).inode
	full, err := unix.Open("/dev/full", unix.O_WRONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		fd.DecRef(ctx)
		t.Fatal(err)
	}
	i.handleMu.Lock()
	i.writeFD.Store(int32(full))
	i.handleMu.Unlock()
	mf := i.fs.mf
	mf.SetReclaimPolicy(func(*pgalloc.Reclaim) {})
	fr, err := mf.Allocate(page, pgalloc.AllocOpts{Kind: usage.PageCache, ReaderFunc: safemem.ZeroSeq})
	if err != nil {
		fd.DecRef(ctx)
		t.Fatal(err)
	}
	mr := memmap.MappableRange{End: page}
	i.dataMu.Lock()
	i.cache.InsertRange(mr, fr.Start)
	i.updateCacheReclaimabilityLocked(mr)
	i.dataMu.Unlock()
	if n, err := fd.PWrite(ctx, usermem.BytesIOSequence([]byte{42}), 1024, vfs.WriteOptions{}); n != 1 || err != nil {
		fd.DecRef(ctx)
		t.Fatalf("buffered write = (%d, %v), want (1, nil)", n, err)
	}
	return ctx, fd, i, conn.unmount
}

func enableWriteback(t *testing.T, i *inode) *os.File {
	t.Helper()
	dst, err := os.CreateTemp(t.TempDir(), "writeback")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dst.Close() })
	i.handleMu.Lock()
	err = unix.Dup3(int(dst.Fd()), int(i.writeFD.Load()), unix.O_CLOEXEC)
	i.handleMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func TestPartialDirectWritePreservesDirtyByte(t *testing.T) {
	ctx, fd, i, _ := openDirtyCachedFile(t, "")
	defer fd.DecRef(ctx)
	if err := fd.SetStatusFlags(ctx, auth.CredentialsFromContext(ctx), linux.O_DIRECT); err != nil {
		t.Fatal(err)
	}
	src := usermem.BytesIOSequence(make([]byte, 512))
	if n, err := fd.PWrite(ctx, src, 0, vfs.WriteOptions{}); n != 0 || !errors.Is(err, unix.ENOSPC) {
		t.Fatalf("direct write = (%d, %v), want (0, ENOSPC)", n, err)
	}
	if err := i.fs.mf.DrainEvictions(); !errors.Is(err, unix.ENOSPC) {
		t.Fatalf("drain after failed direct write = %v, want ENOSPC", err)
	}
	dst := enableWriteback(t, i)
	if n, err := fd.PWrite(ctx, src, 0, vfs.WriteOptions{}); n != 512 || err != nil {
		t.Fatalf("direct write retry = (%d, %v), want (512, nil)", n, err)
	}
	var got [1]byte
	if _, err := dst.ReadAt(got[:], 1024); err != nil || got[0] != 42 {
		t.Fatalf("byte outside direct write = %d, err = %v, want 42", got[0], err)
	}
	if !i.cache.IsEmpty() || !i.dirty.IsEmpty() {
		t.Fatal("direct write left a cached or dirty range")
	}
}

func TestDirtyDentrySurvivesFailedWriteback(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts string
	}{
		{"drain", "dcache=8"},
		{"lru", "dcache=0"},
		{"release", "dcache=8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, fd, i, unmount := openDirtyCachedFile(t, tc.opts)
			d := fd.Dentry().Impl().(*dentry)
			fd.DecRef(ctx)
			t.Cleanup(func() {
				if t.Failed() && i.writeFD.Load() >= 0 {
					enableWriteback(t, i)
					if err := i.fs.mf.DrainEvictions(); err != nil {
						t.Error(err)
					}
				}
			})
			if tc.name == "release" {
				unmount()
			} else if err := i.fs.DrainDentryCache(ctx); !errors.Is(err, unix.ENOSPC) {
				t.Fatalf("dentry drain = %v, want ENOSPC", err)
			}
			if d.refs.Load() != 0 || d.vfsd.IsDead() || i.cache.IsEmpty() || i.dirty.IsEmpty() {
				t.Fatal("failed writeback retired the dentry or dirty page")
			}
			if err := i.fs.mf.DrainEvictions(); !errors.Is(err, unix.ENOSPC) {
				t.Fatalf("checkpoint drain = %v, want ENOSPC", err)
			}
			if usage, err := i.fs.mf.CgroupUsage(nil); err != nil || usage.PageCache != uint64(hostarch.PageSize) {
				t.Fatalf("retained page cache = %d, err = %v, want one page", usage.PageCache, err)
			}
			dst := enableWriteback(t, i)
			if tc.name != "release" {
				if err := i.fs.DrainDentryCache(ctx); err != nil {
					t.Fatal(err)
				}
				if d.refs.Load() != -1 {
					t.Fatal("successful dentry drain retained the dentry")
				}
			}
			if err := i.fs.mf.DrainEvictions(); err != nil {
				t.Fatal(err)
			}
			var got [1]byte
			if _, err := dst.ReadAt(got[:], 1024); err != nil || got[0] != 42 {
				t.Fatalf("retried writeback byte = %d, err = %v, want 42", got[0], err)
			}
			if i.writeFD.Load() != -1 {
				t.Fatal("successful retry left the write handle open")
			}
		})
	}
}

func TestDirectWriteRetiresLastEvictablePage(t *testing.T) {
	page := uint64(hostarch.PageSize)
	ctx, creds, _, vfsObj, root := mountTestLisafsFS(t, lisafs.Statx{
		Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
		Mode:     linux.S_IFREG | 0666,
		DevMinor: 1,
		Ino:      100,
		Size:     2 * page,
	})
	pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
	fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_DIRECT})
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(ctx)
	i := fd.Dentry().Impl().(*dentry).inode
	backing, err := memutil.CreateMemFD("gofer-direct-write", 0)
	if err != nil {
		t.Fatal(err)
	}
	i.handleMu.Lock()
	i.writeFD.Store(int32(backing))
	i.handleMu.Unlock()
	mf := i.fs.mf
	mf.SetReclaimPolicy(func(*pgalloc.Reclaim) {})
	fr, err := mf.Allocate(page, pgalloc.AllocOpts{Kind: usage.PageCache, ReaderFunc: safemem.ZeroSeq})
	if err != nil {
		t.Fatal(err)
	}
	mr := memmap.MappableRange{Start: page, End: 2 * page}
	i.dataMu.Lock()
	i.cache.InsertRange(mr, fr.Start)
	i.updateCacheReclaimabilityLocked(mr)
	i.dataMu.Unlock()
	if n, err := fd.PWrite(ctx, usermem.BytesIOSequence(make([]byte, page)), int64(page), vfs.WriteOptions{}); n != int64(page) || err != nil {
		t.Fatalf("direct write = (%d, %v), want (%d, nil)", n, err, page)
	}
	if !i.cache.IsEmpty() {
		t.Fatal("direct write left a cached page")
	}
	if err := mf.DrainEvictions(); err != nil {
		t.Fatalf("direct write left an eviction registration: %v", err)
	}
}

func TestRegularFileDirectWriteZeroLength(t *testing.T) {
	pageSize := uint64(hostarch.PageSize)
	ctx, creds, _, vfsObj, root := mountTestLisafsFS(t, lisafs.Statx{
		Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
		Mode:     linux.S_IFREG | 0666,
		DevMajor: 0,
		DevMinor: 1,
		Ino:      100,
		Size:     2 * pageSize,
	})

	pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
	fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_DIRECT})
	if err != nil {
		t.Fatalf("OpenAt: %v", err)
	}
	defer fd.DecRef(ctx)
	if _, ok := fd.Impl().(*regularFileFD); !ok {
		t.Fatalf("fd.Impl() = %T, want *regularFileFD", fd.Impl())
	}

	d := fd.Dentry().Impl().(*dentry)
	mf := d.inode.fs.mf
	fr, err := mf.Allocate(2*pageSize, pgalloc.AllocOpts{})
	if err != nil {
		t.Fatalf("mf.Allocate: %v", err)
	}
	wantCacheMR := memmap.MappableRange{Start: 0, End: 2 * pageSize}
	d.inode.dataMu.Lock()
	d.inode.cache.InsertRange(wantCacheMR, fr.Start)
	d.inode.dataMu.Unlock()
	defer func() {
		d.inode.dataMu.Lock()
		d.inode.cache.DropAll(mf)
		d.inode.dataMu.Unlock()
	}()

	ms := &recordingMappingSpace{}
	mapBase := hostarch.Addr(16 * pageSize)
	mapAR := hostarch.AddrRange{Start: mapBase, End: mapBase + hostarch.Addr(2*pageSize)}
	d.inode.addMapping(ms, mapAR, 0, true)
	defer d.inode.removeMapping(ms, mapAR, 0, true)

	for _, offset := range []int64{0, int64(pageSize), int64(pageSize) + 128, int64(2 * pageSize)} {
		n, err := fd.PWrite(ctx, usermem.BytesIOSequence(nil), offset, vfs.WriteOptions{})
		if err != nil || n != 0 {
			t.Fatalf("PWrite(offset=%#x, len=0) = (%d, %v), want (0, nil)", offset, n, err)
		}
		if len(ms.inv) != 0 {
			t.Fatalf("PWrite(offset=%#x, len=0) triggered invalidations: %+v", offset, ms.inv)
		}
		d.inode.dataMu.RLock()
		cseg := d.inode.cache.FirstSegment()
		cacheOK := cseg.Ok() && cseg.Range() == wantCacheMR && cseg.Value() == fr.Start && !cseg.NextSegment().Ok()
		d.inode.dataMu.RUnlock()
		if !cacheOK {
			t.Fatalf("PWrite(offset=%#x, len=0) altered cache", offset)
		}
	}
}

func TestSpecialFileZeroLengthWrite(t *testing.T) {
	t.Run("regular_file", func(t *testing.T) {
		pageSize := uint64(hostarch.PageSize)
		ctx, creds, _, vfsObj, root := mountTestLisafsFSWithOpts(t, lisafs.Statx{
			Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
			Mode:     linux.S_IFREG | 0666,
			DevMajor: 0,
			DevMinor: 1,
			Ino:      101,
			Size:     2 * pageSize,
		}, moptDisableFileHandleSharing)

		pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
		fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			t.Fatalf("OpenAt: %v", err)
		}
		defer fd.DecRef(ctx)
		if _, ok := fd.Impl().(*specialFileFD); !ok {
			t.Fatalf("fd.Impl() = %T, want *specialFileFD", fd.Impl())
		}

		d := fd.Dentry().Impl().(*dentry)
		ms := &recordingMappingSpace{}
		mapBase := hostarch.Addr(16 * pageSize)
		mapAR := hostarch.AddrRange{Start: mapBase, End: mapBase + hostarch.Addr(2*pageSize)}
		d.inode.addMapping(ms, mapAR, 0, true)
		defer d.inode.removeMapping(ms, mapAR, 0, true)

		for _, offset := range []int64{0, int64(pageSize), int64(pageSize) + 128, int64(2 * pageSize)} {
			n, err := fd.PWrite(ctx, usermem.BytesIOSequence(nil), offset, vfs.WriteOptions{})
			if err != nil || n != 0 {
				t.Fatalf("PWrite(offset=%#x, len=0) = (%d, %v), want (0, nil)", offset, n, err)
			}
			if len(ms.inv) != 0 {
				t.Fatalf("PWrite(offset=%#x, len=0) triggered invalidations: %+v", offset, ms.inv)
			}
		}
	})

	t.Run("non_seekable_fifo", func(t *testing.T) {
		ctx, creds, _, vfsObj, root := mountTestLisafsFS(t, lisafs.Statx{
			Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO,
			Mode:     linux.S_IFIFO | 0666,
			DevMajor: 0,
			DevMinor: 1,
			Ino:      102,
		})

		pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
		fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_WRONLY | linux.O_NONBLOCK})
		if err != nil {
			t.Fatalf("OpenAt(fifo): %v", err)
		}
		defer fd.DecRef(ctx)

		if n, err := fd.Write(ctx, usermem.BytesIOSequence(nil), vfs.WriteOptions{}); err != nil || n != 0 {
			t.Fatalf("Write(len=0) on FIFO = (%d, %v), want (0, nil)", n, err)
		}
	})
}

// TestEmptyWriteKeepsOffsetAndSize verifies that a write of no bytes changes
// neither the file offset nor the file size, as in Linux.
func TestEmptyWriteKeepsOffsetAndSize(t *testing.T) {
	pageSize := uint64(hostarch.PageSize)
	for _, tc := range []struct {
		name      string
		mountOpts string
		ino       uint64
	}{
		{name: "regularFileFD", ino: 103},
		{name: "specialFileFD", mountOpts: moptDisableFileHandleSharing, ino: 104},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, creds, _, vfsObj, root := mountTestLisafsFSWithOpts(t, lisafs.Statx{
				Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
				Mode:     linux.S_IFREG | 0666,
				DevMajor: 0,
				DevMinor: 1,
				Ino:      tc.ino,
				Size:     2 * pageSize,
			}, tc.mountOpts)
			pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}

			// With O_APPEND, the write must not move the offset to the end of
			// the file.
			appendFD, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_APPEND})
			if err != nil {
				t.Fatalf("OpenAt(O_APPEND): %v", err)
			}
			defer appendFD.DecRef(ctx)
			if _, err := appendFD.Seek(ctx, 1, linux.SEEK_SET); err != nil {
				t.Fatalf("Seek(1, SEEK_SET): %v", err)
			}
			if n, err := appendFD.Write(ctx, usermem.BytesIOSequence(nil), vfs.WriteOptions{}); err != nil || n != 0 {
				t.Fatalf("Write(len=0) = (%d, %v), want (0, nil)", n, err)
			}
			if off, err := appendFD.Seek(ctx, 0, linux.SEEK_CUR); err != nil || off != 1 {
				t.Errorf("after Write(len=0) with O_APPEND, Seek(0, SEEK_CUR) = (%d, %v), want (1, nil)", off, err)
			}

			// Past the end of the file, the write must not change the file
			// size.
			fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR})
			if err != nil {
				t.Fatalf("OpenAt: %v", err)
			}
			defer fd.DecRef(ctx)
			if n, err := fd.PWrite(ctx, usermem.BytesIOSequence(nil), int64(3*pageSize), vfs.WriteOptions{}); err != nil || n != 0 {
				t.Fatalf("PWrite(offset=%#x, len=0) = (%d, %v), want (0, nil)", 3*pageSize, n, err)
			}
			d := fd.Dentry().Impl().(*dentry)
			if got, want := d.inode.size.Load(), 2*pageSize; got != want {
				t.Errorf("after PWrite(offset=%#x, len=0), file size = %d, want %d", 3*pageSize, got, want)
			}
		})
	}
}

func TestValidateRestoredFileType(t *testing.T) {
	for _, test := range []struct {
		name         string
		savedMode    uint32
		savedRdev    [2]uint32 // major, minor
		restoredMode uint32
		restoredRdev [2]uint32 // major, minor
		wantErr      bool
	}{
		{
			name:         "RegularFile",
			savedMode:    linux.S_IFREG | 0644,
			restoredMode: linux.S_IFREG | 0600,
		},
		{
			name:         "Directory",
			savedMode:    linux.S_IFDIR | 0755,
			restoredMode: linux.S_IFDIR | 0755,
		},
		{
			name:         "CharDevice",
			savedMode:    linux.S_IFCHR | 0666,
			savedRdev:    [2]uint32{1, 3},
			restoredMode: linux.S_IFCHR | 0666,
			restoredRdev: [2]uint32{1, 3},
		},
		{
			name:         "RegularFileReplacedByDirectory",
			savedMode:    linux.S_IFREG | 0644,
			restoredMode: linux.S_IFDIR | 0755,
			wantErr:      true,
		},
		{
			name:         "DirectoryReplacedBySymlink",
			savedMode:    linux.S_IFDIR | 0755,
			restoredMode: linux.S_IFLNK | 0777,
			wantErr:      true,
		},
		{
			name:         "FIFOReplacedByCharDevice",
			savedMode:    linux.S_IFIFO | 0644,
			restoredMode: linux.S_IFCHR | 0666,
			restoredRdev: [2]uint32{1, 3},
			wantErr:      true,
		},
		{
			name:         "RegularFileReplacedByBlockDevice",
			savedMode:    linux.S_IFREG | 0644,
			restoredMode: linux.S_IFBLK | 0660,
			restoredRdev: [2]uint32{8, 0},
			wantErr:      true,
		},
		{
			name:         "BlockDevice",
			savedMode:    linux.S_IFBLK | 0660,
			savedRdev:    [2]uint32{8, 0},
			restoredMode: linux.S_IFBLK | 0660,
			restoredRdev: [2]uint32{8, 0},
			wantErr:      true,
		},
		{
			name:         "CharDeviceMajorChanged",
			savedMode:    linux.S_IFCHR | 0666,
			savedRdev:    [2]uint32{1, 3},
			restoredMode: linux.S_IFCHR | 0666,
			restoredRdev: [2]uint32{4, 3},
			wantErr:      true,
		},
		{
			name:         "CharDeviceMinorChanged",
			savedMode:    linux.S_IFCHR | 0666,
			savedRdev:    [2]uint32{1, 3},
			restoredMode: linux.S_IFCHR | 0666,
			restoredRdev: [2]uint32{1, 5},
			wantErr:      true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			i := &inode{
				fs:        &filesystem{},
				mode:      atomicbitops.FromUint32(test.savedMode),
				rdevMajor: test.savedRdev[0],
				rdevMinor: test.savedRdev[1],
			}
			d := &dentry{inode: i}
			err := i.validateRestoredFileType(test.restoredMode, test.restoredRdev[0], test.restoredRdev[1], d)
			if !test.wantErr {
				if err != nil {
					t.Errorf("validateRestoredFileType(%#o, %d, %d) = %v, want nil", test.restoredMode, test.restoredRdev[0], test.restoredRdev[1], err)
				}
				return
			}
			var corruption vfs.ErrCorruption
			if !errors.As(err, &corruption) {
				t.Errorf("validateRestoredFileType(%#o, %d, %d) = %v, want vfs.ErrCorruption", test.restoredMode, test.restoredRdev[0], test.restoredRdev[1], err)
			}
		})
	}
}

func TestCompleteRestoreDirectFSNoProcSelfFD(t *testing.T) {
	prev := procSelfFD
	defer func() { procSelfFD = prev }()
	procSelfFD = -1

	ctx := contexttest.Context(t)
	var fs filesystem
	fs.opts.directfs.enabled = true
	err := fs.CompleteRestore(ctx, vfs.CompleteRestoreOptions{})
	if err == nil || !strings.Contains(err.Error(), "SetProcSelfFD") {
		t.Fatalf("CompleteRestore() = %v, want SetProcSelfFD error", err)
	}
}
