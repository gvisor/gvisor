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
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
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

	// rootHostFD is the host FD that Mount donates for directfs, or -1.
	rootHostFD int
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
	return fd.FD(), s.rootStat, s.rootHostFD, nil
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
	return mountTestFS(t, targetStat, -1 /* rootHostFD */, extraOpts)
}

func mountTestFS(t *testing.T, targetStat lisafs.Statx, rootHostFD int, extraOpts string) (context.Context, *auth.Credentials, *recycledInoConnImpl, *vfs.VirtualFilesystem, vfs.VirtualDentry) {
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
		rootHostFD: rootHostFD,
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
	t.Cleanup(func() { mntns.DecRef(ctx) })

	root := mntns.Root(ctx)
	t.Cleanup(func() { root.DecRef(ctx) })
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

// observeHostStatx returns the sync type of each hostStatx call that asks for the
// creation time, and the number of all hostStatx calls.
func observeHostStatx(t *testing.T) (btimeSyncs *[]uint32, total *int) {
	btimeSyncs, total = new([]uint32), new(int)
	hostStatxObserver = func(flags, mask int) {
		*total++
		if mask&unix.STATX_BTIME != 0 {
			*btimeSyncs = append(*btimeSyncs, uint32(flags)&linux.AT_STATX_SYNC_TYPE)
		}
	}
	t.Cleanup(func() { hostStatxObserver = nil })
	return btimeSyncs, total
}

func mountTestDirectfs(t *testing.T, dir, extraOpts string) (context.Context, *auth.Credentials, *vfs.VirtualFilesystem, vfs.VirtualDentry) {
	t.Helper()
	selfFD, err := unix.Open("/proc/self/fd", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open /proc/self/fd: %v", err)
	}
	prev := procSelfFD
	SetProcSelfFD(selfFD)
	t.Cleanup(func() {
		SetProcSelfFD(prev)
		_ = unix.Close(selfFD)
	})
	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open %s: %v", dir, err)
	}
	ctx, creds, _, vfsObj, root := mountTestFS(t, lisafs.Statx{}, dirFD, "directfs"+extraOpts)
	return ctx, creds, vfsObj, root
}

// TestDirectfsReadsBtimeOnRequest checks which host statx(2) calls ask for the
// creation time.
func TestDirectfsReadsBtimeOnRequest(t *testing.T) {
	const (
		asStat    = linux.AT_STATX_SYNC_AS_STAT
		forceSync = linux.AT_STATX_FORCE_SYNC
		dontSync  = linux.AT_STATX_DONT_SYNC
	)
	for _, tc := range []struct {
		name      string
		noBtime   bool
		mountOpts string
		// syncs has the sync type of each request. wantSyncs has the sync types
		// of the host calls that they cause.
		syncs     []uint32
		wantSyncs []uint32
	}{
		{
			name:      "shared refreshes",
			syncs:     []uint32{asStat, forceSync, asStat, dontSync},
			wantSyncs: []uint32{asStat, forceSync, asStat},
		},
		{
			name:      "shared first lookup keeps the sync type",
			syncs:     []uint32{dontSync, dontSync, asStat, dontSync},
			wantSyncs: []uint32{dontSync, dontSync, asStat},
		},
		{
			name:      "exclusive caches the time",
			mountOpts: ",cache=fscache",
			syncs:     []uint32{asStat, forceSync, asStat, dontSync},
			wantSyncs: []uint32{asStat},
		},
		{
			name:      "exclusive caches a missing time",
			noBtime:   true,
			mountOpts: ",cache=fscache",
			syncs:     []uint32{dontSync, dontSync, asStat, forceSync, dontSync},
			wantSyncs: []uint32{dontSync, dontSync, asStat},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, name := t.TempDir(), "target"
			if tc.noBtime {
				// procfs has no creation times.
				dir, name = "/proc/sys/kernel", "ostype"
			} else if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0644); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			var hostStat unix.Statx_t
			if err := unix.Statx(unix.AT_FDCWD, filepath.Join(dir, name), 0, unix.STATX_BTIME, &hostStat); err != nil {
				t.Fatalf("host statx: %v", err)
			}
			hasBtime := hostStat.Mask&unix.STATX_BTIME != 0
			if tc.noBtime && hasBtime {
				t.Skip("procfs has creation times")
			}

			btimeSyncs, total := observeHostStatx(t)
			ctx, creds, vfsObj, root := mountTestDirectfs(t, dir, tc.mountOpts)
			pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(name)}
			fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
			if err != nil {
				t.Fatalf("OpenAt: %v", err)
			}
			defer fd.DecRef(ctx)
			// The dentry is cached now, so a shared mount revalidates it here.
			if _, err := vfsObj.StatAt(ctx, creds, &pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}); err != nil {
				t.Fatalf("StatAt(STATX_BASIC_STATS): %v", err)
			}
			if _, err := fd.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}); err != nil {
				t.Fatalf("Stat(STATX_BASIC_STATS): %v", err)
			}
			if *total == 0 {
				t.Fatalf("observed no host statx calls")
			}
			if n := len(*btimeSyncs); n != 0 {
				t.Errorf("directfs asked for the creation time %d times without a request", n)
			}

			*btimeSyncs = nil
			for i, syncType := range tc.syncs {
				st, err := fd.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_BTIME, Sync: syncType})
				if err != nil {
					t.Fatalf("Stat %d: %v", i, err)
				}
				if got := st.Mask&linux.STATX_BTIME != 0; got != hasBtime {
					t.Errorf("Stat %d: has a creation time = %t, want %t", i, got, hasBtime)
				}
				if got, want := st.Btime.ToNsec(), dentryTimestampFromUnix(hostStat.Btime); hasBtime && got != want {
					t.Errorf("Stat %d: creation time = %d, want %d", i, got, want)
				}
			}
			if !slices.Equal(*btimeSyncs, tc.wantSyncs) {
				t.Errorf("host calls for the creation time have sync types %#x, want %#x", *btimeSyncs, tc.wantSyncs)
			}
		})
	}
}

// TestDirectfsDontSyncBtimeTakesNoMetadataLock checks that a first request with
// AT_STATX_DONT_SYNC does not wait for metadataMu.
func TestDirectfsDontSyncBtimeTakesNoMetadataLock(t *testing.T) {
	ctx, creds, vfsObj, root := mountTestDirectfs(t, t.TempDir(), "")
	pop := vfs.PathOperation{Root: root, Start: root}
	fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
	if err != nil {
		t.Fatalf("OpenAt: %v", err)
	}
	defer fd.DecRef(ctx)
	opts := vfs.StatOptions{Mask: linux.STATX_BTIME, Sync: linux.AT_STATX_DONT_SYNC}
	for name, stat := range map[string]func() error{
		"Stat":   func() error { _, err := fd.Stat(ctx, opts); return err },
		"StatAt": func() error { _, err := vfsObj.StatAt(ctx, creds, &pop, &opts); return err },
	} {
		t.Run(name, func(t *testing.T) {
			inode := fd.Dentry().Impl().(*dentry).inode
			done := make(chan error, 1)
			inode.metadataMu.Lock()
			go func() { done <- stat() }()
			select {
			case err := <-done:
				inode.metadataMu.Unlock()
				if err != nil {
					t.Errorf("%s: %v", name, err)
				}
			case <-time.After(5 * time.Second):
				inode.metadataMu.Unlock()
				t.Errorf("%s waits for metadataMu", name)
				<-done
			}
		})
	}
}

// TestDirectfsRestoresBtimeOfDeletedDirectory checks the creation time of an open
// deleted directory after restore, which recreates the directory.
func TestDirectfsRestoresBtimeOfDeletedDirectory(t *testing.T) {
	for _, tc := range []struct {
		name      string
		mountOpts string
		// requested is true if the application requests the creation time before
		// the checkpoint.
		requested bool
		// saveFails is true if the host statx(2) at the checkpoint fails.
		saveFails bool
		// wantDir is the host directory that has the expected creation time. If
		// empty, no creation time is expected.
		wantDir string
	}{
		{name: "shared", requested: true, wantDir: "recreated"},
		{name: "exclusive", mountOpts: ",cache=fscache", wantDir: "original"},
		{name: "exclusive, failed at checkpoint", mountOpts: ",cache=fscache", saveFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			btimes := make(map[string]unix.StatxTimestamp)
			for _, name := range []string{"original", "recreated"} {
				path := filepath.Join(dir, name)
				if err := os.Mkdir(path, 0755); err != nil {
					t.Fatalf("Mkdir: %v", err)
				}
				var stat unix.Statx_t
				if err := unix.Statx(unix.AT_FDCWD, path, 0, unix.STATX_BTIME, &stat); err != nil {
					t.Fatalf("host statx: %v", err)
				}
				if stat.Mask&unix.STATX_BTIME == 0 {
					t.Skip("the host filesystem has no creation times")
				}
				btimes[name] = stat.Btime
				// Host timestamps can have the resolution of a timer tick.
				time.Sleep(20 * time.Millisecond)
			}

			btimeSyncs, _ := observeHostStatx(t)
			ctx, creds, vfsObj, root := mountTestDirectfs(t, dir, tc.mountOpts)
			pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("original")}
			fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
			if err != nil {
				t.Fatalf("OpenAt: %v", err)
			}
			defer fd.DecRef(ctx)
			if tc.requested {
				if _, err := fd.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_BTIME}); err != nil {
					t.Fatalf("Stat before the checkpoint: %v", err)
				}
			}
			d := fd.Dentry().Impl().(*dentry)
			di := d.inode.impl.(*directfsInode)
			controlFD := di.controlFD
			if tc.saveFails {
				di.controlFD = -1
			}
			d.setDeleted()
			d.inode.fs.savedDentryRW = make(map[*dentry]savedDentryRW)
			if err := d.prepareSaveDead(ctx); err != nil {
				t.Fatalf("prepareSaveDead: %v", err)
			}
			di.controlFD = controlFD
			// The handles stay open in this test, so restore must not open them.
			d.inode.fs.savedDentryRW = nil

			*btimeSyncs = nil
			newFD, err := unix.Open(filepath.Join(dir, "recreated"), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			_ = unix.Close(di.controlFD)
			if err := di.restoreFile(ctx, newFD, &vfs.CompleteRestoreOptions{}, d); err != nil {
				t.Fatalf("restoreFile: %v", err)
			}
			if n := len(*btimeSyncs); n != 0 {
				t.Errorf("restore asked for the creation time %d times", n)
			}
			// With AT_STATX_DONT_SYNC, a stale cached creation time is visible.
			st, err := fd.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_BTIME, Sync: linux.AT_STATX_DONT_SYNC})
			if err != nil {
				t.Fatalf("Stat: %v", err)
			}
			if got, want := st.Mask&linux.STATX_BTIME != 0, tc.wantDir != ""; got != want {
				t.Fatalf("Stat has a creation time = %t, want %t", got, want)
			}
			if got, want := st.Btime.ToNsec(), dentryTimestampFromUnix(btimes[tc.wantDir]); tc.wantDir != "" && got != want {
				t.Errorf("creation time = %d, want %d", got, want)
			}
		})
	}
}

// TestDirectfsRestoresBtimeOfMountpointDirectory checks the creation time of a
// directory that was created for a mount point. Restore recreates the directory
// only if the host does not have it.
func TestDirectfsRestoresBtimeOfMountpointDirectory(t *testing.T) {
	for _, tc := range []struct {
		name string
		// saveFails is true if the host statx(2) at the checkpoint fails.
		saveFails bool
		// removed is true if the host does not have the directory at restore.
		removed   bool
		wantBtime bool
	}{
		{name: "recreated", removed: true, wantBtime: true},
		{name: "recreated, failed at checkpoint", removed: true, saveFails: true},
		{name: "reopened", wantBtime: true},
		{name: "reopened, failed at checkpoint", saveFails: true, wantBtime: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "mountpoint")
			if err := os.Mkdir(path, 0755); err != nil {
				t.Fatalf("Mkdir: %v", err)
			}
			var original unix.Statx_t
			if err := unix.Statx(unix.AT_FDCWD, path, 0, unix.STATX_BTIME, &original); err != nil {
				t.Fatalf("host statx: %v", err)
			}
			if original.Mask&unix.STATX_BTIME == 0 {
				t.Skip("the host filesystem has no creation times")
			}
			ctx, creds, vfsObj, root := mountTestDirectfs(t, dir, ",cache=fscache")
			pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("mountpoint")}
			fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
			if err != nil {
				t.Fatalf("OpenAt: %v", err)
			}
			defer fd.DecRef(ctx)

			d := fd.Dentry().Impl().(*dentry)
			d.forMountpoint = true
			di := d.inode.impl.(*directfsInode)
			controlFD := di.controlFD
			if tc.saveFails {
				di.controlFD = -1
			}
			fs := d.inode.fs
			fs.savedDentryRW = make(map[*dentry]savedDentryRW)
			if err := fs.root.prepareSaveRecursive(ctx, vfs.PrepareSaveOptions{}); err != nil {
				t.Fatalf("prepareSaveRecursive: %v", err)
			}
			// The handles stay open in this test, so restore must not open them.
			fs.savedDentryRW = nil

			if tc.removed {
				// Host timestamps can have the resolution of a timer tick.
				time.Sleep(20 * time.Millisecond)
				if err := os.Remove(path); err != nil {
					t.Fatalf("Remove: %v", err)
				}
			}
			_ = unix.Close(controlFD)
			di.controlFD = -1
			d.inode.fs.renameMu.Lock()
			err = d.restoreFile(ctx, &vfs.CompleteRestoreOptions{})
			d.inode.fs.renameMu.Unlock()
			if err != nil {
				t.Fatalf("restoreFile: %v", err)
			}

			st, err := fd.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_BTIME})
			if err != nil {
				t.Fatalf("Stat: %v", err)
			}
			if got := st.Mask&linux.STATX_BTIME != 0; got != tc.wantBtime {
				t.Fatalf("Stat has a creation time = %t, want %t", got, tc.wantBtime)
			}
			if got, want := st.Btime.ToNsec(), dentryTimestampFromUnix(original.Btime); tc.wantBtime && got != want {
				t.Errorf("creation time = %d, want %d", got, want)
			}
		})
	}
}

// TestDirectfsRetriesBtimeAfterFailedSave checks that the container that continues
// after a checkpoint asks the host again if the checkpoint got an error.
func TestDirectfsRetriesBtimeAfterFailedSave(t *testing.T) {
	ctx, creds, vfsObj, root := mountTestDirectfs(t, t.TempDir(), ",cache=fscache")
	pop := vfs.PathOperation{Root: root, Start: root}
	fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
	if err != nil {
		t.Fatalf("OpenAt: %v", err)
	}
	defer fd.DecRef(ctx)
	d := fd.Dentry().Impl().(*dentry)
	di := d.inode.impl.(*directfsInode)
	btimeSyncs, _ := observeHostStatx(t)
	controlFD := di.controlFD
	di.controlFD = -1
	d.prepareSaveBtime()
	di.controlFD = controlFD
	if _, err := fd.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_BTIME}); err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if n := len(*btimeSyncs); n != 2 {
		t.Errorf("directfs asked the host for the creation time %d times, want 2", n)
	}
}

type recordingMappingSpace struct {
	inv []hostarch.AddrRange
}

func (ms *recordingMappingSpace) Invalidate(ar hostarch.AddrRange, opts memmap.InvalidateOpts) {
	ms.inv = append(ms.inv, ar)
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
	d.inode.mapsMu.Lock()
	d.inode.mappings.AddMapping(ms, mapAR, 0, true)
	d.inode.mapsMu.Unlock()
	defer func() {
		d.inode.mapsMu.Lock()
		d.inode.mappings.RemoveMapping(ms, mapAR, 0, true)
		d.inode.mapsMu.Unlock()
	}()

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
		d.inode.mapsMu.Lock()
		d.inode.mappings.AddMapping(ms, mapAR, 0, true)
		d.inode.mapsMu.Unlock()
		defer func() {
			d.inode.mapsMu.Lock()
			d.inode.mappings.RemoveMapping(ms, mapAR, 0, true)
			d.inode.mapsMu.Unlock()
		}()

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
