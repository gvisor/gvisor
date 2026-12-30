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
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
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
	mu        sync.Mutex
	rootStat  lisafs.Statx
	walkCount atomicbitops.Int32
	// +checklocks:mu
	targetStat lisafs.Statx
	// entries, when non-nil, tracks the exact set of existing child names in root.
	// +checklocks:mu
	entries map[string]bool
	// +checklocks:mu
	lastSetStatName string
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

func (s *recycledInoConnImpl) hasEntry(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.entries == nil {
		return name == "target" || name == "target_link"
	}
	return s.entries[name]
}

func (s *recycledInoConnImpl) setEntry(name string, exists bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.entries == nil {
		s.entries = map[string]bool{"target": true, "target_link": true}
	}
	if exists {
		s.entries[name] = true
	} else {
		delete(s.entries, name)
	}
}

func (s *recycledInoConnImpl) recordSetStat(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastSetStatName = name
}

func (s *recycledInoConnImpl) getLastSetStatName() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastSetStatName
}

// +checklocksread:c.server.renameMu
// +checklocksexclude:c.fdsMu
func (s *recycledInoConnImpl) Mount(c *lisafs.Connection, mountNode *lisafs.Node) (*lisafs.ControlFD, lisafs.Statx, int, error) {
	mountNode.IncRef()
	fd := &recycledInoControlFD{connImpl: s, isRoot: true}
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
		lisafs.SetStat,
		lisafs.Walk,
		lisafs.WalkStat,
		lisafs.OpenAt,
		lisafs.LinkAt,
		lisafs.FLinkAt,
		lisafs.UnlinkAt,
		lisafs.Close,
		lisafs.Flush,
	}
}

type recycledInoControlFD struct {
	lisafs.ControlFD
	lisafs.ControlFDImpl
	connImpl *recycledInoConnImpl
	isRoot   bool
	isSubdir bool
	name     string
}

func (fd *recycledInoControlFD) FD() *lisafs.ControlFD { return &fd.ControlFD }
func (fd *recycledInoControlFD) Close()                {}

func (fd *recycledInoControlFD) Stat() (lisafs.Statx, error) {
	if fd.isRoot {
		return fd.connImpl.rootStat, nil
	}
	return fd.connImpl.getTargetStat(), nil
}

func (fd *recycledInoControlFD) SetStat(stat lisafs.SetStatReq) (uint32, error) {
	if !fd.isRoot && !fd.connImpl.hasEntry(fd.name) {
		return 0, unix.ENOENT
	}
	fd.connImpl.recordSetStat(fd.name)
	if stat.Mask&linux.STATX_MODE != 0 {
		st := fd.connImpl.getTargetStat()
		st.Mode = (st.Mode & linux.S_IFMT) | (uint16(stat.Mode) &^ linux.S_IFMT)
		fd.connImpl.setTargetStat(st)
	}
	return 0, nil
}

// +checklocksread:fd.ControlFD.conn.server.renameMu
// +checklocksexclude:fd.ControlFD.conn.fdsMu
func (fd *recycledInoControlFD) Walk(name string) (*lisafs.ControlFD, lisafs.Statx, error) {
	fd.connImpl.walkCount.Add(1)
	entryName := name
	if fd.isSubdir {
		entryName = fd.name + "/" + name
	} else if !fd.isRoot {
		return nil, lisafs.Statx{}, unix.ENOENT
	}
	if !fd.connImpl.hasEntry(entryName) {
		return nil, lisafs.Statx{}, unix.ENOENT
	}
	isDir := fd.isRoot && name == "otherdir"
	var st lisafs.Statx
	if isDir {
		st = lisafs.Statx{
			Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | linux.STATX_INO | linux.STATX_NLINK,
			Mode:     linux.S_IFDIR | 0755,
			DevMajor: fd.connImpl.rootStat.DevMajor,
			DevMinor: fd.connImpl.rootStat.DevMinor,
			Ino:      200,
			Nlink:    2,
		}
	} else {
		st = fd.connImpl.getTargetStat()
	}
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
	child := &recycledInoControlFD{connImpl: fd.connImpl, name: name, isSubdir: isDir}
	// Conn returns fd.ControlFD.conn, whose server rename lock is required
	// on entry; checklocks does not retain that identity across the getter.
	child.Init(fd.Conn(), childNode, linux.FileMode(st.Mode), child) // +checklocksignore
	return child.FD(), st, nil
}

func (fd *recycledInoControlFD) WalkStat(path lisafs.StringArray, recordStat func(lisafs.Statx)) error {
	fd.connImpl.walkCount.Add(1)
	curIsRoot := fd.isRoot
	for i, comp := range path {
		if i == 0 && comp == "" {
			if curIsRoot {
				recordStat(fd.connImpl.rootStat)
			} else {
				recordStat(fd.connImpl.getTargetStat())
			}
			continue
		}
		if curIsRoot && fd.connImpl.hasEntry(comp) {
			recordStat(fd.connImpl.getTargetStat())
			curIsRoot = false
			continue
		}
		break
	}
	return nil
}

// +checklocksread:fd.ControlFD.conn.server.renameMu
// +checklocksexclude:fd.ControlFD.conn.fdsMu
func (fd *recycledInoControlFD) Link(dir lisafs.ControlFDImpl, name string) (*lisafs.ControlFD, lisafs.Statx, error) {
	dirFD := dir.(*recycledInoControlFD)
	var exists bool
	dirFD.Node().WithChildrenMu(func() {
		// WithChildrenMu holds childrenMu throughout this callback.
		exists = dirFD.Node().LookupChildLocked(name) != nil // +checklocksignore
	})
	if exists || fd.connImpl.hasEntry(name) {
		return nil, lisafs.Statx{}, unix.EEXIST
	}
	fd.connImpl.setEntry(name, true)
	// dirFD shares fd's connection and server renameMu (held by precondition).
	return dirFD.Walk(name) // +checklocksignore
}

func (fd *recycledInoControlFD) Unlink(name string, flags uint32) error {
	entryName := name
	if fd.isSubdir {
		entryName = fd.name + "/" + name
	} else if !fd.isRoot {
		return unix.ENOENT
	}
	if !fd.connImpl.hasEntry(entryName) {
		return unix.ENOENT
	}
	fd.connImpl.setEntry(entryName, false)
	return nil
}

func (fd *recycledInoControlFD) Open(flags uint32) (*lisafs.OpenFD, int, error) {
	ofd := &recycledInoOpenFD{connImpl: fd.connImpl}
	ofd.Init(fd.FD(), flags, ofd)
	return &ofd.OpenFD, -1, nil
}

type recycledInoOpenFD struct {
	lisafs.OpenFD
	lisafs.OpenFDImpl
	connImpl *recycledInoConnImpl
}

func (fd *recycledInoOpenFD) FD() *lisafs.OpenFD          { return &fd.OpenFD }
func (fd *recycledInoOpenFD) Close()                      {}
func (fd *recycledInoOpenFD) Stat() (lisafs.Statx, error) { return fd.connImpl.getTargetStat(), nil }

func mountTestLisafsFS(t *testing.T, targetStat lisafs.Statx) (context.Context, *auth.Credentials, *recycledInoConnImpl, *vfs.VirtualFilesystem, vfs.VirtualDentry) {
	t.Helper()
	return mountTestLisafsFSWithOpts(t, targetStat, "")
}

func mountTestLisafsFSWithOpts(t *testing.T, targetStat lisafs.Statx, extraOpts string) (context.Context, *auth.Credentials, *recycledInoConnImpl, *vfs.VirtualFilesystem, vfs.VirtualDentry) {
	t.Helper()
	return mountTestLisafsFSWithConnOpts(t, targetStat, lisafs.ConnectionOpts{WalkStatSupported: true}, extraOpts)
}

func mountTestLisafsFSWithConnOpts(t *testing.T, targetStat lisafs.Statx, connOpts lisafs.ConnectionOpts, extraOpts string) (context.Context, *auth.Credentials, *recycledInoConnImpl, *vfs.VirtualFilesystem, vfs.VirtualDentry) {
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
	conn, err := srv.CreateConnection(serverSock, "/", connOpts, connImpl)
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
	data := fmt.Sprintf("trans=fd,rfdno=%d,wfdno=%d", sockFD, sockFD)
	if !strings.Contains(extraOpts, "cache=") {
		data += ",cache=remote_revalidating"
	}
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
	return vfs.WithMountNamespace(ctx, mntns), creds, connImpl, vfsObj, root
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

func TestHardLinkControlFDOnUnlink(t *testing.T) {
	ctx := contexttest.Context(t)
	fs := filesystem{
		mf:                pgalloc.MemoryFileFromContext(ctx),
		inoByKey:          make(map[inoKey]uint64),
		inodeByKey:        make(map[inoKey]*inode),
		devMinorByHostDev: map[uint64]uint32{0: 1, unix.Mkdev(1, 1): 2},
		clock:             ktime.RealtimeClockFromContext(ctx),
		dentryCache:       &dentryCache{maxCachedDentries: 0},
		client:            &lisafs.Client{},
	}

	parentInode := lisafs.Inode{
		ControlFD: 1,
		Stat: lisafs.Statx{
			Mask: linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO,
			Mode: linux.S_IFDIR | 0755,
			Ino:  100,
		},
	}
	parent, err := fs.newLisafsDentry(ctx, &parentInode)
	if err != nil {
		t.Fatalf("fs.newLisafsDentry(parent): %v", err)
	}

	sharedStat := lisafs.Statx{
		Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_SIZE | linux.STATX_INO | linux.STATX_NLINK,
		Mode:     linux.S_IFREG | 0644,
		Ino:      200,
		DevMajor: 1,
		DevMinor: 1,
		Nlink:    12,
		Size:     64,
	}
	// Reject invalid ControlFD.
	if _, err := fs.newLisafsDentry(ctx, &lisafs.Inode{ControlFD: lisafs.InvalidFDID, Stat: sharedStat}); err == nil {
		t.Fatalf("newLisafsDentry(InvalidFDID) = nil, want error")
	}

	const numLinks = 6
	links := make([]*dentry, numLinks)
	for idx := range links {
		d, err := fs.newLisafsDentry(ctx, &lisafs.Inode{
			ControlFD: lisafs.FDID(10 + idx),
			Stat:      sharedStat,
		})
		if err != nil {
			t.Fatalf("fs.newLisafsDentry(link %d): %v", idx, err)
		}
		links[idx] = d
		if d.inode != links[0].inode {
			t.Fatalf("link %d did not share inode with link 0", idx)
		}
	}
	lInode := links[0].inode.impl.(*lisafsInode)
	getControlFDID := func(d *dentry) lisafs.FDID {
		lInode.controlFDsMu.RLock()
		defer lInode.controlFDsMu.RUnlock()
		cfd, _ := lInode.controlFDLocked(d, controlFDInode)
		return cfd.ID()
	}

	// Duplicate addDentry is idempotent.
	lInode.addDentry(ctx, links[0])
	lInode.addDentry(ctx, links[1])
	// Also verify promotion idempotency when firstDentry is unusable and a
	// dentry already in extra is re-added.
	links[0].setInvalidated()
	lInode.addDentry(ctx, links[1])
	links[0].deleted.Store(0)
	lInode.controlFDsMu.RLock()
	extraCount := len(lInode.extra)
	lInode.controlFDsMu.RUnlock()
	if extraCount != numLinks-1 {
		t.Fatalf("len(lInode.extra) after duplicate promotion = %d, want %d", extraCount, numLinks-1)
	}

	parent.opMu.Lock()
	parent.childrenMu.Lock()
	for idx, d := range links {
		parent.cacheNewChildLocked(d, fmt.Sprintf("link_%d", idx))
	}
	parent.childrenMu.Unlock()
	parent.opMu.Unlock()

	// All dentries are live; each should prefer its own path-specific controlFD.
	for idx, d := range links {
		want := lisafs.FDID(10 + idx)
		if got := getControlFDID(d); got != want {
			t.Errorf("controlFDLocked(links[%d]) = %v, want %v", idx, got, want)
		}
	}

	// Simulate unlinking links[0]: fallback must skip deleted links[0].
	links[0].setDeleted()
	if got := getControlFDID(links[0]); got == 10 || !got.Ok() {
		t.Errorf("after links[0].setDeleted(), controlFDLocked(links[0]) = %v, want live sibling", got)
	}

	fs.renameMu.Lock()
	defer fs.renameMu.Unlock()

	// Destroy links[0] (firstDentry) and middle links[2..numLinks-2], leaving
	// links[1] and links[numLinks-1].
	links[0].checkCachingLocked(ctx, true /* renameMuWriteLocked */, false /* keepRenameMu */)
	if links[0].controlFD.Ok() {
		t.Errorf("links[0].controlFD.Ok() = true after destroy, want false")
	}
	for idx := 2; idx < numLinks-1; idx++ {
		links[idx].setDeleted()
		links[idx].checkCachingLocked(ctx, true /* renameMuWriteLocked */, false /* keepRenameMu */)
		if got := links[idx].refs.Load(); got != -1 {
			t.Fatalf("links[%d].refs = %d, want -1", idx, got)
		}
	}
	dKeep1 := links[1]
	dKeep2 := links[numLinks-1]
	wantKeep2 := lisafs.FDID(10 + numLinks - 1)

	// Destroy dKeep1 so only dKeep2 remains and lInode.extra is freed.
	dKeep1.setDeleted()
	dKeep1.checkCachingLocked(ctx, true /* renameMuWriteLocked */, false /* keepRenameMu */)
	lInode.controlFDsMu.RLock()
	extraNil := lInode.extra == nil
	lInode.controlFDsMu.RUnlock()
	if !extraNil {
		t.Errorf("lInode.extra != nil after dropping down to 1 dentry, want nil")
	}
	if got := getControlFDID(nil); got != wantKeep2 {
		t.Errorf("with sole dKeep2, controlFDLocked(nil) = %v, want %v", got, wantKeep2)
	}

	// Invalidating dKeep2 still allows fallback to dKeep2 when no live sibling exists.
	dKeep2.setInvalidated()
	if got := getControlFDID(nil); got != wantKeep2 {
		t.Errorf("after invalidating sole dKeep2, controlFDLocked(nil) = %v, want %v", got, wantKeep2)
	}

	// Adding a live sibling dNew promotes dNew to firstDentry and causes
	// fallback to prefer live dNew over invalidated dKeep2.
	dNew, err := fs.newLisafsDentry(ctx, &lisafs.Inode{ControlFD: 99, Stat: sharedStat})
	if err != nil {
		t.Fatalf("fs.newLisafsDentry(dNew): %v", err)
	}
	parent.opMu.Lock()
	parent.childrenMu.Lock()
	parent.cacheNewChildLocked(dNew, "new")
	parent.childrenMu.Unlock()
	parent.opMu.Unlock()
	if got := getControlFDID(dKeep2); got != 99 {
		t.Errorf("with live sibling dNew, controlFDLocked(dKeep2) = %v, want 99", got)
	}
	// Marking dNew deleted must NOT borrow invalidated sibling dKeep2 over
	// dNew's own controlFD (which would risk cross-file path confusion).
	dNew.setDeleted()
	if got := getControlFDID(dNew); got != 99 {
		t.Errorf("with deleted dNew and invalidated dKeep2, controlFDLocked(dNew) = %v, want 99", got)
	}
	// With d == nil, non-invalidated deleted dNew is preferred over invalidated dKeep2.
	if got := getControlFDID(nil); got != 99 {
		t.Errorf("with deleted dNew and invalidated dKeep2, controlFDLocked(nil) = %v, want 99", got)
	}
	// setDeleted must preserve dentryInvalidated rather than clearing it.
	dKeep2.setDeleted()
	if !dKeep2.isDeleted() || !dKeep2.isInvalidated() {
		t.Errorf("after setDeleted on invalidated dKeep2, isDeleted=%t isInvalidated=%t, want both true", dKeep2.isDeleted(), dKeep2.isInvalidated())
	}

	// Verify controlFDPath fails closed on InteropModeShared (never returning a
	// deleted FD or borrowing a sibling) and never returns a deleted FD on
	// non-shared mounts.
	fs.opts.interop = InteropModeShared
	dLive := &dentry{inode: &lInode.inode, controlFD: 101}
	lInode.addDentry(ctx, dLive)
	lInode.controlFDsMu.RLock()
	if _, ok := lInode.controlFDLocked(dNew, controlFDPath); ok {
		t.Errorf("controlFDLocked(deleted dNew, controlFDPath) on InteropModeShared = true, want false")
	}
	if _, ok := lInode.controlFDLocked(dKeep2, controlFDPath); ok {
		t.Errorf("controlFDLocked(invalidated dKeep2, controlFDPath) on InteropModeShared = true, want false")
	}
	if _, ok := lInode.controlFDLocked(dKeep2, controlFDLink); ok {
		t.Errorf("controlFDLocked(invalidated dKeep2, controlFDLink) on InteropModeShared = true, want false")
	}
	lInode.controlFDsMu.RUnlock()
	if err := lInode.withControlFD(dNew, controlFDPath, true /* retryOnEINVAL */, func(lisafs.ClientFD) error {
		t.Errorf("withControlFD(deleted dNew, controlFDPath) on InteropModeShared invoked fn")
		return nil
	}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Errorf("withControlFD(deleted dNew, controlFDPath) on InteropModeShared = %v, want ENOENT", err)
	}
	// On non-shared mounts, controlFDPath borrows a live sibling and fails
	// closed once no live sibling exists (never returning a deleted FD).
	fs.opts.interop = InteropModeExclusive
	lInode.controlFDsMu.RLock()
	if cfd, ok := lInode.controlFDLocked(dNew, controlFDPath); !ok || cfd.ID() != 101 {
		t.Errorf("controlFDLocked(deleted dNew, controlFDPath) on InteropModeExclusive = (%v, %v), want (101, true)", cfd.ID(), ok)
	}
	lInode.controlFDsMu.RUnlock()
	lInode.destroyDentry(ctx, dLive)
	lInode.controlFDsMu.RLock()
	if _, ok := lInode.controlFDLocked(dNew, controlFDPath); ok {
		t.Errorf("controlFDLocked(deleted dNew, controlFDPath) with no live sibling = true, want false")
	}
	lInode.controlFDsMu.RUnlock()

	// Clean up remaining dentries and parent.
	dKeep2.checkCachingLocked(ctx, true /* renameMuWriteLocked */, false /* keepRenameMu */)
	if got := dKeep2.refs.Load(); got != -1 {
		t.Fatalf("dKeep2.refs = %d, want -1", got)
	}
	dNew.checkCachingLocked(ctx, true /* renameMuWriteLocked */, false /* keepRenameMu */)
	if got := dNew.refs.Load(); got != -1 {
		t.Fatalf("dNew.refs = %d, want -1", got)
	}
	if got := parent.refs.Load(); got != -1 {
		t.Fatalf("parent.refs = %d, want -1", got)
	}
}

func TestRestoreLisafsHardLinkInode(t *testing.T) {
	ctx := contexttest.Context(t)
	fs := filesystem{
		inoByKey:          make(map[inoKey]uint64),
		inodeByKey:        make(map[inoKey]*inode),
		devMinorByHostDev: map[uint64]uint32{unix.Mkdev(1, 1): 2},
		client:            &lisafs.Client{},
	}
	lInode := &lisafsInode{
		inode: inode{
			fs:       &fs,
			devMinor: 2,
			mode:     atomicbitops.FromUint32(linux.S_IFREG | 0644),
			size:     atomicbitops.FromUint64(12),
		},
	}
	lInode.inode.init(lInode)

	d1 := &dentry{inode: &lInode.inode, name: "a"}
	d2 := &dentry{inode: &lInode.inode, name: "b"}
	dBad := &dentry{inode: &lInode.inode, name: "replaced"}
	dDeleted := &dentry{inode: &lInode.inode, name: "old"}
	dDeleted.setDeleted()

	stat1 := lisafs.Statx{
		Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_SIZE | linux.STATX_INO,
		Mode:     linux.S_IFREG | 0644,
		Ino:      500,
		DevMajor: 1,
		DevMinor: 1,
		Size:     12,
	}

	// Validation failure must not attach d1.controlFD or register d1.
	badSizeStat := stat1
	badSizeStat.Size = 99
	var corruption vfs.ErrCorruption
	if err := lInode.restoreInode(ctx, &lisafs.Inode{ControlFD: 11, Stat: badSizeStat}, &vfs.CompleteRestoreOptions{ValidateFileSizes: true}, d1); !errors.As(err, &corruption) {
		t.Fatalf("restoreInode(size mismatch) = %v, want vfs.ErrCorruption", err)
	}
	if d1.controlFD.Ok() || lInode.hasControlFD() {
		t.Fatalf("failed restoreInode left d1.controlFD=%v, hasControlFD=%v", d1.controlFD, lInode.hasControlFD())
	}

	if err := lInode.restoreInode(ctx, &lisafs.Inode{ControlFD: 11, Stat: stat1}, &vfs.CompleteRestoreOptions{}, d1); err != nil {
		t.Fatalf("restoreInode(d1): %v", err)
	}
	if got := lInode.ino; got != 500 {
		t.Fatalf("lInode.ino = %d, want 500", got)
	}

	// Restoring a second surviving hard link with a mismatched host inode must
	// fail with vfs.ErrCorruption instead of binding two files to one inode.
	mismatchStat := stat1
	mismatchStat.Ino = 999
	if err := lInode.restoreInode(ctx, &lisafs.Inode{ControlFD: 21, Stat: mismatchStat}, &vfs.CompleteRestoreOptions{}, dBad); !errors.As(err, &corruption) {
		t.Fatalf("restoreInode(ino mismatch) = %v, want vfs.ErrCorruption", err)
	}
	if dBad.controlFD.Ok() {
		t.Errorf("dBad.controlFD = %v after mismatch, want InvalidFDID", dBad.controlFD)
	}

	// Restoring a second surviving hard link with matching inoKey registers its
	// own controlFD.
	if err := lInode.restoreInode(ctx, &lisafs.Inode{ControlFD: 22, Stat: stat1}, &vfs.CompleteRestoreOptions{}, d2); err != nil {
		t.Fatalf("restoreInode(d2): %v", err)
	}
	if got := lInode.ino; got != 500 {
		t.Errorf("lInode.ino after second dentry restore = %d, want 500", got)
	}
	if got := d2.controlFD; got != 22 {
		t.Errorf("d2.controlFD = %v, want 22", got)
	}

	// Restoring a deleted dentry for the same already-restored inode skips
	// temporary file creation and leaves dDeleted.controlFD unset.
	fs.savedDeletedOpenDentries = map[*dentry]struct{}{dDeleted: {}}
	fs.renameMu.Lock()
	err := dDeleted.restoreDeletedRegularFile(ctx, &vfs.CompleteRestoreOptions{}, make(map[*dentry]string))
	fs.renameMu.Unlock()
	if err != nil {
		t.Fatalf("dDeleted.restoreDeletedRegularFile(): %v", err)
	}
	if dDeleted.controlFD.Ok() {
		t.Errorf("dDeleted.controlFD.Ok() = true, want false")
	}

	// Destroying both surviving links while dDeleted keeps the inode alive must
	// retain the last controlFD on lInode so operations on dDeleted never see an
	// empty ClientFD.
	lInode.destroyDentry(ctx, d1)
	// Before destroying d2, mark d2 deleted (not invalidated) and verify
	// controlFDLink on restored dDeleted can still use non-invalidated deleted d2.
	d2.setDeleted()
	lInode.controlFDsMu.RLock()
	if cfd, ok := lInode.controlFDLocked(dDeleted, controlFDLink); !ok || cfd.ID() != 22 {
		t.Fatalf("controlFDLocked(dDeleted, controlFDLink) with deleted d2 = (%v, %v), want (22, true)", cfd.ID(), ok)
	}
	// Even after destroyLocked marks d2 destroyed (before destroyDentry moves
	// d2.controlFD into retainedControlFD), dDeleted must still find d2 under
	// controlFDsMu.RLock() instead of failing transiently with EBADF/ENOENT.
	d2.setDestroyed()
	if cfd, ok := lInode.controlFDLocked(dDeleted, controlFDInode); !ok || cfd.ID() != 22 {
		t.Fatalf("controlFDLocked(dDeleted, controlFDInode) with destroying d2 = (%v, %v), want (22, true)", cfd.ID(), ok)
	}
	if cfd, ok := lInode.controlFDLocked(dDeleted, controlFDLink); !ok || cfd.ID() != 22 {
		t.Fatalf("controlFDLocked(dDeleted, controlFDLink) with destroying d2 = (%v, %v), want (22, true)", cfd.ID(), ok)
	}
	lInode.controlFDsMu.RUnlock()
	lInode.destroyDentry(ctx, d2)
	lInode.controlFDsMu.RLock()
	cfd, ok := lInode.controlFDLocked(dDeleted, controlFDInode)
	_, pathOK := lInode.controlFDLocked(dDeleted, controlFDPath)
	linkCFD, linkOK := lInode.controlFDLocked(dDeleted, controlFDLink)
	lInode.controlFDsMu.RUnlock()
	if !ok || cfd.ID() != 22 {
		t.Fatalf("controlFDLocked(dDeleted) after destroying d1 and d2 = (%v, %v), want (22, true)", cfd.ID(), ok)
	}
	if pathOK {
		t.Errorf("controlFDLocked(dDeleted, controlFDPath) = true for retainedControlFD, want false")
	}
	if !linkOK || linkCFD.ID() != 22 {
		t.Errorf("controlFDLocked(dDeleted, controlFDLink) for non-invalidated retainedControlFD = (%v, %v), want (22, true)", linkCFD.ID(), linkOK)
	}
	// On InteropModeShared with a path-based server (FLinkAt unsupported),
	// controlFDLink must refuse to borrow siblings or retainedControlFD for a
	// restored deleted dentry that has no controlFD of its own.
	fs.opts.interop = InteropModeShared
	dLiveSib := &dentry{inode: &lInode.inode, name: "live", controlFD: 24}
	lInode.addDentry(ctx, dLiveSib)
	lInode.controlFDsMu.RLock()
	if _, sharedLinkOK := lInode.controlFDLocked(dDeleted, controlFDLink); sharedLinkOK {
		t.Errorf("controlFDLocked(dDeleted, controlFDLink) on shared path-based server with live sibling = true, want false")
	}
	lInode.controlFDsMu.RUnlock()
	lInode.destroyDentry(ctx, dLiveSib)
	lInode.controlFDsMu.RLock()
	if _, sharedRetainedOK := lInode.controlFDLocked(dDeleted, controlFDLink); sharedRetainedOK {
		t.Errorf("controlFDLocked(dDeleted, controlFDLink) on shared path-based server with retainedControlFD = true, want false")
	}
	lInode.controlFDsMu.RUnlock()
	fs.opts.interop = InteropModeExclusive
	// If an invalidated sibling becomes the retainedControlFD, controlFDLink
	// must reject it (while controlFDInode still exposes it for non-path ops).
	dInv := &dentry{inode: &lInode.inode, name: "inv", controlFD: 23}
	dInv.setInvalidated()
	lInode.addDentry(ctx, dInv)
	lInode.destroyDentry(ctx, dInv)
	lInode.controlFDsMu.RLock()
	_, invLinkOK := lInode.controlFDLocked(dDeleted, controlFDLink)
	invInodeCFD, invInodeOK := lInode.controlFDLocked(dDeleted, controlFDInode)
	lInode.controlFDsMu.RUnlock()
	if invLinkOK {
		t.Errorf("controlFDLocked(dDeleted, controlFDLink) = true for invalidated retainedControlFD, want false")
	}
	if !invInodeOK || invInodeCFD.ID() != 23 {
		t.Errorf("controlFDLocked(dDeleted, controlFDInode) for invalidated retainedControlFD = (%v, %v), want (23, true)", invInodeCFD.ID(), invInodeOK)
	}
	// Destroying the final dentry cleans up retainedControlFD.
	lInode.destroy(ctx, dDeleted)
	if lInode.hasControlFD() {
		t.Errorf("lInode.hasControlFD() = true after final destroy, want false")
	}

	// Duplicate host-bound socket restore on an already-restored inode must fail
	// closed with vfs.ErrCorruption.
	sockInode := &lisafsInode{
		inode: inode{
			fs:       &fs,
			devMinor: 2,
			mode:     atomicbitops.FromUint32(linux.S_IFSOCK | 0755),
		},
	}
	sockInode.inode.init(sockInode)
	parent := &dentry{inode: &lInode.inode, controlFD: 1}
	sock1 := &dentry{inode: &sockInode.inode, name: "s1", controlFD: 31}
	sock2 := &dentry{inode: &sockInode.inode, name: "s2"}
	sock2.parent.Store(parent)
	sockInode.addDentry(ctx, sock1)
	fs.savedHostBoundSockets = map[*inode]struct{}{&sockInode.inode: {}}
	fs.renameMu.RLock()
	err = sock2.restoreFile(ctx, &vfs.CompleteRestoreOptions{})
	fs.renameMu.RUnlock()
	if !errors.As(err, &corruption) {
		t.Fatalf("duplicate savedHostBoundSockets restoreFile() = %v, want vfs.ErrCorruption", err)
	}
}

// TestStrictLisafsHardLinkUnlink exercises a hard-linked regular file over an
// in-process LISAFS server with OpenOnDeleted=false and SetAttrOnDeleted=false
// (the default ConnectionOpts), verifying surviving-link open, chmod, link,
// and external-deletion revalidation fallback.
func TestStrictLisafsHardLinkUnlink(t *testing.T) {
	ctx, creds, connImpl, vfsObj, root := mountTestLisafsFS(t, lisafs.Statx{
		Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | linux.STATX_INO | linux.STATX_SIZE | linux.STATX_NLINK,
		Mode:     linux.S_IFREG | 0600,
		UID:      0,
		GID:      0,
		DevMajor: 0,
		DevMinor: 1,
		Ino:      77,
		Nlink:    2,
		Size:     16,
	})
	creds = auth.NewRootCredentials(creds.UserNamespace)
	ctx = auth.ContextWithCredentials(ctx, creds)

	popOrig := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
	popLink := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target_link")}
	popThird := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target_third")}

	// Open original path and stat second hard link so both dentries share one
	// lisafsInode.
	origFD, err := vfsObj.OpenAt(ctx, creds, &popOrig, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt(target): %v", err)
	}
	defer origFD.DecRef(ctx)
	if _, err := vfsObj.StatAt(ctx, creds, &popLink, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}); err != nil {
		t.Fatalf("StatAt(target_link): %v", err)
	}

	// Unlink original path; server marks target's lisafs.Node deleted.
	if err := vfsObj.UnlinkAt(ctx, creds, &popOrig); err != nil {
		t.Fatalf("UnlinkAt(target): %v", err)
	}

	// Surviving link operations must succeed even though OpenOnDeleted and
	// SetAttrOnDeleted are false on the server.
	if err := vfsObj.SetStatAt(ctx, creds, &popLink, &vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0644},
	}); err != nil {
		t.Fatalf("SetStatAt(target_link) after unlink(target): %v", err)
	}
	linkFD, err := vfsObj.OpenAt(ctx, creds, &popLink, &vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		t.Fatalf("OpenAt(target_link, O_RDWR) after unlink(target): %v", err)
	}
	defer linkFD.DecRef(ctx)
	if err := vfsObj.LinkAt(ctx, creds, &popLink, &popThird); err != nil {
		t.Fatalf("LinkAt(target_link -> target_third): %v", err)
	}

	// Operations on the deleted original FD must fall back to a live sibling.
	if err := origFD.SetStat(ctx, vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0640},
	}); err != nil {
		t.Fatalf("origFD.SetStat after unlink(target): %v", err)
	}

	// Simulate external host deletion of target_link, trigger revalidation so
	// target_link is invalidated, and verify origFD falls back to target_third.
	connImpl.setEntry("target_link", false)
	if _, err := vfsObj.StatAt(ctx, creds, &popLink, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}); err == nil {
		t.Fatalf("StatAt(externally deleted target_link) = nil, want error")
	}
	if err := origFD.SetStat(ctx, vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0600},
	}); err != nil {
		t.Fatalf("origFD.SetStat after target_link invalidated: %v", err)
	}
	if got := connImpl.getLastSetStatName(); got != "target_third" {
		t.Errorf("SetStat after target_link invalidated hit %q, want %q", got, "target_third")
	}

	// On InteropModeShared with a path-based server (LinkOnDeleted=false),
	// LinkAt on a deleted dentry must fail closed with EINVAL rather than
	// borrowing a cached sibling whose host path could have been replaced.
	popFourth := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target_fourth")}
	if err := vfsObj.LinkAt(ctx, creds, &vfs.PathOperation{
		Root:  root,
		Start: origFD.VirtualDentry(),
		Path:  fspath.Parse(""),
	}, &popFourth); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("LinkAt(deleted origFD -> target_fourth) on shared path-based server = %v, want EINVAL", err)
	}

	// Simulate a post-restore deleted hard link whose shared inode was restored
	// by surviving target_third first (leaving origDentry without its own
	// controlFD). On a shared path-based server (FLinkAt unsupported), LinkAt
	// must fail closed with ENOENT rather than borrowing target_third's live FD.
	origDentry := origFD.Dentry().Impl().(*dentry)
	origDentry.inode.impl.(*lisafsInode).destroyDentry(ctx, origDentry)
	if err := vfsObj.LinkAt(ctx, creds, &vfs.PathOperation{
		Root:  root,
		Start: origFD.VirtualDentry(),
		Path:  fspath.Parse(""),
	}, &popFourth); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Errorf("LinkAt(restored deleted origFD -> target_fourth) on shared path-based server = %v, want ENOENT", err)
	}
	if connImpl.hasEntry("target_fourth") {
		t.Errorf("target_fourth was created by LinkAt on shared path-based server after restore")
	}
}

// TestFLinkAtSharedPostRestoreAndInvalidated verifies that on InteropModeShared
// with an FLinkAt-capable server (LinkOnDeleted=true), LinkAt succeeds for both
// a revalidation-invalidated open FD and a post-restore deleted hard link
// without its own controlFD.
func TestFLinkAtSharedPostRestoreAndInvalidated(t *testing.T) {
	ctx, creds, connImpl, vfsObj, root := mountTestLisafsFSWithConnOpts(t, lisafs.Statx{
		Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | linux.STATX_INO | linux.STATX_SIZE | linux.STATX_NLINK,
		Mode:     linux.S_IFREG | 0600,
		UID:      0,
		GID:      0,
		DevMajor: 0,
		DevMinor: 1,
		Ino:      93,
		Nlink:    2,
		Size:     16,
	}, lisafs.ConnectionOpts{WalkStatSupported: true, LinkOnDeleted: true}, "")
	creds = auth.NewRootCredentials(creds.UserNamespace)
	ctx = auth.ContextWithCredentials(ctx, creds)

	popOrig := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
	popLink := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target_link")}
	popThird := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target_third")}
	popFourth := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target_fourth")}

	origFD, err := vfsObj.OpenAt(ctx, creds, &popOrig, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt(target): %v", err)
	}
	defer origFD.DecRef(ctx)
	linkFD, err := vfsObj.OpenAt(ctx, creds, &popLink, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt(target_link): %v", err)
	}
	defer linkFD.DecRef(ctx)

	// Externally remove target and stat it so origDentry is invalidated.
	connImpl.setEntry("target", false)
	if _, err := vfsObj.StatAt(ctx, creds, &popOrig, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}); err == nil {
		t.Fatalf("StatAt(externally deleted target) = nil, want error")
	}
	if !origFD.Dentry().Impl().(*dentry).isInvalidated() {
		t.Fatalf("origFD dentry was not marked invalidated")
	}
	if err := vfsObj.LinkAt(ctx, creds, &vfs.PathOperation{
		Root:  root,
		Start: origFD.VirtualDentry(),
		Path:  fspath.Parse(""),
	}, &popThird); err != nil {
		t.Fatalf("LinkAt(invalidated origFD -> target_third) on FLinkAt server: %v", err)
	}

	// Simulate post-restore deleted origFD without its own controlFD.
	origDentry := origFD.Dentry().Impl().(*dentry)
	origDentry.deleted.Store(dentryDeleted)
	origDentry.inode.impl.(*lisafsInode).destroyDentry(ctx, origDentry)
	if err := vfsObj.LinkAt(ctx, creds, &vfs.PathOperation{
		Root:  root,
		Start: origFD.VirtualDentry(),
		Path:  fspath.Parse(""),
	}, &popFourth); err != nil {
		t.Fatalf("LinkAt(restored deleted origFD -> target_fourth) on FLinkAt server: %v", err)
	}
}

// TestWithControlFDConcurrentDestroyAndRetry verifies under the race detector
// that fallback RPCs via withControlFD synchronize cleanly with concurrent
// sibling dentry destruction and retry across distinct live siblings on EINVAL.
func TestWithControlFDConcurrentDestroyAndRetry(t *testing.T) {
	ctx := contexttest.Context(t)
	fs := filesystem{
		client: &lisafs.Client{},
	}
	lInode := &lisafsInode{
		inode: inode{
			fs:   &fs,
			mode: atomicbitops.FromUint32(linux.S_IFREG | 0644),
		},
	}
	lInode.inode.init(lInode)

	dDeleted := &dentry{inode: &lInode.inode, controlFD: 1}
	dDeleted.setDeleted()
	dAnchor := &dentry{inode: &lInode.inode, controlFD: 2}
	lInode.addDentry(ctx, dDeleted)
	lInode.addDentry(ctx, dAnchor)

	// Verify EINVAL retry iterates across multiple live siblings when two
	// siblings were concurrently unlinked on the server before setDeleted ran.
	dRacy1 := &dentry{inode: &lInode.inode, controlFD: 3}
	dRacy2 := &dentry{inode: &lInode.inode, controlFD: 4}
	lInode.addDentry(ctx, dRacy1)
	lInode.addDentry(ctx, dRacy2)
	var attempts []lisafs.FDID
	err := lInode.withControlFD(dRacy1, controlFDInode, true /* retryOnEINVAL */, func(cfd lisafs.ClientFD) error {
		attempts = append(attempts, cfd.ID())
		if cfd.ID() == 3 || cfd.ID() == 4 {
			return unix.EINVAL
		}
		return nil
	})
	if err != nil {
		t.Fatalf("withControlFD(dRacy1) = %v, want nil", err)
	}
	if len(attempts) < 2 || attempts[0] != 3 || attempts[len(attempts)-1] != 2 {
		t.Fatalf("withControlFD(dRacy1) attempts = %v, want start 3 and end 2", attempts)
	}
	// Verify genuine EINVAL is bounded to maxControlFDRetries sibling retries
	// instead of issuing O(N) RPCs across every cached hard link.
	var extraSibs []*dentry
	for i := 0; i < 6; i++ {
		s := &dentry{inode: &lInode.inode, controlFD: lisafs.FDID(50 + i)}
		lInode.addDentry(ctx, s)
		extraSibs = append(extraSibs, s)
	}
	einvalCalls := 0
	if err := lInode.withControlFD(dRacy1, controlFDInode, true /* retryOnEINVAL */, func(lisafs.ClientFD) error {
		einvalCalls++
		return unix.EINVAL
	}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("withControlFD(always EINVAL) = %v, want EINVAL", err)
	}
	if want := 1 + maxControlFDRetries; einvalCalls != want {
		t.Errorf("withControlFD(always EINVAL) made %d calls, want %d", einvalCalls, want)
	}
	for _, s := range extraSibs {
		lInode.destroyDentry(ctx, s)
	}
	lInode.destroyDentry(ctx, dRacy1)
	lInode.destroyDentry(ctx, dRacy2)

	// Concurrently add and destroy sibling dentries while fallback RPCs run on
	// dDeleted (returning EINVAL on dAnchor so retryLiveSiblingsLocked scans
	// extra concurrently under controlFDsMu.RLock).
	dAnchorExtra := &dentry{inode: &lInode.inode, controlFD: 5}
	lInode.addDentry(ctx, dAnchorExtra)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			sib := &dentry{inode: &lInode.inode, controlFD: lisafs.FDID(100 + i)}
			lInode.addDentry(ctx, sib)
			lInode.destroyDentry(ctx, sib)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			if err := lInode.withControlFD(dDeleted, controlFDInode, true /* retryOnEINVAL */, func(cfd lisafs.ClientFD) error {
				if !cfd.Ok() {
					return unix.EBADF
				}
				if cfd.ID() == dAnchor.controlFD {
					return unix.EINVAL
				}
				return nil
			}); err != nil {
				t.Errorf("withControlFD(dDeleted) iter %d: %v", i, err)
				return
			}
		}
	}()
	wg.Wait()

	lInode.destroyDentry(ctx, dAnchorExtra)
	lInode.destroyDentry(ctx, dAnchor)
	lInode.destroy(ctx, dDeleted)
}

// TestInotifyWatchDoesNotPinSiblingHardLinks verifies that an inotify watch on
// one hard link pins only the watched dentry, allowing unreferenced sibling
// hard links to be evicted by dentryCache instead of pinning unbounded
// per-dentry controlFDs, while unlinking an evicted sibling still delivers
// IN_ATTRIB and decrements nlink on the shared inode.
func TestInotifyWatchDoesNotPinSiblingHardLinks(t *testing.T) {
	for _, cacheOpt := range []string{"cache=fscache,dcache=0", "cache=remote_revalidating,dcache=0"} {
		t.Run(cacheOpt, func(t *testing.T) {
			ctx, creds, _, vfsObj, root := mountTestLisafsFSWithOpts(t, lisafs.Statx{
				Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | linux.STATX_INO | linux.STATX_SIZE | linux.STATX_NLINK,
				Mode:     linux.S_IFREG | 0644,
				UID:      0,
				GID:      0,
				DevMajor: 0,
				DevMinor: 1,
				Ino:      88,
				Nlink:    2,
				Size:     16,
			}, cacheOpt)
			creds = auth.NewRootCredentials(creds.UserNamespace)
			ctx = auth.ContextWithCredentials(ctx, creds)

			inotifyFD, err := vfs.NewInotifyFD(ctx, vfsObj, linux.IN_NONBLOCK)
			if err != nil {
				t.Fatalf("NewInotifyFD: %v", err)
			}
			defer inotifyFD.DecRef(ctx)
			in := inotifyFD.Impl().(*vfs.Inotify)

			popOrig := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
			popLink := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target_link")}

			// Resolve target and attach an inotify watch to its dentry.
			vdOrig, err := vfsObj.GetDentryAt(ctx, creds, &popOrig, &vfs.GetDentryOptions{})
			if err != nil {
				t.Fatalf("GetDentryAt(target): %v", err)
			}
			origDentry := vdOrig.Dentry().Impl().(*dentry)
			fs := origDentry.inode.fs
			wdOrig, err := in.AddWatch(vdOrig.Dentry(), linux.IN_ATTRIB|linux.IN_DELETE_SELF)
			if err != nil {
				vdOrig.DecRef(ctx)
				t.Fatalf("AddWatch(target): %v", err)
			}
			vdOrig.DecRef(ctx)

			// Watched dentry stays pinned even with dcache=0.
			if got := origDentry.refs.Load(); got == -1 {
				t.Fatalf("watched origDentry was evicted (refs=-1), want pinned")
			}

			// Resolve sibling hard link and drop its ref: with dcache=0, the sibling
			// must be evicted rather than pinned by origDentry's watch.
			vdLink, err := vfsObj.GetDentryAt(ctx, creds, &popLink, &vfs.GetDentryOptions{})
			if err != nil {
				t.Fatalf("GetDentryAt(target_link): %v", err)
			}
			linkDentry := vdLink.Dentry().Impl().(*dentry)
			if linkDentry.inode != origDentry.inode {
				vdLink.DecRef(ctx)
				t.Fatalf("sibling hard link did not share inode with watched dentry")
			}
			vdLink.DecRef(ctx)

			if got := linkDentry.refs.Load(); got != -1 {
				t.Fatalf("unwatched sibling hard link refs = %d, want -1 (evicted)", got)
			}
			if linkDentry.controlFD.Ok() {
				t.Errorf("evicted sibling linkDentry.controlFD.Ok() = true, want false")
			}
			if got := origDentry.refs.Load(); got == -1 {
				t.Errorf("watched origDentry was evicted after sibling eviction")
			}
			if got := fs.evictedWatchedInodes.Load(); got != 1 {
				t.Fatalf("fs.evictedWatchedInodes = %d, want 1", got)
			}

			// Removing all watches via RmWatch while the inode remains open must
			// reset fs.evictedWatchedInodes to 0 on both shared and exclusive
			// mounts (exclusive st_nlink updates for evicted aliases are scoped
			// to fs.evictedAliases rather than the mount-wide watched counter).
			keepOrig, err := vfsObj.GetDentryAt(ctx, creds, &popOrig, &vfs.GetDentryOptions{})
			if err != nil {
				t.Fatalf("GetDentryAt(target keep): %v", err)
			}
			if err := in.RmWatch(ctx, wdOrig); err != nil {
				keepOrig.DecRef(ctx)
				t.Fatalf("in.RmWatch(wdOrig): %v", err)
			}
			if got := fs.evictedWatchedInodes.Load(); got != 0 {
				keepOrig.DecRef(ctx)
				t.Fatalf("fs.evictedWatchedInodes after removing all watches = %d, want 0", got)
			}
			if fs.opts.interop != InteropModeShared && fs.evictedAliasesActive.Load() == 0 {
				keepOrig.DecRef(ctx)
				t.Fatalf("fs.evictedAliasesActive = 0 on exclusive mount with evicted sibling, want non-zero")
			}
			// Drain the IN_IGNORED event from RmWatch, re-attach the watch, and
			// evict target_link once more for the remaining assertions.
			var drainBuf [256]byte
			_, _ = in.Read(ctx, usermem.BytesIOSequence(drainBuf[:]), vfs.ReadOptions{})
			if _, err := in.AddWatch(keepOrig.Dentry(), linux.IN_ATTRIB|linux.IN_DELETE_SELF); err != nil {
				keepOrig.DecRef(ctx)
				t.Fatalf("AddWatch(target 2): %v", err)
			}
			keepOrig.DecRef(ctx)
			vdLinkRe, err := vfsObj.GetDentryAt(ctx, creds, &popLink, &vfs.GetDentryOptions{})
			if err != nil {
				t.Fatalf("GetDentryAt(target_link re-evict): %v", err)
			}
			vdLinkRe.DecRef(ctx)
			if got := fs.evictedWatchedInodes.Load(); got != 1 {
				t.Fatalf("fs.evictedWatchedInodes after re-evict = %d, want 1", got)
			}

			// Adding and removing a second inotify watch on target_link while target
			// remains watched must still call OnZeroWatches on target_link and evict it.
			inotifyFD2, err := vfs.NewInotifyFD(ctx, vfsObj, 0)
			if err != nil {
				t.Fatalf("NewInotifyFD(2): %v", err)
			}
			defer inotifyFD2.DecRef(ctx)
			in2 := inotifyFD2.Impl().(*vfs.Inotify)

			vdLink2, err := vfsObj.GetDentryAt(ctx, creds, &popLink, &vfs.GetDentryOptions{})
			if err != nil {
				t.Fatalf("GetDentryAt(target_link 2): %v", err)
			}
			linkDentry2 := vdLink2.Dentry().Impl().(*dentry)
			wd2, err := in2.AddWatch(vdLink2.Dentry(), linux.IN_ATTRIB)
			if err != nil {
				vdLink2.DecRef(ctx)
				t.Fatalf("in2.AddWatch(target_link): %v", err)
			}
			vdLink2.DecRef(ctx)
			if got := linkDentry2.refs.Load(); got == -1 {
				t.Fatalf("watched linkDentry2 was evicted while watched")
			}
			if err := in2.RmWatch(ctx, wd2); err != nil {
				t.Fatalf("in2.RmWatch: %v", err)
			}
			if got := linkDentry2.refs.Load(); got != -1 {
				t.Fatalf("linkDentry2 refs after RmWatch = %d, want -1 (evicted)", got)
			}
			if got := origDentry.refs.Load(); got == -1 {
				t.Errorf("origDentry was evicted while still watched by in")
			}

			// Closing an inotify FD (Inotify.Release) watching target_link while
			// target remains watched must also evict target_link and keep target.
			inotifyFD3, err := vfs.NewInotifyFD(ctx, vfsObj, 0)
			if err != nil {
				t.Fatalf("NewInotifyFD(3): %v", err)
			}
			in3 := inotifyFD3.Impl().(*vfs.Inotify)
			vdLink3, err := vfsObj.GetDentryAt(ctx, creds, &popLink, &vfs.GetDentryOptions{})
			if err != nil {
				inotifyFD3.DecRef(ctx)
				t.Fatalf("GetDentryAt(target_link 3): %v", err)
			}
			linkDentry3 := vdLink3.Dentry().Impl().(*dentry)
			if _, err := in3.AddWatch(vdLink3.Dentry(), linux.IN_ATTRIB); err != nil {
				vdLink3.DecRef(ctx)
				inotifyFD3.DecRef(ctx)
				t.Fatalf("in3.AddWatch(target_link): %v", err)
			}
			vdLink3.DecRef(ctx)
			inotifyFD3.DecRef(ctx)
			if got := linkDentry3.refs.Load(); got != -1 {
				t.Fatalf("linkDentry3 refs after Inotify.Release = %d, want -1 (evicted)", got)
			}
			if got := origDentry.refs.Load(); got == -1 {
				t.Errorf("origDentry was evicted after sibling Inotify.Release")
			}

			readMasksFrom := func(inst *vfs.Inotify) uint32 {
				t.Helper()
				var evBuf [256]byte
				n, err := inst.Read(ctx, usermem.BytesIOSequence(evBuf[:]), vfs.ReadOptions{})
				if err != nil {
					t.Fatalf("inst.Read(): %v", err)
				}
				var masks uint32
				for off := int64(0); off+16 <= n; {
					masks |= hostarch.ByteOrder.Uint32(evBuf[off+4 : off+8])
					nameLen := int64(hostarch.ByteOrder.Uint32(evBuf[off+12 : off+16]))
					off += 16 + nameLen
				}
				return masks
			}

			// Unlinking the already-evicted sibling in a non-sticky directory must
			// deliver IN_ATTRIB to target's watch, decrement nlink to 1, and keep
			// target's watch active (no IN_DELETE_SELF or IN_IGNORED).
			if err := vfsObj.UnlinkAt(ctx, creds, &popLink); err != nil {
				t.Fatalf("UnlinkAt(evicted target_link): %v", err)
			}
			if got := origDentry.inode.nlink.Load(); got != 1 {
				t.Errorf("origDentry.inode.nlink after unlinking evicted sibling = %d, want 1", got)
			}
			if got := origDentry.refs.Load(); got == -1 {
				t.Fatalf("origDentry was evicted after unlinking unwatched sibling")
			}
			siblingMasks := readMasksFrom(in)
			if siblingMasks&linux.IN_ATTRIB == 0 {
				t.Errorf("sibling unlink event masks = %#x, want IN_ATTRIB", siblingMasks)
			}
			if siblingMasks&(linux.IN_DELETE_SELF|linux.IN_IGNORED) != 0 {
				t.Errorf("sibling unlink event masks = %#x, must not include IN_DELETE_SELF or IN_IGNORED", siblingMasks)
			}

			// Subsequent metadata changes on target still notify target's watch.
			if err := vfsObj.SetStatAt(ctx, creds, &popOrig, &vfs.SetStatOptions{
				Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0600},
			}); err != nil {
				t.Fatalf("SetStatAt(target) after sibling unlink: %v", err)
			}
			if got := readMasksFrom(in); got&linux.IN_ATTRIB == 0 {
				t.Errorf("SetStatAt(target) event masks = %#x, want IN_ATTRIB", got)
			}

			// With separate watches on two surviving links (target and target_third),
			// unlinking target must NOT cancel the watch targeting target_third.
			popThird := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target_third")}
			if err := vfsObj.LinkAt(ctx, creds, &popOrig, &popThird); err != nil {
				t.Fatalf("LinkAt(target -> target_third): %v", err)
			}
			inotifyFD4, err := vfs.NewInotifyFD(ctx, vfsObj, linux.IN_NONBLOCK)
			if err != nil {
				t.Fatalf("NewInotifyFD(4): %v", err)
			}
			defer inotifyFD4.DecRef(ctx)
			in4 := inotifyFD4.Impl().(*vfs.Inotify)
			vdThird, err := vfsObj.GetDentryAt(ctx, creds, &popThird, &vfs.GetDentryOptions{})
			if err != nil {
				t.Fatalf("GetDentryAt(target_third): %v", err)
			}
			thirdDentry := vdThird.Dentry().Impl().(*dentry)
			if _, err := in4.AddWatch(vdThird.Dentry(), linux.IN_ATTRIB|linux.IN_DELETE_SELF); err != nil {
				vdThird.DecRef(ctx)
				t.Fatalf("in4.AddWatch(target_third): %v", err)
			}
			vdThird.DecRef(ctx)
			if err := vfsObj.UnlinkAt(ctx, creds, &popOrig); err != nil {
				t.Fatalf("UnlinkAt(target): %v", err)
			}
			if got := thirdDentry.refs.Load(); got == -1 {
				t.Fatalf("watched thirdDentry was evicted after unlinking sibling target")
			}
			if got := readMasksFrom(in4); got&linux.IN_ATTRIB == 0 || got&(linux.IN_DELETE_SELF|linux.IN_IGNORED) != 0 {
				t.Errorf("in4 masks after unlinking watched sibling target = %#x, want IN_ATTRIB only", got)
			}
			if err := vfsObj.SetStatAt(ctx, creds, &popThird, &vfs.SetStatOptions{
				Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0644},
			}); err != nil {
				t.Fatalf("SetStatAt(target_third): %v", err)
			}
			if got := readMasksFrom(in4); got&linux.IN_ATTRIB == 0 {
				t.Errorf("in4 masks after SetStatAt(target_third) = %#x, want IN_ATTRIB", got)
			}

			// Unlinking the final surviving link destroys the inode, fires
			// IN_DELETE_SELF/IN_IGNORED, and resets fs.evictedWatchedInodes to 0.
			if err := vfsObj.UnlinkAt(ctx, creds, &popThird); err != nil {
				t.Fatalf("UnlinkAt(target_third): %v", err)
			}
			finalMasks := readMasksFrom(in4)
			if finalMasks&linux.IN_DELETE_SELF == 0 || finalMasks&linux.IN_IGNORED == 0 {
				t.Errorf("final unlink event masks = %#x, want IN_DELETE_SELF|IN_IGNORED", finalMasks)
			}
			if got := fs.evictedWatchedInodes.Load(); got != 0 {
				t.Errorf("fs.evictedWatchedInodes after final unlink = %d, want 0", got)
			}
		})
	}
}

// TestExclusiveEvictedHardLinkNlinkAfterRmWatch verifies that on an exclusive
// mount, removing the last inotify watch after a sibling hard link has been
// evicted resets fs.evictedWatchedInodes to 0, does not trigger Walk RPCs on
// unrelated uncached unlinks (in the same or another directory), and still
// decrements st_nlink to 1 and releases fs.evictedAliasesActive when the
// evicted sibling itself is unlinked.
func TestExclusiveEvictedHardLinkNlinkAfterRmWatch(t *testing.T) {
	ctx, creds, connImpl, vfsObj, root := mountTestLisafsFSWithOpts(t, lisafs.Statx{
		Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | linux.STATX_INO | linux.STATX_SIZE | linux.STATX_NLINK,
		Mode:     linux.S_IFREG | 0644,
		UID:      0,
		GID:      0,
		DevMajor: 0,
		DevMinor: 1,
		Ino:      89,
		Nlink:    2,
		Size:     16,
	}, "cache=fscache,dcache=0")
	creds = auth.NewRootCredentials(creds.UserNamespace)
	ctx = auth.ContextWithCredentials(ctx, creds)

	connImpl.setEntry("unrelated", true)
	connImpl.setEntry("otherdir", true)
	connImpl.setEntry("otherdir/otherfile", true)
	connImpl.setEntry("otherdir/target_link", true)

	popOrig := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
	popLink := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target_link")}
	popUnrelated := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("unrelated")}
	popOtherDir := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("otherdir")}

	vdOtherDir, err := vfsObj.GetDentryAt(ctx, creds, &popOtherDir, &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(otherdir): %v", err)
	}
	defer vdOtherDir.DecRef(ctx)
	popOtherFile := vfs.PathOperation{Root: root, Start: vdOtherDir, Path: fspath.Parse("otherfile")}
	popOtherSameName := vfs.PathOperation{Root: root, Start: vdOtherDir, Path: fspath.Parse("target_link")}

	openFD, err := vfsObj.OpenAt(ctx, creds, &popOrig, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt(target): %v", err)
	}
	defer openFD.DecRef(ctx)
	origDentry := openFD.Dentry().Impl().(*dentry)
	fs := origDentry.inode.fs

	inotifyFD, err := vfs.NewInotifyFD(ctx, vfsObj, linux.IN_NONBLOCK)
	if err != nil {
		t.Fatalf("NewInotifyFD: %v", err)
	}
	defer inotifyFD.DecRef(ctx)
	in := inotifyFD.Impl().(*vfs.Inotify)
	wd, err := in.AddWatch(openFD.Dentry(), linux.IN_ATTRIB)
	if err != nil {
		t.Fatalf("AddWatch(target): %v", err)
	}

	// Resolve and evict target_link while target is open and watched.
	vdLink, err := vfsObj.GetDentryAt(ctx, creds, &popLink, &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(target_link): %v", err)
	}
	linkDentry := vdLink.Dentry().Impl().(*dentry)
	vdLink.DecRef(ctx)
	if got := linkDentry.refs.Load(); got != -1 {
		t.Fatalf("target_link refs = %d, want -1 (evicted)", got)
	}

	// Remove the last watch; mount-wide watched counter must drop to 0, while
	// the exact evicted alias remains tracked.
	if err := in.RmWatch(ctx, wd); err != nil {
		t.Fatalf("RmWatch: %v", err)
	}
	if got := fs.evictedWatchedInodes.Load(); got != 0 {
		t.Fatalf("fs.evictedWatchedInodes after RmWatch = %d, want 0", got)
	}
	if got := fs.evictedAliasesActive.Load(); got == 0 {
		t.Fatalf("fs.evictedAliasesActive after RmWatch = 0, want non-zero")
	}

	// Unlinking unrelated uncached files in the same directory and in another
	// directory (including the same basename in another directory) must not
	// issue any Walk/WalkStat RPCs.
	walksBefore := connImpl.walkCount.Load()
	if err := vfsObj.UnlinkAt(ctx, creds, &popUnrelated); err != nil {
		t.Fatalf("UnlinkAt(unrelated): %v", err)
	}
	if err := vfsObj.UnlinkAt(ctx, creds, &popOtherFile); err != nil {
		t.Fatalf("UnlinkAt(otherdir/otherfile): %v", err)
	}
	if err := vfsObj.UnlinkAt(ctx, creds, &popOtherSameName); err != nil {
		t.Fatalf("UnlinkAt(otherdir/target_link): %v", err)
	}
	if got := connImpl.walkCount.Load() - walksBefore; got != 0 {
		t.Errorf("Walk/WalkStat RPCs during unrelated unlinks = %d, want 0", got)
	}

	// Unlinking the evicted alias itself must still resolve it and update nlink.
	if err := vfsObj.UnlinkAt(ctx, creds, &popLink); err != nil {
		t.Fatalf("UnlinkAt(target_link): %v", err)
	}
	st, err := openFD.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_NLINK})
	if err != nil {
		t.Fatalf("openFD.Stat: %v", err)
	}
	if st.Nlink != 1 {
		t.Errorf("openFD.Stat().Nlink = %d, want 1", st.Nlink)
	}
	if got := fs.evictedWatchedInodes.Load(); got != 0 {
		t.Errorf("fs.evictedWatchedInodes after unlink = %d, want 0", got)
	}
	if got := fs.evictedAliasesActive.Load(); got != 0 {
		t.Errorf("fs.evictedAliasesActive after unlinking evicted alias = %d, want 0", got)
	}
}

// TestExclusiveEvictedAliasLastLinkAndOverflow verifies that:
//   - unlinking an evicted alias after the open sibling was already unlinked
//     (in either eviction/unlink order) decrements st_nlink all the way to 0;
//   - rekeyEvictedAliasesAfterRestore handles swapped directory inoKeys and
//     promotes aliases from un-restored directories without losing tracking;
//   - overflowing maxEvictedAliases bounds map size and clears cleanly.
func TestExclusiveEvictedAliasLastLinkAndOverflow(t *testing.T) {
	for _, unlinkBeforeEvict := range []bool{false, true} {
		name := "EvictThenUnlinkOpen"
		if unlinkBeforeEvict {
			name = "UnlinkOpenThenEvict"
		}
		t.Run(name, func(t *testing.T) {
			ctx, creds, connImpl, vfsObj, root := mountTestLisafsFSWithOpts(t, lisafs.Statx{
				Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | linux.STATX_INO | linux.STATX_SIZE | linux.STATX_NLINK,
				Mode:     linux.S_IFREG | 0644,
				UID:      0,
				GID:      0,
				DevMajor: 0,
				DevMinor: 1,
				Ino:      94,
				Nlink:    2,
				Size:     16,
			}, "cache=fscache,dcache=0")
			creds = auth.NewRootCredentials(creds.UserNamespace)
			ctx = auth.ContextWithCredentials(ctx, creds)
			connImpl.setEntry("unrelated", true)

			popOrig := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
			popLink := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target_link")}
			popUnrelated := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("unrelated")}

			openFD, err := vfsObj.OpenAt(ctx, creds, &popOrig, &vfs.OpenOptions{Flags: linux.O_RDONLY})
			if err != nil {
				t.Fatalf("OpenAt(target): %v", err)
			}
			defer openFD.DecRef(ctx)
			fs := openFD.Dentry().Impl().(*dentry).inode.fs

			vdLink, err := vfsObj.GetDentryAt(ctx, creds, &popLink, &vfs.GetDentryOptions{})
			if err != nil {
				t.Fatalf("GetDentryAt(target_link): %v", err)
			}
			if unlinkBeforeEvict {
				if err := vfsObj.UnlinkAt(ctx, creds, &popOrig); err != nil {
					vdLink.DecRef(ctx)
					t.Fatalf("UnlinkAt(target): %v", err)
				}
				vdLink.DecRef(ctx)
			} else {
				vdLink.DecRef(ctx)
				if err := vfsObj.UnlinkAt(ctx, creds, &popOrig); err != nil {
					t.Fatalf("UnlinkAt(target): %v", err)
				}
			}

			walksBefore := connImpl.walkCount.Load()
			if err := vfsObj.UnlinkAt(ctx, creds, &popUnrelated); err != nil {
				t.Fatalf("UnlinkAt(unrelated): %v", err)
			}
			if got := connImpl.walkCount.Load() - walksBefore; got != 0 {
				t.Errorf("Walk/WalkStat RPCs during unrelated unlink = %d, want 0", got)
			}

			if err := vfsObj.UnlinkAt(ctx, creds, &popLink); err != nil {
				t.Fatalf("UnlinkAt(target_link): %v", err)
			}
			if got := openFD.Dentry().Impl().(*dentry).inode.nlink.Load(); got != 0 {
				t.Errorf("inode.nlink after unlinking both links = %d, want 0", got)
			}
			if got := fs.evictedAliasesActive.Load(); got != 0 {
				t.Errorf("fs.evictedAliasesActive after final unlink = %d, want 0", got)
			}
		})
	}

	t.Run("RekeyAndOverflowCleanup", func(t *testing.T) {
		fs := &filesystem{}
		dir1 := &inode{fs: fs, inoKey: inoKey{ino: 10}, mode: atomicbitops.FromUint32(linux.S_IFDIR | 0755)}
		dir2 := &inode{fs: fs, inoKey: inoKey{ino: 20}, mode: atomicbitops.FromUint32(linux.S_IFDIR | 0755)}
		dir3Key := inoKey{ino: 30}
		inoA := &inode{fs: fs, mode: atomicbitops.FromUint32(linux.S_IFREG | 0644), nlink: atomicbitops.FromUint32(3)}
		inoB := &inode{fs: fs, mode: atomicbitops.FromUint32(linux.S_IFREG | 0644), nlink: atomicbitops.FromUint32(2)}

		inoA.recordEvictedAlias(dir1.inoKey, "a")
		inoA.recordEvictedAlias(dir2.inoKey, "a")
		inoB.recordEvictedAlias(dir3Key, "b")

		// Swap dir1 and dir2 host inoKeys during restore; dir3 was evicted before save.
		savedDirKeys := map[*inode]inoKey{dir1: dir1.inoKey, dir2: dir2.inoKey}
		dir1.inoKey, dir2.inoKey = dir2.inoKey, dir1.inoKey
		fs.rekeyEvictedAliasesAfterRestore(savedDirKeys)

		fs.evictedAliasesMu.RLock()
		gotLen := len(fs.evictedAliases)
		gotOverflow := len(fs.evictedAliasesOverflow)
		_, ok1 := fs.evictedAliases[evictedAliasKey{parentInoKey: dir1.inoKey, name: "a"}]
		_, ok2 := fs.evictedAliases[evictedAliasKey{parentInoKey: dir2.inoKey, name: "a"}]
		fs.evictedAliasesMu.RUnlock()
		if gotLen != 2 || !ok1 || !ok2 {
			t.Fatalf("after swapped rekey: len=%d ok1=%t ok2=%t, want 2 true true", gotLen, ok1, ok2)
		}
		if gotOverflow != 1 || !fs.hasEvictedAlias(inoKey{ino: 999}, "anything") {
			t.Fatalf("un-restored dir did not promote to overflow: overflow=%d", gotOverflow)
		}
		inoB.clearEvictedAliases()
		if fs.hasEvictedAlias(inoKey{ino: 999}, "anything") {
			t.Fatalf("hasEvictedAlias still true after clearing overflow inode")
		}
		inoA.clearEvictedAliases()
		if got := fs.evictedAliasesActive.Load(); got != 0 {
			t.Fatalf("evictedAliasesActive = %d after clearing all inodes, want 0", got)
		}

		// Overflow maxEvictedAliases and verify map stays capped and clears cleanly.
		// Also verify replacing an existing key at capacity preserves the map
		// invariant and promoting an overflowing inode frees its slots so an
		// unrelated inode still gets exact tracking.
		inoOverflow := &inode{fs: fs, mode: atomicbitops.FromUint32(linux.S_IFREG | 0644), nlink: atomicbitops.FromUint32(maxEvictedAliases + 2)}
		for i := 0; i < maxEvictedAliases; i++ {
			inoOverflow.recordEvictedAlias(dir1.inoKey, fmt.Sprintf("f%d", i))
		}
		inoReplace := &inode{fs: fs, mode: atomicbitops.FromUint32(linux.S_IFREG | 0644), nlink: atomicbitops.FromUint32(2)}
		inoReplace.recordEvictedAlias(dir1.inoKey, "f0")
		fs.evictedAliasesMu.RLock()
		gotReplaceOwner := fs.evictedAliases[evictedAliasKey{parentInoKey: dir1.inoKey, name: "f0"}]
		gotReplaceOverflow := len(fs.evictedAliasesOverflow)
		fs.evictedAliasesMu.RUnlock()
		if gotReplaceOwner != inoReplace || gotReplaceOverflow != 0 {
			t.Fatalf("replacing key at capacity: owner=%p (want %p) overflow=%d (want 0)", gotReplaceOwner, inoReplace, gotReplaceOverflow)
		}
		// Next distinct key pushes inoOverflow into overflow and frees its
		// exact slots, leaving only inoReplace's exact entry.
		inoOverflow.recordEvictedAlias(dir1.inoKey, "f_overflow")
		fs.evictedAliasesMu.RLock()
		afterOverflowLen := len(fs.evictedAliases)
		afterOverflowCount := len(fs.evictedAliasesOverflow)
		fs.evictedAliasesMu.RUnlock()
		if afterOverflowLen != 1 || afterOverflowCount != 1 {
			t.Fatalf("after overflow promotion: len=%d overflow=%d, want 1 1", afterOverflowLen, afterOverflowCount)
		}
		// Unrelated inoExact evicted while inoOverflow is alive still gets an
		// exact slot instead of being forced into permanent overflow.
		inoExact := &inode{fs: fs, mode: atomicbitops.FromUint32(linux.S_IFREG | 0644), nlink: atomicbitops.FromUint32(2)}
		inoExact.recordEvictedAlias(dir1.inoKey, "exact_name")
		inoOverflow.destroyEvictedWatched()
		if fs.hasEvictedAlias(dir2.inoKey, "unrelated") {
			t.Fatalf("hasEvictedAlias(unrelated) = true after overflowing inode destroyed, want false")
		}
		if !fs.hasEvictedAlias(dir1.inoKey, "exact_name") {
			t.Fatalf("hasEvictedAlias(exact_name) = false after overflowing inode destroyed, want true")
		}
		inoReplace.destroyEvictedWatched()
		inoExact.destroyEvictedWatched()
		if got := fs.evictedAliasesActive.Load(); got != 0 {
			t.Fatalf("evictedAliasesActive after destroy = %d, want 0", got)
		}

		// Rekey when surviving directories keep identical inoKeys must still
		// promote aliases whose parent directory was evicted before save.
		inoUnrestored := &inode{fs: fs, mode: atomicbitops.FromUint32(linux.S_IFREG | 0644), nlink: atomicbitops.FromUint32(2)}
		inoUnrestored.recordEvictedAlias(dir3Key, "evicted_dir_alias")
		fs.rekeyEvictedAliasesAfterRestore(map[*inode]inoKey{dir1: dir1.inoKey})
		fs.evictedAliasesMu.RLock()
		unrestoredLen := len(fs.evictedAliases)
		unrestoredOverflow := len(fs.evictedAliasesOverflow)
		fs.evictedAliasesMu.RUnlock()
		if unrestoredLen != 0 || unrestoredOverflow != 1 {
			t.Fatalf("unchanged surviving dir rekey: len=%d overflow=%d, want 0 1", unrestoredLen, unrestoredOverflow)
		}
		inoUnrestored.clearEvictedAliases()

		// Ambiguous oldKey (two directory dentries with same pre-save inoKey
		// restoring to different inoKeys) must promote to overflow cleanly.
		dirDup1 := &inode{fs: fs, inoKey: inoKey{ino: 101}, mode: atomicbitops.FromUint32(linux.S_IFDIR | 0755)}
		dirDup2 := &inode{fs: fs, inoKey: inoKey{ino: 102}, mode: atomicbitops.FromUint32(linux.S_IFDIR | 0755)}
		inoAmb := &inode{fs: fs, mode: atomicbitops.FromUint32(linux.S_IFREG | 0644), nlink: atomicbitops.FromUint32(2)}
		inoAmb.recordEvictedAlias(inoKey{ino: 50}, "dup")
		fs.rekeyEvictedAliasesAfterRestore(map[*inode]inoKey{dirDup1: {ino: 50}, dirDup2: {ino: 50}})
		fs.evictedAliasesMu.RLock()
		ambLen := len(fs.evictedAliases)
		ambOverflow := len(fs.evictedAliasesOverflow)
		fs.evictedAliasesMu.RUnlock()
		if ambLen != 0 || ambOverflow != 1 {
			t.Fatalf("ambiguous oldKey rekey: len=%d overflow=%d, want 0 1", ambLen, ambOverflow)
		}
		inoAmb.clearEvictedAliases()
		if got := fs.evictedAliasesActive.Load(); got != 0 {
			t.Fatalf("evictedAliasesActive after ambiguous cleanup = %d, want 0", got)
		}
	})
}
