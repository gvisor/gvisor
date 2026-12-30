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

func TestFilesystemSyncErrorHandling(t *testing.T) {
	ctx := contexttest.Context(t)
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}
	defer vfsObj.Release(ctx)

	dir := t.TempDir()
	okFile, err := os.Create(filepath.Join(dir, "ok"))
	if err != nil {
		t.Fatalf("os.Create: %v", err)
	}
	defer okFile.Close()

	// Non-regular and non-writable dentry errors are suppressed for filesystem
	// syncs, while writable regular file errors (dentries and specialFileFDs)
	// are propagated.
	t.Run("suppressed non-writable dentry error", func(t *testing.T) {
		var fs filesystem
		okInode := directfsInode{
			inode: inode{
				fs:      &fs,
				mode:    atomicbitops.FromUint32(linux.S_IFREG | 0644),
				readFD:  atomicbitops.FromInt32(-1),
				writeFD: atomicbitops.FromInt32(int32(okFile.Fd())),
				mmapFD:  atomicbitops.FromInt32(-1),
			},
		}
		okInode.inode.init(&okInode)
		okDentry := dentry{inode: &okInode.inode}
		okDentry.init()
		fs.syncableDentries.PushBack(&okDentry.syncableListEntry)

		roInode := directfsInode{
			inode: inode{
				fs:      &fs,
				mode:    atomicbitops.FromUint32(linux.S_IFREG | 0444),
				readFD:  atomicbitops.FromInt32(1 << 30),
				writeFD: atomicbitops.FromInt32(-1),
				mmapFD:  atomicbitops.FromInt32(-1),
			},
		}
		roInode.inode.init(&roInode)
		roDentry := dentry{inode: &roInode.inode}
		roDentry.init()
		fs.syncableDentries.PushBack(&roDentry.syncableListEntry)

		if err := fs.Sync(ctx); err != nil {
			t.Fatalf("filesystem.Sync: got %v, want nil", err)
		}
	})

	t.Run("propagates writable dentry error", func(t *testing.T) {
		fs := filesystem{
			opts: filesystemOptions{
				interop: InteropModeExclusive,
			},
		}
		okInode := directfsInode{
			inode: inode{
				fs:      &fs,
				mode:    atomicbitops.FromUint32(linux.S_IFREG | 0644),
				readFD:  atomicbitops.FromInt32(-1),
				writeFD: atomicbitops.FromInt32(int32(okFile.Fd())),
				mmapFD:  atomicbitops.FromInt32(-1),
			},
		}
		okInode.inode.init(&okInode)
		okDentry := dentry{inode: &okInode.inode}
		okDentry.init()
		fs.syncableDentries.PushBack(&okDentry.syncableListEntry)

		badInode := directfsInode{
			inode: inode{
				fs:      &fs,
				mode:    atomicbitops.FromUint32(linux.S_IFREG | 0644),
				readFD:  atomicbitops.FromInt32(-1),
				writeFD: atomicbitops.FromInt32(1 << 30),
				mmapFD:  atomicbitops.FromInt32(-1),
			},
		}
		badInode.inode.init(&badInode)
		badDentry := dentry{inode: &badInode.inode}
		badDentry.init()
		fs.syncableDentries.PushBack(&badDentry.syncableListEntry)

		if err := fs.Sync(ctx); !linuxerr.Equals(linuxerr.EBADF, err) {
			t.Fatalf("filesystem.Sync: got %v, want EBADF", err)
		}
	})

	t.Run("propagates specialFileFD error", func(t *testing.T) {
		var fs filesystem
		okInode := directfsInode{
			inode: inode{
				fs:      &fs,
				mode:    atomicbitops.FromUint32(linux.S_IFREG | 0644),
				readFD:  atomicbitops.FromInt32(-1),
				writeFD: atomicbitops.FromInt32(int32(okFile.Fd())),
				mmapFD:  atomicbitops.FromInt32(-1),
			},
		}
		okInode.inode.init(&okInode)
		okDentry := dentry{inode: &okInode.inode}
		okDentry.init()
		fs.syncableDentries.PushBack(&okDentry.syncableListEntry)

		vd := vfsObj.NewAnonVirtualDentry("sffd")
		defer vd.DecRef(ctx)
		sffd := &specialFileFD{
			handle:        handle{fd: 1 << 30},
			isRegularFile: true,
		}
		if err := sffd.vfsfd.Init(sffd, linux.O_WRONLY, auth.CredentialsFromContext(ctx), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
			t.Fatalf("vfsfd.Init: %v", err)
		}
		fs.specialFileFDs.PushBack(sffd)

		if err := fs.Sync(ctx); !linuxerr.Equals(linuxerr.EBADF, err) {
			t.Fatalf("filesystem.Sync: got %v, want EBADF", err)
		}
	})
}

func TestFilesystemSyncMultipleFilesConcurrent(t *testing.T) {
	ctx := contexttest.Context(t)
	dir := t.TempDir()
	fs := filesystem{
		opts: filesystemOptions{
			interop: InteropModeExclusive,
		},
	}

	const numFiles = maxConcurrentSyncs + 16
	inodes := make([]directfsInode, numFiles)
	dentries := make([]dentry, numFiles)
	for i := range numFiles {
		f, err := os.Create(filepath.Join(dir, fmt.Sprintf("f-%d", i)))
		if err != nil {
			t.Fatalf("os.Create(%d): %v", i, err)
		}
		defer f.Close()
		if _, err := f.WriteString("hello"); err != nil {
			t.Fatalf("WriteString(%d): %v", i, err)
		}
		inodes[i] = directfsInode{
			inode: inode{
				fs:      &fs,
				mode:    atomicbitops.FromUint32(linux.S_IFREG | 0644),
				readFD:  atomicbitops.FromInt32(-1),
				writeFD: atomicbitops.FromInt32(int32(f.Fd())),
				mmapFD:  atomicbitops.FromInt32(-1),
			},
		}
		inodes[i].inode.init(&inodes[i])
		dentries[i] = dentry{inode: &inodes[i].inode}
		dentries[i].init()
		fs.syncableDentries.PushBack(&dentries[i].syncableListEntry)
	}

	// Add a second dentry sharing an inode (hard link) to verify concurrent
	// workers syncing the same inode are race-free.
	hardLink := dentry{inode: &inodes[0].inode}
	hardLink.init()
	fs.syncableDentries.PushBack(&hardLink.syncableListEntry)

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fs.Sync(ctx); err != nil {
				t.Errorf("filesystem.Sync: %v", err)
			}
		}()
	}
	wg.Wait()

	// Make syncing the tail of the list observable: replace the last unique
	// inode's write FD with an invalid FD and verify every concurrent caller
	// reaches it and reports EBADF.
	inodes[numFiles-1].inode.handleMu.Lock()
	inodes[numFiles-1].inode.writeFD.Store(1 << 30)
	inodes[numFiles-1].inode.handleMu.Unlock()

	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fs.Sync(ctx); !linuxerr.Equals(linuxerr.EBADF, err) {
				t.Errorf("filesystem.Sync with invalid tail FD: got %v, want EBADF", err)
			}
		}()
	}
	wg.Wait()
}

func TestFilesystemSyncHandlelessDentries(t *testing.T) {
	ctx := context.Background()
	var fs filesystem

	const numDentries = 100
	inodes := make([]directfsInode, numDentries)
	dentries := make([]dentry, numDentries)
	for i := range numDentries {
		inodes[i] = directfsInode{
			inode: inode{
				fs:      &fs,
				mode:    atomicbitops.FromUint32(linux.S_IFREG | 0644),
				readFD:  atomicbitops.FromInt32(-1),
				writeFD: atomicbitops.FromInt32(-1),
				mmapFD:  atomicbitops.FromInt32(-1),
			},
		}
		inodes[i].inode.init(&inodes[i])
		dentries[i] = dentry{inode: &inodes[i].inode}
		dentries[i].init()
		fs.syncableDentries.PushBack(&dentries[i].syncableListEntry)
	}

	if err := fs.Sync(ctx); err != nil {
		t.Fatalf("filesystem.Sync with handleless dentries: %v", err)
	}
}

// TestFilesystemSyncWithoutHostFDs verifies that one filesystem.Sync call sends
// at most one FSync RPC at a time, and that it syncs all files after an error.
func TestFilesystemSyncWithoutHostFDs(t *testing.T) {
	ctx, _, connImpl, _, root := mountTestLisafsFS(t, lisafs.Statx{})
	rootInode := root.Dentry().Impl().(*dentry).inode.impl.(*lisafsInode)
	client := rootInode.controlFD.Client()

	fs := filesystem{client: client}
	openFD := func() lisafs.ClientFD {
		openFD, hostFD, err := rootInode.controlFD.OpenAt(ctx, unix.O_RDONLY)
		if err != nil {
			t.Fatalf("OpenAt: %v", err)
		}
		if hostFD >= 0 {
			t.Fatalf("OpenAt donated a host FD")
		}
		return client.NewFD(openFD)
	}
	const numDentries = 8
	inodes := make([]lisafsInode, numDentries)
	dentries := make([]dentry, numDentries)
	for i := range numDentries {
		inodes[i] = lisafsInode{
			inode: inode{
				fs:      &fs,
				mode:    atomicbitops.FromUint32(linux.S_IFREG | 0644),
				readFD:  atomicbitops.FromInt32(-1),
				writeFD: atomicbitops.FromInt32(-1),
				mmapFD:  atomicbitops.FromInt32(-1),
			},
			writeFDLisa: openFD(),
		}
		inodes[i].inode.init(&inodes[i])
		dentries[i] = dentry{inode: &inodes[i].inode}
		dentries[i].init()
		fs.syncableDentries.PushBack(&dentries[i].syncableListEntry)
	}

	const numSpecialFiles = 2
	for range numSpecialFiles {
		fs.specialFileFDs.PushBack(&specialFileFD{handle: handle{fdLisa: openFD(), fd: -1}})
	}

	// Also sync a file with a host FD.
	hostFile, err := os.Create(filepath.Join(t.TempDir(), "host"))
	if err != nil {
		t.Fatalf("os.Create: %v", err)
	}
	defer hostFile.Close()
	fs.specialFileFDs.PushBack(&specialFileFD{handle: handle{fd: int32(hostFile.Fd())}})

	checkRPCs := func(wantTotal int) {
		t.Helper()
		connImpl.mu.Lock()
		defer connImpl.mu.Unlock()
		if connImpl.maxSyncs != 1 {
			t.Errorf("got %d concurrent FSync RPCs, want 1", connImpl.maxSyncs)
		}
		if connImpl.totalSyncs != wantTotal {
			t.Errorf("got %d FSync RPCs, want %d", connImpl.totalSyncs, wantTotal)
		}
	}
	const numRPCs = numDentries + numSpecialFiles
	if err := fs.Sync(ctx); err != nil {
		t.Errorf("filesystem.Sync: %v", err)
	}
	checkRPCs(numRPCs)

	connImpl.mu.Lock()
	connImpl.syncErr = unix.EIO
	connImpl.mu.Unlock()
	if err := fs.Sync(ctx); !linuxerr.Equals(linuxerr.EIO, err) {
		t.Errorf("filesystem.Sync with a failing gofer: got %v, want EIO", err)
	}
	checkRPCs(2 * numRPCs)
}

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

	// syncErr is returned by syncs of open FDs.
	syncErr error
	// syncs and maxSyncs are the current and maximum number of concurrent
	// syncs of open FDs. totalSyncs is the number of completed syncs.
	syncs      int
	maxSyncs   int
	totalSyncs int
}

func (s *recycledInoConnImpl) sync() error {
	s.mu.Lock()
	s.syncs++
	s.maxSyncs = max(s.maxSyncs, s.syncs)
	s.mu.Unlock()
	// Give other syncs the time to start.
	time.Sleep(10 * time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.syncs--
	s.totalSyncs++
	return s.syncErr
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
		lisafs.FSync,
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
	ofd := &recycledInoOpenFD{connImpl: fd.connImpl, stat: fd.stat}
	ofd.Init(fd.FD(), flags, ofd)
	return &ofd.OpenFD, -1, nil
}

type recycledInoOpenFD struct {
	lisafs.OpenFD
	lisafs.OpenFDImpl
	connImpl *recycledInoConnImpl
	stat     lisafs.Statx
}

func (fd *recycledInoOpenFD) FD() *lisafs.OpenFD          { return &fd.OpenFD }
func (fd *recycledInoOpenFD) Close()                      {}
func (fd *recycledInoOpenFD) Stat() (lisafs.Statx, error) { return fd.stat, nil }
func (fd *recycledInoOpenFD) Sync() error                 { return fd.connImpl.sync() }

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
