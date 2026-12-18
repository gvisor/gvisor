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

package overlay_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/gofer"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/overlay"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/unet"
	"gvisor.dev/gvisor/pkg/usermem"
)

// memLisafsFile is an in-memory regular file or directory backing a minimal
// LISAFS server for testing overlay mounts over gofer configurations that
// standard runsc syscall tests cannot construct (such as LISAFS servers that
// do not donate host FDs, cache=fscache_writethrough, and
// disable_file_handle_sharing).
type memLisafsFile struct {
	ino      uint64
	isDir    bool
	mu       sync.Mutex
	mode     linux.FileMode            // +checklocks:mu
	uid      lisafs.UID                // +checklocks:mu
	gid      lisafs.GID                // +checklocks:mu
	atime    lisafs.StatxTimestamp     // +checklocks:mu
	mtime    lisafs.StatxTimestamp     // +checklocks:mu
	data     []byte                    // +checklocks:mu
	hostFile *os.File                  // +checklocks:mu
	xattrs   map[string]string         // +checklocks:mu
	children map[string]*memLisafsFile // +checklocks:mu
}

func (f *memLisafsFile) stat() lisafs.Statx {
	f.mu.Lock()
	defer f.mu.Unlock()
	ftype := uint16(linux.S_IFREG)
	if f.isDir {
		ftype = linux.S_IFDIR
	}
	size := uint64(len(f.data))
	if f.hostFile != nil {
		if fi, err := f.hostFile.Stat(); err == nil {
			size = uint64(fi.Size())
		}
	}
	return lisafs.Statx{
		Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | linux.STATX_INO | linux.STATX_SIZE | linux.STATX_ATIME | linux.STATX_MTIME,
		Mode:     ftype | uint16(f.mode&07777),
		UID:      uint32(f.uid),
		GID:      uint32(f.gid),
		Ino:      f.ino,
		DevMajor: 0,
		DevMinor: 1,
		Nlink:    1,
		Size:     size,
		Atime:    f.atime,
		Mtime:    f.mtime,
	}
}

type memLisafsServer struct {
	lisafs.ConnectionImpl
	donateHostFD bool
	hostDir      string
	root         *memLisafsFile

	mu            sync.Mutex
	nextIno       uint64     // +checklocks:mu
	createFlags   []uint32   // +checklocks:mu
	openFDs       int        // +checklocks:mu
	hostFiles     []*os.File // +checklocks:mu
	checkOpenMode bool       // +checklocks:mu
}

func newMemLisafsServer(t *testing.T, donateHostFD bool, uid auth.KUID, gid auth.KGID) *memLisafsServer {
	t.Helper()
	var hostDir string
	if donateHostFD {
		hostDir = t.TempDir()
	}
	return &memLisafsServer{
		donateHostFD: donateHostFD,
		hostDir:      hostDir,
		nextIno:      2,
		root: &memLisafsFile{
			ino:      1,
			isDir:    true,
			mode:     0777,
			uid:      lisafs.UID(uid),
			gid:      lisafs.GID(gid),
			xattrs:   make(map[string]string),
			children: make(map[string]*memLisafsFile),
		},
	}
}

func (s *memLisafsServer) allocIno() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	ino := s.nextIno
	s.nextIno++
	return ino
}

func (s *memLisafsServer) recordCreateFlags(flags uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.createFlags = append(s.createFlags, flags)
}

func (s *memLisafsServer) gotCreateFlags() []uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.createFlags)
}

func (s *memLisafsServer) addOpenFD(delta int) {
	s.mu.Lock()
	s.openFDs += delta
	s.mu.Unlock()
}

func (s *memLisafsServer) liveOpenFDs() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.openFDs
}

func (s *memLisafsServer) trackHostFile(hf *os.File) {
	s.mu.Lock()
	s.hostFiles = append(s.hostFiles, hf)
	s.mu.Unlock()
}

func (s *memLisafsServer) closeHostFiles() {
	s.mu.Lock()
	files := s.hostFiles
	s.hostFiles = nil
	s.mu.Unlock()
	for _, hf := range files {
		_ = hf.Close()
	}
}

func (s *memLisafsServer) openHostFD(f *memLisafsFile, flags uint32) (int, error) {
	if !s.donateHostFD || f.isDir {
		return -1, nil
	}
	f.mu.Lock()
	hf := f.hostFile
	f.mu.Unlock()
	if hf == nil {
		return -1, nil
	}
	return unix.Open(hf.Name(), int(flags&linux.O_ACCMODE)|unix.O_CLOEXEC, 0)
}

// +checklocksread:conn.server.renameMu
// +checklocksexclude:conn.fdsMu
func (s *memLisafsServer) Mount(conn *lisafs.Connection, mountNode *lisafs.Node) (*lisafs.ControlFD, lisafs.Statx, int, error) {
	mountNode.IncRef()
	st := s.root.stat()
	cfd := &memControlFD{srv: s, file: s.root}
	cfd.Init(conn, mountNode, linux.FileMode(st.Mode), cfd)
	return cfd.FD(), st, -1, nil
}

func (s *memLisafsServer) MaxMessageSize() uint32 { return lisafs.MaxMessageSize() }

func (s *memLisafsServer) SupportedMessages() []lisafs.MID {
	return []lisafs.MID{
		lisafs.Mount,
		lisafs.Channel,
		lisafs.FStat,
		lisafs.SetStat,
		lisafs.Walk,
		lisafs.WalkStat,
		lisafs.OpenAt,
		lisafs.OpenCreateAt,
		lisafs.Close,
		lisafs.FSync,
		lisafs.PWrite,
		lisafs.PRead,
		lisafs.UnlinkAt,
		lisafs.FListXattr,
		lisafs.FGetXattr,
		lisafs.FSetXattr,
		lisafs.FRemoveXattr,
		lisafs.Flush,
	}
}

type memControlFD struct {
	lisafs.ControlFD
	lisafs.ControlFDImpl
	srv  *memLisafsServer
	file *memLisafsFile
}

func (fd *memControlFD) FD() *lisafs.ControlFD       { return &fd.ControlFD }
func (fd *memControlFD) Close()                      {}
func (fd *memControlFD) Stat() (lisafs.Statx, error) { return fd.file.stat(), nil }

func (fd *memControlFD) SetStat(stat lisafs.SetStatReq) (uint32, error) {
	fd.file.mu.Lock()
	defer fd.file.mu.Unlock()
	if stat.Mask&linux.STATX_MODE != 0 {
		fd.file.mode = linux.FileMode(stat.Mode & 07777)
	}
	if stat.Mask&linux.STATX_UID != 0 {
		fd.file.uid = stat.UID
	}
	if stat.Mask&linux.STATX_GID != 0 {
		fd.file.gid = stat.GID
	}
	if stat.Mask&linux.STATX_ATIME != 0 {
		fd.file.atime = lisafs.StatxTimestamp{Sec: stat.Atime.Sec, Nsec: uint32(stat.Atime.Nsec)}
	}
	if stat.Mask&linux.STATX_MTIME != 0 {
		fd.file.mtime = lisafs.StatxTimestamp{Sec: stat.Mtime.Sec, Nsec: uint32(stat.Mtime.Nsec)}
	}
	return 0, nil
}

func (fd *memControlFD) initChild(name string, child *memLisafsFile, mode linux.FileMode) *memControlFD {
	var n *lisafs.Node
	parentNode := fd.Node()
	parentNode.WithChildrenMu(func() {
		// WithChildrenMu holds childrenMu throughout this callback; checklocks
		// cannot propagate that lock state through the callback.
		n = parentNode.LookupChildLocked(name) // +checklocksignore
		if n == nil {
			n = &lisafs.Node{}
			n.InitLocked(name, parentNode) // +checklocksignore
		} else {
			n.IncRef()
		}
	})
	cfd := &memControlFD{srv: fd.srv, file: child}
	// Conn returns fd.ControlFD.conn, whose server rename lock is required on
	// entry; checklocks does not retain that identity across the getter.
	cfd.Init(fd.Conn(), n, mode, cfd) // +checklocksignore
	return cfd
}

// +checklocksread:fd.ControlFD.conn.server.renameMu
// +checklocksexclude:fd.ControlFD.conn.fdsMu
func (fd *memControlFD) Walk(name string) (*lisafs.ControlFD, lisafs.Statx, error) {
	fd.file.mu.Lock()
	child := fd.file.children[name]
	fd.file.mu.Unlock()
	if child == nil {
		return nil, lisafs.Statx{}, unix.ENOENT
	}
	st := child.stat()
	return fd.initChild(name, child, linux.FileMode(st.Mode)).FD(), st, nil
}

func (fd *memControlFD) WalkStat(path lisafs.StringArray, recordStat func(lisafs.Statx)) error {
	cur := fd.file
	for i, comp := range path {
		if i == 0 && comp == "" {
			recordStat(cur.stat())
			continue
		}
		cur.mu.Lock()
		next := cur.children[comp]
		cur.mu.Unlock()
		if next == nil {
			break
		}
		recordStat(next.stat())
		cur = next
	}
	return nil
}

func (fd *memControlFD) Open(flags uint32) (*lisafs.OpenFD, int, error) {
	fd.srv.mu.Lock()
	checkMode := fd.srv.checkOpenMode
	fd.srv.mu.Unlock()
	if checkMode && !fd.file.isDir {
		fd.file.mu.Lock()
		mode := fd.file.mode
		fd.file.mu.Unlock()
		if (vfs.MayReadFileWithOpenFlags(flags) && mode&0400 == 0) ||
			(vfs.MayWriteFileWithOpenFlags(flags) && mode&0200 == 0) {
			return nil, -1, unix.EACCES
		}
	}
	hostFD, err := fd.srv.openHostFD(fd.file, flags)
	if err != nil {
		return nil, -1, err
	}
	ofd := &memOpenFD{
		srv:      fd.srv,
		file:     fd.file,
		readable: vfs.MayReadFileWithOpenFlags(flags),
		writable: vfs.MayWriteFileWithOpenFlags(flags),
	}
	ofd.Init(fd.FD(), flags, ofd)
	fd.srv.addOpenFD(1)
	return ofd.FD(), hostFD, nil
}

// +checklocksread:fd.ControlFD.conn.server.renameMu
// +checklocksexclude:fd.ControlFD.conn.fdsMu
func (fd *memControlFD) OpenCreate(mode linux.FileMode, uid lisafs.UID, gid lisafs.GID, name string, flags uint32) (*lisafs.ControlFD, lisafs.Statx, *lisafs.OpenFD, int, error) {
	ino := fd.srv.allocIno()
	var hf *os.File
	if fd.srv.donateHostFD {
		var err error
		hf, err = os.OpenFile(fmt.Sprintf("%s/ino-%d", fd.srv.hostDir, ino), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0666)
		if err != nil {
			return nil, lisafs.Statx{}, nil, -1, err
		}
	}
	child := &memLisafsFile{
		ino:      ino,
		mode:     mode & 07777,
		uid:      uid,
		gid:      gid,
		hostFile: hf,
		xattrs:   make(map[string]string),
	}
	fd.file.mu.Lock()
	if !fd.file.isDir {
		fd.file.mu.Unlock()
		if hf != nil {
			_ = hf.Close()
		}
		return nil, lisafs.Statx{}, nil, -1, unix.ENOTDIR
	}
	if _, exists := fd.file.children[name]; exists {
		fd.file.mu.Unlock()
		if hf != nil {
			_ = hf.Close()
		}
		return nil, lisafs.Statx{}, nil, -1, unix.EEXIST
	}
	fd.file.children[name] = child
	fd.file.mu.Unlock()
	if hf != nil {
		fd.srv.trackHostFile(hf)
	}

	fd.srv.recordCreateFlags(flags & linux.O_ACCMODE)

	hostFD, err := fd.srv.openHostFD(child, flags)
	if err != nil {
		return nil, lisafs.Statx{}, nil, -1, err
	}
	st := child.stat()
	cfd := fd.initChild(name, child, linux.FileMode(st.Mode))
	ofd := &memOpenFD{
		srv:      fd.srv,
		file:     child,
		readable: vfs.MayReadFileWithOpenFlags(flags),
		writable: vfs.MayWriteFileWithOpenFlags(flags),
	}
	ofd.Init(cfd.FD(), flags, ofd)
	fd.srv.addOpenFD(1)
	return cfd.FD(), st, ofd.FD(), hostFD, nil
}

// +checklocksread:fd.ControlFD.conn.server.renameMu
func (fd *memControlFD) Unlink(name string, flags uint32) error {
	fd.file.mu.Lock()
	defer fd.file.mu.Unlock()
	child, ok := fd.file.children[name]
	if !ok {
		return unix.ENOENT
	}
	if flags&linux.AT_REMOVEDIR != 0 || child.isDir {
		return unix.EISDIR
	}
	delete(fd.file.children, name)
	child.mu.Lock()
	if child.hostFile != nil {
		_ = child.hostFile.Close()
		child.hostFile = nil
	}
	child.mu.Unlock()
	return nil
}

func (fd *memControlFD) ListXattr(uint64) (lisafs.StringArray, error) {
	fd.file.mu.Lock()
	defer fd.file.mu.Unlock()
	names := make(lisafs.StringArray, 0, len(fd.file.xattrs))
	for k := range fd.file.xattrs {
		names = append(names, k)
	}
	return names, nil
}

func (fd *memControlFD) GetXattr(name string, size uint32, allocBuf func(uint32) []byte) (uint16, error) {
	fd.file.mu.Lock()
	defer fd.file.mu.Unlock()
	v, ok := fd.file.xattrs[name]
	if !ok {
		return 0, unix.ENODATA
	}
	if size == 0 {
		return uint16(len(v)), nil
	}
	if uint32(len(v)) > size {
		return 0, unix.ERANGE
	}
	copy(allocBuf(uint32(len(v))), v)
	return 0, nil
}

func (fd *memControlFD) SetXattr(name string, value string, _ uint32) error {
	fd.file.mu.Lock()
	defer fd.file.mu.Unlock()
	fd.file.xattrs[name] = value
	return nil
}

func (fd *memControlFD) RemoveXattr(name string) error {
	fd.file.mu.Lock()
	defer fd.file.mu.Unlock()
	if _, ok := fd.file.xattrs[name]; !ok {
		return unix.ENODATA
	}
	delete(fd.file.xattrs, name)
	return nil
}

type memOpenFD struct {
	lisafs.OpenFD
	lisafs.OpenFDImpl
	srv      *memLisafsServer
	file     *memLisafsFile
	readable bool
	writable bool
}

func (fd *memOpenFD) FD() *lisafs.OpenFD          { return &fd.OpenFD }
func (fd *memOpenFD) Close()                      { fd.srv.addOpenFD(-1) }
func (fd *memOpenFD) Sync() error                 { return nil }
func (fd *memOpenFD) Stat() (lisafs.Statx, error) { return fd.file.stat(), nil }

func (fd *memOpenFD) Read(buf []byte, off uint64) (uint64, error) {
	if !fd.readable {
		return 0, unix.EBADF
	}
	fd.file.mu.Lock()
	defer fd.file.mu.Unlock()
	if fd.file.hostFile != nil {
		n, err := fd.file.hostFile.ReadAt(buf, int64(off))
		if n > 0 {
			return uint64(n), nil
		}
		if errors.Is(err, io.EOF) {
			return 0, nil
		}
		return 0, err
	}
	if off >= uint64(len(fd.file.data)) {
		return 0, nil
	}
	return uint64(copy(buf, fd.file.data[off:])), nil
}

func (fd *memOpenFD) Write(buf []byte, off uint64) (uint64, error) {
	if !fd.writable {
		return 0, unix.EBADF
	}
	fd.file.mu.Lock()
	defer fd.file.mu.Unlock()
	if fd.file.hostFile != nil {
		n, err := fd.file.hostFile.WriteAt(buf, int64(off))
		return uint64(n), err
	}
	end := int(off) + len(buf)
	if end > len(fd.file.data) {
		fd.file.data = append(fd.file.data, make([]byte, end-len(fd.file.data))...)
	}
	copy(fd.file.data[off:], buf)
	return uint64(len(buf)), nil
}

func newTestVFS(t *testing.T) (context.Context, *auth.Credentials, *vfs.VirtualFilesystem) {
	t.Helper()
	ctx := contexttest.Context(t)
	creds := auth.CredentialsFromContext(ctx)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("vfsObj.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(gofer.Name, gofer.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(overlay.Name, overlay.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	t.Cleanup(func() { mntns.DecRef(ctx) })
	return vfs.WithMountNamespace(ctx, mntns), creds, vfsObj
}

func mountTmpfsLayer(t *testing.T, ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem) vfs.VirtualDentry {
	t.Helper()
	mnt, err := vfsObj.MountDisconnected(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{})
	if err != nil {
		t.Fatalf("MountDisconnected(tmpfs): %v", err)
	}
	t.Cleanup(func() { mnt.DecRef(ctx) })
	vd := vfs.MakeVirtualDentry(mnt, mnt.Root())
	vd.IncRef()
	t.Cleanup(func() { vd.DecRef(ctx) })
	return vd
}

func mountGoferLayer(t *testing.T, ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, extraOpts string, donateHostFD bool) (*memLisafsServer, vfs.VirtualDentry) {
	t.Helper()
	serverSock, clientSock, err := unet.SocketPair(false)
	if err != nil {
		t.Fatalf("unet.SocketPair: %v", err)
	}
	srv := lisafs.NewServer()
	t.Cleanup(func() { srv.Destroy() })

	impl := newMemLisafsServer(t, donateHostFD, creds.EffectiveKUID, creds.EffectiveKGID)
	t.Cleanup(impl.closeHostFiles)
	conn, err := srv.CreateConnection(serverSock, "/", lisafs.ConnectionOpts{WalkStatSupported: true}, impl)
	if err != nil {
		_ = clientSock.Close()
		_ = serverSock.Close()
		t.Fatalf("srv.CreateConnection: %v", err)
	}
	srv.StartConnection(conn)
	t.Cleanup(func() { srv.Wait() })

	sockFD, err := clientSock.Release()
	if err != nil {
		t.Fatalf("clientSock.Release: %v", err)
	}
	data := fmt.Sprintf("trans=fd,rfdno=%d,wfdno=%d,%s", sockFD, sockFD, extraOpts)
	mnt, err := vfsObj.MountDisconnected(ctx, creds, "", gofer.Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{Data: data},
	})
	if err != nil {
		_ = unix.Close(sockFD)
		t.Fatalf("MountDisconnected(gofer %q): %v", extraOpts, err)
	}
	t.Cleanup(func() { mnt.DecRef(ctx) })
	vd := vfs.MakeVirtualDentry(mnt, mnt.Root())
	vd.IncRef()
	t.Cleanup(func() { vd.DecRef(ctx) })
	return impl, vd
}

func mountOverlay(t *testing.T, ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, upper vfs.VirtualDentry, lowers ...vfs.VirtualDentry) vfs.VirtualDentry {
	t.Helper()
	mnt, err := vfsObj.MountDisconnected(ctx, creds, "", overlay.Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: overlay.FilesystemOptions{
				UpperRoot:  upper,
				LowerRoots: lowers,
			},
		},
	})
	if err != nil {
		t.Fatalf("MountDisconnected(overlay): %v", err)
	}
	t.Cleanup(func() { mnt.DecRef(ctx) })
	vd := vfs.MakeVirtualDentry(mnt, mnt.Root())
	vd.IncRef()
	t.Cleanup(func() { vd.DecRef(ctx) })
	return vd
}

func writeLayerFile(t *testing.T, ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, root vfs.VirtualDentry, name string, data []byte, mode linux.FileMode) {
	t.Helper()
	pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(name)}
	fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
		Mode:  0666,
	})
	if err != nil {
		t.Fatalf("OpenAt(create %s): %v", name, err)
	}
	defer fd.DecRef(ctx)
	if n, err := fd.Write(ctx, usermem.BytesIOSequence(data), vfs.WriteOptions{}); err != nil || int(n) != len(data) {
		t.Fatalf("Write(%s) = (%d, %v), want (%d, nil)", name, n, err, len(data))
	}
	if err := fd.SetStat(ctx, vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: uint16(mode)},
	}); err != nil {
		t.Fatalf("SetStat(%s, %#o): %v", name, mode, err)
	}
}

type noopMappingSpace struct{}

func (noopMappingSpace) Invalidate(hostarch.AddrRange, memmap.InvalidateOpts) {}

func readTranslatedPage(t *testing.T, ctx context.Context, m memmap.Mappable, pageSize uint64) []byte {
	t.Helper()
	var ms noopMappingSpace
	ar := hostarch.AddrRange{Start: 0, End: hostarch.Addr(pageSize)}
	if err := m.AddMapping(ctx, &ms, ar, 0, false /* writable */); err != nil {
		t.Fatalf("AddMapping: %v", err)
	}
	defer m.RemoveMapping(ctx, &ms, ar, 0, false /* writable */)

	mr := memmap.MappableRange{Start: 0, End: pageSize}
	ts, err := m.Translate(ctx, mr, mr, hostarch.Read)
	if err != nil || len(ts) == 0 {
		t.Fatalf("Translate() = (%v, %v), want non-empty translations", ts, err)
	}
	ims, err := ts[0].File.MapInternal(ts[0].FileRange(), hostarch.Read)
	if err != nil {
		t.Fatalf("MapInternal: %v", err)
	}
	got := make([]byte, int(pageSize))
	if n, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(got)), ims); err != nil || n != pageSize {
		t.Fatalf("CopySeq() = (%d, %v), want (%d, nil)", n, err, pageSize)
	}
	return got
}

func touchFile(ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, root vfs.VirtualDentry, name string) error {
	return vfsObj.SetStatAt(ctx, creds, &vfs.PathOperation{
		Root: root, Start: root, Path: fspath.Parse(name),
	}, &vfs.SetStatOptions{
		Stat: linux.Statx{
			Mask:  linux.STATX_MTIME,
			Mtime: linux.StatxTimestamp{Sec: 42},
		},
	})
}

func configureMMap(t *testing.T, ctx context.Context, fd *vfs.FileDescription, opts memmap.MMapOpts) (memmap.MMapOpts, error) {
	t.Helper()
	err := fd.ConfigureMMap(ctx, &opts)
	if opts.MappingIdentity != nil {
		if err == nil {
			t.Cleanup(func() { opts.MappingIdentity.DecRef(ctx) })
		} else {
			opts.MappingIdentity.DecRef(ctx)
			opts.MappingIdentity = nil
		}
	}
	return opts, err
}

// TestCopyUpMappedFileOnLisafsUpper verifies overlay copy-up and post-copy-up
// mmap validation across LISAFS gofer configurations that cannot be exercised
// through stock runsc syscall tests (LISAFS without donated host FDs,
// cache=fscache_writethrough, cache=remote_revalidating, and
// disable_file_handle_sharing).
func TestCopyUpMappedFileOnLisafsUpper(t *testing.T) {
	pageSize := uint64(hostarch.PageSize)
	lowerData := bytes.Repeat([]byte("lower-page-data!"), int(pageSize)/16)
	upperData := bytes.Repeat([]byte("upper-page-data!"), int(pageSize)/16)

	t.Run("ExclusiveWithoutHostFD", func(t *testing.T) {
		ctx, creds, vfsObj := newTestVFS(t)
		lower := mountTmpfsLayer(t, ctx, creds, vfsObj)
		srv, upper := mountGoferLayer(t, ctx, creds, vfsObj, "cache=fscache", false /* donateHostFD */)
		writeLayerFile(t, ctx, creds, vfsObj, lower, "ro", lowerData, 0444)
		writeLayerFile(t, ctx, creds, vfsObj, lower, "unmapped", lowerData, 0644)
		merged := mountOverlay(t, ctx, creds, vfsObj, upper, lower)

		// Copy-up of an unmapped file still creates the upper file O_WRONLY.
		if err := touchFile(ctx, creds, vfsObj, merged, "unmapped"); err != nil {
			t.Fatalf("touchFile(unmapped): %v", err)
		}

		// Map a 0444 lower file PROT_READ|MAP_PRIVATE, copy up via utimes
		// (preserving mode 0444), and translate from the LISAFS upper file.
		pop := vfs.PathOperation{Root: merged, Start: merged, Path: fspath.Parse("ro")}
		rfd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(ro): %v", err)
		}
		defer rfd.DecRef(ctx)

		opts, err := configureMMap(t, ctx, rfd, memmap.MMapOpts{
			Length:   pageSize,
			Private:  true,
			Perms:    hostarch.Read,
			MaxPerms: hostarch.AnyAccess,
		})
		if err != nil {
			t.Fatalf("ConfigureMMap(ro): %v", err)
		}
		if err := touchFile(ctx, creds, vfsObj, merged, "ro"); err != nil {
			t.Fatalf("touchFile(ro): %v", err)
		}
		if got := readTranslatedPage(t, ctx, opts.Mappable, pageSize); !bytes.Equal(got, lowerData) {
			t.Fatalf("translated page mismatch after copy-up")
		}
		if got, want := srv.gotCreateFlags(), []uint32{linux.O_WRONLY, linux.O_RDWR}; !slices.Equal(got, want) {
			t.Fatalf("upper OpenCreate flags = %v, want %v", got, want)
		}
	})

	t.Run("WritethroughWithoutHostFD", func(t *testing.T) {
		ctx, creds, vfsObj := newTestVFS(t)
		lower := mountTmpfsLayer(t, ctx, creds, vfsObj)
		_, upper := mountGoferLayer(t, ctx, creds, vfsObj, "cache=fscache_writethrough", false /* donateHostFD */)
		writeLayerFile(t, ctx, creds, vfsObj, lower, "file", lowerData, 0666)
		merged := mountOverlay(t, ctx, creds, vfsObj, upper, lower)

		pop := vfs.PathOperation{Root: merged, Start: merged, Path: fspath.Parse("file")}
		rfd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(O_RDONLY): %v", err)
		}
		defer rfd.DecRef(ctx)

		// Configure a read-only shared mapping on the lower file (including
		// execute in MaxPerms, as sys_mmap passes on non-noexec mounts).
		roOpts, err := configureMMap(t, ctx, rfd, memmap.MMapOpts{
			Length:   pageSize,
			Private:  false,
			Perms:    hostarch.Read,
			MaxPerms: hostarch.ReadExecute,
		})
		if err != nil {
			t.Fatalf("ConfigureMMap(lower read-only): %v", err)
		}

		// Copy up via O_WRONLY and overwrite; copy-up must succeed even though
		// the writethrough upper has no host FD.
		wfd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_WRONLY})
		if err != nil {
			t.Fatalf("OpenAt(O_WRONLY copy-up): %v", err)
		}
		if n, err := wfd.Write(ctx, usermem.BytesIOSequence(upperData), vfs.WriteOptions{}); err != nil || uint64(n) != pageSize {
			wfd.DecRef(ctx)
			t.Fatalf("Write() = (%d, %v), want (%d, nil)", n, err, pageSize)
		}
		wfd.DecRef(ctx)

		if got := readTranslatedPage(t, ctx, roOpts.Mappable, pageSize); !bytes.Equal(got, upperData) {
			t.Fatalf("translated page mismatch after writethrough copy-up")
		}

		// A shared mapping opened on an O_RDWR FD has MaxPerms.Write == true
		// (even when initial Perms is PROT_READ) and must be rejected with
		// ENODEV rather than bypassed by overlay's cached isMappable state.
		rwfd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			t.Fatalf("OpenAt(O_RDWR): %v", err)
		}
		defer rwfd.DecRef(ctx)

		for _, perms := range []hostarch.AccessType{hostarch.Read, hostarch.ReadWrite} {
			if _, err := configureMMap(t, ctx, rwfd, memmap.MMapOpts{
				Length:   pageSize,
				Private:  false,
				Perms:    perms,
				MaxPerms: hostarch.AnyAccess,
			}); !linuxerr.Equals(linuxerr.ENODEV, err) {
				t.Fatalf("ConfigureMMap(shared MaxPerms.Write, perms=%v) = %v, want ENODEV", perms, err)
			}
		}

		// Private mappings on the same copied-up dentry continue to succeed.
		if _, err := configureMMap(t, ctx, rwfd, memmap.MMapOpts{
			Length:   pageSize,
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
		}); err != nil {
			t.Fatalf("ConfigureMMap(post-copy-up private): %v", err)
		}
	})

	t.Run("SharedWithAndWithoutHostFD", func(t *testing.T) {
		// With a host FD, copy-up opens O_RDWR so mmapFD >= 0 and succeeds.
		ctx, creds, vfsObj := newTestVFS(t)
		lower := mountTmpfsLayer(t, ctx, creds, vfsObj)
		_, upperWithFD := mountGoferLayer(t, ctx, creds, vfsObj, "cache=remote_revalidating", true /* donateHostFD */)
		writeLayerFile(t, ctx, creds, vfsObj, lower, "file", lowerData, 0666)
		mergedWithFD := mountOverlay(t, ctx, creds, vfsObj, upperWithFD, lower)

		pop := vfs.PathOperation{Root: mergedWithFD, Start: mergedWithFD, Path: fspath.Parse("file")}
		rfd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(with host FD): %v", err)
		}
		defer rfd.DecRef(ctx)
		opts, err := configureMMap(t, ctx, rfd, memmap.MMapOpts{Length: pageSize, Private: true, Perms: hostarch.Read, MaxPerms: hostarch.AnyAccess})
		if err != nil {
			t.Fatalf("ConfigureMMap(with host FD): %v", err)
		}
		if err := touchFile(ctx, creds, vfsObj, mergedWithFD, "file"); err != nil {
			t.Fatalf("touchFile(shared with host FD): %v", err)
		}
		if got := readTranslatedPage(t, ctx, opts.Mappable, pageSize); !bytes.Equal(got, lowerData) {
			t.Fatalf("translated page mismatch on shared gofer with host FD")
		}

		// Without a host FD, copy-up fails cleanly with ENODEV and unlinks the
		// partially copied-up upper file.
		_, upperNoFD := mountGoferLayer(t, ctx, creds, vfsObj, "cache=remote_revalidating", false /* donateHostFD */)
		mergedNoFD := mountOverlay(t, ctx, creds, vfsObj, upperNoFD, lower)
		popNoFD := vfs.PathOperation{Root: mergedNoFD, Start: mergedNoFD, Path: fspath.Parse("file")}
		rfd2, err := vfsObj.OpenAt(ctx, creds, &popNoFD, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(no host FD): %v", err)
		}
		defer rfd2.DecRef(ctx)
		opts2, err := configureMMap(t, ctx, rfd2, memmap.MMapOpts{Length: pageSize, Private: true, Perms: hostarch.Read, MaxPerms: hostarch.AnyAccess})
		if err != nil {
			t.Fatalf("ConfigureMMap(lower): %v", err)
		}
		if err := touchFile(ctx, creds, vfsObj, mergedNoFD, "file"); !linuxerr.Equals(linuxerr.ENODEV, err) {
			t.Fatalf("touchFile(shared without host FD) = %v, want ENODEV", err)
		}
		if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
			Root: upperNoFD, Start: upperNoFD, Path: fspath.Parse("file"),
		}, &vfs.StatOptions{}); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Fatalf("StatAt(rolled-back upper file) = %v, want ENOENT", err)
		}
		if got := readTranslatedPage(t, ctx, opts2.Mappable, pageSize); !bytes.Equal(got, lowerData) {
			t.Fatalf("lower mapping corrupted after rolled-back copy-up")
		}
	})

	t.Run("SharedUpperChmodReadOnlyThenPrivateMmap", func(t *testing.T) {
		ctx, creds, vfsObj := newTestVFS(t)
		lower := mountTmpfsLayer(t, ctx, creds, vfsObj)
		upperSrv, sharedUpper := mountGoferLayer(t, ctx, creds, vfsObj, "cache=remote_revalidating", true /* donateHostFD */)
		upperSrv.mu.Lock()
		upperSrv.checkOpenMode = true
		upperSrv.mu.Unlock()
		writeLayerFile(t, ctx, creds, vfsObj, lower, "exec", lowerData, 0755)
		merged := mountOverlay(t, ctx, creds, vfsObj, sharedUpper, lower)

		// chmod an unmapped 0755 lower executable to 0555: copy-up creates the
		// upper file O_WRONLY, and the subsequent O_RDONLY open cannot combine
		// into O_RDWR (EACCES), splitting the shared gofer's read/write handles.
		pop := vfs.PathOperation{Root: merged, Start: merged, Path: fspath.Parse("exec")}
		if err := vfsObj.SetStatAt(ctx, creds, &pop, &vfs.SetStatOptions{
			Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0555},
		}); err != nil {
			t.Fatalf("SetStatAt(chmod 0555): %v", err)
		}
		rfd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(exec O_RDONLY): %v", err)
		}
		defer rfd.DecRef(ctx)
		opts, err := configureMMap(t, ctx, rfd, memmap.MMapOpts{
			Length:   pageSize,
			Private:  true,
			Perms:    hostarch.ReadExecute,
			MaxPerms: hostarch.AnyAccess,
		})
		if err != nil {
			t.Fatalf("ConfigureMMap(private after chmod 0555 copy-up): %v", err)
		}
		if got := readTranslatedPage(t, ctx, opts.Mappable, pageSize); !bytes.Equal(got, lowerData) {
			t.Fatalf("translated page mismatch after chmod 0555 copy-up")
		}
	})

	t.Run("DisableFileHandleSharing", func(t *testing.T) {
		ctx, creds, vfsObj := newTestVFS(t)
		lower := mountTmpfsLayer(t, ctx, creds, vfsObj)
		upperSrv, specialUpper := mountGoferLayer(t, ctx, creds, vfsObj, "cache=fscache,disable_file_handle_sharing", true /* donateHostFD */)
		writeLayerFile(t, ctx, creds, vfsObj, lower, "mapped", lowerData, 0666)
		merged := mountOverlay(t, ctx, creds, vfsObj, specialUpper, lower)

		// Copy-up of a mapped file onto a per-FD-mappable upper returns ENODEV
		// and rolls back the upper file.
		rfd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{
			Root: merged, Start: merged, Path: fspath.Parse("mapped"),
		}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(mapped): %v", err)
		}
		defer rfd.DecRef(ctx)
		if _, err := configureMMap(t, ctx, rfd, memmap.MMapOpts{Length: pageSize, Private: true, Perms: hostarch.Read, MaxPerms: hostarch.AnyAccess}); err != nil {
			t.Fatalf("ConfigureMMap(lower): %v", err)
		}
		if err := touchFile(ctx, creds, vfsObj, merged, "mapped"); !linuxerr.Equals(linuxerr.ENODEV, err) {
			t.Fatalf("touchFile(specialFileFD upper) = %v, want ENODEV", err)
		}
		if _, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{
			Root: specialUpper, Start: specialUpper, Path: fspath.Parse("mapped"),
		}, &vfs.StatOptions{}); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Fatalf("StatAt(rolled-back upper file) = %v, want ENOENT", err)
		}

		// Mapping a pure-upper file on a per-FD-mappable upper succeeds using
		// each open's own upper Mappable, kept alive by the overlay FD's
		// MappingIdentity even after the application FD is closed.
		writeLayerFile(t, ctx, creds, vfsObj, merged, "pure_upper", upperData, 0666)
		purePop := vfs.PathOperation{
			Root: merged, Start: merged, Path: fspath.Parse("pure_upper"),
		}
		ufd, err := vfsObj.OpenAt(ctx, creds, &purePop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(pure_upper): %v", err)
		}
		uopts := memmap.MMapOpts{Length: pageSize, Private: true, Perms: hostarch.ReadExecute, MaxPerms: hostarch.AnyAccess}
		if err := ufd.ConfigureMMap(ctx, &uopts); err != nil {
			ufd.DecRef(ctx)
			t.Fatalf("ConfigureMMap(pure_upper O_RDONLY): %v", err)
		}
		if uopts.MappingIdentity != ufd {
			uopts.MappingIdentity.DecRef(ctx)
			ufd.DecRef(ctx)
			t.Fatalf("pure_upper MappingIdentity = %T, want overlay FD", uopts.MappingIdentity)
		}
		// Close the application FD while the mapping stays alive.
		ufd.DecRef(ctx)
		if got := upperSrv.liveOpenFDs(); got != 1 {
			uopts.MappingIdentity.DecRef(ctx)
			t.Fatalf("liveOpenFDs after closing pure_upper app FD = %d, want 1", got)
		}
		if got := readTranslatedPage(t, ctx, uopts.Mappable, pageSize); !bytes.Equal(got, upperData) {
			uopts.MappingIdentity.DecRef(ctx)
			t.Fatalf("pure_upper translated page mismatch after closing app FD")
		}
		// A second writable open gets its own distinct per-FD Mappable rather
		// than sharing the read-only open's handle across the dentry.
		rwfd, err := vfsObj.OpenAt(ctx, creds, &purePop, &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			uopts.MappingIdentity.DecRef(ctx)
			t.Fatalf("OpenAt(pure_upper O_RDWR): %v", err)
		}
		rwopts := memmap.MMapOpts{Length: pageSize, Private: false, Perms: hostarch.ReadWrite, MaxPerms: hostarch.ReadWrite}
		if err := rwfd.ConfigureMMap(ctx, &rwopts); err != nil {
			rwfd.DecRef(ctx)
			uopts.MappingIdentity.DecRef(ctx)
			t.Fatalf("ConfigureMMap(pure_upper O_RDWR): %v", err)
		}
		rwfd.DecRef(ctx)
		if rwopts.Mappable == uopts.Mappable {
			rwopts.MappingIdentity.DecRef(ctx)
			uopts.MappingIdentity.DecRef(ctx)
			t.Fatalf("pure_upper opens shared the same per-FD Mappable")
		}
		if got := upperSrv.liveOpenFDs(); got != 2 {
			rwopts.MappingIdentity.DecRef(ctx)
			uopts.MappingIdentity.DecRef(ctx)
			t.Fatalf("liveOpenFDs with two pure_upper mappings = %d, want 2", got)
		}
		rwopts.MappingIdentity.DecRef(ctx)
		uopts.MappingIdentity.DecRef(ctx)
		if got := upperSrv.liveOpenFDs(); got != 0 {
			t.Fatalf("liveOpenFDs after releasing pure_upper mappings = %d, want 0", got)
		}

		// A nested overlay whose upper is `merged` must still recognize the
		// inner overlay's passed-through per-FD Mappable and reject copy-up of
		// a mapped lower file with ENODEV.
		outerLower := mountTmpfsLayer(t, ctx, creds, vfsObj)
		writeLayerFile(t, ctx, creds, vfsObj, outerLower, "nested", lowerData, 0666)
		outerMerged := mountOverlay(t, ctx, creds, vfsObj, merged, outerLower)
		nfd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{
			Root: outerMerged, Start: outerMerged, Path: fspath.Parse("nested"),
		}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(nested): %v", err)
		}
		defer nfd.DecRef(ctx)
		if _, err := configureMMap(t, ctx, nfd, memmap.MMapOpts{Length: pageSize, Private: true, Perms: hostarch.Read, MaxPerms: hostarch.AnyAccess}); err != nil {
			t.Fatalf("ConfigureMMap(nested lower): %v", err)
		}
		if err := touchFile(ctx, creds, vfsObj, outerMerged, "nested"); !linuxerr.Equals(linuxerr.ENODEV, err) {
			t.Fatalf("touchFile(nested per-FD upper) = %v, want ENODEV", err)
		}

		// Conversely, a disable_file_handle_sharing lower layer (e.g. NFS/FUSE
		// rootfs) with a tmpfs upper layer pins the lower MappingIdentity
		// across FD closes and post-restore re-validation, releases it on
		// copy-up, and releases it on un-copied-up dentry destruction.
		lowerSrv, specialLower := mountGoferLayer(t, ctx, creds, vfsObj, "cache=fscache,disable_file_handle_sharing", true /* donateHostFD */)
		writeLayerFile(t, ctx, creds, vfsObj, specialLower, "bin", lowerData, 0755)
		writeLayerFile(t, ctx, creds, vfsObj, specialLower, "drop_only", lowerData, 0644)
		tmpUpper := mountTmpfsLayer(t, ctx, creds, vfsObj)
		tmpMerged := mountOverlay(t, ctx, creds, vfsObj, tmpUpper, specialLower)

		// First verify un-copied-up dentry destruction releases the pinned FD.
		dropPop := vfs.PathOperation{Root: tmpMerged, Start: tmpMerged, Path: fspath.Parse("drop_only")}
		dfd, err := vfsObj.OpenAt(ctx, creds, &dropPop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(drop_only): %v", err)
		}
		dopts := memmap.MMapOpts{Length: pageSize, Private: true, Perms: hostarch.Read, MaxPerms: hostarch.AnyAccess}
		if err := dfd.ConfigureMMap(ctx, &dopts); err != nil {
			dfd.DecRef(ctx)
			t.Fatalf("ConfigureMMap(drop_only): %v", err)
		}
		dopts.MappingIdentity.DecRef(ctx)
		dfd.DecRef(ctx)
		if got := lowerSrv.liveOpenFDs(); got != 0 {
			t.Fatalf("live lower LISAFS OpenFDs after un-copied-up dentry destroy = %d, want 0", got)
		}

		binPop := vfs.PathOperation{Root: tmpMerged, Start: tmpMerged, Path: fspath.Parse("bin")}
		bfd1, err := vfsObj.OpenAt(ctx, creds, &binPop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(bin #1): %v", err)
		}
		// Keep a second FD open so the overlay dentry stays cached when bfd1
		// and its mapping are released.
		bfd2, err := vfsObj.OpenAt(ctx, creds, &binPop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			bfd1.DecRef(ctx)
			t.Fatalf("OpenAt(bin #2): %v", err)
		}
		defer bfd2.DecRef(ctx)

		bopts1 := memmap.MMapOpts{Length: pageSize, Private: true, Perms: hostarch.ReadExecute, MaxPerms: hostarch.AnyAccess}
		if err := bfd1.ConfigureMMap(ctx, &bopts1); err != nil {
			bfd1.DecRef(ctx)
			t.Fatalf("ConfigureMMap(specialFileFD lower #1): %v", err)
		}
		if bopts1.SentryOwnedContent {
			bopts1.MappingIdentity.DecRef(ctx)
			bfd1.DecRef(ctx)
			t.Fatalf("SentryOwnedContent = true on gofer lower, want false")
		}
		if got := readTranslatedPage(t, ctx, bopts1.Mappable, pageSize); !bytes.Equal(got, lowerData) {
			bopts1.MappingIdentity.DecRef(ctx)
			bfd1.DecRef(ctx)
			t.Fatalf("translated page mismatch on specialFileFD lower #1")
		}
		// Release the first mapping and FD completely; the overlay dentry's
		// pinned lower MappingIdentity keeps the lower open FD alive.
		bopts1.MappingIdentity.DecRef(ctx)
		bfd1.DecRef(ctx)

		bopts2, err := configureMMap(t, ctx, bfd2, memmap.MMapOpts{Length: pageSize, Private: true, Perms: hostarch.ReadExecute, MaxPerms: hostarch.AnyAccess})
		if err != nil {
			t.Fatalf("ConfigureMMap(specialFileFD lower #2 after close): %v", err)
		}
		if got := readTranslatedPage(t, ctx, bopts2.Mappable, pageSize); !bytes.Equal(got, lowerData) {
			t.Fatalf("translated page mismatch on specialFileFD lower #2 after close")
		}

		// Copy-up to tmpfs releases the pinned lower FD immediately; bfd2's
		// cachedFD stays open until switched or closed.
		if err := touchFile(ctx, creds, vfsObj, tmpMerged, "bin"); err != nil {
			t.Fatalf("touchFile(bin -> tmpfs upper): %v", err)
		}
		if got := lowerSrv.liveOpenFDs(); got != 1 {
			t.Fatalf("live lower LISAFS OpenFDs after copy-up (with bfd2 open) = %d, want 1", got)
		}
		if got := readTranslatedPage(t, ctx, bopts2.Mappable, pageSize); !bytes.Equal(got, lowerData) {
			t.Fatalf("translated page mismatch after copy-up to tmpfs")
		}
		postOpts, err := configureMMap(t, ctx, bfd2, memmap.MMapOpts{Length: pageSize, Private: true, Perms: hostarch.Read, MaxPerms: hostarch.AnyAccess})
		if err != nil {
			t.Fatalf("ConfigureMMap(post-copy-up tmpfs): %v", err)
		}
		if !postOpts.SentryOwnedContent {
			t.Fatalf("SentryOwnedContent = false after copy-up to tmpfs upper, want true")
		}
		if _, err := bfd2.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_SIZE}); err != nil {
			t.Fatalf("bfd2.Stat after copy-up: %v", err)
		}
		if got := lowerSrv.liveOpenFDs(); got != 0 {
			t.Fatalf("live lower LISAFS OpenFDs after copy-up and FD switch = %d, want 0", got)
		}
	})

	t.Run("SentryOwnedContentOnTmpfsLayers", func(t *testing.T) {
		ctx, creds, vfsObj := newTestVFS(t)
		lower := mountTmpfsLayer(t, ctx, creds, vfsObj)
		writeLayerFile(t, ctx, creds, vfsObj, lower, "f", lowerData, 0644)

		// With a writable upper layer, a lower tmpfs file must not report
		// SentryOwnedContent because copy-up could switch to a non-sentry-owned
		// upper (such as a host-FD gofer).
		_, goferUpper := mountGoferLayer(t, ctx, creds, vfsObj, "cache=fscache", true /* donateHostFD */)
		writableOverlay := mountOverlay(t, ctx, creds, vfsObj, goferUpper, lower)
		fd1, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{
			Root: writableOverlay, Start: writableOverlay, Path: fspath.Parse("f"),
		}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(writableOverlay): %v", err)
		}
		defer fd1.DecRef(ctx)
		opts1, err := configureMMap(t, ctx, fd1, memmap.MMapOpts{Length: pageSize, Private: true, Perms: hostarch.Read, MaxPerms: hostarch.AnyAccess})
		if err != nil {
			t.Fatalf("ConfigureMMap(writableOverlay lower): %v", err)
		}
		if opts1.SentryOwnedContent {
			t.Fatalf("SentryOwnedContent = true on lower tmpfs with writable upper, want false")
		}

		// With no upper layer, a tmpfs lower file reports SentryOwnedContent on
		// both initial and cached ConfigureMMap calls.
		lower2 := mountTmpfsLayer(t, ctx, creds, vfsObj)
		roOverlay := mountOverlay(t, ctx, creds, vfsObj, vfs.VirtualDentry{}, lower, lower2)
		fd2, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{
			Root: roOverlay, Start: roOverlay, Path: fspath.Parse("f"),
		}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(roOverlay): %v", err)
		}
		defer fd2.DecRef(ctx)
		for i := range 2 {
			roOpts, err := configureMMap(t, ctx, fd2, memmap.MMapOpts{Length: pageSize, Private: true, Perms: hostarch.Read, MaxPerms: hostarch.AnyAccess})
			if err != nil {
				t.Fatalf("ConfigureMMap(roOverlay #%d): %v", i, err)
			}
			if !roOpts.SentryOwnedContent {
				t.Fatalf("SentryOwnedContent = false on read-only tmpfs overlay call #%d, want true", i)
			}
		}
	})

	t.Run("LandlockCreatorDeniesUpperRead", func(t *testing.T) {
		ctx, creds, vfsObj := newTestVFS(t)
		lower := mountTmpfsLayer(t, ctx, creds, vfsObj)
		srv, upper := mountGoferLayer(t, ctx, creds, vfsObj, "cache=fscache", false /* donateHostFD */)
		writeLayerFile(t, ctx, creds, vfsObj, lower, "file", lowerData, 0644)

		// Restrict the overlay creator's Landlock domain to read-only on lower
		// and write-only (no read) on upper.
		const kRW = linux.LANDLOCK_ACCESS_FS_READ_FILE | linux.LANDLOCK_ACCESS_FS_WRITE_FILE
		ruleset := vfsObj.NewLandlockRuleset(kRW)
		defer ruleset.Release(ctx)
		lowerObj, err := lower.Mount().Filesystem().LandlockObject(lower.Dentry())
		if err != nil {
			t.Fatalf("LandlockObject(lower): %v", err)
		}
		ruleset.AddRule(ctx, lowerObj, linux.LANDLOCK_ACCESS_FS_READ_FILE)
		upperObj, err := upper.Mount().Filesystem().LandlockObject(upper.Dentry())
		if err != nil {
			t.Fatalf("LandlockObject(upper): %v", err)
		}
		ruleset.AddRule(ctx, upperObj, linux.LANDLOCK_ACCESS_FS_WRITE_FILE)
		dom, err := vfs.StackLandlockDomain(nil, ruleset)
		if err != nil {
			t.Fatalf("StackLandlockDomain: %v", err)
		}
		defer dom.DecRef(ctx)

		creatorCreds := creds.Fork()
		creatorCreds.LandlockDomain = dom
		creatorCtx := auth.ContextWithCredentials(ctx, creatorCreds)
		merged := mountOverlay(t, creatorCtx, creatorCreds, vfsObj, upper, lower)

		pop := vfs.PathOperation{Root: merged, Start: merged, Path: fspath.Parse("file")}
		rfd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(O_RDONLY): %v", err)
		}
		defer rfd.DecRef(ctx)
		roOpts, err := configureMMap(t, ctx, rfd, memmap.MMapOpts{
			Length:   pageSize,
			Private:  false,
			Perms:    hostarch.Read,
			MaxPerms: hostarch.ReadExecute,
		})
		if err != nil {
			t.Fatalf("ConfigureMMap(lower): %v", err)
		}

		// Copy-up must open the upper file O_WRONLY (not O_RDWR) and keep the
		// pre-copy-up mapping backed by lower.
		wfd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_WRONLY})
		if err != nil {
			t.Fatalf("OpenAt(O_WRONLY): %v", err)
		}
		if n, err := wfd.Write(ctx, usermem.BytesIOSequence(upperData), vfs.WriteOptions{}); err != nil || uint64(n) != pageSize {
			wfd.DecRef(ctx)
			t.Fatalf("Write() = (%d, %v), want (%d, nil)", n, err, pageSize)
		}
		wfd.DecRef(ctx)

		if got, want := srv.gotCreateFlags(), []uint32{linux.O_WRONLY}; !slices.Equal(got, want) {
			t.Fatalf("upper OpenCreate flags = %v, want %v", got, want)
		}
		if got := readTranslatedPage(t, ctx, roOpts.Mappable, pageSize); !bytes.Equal(got, lowerData) {
			t.Fatalf("pre-copy-up mapping exposed upper writes despite creatorLandlock")
		}
		if _, err := configureMMap(t, ctx, rfd, memmap.MMapOpts{
			Length:   pageSize,
			Private:  false,
			Perms:    hostarch.Read,
			MaxPerms: hostarch.ReadExecute,
		}); !linuxerr.Equals(linuxerr.EACCES, err) {
			t.Fatalf("post-copy-up ConfigureMMap() = %v, want EACCES", err)
		}
	})
}
