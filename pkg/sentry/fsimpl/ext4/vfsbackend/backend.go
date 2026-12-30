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

// Package vfsbackend adapts pkg/sentry/fsimpl/ext4 to the ext4test.Backend
// interface.
package vfsbackend

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	gerrors "gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	ext4pkg "gvisor.dev/gvisor/pkg/ext4"
	"gvisor.dev/gvisor/pkg/ext4/ext4test"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	ext4fs "gvisor.dev/gvisor/pkg/sentry/fsimpl/ext4"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
)

// ImplementedCaps lists the ext4test capabilities supported by
// pkg/sentry/fsimpl/ext4.
const ImplementedCaps = ext4test.CapFormat |
	ext4test.CapRead |
	ext4test.CapJBD2Replay |
	ext4test.CapJBD2Commit |
	ext4test.CapWriteInode |
	ext4test.CapAlloc |
	ext4test.CapExtentWrite |
	ext4test.CapTruncateOrphan |
	ext4test.CapDirLinear |
	ext4test.CapNamespace |
	ext4test.CapXattr |
	ext4test.CapHTreeRead |
	ext4test.CapHTreeWrite |
	ext4test.CapVFSRead |
	ext4test.CapVFSWrite |
	ext4test.CapSaveRestore

// Backend implements ext4test.Backend for pkg/sentry/fsimpl/ext4.
type Backend struct{}

// New returns a new pkg/sentry/fsimpl/ext4 compatibility test backend.
func New() *Backend {
	return &Backend{}
}

func (*Backend) Name() string {
	return "pkg/sentry/fsimpl/ext4"
}

func (*Backend) Caps() ext4test.Capability {
	return ImplementedCaps
}

func (*Backend) Format(_ *testing.T, imgPath string, sizeBytes uint64) error {
	f, err := os.OpenFile(imgPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	err = ext4pkg.FormatFile(f, ext4pkg.FormatOptions{SizeBytes: sizeBytes})
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

func (*Backend) ExecOps(t *testing.T, imgPath string, opts ext4test.MountOptions, ops []ext4test.Op) (ext4test.ExecResult, error) {
	h, err := mountVFSImage(t, imgPath, opts)
	if err != nil {
		return ext4test.ExecResult{}, err
	}
	closed := false
	defer closeVFSIfOpen(h, &closed)

	var res ext4test.ExecResult
	res.Results = make([]ext4test.OpResult, len(ops))
	var held []*vfs.FileDescription
	defer releaseVFSFiles(h.ctx, &held)

	for i, op := range ops {
		var opErr error
		if op.Kind == ext4test.OpOpenUnlinkKeep {
			var fd *vfs.FileDescription
			fd, opErr = execVFSOpenUnlinkKeep(h, op)
			if fd != nil {
				held = append(held, fd)
			}
		} else {
			opErr = execOpOnVFS(h, op)
		}
		res.Results[i] = ext4test.OpResult{
			Index: i,
			Errno: vfsErrToErrno(opErr),
		}
		if op.Kind == ext4test.OpDurabilityMarker {
			res.DurableMarkers = append(res.DurableMarkers, op.Name)
		}
	}

	snap, snapErr := snapshotVFS(h)
	res.Snapshot = snap
	if opts.CaptureDirtyJournal {
		dirtyBytes, readErr := os.ReadFile(imgPath)
		releaseVFSFiles(h.ctx, &held)
		held = nil
		h.close()
		closed = true
		if readErr != nil {
			return res, readErr
		}
		if writeErr := os.WriteFile(imgPath, dirtyBytes, 0o600); writeErr != nil {
			return res, writeErr
		}
	}
	return res, snapErr
}

type vfsDAGExecutor struct {
	h    *vfsMountHandle
	mu   sync.Mutex
	held []*vfs.FileDescription
}

func (e *vfsDAGExecutor) ExecOp(op ext4test.Op) (int, error) {
	if op.Kind == ext4test.OpOpenUnlinkKeep {
		fd, opErr := execVFSOpenUnlinkKeep(e.h, op)
		if fd != nil {
			e.mu.Lock()
			e.held = append(e.held, fd)
			e.mu.Unlock()
		}
		return vfsErrToErrno(opErr), nil
	}
	return vfsErrToErrno(execOpOnVFS(e.h, op)), nil
}

func (e *vfsDAGExecutor) releaseHeld() {
	e.mu.Lock()
	defer e.mu.Unlock()
	releaseVFSFiles(e.h.ctx, &e.held)
}

// ExecDAG implements ext4test.DAGBackend.ExecDAG.
func (*Backend) ExecDAG(t *testing.T, imgPath string, opts ext4test.MountOptions, dag ext4test.OpDAG) (ext4test.DAGResult, error) {
	h, err := mountVFSImage(t, imgPath, opts)
	if err != nil {
		return ext4test.DAGResult{}, err
	}
	closed := false
	defer closeVFSIfOpen(h, &closed)

	exec := &vfsDAGExecutor{h: h}
	defer exec.releaseHeld()

	results, dagErr := ext4test.ExecDAG(dag, exec)
	snap, snapErr := snapshotVFS(h)
	res := ext4test.DAGResult{
		Results:  results,
		Snapshot: snap,
	}
	if opts.CaptureDirtyJournal {
		dirtyBytes, readErr := os.ReadFile(imgPath)
		exec.releaseHeld()
		h.close()
		closed = true
		if readErr != nil {
			return res, readErr
		}
		if writeErr := os.WriteFile(imgPath, dirtyBytes, 0o600); writeErr != nil {
			return res, writeErr
		}
	}
	if dagErr != nil {
		return res, dagErr
	}
	return res, snapErr
}

func closeVFSIfOpen(h *vfsMountHandle, closed *bool) {
	if !*closed {
		h.close()
	}
}

func releaseVFSFiles(ctx context.Context, files *[]*vfs.FileDescription) {
	for _, fd := range *files {
		fd.DecRef(ctx)
	}
}

func execVFSOpenUnlinkKeep(h *vfsMountHandle, op ext4test.Op) (*vfs.FileDescription, error) {
	fd, err := h.vfsObj.OpenAt(h.mctx, h.creds, h.popFollow(op.Path), &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_TRUNC,
		Mode:  0o644,
	})
	if err != nil {
		return nil, err
	}
	if len(op.Data) > 0 {
		if _, err := fd.Write(h.mctx, usermem.BytesIOSequence(op.Data), vfs.WriteOptions{}); err != nil {
			fd.DecRef(h.ctx)
			return nil, err
		}
	}
	if err := h.vfsObj.UnlinkAt(h.mctx, h.creds, h.pop(op.Path)); err != nil {
		fd.DecRef(h.ctx)
		return nil, err
	}
	return fd, nil
}

func execOpOnVFS(h *vfsMountHandle, op ext4test.Op) error {
	switch op.Kind {
	case ext4test.OpWriteFile:
		flags := uint32(linux.O_RDWR)
		if op.Create {
			flags |= linux.O_CREAT
		}
		if op.Trunc {
			flags |= linux.O_TRUNC
		}
		mode := linux.FileMode(op.Mode)
		if mode == 0 {
			mode = 0o644
		}
		fd, err := h.vfsObj.OpenAt(h.mctx, h.creds, h.popFollow(op.Path), &vfs.OpenOptions{Flags: flags, Mode: mode})
		if err != nil {
			return err
		}
		defer fd.DecRef(h.ctx)
		if len(op.Data) == 0 {
			return nil
		}
		_, err = fd.PWrite(h.mctx, usermem.BytesIOSequence(op.Data), op.Offset, vfs.WriteOptions{})
		return err

	case ext4test.OpReadFile:
		fd, err := h.vfsObj.OpenAt(h.mctx, h.creds, h.popFollow(op.Path), &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			return err
		}
		defer fd.DecRef(h.ctx)
		length := op.Length
		if length <= 0 {
			length = 4096
		}
		buf := make([]byte, length)
		_, err = fd.PRead(h.mctx, usermem.BytesIOSequence(buf), op.Offset, vfs.ReadOptions{})
		if err == io.EOF {
			return nil
		}
		return err

	case ext4test.OpTruncate:
		return h.vfsObj.SetStatAt(h.mctx, h.creds, h.popFollow(op.Path), &vfs.SetStatOptions{
			Stat: linux.Statx{
				Mask: linux.STATX_SIZE,
				Size: uint64(op.Length),
			},
		})

	case ext4test.OpMkdir:
		mode := linux.FileMode(op.Mode)
		if mode == 0 {
			mode = 0o755
		}
		return h.vfsObj.MkdirAt(h.mctx, h.creds, h.pop(op.Path), &vfs.MkdirOptions{Mode: mode})

	case ext4test.OpRmdir:
		return h.vfsObj.RmdirAt(h.mctx, h.creds, h.pop(op.Path))

	case ext4test.OpUnlink:
		return h.vfsObj.UnlinkAt(h.mctx, h.creds, h.pop(op.Path))

	case ext4test.OpRename:
		return h.vfsObj.RenameAt(h.mctx, h.creds, h.pop(op.Path), h.pop(op.NewPath), &vfs.RenameOptions{Flags: op.Flags})

	case ext4test.OpLink:
		return h.vfsObj.LinkAt(h.mctx, h.creds, h.pop(op.Path), h.pop(op.NewPath))

	case ext4test.OpSymlink:
		return h.vfsObj.SymlinkAt(h.mctx, h.creds, h.pop(op.Path), op.Target)

	case ext4test.OpSetXattr:
		return h.vfsObj.SetXattrAt(h.mctx, h.creds, h.pop(op.Path), &vfs.SetXattrOptions{
			Name:  op.Name,
			Value: string(op.Data),
			Flags: op.Flags,
		})

	case ext4test.OpRemoveXattr:
		return h.vfsObj.RemoveXattrAt(h.mctx, h.creds, h.pop(op.Path), op.Name)

	case ext4test.OpChmod:
		return h.vfsObj.SetStatAt(h.mctx, h.creds, h.popFollow(op.Path), &vfs.SetStatOptions{
			Stat: linux.Statx{
				Mask: linux.STATX_MODE,
				Mode: uint16(op.Mode & 0o7777),
			},
		})

	case ext4test.OpFsync, ext4test.OpSyncFS:
		fd, err := h.vfsObj.OpenAt(h.mctx, h.creds, h.popFollow(op.Path), &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			return err
		}
		defer fd.DecRef(h.ctx)
		return fd.Sync(h.mctx)

	case ext4test.OpMmapWrite:
		return execVFSMmapWrite(h, op)

	case ext4test.OpFillBlocks:
		return execVFSFillBlocks(h, op)

	case ext4test.OpFillInodes:
		return execVFSFillInodes(h, op)

	case ext4test.OpDurabilityMarker:
		return nil

	default:
		return linuxerr.EOPNOTSUPP
	}
}

func execVFSFillBlocks(h *vfsMountHandle, op ext4test.Op) error {
	stfs, err := h.vfsObj.StatFSAt(h.mctx, h.creds, h.pop(""))
	if err != nil {
		return err
	}
	bs := uint64(stfs.BlockSize)
	if bs == 0 {
		bs = 4096
	}
	leaveFree := uint64(0)
	if op.Length > 0 {
		leaveFree = uint64(op.Length)
	}
	targetBlocks := uint64(0)
	if stfs.BlocksFree > leaveFree {
		targetBlocks = stfs.BlocksFree - leaveFree
	}
	if leaveFree == 0 {
		targetBlocks += 64
	}
	fd, err := h.vfsObj.OpenAt(h.mctx, h.creds, h.popFollow(op.Path), &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_TRUNC,
		Mode:  0o644,
	})
	if err != nil {
		return err
	}
	defer fd.DecRef(h.ctx)

	chunkBytes := 64 * bs
	chunk := make([]byte, chunkBytes)
	for i := range chunk {
		chunk[i] = 'B'
	}
	rem := targetBlocks * bs
	var off int64
	for rem > 0 {
		toWrite := chunkBytes
		if rem < toWrite {
			toWrite = rem
		}
		n, err := fd.PWrite(h.mctx, usermem.BytesIOSequence(chunk[:toWrite]), off, vfs.WriteOptions{})
		if err != nil {
			return err
		}
		if n == 0 {
			return linuxerr.ENOSPC
		}
		off += n
		rem -= uint64(n)
	}
	return nil
}

func execVFSFillInodes(h *vfsMountHandle, op ext4test.Op) error {
	clean := strings.Trim(op.Path, "/")
	if clean != "" && clean != "." {
		cur := ""
		for _, part := range strings.Split(clean, "/") {
			if part == "" || part == "." {
				continue
			}
			if cur == "" {
				cur = part
			} else {
				cur = cur + "/" + part
			}
			if err := h.vfsObj.MkdirAt(h.mctx, h.creds, h.pop(cur), &vfs.MkdirOptions{Mode: 0o755}); err != nil && !linuxerr.Equals(linuxerr.EEXIST, err) {
				return err
			}
		}
	}
	stfs, err := h.vfsObj.StatFSAt(h.mctx, h.creds, h.pop(""))
	if err != nil {
		return err
	}
	leaveFree := uint64(0)
	if op.Length > 0 {
		leaveFree = uint64(op.Length)
	}
	target := uint64(0)
	if stfs.FilesFree > leaveFree {
		target = stfs.FilesFree - leaveFree
	}
	if leaveFree == 0 {
		target += 16
	}
	for i := uint64(0); i < target; i++ {
		name := fmt.Sprintf("i_%06d", i)
		if clean != "" && clean != "." {
			name = clean + "/" + name
		}
		fd, err := h.vfsObj.OpenAt(h.mctx, h.creds, h.pop(name), &vfs.OpenOptions{
			Flags: linux.O_WRONLY | linux.O_CREAT | linux.O_EXCL,
			Mode:  0o644,
		})
		if err != nil {
			return err
		}
		fd.DecRef(h.ctx)
	}
	return nil
}

func vfsErrToErrno(err error) int {
	if err == nil {
		return 0
	}
	var ge *gerrors.Error
	if errors.As(err, &ge) {
		return int(linuxerr.ToUnix(ge))
	}
	return int(unix.EIO)
}

type vfsMountHandle struct {
	ctx    context.Context
	mctx   context.Context
	creds  *auth.Credentials
	vfsObj *vfs.VirtualFilesystem
	mntns  *vfs.MountNamespace
	rootVD vfs.VirtualDentry
	mf     *pgalloc.MemoryFile
}

func mountVFSImage(t *testing.T, imgPath string, opts ext4test.MountOptions) (*vfsMountHandle, error) {
	t.Helper()
	flags := os.O_RDWR
	if opts.ReadOnly {
		flags = os.O_RDONLY
	}
	f, err := os.OpenFile(imgPath, flags, 0)
	if err != nil {
		return nil, err
	}
	ifd, err := unix.Dup(int(f.Fd()))
	_ = f.Close()
	if err != nil {
		return nil, err
	}

	mopts := fmt.Sprintf("ifd=%d", ifd)
	if opts.ReadOnly {
		mopts += ",ro"
	}
	if opts.BatchedCommit {
		mopts += ",commit=batched"
	} else {
		mopts += ",commit=perop"
	}
	if opts.FsyncBarriers {
		mopts += ",sync=fsync"
	} else {
		mopts += ",sync=nofsync"
	}

	ctx := contexttest.RootContext(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	creds := auth.CredentialsFromContext(ctx)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		_ = unix.Close(ifd)
		mf.Destroy()
		return nil, err
	}
	vfsObj.MustRegisterFilesystemType(ext4fs.Name, &ext4fs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", ext4fs.Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data:          mopts,
			InternalMount: true,
		},
	}, nil)
	if err != nil {
		vfsObj.Release(ctx)
		mf.Destroy()
		// Verify translateError ensures every VFS mount error is a canonical *errors.Error.
		var ge *gerrors.Error
		if !errors.As(err, &ge) {
			t.Errorf("VFS mount returned non-linuxerr error (%T): %v", err, err)
		}
		return nil, err
	}
	rootVD := mntns.Root(ctx)
	return &vfsMountHandle{
		ctx:    ctx,
		mctx:   vfs.WithMountNamespace(ctx, mntns),
		creds:  creds,
		vfsObj: vfsObj,
		mntns:  mntns,
		rootVD: rootVD,
		mf:     mf,
	}, nil
}

func (h *vfsMountHandle) close() {
	h.rootVD.DecRef(h.ctx)
	h.mntns.DecRef(h.ctx)
	h.vfsObj.Release(h.ctx)
	h.mf.Destroy()
}

func (h *vfsMountHandle) pop(rel string) *vfs.PathOperation {
	p := "/" + strings.TrimPrefix(rel, "/")
	return &vfs.PathOperation{
		Root:  h.rootVD,
		Start: h.rootVD,
		Path:  fspath.Parse(p),
	}
}

func (h *vfsMountHandle) popFollow(rel string) *vfs.PathOperation {
	pop := h.pop(rel)
	pop.FollowFinalSymlink = true
	return pop
}

func (*Backend) Snapshot(t *testing.T, imgPath string, opts ext4test.MountOptions) (*ext4test.TreeSnapshot, error) {
	h, err := mountVFSImage(t, imgPath, opts)
	if err != nil {
		return nil, err
	}
	defer h.close()
	return snapshotVFS(h)
}

type vfsWalkEntry struct {
	rel  string
	ino  uint64
	snap ext4test.EntrySnapshot
}

type vfsWalkSlice []vfsWalkEntry

func (s vfsWalkSlice) Len() int           { return len(s) }
func (s vfsWalkSlice) Less(i, j int) bool { return s[i].rel < s[j].rel }
func (s vfsWalkSlice) Swap(i, j int)      { s[i], s[j] = s[j], s[i] }

type vfsDirentCollector struct {
	names []string
}

func (c *vfsDirentCollector) Handle(d vfs.Dirent) error {
	if d.Name != "." && d.Name != ".." {
		c.names = append(c.names, d.Name)
	}
	return nil
}

func snapshotVFS(h *vfsMountHandle) (*ext4test.TreeSnapshot, error) {
	var collected []vfsWalkEntry
	if err := walkVFSDir(h, "", &collected); err != nil {
		return nil, err
	}
	sort.Sort(vfsWalkSlice(collected))

	counts := make(map[uint64]int, len(collected))
	for _, e := range collected {
		if e.snap.Type != "dir" {
			counts[e.ino]++
		}
	}
	groups := make(map[uint64]int)
	nextGroup := 1
	out := &ext4test.TreeSnapshot{Entries: make(map[string]ext4test.EntrySnapshot, len(collected))}
	if stfs, err := h.vfsObj.StatFSAt(h.mctx, h.creds, h.pop("")); err == nil && stfs.Blocks > 0 {
		out.BlockSize = uint64(stfs.BlockSize)
		out.TotalBlocks = stfs.Blocks
		out.FreeBlocks = stfs.BlocksFree
		if stfs.Blocks >= stfs.BlocksFree {
			out.UsedBlocks = stfs.Blocks - stfs.BlocksFree
		}
	}
	for _, e := range collected {
		if e.snap.Type != "dir" && counts[e.ino] > 1 {
			gid, ok := groups[e.ino]
			if !ok {
				gid = nextGroup
				nextGroup++
				groups[e.ino] = gid
			}
			e.snap.HardlinkGroup = gid
		}
		out.Entries[e.rel] = e.snap
	}
	return out, nil
}

func walkVFSDir(h *vfsMountHandle, prefix string, out *[]vfsWalkEntry) error {
	fd, err := h.vfsObj.OpenAt(h.mctx, h.creds, h.pop(prefix), &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
	if err != nil {
		return err
	}
	col := &vfsDirentCollector{}
	iterErr := fd.IterDirents(h.mctx, col)
	fd.DecRef(h.ctx)
	if iterErr != nil {
		return iterErr
	}
	sort.Strings(col.names)

	for _, name := range col.names {
		rel := name
		if prefix != "" {
			rel = prefix + "/" + name
		}
		if rel == "lost+found" {
			continue
		}
		st, err := h.vfsObj.StatAt(h.mctx, h.creds, h.pop(rel), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if err != nil {
			return fmt.Errorf("StatAt(%s): %w", rel, err)
		}
		es := ext4test.EntrySnapshot{
			Type:      vfsTypeName(st.Mode & linux.S_IFMT),
			Mode:      uint32(st.Mode & 0o7777),
			Nlink:     uint64(st.Nlink),
			RawIno:    st.Ino,
			MtimeSec:  st.Mtime.Sec,
			MtimeNsec: int32(st.Mtime.Nsec),
		}
		switch st.Mode & linux.S_IFMT {
		case linux.S_IFREG:
			es.Size = int64(st.Size)
			sum, err := hashVFSRegFile(h, rel)
			if err != nil {
				return fmt.Errorf("read %s: %w", rel, err)
			}
			es.SHA256 = sum
		case linux.S_IFLNK:
			target, err := h.vfsObj.ReadlinkAt(h.mctx, h.creds, h.pop(rel))
			if err != nil {
				return fmt.Errorf("ReadlinkAt(%s): %w", rel, err)
			}
			es.SymlinkTarget = target
		case linux.S_IFDIR:
			if err := walkVFSDir(h, rel, out); err != nil {
				return err
			}
		}
		if names, err := h.vfsObj.ListXattrAt(h.mctx, h.creds, h.pop(rel), 0); err == nil && len(names) > 0 {
			xattrs := make(map[string]string)
			for _, xname := range names {
				if !strings.HasPrefix(xname, "user.") {
					continue
				}
				val, err := h.vfsObj.GetXattrAt(h.mctx, h.creds, h.pop(rel), &vfs.GetXattrOptions{Name: xname, Size: 65536})
				if err != nil {
					return fmt.Errorf("GetXattrAt(%s, %s): %w", rel, xname, err)
				}
				xattrs[xname] = hex.EncodeToString([]byte(val))
			}
			if len(xattrs) > 0 {
				es.Xattrs = xattrs
			}
		}
		*out = append(*out, vfsWalkEntry{rel: rel, ino: st.Ino, snap: es})
	}
	return nil
}

func hashVFSRegFile(h *vfsMountHandle, rel string) (string, error) {
	fd, err := h.vfsObj.OpenAt(h.mctx, h.creds, h.pop(rel), &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		return "", err
	}
	defer fd.DecRef(h.ctx)
	hasher := sha256.New()
	buf := make([]byte, 4096)
	for {
		n, err := fd.Read(h.mctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		if n > 0 {
			_, _ = hasher.Write(buf[:n])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func vfsTypeName(fmtBits uint16) string {
	switch fmtBits {
	case linux.S_IFREG:
		return "reg"
	case linux.S_IFDIR:
		return "dir"
	case linux.S_IFLNK:
		return "symlink"
	case linux.S_IFIFO:
		return "fifo"
	case linux.S_IFCHR:
		return "chr"
	case linux.S_IFBLK:
		return "blk"
	case linux.S_IFSOCK:
		return "sock"
	default:
		return fmt.Sprintf("unknown(0x%x)", fmtBits)
	}
}

func execVFSMmapWrite(h *vfsMountHandle, op ext4test.Op) error {
	if len(op.Data) == 0 {
		return nil
	}
	fd, err := h.vfsObj.OpenAt(h.mctx, h.creds, h.popFollow(op.Path), &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT,
		Mode:  0o644,
	})
	if err != nil {
		return err
	}
	defer fd.DecRef(h.ctx)

	end := op.Offset + int64(len(op.Data))
	st, err := fd.Stat(h.mctx, vfs.StatOptions{Mask: linux.STATX_SIZE})
	if err != nil {
		return err
	}
	if int64(st.Size) < end {
		if err := fd.SetStat(h.mctx, vfs.SetStatOptions{
			Stat: linux.Statx{
				Mask: linux.STATX_SIZE,
				Size: uint64(end),
			},
		}); err != nil {
			return err
		}
	}

	ps := uint64(hostarch.PageSize)
	mapStart := uint64(op.Offset) &^ (ps - 1)
	mapEnd := (uint64(end) + ps - 1) &^ (ps - 1)
	mopts := memmap.MMapOpts{
		Length:   mapEnd - mapStart,
		Offset:   mapStart,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	}
	if err := fd.ConfigureMMap(h.mctx, &mopts); err != nil {
		return err
	}
	if mopts.MappingIdentity != nil {
		defer mopts.MappingIdentity.DecRef(h.ctx)
	}
	mr := memmap.MappableRange{Start: mapStart, End: mapEnd}
	ts, err := mopts.Mappable.Translate(h.mctx, mr, mr, hostarch.ReadWrite)
	if err != nil {
		return err
	}
	dataStart := uint64(op.Offset)
	dataEnd := uint64(end)
	for _, seg := range ts {
		segStart := seg.Source.Start
		segEnd := seg.Source.End
		if segEnd <= dataStart || segStart >= dataEnd {
			continue
		}
		wStart := segStart
		if dataStart > wStart {
			wStart = dataStart
		}
		wEnd := segEnd
		if dataEnd < wEnd {
			wEnd = dataEnd
		}
		fr := memmap.FileRange{
			Start: seg.Offset + (wStart - segStart),
			End:   seg.Offset + (wEnd - segStart),
		}
		ims, err := seg.File.MapInternal(fr, hostarch.ReadWrite)
		if err != nil {
			return err
		}
		src := op.Data[wStart-dataStart : wEnd-dataStart]
		for !ims.IsEmpty() && len(src) > 0 {
			n := copy(ims.Head().ToSlice(), src)
			src = src[n:]
			ims = ims.DropFirst(n)
		}
	}
	if op.Msync {
		return fd.Sync(h.mctx)
	}
	return nil
}
