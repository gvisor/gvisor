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

package ext4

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
	ext4pkg "gvisor.dev/gvisor/pkg/ext4"
	"gvisor.dev/gvisor/pkg/ext4/ext4test"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

const implementedVFSCaps = ext4test.CapFormat |
	ext4test.CapRead |
	ext4test.CapJBD2Replay |
	ext4test.CapVFSRead

type vfsExt4Backend struct{}

func (*vfsExt4Backend) Name() string {
	return "pkg/sentry/fsimpl/ext4"
}

func (*vfsExt4Backend) Caps() ext4test.Capability {
	return implementedVFSCaps
}

func (*vfsExt4Backend) Format(_ *testing.T, imgPath string, sizeBytes uint64) error {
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

func (*vfsExt4Backend) ExecOps(*testing.T, string, ext4test.MountOptions, []ext4test.Op) (ext4test.ExecResult, error) {
	return ext4test.ExecResult{}, ext4test.ErrNotImplemented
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

	ctx := contexttest.Context(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		_ = unix.Close(ifd)
		mf.Destroy()
		return nil, err
	}
	vfsObj.MustRegisterFilesystemType(Name, &FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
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

func (*vfsExt4Backend) Snapshot(t *testing.T, imgPath string, opts ext4test.MountOptions) (*ext4test.TreeSnapshot, error) {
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
			Type:  vfsTypeName(st.Mode & linux.S_IFMT),
			Mode:  uint32(st.Mode & 0o7777),
			Nlink: uint64(st.Nlink),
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

func TestVFSCompatibilitySuite(t *testing.T) {
	runner := &ext4test.SuiteRunner{
		Impl:         &vfsExt4Backend{},
		ExpectedCaps: implementedVFSCaps,
	}
	runner.RunAll(t)
}
