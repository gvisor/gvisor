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

package ext4_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
	gerrors "gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/ext4"
	"gvisor.dev/gvisor/pkg/ext4/ext4test"
)

const implementedCaps = ext4test.CapSuperblockCsum |
	ext4test.CapWireCodecs |
	ext4test.CapFormat |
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
	ext4test.CapHTreeWrite

type pkgExt4Backend struct{}

func (*pkgExt4Backend) Name() string {
	return "pkg/ext4"
}

func (*pkgExt4Backend) Caps() ext4test.Capability {
	return implementedCaps
}

func (*pkgExt4Backend) CRC32C(seed uint32, data []byte) uint32 {
	return ext4.RawCRC32C(seed, data)
}

func (*pkgExt4Backend) DXHash(version uint8, seed [4]uint32, name string) (uint32, uint32) {
	major, minor, err := ext4.DirHash(name, version, seed, 0)
	if err != nil {
		return 0, 0
	}
	return major, minor
}

func (*pkgExt4Backend) Format(_ *testing.T, imgPath string, sizeBytes uint64) error {
	f, err := os.OpenFile(imgPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	err = ext4.FormatFile(f, ext4.FormatOptions{SizeBytes: sizeBytes})
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

func (*pkgExt4Backend) FormatDevice(_ *testing.T, dev ext4.BlockDevice, sizeBytes uint64) error {
	return ext4.FormatDevice(dev, ext4.FormatOptions{SizeBytes: sizeBytes})
}

func openDeviceForTest(dev ext4.BlockDevice, opts ext4test.MountOptions) (*ext4.Image, error) {
	cm := ext4.CommitModePerOp
	if opts.BatchedCommit {
		cm = ext4.CommitModeBatched
	}
	sm := ext4.SyncModeNoFsync
	if opts.FsyncBarriers {
		sm = ext4.SyncModeFsync
	}
	openOpts := ext4.OpenOptions{
		ReadOnly:           opts.ReadOnly,
		CommitMode:         cm,
		SyncMode:           sm,
		SkipOrphanRecovery: opts.SkipOrphanRecovery,
	}
	if len(opts.ExpectedUUID) == 16 {
		var u [16]byte
		copy(u[:], opts.ExpectedUUID)
		openOpts.ExpectedUUID = &u
	}
	return ext4.OpenWithOptions(dev, openOpts)
}

func (b *pkgExt4Backend) ExecOps(t *testing.T, imgPath string, opts ext4test.MountOptions, ops []ext4test.Op) (ext4test.ExecResult, error) {
	flags := os.O_RDWR
	if opts.ReadOnly {
		flags = os.O_RDONLY
	}
	f, err := os.OpenFile(imgPath, flags, 0)
	if err != nil {
		return ext4test.ExecResult{}, err
	}
	dev, err := ext4.NewFileDevice(f)
	if err != nil {
		_ = f.Close()
		return ext4test.ExecResult{}, err
	}
	defer dev.Close()
	return b.ExecOpsOnDevice(t, dev, opts, ops)
}

func (*pkgExt4Backend) ExecOpsOnDevice(_ *testing.T, dev ext4.BlockDevice, opts ext4test.MountOptions, ops []ext4test.Op) (ext4test.ExecResult, error) {
	img, err := openDeviceForTest(dev, opts)
	if err != nil {
		return ext4test.ExecResult{}, err
	}

	var res ext4test.ExecResult
	res.Results = make([]ext4test.OpResult, len(ops))
	now := time.Unix(1700000000, 0)

	for i, op := range ops {
		now = now.Add(time.Millisecond)
		opErr := execOpOnImage(img, op, now)
		res.Results[i] = ext4test.OpResult{
			Index: i,
			Errno: imageErrToErrno(opErr),
		}
		if op.Kind == ext4test.OpDurabilityMarker {
			if md, ok := dev.(ext4test.MarkerDevice); ok {
				md.Mark(op.Name)
			}
			res.DurableMarkers = append(res.DurableMarkers, op.Name)
		}
	}

	snap, snapErr := snapshotImage(img)
	res.Snapshot = snap
	if opts.CaptureDirtyJournal {
		// Commit JBD2 without checkpointing to leave a realistic dirty journal.
		commitErr := img.Commit()
		if snapErr != nil {
			return res, snapErr
		}
		return res, commitErr
	}
	closeErr := img.Close()
	if snapErr != nil {
		return res, snapErr
	}
	return res, closeErr
}

func (b *pkgExt4Backend) Snapshot(t *testing.T, imgPath string, opts ext4test.MountOptions) (*ext4test.TreeSnapshot, error) {
	flags := os.O_RDWR
	if opts.ReadOnly {
		flags = os.O_RDONLY
	}
	f, err := os.OpenFile(imgPath, flags, 0)
	if err != nil {
		return nil, err
	}
	dev, err := ext4.NewFileDevice(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	defer dev.Close()
	return b.SnapshotDevice(t, dev, opts)
}

func (*pkgExt4Backend) SnapshotDevice(_ *testing.T, dev ext4.BlockDevice, opts ext4test.MountOptions) (*ext4test.TreeSnapshot, error) {
	img, err := openDeviceForTest(dev, opts)
	if err != nil {
		return nil, err
	}
	snap, snapErr := snapshotImage(img)
	closeErr := img.Close()
	if snapErr != nil {
		return nil, snapErr
	}
	return snap, closeErr
}

func splitParentBase(rel string) (string, string) {
	clean := strings.TrimPrefix(path.Clean("/"+rel), "/")
	if clean == "" || clean == "." {
		return "", ""
	}
	dir, base := path.Split(clean)
	return strings.TrimSuffix(dir, "/"), base
}

func resolvePathIno(img *ext4.Image, rel string) (uint32, error) {
	clean := strings.TrimPrefix(path.Clean("/"+rel), "/")
	if clean == "" || clean == "." {
		return ext4abi.RootIno, nil
	}
	cur := uint32(ext4abi.RootIno)
	for _, part := range strings.Split(clean, "/") {
		if part == "" || part == "." {
			continue
		}
		de, err := img.Lookup(cur, part)
		if err != nil {
			return 0, err
		}
		cur = de.Ino
	}
	return cur, nil
}

type chmodApplier struct {
	mode uint16
	now  time.Time
}

func (c *chmodApplier) apply(di *ext4.DiskInode) error {
	di.Mode = (di.Mode & unix.S_IFMT) | (c.mode & 0o7777)
	di.Ctime = c.now
	return nil
}

func execOpOnImage(img *ext4.Image, op ext4test.Op, now time.Time) error {
	switch op.Kind {
	case ext4test.OpWriteFile:
		parentRel, base := splitParentBase(op.Path)
		parentIno, err := resolvePathIno(img, parentRel)
		if err != nil {
			return err
		}
		de, err := img.Lookup(parentIno, base)
		var ino uint32
		if err != nil {
			if !linuxerr.Equals(linuxerr.ENOENT, err) || !op.Create {
				return err
			}
			mode := uint16(op.Mode)
			if mode == 0 {
				mode = 0o644
			}
			di, _, err := img.CreateRegularFile(parentIno, base, mode, 0, 0, now)
			if err != nil {
				return err
			}
			ino = di.Ino
		} else {
			ino = de.Ino
			if op.Trunc {
				if err := img.Truncate(ino, 0, now); err != nil {
					return err
				}
			}
		}
		if len(op.Data) == 0 {
			return nil
		}
		_, err = img.WriteData(ino, uint64(op.Offset), op.Data, now)
		return err

	case ext4test.OpReadFile:
		ino, err := resolvePathIno(img, op.Path)
		if err != nil {
			return err
		}
		length := op.Length
		if length <= 0 {
			length = 4096
		}
		buf := make([]byte, length)
		_, err = img.ReadData(ino, uint64(op.Offset), buf)
		return err

	case ext4test.OpTruncate:
		ino, err := resolvePathIno(img, op.Path)
		if err != nil {
			return err
		}
		return img.Truncate(ino, uint64(op.Length), now)

	case ext4test.OpMkdir:
		parentRel, base := splitParentBase(op.Path)
		parentIno, err := resolvePathIno(img, parentRel)
		if err != nil {
			return err
		}
		mode := uint16(op.Mode)
		if mode == 0 {
			mode = 0o755
		}
		_, _, err = img.CreateDir(parentIno, base, mode, 0, 0, now)
		return err

	case ext4test.OpRmdir:
		parentRel, base := splitParentBase(op.Path)
		parentIno, err := resolvePathIno(img, parentRel)
		if err != nil {
			return err
		}
		_, _, err = img.RemoveDir(parentIno, base, true /* freeIfZero */, now)
		return err

	case ext4test.OpUnlink:
		parentRel, base := splitParentBase(op.Path)
		parentIno, err := resolvePathIno(img, parentRel)
		if err != nil {
			return err
		}
		_, _, _, err = img.Unlink(parentIno, base, true /* freeIfZero */, now)
		return err

	case ext4test.OpRename:
		oldParentRel, oldBase := splitParentBase(op.Path)
		newParentRel, newBase := splitParentBase(op.NewPath)
		oldParentIno, err := resolvePathIno(img, oldParentRel)
		if err != nil {
			return err
		}
		newParentIno, err := resolvePathIno(img, newParentRel)
		if err != nil {
			return err
		}
		if op.Flags&unix.RENAME_EXCHANGE != 0 {
			return img.Exchange(oldParentIno, oldBase, newParentIno, newBase, now)
		}
		if op.Flags&unix.RENAME_NOREPLACE != 0 {
			if _, err := img.Lookup(newParentIno, newBase); err == nil {
				return linuxerr.EEXIST
			}
		}
		_, _, err = img.Rename(oldParentIno, oldBase, newParentIno, newBase, true /* freeReplacedIfZero */, now)
		return err

	case ext4test.OpLink:
		targetIno, err := resolvePathIno(img, op.Path)
		if err != nil {
			return err
		}
		newParentRel, newBase := splitParentBase(op.NewPath)
		newParentIno, err := resolvePathIno(img, newParentRel)
		if err != nil {
			return err
		}
		_, _, err = img.Link(newParentIno, newBase, targetIno, now)
		return err

	case ext4test.OpSymlink:
		parentRel, base := splitParentBase(op.Path)
		parentIno, err := resolvePathIno(img, parentRel)
		if err != nil {
			return err
		}
		_, _, err = img.CreateSymlink(parentIno, base, op.Target, 0, 0, now)
		return err

	case ext4test.OpSetXattr:
		ino, err := resolvePathIno(img, op.Path)
		if err != nil {
			return err
		}
		return img.SetXattr(ino, op.Name, string(op.Data), op.Flags, now)

	case ext4test.OpRemoveXattr:
		ino, err := resolvePathIno(img, op.Path)
		if err != nil {
			return err
		}
		return img.RemoveXattr(ino, op.Name, now)

	case ext4test.OpChmod:
		ino, err := resolvePathIno(img, op.Path)
		if err != nil {
			return err
		}
		ap := &chmodApplier{mode: uint16(op.Mode), now: now}
		_, err = img.UpdateInode(ino, ap.apply)
		return err

	case ext4test.OpFsync:
		return img.Commit()

	case ext4test.OpSyncFS:
		return img.Sync()

	case ext4test.OpOpenUnlinkKeep:
		parentRel, base := splitParentBase(op.Path)
		parentIno, err := resolvePathIno(img, parentRel)
		if err != nil {
			return err
		}
		di, _, err := img.CreateRegularFile(parentIno, base, 0o644, 0, 0, now)
		if err != nil {
			return err
		}
		if len(op.Data) > 0 {
			if _, err := img.WriteData(di.Ino, 0, op.Data, now); err != nil {
				return err
			}
		}
		_, _, _, err = img.Unlink(parentIno, base, false /* freeIfZero -> stays on orphan list */, now)
		return err

	case ext4test.OpDurabilityMarker:
		return nil

	default:
		return linuxerr.EOPNOTSUPP
	}
}

func imageErrToErrno(err error) int {
	if err == nil {
		return 0
	}
	var ge *gerrors.Error
	if errors.As(err, &ge) {
		return int(linuxerr.ToUnix(ge))
	}
	var uerrno unix.Errno
	if errors.As(err, &uerrno) {
		return int(uerrno)
	}
	var serno syscall.Errno
	if errors.As(err, &serno) {
		return int(serno)
	}
	return int(unix.EIO)
}

type imgWalkEntry struct {
	rel  string
	ino  uint32
	snap ext4test.EntrySnapshot
}

type imgWalkSlice []imgWalkEntry

func (s imgWalkSlice) Len() int           { return len(s) }
func (s imgWalkSlice) Less(i, j int) bool { return s[i].rel < s[j].rel }
func (s imgWalkSlice) Swap(i, j int)      { s[i], s[j] = s[j], s[i] }

func snapshotImage(img *ext4.Image) (*ext4test.TreeSnapshot, error) {
	var collected []imgWalkEntry
	if err := walkImageDir(img, ext4abi.RootIno, "", &collected); err != nil {
		return nil, err
	}
	sort.Sort(imgWalkSlice(collected))

	counts := make(map[uint32]int, len(collected))
	for _, e := range collected {
		if e.snap.Type != "dir" {
			counts[e.ino]++
		}
	}
	groups := make(map[uint32]int)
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

func walkImageDir(img *ext4.Image, dirIno uint32, prefix string, out *[]imgWalkEntry) error {
	entries, err := img.ReadDir(dirIno)
	if err != nil {
		return err
	}
	for _, de := range entries {
		if de.Name == "." || de.Name == ".." {
			continue
		}
		rel := de.Name
		if prefix != "" {
			rel = prefix + "/" + de.Name
		}
		if rel == "lost+found" {
			continue
		}
		di, err := img.ReadInode(de.Ino)
		if err != nil {
			return fmt.Errorf("ReadInode(%d, %s): %w", de.Ino, rel, err)
		}
		es := ext4test.EntrySnapshot{
			Type:  inodeTypeName(di.Mode & unix.S_IFMT),
			Mode:  uint32(di.Mode & 0o7777),
			Nlink: uint64(di.LinksCount),
		}
		switch di.Mode & unix.S_IFMT {
		case unix.S_IFREG:
			es.Size = int64(di.Size)
			buf := make([]byte, di.Size)
			if di.Size > 0 {
				if _, err := img.ReadData(di.Ino, 0, buf); err != nil {
					return fmt.Errorf("ReadData(%d, %s): %w", di.Ino, rel, err)
				}
			}
			sum := sha256.Sum256(buf)
			es.SHA256 = hex.EncodeToString(sum[:])
		case unix.S_IFLNK:
			target, err := img.Readlink(di.Ino)
			if err != nil {
				return fmt.Errorf("Readlink(%d, %s): %w", di.Ino, rel, err)
			}
			es.SymlinkTarget = target
		case unix.S_IFDIR:
			if err := walkImageDir(img, di.Ino, rel, out); err != nil {
				return err
			}
		}
		if names, err := img.ListXattr(di.Ino); err == nil && len(names) > 0 {
			xattrs := make(map[string]string)
			for _, name := range names {
				if !strings.HasPrefix(name, "user.") {
					continue
				}
				val, err := img.GetXattr(di.Ino, name)
				if err != nil {
					return fmt.Errorf("GetXattr(%d, %s): %w", di.Ino, name, err)
				}
				xattrs[name] = hex.EncodeToString([]byte(val))
			}
			if len(xattrs) > 0 {
				es.Xattrs = xattrs
			}
		}
		*out = append(*out, imgWalkEntry{rel: rel, ino: di.Ino, snap: es})
	}
	return nil
}

func inodeTypeName(fmtBits uint16) string {
	switch fmtBits {
	case unix.S_IFREG:
		return "reg"
	case unix.S_IFDIR:
		return "dir"
	case unix.S_IFLNK:
		return "symlink"
	case unix.S_IFIFO:
		return "fifo"
	case unix.S_IFCHR:
		return "chr"
	case unix.S_IFBLK:
		return "blk"
	case unix.S_IFSOCK:
		return "sock"
	default:
		return fmt.Sprintf("unknown(0x%x)", fmtBits)
	}
}

func TestCompatibilitySuite(t *testing.T) {
	runner := &ext4test.SuiteRunner{
		Impl:         &pkgExt4Backend{},
		ExpectedCaps: implementedCaps,
	}
	runner.RunAll(t)
}
