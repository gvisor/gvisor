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

// Package ext4backend adapts pkg/ext4.Image to the ext4test Backend,
// DeviceRunner, and PrimitiveOracle interfaces.
package ext4backend

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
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
	"gvisor.dev/gvisor/pkg/sync"
)

// ImplementedCaps lists the ext4test capabilities supported by pkg/ext4.
const ImplementedCaps = ext4test.CapSuperblockCsum |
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

// Backend implements ext4test.Backend, ext4test.DeviceRunner, and
// ext4test.PrimitiveOracle for pkg/ext4.Image.
type Backend struct{}

// New returns a new pkg/ext4 compatibility test backend.
func New() *Backend {
	return &Backend{}
}

func (*Backend) Name() string {
	return "pkg/ext4"
}

func (*Backend) Caps() ext4test.Capability {
	return ImplementedCaps
}

func (*Backend) CRC32C(seed uint32, data []byte) uint32 {
	return ext4.RawCRC32C(seed, data)
}

func (*Backend) DXHash(version uint8, seed [4]uint32, name string) (uint32, uint32) {
	major, minor, err := ext4.DirHash(name, version, seed, 0)
	if err != nil {
		return 0, 0
	}
	return major, minor
}

func (*Backend) Format(_ *testing.T, imgPath string, sizeBytes uint64) error {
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

func (*Backend) FormatDevice(_ *testing.T, dev ext4.BlockDevice, sizeBytes uint64) error {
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

func (b *Backend) ExecOps(t *testing.T, imgPath string, opts ext4test.MountOptions, ops []ext4test.Op) (ext4test.ExecResult, error) {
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

type imgDAGExecutor struct {
	// Image operations take inode numbers, not open file descriptions.
	// Serialize removal and replacement against lookup through final use
	// so an operation cannot access a freed or recycled inode. Data operations
	// and non-exclusive creates can still run concurrently.
	namespaceMu    sync.RWMutex
	img            *ext4.Image
	mu             sync.Mutex
	now            time.Time
	heldOrphanInos []uint32
}

func (e *imgDAGExecutor) ExecOp(op ext4test.Op) (int, error) {
	e.mu.Lock()
	e.now = e.now.Add(time.Millisecond)
	ts := e.now
	e.mu.Unlock()

	switch op.Kind {
	case ext4test.OpUnlink, ext4test.OpRmdir, ext4test.OpRename, ext4test.OpOpenUnlinkKeep:
		e.namespaceMu.Lock()
		defer e.namespaceMu.Unlock()
	default:
		e.namespaceMu.RLock()
		defer e.namespaceMu.RUnlock()
	}

	var localOrphans []uint32
	opErr := execOpOnImage(e.img, op, ts, &localOrphans)
	if len(localOrphans) > 0 {
		e.mu.Lock()
		e.heldOrphanInos = append(e.heldOrphanInos, localOrphans...)
		e.mu.Unlock()
	}
	return imageErrToErrno(opErr), nil
}

// ExecDAG implements ext4test.DAGBackend.ExecDAG.
func (*Backend) ExecDAG(_ *testing.T, imgPath string, opts ext4test.MountOptions, dag ext4test.OpDAG) (ext4test.DAGResult, error) {
	flags := os.O_RDWR
	if opts.ReadOnly {
		flags = os.O_RDONLY
	}
	f, err := os.OpenFile(imgPath, flags, 0)
	if err != nil {
		return ext4test.DAGResult{}, err
	}
	dev, err := ext4.NewFileDevice(f)
	if err != nil {
		_ = f.Close()
		return ext4test.DAGResult{}, err
	}
	defer dev.Close()

	img, err := openDeviceForTest(dev, opts)
	if err != nil {
		return ext4test.DAGResult{}, err
	}

	exec := &imgDAGExecutor{img: img, now: time.Unix(1700000000, 0)}
	results, dagErr := ext4test.ExecDAG(dag, exec)
	snap, snapErr := snapshotImage(img)
	res := ext4test.DAGResult{Results: results, Snapshot: snap}

	if opts.CaptureDirtyJournal {
		commitErr := img.Commit()
		if dagErr != nil {
			return res, dagErr
		}
		if snapErr != nil {
			return res, snapErr
		}
		return res, commitErr
	}
	var orphanErr error
	for _, ino := range exec.heldOrphanInos {
		if err := img.FreeInode(ino); err != nil && orphanErr == nil {
			orphanErr = err
		}
	}
	closeErr := img.Close()
	if dagErr != nil {
		return res, dagErr
	}
	if snapErr != nil {
		return res, snapErr
	}
	if orphanErr != nil {
		return res, orphanErr
	}
	return res, closeErr
}

func (*Backend) ExecOpsOnDevice(_ *testing.T, dev ext4.BlockDevice, opts ext4test.MountOptions, ops []ext4test.Op) (ext4test.ExecResult, error) {
	img, err := openDeviceForTest(dev, opts)
	if err != nil {
		return ext4test.ExecResult{}, err
	}

	var res ext4test.ExecResult
	res.Results = make([]ext4test.OpResult, len(ops))
	var heldOrphanInos []uint32
	now := time.Unix(1700000000, 0)

	for i, op := range ops {
		now = now.Add(time.Millisecond)
		opErr := execOpOnImage(img, op, now, &heldOrphanInos)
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
	var orphanErr error
	for _, ino := range heldOrphanInos {
		if err := img.FreeInode(ino); err != nil && orphanErr == nil {
			orphanErr = err
		}
	}
	closeErr := img.Close()
	if snapErr != nil {
		return res, snapErr
	}
	if orphanErr != nil {
		return res, orphanErr
	}
	return res, closeErr
}

func (b *Backend) Snapshot(t *testing.T, imgPath string, opts ext4test.MountOptions) (*ext4test.TreeSnapshot, error) {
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

func (*Backend) SnapshotDevice(_ *testing.T, dev ext4.BlockDevice, opts ext4test.MountOptions) (*ext4test.TreeSnapshot, error) {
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

const maxSymlinkDepth = 40

func resolvePathIno(img *ext4.Image, rel string) (uint32, error) {
	return resolvePath(img, rel, false /* followLast */, 0)
}

func resolvePathFollow(img *ext4.Image, rel string) (uint32, error) {
	return resolvePath(img, rel, true /* followLast */, 0)
}

func resolvePath(img *ext4.Image, rel string, followLast bool, depth int) (uint32, error) {
	if depth > maxSymlinkDepth {
		return 0, linuxerr.ELOOP
	}
	clean := strings.TrimPrefix(path.Clean("/"+rel), "/")
	if clean == "" || clean == "." {
		return ext4abi.RootIno, nil
	}
	parts := strings.Split(clean, "/")
	cur := uint32(ext4abi.RootIno)
	curPath := ""
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		de, err := img.Lookup(cur, part)
		if err != nil {
			return 0, err
		}
		isLast := i == len(parts)-1
		if !isLast || followLast {
			di, err := img.ReadInode(de.Ino)
			if err != nil {
				return 0, err
			}
			if di.IsSymlink() {
				target, err := img.Readlink(de.Ino)
				if err != nil {
					return 0, err
				}
				var nextRel string
				if strings.HasPrefix(target, "/") {
					nextRel = strings.TrimPrefix(target, "/")
				} else if curPath == "" {
					nextRel = target
				} else {
					nextRel = curPath + "/" + target
				}
				if !isLast {
					nextRel = nextRel + "/" + strings.Join(parts[i+1:], "/")
				}
				return resolvePath(img, nextRel, followLast, depth+1)
			}
		}
		cur = de.Ino
		if curPath == "" {
			curPath = part
		} else {
			curPath = curPath + "/" + part
		}
	}
	return cur, nil
}

// resolveForOpen follows symlinks (including a dangling final symlink when
// create is true) and returns (existingIno, parentIno, base, err). If the
// target exists, existingIno != 0. If it does not exist and create is true,
// existingIno == 0 and (parentIno, base) identifies where to create it.
func resolveForOpen(img *ext4.Image, rel string, create bool, depth int) (uint32, uint32, string, error) {
	if depth > maxSymlinkDepth {
		return 0, 0, "", linuxerr.ELOOP
	}
	parentRel, base := splitParentBase(rel)
	if base == "" {
		return ext4abi.RootIno, ext4abi.RootIno, "", nil
	}
	parentIno, err := resolvePath(img, parentRel, true /* followLast */, depth)
	if err != nil {
		return 0, 0, "", err
	}
	de, err := img.Lookup(parentIno, base)
	if err != nil {
		if linuxerr.Equals(linuxerr.ENOENT, err) && create {
			return 0, parentIno, base, nil
		}
		return 0, 0, "", err
	}
	di, err := img.ReadInode(de.Ino)
	if err != nil {
		return 0, 0, "", err
	}
	if di.IsSymlink() {
		target, err := img.Readlink(de.Ino)
		if err != nil {
			return 0, 0, "", err
		}
		var nextRel string
		if strings.HasPrefix(target, "/") {
			nextRel = strings.TrimPrefix(target, "/")
		} else if parentRel == "" {
			nextRel = target
		} else {
			nextRel = parentRel + "/" + target
		}
		return resolveForOpen(img, nextRel, create, depth+1)
	}
	return de.Ino, parentIno, base, nil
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

// checkUserXattrInode enforces Linux's xattr_permission rule that user.*
// extended attributes are only allowed on regular files and directories.
func checkUserXattrInode(img *ext4.Image, ino uint32, name string) error {
	if !strings.HasPrefix(name, "user.") {
		return nil
	}
	di, err := img.ReadInode(ino)
	if err != nil {
		return err
	}
	if !di.IsRegular() && !di.IsDir() {
		return linuxerr.EPERM
	}
	return nil
}

func execOpOnImage(img *ext4.Image, op ext4test.Op, now time.Time, heldOrphanInos *[]uint32) error {
	switch op.Kind {
	case ext4test.OpWriteFile:
		ino, parentIno, base, err := resolveForOpen(img, op.Path, op.Create, 0)
		if err != nil {
			return err
		}
		var created *ext4.DiskInode
		for ino == 0 {
			mode := uint16(op.Mode)
			if mode == 0 {
				mode = 0o644
			}
			created, _, err = img.CreateRegularFile(parentIno, base, mode, 0, 0, now)
			if err == nil {
				ino = created.Ino
				break
			}
			if !linuxerr.Equals(linuxerr.EEXIST, err) {
				return err
			}
			// O_CREAT without O_EXCL follows the winning entry, which may
			// itself be a symlink to a file that needs to be created.
			prevParent, prevBase := parentIno, base
			ino, parentIno, base, err = resolveForOpen(img, op.Path, true, 0)
			if err != nil {
				return err
			}
			if ino == 0 && parentIno == prevParent && base == prevBase {
				return linuxerr.EEXIST
			}
		}
		if created == nil {
			di, err := img.ReadInode(ino)
			if err != nil {
				return err
			}
			if di.IsDir() {
				return linuxerr.EISDIR
			}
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
		ino, err := resolvePathFollow(img, op.Path)
		if err != nil {
			return err
		}
		length := op.Length
		if length <= 0 {
			length = 4096
		}
		buf := make([]byte, length)
		_, err = img.ReadData(ino, uint64(op.Offset), buf)
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err

	case ext4test.OpTruncate:
		ino, err := resolvePathFollow(img, op.Path)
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
			if _, err := img.Lookup(oldParentIno, oldBase); err != nil {
				return err
			}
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
		if err := checkUserXattrInode(img, ino, op.Name); err != nil {
			return err
		}
		return img.SetXattr(ino, op.Name, string(op.Data), op.Flags, now)

	case ext4test.OpRemoveXattr:
		ino, err := resolvePathIno(img, op.Path)
		if err != nil {
			return err
		}
		if err := checkUserXattrInode(img, ino, op.Name); err != nil {
			return err
		}
		return img.RemoveXattr(ino, op.Name, now)

	case ext4test.OpChmod:
		ino, err := resolvePathFollow(img, op.Path)
		if err != nil {
			return err
		}
		ap := &chmodApplier{mode: uint16(op.Mode), now: now}
		_, err = img.UpdateInode(ino, ap.apply)
		return err

	case ext4test.OpFsync:
		if op.Path != "" {
			if _, err := resolvePathFollow(img, op.Path); err != nil {
				return err
			}
		}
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
		childIno, rem, _, err := img.Unlink(parentIno, base, false /* freeIfZero -> stays on orphan list */, now)
		if err == nil && rem == 0 {
			*heldOrphanInos = append(*heldOrphanInos, childIno)
		}
		return err

	case ext4test.OpFillBlocks:
		return execImageFillBlocks(img, op, now)

	case ext4test.OpFillInodes:
		return execImageFillInodes(img, op, now)

	case ext4test.OpDurabilityMarker:
		return nil

	default:
		return linuxerr.EOPNOTSUPP
	}
}

func execImageFillBlocks(img *ext4.Image, op ext4test.Op, now time.Time) error {
	sb := img.SuperBlock()
	bs := uint64(sb.BlockSize)
	if bs == 0 {
		bs = 4096
	}
	leaveFree := uint64(0)
	if op.Length > 0 {
		leaveFree = uint64(op.Length)
	}
	targetBlocks := uint64(0)
	if sb.FreeBlocksCount > leaveFree {
		targetBlocks = sb.FreeBlocksCount - leaveFree
	}
	if leaveFree == 0 {
		targetBlocks += 64
	}
	ino, parentIno, base, err := resolveForOpen(img, op.Path, true, 0)
	if err != nil {
		return err
	}
	if ino == 0 {
		di, _, err := img.CreateRegularFile(parentIno, base, 0o644, 0, 0, now)
		if err != nil {
			return err
		}
		ino = di.Ino
	} else if err := img.Truncate(ino, 0, now); err != nil {
		return err
	}
	chunkBytes := 64 * bs
	chunk := make([]byte, chunkBytes)
	for i := range chunk {
		chunk[i] = 'B'
	}
	rem := targetBlocks * bs
	var off uint64
	for rem > 0 {
		toWrite := chunkBytes
		if rem < toWrite {
			toWrite = rem
		}
		n, err := img.WriteData(ino, off, chunk[:toWrite], now)
		if err != nil {
			return err
		}
		off += uint64(n)
		rem -= uint64(n)
	}
	return nil
}

func execImageFillInodes(img *ext4.Image, op ext4test.Op, now time.Time) error {
	dirIno := uint32(ext4abi.RootIno)
	clean := strings.TrimPrefix(path.Clean("/"+op.Path), "/")
	if clean != "" && clean != "." {
		for _, part := range strings.Split(clean, "/") {
			if part == "" || part == "." {
				continue
			}
			de, err := img.Lookup(dirIno, part)
			if err != nil {
				if !linuxerr.Equals(linuxerr.ENOENT, err) {
					return err
				}
				di, _, cerr := img.CreateDir(dirIno, part, 0o755, 0, 0, now)
				if cerr != nil {
					return cerr
				}
				dirIno = di.Ino
			} else {
				dirIno = de.Ino
			}
		}
	}
	sb := img.SuperBlock()
	leaveFree := uint64(0)
	if op.Length > 0 {
		leaveFree = uint64(op.Length)
	}
	target := uint64(0)
	if uint64(sb.FreeInodesCount) > leaveFree {
		target = uint64(sb.FreeInodesCount) - leaveFree
	}
	if leaveFree == 0 {
		target += 16
	}
	for i := uint64(0); i < target; i++ {
		if _, _, err := img.CreateRegularFile(dirIno, fmt.Sprintf("i_%06d", i), 0o644, 0, 0, now); err != nil {
			return err
		}
	}
	return nil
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
	sb := img.SuperBlock()
	out := &ext4test.TreeSnapshot{
		Entries:     make(map[string]ext4test.EntrySnapshot, len(collected)),
		BlockSize:   uint64(sb.BlockSize),
		TotalBlocks: sb.BlocksCount,
		FreeBlocks:  sb.FreeBlocksCount,
	}
	if sb.BlocksCount >= sb.FreeBlocksCount {
		out.UsedBlocks = sb.BlocksCount - sb.FreeBlocksCount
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
			Type:      inodeTypeName(di.Mode & unix.S_IFMT),
			Mode:      uint32(di.Mode & 0o7777),
			Nlink:     uint64(di.LinksCount),
			RawIno:    uint64(di.Ino),
			MtimeSec:  di.Mtime.Unix(),
			MtimeNsec: int32(di.Mtime.Nanosecond()),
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
