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

package ext4test

import (
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// OpKind identifies a deterministic filesystem operation in the portable Op IR.
type OpKind string

const (
	OpWriteFile        OpKind = "write_file"
	OpReadFile         OpKind = "read_file"
	OpTruncate         OpKind = "truncate"
	OpPunchHole        OpKind = "punch_hole"
	OpFallocate        OpKind = "fallocate"
	OpMkdir            OpKind = "mkdir"
	OpRmdir            OpKind = "rmdir"
	OpUnlink           OpKind = "unlink"
	OpRename           OpKind = "rename"
	OpLink             OpKind = "link"
	OpSymlink          OpKind = "symlink"
	OpSetXattr         OpKind = "set_xattr"
	OpRemoveXattr      OpKind = "remove_xattr"
	OpChmod            OpKind = "chmod"
	OpFsync            OpKind = "fsync"
	OpSyncFS           OpKind = "syncfs"
	OpMmapWrite        OpKind = "mmap_write"
	OpOpenUnlinkKeep   OpKind = "open_unlink_keep"
	OpDurabilityMarker OpKind = "durability_marker"
)

// Op is a single JSON-serializable filesystem operation so identical test
// programs can execute against pkg/ext4, VFS2, Linux ext4, and runsc.
type Op struct {
	Kind    OpKind `json:"kind"`
	Path    string `json:"path,omitempty"`
	NewPath string `json:"new_path,omitempty"`
	Target  string `json:"target,omitempty"`
	Offset  int64  `json:"offset,omitempty"`
	Length  int64  `json:"length,omitempty"`
	Data    []byte `json:"data,omitempty"`
	Mode    uint32 `json:"mode,omitempty"`
	Flags   uint32 `json:"flags,omitempty"`
	Create  bool   `json:"create,omitempty"`
	Trunc   bool   `json:"trunc,omitempty"`
	Msync   bool   `json:"msync,omitempty"`
	Name    string `json:"name,omitempty"`
}

// OpResult records the exact POSIX errno (0 on success) returned by an Op.
type OpResult struct {
	Index int `json:"index"`
	Errno int `json:"errno"`
}

// ExecResult summarizes executing a sequence of Ops against a Backend.
type ExecResult struct {
	Results        []OpResult    `json:"results"`
	Snapshot       *TreeSnapshot `json:"snapshot,omitempty"`
	DurableMarkers []string      `json:"durable_markers,omitempty"`
}

// ExecOpsOnDir executes ops sequentially inside mounted directory rootDir using
// direct Linux/POSIX syscalls, capturing per-op errnos and the final normalized
// TreeSnapshot. Any open-unlinked files created via OpOpenUnlinkKeep remain
// open until after SnapshotDir is taken unless released earlier.
func ExecOpsOnDir(rootDir string, ops []Op) (ExecResult, error) {
	var res ExecResult
	res.Results = make([]OpResult, len(ops))

	var heldFDs []*os.File
	defer closeFiles(&heldFDs)

	for i, op := range ops {
		var err error
		switch op.Kind {
		case OpWriteFile:
			err = execWriteFile(rootDir, op)
		case OpReadFile:
			err = execReadFile(rootDir, op)
		case OpTruncate:
			err = unix.Truncate(joinPath(rootDir, op.Path), op.Length)
		case OpPunchHole:
			err = execFallocate(rootDir, op.Path, unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, op.Offset, op.Length)
		case OpFallocate:
			err = execFallocate(rootDir, op.Path, op.Flags, op.Offset, op.Length)
		case OpMkdir:
			mode := op.Mode
			if mode == 0 {
				mode = 0o755
			}
			err = unix.Mkdir(joinPath(rootDir, op.Path), mode)
		case OpRmdir:
			err = unix.Rmdir(joinPath(rootDir, op.Path))
		case OpUnlink:
			err = unix.Unlink(joinPath(rootDir, op.Path))
		case OpRename:
			err = unix.Renameat2(unix.AT_FDCWD, joinPath(rootDir, op.Path), unix.AT_FDCWD, joinPath(rootDir, op.NewPath), uint(op.Flags))
		case OpLink:
			err = unix.Link(joinPath(rootDir, op.Path), joinPath(rootDir, op.NewPath))
		case OpSymlink:
			err = unix.Symlink(op.Target, joinPath(rootDir, op.Path))
		case OpSetXattr:
			err = unix.Lsetxattr(joinPath(rootDir, op.Path), op.Name, op.Data, int(op.Flags))
		case OpRemoveXattr:
			err = unix.Lremovexattr(joinPath(rootDir, op.Path), op.Name)
		case OpChmod:
			err = unix.Chmod(joinPath(rootDir, op.Path), op.Mode)
		case OpFsync:
			err = execFsync(rootDir, op.Path)
		case OpSyncFS:
			err = execSyncFS(rootDir)
		case OpMmapWrite:
			err = execMmapWrite(rootDir, op)
		case OpOpenUnlinkKeep:
			var f *os.File
			f, err = execOpenUnlinkKeep(rootDir, op)
			if f != nil {
				heldFDs = append(heldFDs, f)
			}
		case OpDurabilityMarker:
			res.DurableMarkers = append(res.DurableMarkers, op.Name)
		default:
			return res, fmt.Errorf("op %d: unknown op kind %q", i, op.Kind)
		}
		res.Results[i] = OpResult{
			Index: i,
			Errno: errToErrno(err),
		}
	}

	snap, err := SnapshotDir(rootDir)
	if err != nil {
		return res, fmt.Errorf("SnapshotDir: %w", err)
	}
	res.Snapshot = snap
	return res, nil
}

func closeFiles(files *[]*os.File) {
	for _, f := range *files {
		_ = f.Close()
	}
}

func joinPath(rootDir, rel string) string {
	if rel == "" || rel == "." || rel == "/" {
		return rootDir
	}
	return filepath.Join(rootDir, filepath.FromSlash(rel))
}

func errToErrno(err error) int {
	if err == nil {
		return 0
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return int(errno)
	}
	var uerrno unix.Errno
	if errors.As(err, &uerrno) {
		return int(uerrno)
	}
	return int(unix.EIO)
}

func execWriteFile(rootDir string, op Op) error {
	flags := unix.O_RDWR
	if op.Create {
		flags |= unix.O_CREAT
	}
	if op.Trunc {
		flags |= unix.O_TRUNC
	}
	mode := op.Mode
	if mode == 0 {
		mode = 0o644
	}
	fd, err := unix.Open(joinPath(rootDir, op.Path), flags, mode)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if len(op.Data) == 0 {
		return nil
	}
	written := 0
	for written < len(op.Data) {
		n, err := unix.Pwrite(fd, op.Data[written:], op.Offset+int64(written))
		if err != nil {
			return err
		}
		written += n
	}
	return nil
}

func execReadFile(rootDir string, op Op) error {
	fd, err := unix.Open(joinPath(rootDir, op.Path), unix.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	length := op.Length
	if length <= 0 {
		length = 4096
	}
	buf := make([]byte, length)
	_, err = unix.Pread(fd, buf, op.Offset)
	return err
}

func execFallocate(rootDir, rel string, mode uint32, off, length int64) error {
	fd, err := unix.Open(joinPath(rootDir, rel), unix.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Fallocate(fd, mode, off, length)
}

func execFsync(rootDir, rel string) error {
	fd, err := unix.Open(joinPath(rootDir, rel), unix.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Fsync(fd)
}

func execSyncFS(rootDir string) error {
	fd, err := unix.Open(rootDir, unix.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Syncfs(fd)
}

func execMmapWrite(rootDir string, op Op) error {
	if len(op.Data) == 0 {
		return nil
	}
	fd, err := unix.Open(joinPath(rootDir, op.Path), unix.O_RDWR|unix.O_CREAT, 0o644)
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	end := op.Offset + int64(len(op.Data))
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Size < end {
		if err := unix.Ftruncate(fd, end); err != nil {
			return err
		}
	}

	pageSize := int64(os.Getpagesize())
	mapOff := (op.Offset / pageSize) * pageSize
	delta := op.Offset - mapOff
	mapLen := int(delta) + len(op.Data)
	mem, err := unix.Mmap(fd, mapOff, mapLen, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return err
	}
	copy(mem[delta:], op.Data)
	var msyncErr error
	if op.Msync {
		msyncErr = unix.Msync(mem, unix.MS_SYNC)
	}
	unmapErr := unix.Munmap(mem)
	if msyncErr != nil {
		return msyncErr
	}
	return unmapErr
}

func execOpenUnlinkKeep(rootDir string, op Op) (*os.File, error) {
	full := joinPath(rootDir, op.Path)
	f, err := os.OpenFile(full, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, err
	}
	if len(op.Data) > 0 {
		if _, err := f.Write(op.Data); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	if err := unix.Unlink(full); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// GenerateRandomOps builds a reproducible seeded workload of count operations
// restricted to operations supported by caps.
func GenerateRandomOps(seed int64, count int, caps Capability) []Op {
	rng := rand.New(rand.NewSource(seed))
	dirs := []string{"", "d0", "d1", "d0/sub"}
	files := []string{
		"f0", "f1", "f2", "f3",
		"d0/a", "d0/b", "d0/sub/c",
		"d1/x", "d1/y",
	}

	ops := make([]Op, 0, count+4)
	if caps&CapNamespace != 0 {
		ops = append(ops,
			Op{Kind: OpMkdir, Path: "d0", Mode: 0o755},
			Op{Kind: OpMkdir, Path: "d1", Mode: 0o755},
			Op{Kind: OpMkdir, Path: "d0/sub", Mode: 0o755},
		)
	}

	for i := 0; i < count; i++ {
		p := files[rng.Intn(len(files))]
		p2 := files[rng.Intn(len(files))]
		choice := rng.Intn(100)

		switch {
		case choice < 28:
			payloadLen := 1 + rng.Intn(8192)
			data := deterministicPayload(rng, payloadLen)
			ops = append(ops, Op{
				Kind:   OpWriteFile,
				Path:   p,
				Offset: int64(rng.Intn(8)) * 2048,
				Data:   data,
				Create: true,
				Trunc:  rng.Intn(5) == 0,
				Mode:   0o644,
			})
		case choice < 38:
			ops = append(ops, Op{
				Kind:   OpReadFile,
				Path:   p,
				Offset: int64(rng.Intn(4)) * 1024,
				Length: 4096,
			})
		case choice < 48 && caps&CapTruncateOrphan != 0:
			ops = append(ops, Op{
				Kind:   OpTruncate,
				Path:   p,
				Length: int64(rng.Intn(16384)),
			})
		case choice < 56 && caps&CapTruncateOrphan != 0:
			ops = append(ops, Op{
				Kind:   OpPunchHole,
				Path:   p,
				Offset: int64(rng.Intn(4)) * 4096,
				Length: 4096,
			})
		case choice < 66 && caps&CapNamespace != 0:
			var flags uint32
			if rng.Intn(3) == 0 {
				flags = unix.RENAME_NOREPLACE
			}
			ops = append(ops, Op{
				Kind:    OpRename,
				Path:    p,
				NewPath: p2,
				Flags:   flags,
			})
		case choice < 72 && caps&CapNamespace != 0:
			ops = append(ops, Op{Kind: OpLink, Path: p, NewPath: p2})
		case choice < 78 && caps&CapNamespace != 0:
			ops = append(ops, Op{Kind: OpUnlink, Path: p})
		case choice < 84 && caps&CapNamespace != 0:
			targetLen := 12
			if rng.Intn(2) == 0 {
				targetLen = 59
			} else if rng.Intn(2) == 0 {
				targetLen = 60
			}
			ops = append(ops, Op{
				Kind:   OpSymlink,
				Path:   p2,
				Target: string(deterministicASCII(rng, targetLen)),
			})
		case choice < 90 && caps&CapXattr != 0:
			xname := fmt.Sprintf("user.k%d", rng.Intn(4))
			if rng.Intn(3) == 0 {
				ops = append(ops, Op{Kind: OpRemoveXattr, Path: p, Name: xname})
			} else {
				ops = append(ops, Op{
					Kind: OpSetXattr,
					Path: p,
					Name: xname,
					Data: deterministicPayload(rng, 1+rng.Intn(256)),
				})
			}
		case choice < 95 && caps&CapVFSWrite != 0:
			ops = append(ops, Op{
				Kind:   OpMmapWrite,
				Path:   p,
				Offset: int64(rng.Intn(4)) * 1024,
				Data:   deterministicPayload(rng, 64+rng.Intn(512)),
				Msync:  rng.Intn(2) == 0,
			})
		default:
			d := dirs[rng.Intn(len(dirs))]
			ops = append(ops, Op{Kind: OpFsync, Path: d})
		}
	}
	return ops
}

func deterministicPayload(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.Intn(256))
	}
	return b
}

func deterministicASCII(rng *rand.Rand, n int) []byte {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789_"
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[rng.Intn(len(alphabet))]
	}
	return b
}

// OpPredicate tests whether a candidate op trace still reproduces a failure.
type OpPredicate interface {
	Fails(ops []Op) bool
}

// ShrinkOps applies ddmin delta debugging to reduce a failing op trace into a
// minimal reproducing trace.
func ShrinkOps(ops []Op, pred OpPredicate) []Op {
	cur := make([]Op, len(ops))
	copy(cur, ops)
	if len(cur) <= 1 || !pred.Fails(cur) {
		return cur
	}

	n := 2
	for len(cur) >= 2 {
		chunkSize := (len(cur) + n - 1) / n
		reduced := false

		// Try removing each chunk of size chunkSize.
		for start := 0; start < len(cur); start += chunkSize {
			end := start + chunkSize
			if end > len(cur) {
				end = len(cur)
			}
			cand := make([]Op, 0, len(cur)-(end-start))
			cand = append(cand, cur[:start]...)
			cand = append(cand, cur[end:]...)
			if len(cand) > 0 && pred.Fails(cand) {
				cur = cand
				if n > 2 {
					n--
				}
				reduced = true
				break
			}
		}
		if reduced {
			continue
		}
		if n >= len(cur) {
			break
		}
		n *= 2
		if n > len(cur) {
			n = len(cur)
		}
	}
	return cur
}
