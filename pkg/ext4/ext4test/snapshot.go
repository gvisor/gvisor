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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/google/go-cmp/cmp"
	"golang.org/x/sys/unix"
)

// ExtentRange represents a non-hole data range discovered via SEEK_DATA /
// SEEK_HOLE.
type ExtentRange struct {
	Offset int64 `json:"offset"`
	Length int64 `json:"length"`
}

// EntrySnapshot captures the canonical logical state of a single filesystem
// entry, plus on-disk inode number and modification timestamp for exact
// same-image comparisons.
type EntrySnapshot struct {
	Type          string            `json:"type"`
	Mode          uint32            `json:"mode"`
	Size          int64             `json:"size,omitempty"`
	Nlink         uint64            `json:"nlink"`
	HardlinkGroup int               `json:"hardlink_group,omitempty"`
	SHA256        string            `json:"sha256,omitempty"`
	DataExtents   []ExtentRange     `json:"data_extents,omitempty"`
	SymlinkTarget string            `json:"symlink_target,omitempty"`
	Xattrs        map[string]string `json:"xattrs,omitempty"`
	RawIno        uint64            `json:"raw_ino,omitempty"`
	MtimeSec      int64             `json:"mtime_sec,omitempty"`
	MtimeNsec     int32             `json:"mtime_nsec,omitempty"`
}

// TreeSnapshot is the normalized logical state of an entire mounted filesystem
// tree (excluding lost+found) along with filesystem block utilization metrics.
type TreeSnapshot struct {
	Entries          map[string]EntrySnapshot `json:"entries"`
	ExtentsSupported bool                     `json:"extents_supported,omitempty"`
	BlockSize        uint64                   `json:"block_size,omitempty"`
	TotalBlocks      uint64                   `json:"total_blocks,omitempty"`
	FreeBlocks       uint64                   `json:"free_blocks,omitempty"`
	UsedBlocks       uint64                   `json:"used_blocks,omitempty"`
}

type rawEntry struct {
	relPath string
	dev     uint64
	ino     uint64
	snap    EntrySnapshot
}

type dirWalker struct {
	rootDir            string
	entries            []rawEntry
	extentsSupported   bool
	extentsUnsupported bool
}

func (w *dirWalker) walk(path string, d fs.DirEntry, walkErr error) error {
	if walkErr != nil {
		return walkErr
	}
	rel, err := filepath.Rel(w.rootDir, path)
	if err != nil {
		return err
	}
	if rel == "." {
		return nil
	}
	// Skip ext4's lost+found directory so mkfs.ext4 and pure-Go FormatFile compare
	// cleanly even when lost+found differs in preallocated blocks.
	if rel == "lost+found" || strings.HasPrefix(rel, "lost+found/") {
		if d.IsDir() {
			return filepath.SkipDir
		}
		return nil
	}

	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return fmt.Errorf("lstat %s: %w", rel, err)
	}

	entry := EntrySnapshot{
		Type:      fileTypeName(st.Mode & unix.S_IFMT),
		Mode:      uint32(st.Mode & 0o7777),
		Nlink:     uint64(st.Nlink),
		RawIno:    st.Ino,
		MtimeSec:  st.Mtim.Sec,
		MtimeNsec: int32(st.Mtim.Nsec),
	}

	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		entry.Size = st.Size
		sum, extents, extOK, err := inspectRegularFile(path, st.Size)
		if err != nil {
			return fmt.Errorf("inspect %s: %w", rel, err)
		}
		entry.SHA256 = sum
		entry.DataExtents = extents
		if st.Size > 0 {
			if extOK {
				w.extentsSupported = true
			} else {
				w.extentsUnsupported = true
			}
		}
	case unix.S_IFLNK:
		target, err := os.Readlink(path)
		if err != nil {
			return fmt.Errorf("readlink %s: %w", rel, err)
		}
		entry.SymlinkTarget = target
	}

	xattrs, err := readUserXattrs(path)
	if err != nil {
		return fmt.Errorf("xattrs %s: %w", rel, err)
	}
	if len(xattrs) > 0 {
		entry.Xattrs = xattrs
	}

	w.entries = append(w.entries, rawEntry{
		relPath: filepath.ToSlash(rel),
		dev:     uint64(st.Dev),
		ino:     st.Ino,
		snap:    entry,
	})
	return nil
}

type rawEntrySlice []rawEntry

func (s rawEntrySlice) Len() int           { return len(s) }
func (s rawEntrySlice) Less(i, j int) bool { return s[i].relPath < s[j].relPath }
func (s rawEntrySlice) Swap(i, j int)      { s[i], s[j] = s[j], s[i] }

type devIno struct {
	dev uint64
	ino uint64
}

// SnapshotDir walks rootDir and builds a normalized TreeSnapshot.
func SnapshotDir(rootDir string) (*TreeSnapshot, error) {
	w := &dirWalker{rootDir: rootDir}
	if err := filepath.WalkDir(rootDir, w.walk); err != nil {
		return nil, err
	}
	sort.Sort(rawEntrySlice(w.entries))

	// Assign deterministic HardlinkGroup IDs only to inodes linked more than
	// once (excluding directories).
	counts := make(map[devIno]int, len(w.entries))
	for _, e := range w.entries {
		if e.snap.Type != "dir" {
			counts[devIno{dev: e.dev, ino: e.ino}]++
		}
	}
	groupID := make(map[devIno]int)
	nextGroup := 1

	snap := &TreeSnapshot{
		Entries:          make(map[string]EntrySnapshot, len(w.entries)),
		ExtentsSupported: w.extentsSupported && !w.extentsUnsupported,
	}
	var stfs unix.Statfs_t
	if err := unix.Statfs(rootDir, &stfs); err == nil && stfs.Blocks > 0 {
		snap.BlockSize = uint64(stfs.Bsize)
		snap.TotalBlocks = stfs.Blocks
		snap.FreeBlocks = stfs.Bfree
		if stfs.Blocks >= stfs.Bfree {
			snap.UsedBlocks = stfs.Blocks - stfs.Bfree
		}
	}
	for _, e := range w.entries {
		key := devIno{dev: e.dev, ino: e.ino}
		if e.snap.Type != "dir" && counts[key] > 1 {
			gid, ok := groupID[key]
			if !ok {
				gid = nextGroup
				nextGroup++
				groupID[key] = gid
			}
			e.snap.HardlinkGroup = gid
		}
		snap.Entries[e.relPath] = e.snap
	}
	return snap, nil
}

func fileTypeName(fmtBits uint32) string {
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

func inspectRegularFile(path string, size int64) (string, []ExtentRange, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", nil, false, err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", nil, false, err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if size == 0 {
		return sum, nil, false, nil
	}

	extents, supported, err := seekDataExtents(int(f.Fd()), size)
	if err != nil {
		return "", nil, false, err
	}
	return sum, extents, supported, nil
}

func seekDataExtents(fd int, size int64) ([]ExtentRange, bool, error) {
	var extents []ExtentRange
	var off int64
	for off < size {
		dataOff, err := unix.Seek(fd, off, unix.SEEK_DATA)
		if err == unix.ENXIO {
			break
		}
		if err == unix.EINVAL || err == unix.EOPNOTSUPP {
			// Skip extent comparison when the filesystem does not support
			// SEEK_DATA.
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		if dataOff >= size {
			break
		}
		holeOff, err := unix.Seek(fd, dataOff, unix.SEEK_HOLE)
		if err != nil {
			return nil, false, err
		}
		if holeOff > size {
			holeOff = size
		}
		if holeOff > dataOff {
			extents = append(extents, ExtentRange{
				Offset: dataOff,
				Length: holeOff - dataOff,
			})
		}
		off = holeOff
	}
	return extents, true, nil
}

func readUserXattrs(path string) (map[string]string, error) {
	sz, err := unix.Llistxattr(path, nil)
	if err == unix.EOPNOTSUPP || err == unix.ENOTSUP || err == unix.ENODATA || sz == 0 {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	buf := make([]byte, sz)
	sz, err = unix.Llistxattr(path, buf)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	for _, rawName := range strings.Split(string(buf[:sz]), "\x00") {
		if !strings.HasPrefix(rawName, "user.") {
			continue
		}
		valSz, err := unix.Lgetxattr(path, rawName, nil)
		if err != nil {
			return nil, err
		}
		val := make([]byte, valSz)
		if valSz > 0 {
			valSz, err = unix.Lgetxattr(path, rawName, val)
			if err != nil {
				return nil, err
			}
		}
		out[rawName] = hex.EncodeToString(val[:valSz])
	}
	return out, nil
}

type snapshotNormOpts struct {
	stripExtents    bool
	stripInoAndTime bool
	stripRawIno     bool
	stripDirNlink   bool
}

func normalizeSnapshotForDiff(snap *TreeSnapshot, opts snapshotNormOpts) *TreeSnapshot {
	if snap == nil {
		return nil
	}
	out := &TreeSnapshot{Entries: make(map[string]EntrySnapshot, len(snap.Entries))}
	for k, e := range snap.Entries {
		if opts.stripExtents {
			e.DataExtents = nil
		}
		if opts.stripInoAndTime {
			e.RawIno = 0
			e.MtimeSec = 0
			e.MtimeNsec = 0
		} else if opts.stripRawIno {
			e.RawIno = 0
		}
		if opts.stripDirNlink && e.Type == "dir" {
			e.Nlink = 0
		}
		out.Entries[k] = e
	}
	return out
}

func normalizeSnapshotPair(want, got *TreeSnapshot, opts snapshotNormOpts) (*TreeSnapshot, *TreeSnapshot) {
	// A successful SEEK_DATA query can report no data for an all-hole file.
	opts.stripExtents = want == nil || got == nil || !want.ExtentsSupported || !got.ExtentsSupported
	return normalizeSnapshotForDiff(want, opts), normalizeSnapshotForDiff(got, opts)
}

func cmpDiffSnapshots(want, got *TreeSnapshot, opts snapshotNormOpts) string {
	want, got = normalizeSnapshotPair(want, got, opts)
	return cmp.Diff(want, got)
}

// DiffSnapshots returns a human-readable diff between two TreeSnapshots, or ""
// if they are logically identical (ignoring allocator-specific inode numbers,
// wall-clock timestamps, and block utilization counters). Extent maps are
// compared whenever both snapshots support SEEK_DATA/SEEK_HOLE queries.
func DiffSnapshots(want, got *TreeSnapshot) string {
	return cmpDiffSnapshots(want, got, snapshotNormOpts{stripInoAndTime: true})
}

// DiffSnapshotsExact returns a human-readable diff between two TreeSnapshots
// taken from the SAME ext4 image, enforcing inode number and nanosecond mtime
// identity in addition to logical tree equality. When overlayWrapped is true,
// virtual overlayfs inode numbers and directory st_nlink are normalized.
func DiffSnapshotsExact(want, got *TreeSnapshot, overlayWrapped bool) string {
	opts := snapshotNormOpts{stripRawIno: overlayWrapped, stripDirNlink: overlayWrapped}
	return cmpDiffSnapshots(want, got, opts)
}

// DiffResults returns a diff comparing both per-op errnos and final logical
// snapshots.
func DiffResults(want, got ExecResult) string {
	return cmpDiffResults(want, got, false)
}

func cmpDiffResults(want, got ExecResult, overlayWrapped bool) string {
	opts := snapshotNormOpts{stripInoAndTime: true, stripDirNlink: overlayWrapped}
	want.Snapshot, got.Snapshot = normalizeSnapshotPair(want.Snapshot, got.Snapshot, opts)
	return cmp.Diff(want, got)
}

// CheckSimilarBlockUsage verifies that free-block counts across two
// implementations executing the same workload on identical initial images
// stay within ±20% of data usage (with a 32-block floor for small images).
// Comparing free blocks avoids false positives from statfs overhead accounting
// differences where Linux subtracts static filesystem metadata and journal
// blocks from f_blocks while keeping f_bfree identical.
func CheckSimilarBlockUsage(want, got *TreeSnapshot) error {
	if want == nil || got == nil || want.TotalBlocks == 0 || got.TotalBlocks == 0 {
		return nil
	}
	wantFree := want.FreeBlocks
	gotFree := got.FreeBlocks
	if wantFree == 0 && gotFree == 0 && want.TotalBlocks == got.TotalBlocks {
		if want.TotalBlocks >= want.UsedBlocks {
			wantFree = want.TotalBlocks - want.UsedBlocks
		}
		if got.TotalBlocks >= got.UsedBlocks {
			gotFree = got.TotalBlocks - got.UsedBlocks
		}
	}
	var diff uint64
	if wantFree >= gotFree {
		diff = wantFree - gotFree
	} else {
		diff = gotFree - wantFree
	}
	minUsed := want.UsedBlocks
	if got.UsedBlocks < minUsed {
		minUsed = got.UsedBlocks
	}
	tol := minUsed / 5
	if tol < 32 {
		tol = 32
	}
	if diff > tol {
		return fmt.Errorf("block utilization divergence: want_free=%d blocks, got_free=%d blocks (diff=%d > tol=%d, want_total=%d, got_total=%d)",
			wantFree, gotFree, diff, tol, want.TotalBlocks, got.TotalBlocks)
	}
	return nil
}
