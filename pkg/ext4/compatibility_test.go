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
	"fmt"
	"os"
	"sort"
	"testing"

	"golang.org/x/sys/unix"
	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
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
	ext4test.CapDirLinear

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

func (*pkgExt4Backend) DXHash(uint8, [4]uint32, string) (uint32, uint32) {
	return 0, 0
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

func (*pkgExt4Backend) ExecOps(*testing.T, string, ext4test.MountOptions, []ext4test.Op) (ext4test.ExecResult, error) {
	return ext4test.ExecResult{}, ext4test.ErrNotImplemented
}

func (*pkgExt4Backend) ExecOpsOnDevice(*testing.T, ext4.BlockDevice, ext4test.MountOptions, []ext4test.Op) (ext4test.ExecResult, error) {
	return ext4test.ExecResult{}, ext4test.ErrNotImplemented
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
	defer img.Close()
	return snapshotImage(img)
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
		case unix.S_IFDIR:
			if err := walkImageDir(img, di.Ino, rel, out); err != nil {
				return err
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
