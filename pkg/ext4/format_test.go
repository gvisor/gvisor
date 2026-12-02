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
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func runFormatE2fsck(t *testing.T, imgPath string) {
	t.Helper()
	e2fsckPath, err := exec.LookPath("e2fsck")
	if err != nil {
		for _, candidate := range []string{"/sbin/e2fsck", "/usr/sbin/e2fsck"} {
			if _, statErr := os.Stat(candidate); statErr == nil {
				e2fsckPath = candidate
				err = nil
				break
			}
		}
	}
	if err != nil {
		t.Skip("e2fsck not available on host")
	}
	cmd := exec.Command(e2fsckPath, "-fn", imgPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("e2fsck -fn %s failed: %v\n%s", imgPath, err, string(out))
	}
}

func TestMarshalWireSizes(t *testing.T) {
	checks := []struct {
		name string
		got  int
		want int
	}{
		{"rawSuperBlock", (*rawSuperBlock)(nil).SizeBytes(), SuperBlockSize},
		{"rawGroupDesc32", (*rawGroupDesc32)(nil).SizeBytes(), MinDescSize},
		{"rawGroupDesc64Ext", (*rawGroupDesc64Ext)(nil).SizeBytes(), DescSize64 - MinDescSize},
		{"rawInodeBase", (*rawInodeBase)(nil).SizeBytes(), MinInodeSize},
		{"rawInodeExtra", (*rawInodeExtra)(nil).SizeBytes(), 24},
		{"rawDirEntryHeader", (*rawDirEntryHeader)(nil).SizeBytes(), 8},
		{"rawDirEntryTail", (*rawDirEntryTail)(nil).SizeBytes(), DirEntryTailSize},
		{"rawExtentHeader", (*rawExtentHeader)(nil).SizeBytes(), ExtentHeaderSize},
		{"rawExtentLeaf", (*rawExtentLeaf)(nil).SizeBytes(), ExtentEntrySize},
		{"rawExtentIdx", (*rawExtentIdx)(nil).SizeBytes(), ExtentEntrySize},
	}
	for _, tc := range checks {
		if tc.got != tc.want {
			t.Errorf("%s.SizeBytes() = %d, want %d", tc.name, tc.got, tc.want)
		}
	}
}

type formatSizeCase struct {
	name string
	size uint64
}

func (tc formatSizeCase) run(t *testing.T) {
	imgPath := filepath.Join(t.TempDir(), "purego.ext4")
	f, err := os.OpenFile(imgPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	start := time.Now()
	if err := FormatFile(f, FormatOptions{SizeBytes: tc.size, Label: "gvisor-upper"}); err != nil {
		f.Close()
		t.Fatalf("FormatFile(%s): %v", tc.name, err)
	}
	t.Logf("FormatFile(%s) completed in %v", tc.name, time.Since(start))

	// Verify SuperBlock, GroupDesc 0, and root inode parse cleanly with valid CRC32C.
	sbBuf := make([]byte, SuperBlockSize)
	if _, err := f.ReadAt(sbBuf, SuperBlockOffset); err != nil {
		f.Close()
		t.Fatalf("read superblock: %v", err)
	}
	sb, err := ParseSuperBlock(sbBuf)
	if err != nil {
		f.Close()
		t.Fatalf("ParseSuperBlock: %v", err)
	}
	gdtBuf := make([]byte, sb.DescSize)
	if _, err := f.ReadAt(gdtBuf, int64(sb.GDTBlock())*int64(sb.BlockSize)); err != nil {
		f.Close()
		t.Fatalf("read GDT: %v", err)
	}
	gd0, err := ParseGroupDesc(sb, 0, gdtBuf)
	if err != nil {
		f.Close()
		t.Fatalf("ParseGroupDesc(0): %v", err)
	}
	inoBuf := make([]byte, sb.InodeSize)
	rootOff := int64(gd0.InodeTable)*int64(sb.BlockSize) + int64(RootIno-1)*int64(sb.InodeSize)
	if _, err := f.ReadAt(inoBuf, rootOff); err != nil {
		f.Close()
		t.Fatalf("read root inode: %v", err)
	}
	if _, err := ParseInode(sb, RootIno, inoBuf); err != nil {
		f.Close()
		t.Fatalf("ParseInode(root): %v", err)
	}
	f.Close()

	// Freshly formatted pure-Go image must pass host e2fsck -fn with ZERO errors.
	runFormatE2fsck(t, imgPath)
}

func TestPureGoFormatAndE2fsck(t *testing.T) {
	sizes := []formatSizeCase{
		{"16MiB_single_group", 16 << 20},
		{"256MiB_2_groups", 256 << 20},
		{"1GiB_8_groups_sparse", 1 << 30},
	}

	for _, tc := range sizes {
		t.Run(tc.name, tc.run)
	}
}
