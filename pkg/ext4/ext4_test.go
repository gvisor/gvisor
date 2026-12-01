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
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

func findTool(t *testing.T, name string) string {
	t.Helper()
	for _, candidate := range []string{"/usr/sbin/" + name, "/sbin/" + name, name} {
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	t.Skipf("%s not found in environment", name)
	return ""
}

func makeExt4Image(t *testing.T, sizeStr string, extraArgs ...string) string {
	t.Helper()
	mkfs := findTool(t, "mkfs.ext4")
	imgPath := filepath.Join(t.TempDir(), "test.ext4")
	args := append([]string{"-q"}, extraArgs...)
	args = append(args, imgPath, sizeStr)
	cmd := exec.Command(mkfs, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("mkfs.ext4 %v failed: %v\n%s", args, err, out)
	}
	return imgPath
}

func makePureGoExt4Image(t *testing.T, sizeBytes uint64) string {
	t.Helper()
	imgPath := filepath.Join(t.TempDir(), "purego.ext4")
	f, err := os.OpenFile(imgPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatalf("create %s: %v", imgPath, err)
	}
	defer f.Close()
	if err := FormatFile(f, FormatOptions{SizeBytes: sizeBytes}); err != nil {
		t.Fatalf("FormatFile: %v", err)
	}
	return imgPath
}

func runE2fsckOptional(t *testing.T, imgPath string) {
	t.Helper()
	var fsck string
	for _, candidate := range []string{"/usr/sbin/e2fsck", "/sbin/e2fsck", "e2fsck"} {
		if path, err := exec.LookPath(candidate); err == nil {
			fsck = path
			break
		}
	}
	if fsck == "" {
		return
	}
	cmd := exec.Command(fsck, "-fn", imgPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("e2fsck -fn %s failed: %v\n%s", imgPath, err, out)
	}
}

func runE2fsck(t *testing.T, imgPath string) {
	t.Helper()
	fsck := findTool(t, "e2fsck")
	cmd := exec.Command(fsck, "-fn", imgPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("e2fsck -fn %s failed: %v\n%s", imgPath, err, out)
	}
}

func openImageFile(t *testing.T, imgPath string, ro bool) *Image {
	t.Helper()
	flags := os.O_RDWR
	if ro {
		flags = os.O_RDONLY
	}
	f, err := os.OpenFile(imgPath, flags, 0)
	if err != nil {
		t.Fatalf("open %s: %v", imgPath, err)
	}
	dev, err := NewFileDevice(f)
	if err != nil {
		f.Close()
		t.Fatalf("NewFileDevice: %v", err)
	}
	img, err := Open(dev, ro)
	if err != nil {
		dev.Close()
		t.Fatalf("ext4.Open: %v", err)
	}
	return img
}

func TestOpenDefaultMkfsImages(t *testing.T) {
	cases := []struct {
		name      string
		size      string
		extraArgs []string
		wantBS    uint32
	}{
		{name: "default_4M_1K", size: "4M", wantBS: 1024},
		{name: "default_32M_4K", size: "32M", extraArgs: []string{"-b", "4096"}, wantBS: 4096},
		{name: "no_csum_4M", size: "4M", extraArgs: []string{"-O", "^metadata_csum"}, wantBS: 1024},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			imgPath := makeExt4Image(t, tc.size, tc.extraArgs...)
			img := openImageFile(t, imgPath, true)
			defer img.Close()

			if img.BlockSize() != tc.wantBS {
				t.Fatalf("BlockSize() = %d, want %d", img.BlockSize(), tc.wantBS)
			}
			entries, err := img.ReadDir(RootIno)
			if err != nil {
				t.Fatalf("ReadDir(RootIno): %v", err)
			}
			found := map[string]bool{}
			for _, e := range entries {
				found[e.Name] = true
			}
			for _, want := range []string{".", "..", "lost+found"} {
				if !found[want] {
					t.Errorf("root directory missing %q (got %+v)", want, entries)
				}
			}
		})
	}
}

func TestReadWriteAndE2fsck(t *testing.T) {
	for _, tc := range []struct {
		name      string
		size      string
		extraArgs []string
	}{
		{name: "1K_blocks", size: "4M"},
		{name: "4K_blocks_multigroup", size: "32M", extraArgs: []string{"-b", "4096"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imgPath := makeExt4Image(t, tc.size, tc.extraArgs...)
			now := time.Now().Truncate(time.Second)

			img := openImageFile(t, imgPath, false)

			// 1. Create file, write data across multiple blocks, read back.
			f1, _, err := img.CreateRegularFile(RootIno, "hello.txt", 0644, 1000, 1000, now)
			if err != nil {
				t.Fatalf("CreateRegularFile: %v", err)
			}
			payload := bytes.Repeat([]byte("gvisor-ext4-spike-"), 600) // ~10.8 KiB
			n, err := img.WriteData(f1.Ino, 0, payload, now)
			if err != nil || n != len(payload) {
				t.Fatalf("WriteData: n=%d err=%v", n, err)
			}

			got := make([]byte, len(payload)+16)
			rn, err := img.ReadData(f1.Ino, 0, got)
			if err != nil && err != io.EOF {
				t.Fatalf("ReadData: %v", err)
			}
			if rn != len(payload) || !bytes.Equal(got[:rn], payload) {
				t.Fatalf("ReadData mismatch: got %d bytes, want %d", rn, len(payload))
			}

			// 2. Sparse write creating a hole and >4 non-contiguous extents
			// (exercises depth-0 -> depth-1 extent tree promotion + checksum).
			fFrag, _, err := img.CreateRegularFile(RootIno, "sparse.bin", 0600, 0, 0, now)
			if err != nil {
				t.Fatalf("CreateRegularFile(sparse.bin): %v", err)
			}
			bs := uint64(img.BlockSize())
			for i := uint64(0); i < 8; i++ {
				// Leave 2-block holes between 1-block writes -> 8 disjoint extents!
				off := i * 3 * bs
				tag := []byte(fmt.Sprintf("block-%02d", i))
				if _, err := img.WriteData(fFrag.Ino, off, tag, now); err != nil {
					t.Fatalf("sparse WriteData(%d): %v", i, err)
				}
			}
			// Verify hole reads as zeros and written blocks match.
			holeBuf := make([]byte, bs)
			if _, err := img.ReadData(fFrag.Ino, bs, holeBuf); err != nil {
				t.Fatalf("ReadData(hole): %v", err)
			}
			for idx, b := range holeBuf {
				if b != 0 {
					t.Fatalf("hole byte %d = %d, want 0", idx, b)
				}
			}
			for i := uint64(0); i < 8; i++ {
				wantTag := fmt.Sprintf("block-%02d", i)
				buf := make([]byte, len(wantTag))
				if _, err := img.ReadData(fFrag.Ino, i*3*bs, buf); err != nil {
					t.Fatalf("ReadData(sparse %d): %v", i, err)
				}
				if string(buf) != wantTag {
					t.Fatalf("sparse block %d: got %q, want %q", i, buf, wantTag)
				}
			}

			// 3. Truncate down and verify tail zeroing.
			if err := img.Truncate(f1.Ino, 100, now); err != nil {
				t.Fatalf("Truncate(100): %v", err)
			}
			if err := img.Truncate(f1.Ino, 300, now); err != nil {
				t.Fatalf("Truncate(300): %v", err)
			}
			truncBuf := make([]byte, 300)
			rn, err = img.ReadData(f1.Ino, 0, truncBuf)
			if err != nil || rn != 300 {
				t.Fatalf("ReadData after truncate: rn=%d err=%v", rn, err)
			}
			if !bytes.Equal(truncBuf[:100], payload[:100]) {
				t.Fatalf("first 100 bytes corrupted after truncate")
			}
			for i := 100; i < 300; i++ {
				if truncBuf[i] != 0 {
					t.Fatalf("extended byte %d = %d, want 0", i, truncBuf[i])
				}
			}

			// 4. Directories, nested files, hard links, fast & slow symlinks.
			d1, _, err := img.CreateDir(RootIno, "dirA", 0755, 0, 0, now)
			if err != nil {
				t.Fatalf("CreateDir(dirA): %v", err)
			}
			d2, _, err := img.CreateDir(RootIno, "dirB", 0755, 0, 0, now)
			if err != nil {
				t.Fatalf("CreateDir(dirB): %v", err)
			}
			if _, _, err := img.Link(d1.Ino, "hello-link", f1.Ino, now); err != nil {
				t.Fatalf("Link: %v", err)
			}
			fastSym, _, err := img.CreateSymlink(d1.Ino, "fast-sym", "hello-link", 0, 0, now)
			if err != nil {
				t.Fatalf("CreateSymlink(fast): %v", err)
			}
			longTarget := strings.Repeat("a/b/c/", 20) + "target"
			slowSym, _, err := img.CreateSymlink(d1.Ino, "slow-sym", longTarget, 0, 0, now)
			if err != nil {
				t.Fatalf("CreateSymlink(slow): %v", err)
			}
			if gotTarget, err := img.Readlink(fastSym.Ino); err != nil || gotTarget != "hello-link" {
				t.Fatalf("Readlink(fast) = (%q, %v)", gotTarget, err)
			}
			if gotTarget, err := img.Readlink(slowSym.Ino); err != nil || gotTarget != longTarget {
				t.Fatalf("Readlink(slow) = (%q, %v)", gotTarget, err)
			}

			// 5. Rename file across directories and unlink original link.
			if _, _, err := img.Rename(d1.Ino, "hello-link", d2.Ino, "moved-link", true, now); err != nil {
				t.Fatalf("Rename: %v", err)
			}
			if _, rem, _, err := img.Unlink(RootIno, "hello.txt", true, now); err != nil || rem != 1 {
				t.Fatalf("Unlink(hello.txt): rem=%d err=%v", rem, err)
			}

			// Create & remove empty directory (and reject non-empty rmdir).
			if _, _, err := img.CreateDir(d2.Ino, "sub", 0755, 0, 0, now); err != nil {
				t.Fatalf("CreateDir(sub): %v", err)
			}
			if _, _, err := img.RemoveDir(RootIno, "dirB", true, now); !linuxerr.Equals(linuxerr.ENOTEMPTY, err) {
				t.Fatalf("RemoveDir(non-empty) = %v, want ENOTEMPTY", err)
			}
			if _, _, err := img.RemoveDir(d2.Ino, "sub", true, now); err != nil {
				t.Fatalf("RemoveDir(sub): %v", err)
			}

			// 7. Create enough entries in dirA to force multi-block directory growth.
			for i := 0; i < 60; i++ {
				name := fmt.Sprintf("entry-%03d-long-filename-padding", i)
				if _, _, err := img.CreateRegularFile(d1.Ino, name, 0644, 0, 0, now); err != nil {
					t.Fatalf("CreateRegularFile(%s): %v", name, err)
				}
			}
			// Unlink half of them to exercise dirent coalescing and deletion.
			for i := 0; i < 60; i += 2 {
				name := fmt.Sprintf("entry-%03d-long-filename-padding", i)
				if _, _, _, err := img.Unlink(d1.Ino, name, true, now); err != nil {
					t.Fatalf("Unlink(%s): %v", name, err)
				}
			}

			if err := img.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}

			// Validate modified filesystem image with host e2fsck!
			runE2fsck(t, imgPath)

			// Re-open and verify persistence.
			img2 := openImageFile(t, imgPath, true)
			defer img2.Close()
			d2Ent, err := img2.Lookup(RootIno, "dirB")
			if err != nil {
				t.Fatalf("reopen Lookup(dirB): %v", err)
			}
			movedEnt, err := img2.Lookup(d2Ent.Ino, "moved-link")
			if err != nil {
				t.Fatalf("reopen Lookup(moved-link): %v", err)
			}
			reRead := make([]byte, 100)
			if n, err := img2.ReadData(movedEnt.Ino, 0, reRead); err != nil || n != 100 || !bytes.Equal(reRead, payload[:100]) {
				t.Fatalf("reopen ReadData mismatch: n=%d err=%v", n, err)
			}
		})
	}
}

func TestPureGoFormatReadWriteCore(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 16*1024*1024)
	now := time.Now().Truncate(time.Second)

	img := openImageFile(t, imgPath, false)
	f, _, err := img.CreateRegularFile(RootIno, "file.bin", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile: %v", err)
	}
	payload := bytes.Repeat([]byte("purego-ext4-"), 512)
	if n, err := img.WriteData(f.Ino, 0, payload, now); err != nil || n != len(payload) {
		t.Fatalf("WriteData: n=%d err=%v", n, err)
	}
	got := make([]byte, len(payload))
	if n, err := img.ReadData(f.Ino, 0, got); err != nil || n != len(payload) || !bytes.Equal(got, payload) {
		t.Fatalf("ReadData mismatch: n=%d err=%v", n, err)
	}

	// Empty xattr suffix must return EINVAL.
	if err := img.SetXattr(f.Ino, "user.", "v", 0, now); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("SetXattr(user.) = %v, want EINVAL", err)
	}
	if _, err := img.GetXattr(f.Ino, "user."); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("GetXattr(user.) = %v, want EINVAL", err)
	}

	// Hard link on unlinked inode must fail with ENOENT.
	if _, _, _, err := img.Unlink(RootIno, "file.bin", false, now); err != nil {
		t.Fatalf("Unlink: %v", err)
	}
	if _, _, err := img.Link(RootIno, "revive.bin", f.Ino, now); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("Link(unlinked) = %v, want ENOENT", err)
	}
	if err := img.FreeInode(f.Ino); err != nil {
		t.Fatalf("FreeInode: %v", err)
	}

	// Exceeding ext4 max file size must return EFBIG.
	f2, _, err := img.CreateRegularFile(RootIno, "big.bin", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile(big.bin): %v", err)
	}
	if _, err := img.WriteData(f2.Ino, img.MaxFileSize(), []byte("x"), now); !linuxerr.Equals(linuxerr.EFBIG, err) {
		t.Fatalf("WriteData(MaxFileSize) = %v, want EFBIG", err)
	}
	if err := img.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	runE2fsckOptional(t, imgPath)
}

func TestParseSuperBlock64KiBAndBounds(t *testing.T) {
	// Build a minimal valid 64 KiB-block ext4 superblock buffer.
	makeValidSB := func() []byte {
		raw := make([]byte, SuperBlockSize)
		le := binary.LittleEndian
		le.PutUint32(raw[0x00:], 1024)                 // s_inodes_count
		le.PutUint32(raw[0x04:], 1024)                 // s_blocks_count_lo
		le.PutUint32(raw[0x18:], 6)                    // s_log_block_size -> 65536
		le.PutUint32(raw[0x1C:], 6)                    // s_log_cluster_size
		le.PutUint32(raw[0x20:], 1024)                 // s_blocks_per_group
		le.PutUint32(raw[0x24:], 1024)                 // s_clusters_per_group
		le.PutUint32(raw[0x28:], 1024)                 // s_inodes_per_group
		le.PutUint16(raw[0x38:], SuperMagic)           // s_magic
		le.PutUint32(raw[0x4C:], 1)                    // s_rev_level
		le.PutUint16(raw[0x58:], 256)                  // s_inode_size
		le.PutUint32(raw[0x60:], IncompatExtents|Incompat64Bit)
		le.PutUint16(raw[0xFE:], DescSize64)           // s_desc_size
		return raw
	}

	sb, err := ParseSuperBlock(makeValidSB())
	if err != nil {
		t.Fatalf("ParseSuperBlock(64KiB) failed: %v", err)
	}
	if sb.BlockSize != 65536 {
		t.Fatalf("BlockSize = %d, want 65536", sb.BlockSize)
	}

	// Non-power-of-two desc size must be rejected.
	badDesc := makeValidSB()
	binary.LittleEndian.PutUint16(badDesc[0xFE:], 96)
	if _, err := ParseSuperBlock(badDesc); err == nil {
		t.Fatalf("expected error for non-power-of-two s_desc_size=96")
	}

	// s_blocks_per_group > BlockSize*8 must be rejected.
	badBPG := makeValidSB()
	binary.LittleEndian.PutUint32(badBPG[0x20:], 65536*8+1)
	if _, err := ParseSuperBlock(badBPG); err == nil {
		t.Fatalf("expected error for s_blocks_per_group > BlockSize*8")
	}
}

func TestMultiLeafExtentHoleCapping(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 16*1024*1024)
	img := openImageFile(t, imgPath, false)
	defer img.Close()

	now := time.Now().Truncate(time.Second)
	bs := uint64(img.BlockSize())
	f, _, err := img.CreateRegularFile(RootIno, "multileaf.bin", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile: %v", err)
	}

	// Construct a depth-1 extent tree with 2 leaves separated by a hole:
	// Leaf 0 covers logical block 0, Leaf 1 covers logical block 10.
	// Reading a multi-block range [2*bs, 12*bs) starts in the hole after Leaf 0
	// and MUST stop the hole run at block 10 so block 10's data is read intact.
	img.mu.Lock()
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		t.Fatalf("beginOpTxLocked: %v", err)
	}
	err = buildMultiLeafTreeLocked(img, f.Ino, bs)
	_, err = img.finishOpTxLocked(tx, err)
	img.mu.Unlock()
	if err != nil {
		t.Fatalf("build multi-leaf extent tree: %v", err)
	}

	// Read from block 2 (hole after leaf 0) through block 10 (start of leaf 1).
	buf := make([]byte, 9*bs)
	n, err := img.ReadData(f.Ino, 2*bs, buf)
	if err != nil && err != io.EOF {
		t.Fatalf("ReadData: %v", err)
	}
	if n != len(buf) {
		t.Fatalf("ReadData returned %d bytes, want %d", n, len(buf))
	}
	for i := uint64(0); i < 8*bs; i++ {
		if buf[i] != 0 {
			t.Fatalf("hole byte %d = %d, want 0", i, buf[i])
		}
	}
	if !bytes.Equal(buf[8*bs:], bytes.Repeat([]byte("A"), int(bs))) {
		t.Fatalf("leaf 1 block 10 data was zeroed/corrupted across hole boundary")
	}
}

// +checklocks:img.mu
func buildMultiLeafTreeLocked(img *Image, ino uint32, bs uint64) error {
	di, err := img.readInodeLocked(ino)
	if err != nil {
		return err
	}
	leaf0Blk, err := img.allocBlockLocked(0, true)
	if err != nil {
		return err
	}
	leaf1Blk, err := img.allocBlockLocked(0, true)
	if err != nil {
		return err
	}
	data0Blk, err := img.allocBlockLocked(0, false)
	if err != nil {
		return err
	}
	data10Blk, err := img.allocBlockLocked(0, false)
	if err != nil {
		return err
	}
	d0 := bytes.Repeat([]byte("0"), int(bs))
	d10 := bytes.Repeat([]byte("A"), int(bs))
	if err := img.writeDataBlockLocked(data0Blk, d0); err != nil {
		return err
	}
	if err := img.writeDataBlockLocked(data10Blk, d10); err != nil {
		return err
	}

	maxEntries := img.maxBlockExtents()
	leaf0Buf := make([]byte, bs)
	writeExtentHeader(leaf0Buf, extentHeader{magic: ExtentMagic, entries: 1, max: maxEntries, depth: 0})
	writeExtentLeaf(leaf0Buf[ExtentHeaderSize:], extentLeaf{logical: 0, len: 1, physStart: data0Blk})
	img.stampExtentBlock(di, leaf0Buf)
	if err := img.writeMetaBlockLocked(leaf0Blk, leaf0Buf); err != nil {
		return err
	}

	leaf1Buf := make([]byte, bs)
	writeExtentHeader(leaf1Buf, extentHeader{magic: ExtentMagic, entries: 1, max: maxEntries, depth: 0})
	writeExtentLeaf(leaf1Buf[ExtentHeaderSize:], extentLeaf{logical: 10, len: 1, physStart: data10Blk})
	img.stampExtentBlock(di, leaf1Buf)
	if err := img.writeMetaBlockLocked(leaf1Blk, leaf1Buf); err != nil {
		return err
	}

	clear(di.Block[:])
	writeExtentHeader(di.Block[:], extentHeader{magic: ExtentMagic, entries: 2, max: 4, depth: 1})
	writeExtentIdx(di.Block[ExtentHeaderSize:], extentIdx{logical: 0, leaf: leaf0Blk})
	writeExtentIdx(di.Block[ExtentHeaderSize+ExtentEntrySize:], extentIdx{logical: 10, leaf: leaf1Blk})
	di.Size = 11 * bs
	di.Blocks = 4 * (bs / 512)
	return img.writeInodeLocked(di)
}

func TestMalformedStructuresNoPanic(t *testing.T) {
	// Malformed extent header with entries > slice capacity must fail without panic.
	badExt := make([]byte, 60)
	le := binary.LittleEndian
	le.PutUint16(badExt[0:], ExtentMagic)
	le.PutUint16(badExt[2:], 100) // entries far larger than 60 bytes
	le.PutUint16(badExt[4:], 100)
	le.PutUint16(badExt[6:], 0)
	if _, err := parseExtentHeader(badExt); err == nil {
		t.Fatalf("expected error for out-of-bounds extent entries")
	}
	// Depth > maxExtentDepth must be rejected.
	le.PutUint16(badExt[2:], 1)
	le.PutUint16(badExt[4:], 4)
	le.PutUint16(badExt[6:], 6)
	if _, err := parseExtentHeader(badExt); err == nil {
		t.Fatalf("expected error for extent depth > 5")
	}

	// Oversized symlink (> PATH_MAX) must be rejected.
	imgPath := makePureGoExt4Image(t, 16*1024*1024)
	img := openImageFile(t, imgPath, false)
	defer img.Close()
	if _, _, err := img.CreateSymlink(RootIno, "toolong", strings.Repeat("x", linux.PATH_MAX+1), 0, 0, time.Now()); !linuxerr.Equals(linuxerr.ENAMETOOLONG, err) {
		t.Fatalf("CreateSymlink(>PATH_MAX) = %v, want ENAMETOOLONG", err)
	}
}
