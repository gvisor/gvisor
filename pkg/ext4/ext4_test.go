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

	"golang.org/x/sys/unix"

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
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

type openDefaultMkfsCase struct {
	name      string
	size      string
	extraArgs []string
	wantBS    uint32
}

func (tc openDefaultMkfsCase) run(t *testing.T) {
	imgPath := makeExt4Image(t, tc.size, tc.extraArgs...)
	img := openImageFile(t, imgPath, true)
	defer img.Close()

	if img.BlockSize() != tc.wantBS {
		t.Fatalf("BlockSize() = %d, want %d", img.BlockSize(), tc.wantBS)
	}
	entries, err := img.ReadDir(ext4abi.RootIno)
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
}

func TestOpenDefaultMkfsImages(t *testing.T) {
	cases := []openDefaultMkfsCase{
		{name: "default_4M_1K", size: "4M", wantBS: 1024},
		{name: "default_32M_4K", size: "32M", extraArgs: []string{"-b", "4096"}, wantBS: 4096},
		{name: "no_csum_4M", size: "4M", extraArgs: []string{"-O", "^metadata_csum"}, wantBS: 1024},
	}

	for _, tc := range cases {
		t.Run(tc.name, tc.run)
	}
}

type readWriteE2fsckCase struct {
	name      string
	size      string
	extraArgs []string
}

func (tc readWriteE2fsckCase) run(t *testing.T) {
	imgPath := makeExt4Image(t, tc.size, tc.extraArgs...)
	now := time.Now().Truncate(time.Second)

	img := openImageFile(t, imgPath, false)

	// 1. Create file, write data across multiple blocks, read back.
	f1, _, err := img.CreateRegularFile(ext4abi.RootIno, "hello.txt", 0644, 1000, 1000, now)
	if err != nil {
		t.Fatalf("CreateRegularFile: %v", err)
	}
	payload := bytes.Repeat([]byte("gvisor-ext4-data-"), 600) // ~10.8 KiB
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
	fFrag, _, err := img.CreateRegularFile(ext4abi.RootIno, "sparse.bin", 0600, 0, 0, now)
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
	d1, _, err := img.CreateDir(ext4abi.RootIno, "dirA", 0755, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateDir(dirA): %v", err)
	}
	d2, _, err := img.CreateDir(ext4abi.RootIno, "dirB", 0755, 0, 0, now)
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
	if _, rem, _, err := img.Unlink(ext4abi.RootIno, "hello.txt", true, now); err != nil || rem != 1 {
		t.Fatalf("Unlink(hello.txt): rem=%d err=%v", rem, err)
	}

	// Create & remove empty directory (and reject non-empty rmdir).
	if _, _, err := img.CreateDir(d2.Ino, "sub", 0755, 0, 0, now); err != nil {
		t.Fatalf("CreateDir(sub): %v", err)
	}
	if _, _, err := img.RemoveDir(ext4abi.RootIno, "dirB", true, now); !linuxerr.Equals(linuxerr.ENOTEMPTY, err) {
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
	d2Ent, err := img2.Lookup(ext4abi.RootIno, "dirB")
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
}

func TestReadWriteAndE2fsck(t *testing.T) {
	cases := []readWriteE2fsckCase{
		{name: "1K_blocks", size: "4M"},
		{name: "4K_blocks_multigroup", size: "32M", extraArgs: []string{"-b", "4096"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, tc.run)
	}
}

// TestWriteThroughRenamedInode fixes the ordering of lookup, rename and
// write. The source inode stays linked throughout the sequence.
func TestWriteThroughRenamedInode(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 16<<20)
	img := openImageFile(t, imgPath, false)
	defer img.Close()
	now := time.Unix(1700000000, 0)
	const root = ext4abi.RootIno
	if _, _, err := img.CreateRegularFile(root, "target", 0o644, 0, 0, now); err != nil {
		t.Fatal(err)
	}
	before, err := img.Lookup(root, "target")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := img.Rename(root, "target", root, "moved", true, now); err != nil {
		t.Fatal(err)
	}
	want := []byte("updated")
	if n, err := img.WriteData(before.Ino, 0, want, now); err != nil || n != len(want) {
		t.Fatalf("WriteData: n=%d, err=%v", n, err)
	}
	if _, err := img.Lookup(root, "target"); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("Lookup(target) error = %v, want ENOENT", err)
	}
	after, err := img.Lookup(root, "moved")
	if err != nil {
		t.Fatal(err)
	}
	if after.Ino != before.Ino {
		t.Fatalf("moved inode = %d, want %d", after.Ino, before.Ino)
	}
	got := make([]byte, len(want))
	if n, err := img.ReadData(after.Ino, 0, got); err != nil || n != len(want) || !bytes.Equal(got, want) {
		t.Fatalf("ReadData(moved) = %q, n=%d, err=%v; want %q", got, n, err, want)
	}
}

func TestPureGoFormatReadWriteCore(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 16*1024*1024)
	now := time.Now().Truncate(time.Second)

	img := openImageFile(t, imgPath, false)
	f, _, err := img.CreateRegularFile(ext4abi.RootIno, "file.bin", 0644, 0, 0, now)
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
	if _, _, _, err := img.Unlink(ext4abi.RootIno, "file.bin", false, now); err != nil {
		t.Fatalf("Unlink: %v", err)
	}
	if _, _, err := img.Link(ext4abi.RootIno, "revive.bin", f.Ino, now); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("Link(unlinked) = %v, want ENOENT", err)
	}
	if err := img.FreeInode(f.Ino); err != nil {
		t.Fatalf("FreeInode: %v", err)
	}

	// Exceeding ext4 max file size must return EFBIG.
	f2, _, err := img.CreateRegularFile(ext4abi.RootIno, "big.bin", 0644, 0, 0, now)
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

func TestMultiLeafExtentHoleCapping(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 16*1024*1024)
	img := openImageFile(t, imgPath, false)
	defer img.Close()

	now := time.Now().Truncate(time.Second)
	bs := uint64(img.BlockSize())
	f, _, err := img.CreateRegularFile(ext4abi.RootIno, "multileaf.bin", 0644, 0, 0, now)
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
	writeExtentHeader(leaf0Buf, extentHeader{magic: ext4abi.ExtentMagic, entries: 1, max: maxEntries, depth: 0})
	writeExtentLeaf(leaf0Buf[ext4abi.ExtentHeaderSize:], extentLeaf{logical: 0, len: 1, physStart: data0Blk})
	img.stampExtentBlock(di, leaf0Buf)
	if err := img.writeMetaBlockLocked(leaf0Blk, leaf0Buf); err != nil {
		return err
	}

	leaf1Buf := make([]byte, bs)
	writeExtentHeader(leaf1Buf, extentHeader{magic: ext4abi.ExtentMagic, entries: 1, max: maxEntries, depth: 0})
	writeExtentLeaf(leaf1Buf[ext4abi.ExtentHeaderSize:], extentLeaf{logical: 10, len: 1, physStart: data10Blk})
	img.stampExtentBlock(di, leaf1Buf)
	if err := img.writeMetaBlockLocked(leaf1Blk, leaf1Buf); err != nil {
		return err
	}

	clear(di.Block[:])
	writeExtentHeader(di.Block[:], extentHeader{magic: ext4abi.ExtentMagic, entries: 2, max: 4, depth: 1})
	writeExtentIdx(di.Block[ext4abi.ExtentHeaderSize:], extentIdx{logical: 0, leaf: leaf0Blk})
	writeExtentIdx(di.Block[ext4abi.ExtentHeaderSize+ext4abi.ExtentEntrySize:], extentIdx{logical: 10, leaf: leaf1Blk})
	di.Size = 11 * bs
	di.Blocks = 4 * (bs / 512)
	return img.writeInodeLocked(di)
}

func TestMalformedStructuresNoPanic(t *testing.T) {
	// Malformed extent header with entries > slice capacity must fail without panic.
	badExt := make([]byte, 60)
	le := binary.LittleEndian
	le.PutUint16(badExt[0:], ext4abi.ExtentMagic)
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
	if _, _, err := img.CreateSymlink(ext4abi.RootIno, "toolong", strings.Repeat("x", linux.PATH_MAX+1), 0, 0, time.Now()); !linuxerr.Equals(linuxerr.ENAMETOOLONG, err) {
		t.Fatalf("CreateSymlink(>PATH_MAX) = %v, want ENAMETOOLONG", err)
	}
}

func TestHTreeIndexedDirectory(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 64*1024*1024)
	img := openImageFile(t, imgPath, false)

	now := time.Now().Truncate(time.Second)
	dir, _, err := img.CreateDir(ext4abi.RootIno, "htree", 0755, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateDir: %v", err)
	}
	parent2, _, err := img.CreateDir(ext4abi.RootIno, "dest", 0755, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateDir(dest): %v", err)
	}

	// 1,200 files promotes linear -> HTree and exercises many leaf splits.
	const total = 1200
	inodes := make(map[string]uint32, total)
	for i := 0; i < total; i++ {
		name := fmt.Sprintf("entry-%05d-htree-name", i)
		fi, _, err := img.CreateRegularFile(dir.Ino, name, 0644, 0, 0, now)
		if err != nil {
			t.Fatalf("CreateRegularFile(%s): %v", name, err)
		}
		inodes[name] = fi.Ino
	}

	// Verify EXT4_INDEX_FL was set on dir.
	di, err := img.ReadInode(dir.Ino)
	if err != nil {
		t.Fatalf("ReadInode(htree): %v", err)
	}
	if di.Flags&ext4abi.InodeIndexFl == 0 {
		t.Fatalf("expected EXT4_INDEX_FL set on 1200-entry dir")
	}

	// Verify O(log N) lookup of every entry plus "." and "..".
	if dot, err := img.Lookup(dir.Ino, "."); err != nil || dot.Ino != dir.Ino {
		t.Fatalf("Lookup(.) = %+v, err=%v", dot, err)
	}
	if dotdot, err := img.Lookup(dir.Ino, ".."); err != nil || dotdot.Ino != ext4abi.RootIno {
		t.Fatalf("Lookup(..) = %+v, err=%v", dotdot, err)
	}
	for name, wantIno := range inodes {
		ent, err := img.Lookup(dir.Ino, name)
		if err != nil || ent.Ino != wantIno {
			t.Fatalf("Lookup(%s) = (%+v, %v), want ino=%d", name, ent, err, wantIno)
		}
	}

	// Rename an entry inside the HTree dir and move the HTree dir itself across
	// parents (updating ".." in dx_root and re-stamping dx_tail checksum).
	if _, _, err := img.Rename(dir.Ino, "entry-00010-htree-name", dir.Ino, "renamed-00010", true, now); err != nil {
		t.Fatalf("Rename within HTree dir: %v", err)
	}
	if _, _, err := img.Rename(ext4abi.RootIno, "htree", parent2.Ino, "htree_moved", true, now); err != nil {
		t.Fatalf("Rename HTree dir across parents: %v", err)
	}
	if dotdot, err := img.Lookup(dir.Ino, ".."); err != nil || dotdot.Ino != parent2.Ino {
		t.Fatalf("post-move Lookup(..) = %+v, err=%v, want %d", dotdot, err, parent2.Ino)
	}

	// Unlink half the entries, then insert 300 replacements.
	for i := 0; i < total; i += 2 {
		if i == 10 {
			continue
		}
		name := fmt.Sprintf("entry-%05d-htree-name", i)
		if _, _, _, err := img.Unlink(dir.Ino, name, true, now); err != nil {
			t.Fatalf("Unlink(%s): %v", name, err)
		}
	}
	for i := 0; i < 300; i++ {
		name := fmt.Sprintf("replacement-%05d", i)
		if _, _, err := img.CreateRegularFile(dir.Ino, name, 0644, 0, 0, now); err != nil {
			t.Fatalf("CreateRegularFile(%s): %v", name, err)
		}
	}

	// Verify ReadDir sees exact live entry count (+ "." and "..").
	entries, err := img.ReadDir(dir.Ino)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	wantCount := (total - (total/2 - 1)) + 300 + 2
	if len(entries) != wantCount {
		t.Fatalf("ReadDir len = %d, want %d", len(entries), wantCount)
	}

	if err := img.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	runE2fsckOptional(t, imgPath)
}

func TestArbitraryDepthExtentBTreeAndTruncate(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 64*1024*1024)
	img := openImageFile(t, imgPath, false)

	now := time.Now().Truncate(time.Second)
	bs := uint64(img.BlockSize())
	f, _, err := img.CreateRegularFile(ext4abi.RootIno, "deep_extents.bin", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile: %v", err)
	}

	// Write 1,500 disjoint 1-block extents at even logical blocks (0, 2, 4, ...).
	// A 4 KiB extent leaf holds 340 extents and root holds 4 indices (1,360 leaves
	// max at depth 1), so 1,500 disjoint extents forces depth 0 -> 1 -> 2!
	const numExtents = 1500
	blkData := make([]byte, bs)
	for i := 0; i < numExtents; i++ {
		lblock := uint64(i * 2)
		binary.LittleEndian.PutUint32(blkData[0:4], uint32(i+1))
		binary.LittleEndian.PutUint32(blkData[bs-4:bs], uint32(i+1)^0xA5A55A5A)
		if _, err := img.WriteData(f.Ino, lblock*bs, blkData, now); err != nil {
			t.Fatalf("WriteData(extent %d): %v", i, err)
		}
	}

	di, err := img.ReadInode(f.Ino)
	if err != nil {
		t.Fatalf("ReadInode: %v", err)
	}
	hdr, err := parseExtentHeader(di.Block[:])
	if err != nil {
		t.Fatalf("parseExtentHeader: %v", err)
	}
	if hdr.depth < 2 {
		t.Fatalf("expected extent tree depth >= 2 for %d disjoint extents, got %d", numExtents, hdr.depth)
	}

	// Verify reads of written extents and intervening holes.
	got := make([]byte, bs)
	for i := 0; i < numExtents; i += 37 {
		lblock := uint64(i * 2)
		n, err := img.ReadData(f.Ino, lblock*bs, got)
		if err != nil || n != int(bs) {
			t.Fatalf("ReadData(%d): n=%d err=%v", i, n, err)
		}
		if binary.LittleEndian.Uint32(got[0:4]) != uint32(i+1) || binary.LittleEndian.Uint32(got[bs-4:bs]) != uint32(i+1)^0xA5A55A5A {
			t.Fatalf("data mismatch at extent %d", i)
		}
		// Odd block should be a zero hole.
		n, err = img.ReadData(f.Ino, (lblock+1)*bs, got)
		if err != nil && err != io.EOF {
			t.Fatalf("ReadData(hole %d): %v", i, err)
		}
		for _, b := range got[:n] {
			if b != 0 {
				t.Fatalf("non-zero byte in hole after extent %d", i)
			}
		}
	}

	// Truncate halfway through the depth-2 tree and verify e2fsck clean.
	halfSize := uint64(750*2) * bs
	if err := img.Truncate(f.Ino, halfSize, now); err != nil {
		t.Fatalf("Truncate(half): %v", err)
	}
	if err := img.Close(); err != nil {
		t.Fatalf("Close after half truncate: %v", err)
	}
	runE2fsckOptional(t, imgPath)

	// Reopen, verify surviving extent 749, then truncate to 0 and re-verify e2fsck.
	img2 := openImageFile(t, imgPath, false)
	if n, err := img2.ReadData(f.Ino, uint64(749*2)*bs, got); err != nil || n != int(bs) || binary.LittleEndian.Uint32(got[0:4]) != 750 {
		t.Fatalf("post-truncate ReadData(749): n=%d err=%v val=%d", n, err, binary.LittleEndian.Uint32(got[0:4]))
	}
	if err := img2.Truncate(f.Ino, 0, now); err != nil {
		t.Fatalf("Truncate(0): %v", err)
	}
	if err := img2.Close(); err != nil {
		t.Fatalf("Close after zero truncate: %v", err)
	}
	runE2fsckOptional(t, imgPath)
}

func TestUnwrittenExtentConversion(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 16*1024*1024)
	img := openImageFile(t, imgPath, false)

	now := time.Now().Truncate(time.Second)
	bs := uint64(img.BlockSize())
	f, _, err := img.CreateRegularFile(ext4abi.RootIno, "falloc.bin", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile: %v", err)
	}

	// Preallocate a 10-block unwritten extent [0..10) with non-zero garbage on
	// disk to verify reads return zeros and partial-edge conversion zeroes edges.
	img.lockForMutation(true)
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		t.Fatalf("beginOpTxLocked: %v", err)
	}
	opErr := setupUnwrittenExtentLocked(img, f.Ino, 10, bs)
	if err := img.finishOpTxAndUnlock(tx, opErr); err != nil {
		t.Fatalf("setup unwritten extent: %v", err)
	}

	// Reading unwritten extent must return all zeros.
	full := make([]byte, 10*bs)
	if n, err := img.ReadData(f.Ino, 0, full); err != nil || n != len(full) {
		t.Fatalf("ReadData(unwritten): n=%d err=%v", n, err)
	}
	for i, b := range full {
		if b != 0 {
			t.Fatalf("unwritten byte %d = 0x%x, want 0", i, b)
		}
	}

	// Write 4096 bytes starting at offset 3*bs + 512 (splitting into leading
	// unwritten [0..3), written [3..5), trailing unwritten [5..10) with partial
	// zeroed edges in block 3 [0..512) and block 4 [512..4096)).
	payload := bytes.Repeat([]byte{0x5A}, int(bs))
	writeOff := 3*bs + 512
	if _, err := img.WriteData(f.Ino, writeOff, payload, now); err != nil {
		t.Fatalf("WriteData over unwritten extent: %v", err)
	}
	if n, err := img.ReadData(f.Ino, 0, full); err != nil || n != len(full) {
		t.Fatalf("ReadData(post-convert): n=%d err=%v", n, err)
	}
	for i := uint64(0); i < 10*bs; i++ {
		want := byte(0)
		if i >= writeOff && i < writeOff+uint64(len(payload)) {
			want = 0x5A
		}
		if full[i] != want {
			t.Fatalf("byte %d = 0x%x, want 0x%x", i, full[i], want)
		}
	}

	if err := img.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	runE2fsckOptional(t, imgPath)
}

func TestExternalXattrBlockAndFree(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 16*1024*1024)
	img := openImageFile(t, imgPath, false)

	now := time.Now().Truncate(time.Second)
	f, _, err := img.CreateRegularFile(ext4abi.RootIno, "xattr.bin", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile: %v", err)
	}
	baseFree := img.SuperBlock().FreeBlocksCount

	// Inline xattr fits in ibody.
	if err := img.SetXattr(f.Ino, "trusted.overlay.opaque", "y", 0, now); err != nil {
		t.Fatalf("SetXattr(inline): %v", err)
	}
	// Large 2,500-byte xattr spills to external xattr block (i_file_acl).
	bigVal := strings.Repeat("X", 2500)
	if err := img.SetXattr(f.Ino, "user.big", bigVal, linux.XATTR_CREATE, now); err != nil {
		t.Fatalf("SetXattr(big): %v", err)
	}
	for i := 0; i < 8; i++ {
		if err := img.SetXattr(f.Ino, fmt.Sprintf("user.k%d", i), fmt.Sprintf("val-%d", i), 0, now); err != nil {
			t.Fatalf("SetXattr(k%d): %v", i, err)
		}
	}

	di, err := img.ReadInode(f.Ino)
	if err != nil {
		t.Fatalf("ReadInode: %v", err)
	}
	if di.FileACL == 0 {
		t.Fatalf("expected non-zero i_file_acl after large xattr")
	}
	gotBig, err := img.GetXattr(f.Ino, "user.big")
	if err != nil || gotBig != bigVal {
		t.Fatalf("GetXattr(user.big): len=%d err=%v", len(gotBig), err)
	}
	names, err := img.ListXattr(f.Ino)
	if err != nil || len(names) != 10 {
		t.Fatalf("ListXattr = %v (err=%v), want 10 attrs", names, err)
	}
	// Replace existing external xattr with a different value.
	bigVal2 := strings.Repeat("Y", 2600)
	if err := img.SetXattr(f.Ino, "user.big", bigVal2, linux.XATTR_REPLACE, now); err != nil {
		t.Fatalf("SetXattr(replace big): %v", err)
	}

	// Verify e2fsck approves external xattr block hash, checksum, and i_blocks.
	if err := img.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	runE2fsckOptional(t, imgPath)

	// Reopen, verify value survived, remove all external xattrs (should free
	// i_file_acl), and test FreeInode freeing an external xattr block directly.
	img2 := openImageFile(t, imgPath, false)
	if v, err := img2.GetXattr(f.Ino, "user.big"); err != nil || v != bigVal2 {
		t.Fatalf("post-remount GetXattr(user.big): len=%d err=%v", len(v), err)
	}
	if err := img2.RemoveXattr(f.Ino, "user.big", now); err != nil {
		t.Fatalf("RemoveXattr(user.big): %v", err)
	}
	for i := 0; i < 8; i++ {
		if err := img2.RemoveXattr(f.Ino, fmt.Sprintf("user.k%d", i), now); err != nil {
			t.Fatalf("RemoveXattr(k%d): %v", i, err)
		}
	}
	di2, err := img2.ReadInode(f.Ino)
	if err != nil {
		t.Fatalf("ReadInode after remove: %v", err)
	}
	if di2.FileACL != 0 {
		t.Fatalf("expected i_file_acl == 0 after removing all external xattrs, got %d", di2.FileACL)
	}

	// Verify fast symlink with an external xattr block still reads back cleanly
	// via Readlink (Linux ext4_inode_is_fast_symlink subtracts ea_blocks).
	sym, _, err := img2.CreateSymlink(ext4abi.RootIno, "fast_xattr_sym", "short_target", 0, 0, now)
	if err != nil {
		t.Fatalf("CreateSymlink: %v", err)
	}
	if err := img2.SetXattr(sym.Ino, "user.symbig", bigVal, 0, now); err != nil {
		t.Fatalf("SetXattr(fast symlink): %v", err)
	}
	if gotTarget, err := img2.Readlink(sym.Ino); err != nil || gotTarget != "short_target" {
		t.Fatalf("Readlink(fast symlink + external xattr) = (%q, %v), want %q", gotTarget, err, "short_target")
	}
	if _, _, _, err := img2.Unlink(ext4abi.RootIno, "fast_xattr_sym", true, now); err != nil {
		t.Fatalf("Unlink(fast_xattr_sym): %v", err)
	}

	// Test CoW on a shared external xattr block (h_refcount == 2) between two inodes.
	shared1, _, err := img2.CreateRegularFile(ext4abi.RootIno, "shared1", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile(shared1): %v", err)
	}
	shared2, _, err := img2.CreateRegularFile(ext4abi.RootIno, "shared2", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile(shared2): %v", err)
	}
	if err := img2.SetXattr(shared1.Ino, "user.shared", bigVal, 0, now); err != nil {
		t.Fatalf("SetXattr(shared1): %v", err)
	}
	img2.lockForMutation(false)
	tx, err := img2.beginOpTxLocked()
	if err != nil {
		img2.mu.Unlock()
		t.Fatalf("beginOpTxLocked: %v", err)
	}
	shareErr := shareExternalXattrBlockLocked(img2, shared1.Ino, shared2.Ino)
	if err := img2.finishOpTxAndUnlock(tx, shareErr); err != nil {
		t.Fatalf("shareExternalXattrBlockLocked: %v", err)
	}
	// Mutating shared2 must CoW into a new block without altering shared1.
	if err := img2.SetXattr(shared2.Ino, "user.shared", bigVal2, linux.XATTR_REPLACE, now); err != nil {
		t.Fatalf("SetXattr(shared2 CoW): %v", err)
	}
	if v1, err := img2.GetXattr(shared1.Ino, "user.shared"); err != nil || v1 != bigVal {
		t.Fatalf("shared1 xattr mutated by CoW: len=%d err=%v", len(v1), err)
	}
	if v2, err := img2.GetXattr(shared2.Ino, "user.shared"); err != nil || v2 != bigVal2 {
		t.Fatalf("shared2 xattr mismatch after CoW: len=%d err=%v", len(v2), err)
	}
	if _, _, _, err := img2.Unlink(ext4abi.RootIno, "shared1", true, now); err != nil {
		t.Fatalf("Unlink(shared1): %v", err)
	}
	if _, _, _, err := img2.Unlink(ext4abi.RootIno, "shared2", true, now); err != nil {
		t.Fatalf("Unlink(shared2): %v", err)
	}

	// Create a second file with an external xattr block and unlink+free it.
	f2, _, err := img2.CreateRegularFile(ext4abi.RootIno, "xattr_del.bin", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile(xattr_del): %v", err)
	}
	if err := img2.SetXattr(f2.Ino, "user.payload", bigVal, 0, now); err != nil {
		t.Fatalf("SetXattr(xattr_del): %v", err)
	}
	if _, _, _, err := img2.Unlink(ext4abi.RootIno, "xattr_del.bin", true, now); err != nil {
		t.Fatalf("Unlink(xattr_del): %v", err)
	}
	if gotFree := img2.SuperBlock().FreeBlocksCount; gotFree != baseFree {
		t.Fatalf("FreeBlocksCount = %d, want %d (external xattr block leaked)", gotFree, baseFree)
	}
	if err := img2.Close(); err != nil {
		t.Fatalf("Close2: %v", err)
	}
	runE2fsckOptional(t, imgPath)
}

// +checklocks:img.mu
func shareExternalXattrBlockLocked(img *Image, srcIno, dstIno uint32) error {
	src, err := img.readInodeLocked(srcIno)
	if err != nil {
		return err
	}
	dst, err := img.readInodeLocked(dstIno)
	if err != nil {
		return err
	}
	_, refcount, raw, err := img.parseExternalXattrsLocked(src, true /* keepRaw */)
	if err != nil {
		return err
	}
	le := binary.LittleEndian
	le.PutUint32(raw[0x04:0x08], refcount+1)
	if img.sb.HasMetadataCsum() {
		le.PutUint32(raw[0x10:0x14], xattrBlockChecksum(img.sb, src.FileACL, raw))
	}
	if err := img.writeMetaBlockLocked(src.FileACL, raw); err != nil {
		return err
	}
	dst.FileACL = src.FileACL
	dst.AddFSBlocks(1, img.sb.BlockSize)
	return img.writeInodeLocked(dst)
}

func TestSparsePunchHoleReclaimsHostDisk(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 32*1024*1024)
	img := openImageFile(t, imgPath, false)

	now := time.Now().Truncate(time.Second)
	f, _, err := img.CreateRegularFile(ext4abi.RootIno, "reclaim.bin", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile: %v", err)
	}
	data := bytes.Repeat([]byte{0x42}, 8*1024*1024)
	if _, err := img.WriteData(f.Ino, 0, data, now); err != nil {
		t.Fatalf("WriteData(8MiB): %v", err)
	}
	if err := img.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	var stBefore unix.Stat_t
	if err := unix.Stat(imgPath, &stBefore); err != nil {
		t.Fatalf("Stat before unlink: %v", err)
	}

	if _, _, _, err := img.Unlink(ext4abi.RootIno, "reclaim.bin", true, now); err != nil {
		t.Fatalf("Unlink: %v", err)
	}
	if err := img.Commit(); err != nil {
		t.Fatalf("Commit after unlink: %v", err)
	}
	var stAfter unix.Stat_t
	if err := unix.Stat(imgPath, &stAfter); err != nil {
		t.Fatalf("Stat after unlink: %v", err)
	}
	if err := img.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	runE2fsckOptional(t, imgPath)

	// On host filesystems supporting FALLOC_FL_PUNCH_HOLE (ext4/xfs/tmpfs/btrfs),
	// host allocated bytes should drop by roughly the 8 MiB file size.
	if fdev, ok := img.dev.(*FileDevice); ok && !fdev.punchUnsupported.Load() {
		reclaimedBytes := (stBefore.Blocks - stAfter.Blocks) * 512
		if reclaimedBytes < 6*1024*1024 {
			t.Fatalf("expected >= 6 MiB host disk reclaimed by PUNCH_HOLE, got %d bytes (before=%d after=%d blocks)",
				reclaimedBytes, stBefore.Blocks, stAfter.Blocks)
		}
	}
}

// +checklocks:img.mu
func setupUnwrittenExtentLocked(img *Image, ino uint32, blocks uint32, bs uint64) error {
	if blocks == 0 || blocks >= ext4abi.ExtentMaxInitLen {
		return errInvalid("unwritten extent length out of range")
	}
	di, err := img.readInodeLocked(ino)
	if err != nil {
		return err
	}
	phys, got, err := img.allocContiguousBlocksLocked(0, blocks, false, false)
	if err != nil || got != blocks {
		return fmt.Errorf("alloc %d contiguous blocks: got=%d err=%v", blocks, got, err)
	}
	garbage := bytes.Repeat([]byte{0xEE}, int(uint64(blocks)*bs))
	if _, err := img.dev.WriteAt(garbage, int64(phys*bs)); err != nil {
		return err
	}
	path, err := img.findExtentPathLocked(di, 0)
	if err != nil {
		return err
	}
	leafLvl := &path[len(path)-1]
	leaves := readNodeLeaves(leafLvl.buf, leafLvl.hdr.entries)
	leaves = append(leaves, extentLeaf{
		logical:   0,
		len:       uint16(blocks) + ext4abi.ExtentMaxInitLen,
		physStart: phys,
	})
	addedMeta, err := img.replaceLeavesInPathLocked(di, path, leaves)
	if err != nil {
		return err
	}
	di.AddFSBlocks(uint64(blocks)+addedMeta, img.sb.BlockSize)
	di.Size = uint64(blocks) * bs
	return img.writeInodeLocked(di)
}

func TestSymlinkFastSlowBoundary(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 16<<20)
	img := openImageFile(t, imgPath, false)
	now := time.Unix(1700000000, 0)

	fastTarget := strings.Repeat("a", ext4abi.FastSymlinkMaxLen)   // 59 bytes -> fast inline
	slowTarget := strings.Repeat("b", ext4abi.FastSymlinkMaxLen+1) // 60 bytes -> slow extent

	fastIno, _, err := img.CreateSymlink(ext4abi.RootIno, "fast59", fastTarget, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateSymlink(fast59): %v", err)
	}
	if fastIno.Flags&ext4abi.InodeExtentsFl != 0 || fastIno.Blocks != 0 {
		t.Fatalf("59-byte symlink must be stored inline without extents: flags=0x%x blocks=%d", fastIno.Flags, fastIno.Blocks)
	}

	slowIno, _, err := img.CreateSymlink(ext4abi.RootIno, "slow60", slowTarget, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateSymlink(slow60): %v", err)
	}
	if slowIno.Flags&ext4abi.InodeExtentsFl == 0 || slowIno.Blocks == 0 {
		t.Fatalf("60-byte symlink must allocate an extent block: flags=0x%x blocks=%d", slowIno.Flags, slowIno.Blocks)
	}

	gotFast, err := img.Readlink(fastIno.Ino)
	if err != nil || gotFast != fastTarget {
		t.Fatalf("Readlink(fast59) = (%q, %v), want %q", gotFast, err, fastTarget)
	}
	gotSlow, err := img.Readlink(slowIno.Ino)
	if err != nil || gotSlow != slowTarget {
		t.Fatalf("Readlink(slow60) = (%q, %v), want %q", gotSlow, err, slowTarget)
	}
	if err := img.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	runE2fsckOptional(t, imgPath)
}

func TestHTreeTwoLevelPromotion(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 128*1024*1024)
	f, err := os.OpenFile(imgPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	dev, err := NewFileDevice(f)
	if err != nil {
		f.Close()
		t.Fatalf("NewFileDevice: %v", err)
	}
	img, err := OpenWithOptions(dev, OpenOptions{
		CommitMode: CommitModeBatched,
		SyncMode:   SyncModeNoFsync,
	})
	if err != nil {
		dev.Close()
		t.Fatalf("OpenWithOptions: %v", err)
	}

	now := time.Now().Truncate(time.Second)
	dir, _, err := img.CreateDir(ext4abi.RootIno, "twolevel", 0755, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateDir: %v", err)
	}
	// Use 240-byte filenames (16 entries/4KiB leaf) so ~6,500 hard links to a
	// single target exceed dx_root's 507-leaf cap and promote indirect_levels 0->1.
	target, _, err := img.CreateRegularFile(ext4abi.RootIno, "target", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile: %v", err)
	}
	pad := strings.Repeat("p", 230)
	const total = 6500
	for i := 0; i < total; i++ {
		name := fmt.Sprintf("e%05d_%s", i, pad)
		if _, _, err := img.Link(dir.Ino, name, target.Ino, now); err != nil {
			t.Fatalf("Link(%d): %v", i, err)
		}
	}

	// Verify indirect_levels == 1 in dx_root block 0.
	img.mu.Lock()
	di, err := img.readInodeLocked(dir.Ino)
	if err != nil {
		img.mu.Unlock()
		t.Fatalf("readInodeLocked: %v", err)
	}
	_, _, indirect, _, err := img.dxProbeLocked(di, fmt.Sprintf("e%05d_%s", total-1, pad))
	img.mu.Unlock()
	if err != nil {
		t.Fatalf("dxProbeLocked: %v", err)
	}
	if indirect != 1 {
		t.Fatalf("expected 2-level HTree (indirect_levels=1), got %d", indirect)
	}

	// Spot-check lookups across the 2-level tree and unlink a few entries.
	for _, idx := range []int{0, 1, 1234, 3456, 5678, total - 1} {
		name := fmt.Sprintf("e%05d_%s", idx, pad)
		ent, err := img.Lookup(dir.Ino, name)
		if err != nil || ent.Ino != target.Ino {
			t.Fatalf("Lookup(%d) = (%+v, %v), want ino=%d", idx, ent, err, target.Ino)
		}
	}
	if _, _, _, err := img.Unlink(dir.Ino, fmt.Sprintf("e%05d_%s", 3456, pad), false, now); err != nil {
		t.Fatalf("Unlink in 2-level HTree: %v", err)
	}
	if err := img.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	runE2fsckOptional(t, imgPath)
}

func TestHTreeCollisionChainAndMalformedGuards(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 16*1024*1024)
	img := openImageFile(t, imgPath, false)

	now := time.Now().Truncate(time.Second)
	dir, _, err := img.CreateDir(ext4abi.RootIno, "coll", 0755, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateDir: %v", err)
	}
	f1, _, err := img.CreateRegularFile(ext4abi.RootIno, "t1", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile(t1): %v", err)
	}
	f2, _, err := img.CreateRegularFile(ext4abi.RootIno, "t2", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile(t2): %v", err)
	}

	// Build a valid 2-leaf HTree with a continuation bit (hash|1) on leaf 2
	// where highName lives in the continuation leaf and lowName in leaf 1, then
	// exercise lookup, update (Rename), and remove across the collision chain.
	img.lockForMutation(true)
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		t.Fatalf("beginOpTxLocked: %v", err)
	}
	lowName, highName, setupErr := setupHTreeCollisionLocked(img, dir.Ino, ext4abi.RootIno, f1.Ino, f2.Ino, now)
	if err := img.finishOpTxAndUnlock(tx, setupErr); err != nil {
		t.Fatalf("setupHTreeCollisionLocked: %v", err)
	}

	ent, err := img.Lookup(dir.Ino, highName)
	if err != nil || ent.Ino != f2.Ino {
		t.Fatalf("Lookup(%s) across collision chain = (%+v, %v), want ino=%d", highName, ent, err, f2.Ino)
	}
	// Replace highName with lowName via Rename to exercise htreeUpdateEntryLocked on continuation leaf.
	if _, _, err := img.Rename(dir.Ino, lowName, dir.Ino, highName, false, now); err != nil {
		t.Fatalf("Rename across collision chain: %v", err)
	}
	ent, err = img.Lookup(dir.Ino, highName)
	if err != nil || ent.Ino != f1.Ino {
		t.Fatalf("post-rename Lookup(%s) = (%+v, %v), want ino=%d", highName, ent, err, f1.Ino)
	}
	if _, _, _, err := img.Unlink(dir.Ino, highName, false, now); err != nil {
		t.Fatalf("Unlink(%s) across collision chain: %v", highName, err)
	}

	// Verify malformed extent header (eh_max > capacity or eh_max == 0) is rejected.
	badExt := make([]byte, 60)
	le := binary.LittleEndian
	le.PutUint16(badExt[0:], ext4abi.ExtentMagic)
	le.PutUint16(badExt[2:], 1)
	le.PutUint16(badExt[4:], 10) // exceeds 60-byte inode block capacity
	if _, err := parseExtentHeader(badExt); err == nil {
		t.Fatalf("expected error for eh_max exceeding buffer capacity")
	}
	le.PutUint16(badExt[2:], 0)
	le.PutUint16(badExt[4:], 0) // eh_max == 0
	if _, err := parseExtentHeader(badExt); err == nil {
		t.Fatalf("expected error for eh_max == 0")
	}

	// Verify malformed dx_countlimit (limit == 1) is rejected without panic.
	badDX := make([]byte, img.BlockSize())
	le.PutUint16(badDX[ext4abi.DXRootOff:], 1)   // limit == 1 (< 2)
	le.PutUint16(badDX[ext4abi.DXRootOff+2:], 1) // count == 1
	diDir, err := img.ReadInode(dir.Ino)
	if err != nil {
		t.Fatalf("ReadInode: %v", err)
	}
	sb := img.SuperBlock()
	if _, _, err := dxVerifyHeader(&sb, diDir, badDX, ext4abi.DXRootOff); err == nil {
		t.Fatalf("expected error for dx_countlimit.limit == 1")
	}

	if err := img.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	runE2fsckOptional(t, imgPath)
}

// +checklocks:img.mu
func setupHTreeCollisionLocked(img *Image, dirIno, parentIno, ino1, ino2 uint32, now time.Time) (lowName, highName string, err error) {
	dir, err := img.readInodeLocked(dirIno)
	if err != nil {
		return "", "", err
	}
	d1, err := img.readInodeLocked(ino1)
	if err != nil {
		return "", "", err
	}
	d2, err := img.readInodeLocked(ino2)
	if err != nil {
		return "", "", err
	}
	bs := int(img.sb.BlockSize)
	hAlpha, _, err := dirHash("alpha", ext4abi.DXHashHalfMD4, img.sb.HashSeed, img.sb.Flags)
	if err != nil {
		return "", "", err
	}
	hBeta, _, err := dirHash("beta", ext4abi.DXHashHalfMD4, img.sb.HashSeed, img.sb.Flags)
	if err != nil {
		return "", "", err
	}
	lowName, highName = "alpha", "beta"
	hHigh := hBeta
	if hAlpha > hBeta {
		lowName, highName = "beta", "alpha"
		hHigh = hAlpha
	}
	p0, ok, err := img.lookupBlockLocked(dir, 0)
	if err != nil || !ok {
		return "", "", fmt.Errorf("lookup block 0: ok=%v err=%v", ok, err)
	}
	p1, err := img.ensureBlockLocked(dir, 1, true)
	if err != nil {
		return "", "", err
	}
	p2, err := img.ensureBlockLocked(dir, 2, true)
	if err != nil {
		return "", "", err
	}
	leaf1, err := img.packDirEntries(dir, []rawDirEntry{{ino: ino1, name: lowName, fileType: ext4abi.FTRegFile}})
	if err != nil {
		return "", "", err
	}
	leaf2, err := img.packDirEntries(dir, []rawDirEntry{{ino: ino2, name: highName, fileType: ext4abi.FTRegFile}})
	if err != nil {
		return "", "", err
	}
	if err := img.writeMetaBlockLocked(p1, leaf1); err != nil {
		return "", "", err
	}
	if err := img.writeMetaBlockLocked(p2, leaf2); err != nil {
		return "", "", err
	}

	rootBuf := make([]byte, bs)
	dotLen := dirEntryMinRecLen(1)
	writeDirEntry(rootBuf[0:], dir.Ino, dotLen, ".", ext4abi.FTDir)
	writeDirEntry(rootBuf[dotLen:], parentIno, bs-dotLen, "..", ext4abi.FTDir)
	rootBuf[ext4abi.DXRootInfoOff+4] = ext4abi.DXHashHalfMD4
	rootBuf[ext4abi.DXRootInfoOff+5] = 8
	rootBuf[ext4abi.DXRootInfoOff+6] = 0
	rootLimit := dxMaxEntries(bs, ext4abi.DXRootOff, img.sb.HasMetadataCsum())
	dxWriteEntries(img.sb, dir, rootBuf, ext4abi.DXRootOff, rootLimit, []dxEntry{
		{hash: 0, block: 1},
		{hash: hHigh | 1, block: 2},
	})
	if err := img.writeMetaBlockLocked(p0, rootBuf); err != nil {
		return "", "", err
	}
	d1.LinksCount++
	if err := img.writeInodeLocked(d1); err != nil {
		return "", "", err
	}
	d2.LinksCount++
	if err := img.writeInodeLocked(d2); err != nil {
		return "", "", err
	}
	dir.Flags |= ext4abi.InodeIndexFl
	dir.Size = uint64(3 * bs)
	dir.Mtime = now
	dir.Ctime = now
	if err := img.writeInodeLocked(dir); err != nil {
		return "", "", err
	}
	return lowName, highName, nil
}
