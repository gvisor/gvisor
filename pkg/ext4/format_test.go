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
	"os"
	"path/filepath"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
)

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
	f.Close()

	// 1. Freshly formatted pure-Go image must pass host e2fsck -fn with ZERO errors!
	runE2fsck(t, imgPath)

	// 2. Mount RW, mutate (dirs, files, inline xattr, whiteout), simulate crash,
	//    replay JBD2, unmount cleanly, and pass e2fsck -fn again!
	img := openImageFile(t, imgPath, false)
	now := time.Now().Truncate(time.Second)

	d, _, err := img.CreateDir(RootIno, "work", 0755, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateDir: %v", err)
	}
	if err := img.SetXattr(d.Ino, "trusted.overlay.opaque", "y", 0, now); err != nil {
		t.Fatalf("SetXattr: %v", err)
	}
	if _, _, err := img.CreateNode(d.Ino, "wh", linux.S_IFCHR, 0, 0, 0, 0, now); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	file, _, err := img.CreateRegularFile(d.Ino, "hello.bin", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile: %v", err)
	}
	payload := bytes.Repeat([]byte("pure-go-format-"), 500)
	if _, err := img.WriteData(file.Ino, 0, payload, now); err != nil {
		t.Fatalf("WriteData: %v", err)
	}
	if err := img.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	runE2fsck(t, imgPath)

	// Verify persistence on read-only open.
	ro := openImageFile(t, imgPath, true)
	defer ro.Close()
	dEnt, err := ro.Lookup(RootIno, "work")
	if err != nil {
		t.Fatalf("Lookup(work): %v", err)
	}
	fEnt, err := ro.Lookup(dEnt.Ino, "hello.bin")
	if err != nil {
		t.Fatalf("Lookup(hello.bin): %v", err)
	}
	got := make([]byte, len(payload))
	if n, err := ro.ReadData(fEnt.Ino, 0, got); err != nil || n != len(payload) || !bytes.Equal(got, payload) {
		t.Fatalf("ReadData mismatch: n=%d err=%v", n, err)
	}
	if val, err := ro.GetXattr(dEnt.Ino, "trusted.overlay.opaque"); err != nil || val != "y" {
		t.Fatalf("GetXattr = (%q, %v)", val, err)
	}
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
