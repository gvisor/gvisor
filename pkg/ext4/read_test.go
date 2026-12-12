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
	"path/filepath"
	"testing"

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
)

func TestOpenFormattedImageReadInodeAndData(t *testing.T) {
	imgPath := filepath.Join(t.TempDir(), "ro.ext4")
	f, err := os.OpenFile(imgPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := FormatFile(f, FormatOptions{SizeBytes: 16 << 20, Label: "ro-test"}); err != nil {
		f.Close()
		t.Fatalf("FormatFile: %v", err)
	}
	dev, err := NewFileDevice(f)
	if err != nil {
		f.Close()
		t.Fatalf("NewFileDevice: %v", err)
	}
	img, err := Open(dev, true)
	if err != nil {
		dev.Close()
		t.Fatalf("Open: %v", err)
	}
	defer img.Close()

	if img.BlockSize() != 4096 {
		t.Fatalf("BlockSize() = %d, want 4096", img.BlockSize())
	}
	rootDI, err := img.ReadInode(ext4abi.RootIno)
	if err != nil {
		t.Fatalf("ReadInode(RootIno): %v", err)
	}
	if !rootDI.IsDir() || !rootDI.UsesExtents() {
		t.Fatalf("unexpected root inode: mode=0x%x flags=0x%x", rootDI.Mode, rootDI.Flags)
	}
	buf := make([]byte, 64)
	n, err := img.ReadData(ext4abi.JournalIno, 0, buf)
	if err != nil || n != len(buf) {
		t.Fatalf("ReadData(JournalIno): n=%d err=%v", n, err)
	}
}
