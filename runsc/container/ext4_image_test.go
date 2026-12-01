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

package container

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/ext4"
)

func TestParseExt4ImageSize(t *testing.T) {
	for _, tc := range []struct {
		in      string
		want    uint64
		wantErr bool
	}{
		{in: "", want: ext4.DefaultFormatSizeBytes},
		{in: "64M", want: 64 << 20},
		{in: "2g", want: 2 << 30},
		{in: "4096K", want: 4096 << 10},
		{in: "0", wantErr: true},
		{in: "0M", wantErr: true},
		{in: "10000000000G", wantErr: true},
		{in: "notanumber", wantErr: true},
	} {
		got, err := parseExt4ImageSize(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("parseExt4ImageSize(%q) = (%d, %v), wantErr=%v", tc.in, got, err, tc.wantErr)
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("parseExt4ImageSize(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestOpenOrFormatExt4ImageHardening(t *testing.T) {
	dir := t.TempDir()
	var c Container

	// 1. Fresh path is created, formatted as valid ext4, and exclusively flocked.
	imgPath := filepath.Join(dir, "upper.ext4")
	f1, err := c.openOrFormatExt4Image(imgPath, "16M")
	if err != nil {
		t.Fatalf("openOrFormatExt4Image(fresh): %v", err)
	}

	// Concurrent open on the same image must fail due to LOCK_EX|LOCK_NB flock.
	if f2, err := c.openOrFormatExt4Image(imgPath, "16M"); err == nil {
		f2.Close()
		f1.Close()
		t.Fatalf("expected concurrent openOrFormatExt4Image to fail with flock contention")
	}
	f1.Close()

	// Re-opening after close succeeds and reuses the existing image.
	fReopen, err := c.openOrFormatExt4Image(imgPath, "16M")
	if err != nil {
		t.Fatalf("openOrFormatExt4Image(reuse): %v", err)
	}
	fReopen.Close()

	// 2. Symlink target must be rejected via O_NOFOLLOW.
	symPath := filepath.Join(dir, "link.ext4")
	if err := os.Symlink(imgPath, symPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if fSym, err := c.openOrFormatExt4Image(symPath, "16M"); err == nil {
		fSym.Close()
		t.Fatalf("expected symlink ext4 image path to be rejected")
	}

	// 3. Non-regular file (FIFO) must be rejected via S_IFREG check.
	fifoPath := filepath.Join(dir, "pipe.ext4")
	if err := unix.Mkfifo(fifoPath, 0600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	if fFifo, err := c.openOrFormatExt4Image(fifoPath, "16M"); err == nil {
		fFifo.Close()
		t.Fatalf("expected FIFO ext4 image path to be rejected")
	}
}
