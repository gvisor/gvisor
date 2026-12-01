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

func TestOpenOrFormatExt4ImageInDir(t *testing.T) {
	dir := t.TempDir()

	// Two containers sharing the same ext4-dir get distinct per-container images.
	c1 := Container{ID: "ctr-alpha"}
	c2 := Container{ID: "ctr-beta"}
	f1, err := c1.openOrFormatExt4ImageInDir(dir, "16M")
	if err != nil {
		t.Fatalf("openOrFormatExt4ImageInDir(c1): %v", err)
	}
	f2, err := c2.openOrFormatExt4ImageInDir(dir, "16M")
	if err != nil {
		f1.Close()
		t.Fatalf("openOrFormatExt4ImageInDir(c2): %v", err)
	}
	// Concurrent open for the same container ID must fail with flock contention.
	if fDup, err := c1.openOrFormatExt4ImageInDir(dir, "16M"); err == nil {
		fDup.Close()
		f1.Close()
		f2.Close()
		t.Fatalf("expected flock contention on duplicate container ID")
	}
	f1.Close()
	f2.Close()

	// Verify both images exist at expected per-container paths and can be reopened.
	for _, id := range []string{"ctr-alpha", "ctr-beta"} {
		wantPath := filepath.Join(dir, ".gvisor.ext4."+id)
		if _, err := os.Stat(wantPath); err != nil {
			t.Fatalf("expected image at %q: %v", wantPath, err)
		}
	}
	fReopen, err := c1.openOrFormatExt4ImageInDir(dir, "16M")
	if err != nil {
		t.Fatalf("reopen c1 image: %v", err)
	}
	fReopen.Close()

	// Symlink directory (with and without trailing slash) must be rejected (O_NOFOLLOW).
	symDir := filepath.Join(t.TempDir(), "symdir")
	if err := os.Symlink(dir, symDir); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	for _, candidate := range []string{symDir, symDir + "/"} {
		if fSym, err := c1.openOrFormatExt4ImageInDir(candidate, "16M"); err == nil {
			fSym.Close()
			t.Fatalf("expected symlink ext4-dir %q to be rejected", candidate)
		}
	}

	// Hard-linked pre-created file must be rejected (st.Nlink != 1).
	hlTarget := filepath.Join(dir, "hardlink-target")
	if err := os.WriteFile(hlTarget, nil, 0600); err != nil {
		t.Fatalf("WriteFile(hardlink-target): %v", err)
	}
	hlName := filepath.Join(dir, ".gvisor.ext4.ctr-hl")
	if err := os.Link(hlTarget, hlName); err != nil {
		t.Fatalf("Link: %v", err)
	}
	cHL := Container{ID: "ctr-hl"}
	if fHL, err := cHL.openOrFormatExt4ImageInDir(dir, "16M"); err == nil {
		fHL.Close()
		t.Fatalf("expected hard-linked ext4-dir image to be rejected")
	}

	// Pre-created overly permissive (0644) file in ext4-dir must be rejected.
	permPath := filepath.Join(dir, ".gvisor.ext4.ctr-perm")
	if err := os.WriteFile(permPath, nil, 0644); err != nil {
		t.Fatalf("WriteFile(ctr-perm): %v", err)
	}
	if err := os.Chmod(permPath, 0644); err != nil {
		t.Fatalf("Chmod(ctr-perm): %v", err)
	}
	cPerm := Container{ID: "ctr-perm"}
	if fPerm, err := cPerm.openOrFormatExt4ImageInDir(dir, "16M"); err == nil {
		fPerm.Close()
		t.Fatalf("expected 0644 pre-created ext4-dir image to be rejected")
	}

	// Traversal or empty container ID must be rejected.
	for _, badID := range []string{"", ".", "..", "a/b", "../escape"} {
		bad := Container{ID: badID}
		if fBad, err := bad.openOrFormatExt4ImageInDir(dir, "16M"); err == nil {
			fBad.Close()
			t.Fatalf("expected bad container ID %q to be rejected", badID)
		}
	}
}
