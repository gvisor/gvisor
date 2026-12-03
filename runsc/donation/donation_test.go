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

package donation

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDonateInputFile(t *testing.T) {
	var a Agency
	if err := a.DonateInputFile("input-fd", "", os.O_RDONLY); err != nil {
		t.Fatalf("DonateInputFile(\"\") failed: %v", err)
	}
	cmd := exec.Command("true")
	if next := a.Transfer(cmd, 3); next != 3 || len(cmd.ExtraFiles) != 0 {
		t.Fatalf("empty path donated files: next=%d, ExtraFiles=%v", next, cmd.ExtraFiles)
	}

	dir := t.TempDir()
	if err := a.DonateInputFile("input-fd", filepath.Join(dir, "missing"), os.O_RDONLY); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file error = %v, want ErrNotExist", err)
	}
	if err := a.DonateInputFile("input-fd", dir, os.O_RDONLY); err == nil {
		t.Fatalf("DonateInputFile(dir) succeeded, want error")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0644); err != nil {
		t.Fatalf("Mkfifo failed: %v", err)
	}
	if err := a.DonateInputFile("input-fd", fifo, os.O_RDONLY); err == nil {
		t.Fatalf("DonateInputFile(fifo) succeeded, want error")
	}
	if err := a.DonateInputFile("input-fd", "/proc/self/stat", os.O_RDONLY); err == nil {
		t.Fatalf("DonateInputFile(/proc/self/stat) succeeded, want error")
	}
	if _, err := OpenInputFile("/dev/null", os.O_RDONLY); err == nil {
		t.Fatalf("OpenInputFile(/dev/null) succeeded, want error")
	}
	if _, err := OpenInputFile(dir, os.O_WRONLY); err == nil {
		t.Fatalf("OpenInputFile(O_WRONLY) succeeded, want error")
	}
	if next := a.Transfer(cmd, 3); next != 3 || len(cmd.ExtraFiles) != 0 {
		t.Fatalf("failed calls mutated Agency: next=%d, ExtraFiles=%v", next, cmd.ExtraFiles)
	}

	path := filepath.Join(dir, "%TIMESTAMP%.tar")
	if err := os.WriteFile(path, []byte("tar"), 0644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	sym := filepath.Join(dir, "sym.tar")
	if err := os.Symlink(path, sym); err != nil {
		t.Fatalf("Symlink failed: %v", err)
	}
	if _, err := OpenInputFile(sym, os.O_RDONLY|unix.O_NOFOLLOW); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("OpenInputFile(sym, O_NOFOLLOW) error = %v, want ELOOP", err)
	}
	sf, err := OpenInputFile(sym, os.O_RDONLY)
	if err != nil {
		t.Fatalf("OpenInputFile(sym) failed: %v", err)
	}
	fl, err := unix.FcntlInt(sf.Fd(), unix.F_GETFL, 0)
	if err != nil || fl&unix.O_NONBLOCK != 0 {
		sf.Close()
		t.Fatalf("O_NONBLOCK set or F_GETFL failed: %#x, %v", fl, err)
	}
	fdFlags, err := unix.FcntlInt(sf.Fd(), unix.F_GETFD, 0)
	if err != nil || fdFlags&unix.FD_CLOEXEC == 0 {
		sf.Close()
		t.Fatalf("FD_CLOEXEC not set: %#x, %v", fdFlags, err)
	}
	sf.Close()
	if err := a.DonateInputFile("input-fd", path, os.O_RDONLY); err != nil {
		t.Fatalf("DonateInputFile(%q) failed: %v", path, err)
	}
	// /proc/self/fd/N pointing to a regular file is also accepted when O_NOFOLLOW is unset.
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer f.Close()
	if err := a.DonateInputFile("proc-fd", fmt.Sprintf("/proc/self/fd/%d", f.Fd()), os.O_RDONLY); err != nil {
		t.Fatalf("DonateInputFile(/proc/self/fd) failed: %v", err)
	}

	cmd = exec.Command("true")
	if next := a.Transfer(cmd, 3); next != 5 || len(cmd.ExtraFiles) != 2 {
		t.Fatalf("unexpected Transfer result: next=%d, ExtraFiles=%v", next, cmd.ExtraFiles)
	}
	buf := make([]byte, 3)
	if _, err := cmd.ExtraFiles[0].Read(buf); err != nil || string(buf) != "tar" {
		t.Fatalf("Read = %q, %v, want \"tar\", nil", buf, err)
	}
	a.Close()
	if _, err := cmd.ExtraFiles[0].Read(buf); err == nil {
		t.Fatalf("Read succeeded after Close")
	}
}
