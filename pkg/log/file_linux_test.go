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

//go:build linux

package log

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func mustFail(t *testing.T, path string, flags int) error {
	t.Helper()
	f, err := openLogFile(path, flags)
	if err == nil {
		f.Close()
		t.Fatalf("openLogFile(%q) succeeded, want error", path)
	}
	return err
}

func TestOpenLogFileSymlinks(t *testing.T) {
	dir := t.TempDir()

	// Existing symlinked parent dirs are followed, including new subdirs beneath them.
	realDir := filepath.Join(dir, "real")
	if err := os.Mkdir(realDir, 0755); err != nil {
		t.Fatalf("Mkdir failed: %v", err)
	}
	symDir := filepath.Join(dir, "symdir")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatalf("Symlink failed: %v", err)
	}
	for _, p := range []string{filepath.Join(symDir, "a.log"), filepath.Join(symDir, "sub", "b.log")} {
		f, err := openLogFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND)
		if err != nil {
			t.Fatalf("openLogFile(%q) failed: %v", p, err)
		}
		f.Close()
		if _, err := os.Stat(filepath.Join(realDir, p[len(symDir):])); err != nil {
			t.Fatalf("log file missing at real path: %v", err)
		}
	}

	// Symlink target is rejected with ELOOP and O_TRUNC does not modify it.
	target := filepath.Join(dir, "target.log")
	if err := os.WriteFile(target, []byte("keep\n"), 0644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	symFile := filepath.Join(dir, "sym.log")
	if err := os.Symlink(target, symFile); err != nil {
		t.Fatalf("Symlink failed: %v", err)
	}
	if err := mustFail(t, symFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("openLogFile(%q) error = %v, want ELOOP", symFile, err)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "keep\n" {
		t.Fatalf("symlink target modified: %q, %v", got, err)
	}

	// Dangling symlink (as target or parent dir) does not create its target.
	danglingTarget := filepath.Join(dir, "victim")
	dangling := filepath.Join(dir, "dangling")
	if err := os.Symlink(danglingTarget, dangling); err != nil {
		t.Fatalf("Symlink failed: %v", err)
	}
	if err := mustFail(t, dangling, os.O_CREATE|os.O_WRONLY|os.O_APPEND); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("openLogFile(%q) error = %v, want ELOOP", dangling, err)
	}
	_ = mustFail(t, filepath.Join(dangling, "a", "test.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND)
	if _, err := os.Lstat(danglingTarget); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dangling target %q was created (err=%v)", danglingTarget, err)
	}

	// Parent ".." is resolved by the kernel after following parent symlinks,
	// not collapsed lexically; trailing slashes are rejected.
	subDir := filepath.Join(dir, "sub")
	if err := os.Mkdir(subDir, 0755); err != nil {
		t.Fatalf("Mkdir failed: %v", err)
	}
	nestedSym := filepath.Join(subDir, "sym")
	if err := os.Symlink(realDir, nestedSym); err != nil {
		t.Fatalf("Symlink failed: %v", err)
	}
	f, err := openLogFile(nestedSym+"/../resolved.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND)
	if err != nil {
		t.Fatalf("openLogFile(resolved.log) failed: %v", err)
	}
	f.Close()
	if _, err := os.Stat(filepath.Join(dir, "resolved.log")); err != nil {
		t.Fatalf("expected dir/resolved.log (kernel parent resolution): %v", err)
	}
	if err := mustFail(t, filepath.Join(dir, "slash.log")+"/", os.O_CREATE|os.O_WRONLY|os.O_APPEND); !errors.Is(err, unix.EISDIR) {
		t.Fatalf("trailing slash error = %v, want EISDIR", err)
	}
	// Missing parent before ".." fails when O_CREATE is unset without creating directories.
	missingParent := filepath.Join(dir, "missing-parent")
	_ = mustFail(t, filepath.Join(missingParent, "..", "nope.log"), os.O_WRONLY|os.O_APPEND)
	if _, err := os.Lstat(missingParent); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missingParent %q created without O_CREATE", missingParent)
	}
	_ = mustFail(t, dangling+"/../victim.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND)
	if _, err := os.Lstat(filepath.Join(dir, "victim.log")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("victim.log created through dangling symlink")
	}
}

func TestOpenLogFileKernelFSAndMagicLinks(t *testing.T) {
	pid := os.Getpid()
	for _, tc := range []struct {
		path  string
		flags int
		want  error
	}{
		{fmt.Sprintf("/proc/%d/mem", pid), os.O_RDONLY, errKernelFS},
		{fmt.Sprintf("/proc/%d/stat", pid), os.O_RDONLY, errKernelFS},
		{fmt.Sprintf("/proc/%d/comm", pid), os.O_WRONLY | os.O_TRUNC, errKernelFS},
		{fmt.Sprintf("/proc/%d/fd/1", pid), os.O_WRONLY | os.O_APPEND, errKernelFS},
		{"/proc/self/exe", os.O_RDONLY, errKernelFS},
	} {
		if err := mustFail(t, tc.path, tc.flags); !errors.Is(err, tc.want) {
			t.Fatalf("openLogFile(%q) error = %v, want %v", tc.path, err, tc.want)
		}
	}
	for _, path := range []string{"/sys/fs/cgroup/cgroup.procs", "/sys/kernel/mm/transparent_hugepage/enabled"} {
		if _, err := os.Stat(path); err != nil {
			continue
		}
		if err := mustFail(t, path, os.O_RDONLY); !errors.Is(err, errKernelFS) {
			t.Fatalf("openLogFile(%q) error = %v, want %v", path, err, errKernelFS)
		}
	}

	dir := t.TempDir()
	t.Chdir(dir)
	f, err := openLogFile("/proc/self/cwd/test.log", os.O_WRONLY|os.O_CREATE|os.O_APPEND)
	if err != nil {
		t.Fatalf("openLogFile(/proc/self/cwd/test.log) failed: %v", err)
	}
	f.Close()
}

func TestOpenLogFileSpecialFiles(t *testing.T) {
	dir := t.TempDir()

	// FIFO rejects O_WRONLY, O_RDONLY, and O_RDWR without blocking (errInvalidFileType).
	fifo := filepath.Join(dir, "test.fifo")
	if err := unix.Mkfifo(fifo, 0644); err != nil {
		t.Fatalf("Mkfifo failed: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		f, err := openLogFile(fifo, os.O_WRONLY|os.O_CREATE|os.O_APPEND)
		if err == nil {
			f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errInvalidFileType) {
			t.Fatalf("openLogFile(fifo, O_WRONLY) error = %v, want %v", err, errInvalidFileType)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("openLogFile(fifo) blocked")
	}
	for _, flags := range []int{os.O_RDONLY, os.O_RDWR | os.O_TRUNC} {
		if err := mustFail(t, fifo, flags); !errors.Is(err, errInvalidFileType) {
			t.Fatalf("openLogFile(fifo, %#o) error = %v, want %v", flags, err, errInvalidFileType)
		}
	}

	// Directory, "/", ".", "..", and "/." are rejected.
	for _, path := range []string{dir, "/", ".", "..", filepath.Join(dir, ".")} {
		if err := mustFail(t, path, os.O_WRONLY|os.O_CREATE|os.O_APPEND); !errors.Is(err, unix.EISDIR) {
			t.Fatalf("openLogFile(%q, O_WRONLY) error = %v, want EISDIR", path, err)
		}
	}
	// O_CREATE|O_EXCL fails with EEXIST on existing file, and missing without O_CREATE fails with ENOENT.
	if err := mustFail(t, filepath.Join(dir, "missing.log"), os.O_RDONLY); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("missing file without O_CREATE error = %v, want ENOENT", err)
	}
	if err := mustFail(t, dir, os.O_RDONLY); !errors.Is(err, errInvalidFileType) {
		t.Fatalf("openLogFile(dir, O_RDONLY) error = %v, want %v", err, errInvalidFileType)
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	if err := mustFail(t, filepath.Join(file, "test.log"), os.O_WRONLY|os.O_CREATE|os.O_APPEND); !errors.Is(err, unix.ENOTDIR) {
		t.Fatalf("openLogFile(file/test.log) error = %v, want ENOTDIR", err)
	}
	if err := mustFail(t, file, os.O_CREATE|os.O_EXCL|os.O_WRONLY); !errors.Is(err, unix.EEXIST) {
		t.Fatalf("O_CREATE|O_EXCL on existing file error = %v, want EEXIST", err)
	}

	// Non-/dev/null character devices (when readable) are rejected.
	if _, err := os.Stat("/dev/zero"); err == nil {
		if err := mustFail(t, "/dev/zero", os.O_RDONLY); !errors.Is(err, errInvalidFileType) {
			t.Fatalf("openLogFile(/dev/zero) error = %v, want %v", err, errInvalidFileType)
		}
	}

	// Hardlinked regular files are allowed; FD_CLOEXEC and O_APPEND are set and O_NONBLOCK is clear.
	link := filepath.Join(dir, "link")
	if err := os.Link(file, link); err != nil {
		t.Fatalf("Link failed: %v", err)
	}
	f, err := openLogFile(link, os.O_WRONLY|os.O_APPEND)
	if err != nil {
		t.Fatalf("openLogFile(%q) failed: %v", link, err)
	}
	defer f.Close()
	fl, err := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0)
	if err != nil || fl&unix.O_NONBLOCK != 0 || fl&unix.O_APPEND == 0 {
		t.Fatalf("unexpected FD flags %#x, err=%v", fl, err)
	}
	fdFlags, err := unix.FcntlInt(f.Fd(), unix.F_GETFD, 0)
	if err != nil || fdFlags&unix.FD_CLOEXEC == 0 {
		t.Fatalf("FD_CLOEXEC not set: %#x, err=%v", fdFlags, err)
	}
}

func TestOpenLogFileStreams(t *testing.T) {
	for _, tc := range []struct {
		path  string
		flags int
	}{
		{"/dev/null", os.O_WRONLY | os.O_CREATE | os.O_APPEND},
		{"/dev/null", os.O_WRONLY | os.O_CREATE | os.O_TRUNC},
		{"/dev/stdout", os.O_WRONLY | os.O_CREATE | os.O_APPEND},
		{"/dev//stdout", os.O_WRONLY | os.O_CREATE | os.O_APPEND},
		{"/dev/./stderr", os.O_WRONLY | os.O_CREATE | os.O_APPEND},
		{"/dev/fd/1", os.O_WRONLY | os.O_CREATE | os.O_APPEND},
		{"/proc/self/fd/2", os.O_WRONLY | os.O_CREATE | os.O_APPEND},
		{"/proc/thread-self/fd/2", os.O_WRONLY | os.O_CREATE | os.O_APPEND},
	} {
		f, err := openLogFile(tc.path, tc.flags)
		if err != nil {
			t.Fatalf("openLogFile(%q, %#o) failed: %v", tc.path, tc.flags, err)
		}
		if _, err := f.WriteString(""); err != nil {
			f.Close()
			t.Fatalf("WriteString(%q) failed: %v", tc.path, err)
		}
		f.Close()
	}

	// Non-stdout/stderr FDs and /dev/stdin are not exempted.
	f, err := os.CreateTemp(t.TempDir(), "internal")
	if err != nil {
		t.Fatalf("CreateTemp failed: %v", err)
	}
	defer f.Close()
	for _, bad := range []string{
		fmt.Sprintf("/proc/self/fd/%d", f.Fd()),
		fmt.Sprintf("/dev/fd/%d", f.Fd()),
		"/dev/stdin",
		"/dev/fd/abc",
		"/dev/foo/../stderr",
		"/dev/stderr/.",
	} {
		_ = mustFail(t, bad, os.O_WRONLY|os.O_APPEND)
	}
	if err := mustFail(t, "/dev/stderr/", os.O_WRONLY|os.O_APPEND); !errors.Is(err, unix.EISDIR) {
		t.Fatalf("openLogFile(/dev/stderr/) error = %v, want EISDIR", err)
	}
}

func TestOpenLogFileConcurrentCreate(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "race", "x", "y", "test.log")
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f, err := openLogFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND)
			if err != nil {
				errs <- err
				return
			}
			f.Close()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent openLogFile failed: %v", err)
	}
}
