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
// +build linux

package fsutil_test

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/fsutil"
)

// Offsets of the fields in the fixed header of a Linux getdents64(2) record
// (struct linux_dirent64). The header is followed by a NUL-terminated d_name
// and padding up to d_reclen bytes.
const (
	direntInoOff    = 0
	direntOffOff    = 8
	direntReclenOff = 16
	direntTypeOff   = 18
	direntNameOff   = 19
)

// direntRecord is one getdents64(2) record. Tests decode the fields they expect
// at the offsets above instead of asking ParseDirents what it returns.
type direntRecord struct {
	ino    uint64
	off    int64
	ftype  uint8
	name   string
	reclen uint16
}

// findDirent scans buf, as filled by getdents64(2), for the record named name
// and returns it with its raw bytes.
func findDirent(t *testing.T, buf []byte, name string) (direntRecord, []byte) {
	t.Helper()
	for len(buf) >= direntNameOff {
		reclen := int(binary.NativeEndian.Uint16(buf[direntReclenOff:]))
		if reclen < direntNameOff || reclen > len(buf) {
			t.Fatalf("getdents64 record claims d_reclen %d with %d bytes left", reclen, len(buf))
		}
		nul := slices.Index(buf[direntNameOff:reclen], 0)
		if nul < 0 {
			t.Fatalf("getdents64 record of %d bytes has no NUL after d_name", reclen)
		}
		rec := direntRecord{
			ino:    binary.NativeEndian.Uint64(buf[direntInoOff:]),
			off:    int64(binary.NativeEndian.Uint64(buf[direntOffOff:])),
			ftype:  buf[direntTypeOff],
			name:   string(buf[direntNameOff : direntNameOff+nul]),
			reclen: uint16(reclen),
		}
		if rec.name == name {
			return rec, buf[:reclen]
		}
		buf = buf[reclen:]
	}
	t.Fatalf("getdents64 returned no %q record", name)
	return direntRecord{}, nil
}

func allocateGuardPagePair(t *testing.T) ([]byte, int) {
	t.Helper()
	pageSize := unix.Getpagesize()
	mem, err := unix.Mmap(-1, 0, 2*pageSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		t.Fatalf("Mmap: %v", err)
	}
	t.Cleanup(func() {
		_ = unix.Munmap(mem)
	})
	if err := unix.Mprotect(mem[pageSize:], unix.PROT_NONE); err != nil {
		t.Fatalf("Mprotect(PROT_NONE): %v", err)
	}
	return mem, pageSize
}

func TestParseDirentsRealRecordAtGuardPageBoundary(t *testing.T) {
	dir := t.TempDir()
	const wantName = "guardprobe"
	probePath := filepath.Join(dir, wantName)
	if err := os.WriteFile(probePath, []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile(%q): %v", probePath, err)
	}
	dirFD, err := unix.Open(dir, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("Open(%q): %v", dir, err)
	}
	defer unix.Close(dirFD)

	var raw [4096]byte
	n, err := unix.Getdents(dirFD, raw[:])
	if err != nil {
		t.Fatalf("Getdents: %v", err)
	}
	if n <= 0 {
		t.Fatalf("Getdents returned %d bytes, want > 0", n)
	}

	// Decode the kernel's record for wantName from the raw bytes; the raw
	// kernel record is the oracle for ParseDirents. stat(2) is used only to
	// confirm probePath is a regular file (readdir d_ino may be
	// FUSE_UNKNOWN_INO on high-level libfuse mounts, so it is not compared
	// to st.Ino).
	want, singleRecord := findDirent(t, raw[:n], wantName)
	var st unix.Stat_t
	if err := unix.Stat(probePath, &st); err != nil {
		t.Fatalf("Stat(%q): %v", probePath, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		t.Fatalf("probe %q is not a regular file: mode %#o", probePath, st.Mode)
	}
	// Filesystems that do not store entry types report DT_UNKNOWN.
	if want.ftype != unix.DT_REG && want.ftype != unix.DT_UNKNOWN {
		t.Fatalf("d_type of %q = %d, want %d or %d", wantName, want.ftype, unix.DT_REG, unix.DT_UNKNOWN)
	}
	if len(singleRecord) >= fsutil.UnixDirentMaxSize {
		t.Fatalf("record length %d >= UnixDirentMaxSize %d; expected compact record", len(singleRecord), fsutil.UnixDirentMaxSize)
	}

	// Place the compact real record flush against a PROT_NONE guard page, so
	// that any read past the record, such as dereferencing a full unix.Dirent
	// (280 bytes), faults.
	mem, pageSize := allocateGuardPagePair(t)
	tail := mem[pageSize-len(singleRecord) : pageSize]
	copy(tail, singleRecord)

	var got []direntRecord
	fsutil.ParseDirents(tail, func(ino uint64, off int64, ftype uint8, name string, reclen uint16) {
		got = append(got, direntRecord{ino: ino, off: off, ftype: ftype, name: name, reclen: reclen})
	})
	if len(got) != 1 {
		t.Fatalf("ParseDirents delivered %d records (%v), want exactly 1", len(got), got)
	}
	if got[0] != want {
		t.Fatalf("ParseDirents record = %+v, want %+v", got[0], want)
	}
}

func TestParseDirentsBoundsAndMissingNulAtGuardPage(t *testing.T) {
	const recSize = 32
	mem, pageSize := allocateGuardPagePair(t)
	tail := mem[pageSize-recSize : pageSize]
	clear(tail)

	// Populate a 32-byte dirent with no NUL byte in the name field right before
	// the PROT_NONE page.
	binary.NativeEndian.PutUint64(tail[direntInoOff:], 42)
	binary.NativeEndian.PutUint16(tail[direntReclenOff:], recSize)
	tail[direntTypeOff] = unix.DT_REG
	for i := direntNameOff; i < recSize; i++ {
		tail[i] = 'x'
	}

	var got []string
	fsutil.ParseDirents(tail, func(_ uint64, _ int64, _ uint8, name string, _ uint16) {
		got = append(got, name)
	})
	want := string(tail[direntNameOff:recSize])
	if len(got) != 1 || got[0] != want {
		t.Fatalf("ParseDirents(no-NUL) = %v, want [%q]", got, want)
	}

	// Malformed reclen values (0, < direntNameOff, > len(buf)) terminate cleanly.
	for _, badReclen := range []uint16{0, direntNameOff - 1, recSize + 8} {
		binary.NativeEndian.PutUint16(tail[direntReclenOff:], badReclen)
		called := false
		fsutil.ParseDirents(tail, func(_ uint64, _ int64, _ uint8, _ string, _ uint16) {
			called = true
		})
		if called {
			t.Fatalf("ParseDirents(reclen=%d) invoked callback on malformed record", badReclen)
		}
	}
}

func TestDirentNamesRealDirectory(t *testing.T) {
	dir := t.TempDir()
	want := []string{"alpha", "beta", "gamma"}
	for _, name := range want {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatalf("WriteFile(%q): %v", name, err)
		}
	}
	dirFD, err := unix.Open(dir, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("Open(%q): %v", dir, err)
	}
	defer unix.Close(dirFD)

	got, err := fsutil.DirentNames(dirFD)
	if err != nil {
		t.Fatalf("DirentNames: %v", err)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("DirentNames = %v, want %v", got, want)
	}
}
