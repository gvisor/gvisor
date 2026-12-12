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

// direntRecord holds the fields of one getdents64(2) record. Tests encode one
// at the offsets above and compare it with what ParseDirents reports.
type direntRecord struct {
	ino    uint64
	off    int64
	ftype  uint8
	name   string
	reclen uint16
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

func TestParseDirentsShortRecordAtGuardPage(t *testing.T) {
	// A record shorter than unix.Dirent sits flush against the PROT_NONE page,
	// where any read past d_reclen, including a dereference of a full
	// unix.Dirent, faults.
	want := direntRecord{ino: 0x0102030405060708, off: 0x1112131415161718, ftype: unix.DT_REG, name: "guardprobe", reclen: 32}
	mem, pageSize := allocateGuardPagePair(t)
	tail := mem[pageSize-int(want.reclen) : pageSize]
	clear(tail)
	binary.NativeEndian.PutUint64(tail[direntInoOff:], want.ino)
	binary.NativeEndian.PutUint64(tail[direntOffOff:], uint64(want.off))
	binary.NativeEndian.PutUint16(tail[direntReclenOff:], want.reclen)
	tail[direntTypeOff] = want.ftype
	copy(tail[direntNameOff:], want.name)
	// getdents64(2) leaves the padding after the NUL terminator unwritten, so
	// it must not become part of the name.
	for i := direntNameOff + len(want.name) + 1; i < int(want.reclen); i++ {
		tail[i] = 'p'
	}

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
