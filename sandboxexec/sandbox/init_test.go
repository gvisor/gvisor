// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package sandbox

import (
	"bytes"
	"debug/elf"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"gvisor.dev/gvisor/pkg/test/testutil"
)

// TestInitProgram checks the ELF structure of the init program, and compares
// it with the golden file that the Python binding's test also uses.
func TestInitProgram(t *testing.T) {
	for _, tc := range []struct {
		goarch  string
		machine elf.Machine
	}{
		{goarch: "amd64", machine: elf.EM_X86_64},
		{goarch: "arm64", machine: elf.EM_AARCH64},
	} {
		t.Run(tc.goarch, func(t *testing.T) {
			prog, err := initProgram(tc.goarch)
			if err != nil {
				t.Fatalf("initProgram(%q) failed: %v", tc.goarch, err)
			}
			f, err := elf.NewFile(bytes.NewReader(prog))
			if err != nil {
				t.Fatalf("elf.NewFile failed: %v", err)
			}
			if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB || f.Type != elf.ET_EXEC || f.Machine != tc.machine {
				t.Errorf("ELF header: class %v, data %v, type %v, machine %v; want %v, %v, %v, %v", f.Class, f.Data, f.Type, f.Machine, elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_EXEC, tc.machine)
			}
			if len(f.Progs) != 2 {
				t.Fatalf("got %d program headers, want 2", len(f.Progs))
			}
			p := f.Progs[0]
			if p.Type != elf.PT_LOAD || p.Flags != elf.PF_R|elf.PF_X || p.Off != 0 {
				t.Errorf("program header: type %v, flags %v, offset %d; want %v, %v, 0", p.Type, p.Flags, p.Off, elf.PT_LOAD, elf.PF_R|elf.PF_X)
			}
			if p.Filesz != uint64(len(prog)) || p.Memsz != p.Filesz+1 {
				t.Errorf("program header: file size %d, memory size %d; want %d, %d", p.Filesz, p.Memsz, len(prog), len(prog)+1)
			}
			if p.Align == 0 || p.Vaddr%p.Align != 0 {
				t.Errorf("program header: vaddr %#x is not aligned to %#x", p.Vaddr, p.Align)
			}
			if s := f.Progs[1]; s.Type != elf.PT_GNU_STACK || s.Flags != elf.PF_R|elf.PF_W {
				t.Errorf("program header 1: type %v, flags %v; want %v, %v", s.Type, s.Flags, elf.PT_GNU_STACK, elf.PF_R|elf.PF_W)
			}
			// The code follows the ELF header (64 bytes) and the program
			// headers (56 bytes each).
			if want := p.Vaddr + 64 + 2*56; f.Entry != want {
				t.Errorf("entry = %#x, want %#x", f.Entry, want)
			}

			path, err := testutil.FindFile("sandboxexec/sandbox/testdata/init_" + tc.goarch + ".hex")
			if err != nil {
				t.Fatalf("failed to find golden file: %v", err)
			}
			golden, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("failed to read golden file: %v", err)
			}
			if got := hex.EncodeToString(prog); got != strings.TrimSpace(string(golden)) {
				t.Errorf("initProgram(%q) = %s, want %s", tc.goarch, got, golden)
			}
		})
	}
	if _, err := initProgram("mips"); err == nil || !strings.Contains(err.Error(), "no init program for GOARCH") {
		t.Errorf("initProgram(%q) error = %v, want one that contains %q", "mips", err, "no init program for GOARCH")
	}
}

// TestInitFile checks that initFile returns the init program in a read-only
// file that has no name.
func TestInitFile(t *testing.T) {
	dir := t.TempDir()
	f, err := initFile(dir)
	if err != nil {
		t.Fatalf("initFile failed: %v", err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			t.Errorf("closing the init file failed: %v", err)
		}
	}()
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("ReadDir(%q) = %v, %v; want no entries", dir, entries, err)
	}
	fi, err := f.Stat()
	if err != nil {
		t.Fatalf("Stat failed: %v", err)
	}
	if got := fi.Mode().Perm(); got != 0555 {
		t.Errorf("init file mode = %#o, want %#o", got, 0555)
	}
	want, err := initProgram(runtime.GOARCH)
	if err != nil {
		t.Fatalf("initProgram failed: %v", err)
	}
	got, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("reading the init file failed: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("init file holds %d bytes that differ from the init program", len(got))
	}
	if _, err := f.WriteAt([]byte{0}, 0); !errors.Is(err, syscall.EBADF) {
		t.Errorf("writing through the init file descriptor: got error %v, want %v", err, syscall.EBADF)
	}
}
