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

package main

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/test/testutil"
)

// report is the output of //tools/staticpie/testbinary.
type report struct {
	Func           uintptr
	Global         uintptr
	Heap           uintptr
	TextStart      uint64
	RelocatedOK    bool
	FuncWritable   bool
	GlobalWritable bool
	RELROSize      uint64
	RELROWritable  bool
}

// testBinary returns the path of //tools/staticpie/testbinary.
func testBinary(t *testing.T) string {
	t.Helper()
	path, err := testutil.FindFile("tools/staticpie/testbinary/testbinary")
	if err != nil {
		t.Fatalf("cannot find test binary: %v", err)
	}
	return path
}

// TestRun runs the test binary several times and checks its report: the
// relocated data, the memory protections, and the randomness and alignment
// of the load address.
func TestRun(t *testing.T) {
	path := testBinary(t)
	checkAlign := arches[machine(t)].loadAlign != 0 && kernelAtLeast(t, 6, 11)
	if arches[machine(t)].loadAlign != 0 && !checkAlign {
		t.Logf("kernel is older than 6.11, which ignores the load alignment; not checking it")
	}
	const runs = 8
	funcs := make(map[uintptr]struct{})
	heaps := make(map[uintptr]struct{})
	for i := 0; i < runs; i++ {
		var stdout, stderr bytes.Buffer
		cmd := exec.Command(path)
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("%s failed: %v, stderr: %s", path, err, stderr.String())
		}
		var r report
		if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
			t.Fatalf("cannot parse %q: %v", stdout.String(), err)
		}
		t.Logf("run %d: %+v", i, r)
		if !r.RelocatedOK {
			t.Errorf("relocated data has wrong values")
		}
		if r.FuncWritable {
			t.Errorf("text at %#x is writable", r.Func)
		}
		if !r.GlobalWritable {
			t.Errorf("global variable at %#x is not writable", r.Global)
		}
		if r.RELROSize == 0 {
			t.Errorf("no RELRO range")
		}
		if r.RELROWritable {
			t.Errorf("RELRO range is writable")
		}
		// Linux 6.11 and later aligns the load address as PT_LOAD asks.
		if align := arches[machine(t)].loadAlign; checkAlign && r.TextStart%align != 0 {
			t.Errorf("text at %#x is not aligned to %#x", r.TextStart, align)
		}
		funcs[r.Func] = struct{}{}
		heaps[r.Heap] = struct{}{}
	}
	if !randomizationEnabled(t) {
		t.Logf("address space randomization is disabled; not checking addresses")
		return
	}
	// With enough random bits, the text addresses are different in all runs.
	// Allow one equal pair.
	if len(funcs) < runs-1 {
		t.Errorf("got %d different text addresses in %d runs, want at least %d", len(funcs), runs, runs-1)
	}
	// The Go runtime randomizes the heap address. Without this, heap
	// objects, which contain pointers to text and data, are at predictable
	// addresses.
	if len(heaps) < 2 {
		t.Errorf("heap address is the same in all %d runs", runs)
	}
}

// randomizationEnabled returns true if the kernel loads child processes of
// the test at random addresses.
func randomizationEnabled(t *testing.T) bool {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/kernel/randomize_va_space")
	if err != nil {
		t.Fatalf("cannot read randomize_va_space: %v", err)
	}
	if strings.TrimSpace(string(b)) == "0" {
		return false
	}
	// personality(0xffffffff) returns the current personality.
	persona, _, errno := unix.RawSyscall(unix.SYS_PERSONALITY, 0xffffffff, 0, 0)
	if errno != 0 {
		t.Fatalf("cannot get personality: %v", errno)
	}
	return persona&linux.ADDR_NO_RANDOMIZE == 0
}

// kernelAtLeast returns true if the kernel version is at least major.minor.
func kernelAtLeast(t *testing.T, major, minor int) bool {
	t.Helper()
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		t.Fatalf("uname failed: %v", err)
	}
	var gotMajor, gotMinor int
	if _, err := fmt.Sscanf(unix.ByteSliceToString(u.Release[:]), "%d.%d", &gotMajor, &gotMinor); err != nil {
		t.Fatalf("cannot parse kernel release %q: %v", unix.ByteSliceToString(u.Release[:]), err)
	}
	return gotMajor > major || (gotMajor == major && gotMinor >= minor)
}

// machine returns the ELF machine of the test binary.
func machine(t *testing.T) elf.Machine {
	t.Helper()
	f, err := elf.Open(testBinary(t))
	if err != nil {
		t.Fatalf("cannot open test binary: %v", err)
	}
	defer f.Close()
	return f.Machine
}

// TestEntryFailure checks that the entry point exits with status 127 and a
// message with the reason if it cannot start the binary.
func TestEntryFailure(t *testing.T) {
	static, err := os.ReadFile(testBinary(t))
	if err != nil {
		t.Fatalf("cannot read test binary: %v", err)
	}
	f, err := elf.NewFile(bytes.NewReader(static))
	if err != nil {
		t.Fatalf("cannot parse ELF: %v", err)
	}
	relas, err := f.DynValue(elf.DT_RELA)
	if err != nil || len(relas) != 1 {
		t.Fatalf("cannot find DT_RELA: %v %v", relas, err)
	}
	for _, test := range []struct {
		name   string
		reason string
		modify func(data []byte)
	}{
		{
			name:   "NoPHDR",
			reason: "no PT_PHDR",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint32(data[phdrOffset(t, f, data, elf.PT_PHDR):], uint32(elf.PT_NOTE))
			},
		},
		{
			name:   "RelocationType",
			reason: "relocation type is not relative",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint64(data[fileOffset(t, f, relas[0])+relaInfo:], 1)
			},
		},
		{
			name:   "NoDynamic",
			reason: "no PT_DYNAMIC",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint32(data[phdrOffset(t, f, data, elf.PT_DYNAMIC):], uint32(elf.PT_NOTE))
			},
		},
		{
			name:   "NoRELRO",
			reason: "no PT_GNU_RELRO or it is empty",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint32(data[phdrOffset(t, f, data, elf.PT_GNU_RELRO):], uint32(elf.PT_NOTE))
			},
		},
		{
			name:   "RelaSzWithoutRela",
			reason: "DT_RELASZ without DT_RELA",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint64(data[dynOffset(t, f, data, elf.DT_RELA)+dynVal:], 0)
			},
		},
		{
			name:   "RelaSzNotMultiple",
			reason: "DT_RELASZ is not a multiple of the entry size",
			modify: func(data []byte) {
				off := dynOffset(t, f, data, elf.DT_RELASZ) + dynVal
				binary.LittleEndian.PutUint64(data[off:], binary.LittleEndian.Uint64(data[off:])-1)
			},
		},
		{
			name:   "BiasUnaligned",
			reason: "load bias is not page-aligned",
			modify: func(data []byte) {
				off := phdrOffset(t, f, data, elf.PT_PHDR) + phdrVaddr
				binary.LittleEndian.PutUint64(data[off:], binary.LittleEndian.Uint64(data[off:])+8)
			},
		},
		{
			name:   "EmptyRELRO",
			reason: "no PT_GNU_RELRO or it is empty",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint64(data[phdrOffset(t, f, data, elf.PT_GNU_RELRO)+phdrMemsz:], 0)
			},
		},
		{
			name:   "RELROUnaligned",
			reason: "PT_GNU_RELRO is not page-aligned",
			modify: func(data []byte) {
				off := phdrOffset(t, f, data, elf.PT_GNU_RELRO) + phdrVaddr
				binary.LittleEndian.PutUint64(data[off:], binary.LittleEndian.Uint64(data[off:])+8)
			},
		},
		{
			name:   "MprotectFails",
			reason: "mprotect failed",
			modify: func(data []byte) {
				// Move the RELRO range to an address that is not mapped.
				off := phdrOffset(t, f, data, elf.PT_GNU_RELRO) + phdrVaddr
				binary.LittleEndian.PutUint64(data[off:], 1<<46)
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			data := bytes.Clone(static)
			test.modify(data)
			path := filepath.Join(t.TempDir(), "binary")
			if err := os.WriteFile(path, data, 0755); err != nil {
				t.Fatalf("cannot write binary: %v", err)
			}
			var stderr bytes.Buffer
			cmd := exec.Command(path)
			cmd.Stderr = &stderr
			err := cmd.Run()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 127 {
				t.Errorf("got error %v, want exit status 127", err)
			}
			if want := "static PIE: cannot relocate the binary: " + test.reason + "\n"; stderr.String() != want {
				t.Errorf("got stderr %q, want %q", stderr.String(), want)
			}
		})
	}
}

// fileOffset returns the file offset of virtual address addr.
func fileOffset(t *testing.T, f *elf.File, addr uint64) uint64 {
	t.Helper()
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && addr >= p.Vaddr && addr < p.Vaddr+p.Filesz {
			return p.Off + addr - p.Vaddr
		}
	}
	t.Fatalf("address %#x is not in a PT_LOAD", addr)
	return 0
}

// dynOffset returns the file offset of the first dynamic entry with tag.
func dynOffset(t *testing.T, f *elf.File, data []byte, tag elf.DynTag) uint64 {
	t.Helper()
	for _, p := range f.Progs {
		if p.Type != elf.PT_DYNAMIC {
			continue
		}
		for off := p.Off; off+dynSize <= p.Off+p.Filesz; off += dynSize {
			if elf.DynTag(binary.LittleEndian.Uint64(data[off:])) == tag {
				return off
			}
		}
	}
	t.Fatalf("no dynamic entry %v", tag)
	return 0
}

// Offsets of ELF64 header fields.
const (
	ehdrType      = 16
	ehdrEntry     = 24
	ehdrShoff     = 40
	ehdrShentsize = 58
)

// Offsets of ELF64 section header fields.
const (
	shdrAddr = 16
)

// Offsets of ELF64 dynamic entry and relocation fields.
const (
	dynVal     = 8
	relaInfo   = 8
	relaAddend = 16
)

// progOffset returns the file offset of the first program header for which
// match returns true.
func progOffset(t *testing.T, f *elf.File, data []byte, what string, match func(p *elf.Prog) bool) uint64 {
	t.Helper()
	phoff, phentsize := phdrTable(data)
	for i, p := range f.Progs {
		if match(p) {
			return phoff + uint64(i)*phentsize
		}
	}
	t.Fatalf("no program header %s", what)
	return 0
}

// phdrOffset returns the file offset of the first program header with type
// typ.
func phdrOffset(t *testing.T, f *elf.File, data []byte, typ elf.ProgType) uint64 {
	t.Helper()
	return progOffset(t, f, data, typ.String(), func(p *elf.Prog) bool { return p.Type == typ })
}

// loadOffset returns the file offset of the program header of the first
// PT_LOAD with flag.
func loadOffset(t *testing.T, f *elf.File, data []byte, flag elf.ProgFlag) uint64 {
	t.Helper()
	return progOffset(t, f, data, "PT_LOAD with "+flag.String(), func(p *elf.Prog) bool { return p.Type == elf.PT_LOAD && p.Flags&flag != 0 })
}

// loadOffsetAt returns the file offset of the program header of the PT_LOAD
// at addr.
func loadOffsetAt(t *testing.T, f *elf.File, data []byte, addr uint64) uint64 {
	t.Helper()
	return progOffset(t, f, data, fmt.Sprintf("PT_LOAD at %#x", addr), func(p *elf.Prog) bool { return p.Type == elf.PT_LOAD && p.Vaddr == addr })
}

// loadOffsetAfter returns the file offset of the program header of the first
// PT_LOAD after addr.
func loadOffsetAfter(t *testing.T, f *elf.File, data []byte, addr uint64) uint64 {
	t.Helper()
	return progOffset(t, f, data, fmt.Sprintf("PT_LOAD after %#x", addr), func(p *elf.Prog) bool { return p.Type == elf.PT_LOAD && p.Vaddr > addr })
}

// progByType returns the first program header with type typ.
func progByType(t *testing.T, f *elf.File, typ elf.ProgType) *elf.Prog {
	t.Helper()
	for _, p := range f.Progs {
		if p.Type == typ {
			return p
		}
	}
	t.Fatalf("no program header %v", typ)
	return nil
}

// sectionHeaderOffset returns the file offset of the header of section name.
func sectionHeaderOffset(t *testing.T, f *elf.File, data []byte, name string) uint64 {
	t.Helper()
	shoff := binary.LittleEndian.Uint64(data[ehdrShoff:])
	shentsize := uint64(binary.LittleEndian.Uint16(data[ehdrShentsize:]))
	for i, s := range f.Sections {
		if s.Name == name {
			return shoff + uint64(i)*shentsize
		}
	}
	t.Fatalf("no section %s", name)
	return 0
}

// writableLoad returns the last writable PT_LOAD.
func writableLoad(t *testing.T, f *elf.File) *elf.Prog {
	t.Helper()
	var w *elf.Prog
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_W != 0 {
			w = p
		}
	}
	if w == nil {
		t.Fatalf("no writable PT_LOAD")
	}
	return w
}

// symbolValueOffset returns the file offset of the value of symbol name in the
// symbol table.
func symbolValueOffset(t *testing.T, f *elf.File, data []byte, name string) (uint64, bool) {
	t.Helper()
	symtab := f.SectionByType(elf.SHT_SYMTAB)
	if symtab == nil {
		return 0, false
	}
	syms, err := f.Symbols()
	if err != nil {
		t.Fatalf("cannot read symbols: %v", err)
	}
	for i, s := range syms {
		if s.Name == name {
			// f.Symbols skips the first, empty, symbol.
			const symSize, valueOffset = 24, 8
			return symtab.Offset + uint64(i+1)*symSize + valueOffset, true
		}
	}
	t.Fatalf("no symbol %s", name)
	return 0, false
}

// TestConvert checks that convert changes the input of the test binary into
// the test binary, and that it rejects inputs that the entry point cannot
// start.
func TestConvert(t *testing.T) {
	static, err := os.ReadFile(testBinary(t))
	if err != nil {
		t.Fatalf("cannot read test binary: %v", err)
	}
	dynamicPath, err := testutil.FindFile("tools/staticpie/testbinary/testbinary_dynamic_pie_/testbinary_dynamic_pie")
	if err != nil {
		t.Fatalf("cannot find the input of the test binary: %v", err)
	}
	dynamic, err := os.ReadFile(dynamicPath)
	if err != nil {
		t.Fatalf("cannot read the input of the test binary: %v", err)
	}
	f, err := elf.NewFile(bytes.NewReader(dynamic))
	if err != nil {
		t.Fatalf("cannot parse ELF: %v", err)
	}
	relas, err := f.DynValue(elf.DT_RELA)
	if err != nil || len(relas) != 1 {
		t.Fatalf("cannot find DT_RELA: %v %v", relas, err)
	}
	firstRela := fileOffset(t, f, relas[0])
	_, symErr := f.Symbols()

	t.Run("OK", func(t *testing.T) {
		data := bytes.Clone(dynamic)
		if err := convert(data); err != nil {
			t.Fatalf("convert failed: %v", err)
		}
		if !bytes.Equal(data, static) {
			t.Errorf("convert result differs from the test binary")
		}

		// The test binary is a static PIE without an interpreter path.
		sf, err := elf.NewFile(bytes.NewReader(static))
		if err != nil {
			t.Fatalf("cannot parse test binary: %v", err)
		}
		if sf.Type != elf.ET_DYN {
			t.Errorf("got type %v, want %v", sf.Type, elf.ET_DYN)
		}
		for _, p := range sf.Progs {
			if p.Type == elf.PT_INTERP {
				t.Errorf("got PT_INTERP")
			}
		}
		if s := sf.Section(".interp"); s != nil {
			b, err := s.Data()
			if err != nil {
				t.Fatalf("cannot read .interp: %v", err)
			}
			if !bytes.Equal(b, make([]byte, len(b))) {
				t.Errorf("got .interp %q, want zeros", b)
			}
		}

		// convert may only change the type of PT_INTERP, the interpreter
		// path, and the alignment of PT_LOADs.
		changeable := make(map[int]bool)
		phoff, phentsize := phdrTable(dynamic)
		align := arches[f.Machine].loadAlign
		for i, p := range f.Progs {
			hdr := int(phoff + uint64(i)*phentsize)
			switch {
			case p.Type == elf.PT_INTERP:
				for j := 0; j < 4; j++ {
					changeable[hdr+j] = true
				}
				for j := p.Off; j < p.Off+p.Filesz; j++ {
					changeable[int(j)] = true
				}
			case p.Type == elf.PT_LOAD && align != 0:
				for j := 0; j < 8; j++ {
					changeable[hdr+phdrAlign+j] = true
				}
			}
		}
		for i := range data {
			if data[i] != dynamic[i] && !changeable[i] {
				t.Fatalf("convert changed byte %#x", i)
			}
		}
	})

	for _, test := range []struct {
		name   string
		modify func(data []byte)
		want   string
		skip   bool
	}{
		{
			name: "FirstLoadNotAligned",
			modify: func(data []byte) {
				// Move the first PT_LOAD by a page in the file and in
				// memory.
				off := loadOffsetAt(t, f, data, progByType(t, f, elf.PT_LOAD).Vaddr)
				page := uint64(os.Getpagesize())
				binary.LittleEndian.PutUint64(data[off+phdrVaddr:], binary.LittleEndian.Uint64(data[off+phdrVaddr:])+page)
				binary.LittleEndian.PutUint64(data[off+phdrOffsetField:], binary.LittleEndian.Uint64(data[off+phdrOffsetField:])+page)
			},
			want: "first PT_LOAD address",
			skip: arches[f.Machine].loadAlign == 0,
		},
		{
			name: "DuplicateInterp",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint32(data[phdrOffset(t, f, data, elf.PT_NOTE):], uint32(elf.PT_INTERP))
			},
			want: "more than one PT_INTERP",
		},
		{
			name: "RELROFileSize",
			modify: func(data []byte) {
				off := loadOffsetAt(t, f, data, progByType(t, f, elf.PT_GNU_RELRO).Vaddr) + phdrFilesz
				binary.LittleEndian.PutUint64(data[off:], binary.LittleEndian.Uint64(data[off:])-8)
			},
			want: "is not exactly one PT_LOAD with file data",
		},
		{
			name: "DataRelRoNotInRELRO",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint64(data[sectionHeaderOffset(t, f, data, ".data.rel.ro")+shdrAddr:], 0)
			},
			want: "section .data.rel.ro",
		},
		{
			name: "LoadAlign",
			modify: func(data []byte) {
				// Change the file offset of the last PT_LOAD by a page.
				off := loadOffsetAt(t, f, data, writableLoad(t, f).Vaddr) + phdrOffsetField
				binary.LittleEndian.PutUint64(data[off:], binary.LittleEndian.Uint64(data[off:])+uint64(os.Getpagesize()))
			},
			want: "are not equal modulo",
			skip: arches[f.Machine].loadAlign == 0,
		},
		{
			name:   "NoInterp",
			modify: func(data []byte) { copy(data, static) },
			want:   "no PT_INTERP",
		},
		{
			name: "NotPIE",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint16(data[ehdrType:], uint16(elf.ET_EXEC))
			},
			want: "want ET_DYN",
		},
		{
			name: "WrongEntryCode",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint64(data[ehdrEntry:], f.Entry+1)
			},
			want: "is not " + entrySymbol,
		},
		{
			name: "WrongEntrySymbol",
			modify: func(data []byte) {
				// Change the symbol value, such that the code at the entry
				// point is still correct.
				off, ok := symbolValueOffset(t, f, data, entrySymbol)
				if !ok {
					return
				}
				binary.LittleEndian.PutUint64(data[off:], f.Entry+1)
			},
			want: "got entry point",
			skip: errors.Is(symErr, elf.ErrNoSymbols),
		},
		{
			name: "NoRELRO",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint32(data[phdrOffset(t, f, data, elf.PT_GNU_RELRO):], uint32(elf.PT_NOTE))
			},
			want: "no PT_GNU_RELRO",
		},
		{
			name: "RELROMisaligned",
			modify: func(data []byte) {
				off := phdrOffset(t, f, data, elf.PT_GNU_RELRO) + phdrVaddr
				binary.LittleEndian.PutUint64(data[off:], binary.LittleEndian.Uint64(data[off:])+8)
			},
			want: "is not aligned",
		},
		{
			name: "RELRONotWholeLoad",
			modify: func(data []byte) {
				// End the RELRO range before the end of its PT_LOAD.
				off := phdrOffset(t, f, data, elf.PT_GNU_RELRO) + phdrMemsz
				binary.LittleEndian.PutUint64(data[off:], binary.LittleEndian.Uint64(data[off:])-8)
			},
			want: "is not exactly one PT_LOAD",
		},
		{
			name: "RELROPageShared",
			modify: func(data []byte) {
				// Start the next PT_LOAD at the end of the RELRO range, which
				// is not at the end of a page.
				relro := progByType(t, f, elf.PT_GNU_RELRO)
				if (relro.Vaddr+relro.Memsz)%uint64(os.Getpagesize()) == 0 {
					t.Skip("the RELRO range ends at the end of a page")
				}
				// Move the file offset by the same amount, such that the
				// address and the file offset stay equal modulo the load
				// alignment.
				phdr := loadOffsetAfter(t, f, data, relro.Vaddr)
				vaddr := binary.LittleEndian.Uint64(data[phdr+phdrVaddr:])
				off := binary.LittleEndian.Uint64(data[phdr+phdrOffsetField:])
				binary.LittleEndian.PutUint64(data[phdr+phdrVaddr:], relro.Vaddr+relro.Memsz)
				binary.LittleEndian.PutUint64(data[phdr+phdrOffsetField:], off-(vaddr-(relro.Vaddr+relro.Memsz)))
			},
			want: "in the same page",
		},
		{
			name: "SectionNotInRELRO",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint64(data[sectionHeaderOffset(t, f, data, ".dynamic")+shdrAddr:], 0)
			},
			want: "section .dynamic",
		},
		{
			name: "NoBindNow",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint64(data[dynOffset(t, f, data, elf.DT_FLAGS)+dynVal:], 0)
				off := dynOffset(t, f, data, elf.DT_FLAGS_1) + dynVal
				binary.LittleEndian.PutUint64(data[off:], binary.LittleEndian.Uint64(data[off:])&^uint64(elf.DF_1_NOW))
			},
			want: "no DF_BIND_NOW",
		},
		{
			name: "StaticTLS",
			modify: func(data []byte) {
				off := dynOffset(t, f, data, elf.DT_FLAGS) + dynVal
				binary.LittleEndian.PutUint64(data[off:], binary.LittleEndian.Uint64(data[off:])|uint64(elf.DF_STATIC_TLS))
			},
			want: "unsupported DT_FLAGS",
		},
		{
			name: "VerNeedNum",
			modify: func(data []byte) {
				off := dynOffset(t, f, data, elf.DT_DEBUG)
				binary.LittleEndian.PutUint64(data[off:], uint64(elf.DT_VERNEEDNUM))
				binary.LittleEndian.PutUint64(data[off+dynVal:], 1)
			},
			want: "got DT_VERNEEDNUM 1",
		},
		{
			name: "DuplicateDynamic",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint32(data[phdrOffset(t, f, data, elf.PT_NOTE):], uint32(elf.PT_DYNAMIC))
			},
			want: "more than one PT_DYNAMIC",
		},
		{
			name: "DuplicateRELRO",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint32(data[phdrOffset(t, f, data, elf.PT_NOTE):], uint32(elf.PT_GNU_RELRO))
			},
			want: "more than one PT_GNU_RELRO",
		},
		{
			name: "DuplicateStack",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint32(data[phdrOffset(t, f, data, elf.PT_NOTE):], uint32(elf.PT_GNU_STACK))
			},
			want: "more than one PT_GNU_STACK",
		},
		{
			name: "NoStack",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint32(data[phdrOffset(t, f, data, elf.PT_GNU_STACK):], uint32(elf.PT_NOTE))
			},
			want: "no PT_GNU_STACK without PF_X",
		},
		{
			name: "EntryNotInFile",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint64(data[ehdrEntry:], 1<<40)
			},
			want: "cannot read entry point",
		},
		{
			name: "InterpNotInFile",
			modify: func(data []byte) {
				off := phdrOffset(t, f, data, elf.PT_INTERP) + phdrOffsetField
				binary.LittleEndian.PutUint64(data[off:], uint64(len(data)))
			},
			want: "PT_INTERP is not in the file",
		},
		{
			name: "NoDynamicNull",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint64(data[dynOffset(t, f, data, elf.DT_NULL):], uint64(elf.DT_GNU_HASH))
			},
			want: "no DT_NULL",
		},
		{
			name: "RelocationType",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint64(data[firstRela+relaInfo:], 1)
			},
			want: "got type 1",
		},
		{
			name: "RelocationSymbol",
			modify: func(data []byte) {
				info := binary.LittleEndian.Uint64(data[firstRela+relaInfo:])
				binary.LittleEndian.PutUint64(data[firstRela+relaInfo:], info|1<<32)
			},
			want: "symbol 1",
		},
		{
			name: "RelocationNotWritable",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint64(data[firstRela:], f.Entry)
			},
			want: "not in a writable PT_LOAD",
		},
		{
			name: "DynamicTag",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint64(data[dynOffset(t, f, data, elf.DT_DEBUG):], uint64(elf.DT_NEEDED))
			},
			want: "unsupported dynamic tag DT_NEEDED",
		},
		{
			name: "NoPHDR",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint32(data[phdrOffset(t, f, data, elf.PT_PHDR):], uint32(elf.PT_NOTE))
			},
			want: "no PT_PHDR",
		},
		{
			name: "PHDROffset",
			modify: func(data []byte) {
				off := phdrOffset(t, f, data, elf.PT_PHDR) + phdrOffsetField
				binary.LittleEndian.PutUint64(data[off:], binary.LittleEndian.Uint64(data[off:])+8)
			},
			want: "is not e_phoff",
		},
		{
			name: "PHDRAddress",
			modify: func(data []byte) {
				off := phdrOffset(t, f, data, elf.PT_PHDR) + phdrVaddr
				binary.LittleEndian.PutUint64(data[off:], binary.LittleEndian.Uint64(data[off:])+8)
			},
			want: "where e_phoff is loaded",
		},
		{
			name: "NoDynamic",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint32(data[phdrOffset(t, f, data, elf.PT_DYNAMIC):], uint32(elf.PT_NOTE))
			},
			want: "no PT_DYNAMIC",
		},
		{
			name: "DuplicatePHDR",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint32(data[phdrOffset(t, f, data, elf.PT_NOTE):], uint32(elf.PT_PHDR))
			},
			want: "more than one PT_PHDR",
		},
		{
			name: "WritableExecutable",
			modify: func(data []byte) {
				off := loadOffset(t, f, data, elf.PF_X) + phdrFlags
				binary.LittleEndian.PutUint32(data[off:], binary.LittleEndian.Uint32(data[off:])|uint32(elf.PF_W))
			},
			want: "writable and executable",
		},
		{
			name: "ExecutableStack",
			modify: func(data []byte) {
				off := phdrOffset(t, f, data, elf.PT_GNU_STACK) + phdrFlags
				binary.LittleEndian.PutUint32(data[off:], binary.LittleEndian.Uint32(data[off:])|uint32(elf.PF_X))
			},
			want: "no PT_GNU_STACK without PF_X",
		},
		{
			name: "RELRONotWritable",
			modify: func(data []byte) {
				off := loadOffsetAt(t, f, data, progByType(t, f, elf.PT_GNU_RELRO).Vaddr) + phdrFlags
				binary.LittleEndian.PutUint32(data[off:], binary.LittleEndian.Uint32(data[off:])&^uint32(elf.PF_W))
			},
			want: "PT_LOAD of PT_GNU_RELRO",
		},
		{
			name: "DuplicateDynamicTag",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint64(data[dynOffset(t, f, data, elf.DT_DEBUG):], uint64(elf.DT_RELA))
			},
			want: "more than one dynamic tag DT_RELA",
		},
		{
			name: "RelaEnt",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint64(data[dynOffset(t, f, data, elf.DT_RELAENT)+dynVal:], 16)
			},
			want: "got DT_RELAENT 16",
		},
		{
			name: "PLTRelSz",
			modify: func(data []byte) {
				off := dynOffset(t, f, data, elf.DT_DEBUG)
				binary.LittleEndian.PutUint64(data[off:], uint64(elf.DT_PLTRELSZ))
				binary.LittleEndian.PutUint64(data[off+dynVal:], relaSize)
			},
			want: "got DT_PLTRELSZ 24",
		},
		{
			name: "TextRel",
			modify: func(data []byte) {
				off := dynOffset(t, f, data, elf.DT_DEBUG)
				binary.LittleEndian.PutUint64(data[off:], uint64(elf.DT_FLAGS))
				binary.LittleEndian.PutUint64(data[off+dynVal:], uint64(elf.DF_TEXTREL))
			},
			want: "unsupported DT_FLAGS",
		},
		{
			name: "RelaSzNotMultiple",
			modify: func(data []byte) {
				off := dynOffset(t, f, data, elf.DT_RELASZ) + dynVal
				binary.LittleEndian.PutUint64(data[off:], binary.LittleEndian.Uint64(data[off:])-1)
			},
			want: "is not a multiple of",
		},
		{
			name: "RelaSzWithoutRela",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint64(data[dynOffset(t, f, data, elf.DT_RELA)+dynVal:], 0)
			},
			want: "DT_RELASZ without DT_RELA",
		},
		{
			name: "RelocationAddend",
			modify: func(data []byte) {
				binary.LittleEndian.PutUint64(data[firstRela+relaAddend:], 1<<62)
			},
			want: "is not in a PT_LOAD",
		},
		{
			name: "RelocationAtEnd",
			modify: func(data []byte) {
				// The last byte of the relocated word is after the end of
				// the writable PT_LOAD.
				p := writableLoad(t, f)
				binary.LittleEndian.PutUint64(data[firstRela:], p.Vaddr+p.Memsz-7)
			},
			want: "not in a writable PT_LOAD",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.skip {
				t.Skip("not applicable to this binary, for example because it has no symbol table")
			}
			data := bytes.Clone(dynamic)
			test.modify(data)
			orig := bytes.Clone(data)
			err := convert(data)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("got error %v, want error containing %q", err, test.want)
			}
			if !bytes.Equal(data, orig) {
				t.Errorf("convert changed the data after an error")
			}
		})
	}
}
