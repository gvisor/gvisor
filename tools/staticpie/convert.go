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
	"errors"
	"fmt"
	"strings"
)

// entrySymbol is the entry point that //pkg/staticpie defines.
const entrySymbol = "_rt0_gvisor_static_pie"

// Sizes of ELF64 structures.
const (
	// dynSize is the size of Elf64_Dyn.
	dynSize = 16
	// relaSize is the size of Elf64_Rela.
	relaSize = 24
)

// Offsets of ELF64 header fields.
const (
	ehdrPhoff     = 32
	ehdrPhentsize = 54
)

// Offsets of ELF64 program header fields.
const (
	phdrFlags       = 4
	phdrOffsetField = 8
	phdrVaddr       = 16
	phdrFilesz      = 32
	phdrMemsz       = 40
	phdrAlign       = 48
)

// arch describes the properties of an architecture that convert checks.
type arch struct {
	// relative is the type of relative relocations.
	relative uint32
	// maxPageSize is the largest page size that Linux supports.
	maxPageSize uint64
	// entryCode is the machine code at the start of entrySymbol, after an
	// AND with entryMask.
	entryCode []byte
	// entryMask selects the bits of entryCode that convert compares.
	entryMask []byte
	// loadAlign, if not zero, is the alignment that convert sets in the
	// PT_LOAD program headers. Linux 6.11 and later loads the binary at an
	// address with this alignment; older versions ignore it. If the page
	// cache keeps the binary in huge pages, the alignment lets the kernel
	// map the text with huge pages. It makes the load address less random.
	loadAlign uint64
}

// arches are the architectures that convert supports.
var arches = map[elf.Machine]arch{
	elf.EM_X86_64: {
		relative:    uint32(elf.R_X86_64_RELATIVE),
		maxPageSize: 4 << 10,
		entryCode: []byte{
			0x48, 0x89, 0xe7, // MOVQ SP, DI
			0xe8, // CALL staticpie_relocate(SB), without the offset
		},
		entryMask: []byte{0xff, 0xff, 0xff, 0xff},
		// The kernel randomizes the mmap base with at least 28 bits, thus
		// at least 19 random bits are left with 2 MiB alignment.
		loadAlign: 2 << 20,
	},
	elf.EM_AARCH64: {
		relative:    uint32(elf.R_AARCH64_RELATIVE),
		maxPageSize: 64 << 10,
		entryCode: []byte{
			0xe0, 0x03, 0x00, 0x91, // MOVD RSP, R0
			0x00, 0x00, 0x00, 0x94, // BL staticpie_relocate(SB), without the offset
		},
		entryMask: []byte{
			0xff, 0xff, 0xff, 0xff,
			0x00, 0x00, 0x00, 0xfc,
		},
		// No loadAlign: on kernels with 4 KiB pages, the kernel randomizes
		// the mmap base with 18 bits by default. The 64 KiB alignment that
		// the Go linker sets leaves 14 random bits, and 2 MiB alignment
		// would leave only 9.
	},
}

// allowedDynTags are the dynamic section tags that can be in the input. The
// entry point of //pkg/staticpie uses only DT_RELA and DT_RELASZ. The other
// tags can be in the input, but they have no effect without a dynamic loader.
// Tags that are not in this set can have an effect that the entry point does
// not implement, thus convert does not accept them.
var allowedDynTags = map[elf.DynTag]bool{
	elf.DT_NULL:       true,
	elf.DT_HASH:       true,
	elf.DT_GNU_HASH:   true,
	elf.DT_STRTAB:     true,
	elf.DT_SYMTAB:     true,
	elf.DT_STRSZ:      true,
	elf.DT_SYMENT:     true,
	elf.DT_RELA:       true,
	elf.DT_RELASZ:     true,
	elf.DT_RELAENT:    true,
	elf.DT_PLTGOT:     true,
	elf.DT_PLTREL:     true,
	elf.DT_PLTRELSZ:   true,
	elf.DT_JMPREL:     true,
	elf.DT_DEBUG:      true,
	elf.DT_FLAGS:      true,
	elf.DT_FLAGS_1:    true,
	elf.DT_VERSYM:     true,
	elf.DT_VERNEED:    true,
	elf.DT_VERNEEDNUM: true,
}

// convert changes data, an ELF PIE, into a static PIE. It returns an error if
// the entry point of //pkg/staticpie cannot start the result. If it returns
// an error, it does not change data.
func convert(data []byte) error {
	f, interp, err := validate(data)
	if err != nil {
		return err
	}
	if interp < 0 {
		return errors.New("no PT_INTERP")
	}

	// Remove PT_INTERP, and clear the interpreter path, which tools can
	// read from the section headers.
	p := f.Progs[interp]
	if p.Off > uint64(len(data)) || p.Filesz > uint64(len(data))-p.Off {
		return errors.New("PT_INTERP is not in the file")
	}
	phoff, phentsize := phdrTable(data)
	binary.LittleEndian.PutUint32(data[phoff+uint64(interp)*phentsize:], uint32(elf.PT_NULL))
	clear(data[p.Off : p.Off+p.Filesz])

	// Set the alignment of PT_LOADs. validate checks that the PT_LOADs
	// allow it.
	if a := arches[f.Machine]; a.loadAlign != 0 {
		for i, load := range f.Progs {
			if load.Type == elf.PT_LOAD {
				binary.LittleEndian.PutUint64(data[phoff+uint64(i)*phentsize+phdrAlign:], a.loadAlign)
			}
		}
	}
	return nil
}

// validate returns an error if the entry point of //pkg/staticpie cannot
// start the ELF file in data, after convert removes PT_INTERP. It returns the
// parsed file, and the index of the PT_INTERP program header, or -1 if there
// is none.
func validate(data []byte) (*elf.File, int, error) {
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, -1, err
	}
	interp, err := validateFile(f, data)
	return f, interp, err
}

// validateFile implements validate.
func validateFile(f *elf.File, data []byte) (int, error) {
	if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB {
		return -1, fmt.Errorf("got %v %v, want %v %v", f.Class, f.Data, elf.ELFCLASS64, elf.ELFDATA2LSB)
	}
	if f.Type != elf.ET_DYN {
		return -1, fmt.Errorf("got type %v, want %v; is the binary linked with -buildmode=pie?", f.Type, elf.ET_DYN)
	}
	a, ok := arches[f.Machine]
	if !ok {
		return -1, fmt.Errorf("unsupported machine %v", f.Machine)
	}

	interp := -1
	var phdr, dynamic, relro, stack *elf.Prog
	for i, p := range f.Progs {
		switch p.Type {
		case elf.PT_LOAD:
			if p.Flags&elf.PF_W != 0 && p.Flags&elf.PF_X != 0 {
				return -1, fmt.Errorf("PT_LOAD at %#x is writable and executable", p.Vaddr)
			}
		case elf.PT_GNU_STACK:
			if stack != nil {
				return -1, errors.New("more than one PT_GNU_STACK")
			}
			stack = p
		case elf.PT_INTERP:
			if interp >= 0 {
				return -1, errors.New("more than one PT_INTERP")
			}
			interp = i
		case elf.PT_PHDR:
			if phdr != nil {
				return -1, errors.New("more than one PT_PHDR")
			}
			phdr = p
		case elf.PT_DYNAMIC:
			if dynamic != nil {
				return -1, errors.New("more than one PT_DYNAMIC")
			}
			dynamic = p
		case elf.PT_GNU_RELRO:
			if relro != nil {
				return -1, errors.New("more than one PT_GNU_RELRO")
			}
			relro = p
		}
	}

	if phdr == nil {
		return -1, errors.New("no PT_PHDR")
	}
	if dynamic == nil {
		return -1, errors.New("no PT_DYNAMIC")
	}
	if relro == nil {
		return -1, errors.New("no PT_GNU_RELRO")
	}
	if stack == nil || stack.Flags&elf.PF_X != 0 {
		return -1, errors.New("no PT_GNU_STACK without PF_X")
	}
	if err := checkLoadAlign(f, a.loadAlign); err != nil {
		return -1, err
	}
	if err := checkRELRO(f, relro, a.maxPageSize); err != nil {
		return -1, err
	}
	if err := checkPHDR(f, phdr, data); err != nil {
		return -1, err
	}
	if err := checkEntry(f, a); err != nil {
		return -1, err
	}

	// Read the dynamic section at its address, as the entry point does.
	dyn, err := readVirtual(f, dynamic.Vaddr, dynamic.Filesz)
	if err != nil {
		return -1, fmt.Errorf("cannot read PT_DYNAMIC: %w", err)
	}
	var rela, relasz uint64
	foundNull, bindNow := false, false
	seen := make(map[elf.DynTag]bool)
	for off := 0; !foundNull && off+dynSize <= len(dyn); off += dynSize {
		tag := elf.DynTag(binary.LittleEndian.Uint64(dyn[off:]))
		val := binary.LittleEndian.Uint64(dyn[off+8:])
		if !allowedDynTags[tag] {
			return -1, fmt.Errorf("unsupported dynamic tag %v", tag)
		}
		if seen[tag] {
			return -1, fmt.Errorf("more than one dynamic tag %v", tag)
		}
		seen[tag] = true
		switch tag {
		case elf.DT_NULL:
			foundNull = true
		case elf.DT_RELA:
			rela = val
		case elf.DT_RELASZ:
			relasz = val
		case elf.DT_RELAENT:
			if val != relaSize {
				return -1, fmt.Errorf("got DT_RELAENT %d, want %d", val, relaSize)
			}
		case elf.DT_PLTRELSZ:
			if val != 0 {
				return -1, fmt.Errorf("got DT_PLTRELSZ %d, want 0", val)
			}
		case elf.DT_VERNEEDNUM:
			if val != 0 {
				return -1, fmt.Errorf("got DT_VERNEEDNUM %d, want 0", val)
			}
		case elf.DT_FLAGS:
			if val&uint64(elf.DF_TEXTREL|elf.DF_STATIC_TLS) != 0 {
				return -1, fmt.Errorf("unsupported DT_FLAGS %#x", val)
			}
			bindNow = bindNow || val&uint64(elf.DF_BIND_NOW) != 0
		case elf.DT_FLAGS_1:
			bindNow = bindNow || val&uint64(elf.DF_1_NOW) != 0
		}
	}
	if !foundNull {
		return -1, errors.New("no DT_NULL in PT_DYNAMIC")
	}
	// The Go linker puts .got.plt into the RELRO range only with -bindnow.
	if !bindNow {
		return -1, errors.New("no DF_BIND_NOW; is the binary linked with -bindnow?")
	}
	if relasz%relaSize != 0 {
		return -1, fmt.Errorf("DT_RELASZ %d is not a multiple of %d", relasz, relaSize)
	}
	if relasz != 0 && rela == 0 {
		return -1, errors.New("DT_RELASZ without DT_RELA")
	}

	// Check the relocations.
	relocs, err := readVirtual(f, rela, relasz)
	if err != nil {
		return -1, fmt.Errorf("cannot read DT_RELA: %w", err)
	}
	for off := 0; off < len(relocs); off += relaSize {
		offset := binary.LittleEndian.Uint64(relocs[off:])
		info := binary.LittleEndian.Uint64(relocs[off+8:])
		if info != uint64(a.relative) {
			return -1, fmt.Errorf("relocation at %#x: got type %d symbol %d, want type %d symbol 0", offset, uint32(info), info>>32, a.relative)
		}
		if !inWritableLoad(f, offset, 8) {
			return -1, fmt.Errorf("relocation at %#x is not in a writable PT_LOAD", offset)
		}
		if addend := binary.LittleEndian.Uint64(relocs[off+16:]); !inLoad(f, addend) {
			return -1, fmt.Errorf("relocation at %#x: addend %#x is not in a PT_LOAD", offset, addend)
		}
	}

	return interp, nil
}

// inLoad returns true if addr is in a PT_LOAD, or at its end.
func inLoad(f *elf.File, addr uint64) bool {
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && addr >= p.Vaddr && addr-p.Vaddr <= p.Memsz {
			return true
		}
	}
	return false
}

// checkLoadAlign checks that convert can set the alignment of the PT_LOADs
// to align, and that the first PT_LOAD then starts at an aligned address.
// The alignment requires that the address and the file offset of each
// PT_LOAD are equal modulo align.
func checkLoadAlign(f *elf.File, align uint64) error {
	if align == 0 {
		return nil
	}
	first := true
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD {
			continue
		}
		if (p.Vaddr-p.Off)%align != 0 {
			return fmt.Errorf("PT_LOAD at %#x: address and file offset %#x are not equal modulo %#x", p.Vaddr, p.Off, align)
		}
		if first && p.Vaddr%align != 0 {
			return fmt.Errorf("first PT_LOAD address %#x is not aligned to %#x", p.Vaddr, align)
		}
		first = false
	}
	return nil
}

// relroSections are the sections that must be in the RELRO range: the
// sections that the Go linker puts there, and that the binary does not write
// after relocation.
var relroSections = []string{".data.rel.ro", ".got", ".got.plt", ".dynamic"}

// checkRELRO checks that the entry point can make the pages of relro
// read-only, that this has no effect on other data, and that relro covers the
// data that must be read-only.
//
// The entry point requires a page-aligned start, and rounds the end of relro
// up to the page size. Thus the start must be aligned to the largest page
// size, and no PT_LOAD can have data between the end of relro and the end of
// its page.
func checkRELRO(f *elf.File, relro *elf.Prog, maxPageSize uint64) error {
	if relro.Vaddr%maxPageSize != 0 {
		return fmt.Errorf("PT_GNU_RELRO start %#x is not aligned to %#x", relro.Vaddr, maxPageSize)
	}
	end := relro.Vaddr + relro.Memsz

	// relro must be exactly one PT_LOAD, as the Go linker makes it.
	var load *elf.Prog
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && p.Vaddr == relro.Vaddr {
			load = p
		}
	}
	if load == nil || load.Memsz != relro.Memsz || load.Filesz != load.Memsz {
		return fmt.Errorf("PT_GNU_RELRO [%#x, %#x) is not exactly one PT_LOAD with file data", relro.Vaddr, end)
	}
	if load.Flags&elf.PF_W == 0 {
		return fmt.Errorf("PT_LOAD of PT_GNU_RELRO [%#x, %#x) is not writable", relro.Vaddr, end)
	}

	if pageEnd := (end + maxPageSize - 1) &^ (maxPageSize - 1); end < pageEnd {
		for _, p := range f.Progs {
			if p.Type == elf.PT_LOAD && p.Vaddr < pageEnd && end < p.Vaddr+p.Memsz {
				return fmt.Errorf("PT_LOAD [%#x, %#x) has data after the end of PT_GNU_RELRO %#x in the same page", p.Vaddr, p.Vaddr+p.Memsz, end)
			}
		}
	}

	for _, s := range f.Sections {
		if s.Flags&elf.SHF_ALLOC == 0 || s.Size == 0 {
			continue
		}
		for _, name := range relroSections {
			if s.Name != name && !strings.HasPrefix(s.Name, name+".") {
				continue
			}
			if s.Addr < relro.Vaddr || s.Addr-relro.Vaddr > relro.Memsz || s.Size > relro.Memsz-(s.Addr-relro.Vaddr) {
				return fmt.Errorf("section %s [%#x, %#x) is not in PT_GNU_RELRO [%#x, %#x)", s.Name, s.Addr, s.Addr+s.Size, relro.Vaddr, end)
			}
		}
	}
	return nil
}

// checkPHDR checks that phdr describes the program header table that the
// kernel finds from e_phoff. The kernel gives the address of that table in
// AT_PHDR, and the entry point computes the load bias as AT_PHDR minus the
// address in phdr.
func checkPHDR(f *elf.File, phdr *elf.Prog, data []byte) error {
	phoff, _ := phdrTable(data)
	if phdr.Off != phoff {
		return fmt.Errorf("PT_PHDR offset %#x is not e_phoff %#x", phdr.Off, phoff)
	}
	// Linux before 5.18 computes AT_PHDR from the first PT_LOAD. Thus the
	// first PT_LOAD must contain the program header table.
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD {
			continue
		}
		if phoff < p.Off || phoff-p.Off >= p.Filesz {
			return errors.New("e_phoff is not in the first PT_LOAD")
		}
		if want := p.Vaddr + phoff - p.Off; phdr.Vaddr != want {
			return fmt.Errorf("PT_PHDR address %#x is not %#x, where e_phoff is loaded", phdr.Vaddr, want)
		}
		return nil
	}
	return errors.New("no PT_LOAD")
}

// checkEntry checks that the entry point is entrySymbol. It compares the code
// at the entry point with a.entryCode, because the binary can be without a
// symbol table. If the binary has a symbol table, it also compares the entry
// point with the address of entrySymbol.
func checkEntry(f *elf.File, a arch) error {
	code, err := readVirtual(f, f.Entry, uint64(len(a.entryCode)))
	if err != nil {
		return fmt.Errorf("cannot read entry point: %w", err)
	}
	for i := range code {
		if code[i]&a.entryMask[i] != a.entryCode[i] {
			return fmt.Errorf("code at entry point %#x is not %s; is the binary linked with -E %s?", f.Entry, entrySymbol, entrySymbol)
		}
	}
	syms, err := f.Symbols()
	if errors.Is(err, elf.ErrNoSymbols) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot read symbols: %w", err)
	}
	for _, s := range syms {
		if s.Name == entrySymbol {
			if s.Value != f.Entry {
				return fmt.Errorf("got entry point %#x, want %s at %#x; is the binary linked with -E %s?", f.Entry, entrySymbol, s.Value, entrySymbol)
			}
			return nil
		}
	}
	return fmt.Errorf("no symbol %s; does the binary import //pkg/staticpie?", entrySymbol)
}

// readVirtual returns size bytes of file data at virtual address addr.
func readVirtual(f *elf.File, addr, size uint64) ([]byte, error) {
	if size == 0 {
		return nil, nil
	}
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || addr < p.Vaddr || addr-p.Vaddr > p.Filesz || size > p.Filesz-(addr-p.Vaddr) {
			continue
		}
		b := make([]byte, size)
		if _, err := p.ReadAt(b, int64(addr-p.Vaddr)); err != nil {
			return nil, err
		}
		return b, nil
	}
	return nil, fmt.Errorf("range [%#x, %#x) is not in the file data of a PT_LOAD", addr, addr+size)
}

// inWritableLoad returns true if the range [addr, addr+size) is in a writable
// PT_LOAD.
func inWritableLoad(f *elf.File, addr, size uint64) bool {
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_W != 0 && addr >= p.Vaddr && addr-p.Vaddr <= p.Memsz && size <= p.Memsz-(addr-p.Vaddr) {
			return true
		}
	}
	return false
}

// phdrTable returns the file offset and the entry size of the program header
// table of a 64-bit little-endian ELF file.
func phdrTable(data []byte) (uint64, uint64) {
	return binary.LittleEndian.Uint64(data[ehdrPhoff:]), uint64(binary.LittleEndian.Uint16(data[ehdrPhentsize:]))
}
