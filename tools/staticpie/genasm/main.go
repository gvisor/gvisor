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

// Binary genasm converts the relocation code of //pkg/staticpie into a Go
// assembly file.
//
// Usage: genasm <object> <linked> <output>
//
// The object and linked files are the outputs of staticpie_blob in
// //tools/staticpie:defs.bzl. genasm makes sure that the code in the .blob
// section of linked can run at any address before the binary is relocated:
//
//   - The object has only PC-relative relocations to its code and read-only
//     data. Thus the code does not depend on its page offset, and does not
//     use the global offset table, other data, or symbols that are not in the
//     object.
//   - The object has no writable data, and no section types that genasm
//     does not know.
//   - The linked file has no relocations.
//
// If the code needs a larger alignment than the Go linker gives to functions,
// the Go assembly file contains a PCALIGN instruction at the start, which
// makes the Go linker align the function as the code needs.
package main

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
)

const (
	blobSection = ".blob"
	entrySymbol = "staticpie_relocate"

	relaSize = 24

	// maxPCAlign is the largest alignment that PCALIGN supports.
	maxPCAlign = 2048

	// Section types that debug/elf does not define.
	shtRELR        = elf.SectionType(19)
	shtLLVMAddrsig = elf.SectionType(0x6fff4c03)
)

// arch describes an architecture.
type arch struct {
	// pcRelative are the relocation types that are relative to the address
	// of the instruction. The Go linker puts the code at an address with an
	// alignment smaller than a page, thus page-relative relocation types
	// (such as R_AARCH64_ADR_PREL_PG_HI21) are not in this set.
	pcRelative map[uint32]bool
	// funcAlign is the alignment that the Go linker gives to functions.
	funcAlign uint64
	// instSize is the size of instructions, or 1 if the size can change.
	instSize int
}

var arches = map[elf.Machine]arch{
	elf.EM_X86_64: {
		pcRelative: map[uint32]bool{
			uint32(elf.R_X86_64_PC32):  true,
			uint32(elf.R_X86_64_PLT32): true,
		},
		funcAlign: 32,
		instSize:  1,
	},
	elf.EM_AARCH64: {
		pcRelative: map[uint32]bool{
			uint32(elf.R_AARCH64_ADR_PREL_LO21): true,
			uint32(elf.R_AARCH64_LD_PREL_LO19):  true,
			uint32(elf.R_AARCH64_CONDBR19):      true,
			uint32(elf.R_AARCH64_TSTBR14):       true,
			uint32(elf.R_AARCH64_JUMP26):        true,
			uint32(elf.R_AARCH64_CALL26):        true,
		},
		funcAlign: 16,
		instSize:  4,
	},
}

// otherSections are the types of the sections of the object that do not
// contain code or data of the program. The linker discards notes, see
// blob.lds.
var otherSections = map[elf.SectionType]bool{
	elf.SHT_NULL:   true,
	elf.SHT_SYMTAB: true,
	elf.SHT_STRTAB: true,
	elf.SHT_NOTE:   true,
	shtLLVMAddrsig: true,
}

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintf(os.Stderr, "usage: %s <object> <linked> <output>\n", os.Args[0])
		os.Exit(2)
	}
	if err := checkObject(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "genasm: %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
	out, err := generate(os.Args[2])
	if err != nil {
		fmt.Fprintf(os.Stderr, "genasm: %s: %v\n", os.Args[2], err)
		os.Exit(1)
	}
	if err := os.WriteFile(os.Args[3], out, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "genasm: %v\n", err)
		os.Exit(1)
	}
}

// inBlob returns true if the linker puts section s into the .blob section.
// See blob.lds.
func inBlob(s *elf.Section) bool {
	return strings.HasPrefix(s.Name, ".text") || strings.HasPrefix(s.Name, ".rodata")
}

// checkObject checks the relocations and the sections of the object at path.
func checkObject(path string) error {
	f, err := elf.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB || f.Type != elf.ET_REL {
		return fmt.Errorf("got %v %v %v, want %v %v %v", f.Class, f.Data, f.Type, elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_REL)
	}
	a, ok := arches[f.Machine]
	if !ok {
		return fmt.Errorf("unsupported machine %v", f.Machine)
	}
	syms, err := f.Symbols()
	if err != nil {
		return fmt.Errorf("cannot read symbols: %w", err)
	}
	for _, s := range f.Sections {
		switch {
		case s.Type == elf.SHT_RELA:
			if err := checkRelocations(f, s, syms, a); err != nil {
				return err
			}
		case otherSections[s.Type]:
		case s.Flags&elf.SHF_ALLOC == 0 && s.Type == elf.SHT_PROGBITS:
			// For example .comment and .note.GNU-stack.
		case s.Type == elf.SHT_PROGBITS || s.Type == elf.SHT_NOBITS:
			if s.Size != 0 && !inBlob(s) {
				return fmt.Errorf("code or data in section %s, which is not in %s", s.Name, blobSection)
			}
			if s.Flags&elf.SHF_WRITE != 0 && s.Size != 0 {
				return fmt.Errorf("writable section %s", s.Name)
			}
		default:
			return fmt.Errorf("section %s has unsupported type %v", s.Name, s.Type)
		}
	}
	return nil
}

// checkRelocations checks the relocations in s.
func checkRelocations(f *elf.File, s *elf.Section, syms []elf.Symbol, a arch) error {
	if int(s.Info) >= len(f.Sections) {
		return fmt.Errorf("%s applies to section %d, which does not exist", s.Name, s.Info)
	}
	if target := f.Sections[s.Info]; target.Flags&elf.SHF_ALLOC == 0 {
		return nil
	}
	data, err := s.Data()
	if err != nil {
		return fmt.Errorf("cannot read %s: %w", s.Name, err)
	}
	if len(data)%relaSize != 0 {
		return fmt.Errorf("size of %s is not a multiple of %d", s.Name, relaSize)
	}
	for off := 0; off < len(data); off += relaSize {
		info := binary.LittleEndian.Uint64(data[off+8:])
		typ, sym := uint32(info), info>>32
		if !a.pcRelative[typ] {
			return fmt.Errorf("%s: relocation type %d is not PC-relative", s.Name, typ)
		}
		// f.Symbols skips the first, empty, symbol.
		if sym == 0 || sym > uint64(len(syms)) {
			return fmt.Errorf("%s: relocation to symbol %d", s.Name, sym)
		}
		name, idx := syms[sym-1].Name, syms[sym-1].Section
		if idx == elf.SHN_UNDEF {
			return fmt.Errorf("%s: relocation to undefined symbol %q; did the compiler add a call to a library function?", s.Name, name)
		}
		if int(idx) >= len(f.Sections) {
			return fmt.Errorf("%s: relocation to symbol %q in section %d, which does not exist", s.Name, name, idx)
		}
		if target := f.Sections[idx]; !inBlob(target) {
			return fmt.Errorf("%s: relocation to symbol %q in section %s, which is not in %s", s.Name, name, target.Name, blobSection)
		}
	}
	return nil
}

// generate returns the Go assembly file for the linked relocation code at
// path.
func generate(path string) ([]byte, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB {
		return nil, fmt.Errorf("got %v %v, want %v %v", f.Class, f.Data, elf.ELFCLASS64, elf.ELFDATA2LSB)
	}
	a, ok := arches[f.Machine]
	if !ok {
		return nil, fmt.Errorf("unsupported machine %v", f.Machine)
	}

	var blob *elf.Section
	for _, s := range f.Sections {
		switch {
		case s.Name == blobSection:
			blob = s
		case (s.Type == elf.SHT_RELA || s.Type == elf.SHT_REL || s.Type == shtRELR) && s.Size != 0:
			return nil, fmt.Errorf("code needs relocations in %s", s.Name)
		}
	}
	if blob == nil {
		return nil, fmt.Errorf("no section %s", blobSection)
	}
	if blob.Addr != 0 || blob.Flags&elf.SHF_EXECINSTR == 0 || blob.Flags&elf.SHF_WRITE != 0 {
		return nil, fmt.Errorf("section %s: got address %#x flags %v, want address 0, executable, not writable", blobSection, blob.Addr, blob.Flags)
	}
	// See obj.AlignmentPaddingLength for the values that PCALIGN supports.
	if blob.Addralign > maxPCAlign {
		return nil, fmt.Errorf("section %s: got alignment %d, want at most %d", blobSection, blob.Addralign, maxPCAlign)
	}
	code, err := blob.Data()
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", blobSection, err)
	}
	// Read-only data at the end can make the size not a multiple of the
	// instruction size.
	for len(code)%a.instSize != 0 {
		code = append(code, 0)
	}

	syms, err := f.Symbols()
	if err != nil {
		return nil, fmt.Errorf("cannot read symbols: %w", err)
	}
	var funcs []elf.Symbol
	entryFound := false
	for _, s := range syms {
		if elf.ST_TYPE(s.Info) != elf.STT_FUNC || s.Value >= uint64(len(code)) {
			continue
		}
		funcs = append(funcs, s)
		if s.Name == entrySymbol && s.Value == 0 {
			entryFound = true
		}
	}
	if !entryFound {
		return nil, fmt.Errorf("%s is not at offset 0", entrySymbol)
	}
	sort.SliceStable(funcs, func(i, j int) bool {
		if funcs[i].Value != funcs[j].Value {
			return funcs[i].Value < funcs[j].Value
		}
		return funcs[i].Name < funcs[j].Name
	})

	var b bytes.Buffer
	fmt.Fprintf(&b, "// Code generated by //tools/staticpie/genasm. DO NOT EDIT.\n\n")
	fmt.Fprintf(&b, "//go:build linux\n\n")
	fmt.Fprintf(&b, "#include \"textflag.h\"\n\n")
	fmt.Fprintf(&b, "// %s is the machine code of a staticpie_blob. Functions:\n", entrySymbol)
	fmt.Fprintf(&b, "//\n")
	for _, s := range funcs {
		fmt.Fprintf(&b, "//\t%#05x %s\n", s.Value, s.Name)
	}
	fmt.Fprintf(&b, "TEXT %s(SB),NOSPLIT|NOFRAME,$0\n", entrySymbol)
	if blob.Addralign > a.funcAlign {
		// PCALIGN at offset 0 adds no padding, but it sets the alignment
		// of the function.
		fmt.Fprintf(&b, "\tPCALIGN $%d\n", blob.Addralign)
	}
	switch f.Machine {
	case elf.EM_X86_64:
		for i := 0; i < len(code); i += 16 {
			var line []string
			for _, c := range code[i:min(i+16, len(code))] {
				line = append(line, fmt.Sprintf("BYTE $0x%02x", c))
			}
			fmt.Fprintf(&b, "\t%s // %#05x\n", strings.Join(line, "; "), i)
		}
	case elf.EM_AARCH64:
		for i := 0; i < len(code); i += 4 {
			fmt.Fprintf(&b, "\tWORD $0x%08x // %#05x\n", binary.LittleEndian.Uint32(code[i:]), i)
		}
	default:
		return nil, errors.New("unreachable")
	}
	return b.Bytes(), nil
}
