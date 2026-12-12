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
	"fmt"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/test/testutil"
)

func find(t *testing.T, path string) string {
	t.Helper()
	p, err := testutil.FindFile(path)
	if err != nil {
		t.Fatalf("cannot find %s: %v", path, err)
	}
	return p
}

// checkError checks that err contains want, or that err is nil if want is
// empty.
func checkError(t *testing.T, err error, want string) {
	t.Helper()
	switch {
	case want == "" && err != nil:
		t.Errorf("got error %v, want nil", err)
	case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
		t.Errorf("got error %v, want error containing %q", err, want)
	}
}

func TestCheckObject(t *testing.T) {
	var pageRelative string
	if runtime.GOARCH == "arm64" {
		pageRelative = "is not PC-relative"
	}
	for _, test := range []struct {
		name string
		path string
		want string
	}{
		{
			name: "Relocate",
			path: "pkg/staticpie/relocate.o",
		},
		{
			name: "Aligned",
			path: "tools/staticpie/genasm/aligned.o",
		},
		{
			name: "OddReadOnlyData",
			path: "tools/staticpie/genasm/odd_rodata.o",
		},
		{
			name: "PointerTable",
			path: "tools/staticpie/genasm/pointer_table.o",
			want: "in section .data.rel.ro",
		},
		{
			name: "Writable",
			path: "tools/staticpie/genasm/writable.o",
			want: "which is not in .blob",
		},
		{
			name: "WritableReadOnlyData",
			path: "tools/staticpie/genasm/writable_rodata.o",
			want: "writable section .rodatax",
		},
		{
			name: "LibraryCall",
			path: "tools/staticpie/genasm/libcall.o",
			want: `relocation to undefined symbol "memset"`,
		},
		{
			name: "PageRelative",
			path: "tools/staticpie/genasm/page_relative.o",
			want: pageRelative,
		},
		{
			name: "GlobalOffsetTable",
			path: "tools/staticpie/genasm/got.o",
			want: "is not PC-relative",
		},
		{
			name: "Constructor",
			path: "tools/staticpie/genasm/ctor.o",
			want: "has unsupported type SHT_INIT_ARRAY",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			checkError(t, checkObject(find(t, test.path)), test.want)
		})
	}
}

var (
	byteRE = regexp.MustCompile(`BYTE \$0x([0-9a-f]{2})`)
	wordRE = regexp.MustCompile(`WORD \$0x([0-9a-f]{8})`)
)

// decode returns the machine code in the Go assembly file out.
func decode(t *testing.T, out []byte) []byte {
	t.Helper()
	var code []byte
	for _, m := range byteRE.FindAllSubmatch(out, -1) {
		v, err := strconv.ParseUint(string(m[1]), 16, 8)
		if err != nil {
			t.Fatalf("cannot parse %q: %v", m[0], err)
		}
		code = append(code, byte(v))
	}
	for _, m := range wordRE.FindAllSubmatch(out, -1) {
		v, err := strconv.ParseUint(string(m[1]), 16, 32)
		if err != nil {
			t.Fatalf("cannot parse %q: %v", m[0], err)
		}
		code = append(code, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
	}
	return code
}

// blob returns the .blob section of the linked file at path.
func blob(t *testing.T, path string) *elf.Section {
	t.Helper()
	f, err := elf.Open(path)
	if err != nil {
		t.Fatalf("cannot open %s: %v", path, err)
	}
	t.Cleanup(func() { f.Close() })
	s := f.Section(blobSection)
	if s == nil {
		t.Fatalf("%s has no %s", path, blobSection)
	}
	return s
}

func TestGenerate(t *testing.T) {
	a := arches[map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[runtime.GOARCH]]
	for _, name := range []string{"pkg/staticpie/relocate", "tools/staticpie/genasm/aligned", "tools/staticpie/genasm/odd_rodata"} {
		t.Run(name, func(t *testing.T) {
			path := find(t, name+".elf")
			out, err := generate(path)
			if err != nil {
				t.Fatalf("generate failed: %v", err)
			}
			if !strings.Contains(string(out), "TEXT staticpie_relocate(SB)") {
				t.Errorf("output does not define staticpie_relocate:\n%s", out)
			}

			// The output must contain the code, followed by zeros up to the
			// instruction size.
			s := blob(t, path)
			want, err := s.Data()
			if err != nil {
				t.Fatalf("cannot read %s: %v", blobSection, err)
			}
			for len(want)%a.instSize != 0 {
				want = append(want, 0)
			}
			if got := decode(t, out); !bytes.Equal(got, want) {
				t.Errorf("got code %x, want %x", got, want)
			}

			// The output must make the Go linker align the code as it
			// needs.
			pcalign := fmt.Sprintf("PCALIGN $%d", s.Addralign)
			if got, want := strings.Contains(string(out), pcalign), s.Addralign > a.funcAlign; got != want {
				t.Errorf("output contains %q: got %t, want %t", pcalign, got, want)
			}
		})
	}

	// aligned.c needs an alignment of 64.
	if s := blob(t, find(t, "tools/staticpie/genasm/aligned.elf")); s.Addralign != 64 {
		t.Errorf("aligned.c: got alignment %d, want 64", s.Addralign)
	}

	for _, test := range []struct {
		name string
		path string
		want string
	}{
		{
			name: "DynamicRelocations",
			path: "tools/staticpie/genasm/pointer_table.elf",
			want: "code needs relocations",
		},
		{
			name: "AlignmentTooLarge",
			path: "tools/staticpie/genasm/aligned4096.elf",
			want: "got alignment 4096",
		},
		{
			name: "EntryNotFirst",
			path: "tools/staticpie/genasm/not_first.elf",
			want: "staticpie_relocate is not at offset 0",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := generate(find(t, test.path))
			checkError(t, err, test.want)
		})
	}
}
