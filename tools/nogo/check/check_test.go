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

package check

import (
	"bytes"
	"encoding/gob"
	"errors"
	"fmt"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/gcexportdata"
	"gvisor.dev/gvisor/pkg/zip"
	"gvisor.dev/gvisor/tools/checkescape"
	"gvisor.dev/gvisor/tools/nogo/facts"
	"gvisor.dev/gvisor/tools/nogo/flags"
)

type factsLoadTestFact struct{}

func (*factsLoadTestFact) AFact() {}

func TestDeclaredFactsErrors(t *testing.T) {
	savedFactMap, savedBundles := flags.FactMap, flags.Bundles
	t.Cleanup(func() {
		flags.FactMap, flags.Bundles = savedFactMap, savedBundles
	})
	var malformed bytes.Buffer
	if err := gob.NewEncoder(&malformed).Encode([]struct {
		Key   string
		Value any
	}{{Value: "bad"}}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name     string
		supplied bool
		create   bool
		contents []byte
		bundles  [][]byte // A nil entry omits the package from that bundle.
		wantErr  error
		wantText string
	}{
		{name: "absent"},
		{name: "missing", supplied: true, wantErr: os.ErrNotExist},
		{name: "empty", supplied: true, create: true, wantErr: io.EOF},
		{name: "wrong_type", supplied: true, create: true, contents: malformed.Bytes(), wantText: "invalid fact payload"},
		{name: "bundle_absent", bundles: [][]byte{nil}},
		{name: "bundle_empty", bundles: [][]byte{{}}, wantErr: io.EOF},
		{name: "later_bundle_wrong_type", bundles: [][]byte{nil, malformed.Bytes()}, wantText: "invalid fact payload"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dep := types.NewPackage("indirect", "indirect")
			flags.FactMap = make(map[string]string)
			flags.Bundles = nil
			if tc.supplied {
				filename := filepath.Join(t.TempDir(), "facts")
				flags.FactMap[dep.Path()] = filename
				if tc.create {
					if err := os.WriteFile(filename, tc.contents, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			for _, contents := range tc.bundles {
				var buf bytes.Buffer
				zw := zip.NewWriter(&buf)
				if contents != nil {
					w, err := zw.Create(dep.Path())
					if err != nil {
						t.Fatal(err)
					}
					if _, err := w.Write(contents); err != nil {
						t.Fatal(err)
					}
				}
				if err := zw.Close(); err != nil {
					t.Fatal(err)
				}
				filename := filepath.Join(t.TempDir(), "bundle.zip")
				if err := os.WriteFile(filename, buf.Bytes(), 0600); err != nil {
					t.Fatal(err)
				}
				flags.Bundles = append(flags.Bundles, filename)
			}
			a := &analysis.Analyzer{
				Name:      "importfact",
				FactTypes: []analysis.Fact{new(factsLoadTestFact)},
				Run: func(p *analysis.Pass) (any, error) {
					// Fact absence is allowed; input errors must fail the driver.
					_ = p.ImportPackageFact(dep, new(factsLoadTestFact))
					return nil, nil
				},
			}
			i := &importer{
				fset:      token.NewFileSet(),
				cache:     make(map[string]*importerEntry),
				analyzers: map[*analysis.Analyzer]analyzer{a: &plainAnalyzer{a}},
			}
			// An empty package exercises fact loading without SDK imports.
			_, findings, _, err := i.checkPackage("test", nil)
			if tc.wantText != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantText) {
					t.Fatalf("checkPackage() error = %v, want %q (findings: %v)", err, tc.wantText, findings)
				}
			} else if !errors.Is(err, tc.wantErr) {
				t.Fatalf("checkPackage() error = %v, want %v", err, tc.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), dep.Path()) {
				t.Errorf("checkPackage() error = %v, want package path %q", err, dep.Path())
			}
		})
	}
}

func TestMain(m *testing.M) {
	output, ok := os.LookupEnv("NOGO_TEST_OBJDUMP_OUTPUT")
	if !ok {
		os.Exit(m.Run())
	}
	if log := os.Getenv("NOGO_TEST_OBJDUMP_LOG"); log != "" {
		f, err := os.OpenFile(log, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
		if err == nil {
			_, err = fmt.Fprintln(f, strings.Join(os.Args, "\n"))
			err = errors.Join(err, f.Close())
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	}
	fmt.Print(output)
	if os.Getenv("NOGO_TEST_OBJDUMP_FAIL") == "1" {
		fmt.Fprintln(os.Stderr, "truncated archive")
		os.Exit(1)
	}
	os.Exit(0)
}

func runSDKTool(t *testing.T, name string, args ...string) string {
	t.Helper()
	tool := os.Getenv("NOGO_TEST_" + strings.ToUpper(name))
	if tool == "" {
		tool = "go"
		args = append([]string{"tool", name}, args...)
	} else {
		tool = filepath.Join(os.Getenv("TEST_SRCDIR"), os.Getenv("TEST_WORKSPACE"), tool)
	}
	cmd := exec.CommandContext(t.Context(), tool, args...)
	cmd.Stderr = os.Stderr
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v: %v", cmd.Args, err)
	}
	return string(output)
}

func newObjdumpTest(t *testing.T, filename, source string) (*importer, string, string) {
	t.Helper()
	oldGo, oldObjdump, oldArchives := flags.Go, flags.Objdump, flags.ArchiveMap
	t.Cleanup(func() {
		flags.Go, flags.Objdump, flags.ArchiveMap = oldGo, oldObjdump, oldArchives
	})
	t.Setenv("NOGO_TEST_OBJDUMP_FAIL", "")
	t.Setenv("NOGO_TEST_OBJDUMP_LOG", "")
	dir := t.TempDir()
	src := filepath.Join(dir, filename)
	if err := os.WriteFile(src, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "input archive.a")
	runSDKTool(t, "compile", "-p", "p", "-o", archive, src)
	output := runSDKTool(t, "objdump", archive)
	t.Setenv("GOROOT", "")
	t.Setenv("NOGO_TEST_OBJDUMP_OUTPUT", output)
	flags.ArchiveMap = flags.StringMap{"p": archive}
	flags.Go = filepath.Join(dir, "missing-go")
	flags.Objdump = binary
	i := &importer{
		fset:      token.NewFileSet(),
		analyzers: make(map[*analysis.Analyzer]analyzer),
	}
	register(i.analyzers, checkescape.Analyzer)
	return i, src, output
}

const heapSource = `package p

//go:nosplit
func Heap() *int {
	var n int
	return &n
}
`

func TestObjdumpToolSelection(t *testing.T) {
	i, src, _ := newObjdumpTest(t, "input.go", heapSource)
	objdump, archive := flags.Objdump, flags.ArchiveMap["p"]
	flags.Go = filepath.Join(t.TempDir(), "custom-go")
	if err := os.Symlink(objdump, flags.Go); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		objdump string
		want    []string
	}{
		{"fallback", "", []string{flags.Go, "tool", "objdump", archive}},
		{"explicit", objdump, []string{objdump, archive}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := filepath.Join(t.TempDir(), "invocations")
			t.Setenv("NOGO_TEST_OBJDUMP_LOG", log)
			flags.Objdump = tc.objdump
			checkHeapFact(t, i, src)
			got, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			if want := strings.Join(tc.want, "\n") + "\n"; string(got) != want {
				t.Errorf("tool invocations = %q, want %q", got, want)
			}
		})
	}
}

func checkHeapFact(t *testing.T, i *importer, src string) {
	t.Helper()
	pkg, findings, fs, err := i.checkPackage("p", []string{src})
	if err != nil || len(findings) != 0 {
		t.Fatalf("checkPackage() error = %v, findings = %v", err, findings)
	}
	var escapes checkescape.Escapes
	if !fs.ImportFact(pkg.Scope().Lookup("Heap"), &escapes) {
		t.Fatal("missing escape fact for Heap")
	}
	var reports []string
	escapes.Reportf(&analysis.Pass{Report: func(d analysis.Diagnostic) {
		reports = append(reports, d.Message)
	}})
	if len(reports) != 1 || !strings.HasPrefix(reports[0], "heap:") || !strings.Contains(reports[0], "runtime.newobject") {
		t.Errorf("Heap escape reports = %v, want a heap allocation via runtime.newobject", reports)
	}
}

func TestObjdumpTestArchives(t *testing.T) {
	dir := t.TempDir()
	emptySrc := filepath.Join(dir, "empty.go")
	if err := os.WriteFile(emptySrc, []byte("package empty\n"), 0600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty.a")
	runSDKTool(t, "compile", "-o", empty, emptySrc)

	for _, pkg := range []string{"p", "p_test"} {
		t.Run(pkg, func(t *testing.T) {
			source := strings.Replace(heapSource, "package p", "package "+pkg, 1)
			i, src, _ := newObjdumpTest(t, "input_test.go", source)
			old := *externalTestArchive
			t.Cleanup(func() { *externalTestArchive = old })
			*externalTestArchive = empty
			if pkg == "p_test" {
				flags.ArchiveMap["p"], *externalTestArchive = empty, flags.ArchiveMap["p"]
			}
			checkHeapFact(t, i, src)

			t.Run("missing_external_archive", func(t *testing.T) {
				*externalTestArchive = filepath.Join(dir, "missing.a")
				if pkg == "p" {
					checkHeapFact(t, i, src)
					return
				}
				_, findings, _, err := i.checkPackage("p", []string{src})
				if !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), *externalTestArchive) || len(findings) != 0 {
					t.Fatalf("checkPackage() error = %v, findings = %v, want missing archive error for %q and no findings", err, findings, *externalTestArchive)
				}
			})
		})
	}
}

func TestObjdumpSourceFilename(t *testing.T) {
	i, src, _ := newObjdumpTest(t, "heap file.go", heapSource)
	checkHeapFact(t, i, src)
}

func TestObjdumpOutput(t *testing.T) {
	const heap = "package p\nfunc Heap() *int { var n int; return &n }\n"
	const generic = "package p\nfunc Heap[T any]() *T { return new(T) }\n"
	for _, tc := range []struct {
		name    string
		source  string
		output  string
		emitted string
	}{
		{"empty", heap, "", "p.Heap(SB)"},
		{"header_only", heap, "TEXT p.Heap(SB) input.go\n", "p.Heap(SB)"},
		{"unrelated", heap, "TEXT p.Other(SB) other.go\n  other.go:2 0x10 c3 RET\n", "p.Heap(SB)"},
		{"declaration", "package p\nfunc External()\n", "", ""},
		{"generic", generic, "", ""},
		{"instantiation", generic + "var Alloc = Heap[int]\n", "", "p.Heap["},
		{"initializer", generic + "var Events = make(chan int)\n", "", "p.init(SB)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i, src, dump := newObjdumpTest(t, "input.go", tc.source)
			if tc.emitted != "" && !strings.Contains(dump, "TEXT "+tc.emitted) {
				t.Fatalf("expected compiled code for %q:\n%s", tc.emitted, dump)
			}
			t.Setenv("NOGO_TEST_OBJDUMP_OUTPUT", tc.output)
			pkg, findings, fs, err := i.checkPackage("p", []string{src})
			if tc.emitted == "" {
				if err != nil || len(findings) != 0 {
					t.Fatalf("checkPackage() error = %v, findings = %v", err, findings)
				}
				return
			}
			if !errors.Is(err, checkescape.ErrObjdump) || !strings.Contains(err.Error(), flags.Objdump) || !strings.Contains(err.Error(), "no usable disassembly") {
				t.Fatalf("checkPackage() error = %v, want unusable output from %q (findings: %v)", err, flags.Objdump, findings)
			}
			if fs.ImportFact(pkg.Scope().Lookup("Heap"), new(checkescape.Escapes)) {
				t.Error("checkPackage published escape facts for Heap without disassembly")
			}
		})
	}
}

func TestObjdumpCallFree(t *testing.T) {
	i, src, _ := newObjdumpTest(t, "leaf file.go", "package p\n// +checkescape:all\nfunc Leaf() {}\n")
	pkg, findings, fs, err := i.checkPackage("p", []string{src})
	if err != nil || len(findings) != 0 {
		t.Fatalf("checkPackage() error = %v, findings = %v", err, findings)
	}
	var escapes checkescape.Escapes
	if !fs.ImportFact(pkg.Scope().Lookup("Leaf"), &escapes) || !escapes.IsEmpty() {
		t.Fatalf("want a call-free Leaf fact, got %+v", escapes)
	}
}

func TestObjdumpIncomplete(t *testing.T) {
	i, src, dump := newObjdumpTest(t, "input.go", heapSource+"\nfunc Other() *int { var n int; return &n }\n")
	first, last, ok := strings.Cut(dump, "\nTEXT ")
	lines := strings.SplitN(last, "\n", 3)
	if !ok || len(lines) != 3 || !strings.Contains(lines[2], "runtime.newobject") {
		t.Fatalf("expected two functions and an allocation after the prologue:\n%s", dump)
	}
	var withoutCall, withoutOperand strings.Builder
	for line := range strings.SplitAfterSeq(dump, "\n") {
		if strings.Contains(line, "runtime.newobject") {
			prefix, _, ok := strings.Cut(line, "CALL ")
			if !ok {
				t.Fatalf("expected a CALL instruction, got %q", line)
			}
			withoutOperand.WriteString(prefix + "CALL\n")
			continue
		}
		withoutCall.WriteString(line)
		withoutOperand.WriteString(line)
	}
	for _, tc := range []struct {
		name   string
		output string
	}{
		{"prologue_only", first + "\nTEXT " + lines[0] + "\n" + lines[1] + "\n"},
		{"missing_function", first + "\n"},
		{"missing_call", withoutCall.String()},
		{"missing_call_operand", withoutOperand.String()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("NOGO_TEST_OBJDUMP_OUTPUT", tc.output)
			pkg, findings, fs, err := i.checkPackage("p", []string{src})
			if !errors.Is(err, checkescape.ErrObjdump) {
				t.Fatalf("checkPackage() error = %v, want incomplete disassembly error (findings: %v)", err, findings)
			}
			for _, name := range []string{"Heap", "Other"} {
				if fs.ImportFact(pkg.Scope().Lookup(name), new(checkescape.Escapes)) {
					t.Errorf("published %s escape fact after incomplete disassembly", name)
				}
			}
		})
	}
}

func TestObjdumpExitFailure(t *testing.T) {
	const source = `package p
// +mustescape:local,stack
func Promote() []int {
	var values []int
	values = append(values, 1) // escapes: source growth only.
	values = append(values, 2) // escapes: source growth only.
	return values
}
`
	i, src, dump := newObjdumpTest(t, "input.go", source)
	lines := strings.SplitN(dump, "\n", 3)
	if len(lines) != 3 {
		t.Fatalf("expected instructions after the prologue:\n%s", dump)
	}
	t.Setenv("NOGO_TEST_OBJDUMP_OUTPUT", lines[0]+"\n"+lines[1]+"\n")
	t.Setenv("NOGO_TEST_OBJDUMP_FAIL", "1")
	for _, name := range []string{"explicit", "fallback"} {
		t.Run(name, func(t *testing.T) {
			if name == "fallback" {
				flags.Go, flags.Objdump = flags.Objdump, ""
			}
			pkg, findings, fs, err := i.checkPackage("p", []string{src})
			if exitErr, ok := errors.AsType[*exec.ExitError](err); !ok || exitErr.ExitCode() != 1 || !strings.Contains(err.Error(), "truncated archive") {
				t.Fatalf("checkPackage() error = %v, want objdump exit 1 and stderr (findings: %v)", err, findings)
			}
			if fs.ImportFact(pkg.Scope().Lookup("Promote"), new(checkescape.Escapes)) {
				t.Error("checkPackage published escape facts for Promote after a partial dump")
			}
		})
	}
}

func TestObjdumpStartFailure(t *testing.T) {
	i, src, _ := newObjdumpTest(t, "input.go", "package p\n// +mustescape:local,stack\nfunc F() int { return 1 }\n")
	flags.Objdump = filepath.Join(t.TempDir(), "missing-objdump")
	_, findings, _, err := i.checkPackage("p", []string{src})
	if !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), flags.Objdump) {
		t.Fatalf("checkPackage() error = %v, want launch failure for %q (findings: %v)", err, flags.Objdump, findings)
	}

	flags.Objdump = ""
	_, findings, _, err = i.checkPackage("p", []string{src})
	if err != nil || len(findings) != 0 {
		t.Fatalf("missing Go driver: got error %v, findings %v, want conservative stack escape", err, findings)
	}
}

func TestDeprecatedImportedMethods(t *testing.T) {
	for _, exported := range []bool{false, true} {
		for _, indirect := range []bool{false, true} {
			t.Run(fmt.Sprintf("exported=%t/indirect=%t", exported, indirect), func(t *testing.T) {
				analyzers := make(map[*analysis.Analyzer]analyzer)
				for a, runner := range allAnalyzers {
					if a.Name == "SA1019" {
						register(analyzers, runner)
					}
				}
				if len(analyzers) == 0 {
					t.Fatal("SA1019 is not registered")
				}
				i := &importer{
					fset:      token.NewFileSet(),
					sources:   make(map[string][]string),
					cache:     make(map[string]*importerEntry),
					imports:   make(map[string]*types.Package),
					analyzers: analyzers,
				}
				writePackage := func(path, source string) []string {
					t.Helper()
					filename := filepath.Join(t.TempDir(), "source.go")
					if err := os.WriteFile(filename, []byte(source), 0600); err != nil {
						t.Fatal(err)
					}
					i.sources[path] = []string{filename}
					return i.sources[path]
				}
				const depPath = "gvisor.dev/gvisor/dep"
				writePackage(depPath, `package dep

type Value struct{}

// Deprecated: use New instead.
func (Value) Old() {}
func (Value) New() {}
`)
				if exported {
					pkg, err := i.importPackage(depPath, "")
					if err != nil {
						t.Fatal(err)
					}
					// Facts originate from source, but consumers normally use the
					// compiled type information. Method identities must agree.
					var typeData, factData bytes.Buffer
					if err := gcexportdata.Write(&typeData, i.fset, pkg); err != nil {
						t.Fatal(err)
					}
					if err := i.fastFacts(pkg).Serialize(&factData); err != nil {
						t.Fatal(err)
					}
					i.imports = make(map[string]*types.Package)
					pkg, err = gcexportdata.Read(&typeData, i.fset, i.imports, depPath)
					if err != nil {
						t.Fatal(err)
					}
					decoded := facts.NewPackage()
					if err := decoded.ReadFrom(pkg, &factData); err != nil {
						t.Fatal(err)
					}
					i.mu.Lock()
					i.cache[depPath] = &importerEntry{pkg: pkg, facts: decoded}
					i.mu.Unlock()
				}
				importPath, value := depPath, "dep.Value{}"
				if indirect {
					importPath, value = "gvisor.dev/gvisor/bridge", "bridge.Value()"
					writePackage(importPath, fmt.Sprintf(`package bridge
import %q
func Value() dep.Value { return dep.Value{} }
`, depPath))
				}
				source := fmt.Sprintf(`package consumer
import %q
func use() {
    value := %s
    value.Old()
    value.New()
}
`, importPath, value)
				const consumerPath = "gvisor.dev/gvisor/consumer"
				_, findings, _, err := i.checkPackage(consumerPath, writePackage(consumerPath, source))
				if err != nil {
					t.Fatal(err)
				}
				if len(findings) != 1 || findings[0].Category != "SA1019" || findings[0].Position.Line != 5 || !strings.Contains(findings[0].Message, "Old is deprecated") {
					t.Fatalf("findings = %v, want exactly the deprecated Old method on line 5", findings)
				}
			})
		}
	}
}
