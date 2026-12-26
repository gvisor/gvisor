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
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"
	"gvisor.dev/gvisor/pkg/zip"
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

func TestVendoredImport(t *testing.T) {
	// A file in the working directory must not look like a vendored package.
	t.Chdir(t.TempDir())
	if err := os.Mkdir("vendor", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("vendor", "dep.x"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	const root = "/src/"
	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "not vendored", path: "dep"},
		{name: "vendored", path: "vendor/dep"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), "dep.go")
			if err := os.WriteFile(filename, []byte("package dep"), 0600); err != nil {
				t.Fatal(err)
			}
			i := &importer{
				fset:    token.NewFileSet(),
				sources: map[string][]string{tc.path: {filename}},
				roots:   []string{root},
				cache:   make(map[string]*importerEntry),
				imports: make(map[string]*types.Package),
			}
			pkg, err := i.importPackage("dep", root+"user")
			if err != nil {
				t.Fatal(err)
			}
			if got := pkg.Path(); got != tc.path {
				t.Errorf("import resolved to %q, want %q", got, tc.path)
			}
		})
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
				newImporter := func() *importer {
					return &importer{
						fset:      token.NewFileSet(),
						sources:   make(map[string][]string),
						cache:     make(map[string]*importerEntry),
						imports:   make(map[string]*types.Package),
						analyzers: analyzers,
					}
				}
				writeSource := func(source string) []string {
					t.Helper()
					filename := filepath.Join(t.TempDir(), "source.go")
					if err := os.WriteFile(filename, []byte(source), 0600); err != nil {
						t.Fatal(err)
					}
					return []string{filename}
				}

				i := newImporter()
				const depPath = "gvisor.dev/gvisor/dep"
				i.sources[depPath] = writeSource(`package dep

type Value struct{}

// Deprecated: use New instead.
func (Value) Old() {}
func (Value) New() {}
`)
				importPath, value := depPath, "dep.Value{}"
				if indirect {
					importPath, value = "gvisor.dev/gvisor/bridge", "bridge.Value()"
					i.sources[importPath] = writeSource(fmt.Sprintf(`package bridge
import %q
func Value() dep.Value { return dep.Value{} }
`, depPath))
				}
				if exported {
					// The consumer gets the types of its direct import only, but the
					// facts of all dependencies. Method identities must agree.
					savedImports, savedFacts := flags.ImportMap, flags.FactMap
					t.Cleanup(func() { flags.ImportMap, flags.FactMap = savedImports, savedFacts })
					flags.ImportMap, flags.FactMap = flags.StringMap{}, flags.StringMap{}
					imports, facts := flags.StringMap{}, flags.StringMap{}
					for path := range i.sources {
						pkg, err := i.importPackage(path, "")
						if err != nil {
							t.Fatal(err)
						}
						if path == importPath {
							imports[path] = filepath.Join(t.TempDir(), "export.x")
							if err := writeExport(imports[path], i.fset, pkg); err != nil {
								t.Fatal(err)
							}
						}
						var data bytes.Buffer
						if err := i.fastFacts(pkg).Serialize(&data); err != nil {
							t.Fatal(err)
						}
						facts[path] = filepath.Join(t.TempDir(), "facts")
						if err := os.WriteFile(facts[path], data.Bytes(), 0600); err != nil {
							t.Fatal(err)
						}
					}
					flags.ImportMap, flags.FactMap = imports, facts
					i = newImporter()
				}

				source := writeSource(fmt.Sprintf(`package consumer
import %q
func use() {
    value := %s
    value.Old()
    value.New()
}
`, importPath, value))
				_, findings, _, err := i.checkPackage("gvisor.dev/gvisor/consumer", source)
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
