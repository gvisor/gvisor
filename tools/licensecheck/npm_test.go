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

package licensecheck

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

type npmTarFile struct {
	name, body string
}

func npmTestArchive(t *testing.T, files ...npmTarFile) []byte {
	t.Helper()
	var body bytes.Buffer
	z := gzip.NewWriter(&body)
	writer := tar.NewWriter(z)
	for _, file := range files {
		if err := writer.WriteHeader(&tar.Header{Name: file.name, Mode: 0644, Size: int64(len(file.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(file.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return body.Bytes()
}

func npmTestIntegrity(body []byte) string {
	sum := sha512.Sum512(body)
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

func TestNpmLockIdentity(t *testing.T) {
	pin := npmTestIntegrity(nil)
	parent := `"version":"1.0.0","resolved":"https://registry.npmjs.org/example/-/example-1.0.0.tgz","integrity":"` + pin + `"`
	lock := `{"lockfileVersion":3,"packages":{"":{},"node_modules/example":{` + parent + `},"node_modules/parent/node_modules/example":{` + parent + `},"node_modules/platform":{"version":"1.0.0","resolved":"https://registry.npmjs.org/platform/-/platform-1.0.0.tgz","integrity":"` + pin + `","optional":true,"os":["darwin"]}}}`
	deps, err := npmDependencies("nodejs/doc", []byte(lock))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range deps {
		names = append(names, d.name)
	}
	slices.Sort(names)
	if want := []string{"npm/nodejs/doc/example@1.0.0", "npm/nodejs/doc/platform@1.0.0"}; !slices.Equal(names, want) {
		t.Fatalf("dependencies = %v, want %v", names, want)
	}
	for _, test := range []struct{ lock, wantErr string }{
		{strings.ReplaceAll(lock, `"lockfileVersion":3`, `"lockfileVersion":2`), "expected npm lockfileVersion 3 with root and dependency packages"},
		{strings.Replace(lock, "example-1.0.0.tgz", "other-1.0.0.tgz", 1), "npm/nodejs/doc/example@1.0.0: conflicting npm archive pins"},
		{strings.ReplaceAll(lock, "registry.npmjs.org/platform", "example.org/platform"), "node_modules/platform: expected an HTTPS npm registry archive and SHA512 integrity pin"},
		{strings.ReplaceAll(lock, "node_modules/platform", "node_modules/../platform"), `invalid or unsupported npm package "node_modules/../platform"`},
	} {
		if _, err := npmDependencies("nodejs/doc", []byte(test.lock)); err == nil || err.Error() != test.wantErr {
			t.Errorf("npmDependencies() error = %v, want %q", err, test.wantErr)
		}
	}
}

func TestNpmLicenseFetch(t *testing.T) {
	files := []npmTarFile{
		{"package/package.json", `{"name":"example","version":"1.0.0"}`},
		{"package/LICENSE", udiffBSD},
	}
	body := npmTestArchive(t, files...)
	const archiveURL = "https://registry.npmjs.org/example/-/example-1.0.0.tgz"
	const noticeCommit = "0123456789abcdef0123456789abcdef01234567"
	const noticeURL = "https://raw.githubusercontent.com/example/upstream/" + noticeCommit + "/LICENSE"
	get := func(url string, _ map[string]string) ([]byte, error) {
		switch url {
		case archiveURL:
			return body, nil
		case noticeURL:
			return []byte(udiffMIT), nil
		default:
			return nil, fmt.Errorf("unexpected fetch %s", url)
		}
	}
	parent := dep{kind: kindNpm, url: archiveURL, integrity: npmTestIntegrity(body), npmName: "example", version: "1.0.0"}
	entry := Entry{Version: parent.source(), SHA256: fmt.Sprintf("%x", sha256.Sum256(body)), Integrity: parent.integrity, LicenseSource: noticeURL}
	for _, test := range []struct {
		name       string
		d          dep
		root       string
		previous   Entry
		want       Licenses
		wantCommit string
	}{
		{"parent", parent, "package", Entry{}, Licenses{"BSD-3-Clause"}, ""},
		{"named archive root", parent, "example", Entry{}, Licenses{"BSD-3-Clause"}, ""},
		{"explicit notice", parent, "package", entry, Licenses{"MIT"}, noticeCommit},
	} {
		t.Run(test.name, func(t *testing.T) {
			archiveFiles := slices.Clone(files)
			for i := range archiveFiles {
				archiveFiles[i].name = strings.Replace(archiveFiles[i].name, "package/", test.root+"/", 1)
			}
			body = npmTestArchive(t, archiveFiles...)
			test.d.integrity = npmTestIntegrity(body)
			result, err := fetchNpmLicense(test.d, test.previous, get)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(result.license, test.want) {
				t.Errorf("licenses = %v, want %v", result.license, test.want)
			}
			if got, want := result.commit, test.wantCommit; got != want {
				t.Errorf("notice commit = %q, want %q", got, want)
			}
			if got, want := result.sha256, fmt.Sprintf("%x", sha256.Sum256(body)); got != want {
				t.Errorf("fetched SHA256 = %q, want %q", got, want)
			}
		})
	}
	// Corruption must fail before reading or classifying an explicit notice.
	body = append(slices.Clone(body), 0)
	for _, previous := range []Entry{{}, entry} {
		if _, err := fetchNpmLicense(parent, previous, func(url string, _ map[string]string) ([]byte, error) {
			if got, want := url, archiveURL; got != want {
				t.Errorf("read %q after archive corruption, want only %q", got, want)
			}
			return body, nil
		}); err == nil || err.Error() != "npm archive SHA512 integrity mismatch" {
			t.Errorf("changed archive error = %v, want integrity mismatch", err)
		}
	}
	for _, test := range []struct {
		files   []npmTarFile
		wantErr string
	}{
		{files[:1], "package/: no package license notice"},
		{append(slices.Clone(files), files[1]), "package/LICENSE: duplicate or nonregular npm notice/manifest"},
		{[]npmTarFile{{"package/package.json", `{"name":"different","version":"1.0.0"}`}, files[1]}, "package/: manifest different@1.0.0 differs from locked example@1.0.0"},
		{append(slices.Clone(files), npmTarFile{"other/LICENSE", udiffBSD}), `"other/LICENSE": npm archive has multiple roots`},
		{append(slices.Clone(files), npmTarFile{"package/../LICENSE", udiffBSD}), `"package/../LICENSE": invalid npm archive path`},
		{append(slices.Clone(files), npmTarFile{"/package/LICENSE", udiffBSD}), `"/package/LICENSE": invalid npm archive path`},
		{append(slices.Clone(files), npmTarFile{`package\LICENSE`, udiffBSD}), `"package\\LICENSE": invalid npm archive path`},
		{[]npmTarFile{{"package.json", `{"name":"example","version":"1.0.0"}`}}, `"package.json": npm archive entry has no leading directory`},
	} {
		body = npmTestArchive(t, test.files...)
		parent.integrity = npmTestIntegrity(body)
		if _, err := fetchNpmLicense(parent, Entry{}, get); err == nil || err.Error() != test.wantErr {
			t.Errorf("fetchNpmLicense() error = %v, want %q", err, test.wantErr)
		}
	}
}

func TestNpmFetchFailurePins(t *testing.T) {
	body := []byte("audited npm archive")
	d := dep{name: "npm/example/node_modules/example", kind: kindNpm, url: "https://registry.npmjs.org/example/-/example-1.0.0.tgz", integrity: npmTestIntegrity(body)}
	e := Entry{Dependency: d.name, Version: d.source(), SHA256: fmt.Sprintf("%x", sha256.Sum256(body)), Integrity: d.integrity, Retrieved: "2026-10-20", License: Licenses{"MIT"}}
	for _, test := range []struct {
		name, integrity string
		wantErr         bool
		want            []Entry
	}{
		{"same pin", d.integrity, false, []Entry{e}},
		{"changed pin", npmTestIntegrity([]byte("new archive")), true, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := Paths{YAML: filepath.Join(t.TempDir(), "dependencies.yaml")}
			if err := writeEntries(p.YAML, []Entry{e}); err != nil {
				t.Fatal(err)
			}
			d.integrity = test.integrity
			previousHTTP := httpClient
			t.Cleanup(func() { httpClient = previousHTTP })
			httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, fmt.Errorf("archive unavailable")
			})}
			err := fetch(p, []dep{d})
			if test.wantErr {
				wantErr := "cannot fetch licenses for " + d.name + "; add entries to " + p.YAML + " by hand"
				if err == nil || err.Error() != wantErr {
					t.Fatalf("fetch error = %v, want %q", err, wantErr)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			got, err := readEntries(p.YAML)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.EqualFunc(got, test.want, func(a, b Entry) bool { return reflect.DeepEqual(a, b) }) {
				t.Errorf("retained catalog = %+v, want %+v", got, test.want)
			}
		})
	}
}

func TestNpmFetchCatalog(t *testing.T) {
	body := npmTestArchive(t, npmTarFile{"package/package.json", `{"name":"example","version":"1.0.0"}`}, npmTarFile{"package/LICENSE", udiffMIT})
	d := dep{
		name: "npm/example/node_modules/example", kind: kindNpm,
		url:       "https://registry.npmjs.org/example/-/example-1.0.0.tgz",
		integrity: npmTestIntegrity(body), npmName: "example", version: "1.0.0",
	}
	p := Paths{YAML: filepath.Join(t.TempDir(), "dependencies.yaml")}
	previousHTTP := httpClient
	t.Cleanup(func() { httpClient = previousHTTP })
	httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}
	if err := fetch(p, []dep{d}); err != nil {
		t.Fatal(err)
	}
	entries, err := readEntries(p.YAML)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(entries), 1; got != want {
		t.Fatalf("catalog size = %d, want %d", got, want)
	}
	if got, want := entries[0].License, (Licenses{"MIT"}); !slices.Equal(got, want) {
		t.Errorf("catalog license = %v, want %v", got, want)
	}
	if got, want := verifyProblems([]dep{d}, entries), []string(nil); !slices.Equal(got, want) {
		t.Errorf("fetched catalog problems = %v, want %v", got, want)
	}
}
