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

package cmd

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestExtractSidecars(t *testing.T) {
	var tarball bytes.Buffer
	tw := tar.NewWriter(&tarball)
	for _, hdr := range []tar.Header{
		{Name: "runsc", Typeflag: tar.TypeReg},
		{Name: "gvisor-bin/", Typeflag: tar.TypeDir},
		{Name: "gvisor-bin/sidecar", Typeflag: tar.TypeReg},
		{Name: "./gvisor-bin/dot", Typeflag: tar.TypeReg},
		{Name: "gvisor-bin/dir/nested", Typeflag: tar.TypeReg},
		{Name: "gvisor-bin/../parent", Typeflag: tar.TypeReg},
		{Name: "gvisor-bin/..", Typeflag: tar.TypeReg},
		{Name: "../gvisor-bin/outside", Typeflag: tar.TypeReg},
		{Name: "gvisor-bin/link", Typeflag: tar.TypeSymlink, Linkname: "/"},
	} {
		if hdr.Typeflag == tar.TypeReg {
			hdr.Size = int64(len(hdr.Name))
		}
		if err := tw.WriteHeader(&hdr); err != nil {
			t.Fatalf("WriteHeader(%q): %v", hdr.Name, err)
		}
		if hdr.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(hdr.Name)); err != nil {
				t.Fatalf("Write(%q): %v", hdr.Name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	parent := t.TempDir()
	if err := extractSidecars(&tarball, filepath.Join(parent, "gvisor-bin")); err != nil {
		t.Fatal(err)
	}

	got := map[string]string{}
	if err := filepath.WalkDir(parent, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		contents, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(parent, path)
		if err != nil {
			return err
		}
		got[rel] = string(contents)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"gvisor-bin/sidecar": "gvisor-bin/sidecar",
		"gvisor-bin/dot":     "./gvisor-bin/dot",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("extracted files (-want +got):\n%s", diff)
	}
}
