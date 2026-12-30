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
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
	"gvisor.dev/gvisor/runsc/gvisorbinaries"
)

// errEscapes returns the error of an os.Root for a name that leads out of it.
// Package os does not export this error.
func errEscapes(t *testing.T) error {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	_, err = root.Stat("../x")
	pathErr, ok := errors.AsType[*fs.PathError](err)
	if !ok {
		t.Fatalf("Stat() = %v, want a PathError", err)
	}
	return pathErr.Err
}

func TestExtractSidecars(t *testing.T) {
	const old = "old"
	var (
		sidecars, dotSidecars         []string
		sidecarFiles, dotSidecarFiles = map[string]string{}, map[string]string{}
	)
	for _, b := range gvisorbinaries.All {
		member := "gvisor-bin/" + b.Name
		sidecars = append(sidecars, member)
		sidecarFiles[member] = member
		dotSidecars = append(dotSidecars, "./"+member)
		dotSidecarFiles[member] = "./" + member
	}
	for _, tc := range []struct {
		name string
		// members are the names of the files in the tarball. Each file contains
		// its own name.
		members []string
		noOld   bool
		want    map[string]string
		wantErr error
	}{
		{
			name:    "Replace",
			members: append([]string{"./runsc"}, dotSidecars...),
			want:    dotSidecarFiles,
		},
		{
			name:    "New",
			members: sidecars,
			noOld:   true,
			want:    sidecarFiles,
		},
		{
			name:    "NoSidecars",
			members: []string{"runsc"},
			want:    map[string]string{"gvisor-bin/old": old},
			wantErr: errMissingSidecars,
		},
		{
			name:    "OneUnrecognized",
			members: append([]string{"././" + sidecars[0]}, sidecars[1:]...),
			want:    map[string]string{"gvisor-bin/old": old},
			wantErr: errMissingSidecars,
		},
		{
			name:    "Nested",
			members: []string{"gvisor-bin/a", "gvisor-bin/dir/b"},
			want:    map[string]string{"gvisor-bin/old": old},
			wantErr: fs.ErrNotExist,
		},
		{
			name:    "Parent",
			members: []string{"gvisor-bin/a", "gvisor-bin/../b"},
			want:    map[string]string{"gvisor-bin/old": old},
			wantErr: errEscapes(t),
		},
		{
			name:    "Duplicate",
			members: []string{"gvisor-bin/a", "gvisor-bin/a"},
			want:    map[string]string{"gvisor-bin/old": old},
			wantErr: fs.ErrExist,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var tarball bytes.Buffer
			tw := tar.NewWriter(&tarball)
			for _, member := range tc.members {
				if err := tw.WriteHeader(&tar.Header{Name: member, Typeflag: tar.TypeReg, Size: int64(len(member))}); err != nil {
					t.Fatalf("WriteHeader(%q): %v", member, err)
				}
				if _, err := io.WriteString(tw, member); err != nil {
					t.Fatalf("writing %q: %v", member, err)
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}

			parent := t.TempDir()
			dir := filepath.Join(parent, "gvisor-bin")
			if !tc.noOld {
				if err := os.Mkdir(dir, 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "old"), []byte(old), 0644); err != nil {
					t.Fatal(err)
				}
			}
			err := extractSidecars(&tarball, dir)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("extractSidecars() = %v, want error: %v", err, tc.wantErr)
			}

			got := map[string]string{}
			if err := fs.WalkDir(os.DirFS(parent), ".", func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				contents, err := os.ReadFile(filepath.Join(parent, path))
				got[path] = string(contents)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("files (-want +got):\n%s", diff)
			}
		})
	}
}
