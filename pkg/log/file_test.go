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

package log

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

type suffixOpts struct{}

func (suffixOpts) Build(logPattern string) string { return logPattern + ".built" }

func TestOpenLogFileBasics(t *testing.T) {
	dir := t.TempDir()

	// Creates parent directories and writes relative paths.
	t.Chdir(dir)
	for _, tc := range []struct {
		name  string
		path  string
		init  string
		flags int
		write string
		want  string
	}{
		{"create", filepath.Join(dir, "a", "b", "test.log"), "", os.O_CREATE | os.O_WRONLY | os.O_APPEND, "hello\n", "hello\n"},
		{"trunc", filepath.Join(dir, "trunc.log"), "old\n", os.O_CREATE | os.O_WRONLY | os.O_TRUNC, "new\n", "new\n"},
		{"append", filepath.Join(dir, "append.log"), "old\n", os.O_CREATE | os.O_WRONLY | os.O_APPEND, "new\n", "old\nnew\n"},
		{"relative", "rel/test.log", "", os.O_CREATE | os.O_WRONLY | os.O_APPEND, "rel\n", "rel\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.init != "" {
				if err := os.WriteFile(tc.path, []byte(tc.init), 0644); err != nil {
					t.Fatalf("WriteFile failed: %v", err)
				}
			}
			f, err := openLogFile(tc.path, tc.flags)
			if err != nil {
				t.Fatalf("openLogFile(%q) failed: %v", tc.path, err)
			}
			if _, err := f.WriteString(tc.write); err != nil {
				f.Close()
				t.Fatalf("WriteString failed: %v", err)
			}
			f.Close()
			got, err := os.ReadFile(tc.path)
			if err != nil {
				t.Fatalf("ReadFile failed: %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestOpenFile(t *testing.T) {
	if f, err := OpenFile("", os.O_CREATE|os.O_WRONLY, &DefaultFileOpts{}); f != nil || err != nil {
		t.Fatalf("OpenFile(\"\") = %v, %v, want nil, nil", f, err)
	}

	dir := t.TempDir()
	f, err := OpenFile(filepath.Join(dir, "runsc.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, suffixOpts{})
	if err != nil {
		t.Fatalf("OpenFile failed: %v", err)
	}
	f.Close()
	if _, err := os.Stat(filepath.Join(dir, "runsc.log.built")); err != nil {
		t.Fatalf("OpenFile did not apply FileOpts.Build: %v", err)
	}
	if _, err := OpenFile(dir, os.O_CREATE|os.O_WRONLY, &DefaultFileOpts{}); !errors.Is(err, syscall.EISDIR) {
		t.Fatalf("OpenFile(%q) error = %v, want EISDIR", dir, err)
	}
}
