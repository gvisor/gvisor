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
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestVersion(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  string
		noFile  bool
		want    string
		wantErr error
	}{
		{
			name:   "release tag",
			status: "BUILD_EMBED_LABEL \nSTABLE_VERSION release-20260101.0\n",
			want:   "20260101.0",
		},
		{
			name:   "commit description",
			status: "STABLE_VERSION release-20260101.0-12-g0123456789ab-dirty\n",
			want:   "20260101.0-12-g0123456789ab-dirty",
		},
		{
			name:   "value with spaces",
			status: "STABLE_VERSION v 1 2\n",
			want:   "1 2",
		},
		{
			name:   "no digit",
			status: "STABLE_VERSION abcdef\n",
			want:   "",
		},
		{
			name:   "other keys with the prefix",
			status: "STABLE_VERSION_OTHER 1\nSTABLE_VERSION 2\n",
			want:   "2",
		},
		{
			name:    "no STABLE_VERSION",
			status:  "STABLE_VERSION_OTHER 1\n",
			wantErr: errNoVersion,
		},
		{
			name:    "no file",
			noFile:  true,
			wantErr: fs.ErrNotExist,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "stable-status.txt")
			if !tc.noFile {
				if err := os.WriteFile(path, []byte(tc.status), 0644); err != nil {
					t.Fatal(err)
				}
			}
			got, err := version(path)
			if tc.wantErr == nil && err != nil {
				t.Fatalf("version() = %q, %v; want no error", got, err)
			}
			if want := tc.wantErr; want != nil && !errors.Is(err, want) {
				t.Fatalf("version() = %q, %v; want %v", got, err, want)
			}
			if got != tc.want {
				t.Errorf("version() = %q, want %q", got, tc.want)
			}
		})
	}
}
