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

package nvconf

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// writeNVCaps writes the files, which are keyed by their path relative
// to the returned directory.
func writeNVCaps(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, contents := range files {
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestReadNVCaps(t *testing.T) {
	dir := writeNVCaps(t, map[string]string{
		"fabric-imex-mgmt":        "DeviceFileMinor: 7\nDeviceFileMode: 256\nDeviceFileModify: 1\n",
		"mig/config":              "DeviceFileMinor: 1\nDeviceFileMode: 256\nDeviceFileModify: 1\n",
		"gpu0/mig/gi1/access":     "DeviceFileMinor: 11\nDeviceFileMode: 292\nDeviceFileModify: 1\n",
		"gpu0/mig/gi1/ci0/access": "DeviceFileMinor: 12\nDeviceFileMode: 292\nDeviceFileModify: 1\n",
		"not-an-nvcap":            "something else\n",
	})
	got, err := ReadNVCaps(dir)
	if err != nil {
		t.Fatalf("ReadNVCaps(): %v", err)
	}
	slices.SortFunc(got, func(a, b NVCap) int { return strings.Compare(a.Path, b.Path) })
	want := []NVCap{
		{Path: "fabric-imex-mgmt", Minor: 7, Mode: 256},
		{Path: "gpu0/mig/gi1/access", Minor: 11, Mode: 292},
		{Path: "gpu0/mig/gi1/ci0/access", Minor: 12, Mode: 292},
		{Path: "mig/config", Minor: 1, Mode: 256},
	}
	if !slices.Equal(got, want) {
		t.Errorf("ReadNVCaps() = %+v, want %+v", got, want)
	}
	if c, ok := FindNVCap(got, "mig/config"); !ok || c.Minor != 1 {
		t.Errorf("FindNVCap(mig/config) = %+v, %t, want the minor 1", c, ok)
	}
	if c, ok := FindNVCap(got, "mig/monitor"); ok {
		t.Errorf("FindNVCap(mig/monitor) = %+v, want none", c)
	}
	if got, want := want[0].DevicePath(), "nvidia-caps/nvidia-cap7"; got != want {
		t.Errorf("DevicePath() = %q, want %q", got, want)
	}
}

func TestReadNVCapsNoDirectory(t *testing.T) {
	// A driver that advertises no nvcaps has no directory.
	got, err := ReadNVCaps(filepath.Join(t.TempDir(), "capabilities"))
	if err != nil || len(got) != 0 {
		t.Errorf("ReadNVCaps() = %+v, %v, want none", got, err)
	}
}

func TestReadNVCapsInvalid(t *testing.T) {
	for name, contents := range map[string]string{
		"no mode":        "DeviceFileMinor: 7\n",
		"minor overflow": "DeviceFileMinor: 4294967296\nDeviceFileMode: 256\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeNVCaps(t, map[string]string{"fabric-imex-mgmt": contents})
			if got, err := ReadNVCaps(dir); err == nil {
				t.Errorf("ReadNVCaps() = %+v, want an error", got)
			}
		})
	}
}
