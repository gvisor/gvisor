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

package platformdesc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestKVMDeviceAdmission(t *testing.T) {
	kvm, err := Lookup("kvm")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	present := filepath.Join(dir, "device")
	if err := os.WriteFile(present, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		pageSize uintptr
		admitted bool
	}{
		{4 << 10, true},
		{16 << 10, false},
		{64 << 10, runtime.GOARCH == "arm64"},
	} {
		t.Run(fmt.Sprintf("%dKiB", tc.pageSize>>10), func(t *testing.T) {
			for _, path := range []string{missing, present} {
				f, err := kvm.openDevice(path, tc.pageSize)
				if f != nil {
					if closeErr := f.Close(); closeErr != nil {
						t.Fatal(closeErr)
					}
				}
				if !tc.admitted {
					if f != nil || err == nil || !strings.Contains(err.Error(), fmt.Sprintf("unsupported host page size %d", tc.pageSize)) {
						t.Errorf("openDevice(%q) = %v, %v; want granule rejection before open", path, f, err)
					}
					continue
				}
				if path == missing && (f != nil || !errors.Is(err, os.ErrNotExist)) {
					t.Errorf("openDevice(%q) = %v, %v; want missing-device error", path, f, err)
				}
				if path == present && (f == nil || err != nil) {
					t.Errorf("openDevice(%q) = %v, %v; want an open descriptor", path, f, err)
				}
			}
		})
	}
}

func TestKVMOpenDeviceHostGranule(t *testing.T) {
	kvm, err := Lookup("kvm")
	if err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "missing")
	f, err := kvm.OpenDevice(missing)
	if f != nil {
		if closeErr := f.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		t.Fatalf("OpenDevice(%q) unexpectedly returned a descriptor", missing)
	}
	if os.Getpagesize() == 16<<10 {
		if err == nil || !strings.Contains(err.Error(), "unsupported host page size 16384") {
			t.Errorf("OpenDevice(%q) = %v; want 16 KiB granule rejection", missing, err)
		}
		return
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("OpenDevice(%q) = %v; want missing-device error", missing, err)
	}
}
