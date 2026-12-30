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

package ext4interop

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestWorkloadSpec(t *testing.T) {
	rootfs, ioDir := t.TempDir(), t.TempDir()
	binary := filepath.Join(t.TempDir(), "static-binary")
	if err := os.WriteFile(binary, []byte("fixture"), 0o755); err != nil {
		t.Fatal(err)
	}
	spec, err := workloadSpec(rootfs, binary, ioDir, []string{"--dir=/work"})
	if err != nil {
		t.Fatalf("workloadSpec: %v", err)
	}
	if spec.Root.Path != rootfs || spec.Root.Readonly {
		t.Errorf("workloadSpec root = %+v, want writable %q", spec.Root, rootfs)
	}
	if got, want := spec.Process.Args, []string{"/workload", "--dir=/work"}; !slices.Equal(got, want) {
		t.Errorf("workloadSpec args = %q, want %q", got, want)
	}
	path := filepath.Join(rootfs, "workload")
	if got, err := os.ReadFile(path); err != nil || string(got) != "fixture" {
		t.Errorf("ReadFile(%q) = (%q, %v), want (fixture, nil)", path, got, err)
	}
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() || fi.Mode()&0o100 == 0 {
		t.Errorf("Lstat(%q) = (%v, %v), want regular executable", path, fi, err)
	}
	if _, err := os.Lstat(filepath.Join(rootfs, "work")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Lstat(work) error = %v, want no /work in lower", err)
	}
	if len(spec.Mounts) != 1 || spec.Mounts[0].Type != "bind" || spec.Mounts[0].Source != ioDir || spec.Mounts[0].Destination != "/ext4test-io" {
		t.Errorf("workloadSpec mounts = %+v, want only %q bound at /ext4test-io", spec.Mounts, ioDir)
	}
	for _, name := range []string{"dev", "proc", "sys", "tmp", "ext4test-io"} {
		if fi, err := os.Lstat(filepath.Join(rootfs, name)); err != nil || !fi.IsDir() {
			t.Errorf("lower root Lstat(%q) = (%v, %v), want mount point directory", name, fi, err)
		}
	}
}

func TestSandboxPID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sandbox.pid")
	for _, raw := range []string{"", "0", "1", "-1", "-42", "+42", "042", "42 43", "42\n", "2147483648", "123"} {
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := sandboxPID(path, 123); err == nil {
			t.Errorf("sandboxPID(%q, 123) = %d, want error", raw, got)
		}
	}
	if err := os.WriteFile(path, []byte("42"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := sandboxPID(path, 123); err != nil || got != 42 {
		t.Errorf("sandboxPID(42, 123) = (%d, %v), want (42, nil)", got, err)
	}
}

func TestWaitForMarkers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "markers.log")
	if err := os.WriteFile(path, []byte(strings.Repeat("marker\n", 9)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := waitForMarkers(-1, path, 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("waitForMarkers(9 markers, expired deadline) = %v, want timeout", err)
	}
	// A readable pipe models the pidfd of a launcher that exited early.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if _, err := w.WriteString("done"); err != nil {
		t.Fatal(err)
	}
	if err := waitForMarkers(int(r.Fd()), path, time.Second); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("waitForMarkers(9 markers, exited launcher) = %v, want early exit", err)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("marker\n", 10)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := waitForMarkers(-1, path, 0); err != nil {
		t.Errorf("waitForMarkers(10 markers) = %v, want nil", err)
	}
}
