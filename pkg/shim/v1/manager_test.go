// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package v1

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/shim"
	typeurl "github.com/containerd/typeurl/v2"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"github.com/opencontainers/runtime-spec/specs-go/features"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/shim/v1/runsc"
	"gvisor.dev/gvisor/runsc/specutils"
)

// subcontainerSpec returns the spec of a subcontainer of the given sandbox.
func subcontainerSpec(sandboxID string) *specs.Spec {
	return &specs.Spec{Annotations: map[string]string{
		specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeContainer,
		specutils.ContainerdSandboxIDAnnotation:     sandboxID,
	}}
}

// TestSocketKey verifies that the shim socket key of a subcontainer is derived
// from the sandbox ID if the spec has one, and that the key of any other
// container is derived from the container ID.
func TestSocketKey(t *testing.T) {
	const (
		containerID = "test-container-id"
		sandboxID   = "test-sandbox-id"
	)
	for _, tc := range []struct {
		name string
		spec *specs.Spec
		want string
	}{
		{
			name: "containerd subcontainer",
			spec: subcontainerSpec(sandboxID),
			want: "runsc/" + sandboxID,
		},
		{
			name: "crio subcontainer",
			spec: &specs.Spec{Annotations: map[string]string{
				specutils.CRIOContainerTypeAnnotation: specutils.CRIOContainerTypeContainer,
				specutils.CRIOSandboxIDAnnotation:     sandboxID,
			}},
			want: "runsc/" + sandboxID,
		},
		{
			name: "subcontainer without sandbox ID",
			spec: subcontainerSpec(""),
			want: "runsc/" + containerID,
		},
		{
			name: "root container with sandbox ID",
			spec: &specs.Spec{Annotations: map[string]string{
				specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeSandbox,
				specutils.ContainerdSandboxIDAnnotation:     sandboxID,
			}},
			want: "runsc/" + containerID,
		},
		{
			name: "root container with invalid sandbox ID",
			spec: &specs.Spec{Annotations: map[string]string{
				specutils.ContainerdContainerTypeAnnotation: specutils.ContainerdContainerTypeSandbox,
				specutils.ContainerdSandboxIDAnnotation:     "../other",
			}},
			want: "runsc/" + containerID,
		},
		{
			name: "no container type",
			spec: &specs.Spec{Annotations: map[string]string{specutils.ContainerdSandboxIDAnnotation: sandboxID}},
			want: "runsc/" + containerID,
		},
		{
			name: "no spec",
			want: "runsc/" + containerID,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := socketKey(containerID, tc.spec)
			if err != nil {
				t.Fatalf("socketKey(%q, %+v) failed: %v", containerID, tc.spec, err)
			}
			if got != tc.want {
				t.Errorf("socketKey(%q, %+v) = %q, want %q", containerID, tc.spec, got, tc.want)
			}
		})
	}
}

// TestSocketKeyInvalidSandboxID verifies that the shim rejects a subcontainer
// sandbox ID that is not a valid containerd identifier.
func TestSocketKeyInvalidSandboxID(t *testing.T) {
	for _, sandboxID := range []string{
		"../other",
		"a/../../other",
		"a/b",
		"/abs",
		".",
		"..",
		"a b",
		// containerd identifiers have at most 76 characters.
		strings.Repeat("a", 77),
	} {
		t.Run(sandboxID, func(t *testing.T) {
			if key, err := socketKey("test-container-id", subcontainerSpec(sandboxID)); err == nil {
				t.Errorf("socketKey() with sandbox ID %q = %q, want an error", sandboxID, key)
			}
		})
	}
}

// TestSocketAddressIsRuntimeSpecific verifies that the shim socket address for
// a sandbox ID differs from the address that another shim, such as the runc
// shim, derives from the same sandbox ID.
func TestSocketAddressIsRuntimeSpecific(t *testing.T) {
	const (
		containerdAddress = "/run/containerd/containerd.sock"
		sandboxID         = "test-sandbox-id"
	)
	ctx := namespaces.WithNamespace(context.Background(), "test")
	key, err := socketKey("test-container-id", subcontainerSpec(sandboxID))
	if err != nil {
		t.Fatalf("socketKey() failed: %v", err)
	}
	for _, debug := range []bool{false, true} {
		otherAddr, err := shim.SocketAddress(ctx, containerdAddress, sandboxID, debug)
		if err != nil {
			t.Fatalf("SocketAddress(%q) failed: %v", sandboxID, err)
		}
		runscAddr, err := shim.SocketAddress(ctx, containerdAddress, key, debug)
		if err != nil {
			t.Fatalf("SocketAddress(%q) failed: %v", key, err)
		}
		if runscAddr == otherAddr {
			t.Errorf("debug=%t: runsc shim socket address %q is the same as the address derived from the sandbox ID", debug, runscAddr)
		}
		// Without validation, ".." in the sandbox ID removes the prefix.
		cleanedAddr, err := shim.SocketAddress(ctx, containerdAddress, "runsc/../"+sandboxID, debug)
		if err != nil {
			t.Fatalf("SocketAddress() failed: %v", err)
		}
		if cleanedAddr != otherAddr {
			t.Errorf("debug=%t: SocketAddress() does not clean the key as a path; TestSocketKeyInvalidSandboxID no longer tests the risk that validation prevents", debug)
		}
	}
	if key, err := socketKey("test-container-id", subcontainerSpec("../"+sandboxID)); err == nil {
		t.Errorf("socketKey() with sandbox ID %q = %q, want an error", "../"+sandboxID, key)
	}
}

// TestManagerStartMalformedSpec verifies that the shim does not start if
// config.json cannot be parsed.
func TestManagerStartMalformedSpec(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("config.json", []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx := namespaces.WithNamespace(context.Background(), "test")
	_, err := (&manager{}).Start(ctx, "test-container-id", shim.StartOpts{})
	var syntaxErr *json.SyntaxError
	if !errors.As(err, &syntaxErr) {
		t.Fatalf("Start() with a malformed config.json = %v, want a JSON syntax error", err)
	}
}

// TestManagerInfo verifies that the Info() call returns the expected information
// about the runtime.
func TestManagerInfo(t *testing.T) {
	m := NewShimManager("io.containerd.runsc.v1")
	info, err := m.Info(context.Background(), bytes.NewReader(nil))
	if err != nil {
		t.Fatalf("Standalone ShimManager::Info call returned unexpected error: %v", err)
	}
	if info == nil {
		t.Fatalf("ShimManager::Info got nil, want non-nil RuntimeInfo")
	}
	if info.Features == nil {
		t.Fatalf("ShimManager::Info got nil, want populated Features struct from specutils")
	}

	decoded, err := typeurl.UnmarshalAny(info.Features)
	if err != nil {
		t.Fatalf("Failed to deserialize info.Features Any proto: %v", err)
	}

	_, ok := decoded.(*features.Features)
	if !ok {
		t.Fatalf("Decoded features is type %T, want *features.Features", decoded)
	}

}

func TestManagerStopBoundsWedgedRuntime(t *testing.T) {
	for _, blocked := range []bool{false, true} {
		t.Run(fmt.Sprintf("blocked-cleanup=%t", blocked), func(t *testing.T) {
			oldTimeout, oldUnmount := stopRunscTimeout, unmountRootfs
			stopRunscTimeout = 100 * time.Millisecond
			dir := t.TempDir()
			t.Chdir(dir)
			fake := filepath.Join(dir, "fake-runsc")
			if err := os.WriteFile(fake, []byte("#!/bin/sh\nexec >/dev/null 2>&1\nexec sleep 60\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			st := runsc.State{Options: runsc.Options{BinaryName: fake, Root: dir}, Rootfs: dir}
			if err := st.Save(dir); err != nil {
				t.Fatal(err)
			}
			release, finished := make(chan struct{}), make(chan struct{})
			mountErr := errors.New("injected-unmount-failure")
			var calls atomic.Int32
			unmountRootfs = func(path string, flags int) error {
				calls.Add(1)
				defer close(finished)
				if path != dir || flags != 0 {
					return fmt.Errorf("unmount(%q, %d), want (%q, 0)", path, flags, dir)
				}
				if blocked {
					<-release
				}
				return mountErr
			}
			t.Cleanup(func() {
				close(release)
				if calls.Load() != 0 {
					<-finished
				}
				stopRunscTimeout, unmountRootfs = oldTimeout, oldUnmount
			})
			start := time.Now()
			status, err := (&manager{}).Stop(namespaces.WithNamespace(context.Background(), "test"), "test")
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Stop error = %v, want deadline failure", err)
			}
			if calls.Load() != 1 {
				t.Fatalf("timed-out Delete skipped cleanup: %d calls", calls.Load())
			}
			if !blocked && !errors.Is(err, mountErr) {
				t.Fatalf("Stop lost cleanup error after Delete timeout: %v", err)
			}
			if !status.ExitedAt.IsZero() || status.ExitStatus != 0 {
				t.Fatalf("failed Stop reported success: %+v", status)
			}
			minimum := stopRunscTimeout
			if blocked {
				minimum *= 2
			}
			if elapsed := time.Since(start); elapsed < minimum || elapsed > 2*time.Second {
				t.Fatalf("Stop returned after %v, want bounded runtime and cleanup waits", elapsed)
			}
		})
	}
}

func TestManagerStopPreservesCallerCancellation(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		t.Run(fmt.Sprintf("deadline=%t", deadline), func(t *testing.T) {
			oldTimeout, oldUnmount := stopRunscTimeout, unmountRootfs
			stopRunscTimeout = time.Second
			dir := t.TempDir()
			t.Chdir(dir)
			fake := filepath.Join(dir, "fake-runsc")
			if err := os.WriteFile(fake, []byte("#!/bin/sh\nexec >/dev/null 2>&1\nexec sleep 60\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			st := runsc.State{Options: runsc.Options{BinaryName: fake, Root: dir}, Rootfs: dir}
			if err := st.Save(dir); err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			unmountRootfs = func(string, int) error { calls.Add(1); return nil }
			t.Cleanup(func() { stopRunscTimeout, unmountRootfs = oldTimeout, oldUnmount })
			ctx := namespaces.WithNamespace(context.Background(), "test")
			want := errors.New("caller canceled teardown")
			var cancel context.CancelFunc
			if deadline {
				ctx, cancel = context.WithTimeout(ctx, 50*time.Millisecond)
				want = context.DeadlineExceeded
			} else {
				var cancelCause context.CancelCauseFunc
				ctx, cancelCause = context.WithCancelCause(ctx)
				timer := time.AfterFunc(50*time.Millisecond, func() { cancelCause(want) })
				cancel = func() { timer.Stop(); cancelCause(want) }
			}
			defer cancel()
			start := time.Now()
			status, err := (&manager{}).Stop(ctx, "test")
			if !errors.Is(err, want) || calls.Load() != 0 || !status.ExitedAt.IsZero() {
				t.Fatalf("caller cancellation = %+v, %v, cleanup calls %d", status, err, calls.Load())
			}
			if time.Since(start) > 2*time.Second {
				t.Fatal("Stop ignored caller cancellation")
			}
		})
	}
}

func TestManagerStopBoundsBlockedUnmountAndReportsFailure(t *testing.T) {
	oldTimeout, oldUnmount := stopRunscTimeout, unmountRootfs
	stopRunscTimeout = 200 * time.Millisecond
	dir := t.TempDir()
	t.Chdir(dir)
	fake := filepath.Join(dir, "successful-runsc")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	st := runsc.State{Options: runsc.Options{BinaryName: fake, Root: dir}, Rootfs: dir}
	if err := st.Save(dir); err != nil {
		t.Fatal(err)
	}
	release, finished := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	var finishOnce sync.Once
	unmountRootfs = func(path string, flags int) error {
		calls.Add(1)
		defer finishOnce.Do(func() { close(finished) })
		if path != dir || flags != 0 {
			return fmt.Errorf("unmount(%q, %d), want (%q, 0)", path, flags, dir)
		}
		<-release
		return nil
	}
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(func() { unblock(); <-finished; stopRunscTimeout, unmountRootfs = oldTimeout, oldUnmount })
	ctx := namespaces.WithNamespace(context.Background(), "test")
	for range 2 {
		start := time.Now()
		status, err := (&manager{}).Stop(ctx, "test")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Stop error = %v, want unmount timeout", err)
		}
		if !status.ExitedAt.IsZero() || status.ExitStatus != 0 {
			t.Fatalf("failed Stop reported success: %+v", status)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatal("Stop waited indefinitely for unmount")
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("Stop retries started %d blocked workers, want one", calls.Load())
	}
	unblock()
	<-finished
	if _, err := (&manager{}).Stop(ctx, "test"); err != nil {
		t.Fatalf("Stop retry after unmount recovery: %v", err)
	}
}

func TestManagerStopCleansRootfsAfterDeleteFailure(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	fake := filepath.Join(dir, "failing-runsc")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\necho injected-delete-failure >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	st := runsc.State{Options: runsc.Options{BinaryName: fake, Root: dir}, Rootfs: dir}
	if err := st.Save(dir); err != nil {
		t.Fatal(err)
	}
	old := unmountRootfs
	t.Cleanup(func() { unmountRootfs = old })
	var calls atomic.Int32
	mountErr := errors.New("injected-unmount-failure")
	unmountRootfs = func(path string, flags int) error {
		if path != dir || flags != 0 {
			return fmt.Errorf("unmount(%q, %d), want (%q, 0)", path, flags, dir)
		}
		if calls.Add(1) == 1 {
			return mountErr
		}
		return nil
	}
	ctx := namespaces.WithNamespace(context.Background(), "test")
	for attempt := int32(1); attempt <= 2; attempt++ {
		status, err := (&manager{}).Stop(ctx, "test")
		if err == nil || !strings.Contains(err.Error(), "delete runsc container") {
			t.Fatalf("Stop error = %v, want original deletion failure", err)
		}
		if attempt == 1 && !errors.Is(err, mountErr) {
			t.Fatalf("Stop lost unmount error: %v", err)
		}
		if !status.ExitedAt.IsZero() || status.ExitStatus != 0 {
			t.Fatalf("failed Stop reported success: %+v", status)
		}
		if calls.Load() != attempt {
			t.Fatalf("failed Delete skipped rootfs cleanup on attempt %d", attempt)
		}
	}
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	status, err := (&manager{}).Stop(ctx, "test")
	if err != nil || status.ExitedAt.IsZero() || status.ExitStatus != 128+int(unix.SIGKILL) {
		t.Fatalf("Stop after runtime recovery = %+v, %v", status, err)
	}
	if calls.Load() != 3 {
		t.Fatalf("successful retry skipped cleanup: %d", calls.Load())
	}
}
