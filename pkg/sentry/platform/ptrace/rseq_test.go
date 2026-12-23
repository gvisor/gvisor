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

package ptrace

import (
	"errors"
	"os"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/sentry/platform/internal/rseqtest"
)

// threadChildren returns the child processes of the current thread.
//
// Precondition: the runtime OS thread must be locked.
func threadChildren(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("/proc/thread-self/children")
	if err != nil {
		t.Fatalf("cannot read the children of this thread: %v", err)
	}
	return string(b)
}

// TestStubRejectsRseq checks that stub creation fails if the stub would
// inherit a registered rseq area, and that it kills a stub whose exit does
// not kill this process.
func TestStubRejectsRseq(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	rseqtest.RequireConfiguration(t)
	unregister, err := rseqtest.Register()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := unregister(); err != nil {
			t.Error(err)
		}
	}()
	stubInitialized.Do(stubInit)

	before := threadChildren(t)
	if th, err := attachedThread(0, seccomp.KillThread); !errors.Is(err, errRseqRegistered) {
		if err == nil {
			th.destroy()
		}
		t.Fatalf("attachedThread: got error %v, want %v", err, errRseqRegistered)
	}
	if after := threadChildren(t); after != before {
		t.Errorf("children of this thread after the rejection: got %q, want %q", after, before)
	}
}

// TestStubRejectsRseqKeepsStub checks that stub creation fails, without
// killing this process, if the stub would inherit a registered rseq area and
// its exit would kill this process.
func TestStubRejectsRseqKeepsStub(t *testing.T) {
	runtime.LockOSThread()
	rseqtest.RequireConfiguration(t)
	runtime.UnlockOSThread()
	stubInitialized.Do(stubInit)

	errCh := make(chan error)
	go func() {
		// Never unlock this thread or return: the stub process gets
		// SIGKILL when this thread exits, and its exit kills this
		// process.
		runtime.LockOSThread()
		unregister, err := rseqtest.Register()
		if err != nil {
			// There is no stub yet.
			errCh <- err
			return
		}
		// Use the exit signal of createStub.
		_, err = attachedThread(uintptr(unix.SIGKILL)|unix.CLONE_FILES, seccomp.KillThread)
		errCh <- errors.Join(err, unregister())
		select {}
	}()
	err := <-errCh
	if !errors.Is(err, errRseqRegistered) || !errors.Is(err, errStubKept) {
		t.Errorf("attachedThread: got error %v, want %v and %v", err, errRseqRegistered, errStubKept)
	}
}
