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

	"gvisor.dev/gvisor/pkg/sentry/platform/internal/rseq"
	"gvisor.dev/gvisor/pkg/sentry/platform/internal/rseqtest"
)

// threadChildren returns the child processes of the current thread.
//
// Precondition: the runtime OS thread must be locked.
func threadChildren() (string, error) {
	b, err := os.ReadFile("/proc/thread-self/children")
	return string(b), err
}

// TestNewSubprocessRejectsRseq checks that subprocess creation fails if the
// stub would inherit a registered rseq area, and that it leaves no stub behind
// and does not kill this process.
func TestNewSubprocessRejectsRseq(t *testing.T) {
	if _, err := New(); err != nil {
		t.Fatalf("cannot create platform: %v", err)
	}
	runtime.LockOSThread()
	rseqtest.RequireConfiguration(t)
	runtime.UnlockOSThread()

	if _, err := newSubprocess(func() (*thread, error) {
		unregister, err := rseqtest.Register()
		if err != nil {
			return nil, err
		}
		defer func() {
			if err := unregister(); err != nil {
				t.Error(err)
			}
		}()
		before, err := threadChildren()
		if err != nil {
			return nil, err
		}
		th, err := createStub()
		if after, err := threadChildren(); err != nil {
			t.Error(err)
		} else if after != before {
			t.Errorf("children of the thread after createStub: got %q, want %q", after, before)
		}
		return th, err
	}); !errors.Is(err, rseq.ErrRegistered) {
		t.Errorf("newSubprocess: got error %v, want %v", err, rseq.ErrRegistered)
	}
}
