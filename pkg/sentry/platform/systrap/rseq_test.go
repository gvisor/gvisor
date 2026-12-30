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

package systrap

import (
	"errors"
	"os"
	"runtime"
	"testing"

	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/platform/internal/rseq"
	"gvisor.dev/gvisor/pkg/sentry/platform/internal/rseqtest"
)

func TestMain(m *testing.M) {
	cpuid.Initialize()
	os.Exit(m.Run())
}

// TestNewRejectsRseq checks that New fails, every time that it is called, if
// the stub would inherit a registered rseq area, and that it leaves no stub
// behind.
func TestNewRejectsRseq(t *testing.T) {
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

	before, err := rseqtest.ThreadChildren()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := New(platform.Options{}); !errors.Is(err, rseq.ErrRegistered) {
			t.Errorf("New call %d: got error %v, want %v", i, err, rseq.ErrRegistered)
		}
	}
	if after, err := rseqtest.ThreadChildren(); err != nil {
		t.Error(err)
	} else if after != before {
		t.Errorf("children of the thread after New: got %q, want %q", after, before)
	}
}
