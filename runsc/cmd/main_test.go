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
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/runsc/specutils"
)

// requireRootEnv is 1 when the test environment promises root in the initial
// user namespace and everything that the tests that need root use.
const requireRootEnv = "GVISOR_TEST_REQUIRE_ROOT"

func requireRoot() bool {
	return os.Getenv(requireRootEnv) == "1"
}

// rootTestRan is true when a test called needsRoot.
var rootTestRan atomicbitops.Bool

// needsRoot records that t needs root in the initial user namespace. If
// requireRoot, the test binary fails unless a test called needsRoot.
func needsRoot(*testing.T) {
	rootTestRan.Store(true)
}

// skipUnlessRequired skips t, or fails it if requireRoot.
func skipUnlessRequired(t *testing.T, format string, args ...any) {
	t.Helper()
	if requireRoot() {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

func TestMain(m *testing.M) {
	if os.Getenv(sandboxProcessEnv) == "1" {
		for {
			if err := unix.Pause(); err != unix.EINTR {
				fmt.Fprintf(os.Stderr, "unix.Pause() = %v, want EINTR\n", err)
				os.Exit(1)
			}
		}
	}
	if requireRoot() {
		if uid := os.Getuid(); uid != 0 {
			fmt.Fprintf(os.Stderr, "%s is 1, but the test runs as UID %d\n", requireRootEnv, uid)
			os.Exit(1)
		}
	}
	if err := specutils.MaybeRunAsRoot(); err != nil {
		fmt.Fprintf(os.Stderr, "Error running as root: %v", err)
		os.Exit(123)
	}
	ownNetNS = runInOwnNetNS()
	code := m.Run()
	if code == 0 && requireRoot() && !rootTestRan.Load() {
		fmt.Fprintf(os.Stderr, "%s is 1, but no test that needs root ran\n", requireRootEnv)
		code = 1
	}
	os.Exit(code)
}
