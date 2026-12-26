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

package prewarmer_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/test/testutil"
)

// The tests in this file count the voluntary context switches of the thread
// that grows the FD table. When a multi-threaded process grows its FD table,
// the kernel may wait for an RCU grace period, which is one or more voluntary
// context switches. The prewarmer exists to avoid this wait.
//
// Each test first runs a control without the prewarmer, which must make at
// least 1 voluntary context switch: if it makes 0, then the kernel did not
// wait, and the prewarmer may be unnecessary. Then, only if the control saw
// the wait, each test runs with the prewarmer, which must make 0 voluntary
// context switches.

// runs is the number of runs with and without the prewarmer.
const runs = 5

// noWaitMessage is the error message for 0 context switches without the
// prewarmer.
const noWaitMessage = "the kernel did not wait for an RCU grace period when a multi-threaded process grew its FD table; if this is the new kernel behavior, then the prewarmer may be unnecessary"

// skipIfFDTableHoldsFD255 skips t if a child of this process starts with an
// FD table that holds FD 255. A child gets an FD table that holds the FDs
// that this process has open: if the highest is 128 or more, then the table
// has 256 slots, and the child does not grow it.
func skipIfFDTableHoldsFD255(t *testing.T) {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("cannot list /proc/self/fd: %v", err)
	}
	for _, e := range entries {
		if fd, err := strconv.Atoi(e.Name()); err == nil && fd >= 128 {
			t.Skipf("this process has FD %d open, so its children do not grow their FD table", fd)
		}
	}
}

// runControlFirst runs control, then runs prewarmed only if control returns
// true, which means that it saw the wait in every run.
func runControlFirst(t *testing.T, control func(t *testing.T) bool, prewarmed func(t *testing.T)) {
	sawWait := false
	t.Run("control", func(t *testing.T) {
		sawWait = control(t)
	})
	t.Run("prewarmer", func(t *testing.T) {
		if !sawWait {
			t.Skip("the control did not see the wait, so the result with the prewarmer shows nothing")
		}
		prewarmed(t)
	})
}

// TestPrewarmerAvoidsFDTableGrowthWait runs `fdtable_expander` directly and
// through the prewarmer, and checks the number of voluntary context switches
// that it reports for the `dup3` call that needs the FD table to hold FD 255.
func TestPrewarmerAvoidsFDTableGrowthWait(t *testing.T) {
	prewarmer, err := testutil.FindFile("runsc/prewarmer/gvisor-sentry-prewarmer")
	if err != nil {
		t.Fatalf("cannot find gvisor-sentry-prewarmer binary: %v", err)
	}
	expander, err := testutil.FindFile("runsc/prewarmer/fdtable_expander")
	if err != nil {
		t.Fatalf("cannot find fdtable_expander binary: %v", err)
	}
	expanderFile, err := os.Open(expander)
	if err != nil {
		t.Fatalf("cannot open fdtable_expander binary: %v", err)
	}
	defer expanderFile.Close()

	nvcsw := func(t *testing.T, cmd *exec.Cmd) int {
		t.Helper()
		cmd.Stderr = os.Stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v failed: %v", cmd.Args, err)
		}
		field, ok := strings.CutPrefix(strings.TrimSpace(string(out)), "nvcsw=")
		if !ok {
			t.Fatalf("%v printed %q, want nvcsw=N", cmd.Args, out)
		}
		n, err := strconv.Atoi(field)
		if err != nil {
			t.Fatalf("%v printed %q: %v", cmd.Args, out, err)
		}
		return n
	}

	runControlFirst(t, func(t *testing.T) bool {
		skipIfFDTableHoldsFD255(t)
		for i := 0; i < runs; i++ {
			if n := nvcsw(t, exec.Command(expander)); n == 0 {
				t.Errorf("run %d: dup3 made 0 voluntary context switches, want at least 1: %s", i, noWaitMessage)
			}
		}
		return !t.Failed()
	}, func(t *testing.T) {
		for i := 0; i < runs; i++ {
			cmd := exec.Command(prewarmer)
			cmd.Args[0] = "fdtable_expander"
			cmd.ExtraFiles = []*os.File{expanderFile} // SENTRY_EXE_FD.
			if n := nvcsw(t, cmd); n != 0 {
				t.Errorf("run %d: dup3 made %d voluntary context switches, want 0; the prewarmer did not grow the FD table", i, n)
			}
		}
	})
}

// remapSwitchesRegexp matches the log line in which the Sentry reports the
// number of voluntary context switches during the remap of its stdio FDs to
// high FD numbers (see `loader.go`).
var remapSwitchesRegexp = regexp.MustCompile(`Remapped stdio FDs to \[\d+, \d+\] in \S+ with (\S+) voluntary context switches`)

// TestPrewarmerAvoidsFDTableGrowthWaitInBoot runs `runsc do /bin/true` in
// rootless mode with `passthrough`, which execs the Sentry like the prewarmer
// does but does not grow the FD table first, and with the prewarmer. It
// checks the number of voluntary context switches that the Sentry reports
// for the remap of its stdio FDs.
func TestPrewarmerAvoidsFDTableGrowthWaitInBoot(t *testing.T) {
	runsc, err := testutil.FindRunsc()
	if err != nil {
		t.Fatalf("cannot find runsc binary in the release layout: %v", err)
	}
	passthrough, err := testutil.FindFile("runsc/prewarmer/passthrough")
	if err != nil {
		t.Fatalf("cannot find passthrough binary: %v", err)
	}
	releaseBinDir, err := testutil.FindFile("release/gvisor-bin")
	if err != nil {
		t.Fatalf("cannot find gvisor-bin directory in the release layout: %v", err)
	}
	entries, err := os.ReadDir(releaseBinDir)
	if err != nil {
		t.Fatalf("cannot list %q: %v", releaseBinDir, err)
	}

	// remapSwitches boots a sandbox runs times, with passthrough in place of
	// the prewarmer if passThrough is true, and returns the number of
	// voluntary context switches of each stdio FD remap.
	remapSwitches := func(t *testing.T, passThrough bool) []int {
		t.Helper()
		// Mirror gvisor-bin with symlinks, so that the prewarmer can be
		// replaced with passthrough.
		tmp := t.TempDir()
		sidecarDir := filepath.Join(tmp, "gvisor-bin")
		if err := os.Mkdir(sidecarDir, 0755); err != nil {
			t.Fatalf("cannot create sidecar directory: %v", err)
		}
		for _, e := range entries {
			src, dst := filepath.Join(releaseBinDir, e.Name()), filepath.Join(sidecarDir, e.Name())
			if passThrough && e.Name() == "gvisor-sentry-prewarmer" {
				src = passthrough
			}
			if err := os.Symlink(src, dst); err != nil {
				t.Fatalf("cannot symlink %q into sidecar directory: %v", src, err)
			}
		}
		var counts []int
		for i := 0; i < runs; i++ {
			cmd := exec.Command(runsc,
				"--rootless",
				"--ignore-cgroups",
				"--network=none",
				"--root="+filepath.Join(tmp, "root"),
				"--debug-log=/dev/stderr",
				"do", "/bin/true",
			)
			cmd.Env = append(os.Environ(), "GVISOR_SIDECAR_BINARIES_DIR="+sidecarDir)
			var out bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &out
			if err := cmd.Run(); err != nil {
				t.Fatalf("runsc do: %v\n%s", err, out.String())
			}
			m := remapSwitchesRegexp.FindStringSubmatch(out.String())
			if m == nil {
				t.Fatalf("no stdio remap log line in runsc debug log:\n%s", out.String())
			}
			n, err := strconv.Atoi(m[1])
			if err != nil {
				t.Fatalf("cannot parse the number of voluntary context switches %q: %v", m[1], err)
			}
			counts = append(counts, n)
		}
		return counts
	}

	runControlFirst(t, func(t *testing.T) bool {
		skipIfFDTableHoldsFD255(t)
		for i, n := range remapSwitches(t, true) {
			if n == 0 {
				t.Errorf("run %d: the stdio FD remap made 0 voluntary context switches, want at least 1: %s", i, noWaitMessage)
			}
		}
		return !t.Failed()
	}, func(t *testing.T) {
		for i, n := range remapSwitches(t, false) {
			if n != 0 {
				t.Errorf("run %d: the stdio FD remap made %d voluntary context switches, want 0; the prewarmer did not grow the FD table", i, n)
			}
		}
	})
}
