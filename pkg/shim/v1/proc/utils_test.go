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

package proc

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/shim/v1/runsccmd"
)

func openFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("cannot read /proc/self/fd: %v", err)
	}
	return len(entries)
}

// TestLastRuntimeErrorNoFDLeak verifies that lastRuntimeError closes the
// log file it opens. It runs on every failed runsc command, so a leak here
// exhausts the fd table of a long-lived shim. It does not run in parallel,
// because parallel tests change the number of open fds.
func TestLastRuntimeErrorNoFDLeak(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "log.json")
	content := `{"level":"info","msg":"starting","time":"2026-01-01T00:00:00Z"}
{"level":"error","msg":"something failed","time":"2026-01-01T00:00:01Z"}
`
	if err := os.WriteFile(logPath, []byte(content), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	r := &runsccmd.Runsc{Log: logPath}

	// Prime lazy initialization before sampling the fd count. The loop below
	// checks the result.
	_ = lastRuntimeError(r)

	before := openFDs(t)
	const iterations = 64
	for i := 0; i < iterations; i++ {
		err := lastRuntimeError(r)
		if want := "last error in runsc log: something failed"; err == nil || err.Error() != want {
			t.Fatalf("lastRuntimeError() = %v, want %q", err, want)
		}
	}
	after := openFDs(t)

	// Slack for unrelated runtime activity; a per-call leak adds ~iterations.
	if after-before > iterations/2 {
		t.Errorf("open fds grew from %d to %d over %d calls; log file is not being closed", before, after, iterations)
	}
}

// TestLastRuntimeErrorMissingLog verifies that a missing log is reported, but
// does not look like another missing file.
func TestLastRuntimeErrorMissingLog(t *testing.T) {
	t.Parallel()
	err := lastRuntimeError(&runsccmd.Runsc{Log: filepath.Join(t.TempDir(), "log.json")})
	if want := "open runsc log: "; err == nil || !strings.HasPrefix(err.Error(), want) || errors.Is(err, os.ErrNotExist) {
		t.Errorf("lastRuntimeError() = %v, want an error that starts with %q and does not wrap %v", err, want, os.ErrNotExist)
	}
}

// TestLastRuntimeErrorNoLog verifies the empty-log short circuit.
func TestLastRuntimeErrorNoLog(t *testing.T) {
	t.Parallel()
	if err := lastRuntimeError(&runsccmd.Runsc{}); err != nil {
		t.Errorf("lastRuntimeError() = %v, want nil", err)
	}
}
