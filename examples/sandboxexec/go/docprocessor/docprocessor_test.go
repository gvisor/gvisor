// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package docprocessor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/sandboxexec/sandbox"
	"gvisor.dev/gvisor/test/busybox"
)

// testTimeout is the time limit of a sandbox that is expected to finish. It
// is longer than the Bazel test timeout, so that only Bazel stops a test that
// does not finish.
const testTimeout = time.Hour

func TestMain(m *testing.M) {
	if path, err := testutil.FindRunsc(); err == nil {
		os.Setenv("RUNSC_PATH", path)
	}
	// Give the sandboxes BusyBox programs at /bin in place of the host's
	// binary and library directories, so that the commands do not come from
	// the machine that runs the test.
	bin, err := busybox.Dir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to find BusyBox programs: %v\n", err)
		os.Exit(1)
	}
	extraOptions = []sandbox.Option{
		sandbox.WithoutHostBinaryMounts(),
		sandbox.WithMount(sandbox.Mount{
			Type:        sandbox.MountTypeBind,
			Source:      bin,
			Destination: "/bin",
			ReadOnly:    true,
		}),
	}
	os.Exit(m.Run())
}

func TestProcessDocuments_BasicTransform(t *testing.T) {
	ctx := context.Background()

	inDir := t.TempDir()
	outDir := t.TempDir()

	// Create test input files.
	inputFile := filepath.Join(inDir, "sample.txt")
	if err := os.WriteFile(inputFile, []byte("hello from untrusted input\n"), 0644); err != nil {
		t.Fatalf("failed to write input file: %v", err)
	}

	cfg := ProcessConfig{
		InputDir:  inDir,
		OutputDir: outDir,
		Timeout:   testTimeout,
		Network:   "none",
	}

	if err := ProcessDocuments(ctx, cfg); err != nil {
		t.Fatalf("ProcessDocuments failed: %v", err)
	}

	// Verify output file was created with uppercase content.
	outputFile := filepath.Join(outDir, "sample.txt")
	gotBytes, err := os.ReadFile(outputFile)
	if err != nil {
		t.Fatalf("failed to read output file: %v", err)
	}

	got := string(gotBytes)
	want := "HELLO FROM UNTRUSTED INPUT\n"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestProcessDocuments_TimeoutEnforcement(t *testing.T) {
	ctx := t.Context()
	// A sandbox that starts slower than the timeout does not test the time
	// limit of the command, so try again with a longer timeout.
	for timeout := time.Second; timeout <= time.Minute; timeout *= 2 {
		outDir := t.TempDir()
		err := ProcessDocuments(ctx, ProcessConfig{
			OutputDir: outDir,
			Command:   "touch /output/started && sleep infinity",
			Timeout:   timeout,
			Network:   "none",
		})
		t.Logf("ProcessDocuments with timeout %v returned error: %v", timeout, err)
		if _, err := os.Stat(filepath.Join(outDir, "started")); err != nil {
			t.Logf("the command did not start: %v", err)
			continue
		}
		if want := fmt.Sprintf("execution timed out after %v", timeout); err == nil || err.Error() != want {
			t.Fatalf("ProcessDocuments error = %v, want %q", err, want)
		}
		return
	}
	t.Fatalf("the command did not start with any timeout")
}

func TestProcessDocuments_NetworkModes(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Error(err)
		}
		wg.Wait()
	})
	// Close each connection, so that the probe sees the end of the stream and
	// exits.
	wg.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				// The cleanup closes the listener.
				if !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
				return
			}
			if err := conn.Close(); err != nil {
				t.Error(err)
			}
		}
	})

	// The host case verifies that the command can reach the listener. The
	// same host loopback endpoint must be unreachable with network=none.
	const deniedExitCode = 42
	command := fmt.Sprintf(
		"if nc 127.0.0.1 %d </dev/null; then exit 0; else exit %d; fi",
		listener.Addr().(*net.TCPAddr).Port, deniedExitCode,
	)
	for _, tc := range []struct {
		network string
		wantErr bool
	}{
		{network: "host", wantErr: false},
		{network: "none", wantErr: true},
	} {
		t.Run(tc.network, func(t *testing.T) {
			err := ProcessDocuments(t.Context(), ProcessConfig{
				Command: command,
				Timeout: testTimeout,
				Network: tc.network,
			})
			if got, want := err != nil, tc.wantErr; got != want {
				t.Fatalf("ProcessDocuments(network=%q) error = %v, want error: %t", tc.network, err, want)
			}
			if err != nil && !strings.HasPrefix(err.Error(), fmt.Sprintf("command exited with code %d:", deniedExitCode)) {
				t.Fatalf("connection probe did not run: %v", err)
			}
		})
	}
}

func TestProcessDocuments_SnapshotRestore(t *testing.T) {
	ctx := context.Background()

	snapDir := t.TempDir()
	outDir := t.TempDir()

	// 1. Create a pre-warmed snapshot containing /opt/templates/header.txt
	if err := WarmSnapshot(ctx, snapDir); err != nil {
		t.Fatalf("WarmSnapshot failed: %v", err)
	}

	// 2. Run ProcessDocuments restoring from that snapshot
	cfg := ProcessConfig{
		OutputDir:   outDir,
		SnapshotDir: snapDir,
		Command:     "cat /opt/templates/header.txt > /output/header_restored.txt",
		Timeout:     testTimeout,
		Network:     "none",
	}

	if err := ProcessDocuments(ctx, cfg); err != nil {
		t.Fatalf("ProcessDocuments with snapshot restore failed: %v", err)
	}

	// 3. Verify restored file
	restoredFile := filepath.Join(outDir, "header_restored.txt")
	gotBytes, err := os.ReadFile(restoredFile)
	if err != nil {
		t.Fatalf("failed to read restored header file: %v", err)
	}

	if !strings.Contains(string(gotBytes), "Generated by gVisor Snapshot") {
		t.Errorf("restored content mismatch, got: %q", string(gotBytes))
	}
}

func TestProcessDocuments_ReadOnlyEnforcement(t *testing.T) {
	ctx := context.Background()

	inDir := t.TempDir()
	outDir := t.TempDir()

	cfg := ProcessConfig{
		InputDir:  inDir,
		OutputDir: outDir,
		Command:   "touch /input/tamper.txt",
		Timeout:   testTimeout,
		Network:   "none",
	}

	err := ProcessDocuments(ctx, cfg)
	if err == nil {
		t.Fatal("expected writing to read-only /input to fail, but it succeeded")
	}

	tamperFile := filepath.Join(inDir, "tamper.txt")
	if _, statErr := os.Stat(tamperFile); !os.IsNotExist(statErr) {
		t.Errorf("tamper file was created on host input directory")
	}
}

func TestProcessDocuments_WorkingDir(t *testing.T) {
	ctx := context.Background()

	inDir := t.TempDir()
	outDir := t.TempDir()

	cfg := ProcessConfig{
		InputDir:   inDir,
		OutputDir:  outDir,
		WorkingDir: "/input",
		Command:    "pwd > /output/cwd.txt",
		Timeout:    testTimeout,
		Network:    "none",
	}

	if err := ProcessDocuments(ctx, cfg); err != nil {
		t.Fatalf("ProcessDocuments failed: %v", err)
	}

	cwdFile := filepath.Join(outDir, "cwd.txt")
	gotBytes, err := os.ReadFile(cwdFile)
	if err != nil {
		t.Fatalf("failed to read cwd output file: %v", err)
	}

	got := strings.TrimSpace(string(gotBytes))
	want := "/input"
	if got != want {
		t.Errorf("working directory = %q, want %q", got, want)
	}
}

func TestProcessDocuments_ExitCodeFailure(t *testing.T) {
	ctx := context.Background()

	cfg := ProcessConfig{
		Command: "exit 42",
		Timeout: testTimeout,
		Network: "none",
	}

	err := ProcessDocuments(ctx, cfg)
	if err == nil {
		t.Fatal("expected command exiting with code 42 to fail, but it succeeded")
	}

	if !strings.Contains(err.Error(), "code 42") {
		t.Errorf("expected error message mentioning exit code 42, got: %v", err)
	}
}
