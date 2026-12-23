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
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/ext4/ext4test"
	"gvisor.dev/gvisor/pkg/test/testutil"
)

// ExpectedRunscCaps is the capability bitmask required to pass on
// RunscOverlayBackend.
const ExpectedRunscCaps ext4test.Capability = ext4test.CapFormat |
	ext4test.CapRead |
	ext4test.CapAlloc |
	ext4test.CapExtentWrite |
	ext4test.CapTruncateOrphan |
	ext4test.CapDirLinear |
	ext4test.CapNamespace |
	ext4test.CapXattr |
	ext4test.CapHTreeRead |
	ext4test.CapHTreeWrite |
	ext4test.CapVFSRead |
	ext4test.CapVFSWrite |
	ext4test.CapSaveRestore |
	ext4test.CapRunscOverlay

// RunscOverlayBackend implements ext4test.Backend by launching a real runsc
// sandbox configured with `--overlay2=root:ext4=<imgPath>` and driving it via
// the static //test/ext4/workload binary.
type RunscOverlayBackend struct {
	ImplementedCaps ext4test.Capability
}

// Name implements ext4test.Backend.Name.
func (*RunscOverlayBackend) Name() string {
	return "runsc-overlay-ext4"
}

// Caps implements ext4test.Backend.Caps.
func (r *RunscOverlayBackend) Caps() ext4test.Capability {
	return r.ImplementedCaps
}

// Format implements ext4test.Backend.Format by launching a trivial no-op runsc
// container with `--overlay2=root:ext4=<imgPath>,size=<size>` so runsc
// auto-formats the image.
func (r *RunscOverlayBackend) Format(t *testing.T, imgPath string, sizeBytes uint64) error {
	if r.ImplementedCaps&ext4test.CapRunscOverlay == 0 {
		return ext4test.ErrNotImplemented
	}
	ioDir := t.TempDir()
	sizeFlag := fmt.Sprintf("root:ext4=%s,size=%dK", imgPath, sizeBytes>>10)
	return runWorkloadInRunsc(t, sizeFlag, ioDir, []string{
		"--mode=noop",
	}, false /* killAfterMarkers */, "", "")
}

// ExecOps implements ext4test.Backend.ExecOps.
func (r *RunscOverlayBackend) ExecOps(t *testing.T, imgPath string, opts ext4test.MountOptions, ops []ext4test.Op) (ext4test.ExecResult, error) {
	if r.ImplementedCaps&ext4test.CapRunscOverlay == 0 {
		return ext4test.ExecResult{}, ext4test.ErrNotImplemented
	}
	ioDir := t.TempDir()
	opsPath := filepath.Join(ioDir, "ops.json")
	outPath := filepath.Join(ioDir, "result.json")
	rawOps, err := json.Marshal(ops)
	if err != nil {
		return ext4test.ExecResult{}, err
	}
	if err := os.WriteFile(opsPath, rawOps, 0o644); err != nil {
		return ext4test.ExecResult{}, err
	}

	overlayFlag := "root:ext4=" + imgPath
	args := []string{
		"--mode=exec",
		"--dir=/work",
		"--ops=/ext4test-io/ops.json",
		"--out=/ext4test-io/result.json",
	}
	if err := runWorkloadInRunsc(t, overlayFlag, ioDir, args, false, "", outPath); err != nil {
		return ext4test.ExecResult{}, err
	}
	rawRes, err := os.ReadFile(outPath)
	if err != nil {
		return ext4test.ExecResult{}, fmt.Errorf("read workload result: %w", err)
	}
	var res ext4test.ExecResult
	if err := json.Unmarshal(rawRes, &res); err != nil {
		return ext4test.ExecResult{}, fmt.Errorf("unmarshal workload result: %w", err)
	}
	return res, nil
}

// ExecDAG implements ext4test.DAGBackend.ExecDAG.
func (r *RunscOverlayBackend) ExecDAG(t *testing.T, imgPath string, opts ext4test.MountOptions, dag ext4test.OpDAG) (ext4test.DAGResult, error) {
	if r.ImplementedCaps&ext4test.CapRunscOverlay == 0 {
		return ext4test.DAGResult{}, ext4test.ErrNotImplemented
	}
	ioDir := t.TempDir()
	dagPath := filepath.Join(ioDir, "dag.json")
	outPath := filepath.Join(ioDir, "dag_result.json")
	rawDAG, err := json.Marshal(dag)
	if err != nil {
		return ext4test.DAGResult{}, err
	}
	if err := os.WriteFile(dagPath, rawDAG, 0o644); err != nil {
		return ext4test.DAGResult{}, err
	}

	overlayFlag := "root:ext4=" + imgPath
	args := []string{
		"--mode=exec-dag",
		"--dir=/work",
		"--ops=/ext4test-io/dag.json",
		"--out=/ext4test-io/dag_result.json",
	}
	if err := runWorkloadInRunsc(t, overlayFlag, ioDir, args, false, "", outPath); err != nil {
		return ext4test.DAGResult{}, err
	}
	rawRes, err := os.ReadFile(outPath)
	if err != nil {
		return ext4test.DAGResult{}, fmt.Errorf("read workload dag result: %w", err)
	}
	var res ext4test.DAGResult
	if err := json.Unmarshal(rawRes, &res); err != nil {
		return ext4test.DAGResult{}, fmt.Errorf("unmarshal workload dag result: %w", err)
	}
	return res, nil
}

// Snapshot implements ext4test.Backend.Snapshot.
func (r *RunscOverlayBackend) Snapshot(t *testing.T, imgPath string, opts ext4test.MountOptions) (*ext4test.TreeSnapshot, error) {
	if r.ImplementedCaps&ext4test.CapRunscOverlay == 0 {
		return nil, ext4test.ErrNotImplemented
	}
	ioDir := t.TempDir()
	outPath := filepath.Join(ioDir, "snap.json")
	overlayFlag := "root:ext4=" + imgPath
	args := []string{
		"--mode=snapshot",
		"--dir=/work",
		"--out=/ext4test-io/snap.json",
	}
	if err := runWorkloadInRunsc(t, overlayFlag, ioDir, args, false, "", outPath); err != nil {
		return nil, err
	}
	rawSnap, err := os.ReadFile(outPath)
	if err != nil {
		return nil, fmt.Errorf("read workload snapshot: %w", err)
	}
	var snap ext4test.TreeSnapshot
	if err := json.Unmarshal(rawSnap, &snap); err != nil {
		return nil, fmt.Errorf("unmarshal workload snapshot: %w", err)
	}
	return &snap, nil
}

// RunSIGKILLCrashExtraction launches a live runsc container writing continuous
// fsync-ed markers to an ext4 overlay upper, sends SIGKILL mid-flight, then
// replays and mounts the extracted ext4 image directly on the host Linux kernel
// to verify zero corruption and 100% durability of flushed markers.
func (r *RunscOverlayBackend) RunSIGKILLCrashExtraction(t *testing.T, oracle ext4test.Backend, expectedCaps ext4test.Capability) {
	ext4test.RequireCaps(t, r, expectedCaps, ext4test.CapRunscOverlay|ext4test.CapNamespace)

	dir := t.TempDir()
	imgPath := filepath.Join(dir, "crash_upper.ext4")
	ioDir := filepath.Join(dir, "io")
	if err := os.MkdirAll(ioDir, 0o755); err != nil {
		t.Fatalf("mkdir io: %v", err)
	}
	markersPath := filepath.Join(ioDir, "markers.log")

	overlayFlag := fmt.Sprintf("root:ext4=%s,size=32M", imgPath)
	args := []string{
		"--mode=crash-writer",
		"--dir=/work",
		"--markers=/ext4test-io/markers.log",
		"--max-markers=10000",
	}
	if err := runWorkloadInRunsc(t, overlayFlag, ioDir, args, true /* killAfterMarkers */, markersPath, ""); err != nil {
		t.Fatalf("runWorkloadInRunsc(crash-writer): %v", err)
	}

	// Verify host Linux kernel recovers gVisor's dirty JBD2 image cleanly.
	jsum := ext4test.DumpJournal(t, imgPath)
	t.Logf("post-SIGKILL journal summary: start=%d seq=%d txs=%d", jsum.JournalStart, jsum.SequenceStart, jsum.TransactionCount)

	snap, err := oracle.Snapshot(t, imgPath, ext4test.MountOptions{ReadOnly: false})
	if err != nil {
		t.Fatalf("host Linux kernel failed to recover crashed runsc ext4 image: %v", err)
	}
	ext4test.RunE2fsck(t, imgPath)

	// Verify every durable fsync-ed marker recorded prior to SIGKILL survived.
	markers := parseMarkersFile(t, markersPath)
	if len(markers) < 10 {
		t.Fatalf("expected >= 10 durable markers before SIGKILL, got %d", len(markers))
	}
	for name, wantSHA := range markers {
		// Inside overlay upper, files created under /work appear at work/<name>.
		key := "work/" + name
		entry, ok := snap.Entries[key]
		if !ok {
			t.Fatalf("durable marker %q missing after Linux crash recovery", key)
		}
		if entry.SHA256 != wantSHA {
			t.Fatalf("durable marker %q corrupted: got sha256 %s, want %s", key, entry.SHA256, wantSHA)
		}
	}
}

func runWorkloadInRunsc(t *testing.T, overlayFlag, ioDir string, workloadArgs []string, killAfterMarkers bool, markersPath, _ string) error {
	t.Helper()
	runscPath, err := testutil.FindRunsc()
	if err != nil {
		return fmt.Errorf("FindRunsc: %w", err)
	}
	workloadPath, err := testutil.FindFile("test/ext4/workload/workload")
	if err != nil {
		return fmt.Errorf("FindFile(workload): %w", err)
	}

	fullArgs := append([]string{workloadPath}, workloadArgs...)
	spec := testutil.NewSpecWithArgs(fullArgs...)
	spec.Root.Readonly = false
	spec.Mounts = append(spec.Mounts, specs.Mount{
		Destination: "/ext4test-io",
		Type:        "bind",
		Source:      ioDir,
		Options:     []string{"rbind", "rw"},
	})

	bundleDir, cleanupBundle, err := testutil.SetupBundleDir(spec)
	if err != nil {
		return fmt.Errorf("SetupBundleDir: %w", err)
	}
	defer cleanupBundle()

	rootDir, cleanupRoot, err := testutil.SetupRootDir()
	if err != nil {
		return fmt.Errorf("SetupRootDir: %w", err)
	}
	defer cleanupRoot()

	id := testutil.RandomContainerID()
	cmd := exec.Command(runscPath,
		"--root="+rootDir,
		"--network=none",
		"--overlay2="+overlayFlag,
		"run",
		"--bundle="+bundleDir,
		id,
	)
	cmd.SysProcAttr = &unix.SysProcAttr{Setpgid: true}

	if !killAfterMarkers {
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("runsc run failed: %w\n%s", err, string(out))
		}
		return nil
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start runsc crash-writer: %w", err)
	}

	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if countLines(markersPath) >= 12 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if countLines(markersPath) < 10 {
		_ = unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
		_ = cmd.Wait()
		return fmt.Errorf("timed out waiting for >= 10 durable markers in %s (got %d)", markersPath, countLines(markersPath))
	}

	// Hard kill the entire sandbox process group to simulate sudden crash.
	if err := unix.Kill(-cmd.Process.Pid, unix.SIGKILL); err != nil {
		_ = cmd.Wait()
		return fmt.Errorf("SIGKILL runsc process group: %w", err)
	}
	_ = cmd.Wait()
	return nil
}

func countLines(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) != "" {
			n++
		}
	}
	return n
}

func parseMarkersFile(t *testing.T, path string) map[string]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open markers file %s: %v", path, err)
	}
	defer f.Close()
	out := make(map[string]string)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 {
			out[fields[0]] = fields[1]
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan markers file: %v", err)
	}
	return out
}
