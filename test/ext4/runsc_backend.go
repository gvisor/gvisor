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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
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
	}, "")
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
	if err := runWorkloadInRunsc(t, overlayFlag, ioDir, args, ""); err != nil {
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
	if err := runWorkloadInRunsc(t, overlayFlag, ioDir, args, ""); err != nil {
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
	if err := runWorkloadInRunsc(t, overlayFlag, ioDir, args, ""); err != nil {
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

const minCrashMarkers = 10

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
	if err := runWorkloadInRunsc(t, overlayFlag, ioDir, args, markersPath); err != nil {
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
	if len(markers) < minCrashMarkers {
		t.Fatalf("got %d durable markers before SIGKILL, want >= %d", len(markers), minCrashMarkers)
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

func runWorkloadInRunsc(t *testing.T, overlayFlag, ioDir string, workloadArgs []string, markersPath string) error {
	t.Helper()
	runscPath, err := testutil.FindRunsc()
	if err != nil {
		return fmt.Errorf("FindRunsc: %w", err)
	}
	workloadPath, err := testutil.FindFile("test/ext4/workload/workload")
	if err != nil {
		return fmt.Errorf("FindFile(workload): %w", err)
	}

	spec, err := workloadSpec(t.TempDir(), workloadPath, ioDir, workloadArgs)
	if err != nil {
		return fmt.Errorf("set up workload rootfs: %w", err)
	}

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
	args := []string{
		"--root=" + rootDir,
		"--network=none",
		"--overlay2=" + overlayFlag,
		"run",
		"--bundle=" + bundleDir,
	}
	if markersPath == "" {
		out, err := exec.Command(runscPath, append(args, id)...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("runsc run failed: %w\n%s", err, out)
		}
		return nil
	}

	// Keep the PID file outside the workload's writable bind mount. Allow
	// extra time for attached runsc to reap the sandbox and destroy it.
	pidFile := filepath.Join(bundleDir, "sandbox.pid")
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, runscPath, append(args, "--pid-file="+pidFile, id)...)
	cmd.Stderr = os.Stderr
	var launcherFD int
	cmd.SysProcAttr = &unix.SysProcAttr{PidFD: &launcherFD}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start runsc crash-writer: %w", err)
	}
	defer unix.Close(launcherFD)

	err = waitForMarkers(launcherFD, markersPath, 30*time.Second)
	if err == nil {
		err = crashSandbox(pidFile, cmd.Process.Pid)
	}
	if err != nil {
		// On failure, ask runsc to clean up only this container.
		cleanup := exec.CommandContext(ctx, runscPath, "--root="+rootDir, "delete", "--force", id)
		if out, cleanupErr := cleanup.CombinedOutput(); cleanupErr != nil {
			err = errors.Join(err, fmt.Errorf("runsc delete: %w\n%s", cleanupErr, out))
		}
	}
	waitErr := cmd.Wait()
	if err != nil {
		return fmt.Errorf("runsc crash-writer (wait: %v): %w", waitErr, err)
	}
	// Attached runsc reports a signaled sandbox as 128 + signal.
	var exit *exec.ExitError
	if !errors.As(waitErr, &exit) || exit.ExitCode() != 128+int(unix.SIGKILL) {
		return fmt.Errorf("unexpected runsc exit after sandbox SIGKILL: %v", waitErr)
	}
	return nil
}

func workloadSpec(rootfs, workloadPath, ioDir string, args []string) (*specs.Spec, error) {
	if err := testutil.Copy(workloadPath, filepath.Join(rootfs, "workload")); err != nil {
		return nil, err
	}
	// Put runsc's implicit mount points and the I/O bind destination in the
	// lower layer so startup leaves the ext4 upper empty. The workload
	// creates /work in the upper only when it needs it.
	for _, name := range []string{"dev", "proc", "sys", "tmp", "ext4test-io"} {
		if err := os.Mkdir(filepath.Join(rootfs, name), 0o755); err != nil {
			return nil, err
		}
	}
	spec := testutil.NewSpecWithArgs(append([]string{"/workload"}, args...)...)
	spec.Root = &specs.Root{Path: rootfs}
	spec.Mounts = []specs.Mount{{
		Destination: "/ext4test-io",
		Type:        "bind",
		Source:      ioDir,
		Options:     []string{"rbind", "rw"},
	}}
	return spec, nil
}

func waitForMarkers(launcherFD int, path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for n := countLines(path); n < minCrashMarkers; n = countLines(path) {
		if !time.Now().Before(deadline) {
			return fmt.Errorf("waiting for durable markers in %s (got %d): %w", path, n, context.DeadlineExceeded)
		}
		exited, err := pollExit(launcherFD, 50*time.Millisecond)
		if err != nil {
			return err
		}
		if exited {
			return fmt.Errorf("runsc exited after only %d durable markers", n)
		}
	}
	return nil
}

func sandboxPID(path string, launcherPID int) (int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	// runsc writes strconv.Itoa(SandboxPid()) before starting the workload.
	pid, err := strconv.ParseUint(string(raw), 10, 31)
	if err != nil || pid <= 1 || int(pid) == launcherPID || string(raw) != strconv.FormatUint(pid, 10) {
		return 0, fmt.Errorf("invalid sandbox PID %q", raw)
	}
	return int(pid), nil
}

func crashSandbox(pidFile string, launcherPID int) error {
	pid, err := sandboxPID(pidFile, launcherPID)
	if err != nil {
		return err
	}
	// Pin the process before checking its parent so PID reuse cannot redirect
	// the signal. The sandbox is a direct child of attached runsc.
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return fmt.Errorf("open sandbox pidfd: %w", err)
	}
	defer unix.Close(fd)
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return err
	}
	if !bytes.Contains(status, []byte(fmt.Sprintf("\nPPid:\t%d\n", launcherPID))) {
		return fmt.Errorf("sandbox PID %d is not a child of runsc PID %d", pid, launcherPID)
	}
	if err := unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0); err != nil {
		return fmt.Errorf("SIGKILL sandbox PID %d: %w", pid, err)
	}
	exited, err := pollExit(fd, 10*time.Second)
	if err != nil {
		return err
	}
	if !exited {
		return fmt.Errorf("timed out waiting for sandbox PID %d to exit", pid)
	}
	return nil
}

func pollExit(fd int, timeout time.Duration) (bool, error) {
	if fd < 0 {
		return false, fmt.Errorf("pidfd unavailable")
	}
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	deadline := time.Now().Add(timeout)
	for {
		_, err := unix.Poll(fds, max(0, int(time.Until(deadline).Milliseconds())))
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("poll pidfd: %w", err)
		}
		return fds[0].Revents&unix.POLLIN != 0, nil
	}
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
