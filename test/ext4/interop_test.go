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
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/moby/sys/capability"
	"gvisor.dev/gvisor/pkg/ext4/ext4backend"
	"gvisor.dev/gvisor/pkg/ext4/ext4test"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/ext4/vfsbackend"
	"gvisor.dev/gvisor/runsc/specutils"
)

func TestMain(m *testing.M) {
	if !specutils.HasCapabilities(capability.CAP_SYS_ADMIN, capability.CAP_DAC_OVERRIDE) {
		fmt.Println("ext4_interop_test requires CAP_SYS_ADMIN and CAP_DAC_OVERRIDE; run via `make ext4-interop-tests` or sudo.")
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// TestLinuxOracleSelfCheck validates the ext4test harness against the host
// Linux kernel's ext4 driver, verifying the oracle, snapshotter, fuzzer, and
// dirty-journal capture pipeline.
func TestLinuxOracleSelfCheck(t *testing.T) {
	linux := &LinuxBackend{}
	runner := &ext4test.SuiteRunner{
		Impl:         linux,
		Oracle:       linux,
		ExpectedCaps: linux.Caps(),
	}
	runner.RunAll(t)
}

// TestLinuxDirtyJournalCaptureAndReplay verifies that LinuxBackend's dm-error
// capture produces a genuine dirty uncheckpointed JBD2 journal that debugfs
// parses and that a subsequent Linux kernel mount replays cleanly.
func TestLinuxDirtyJournalCaptureAndReplay(t *testing.T) {
	linux := &LinuxBackend{}
	imgPath := filepath.Join(t.TempDir(), "linux_dirty.ext4")
	ext4test.MkfsExt4(t, imgPath, 16<<20)

	ops := []ext4test.Op{
		{Kind: ext4test.OpMkdir, Path: "dirty", Mode: 0o755},
		{Kind: ext4test.OpWriteFile, Path: "dirty/a.txt", Data: []byte("captured-in-jbd2"), Create: true},
		{Kind: ext4test.OpWriteFile, Path: "dirty/b.bin", Data: bytes.Repeat([]byte("D"), 8192), Create: true},
		{Kind: ext4test.OpFsync, Path: "dirty/a.txt"},
		{Kind: ext4test.OpFsync, Path: "dirty/b.bin"},
		{Kind: ext4test.OpFsync, Path: "dirty"},
	}

	res, err := linux.ExecOps(t, imgPath, ext4test.MountOptions{CaptureDirtyJournal: true}, ops)
	if err != nil {
		t.Fatalf("LinuxBackend.ExecOps(CaptureDirtyJournal): %v", err)
	}
	ext4test.RequireAllOpsSucceeded(t, "Linux dirty journal capture", res, len(ops))
	jsum := ext4test.DumpJournal(t, imgPath)
	if jsum.JournalStart == 0 || jsum.TransactionCount == 0 {
		t.Fatalf("expected non-empty dirty Linux JBD2 journal, got start=%d txs=%d\n%s",
			jsum.JournalStart, jsum.TransactionCount, jsum.RawOutput)
	}

	replayedSnap, err := linux.Snapshot(t, imgPath, ext4test.MountOptions{ReadOnly: false})
	if err != nil {
		t.Fatalf("LinuxBackend replay mount: %v", err)
	}
	ext4test.RunE2fsck(t, imgPath)
	if diff := ext4test.DiffSnapshots(res.Snapshot, replayedSnap); diff != "" {
		t.Fatalf("post-replay snapshot mismatch:\n%s", diff)
	}
}

// TestPkgExt4VsLinuxInterop runs the full compatibility suite (including
// differential POSIX scenarios, bidirectional dirty JBD2 replay, journal
// differential fuzzing, and DeviceRunner crash-predicate cuts) comparing
// pkg/ext4.Image directly against the host Linux ext4 kernel oracle.
func TestPkgExt4VsLinuxInterop(t *testing.T) {
	linux := &LinuxBackend{}
	runner := &ext4test.SuiteRunner{
		Impl:         ext4backend.New(),
		Oracle:       linux,
		ExpectedCaps: ext4backend.ImplementedCaps,
	}
	runner.RunAll(t)
}

// TestVFSExt4VsLinuxInterop runs the full compatibility suite (including
// differential POSIX scenarios, bidirectional dirty JBD2 replay, and journal
// differential fuzzing) comparing pkg/sentry/fsimpl/ext4 directly against the
// host Linux ext4 kernel oracle.
func TestVFSExt4VsLinuxInterop(t *testing.T) {
	linux := &LinuxBackend{}
	runner := &ext4test.SuiteRunner{
		Impl:         vfsbackend.New(),
		Oracle:       linux,
		ExpectedCaps: vfsbackend.ImplementedCaps,
	}
	runner.RunAll(t)
}

// TestGVisorRunscVsLinuxInterop runs the compatibility test suite comparing
// runsc --overlay2=root:ext4 against the host Linux ext4 oracle.
func TestGVisorRunscVsLinuxInterop(t *testing.T) {
	linux := &LinuxBackend{}
	gvisorRunsc := &RunscOverlayBackend{
		ImplementedCaps: ExpectedRunscCaps,
	}
	runner := &ext4test.SuiteRunner{
		Impl:           gvisorRunsc,
		Oracle:         linux,
		ExpectedCaps:   ExpectedRunscCaps,
		OverlayWrapped: true,
	}
	runner.RunAll(t)
}

// TestRunscSIGKILLCrashExtraction kills a live runsc sandbox mid-workload and
// verifies host Linux kernel JBD2 recovery and marker durability.
func TestRunscSIGKILLCrashExtraction(t *testing.T) {
	linux := &LinuxBackend{}
	gvisorRunsc := &RunscOverlayBackend{
		ImplementedCaps: ExpectedRunscCaps,
	}
	gvisorRunsc.RunSIGKILLCrashExtraction(t, linux, ExpectedRunscCaps)
}
