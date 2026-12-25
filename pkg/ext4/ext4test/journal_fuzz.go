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

package ext4test

import (
	"fmt"
	"path/filepath"
	"testing"
)

type journalFuzzSeedSubtest struct {
	runner *SuiteRunner
	seed   int64
	count  int
}

func buildJournalFuzzOps(seed int64, count int, caps Capability) ([]Op, string) {
	ops := GenerateRandomOps(seed, count, caps)
	anchorData := []byte(fmt.Sprintf("journal-fuzz-anchor-seed-%d", seed))
	ops = append(ops,
		Op{Kind: OpWriteFile, Path: "fuzz_anchor.txt", Data: anchorData, Create: true, Trunc: true},
		Op{Kind: OpFsync, Path: "fuzz_anchor.txt"},
		Op{Kind: OpFsync, Path: "d0"},
		Op{Kind: OpFsync, Path: "d1"},
		Op{Kind: OpFsync, Path: ""},
	)
	return ops, sha256Hex(anchorData)
}

func (s *journalFuzzSeedSubtest) run(t *testing.T) {
	caps := s.runner.Impl.Caps() & s.runner.Oracle.Caps()
	ops, anchorHash := buildJournalFuzzOps(s.seed, s.count, caps)

	t.Run("ImplDirtyToOracleReplay", s.makeImplDirtyRunner(ops, anchorHash).run)
	t.Run("OracleDirtyToImplReplay", s.makeOracleDirtyRunner(ops, anchorHash).run)
}

type dirDirtyFuzzRunner struct {
	runner     *SuiteRunner
	ops        []Op
	anchorHash string
	implSource bool
}

func (s *journalFuzzSeedSubtest) makeImplDirtyRunner(ops []Op, anchorHash string) *dirDirtyFuzzRunner {
	return &dirDirtyFuzzRunner{
		runner:     s.runner,
		ops:        ops,
		anchorHash: anchorHash,
		implSource: true,
	}
}

func (s *journalFuzzSeedSubtest) makeOracleDirtyRunner(ops []Op, anchorHash string) *dirDirtyFuzzRunner {
	return &dirDirtyFuzzRunner{
		runner:     s.runner,
		ops:        ops,
		anchorHash: anchorHash,
		implSource: false,
	}
}

func (d *dirDirtyFuzzRunner) run(t *testing.T) {
	dir := t.TempDir()
	srcImg := filepath.Join(dir, "dirty.ext4")
	oracleCopy := filepath.Join(dir, "replay_oracle.ext4")
	implCopy := filepath.Join(dir, "replay_impl.ext4")
	d.runner.mkfs(t, srcImg, 16<<20)

	var srcRes ExecResult
	var err error
	if d.implSource {
		srcRes, err = d.runner.Impl.ExecOps(t, srcImg, MountOptions{
			CaptureDirtyJournal: true,
			BatchedCommit:       true,
			FsyncBarriers:       true,
		}, d.ops)
		if err != nil {
			t.Fatalf("impl ExecOps(CaptureDirtyJournal): %v", err)
		}
	} else {
		srcRes, err = d.runner.Oracle.ExecOps(t, srcImg, MountOptions{
			CaptureDirtyJournal: true,
			FsyncBarriers:       true,
		}, d.ops)
		if err != nil {
			t.Fatalf("oracle ExecOps(CaptureDirtyJournal): %v", err)
		}
	}
	requireFileHash(t, "source dirty snapshot", srcRes.Snapshot, "fuzz_anchor.txt", d.anchorHash)

	jsum := DumpJournal(t, srcImg)
	if jsum.JournalStart == 0 || jsum.TransactionCount == 0 {
		t.Fatalf("expected non-empty dirty JBD2 journal, got start=%d txs=%d\n%s",
			jsum.JournalStart, jsum.TransactionCount, jsum.RawOutput)
	}

	copyFile(t, srcImg, oracleCopy)
	copyFile(t, srcImg, implCopy)

	oracleSnap, err := d.runner.Oracle.Snapshot(t, oracleCopy, MountOptions{ReadOnly: false})
	if err != nil {
		t.Fatalf("oracle replay Snapshot: %v", err)
	}
	RunE2fsck(t, oracleCopy)

	implSnap, err := d.runner.Impl.Snapshot(t, implCopy, MountOptions{ReadOnly: false})
	if err != nil {
		t.Fatalf("impl replay Snapshot: %v", err)
	}
	RunE2fsck(t, implCopy)

	if diff := d.runner.diffSnapshotsExact(oracleSnap, implSnap); diff != "" {
		t.Fatalf("dirty journal replay exact divergence (oracle vs impl):\n%s", diff)
	}
	implRemount, err := d.runner.Impl.Snapshot(t, implCopy, MountOptions{ReadOnly: true})
	if err != nil {
		t.Fatalf("impl post-recovery remount Snapshot: %v", err)
	}
	if diff := d.runner.diffSnapshotsExact(implSnap, implRemount); diff != "" {
		t.Fatalf("post-recovery unmount-then-remount mismatch (impl):\n%s", diff)
	}
	requireFileHash(t, "oracle replayed snapshot", oracleSnap, "fuzz_anchor.txt", d.anchorHash)
	requireFileHash(t, "impl replayed snapshot", implSnap, "fuzz_anchor.txt", d.anchorHash)
}

func (r *SuiteRunner) runBidirectionalDirtyFuzz(t *testing.T) {
	RequireCaps(t, r.Impl, r.ExpectedCaps, CapFormat|CapRead|CapJBD2Commit|CapJBD2Replay|CapExtentWrite|CapNamespace)
	if r.Oracle == nil || r.Oracle.Caps()&(CapJBD2Commit|CapJBD2Replay|CapNamespace) != CapJBD2Commit|CapJBD2Replay|CapNamespace {
		t.Skip("no writable journal-capable oracle backend configured")
	}
	for _, seed := range []int64{7, 99} {
		sub := &journalFuzzSeedSubtest{runner: r, seed: seed, count: 50}
		t.Run(fmt.Sprintf("seed_%d", seed), sub.run)
	}
}

func (r *SuiteRunner) runCrashCutDifferentialFuzz(t *testing.T) {
	RequireCaps(t, r.Impl, r.ExpectedCaps, CapFormat|CapRead|CapJBD2Commit|CapJBD2Replay|CapExtentWrite|CapNamespace)
	dr, ok := r.Impl.(DeviceRunner)
	if !ok {
		t.Skipf("backend %s does not implement DeviceRunner", r.Impl.Name())
	}

	caps := r.Impl.Caps()
	if r.Oracle != nil && r.Oracle.Caps() != 0 {
		caps &= r.Oracle.Caps()
	}

	const imgSize = 16 << 20
	baseDev := NewMemDevice(imgSize)
	if err := dr.FormatDevice(t, baseDev, imgSize); err != nil {
		t.Fatalf("FormatDevice: %v", err)
	}
	baseBytes := baseDev.Bytes()

	ops, anchorHash := buildJournalFuzzOps(2026, 40, caps)
	ops = append(ops, Op{Kind: OpDurabilityMarker, Name: "fuzz_end"})

	rec := NewRecordingBlockDevice(baseDev)
	res, err := dr.ExecOpsOnDevice(t, rec, MountOptions{BatchedCommit: true, FsyncBarriers: true}, ops)
	if err != nil {
		t.Fatalf("ExecOpsOnDevice: %v", err)
	}
	requireFileHash(t, "fuzz final snapshot", res.Snapshot, "fuzz_anchor.txt", anchorHash)
	if rec.OOBWriteAttempts() != 0 {
		t.Fatalf("recorded %d out-of-bounds write attempts", rec.OOBWriteAttempts())
	}

	events := rec.Events()
	cutEnd := findMarkerEventIndex(t, events, "fuzz_end")
	if cutEnd == 0 || !hasSyncEvent(events[:cutEnd]) {
		t.Fatalf("expected Sync barrier before fuzz_end marker (cutEnd=%d)", cutEnd)
	}

	tmpDir := t.TempDir()
	implPath := filepath.Join(tmpDir, "fuzz_crash_impl.ext4")
	rawPath := filepath.Join(tmpDir, "fuzz_crash_raw.ext4")
	defer removeFileIgnoreErr(implPath)
	defer removeFileIgnoreErr(rawPath)

	for _, i := range selectPrefixIndices(events, []int{cutEnd}, 16) {
		label := fmt.Sprintf("fuzz_prefix_%d", i)
		crashImg := MaterializePrefix(baseBytes, events, i)
		implSnap := verifyCrashImage(t, dr, r.Oracle, implPath, rawPath, label, crashImg)
		if i >= cutEnd {
			requireFileHash(t, label, implSnap, "fuzz_anchor.txt", anchorHash)
		}
	}

	endEpoch := events[cutEnd].Epoch
	for _, ep := range sampleCrashEpochs(rec.Epochs(), endEpoch) {
		for _, mask := range []uint64{0x0, 0x5} {
			label := fmt.Sprintf("fuzz_reorder_ep%d_m%x", ep, mask)
			crashImg := MaterializeReordered(baseBytes, events, ep, mask)
			implSnap := verifyCrashImage(t, dr, r.Oracle, implPath, rawPath, label, crashImg)
			if ep >= endEpoch {
				requireFileHash(t, label, implSnap, "fuzz_anchor.txt", anchorHash)
			}
		}
	}

	verifyTornBlockRange(t, dr, r.Oracle, implPath, rawPath, baseBytes, events, 0, cutEnd, nil)
	verifyTornBlockRange(t, dr, r.Oracle, implPath, rawPath, baseBytes, events, cutEnd+1, len(events),
		&fileHashPred{path: "fuzz_anchor.txt", hashes: []string{anchorHash}})
}
