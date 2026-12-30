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
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
	"gvisor.dev/gvisor/pkg/sync"
)

func TestRecordingBlockDevicePrefixReorderTorn(t *testing.T) {
	base := NewMemDevice(8192)
	initial := base.Bytes()
	rec := NewRecordingBlockDevice(base)

	blkA := bytes.Repeat([]byte{0xAA}, 4096)
	blkB := bytes.Repeat([]byte{0xBB}, 4096)
	blkC := bytes.Repeat([]byte{0xCC}, 4096)

	if _, err := rec.WriteAt(blkA, 0); err != nil {
		t.Fatalf("WriteAt blkA: %v", err)
	}
	if err := rec.Sync(); err != nil {
		t.Fatalf("Sync 0: %v", err)
	}
	if _, err := rec.WriteAt(blkB, 4096); err != nil {
		t.Fatalf("WriteAt blkB: %v", err)
	}
	if _, err := rec.WriteAt(blkC, 0); err != nil {
		t.Fatalf("WriteAt blkC: %v", err)
	}
	if err := rec.PunchHole(4096, 4096); err != nil {
		t.Fatalf("PunchHole: %v", err)
	}
	if err := rec.Sync(); err != nil {
		t.Fatalf("Sync 1: %v", err)
	}

	// Out-of-bounds write must be rejected and counted.
	if _, err := rec.WriteAt([]byte{1}, 8192); err != unix.EINVAL {
		t.Fatalf("OOB WriteAt err = %v, want EINVAL", err)
	}
	if rec.OOBWriteAttempts() != 1 {
		t.Fatalf("OOBWriteAttempts = %d, want 1", rec.OOBWriteAttempts())
	}

	events := rec.Events()
	// Prefix 1: only blkA applied.
	p1 := MaterializePrefix(initial, events, 1)
	if !bytes.Equal(p1[:4096], blkA) || !bytes.Equal(p1[4096:], make([]byte, 4096)) {
		t.Fatalf("MaterializePrefix(1) mismatch")
	}

	// Reordered epoch 1 with bit 1 set (blkC only, skipping blkB and punch).
	reord := MaterializeReordered(initial, events, 1, 0b010)
	if !bytes.Equal(reord[:4096], blkC) || !bytes.Equal(reord[4096:], make([]byte, 4096)) {
		t.Fatalf("MaterializeReordered(ep=1, mask=0b010) mismatch")
	}

	// Torn block on event index 2 (blkB at offset 4096), first 512 bytes written.
	torn := MaterializeTornBlock(initial, events, 2, 512)
	if !bytes.Equal(torn[4096:4096+512], blkB[:512]) || !bytes.Equal(torn[4096+512:], make([]byte, 3584)) {
		t.Fatalf("MaterializeTornBlock mismatch")
	}
}

func TestFaultBlockDeviceCutOff(t *testing.T) {
	base := NewMemDevice(4096)
	fd := NewFaultBlockDevice(base, 2, 0, true /* stickyCutOff */, unix.EIO)

	if _, err := fd.WriteAt([]byte("ok"), 0); err != nil {
		t.Fatalf("first write failed: %v", err)
	}
	if _, err := fd.WriteAt([]byte("fail"), 2); err != unix.EIO {
		t.Fatalf("second write err = %v, want EIO", err)
	}
	if !fd.Tripped() {
		t.Fatalf("expected fault device to be tripped")
	}
	if err := fd.Sync(); err != unix.EIO {
		t.Fatalf("sync after sticky cut-off err = %v, want EIO", err)
	}
}

func TestExecOpsAndSnapshotDirNormalization(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()

	ops := []Op{
		{Kind: OpMkdir, Path: "sub", Mode: 0o755},
		{Kind: OpWriteFile, Path: "sub/f.bin", Offset: 0, Data: bytes.Repeat([]byte("X"), 4096), Create: true, Mode: 0o644},
		{Kind: OpWriteFile, Path: "sub/f.bin", Offset: 8 * 4096, Data: bytes.Repeat([]byte("Y"), 4096)},
		{Kind: OpLink, Path: "sub/f.bin", NewPath: "sub/f_link.bin"},
		{Kind: OpSymlink, Path: "sub/sym", Target: "f.bin"},
		{Kind: OpUnlink, Path: "missing"},
		{Kind: OpFsync, Path: "sub/f.bin"},
	}

	resA, err := ExecOpsOnDir(dirA, ops)
	if err != nil {
		t.Fatalf("ExecOpsOnDir A: %v", err)
	}
	resB, err := ExecOpsOnDir(dirB, ops)
	if err != nil {
		t.Fatalf("ExecOpsOnDir B: %v", err)
	}
	if diff := DiffResults(resA, resB); diff != "" {
		t.Fatalf("identical ops on two dirs diverged:\n%s", diff)
	}
	if resA.Results[5].Errno != int(unix.ENOENT) {
		t.Fatalf("unlink missing errno = %d, want ENOENT (%d)", resA.Results[5].Errno, unix.ENOENT)
	}
	e1 := resA.Snapshot.Entries["sub/f.bin"]
	e2 := resA.Snapshot.Entries["sub/f_link.bin"]
	if e1.HardlinkGroup == 0 || e1.HardlinkGroup != e2.HardlinkGroup {
		t.Fatalf("expected matching non-zero HardlinkGroup, got %d vs %d", e1.HardlinkGroup, e2.HardlinkGroup)
	}
}

type targetBugPred struct{}

func (targetBugPred) Fails(ops []Op) bool {
	sawMkdir := false
	for _, op := range ops {
		if op.Kind == OpMkdir && op.Path == "trigger_dir" {
			sawMkdir = true
		}
		if sawMkdir && op.Kind == OpWriteFile && op.Path == "trigger_dir/boom" {
			return true
		}
	}
	return false
}

func TestShrinkOpsReducesToMinimalRepro(t *testing.T) {
	ops := GenerateRandomOps(99, 40, CapNamespace|CapExtentWrite)
	ops = append(ops[:10], append([]Op{{Kind: OpMkdir, Path: "trigger_dir", Mode: 0o755}}, ops[10:]...)...)
	ops = append(ops[:30], append([]Op{{Kind: OpWriteFile, Path: "trigger_dir/boom", Data: []byte("!")}}, ops[30:]...)...)

	min := ShrinkOps(ops, targetBugPred{})
	if len(min) != 2 {
		t.Fatalf("ShrinkOps produced %d ops, want 2: %+v", len(min), min)
	}
	if min[0].Kind != OpMkdir || min[1].Kind != OpWriteFile {
		t.Fatalf("unexpected minimal trace: %+v", min)
	}
}

type dirtyFixtureSelfCheck struct {
	variant DirtyJournalVariant
}

func (c *dirtyFixtureSelfCheck) run(t *testing.T) {
	imgPath := filepath.Join(t.TempDir(), string(c.variant)+".ext4")
	MkfsExt4(t, imgPath, 16<<20)
	BuildDirtyJBD2Fixture(t, imgPath, c.variant)

	jsum := DumpJournal(t, imgPath)
	if jsum.JournalStart == 0 || jsum.TransactionCount == 0 {
		t.Fatalf("variant %s: expected committed JBD2 tx in logdump, got %+v\n%s",
			c.variant, jsum, jsum.RawOutput)
	}
	if c.variant == DirtyVariantRevoke && jsum.RevokeCount == 0 {
		t.Fatalf("revoke variant: expected RevokeCount > 0 in logdump:\n%s", jsum.RawOutput)
	}

	// Verify host e2fsprogs JBD2 recovery replays the fixture cleanly.
	ReplayWithE2fsck(t, imgPath)

	raw, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatalf("read replayed image: %v", err)
	}
	var sb ext4abi.SuperBlock
	sb.UnmarshalUnsafe(raw[ext4abi.SuperBlockOffset : ext4abi.SuperBlockOffset+ext4abi.SuperBlockSize])
	volName := strings.TrimRight(string(sb.VolumeName[:]), "\x00")
	if c.variant == DirtyVariantRevoke {
		if volName != "" {
			t.Fatalf("revoke variant must keep empty VolumeName, got %q", volName)
		}
	} else if volName != "dirty-replayed" {
		t.Fatalf("variant %s: expected VolumeName %q after e2fsck -p replay, got %q", c.variant, "dirty-replayed", volName)
	}
	if c.variant == DirtyVariantEscape {
		gotMagic := uint32(raw[0])<<24 | uint32(raw[1])<<16 | uint32(raw[2])<<8 | uint32(raw[3])
		if gotMagic != ext4abi.JBD2MagicNumber {
			t.Fatalf("escape variant: expected restored JBD2 magic 0x%x at block 0[0:4], got 0x%x", ext4abi.JBD2MagicNumber, gotMagic)
		}
	}
}

func TestBuildDirtyJBD2FixtureVerifiedByE2fsprogs(t *testing.T) {
	for _, v := range []DirtyJournalVariant{
		DirtyVariantBasic,
		DirtyVariantRevoke,
		DirtyVariantWrap,
		DirtyVariantEscape,
	} {
		sub := &dirtyFixtureSelfCheck{variant: v}
		t.Run(string(v), sub.run)
	}
}

func TestStubBackendSkipsUnsupportedCaps(t *testing.T) {
	runner := &SuiteRunner{
		Impl:         StubBackend{Label: "gvisor-ext4-stub"},
		Oracle:       StubBackend{Label: "oracle-stub"},
		ExpectedCaps: 0,
	}
	runner.RunAll(t)
}

func TestMissingExpectedCapsDetectsUncheckedBit(t *testing.T) {
	got := missingExpectedCaps(StubBackend{Label: "stub"}, CapWireCodecs)
	if got != CapWireCodecs {
		t.Fatalf("missingExpectedCaps = %s, want %s", got, CapWireCodecs)
	}
}

type concurrentWriter struct {
	rec  *RecordingBlockDevice
	fill byte
	wg   *sync.WaitGroup
}

func (w *concurrentWriter) run() {
	defer w.wg.Done()
	blk := bytes.Repeat([]byte{w.fill}, 4096)
	for i := 0; i < 64; i++ {
		_, _ = w.rec.WriteAt(blk, 0)
		if i%8 == 0 {
			_ = w.rec.Sync()
		}
	}
}

func TestRecordingBlockDeviceConcurrentOrdering(t *testing.T) {
	base := NewMemDevice(4096)
	initial := base.Bytes()
	rec := NewRecordingBlockDevice(base)

	var wg sync.WaitGroup
	wg.Add(2)
	wA := &concurrentWriter{rec: rec, fill: 0xAA, wg: &wg}
	wB := &concurrentWriter{rec: rec, fill: 0xBB, wg: &wg}
	go wA.run()
	go wB.run()
	wg.Wait()

	events := rec.Events()
	replayed := MaterializePrefix(initial, events, len(events))
	if !bytes.Equal(replayed, base.Bytes()) {
		t.Fatalf("replayed full event stream diverged from wrapped device state")
	}
}

func TestExecOpsOnDirClosesOpenUnlinkKeepFDs(t *testing.T) {
	dir := t.TempDir()
	ops := []Op{
		{Kind: OpOpenUnlinkKeep, Path: "ephemeral_orphan.bin", Data: []byte("orphan-data")},
	}
	res, err := ExecOpsOnDir(dir, ops)
	if err != nil {
		t.Fatalf("ExecOpsOnDir: %v", err)
	}
	if res.Results[0].Errno != 0 {
		t.Fatalf("OpOpenUnlinkKeep errno = %d, want 0", res.Results[0].Errno)
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("/proc/self/fd unavailable: %v", err)
	}
	for _, ent := range entries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", ent.Name()))
		if err != nil {
			continue
		}
		if strings.Contains(target, "ephemeral_orphan.bin") {
			t.Fatalf("leaked open descriptor %s -> %s after ExecOpsOnDir returned", ent.Name(), target)
		}
	}
}

func TestFormatWithMkfsFallbackWithoutOrphanFile(t *testing.T) {
	realMkfs := RequireTool(t, "mkfs.ext4")
	dir := t.TempDir()
	wrapper := filepath.Join(dir, "mkfs_legacy.sh")
	script := fmt.Sprintf(`#!/usr/bin/env bash
for arg in "$@"; do
  if [[ "$arg" == *"orphan_file"* ]]; then
    echo "Invalid filesystem option set: $arg" >&2
    exit 1
  fi
done
exec %q "$@"
`, realMkfs)
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		t.Fatalf("write wrapper: %v", err)
	}
	imgPath := filepath.Join(dir, "fallback.ext4")
	f, err := os.OpenFile(imgPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatalf("create image: %v", err)
	}
	if err := f.Truncate(16 << 20); err != nil {
		_ = f.Close()
		t.Fatalf("truncate: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	res, err := formatWithMkfs(wrapper, imgPath, MkfsOptions{})
	if err != nil {
		t.Fatalf("formatWithMkfs fallback %v failed: %v\n%s", res.Args, err, string(res.Output))
	}
	RunE2fsck(t, imgPath)
	// Second call must hit the cached fallback without retrying ^orphan_file.
	res2, err := formatWithMkfs(wrapper, imgPath, MkfsOptions{})
	if err != nil {
		t.Fatalf("formatWithMkfs cached %v failed: %v\n%s", res2.Args, err, string(res2.Output))
	}
	RunE2fsck(t, imgPath)
}

func TestRecordingBlockDeviceMarkerPosition(t *testing.T) {
	base := NewMemDevice(8192)
	initial := base.Bytes()
	rec := NewRecordingBlockDevice(base)

	blkV1 := bytes.Repeat([]byte{0x11}, 4096)
	blkDeferred := bytes.Repeat([]byte{0x22}, 4096)

	if _, err := rec.WriteAt(blkV1, 0); err != nil {
		t.Fatalf("WriteAt blkV1: %v", err)
	}
	if err := rec.Sync(); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	rec.Mark("after_v1")
	if _, err := rec.WriteAt(blkDeferred, 4096); err != nil {
		t.Fatalf("WriteAt blkDeferred: %v", err)
	}

	events := rec.Events()
	cut := findMarkerEventIndex(t, events, "after_v1")
	if cut != 2 {
		t.Fatalf("marker index = %d, want 2", cut)
	}
	if events[cut].Epoch != 1 {
		t.Fatalf("marker epoch = %d, want 1", events[cut].Epoch)
	}

	// Prefix up to the marker must include blkV1 and exclude writes issued
	// after Mark (such as deferred teardown flushes).
	atCut := MaterializePrefix(initial, events, cut)
	if !bytes.Equal(atCut[:4096], blkV1) || !bytes.Equal(atCut[4096:], make([]byte, 4096)) {
		t.Fatalf("MaterializePrefix at marker did not exclude post-marker write")
	}

	// Reordering epoch 1 with mask 0 drops post-sync writes; mask 1 selects
	// blkDeferred directly without counting EventMarker as a mutation bit.
	ep1None := MaterializeReordered(initial, events, 1, 0)
	if !bytes.Equal(ep1None[:4096], blkV1) || !bytes.Equal(ep1None[4096:], make([]byte, 4096)) {
		t.Fatalf("MaterializeReordered(ep=1, mask=0) mismatch")
	}
	ep1First := MaterializeReordered(initial, events, 1, 1)
	if !bytes.Equal(ep1First[:4096], blkV1) || !bytes.Equal(ep1First[4096:], blkDeferred) {
		t.Fatalf("MaterializeReordered(ep=1, mask=1) mismatch")
	}
}

func TestOpRequiredCapsMetadata(t *testing.T) {
	if got := (Op{Kind: OpWriteFile, Create: false}).RequiredCaps(); got != CapExtentWrite {
		t.Fatalf("OpWriteFile(Create=false).RequiredCaps() = %s, want %s", got, CapExtentWrite)
	}
	if got := (Op{Kind: OpWriteFile, Create: true}).RequiredCaps(); got != CapExtentWrite|CapNamespace {
		t.Fatalf("OpWriteFile(Create=true).RequiredCaps() = %s, want %s", got, CapExtentWrite|CapNamespace)
	}
	if got := (Op{Kind: OpPunchHole}).RequiredCaps(); got != CapPunchHole {
		t.Fatalf("OpPunchHole.RequiredCaps() = %s, want %s", got, CapPunchHole)
	}
	if got := (Op{Kind: OpSetXattr}).RequiredCaps(); got != CapXattr {
		t.Fatalf("OpSetXattr.RequiredCaps() = %s, want %s", got, CapXattr)
	}
	union := OpsRequiredCaps([]Op{
		{Kind: OpMkdir, Path: "d"},
		{Kind: OpWriteFile, Path: "d/f", Create: true},
		{Kind: OpSetXattr, Path: "d/f", Name: "user.a"},
	})
	want := CapNamespace | CapExtentWrite | CapXattr
	if union != want {
		t.Fatalf("OpsRequiredCaps = %s, want %s", union, want)
	}
}

func TestCorruptBytesZeroAndNoise(t *testing.T) {
	orig := bytes.Repeat([]byte{0xAA}, 8192)
	wiped := CorruptBytes(orig, 1024, 1024, 0)
	if !bytes.Equal(wiped[1024:2048], make([]byte, 1024)) {
		t.Fatalf("CorruptBytes(seed=0) did not zero target range")
	}
	if !bytes.Equal(wiped[:1024], orig[:1024]) || !bytes.Equal(wiped[2048:], orig[2048:]) {
		t.Fatalf("CorruptBytes(seed=0) modified bytes outside target range")
	}
	noisy1 := CorruptBytes(orig, 1024, 1024, 42)
	noisy2 := CorruptBytes(orig, 1024, 1024, 42)
	if !bytes.Equal(noisy1, noisy2) {
		t.Fatalf("CorruptBytes(seed=42) is not deterministic")
	}
	if bytes.Equal(noisy1[1024:2048], orig[1024:2048]) {
		t.Fatalf("CorruptBytes(seed=42) did not overwrite bytes")
	}
}

func TestOpDAGExecutionAndPredicates(t *testing.T) {
	// Cycle detection must reject cyclic DAGs.
	cyclic := OpDAG{
		Nodes: []OpNode{
			{ID: "a", After: []string{"b"}, Op: Op{Kind: OpReadFile, Path: "x"}},
			{ID: "b", After: []string{"a"}, Op: Op{Kind: OpReadFile, Path: "x"}},
		},
	}
	if err := ValidateDAG(cyclic); err == nil {
		t.Fatalf("ValidateDAG accepted cyclic graph")
	}

	// Execute concurrent disjoint writes + concurrent write/rename on local temp dir.
	dir := t.TempDir()
	p0 := bytes.Repeat([]byte("1"), 4096)
	p1 := bytes.Repeat([]byte("2"), 4096)
	var combined []byte
	combined = append(combined, p0...)
	combined = append(combined, p1...)

	initData := []byte("init")
	updData := []byte("updated")

	dag := OpDAG{
		Nodes: []OpNode{
			{ID: "init_f", Op: Op{Kind: OpWriteFile, Path: "f.bin", Data: make([]byte, 8192), Create: true, Trunc: true}},
			{ID: "w0", After: []string{"init_f"}, Op: Op{Kind: OpWriteFile, Path: "f.bin", Offset: 0, Data: p0}},
			{ID: "w1", After: []string{"init_f"}, Op: Op{Kind: OpWriteFile, Path: "f.bin", Offset: 4096, Data: p1}},
			{ID: "seed_r", Op: Op{Kind: OpWriteFile, Path: "r.txt", Data: initData, Create: true, Trunc: true}},
			{ID: "wr_r", After: []string{"seed_r"}, Op: Op{Kind: OpWriteFile, Path: "r.txt", Data: updData, Create: false, Trunc: true}},
			{ID: "mv_r", After: []string{"seed_r"}, Op: Op{Kind: OpRename, Path: "r.txt", NewPath: "r_moved.txt"}},
		},
	}
	res, err := ExecDAGOnDir(dir, dag)
	if err != nil {
		t.Fatalf("ExecDAGOnDir: %v", err)
	}
	if err := FileHashPred("f.bin", sha256Hex(combined)).Check(res.Snapshot); err != nil {
		t.Fatalf("disjoint parallel writes check failed: %v", err)
	}
	pred := AnyOfPred(
		AllOfPred(FileAbsentPred("r.txt"), FileHashPred("r_moved.txt", sha256Hex(updData))),
		AllOfPred(FileAbsentPred("r.txt"), FileHashPred("r_moved.txt", sha256Hex(initData))),
	)
	if err := pred.Check(res.Snapshot); err != nil {
		t.Fatalf("concurrent write+rename predicate failed: %v", err)
	}

	// Verify seeded parallel DAG generator produces valid acyclic DAGs.
	fuzzDAG, anchorHash := GenerateRandomDAG(7, 3, 8, CapRead|CapExtentWrite|CapTruncateOrphan|CapNamespace|CapJBD2Commit)
	if err := ValidateDAG(fuzzDAG); err != nil {
		t.Fatalf("GenerateRandomDAG produced invalid DAG: %v", err)
	}
	fuzzRes, err := ExecDAGOnDir(t.TempDir(), fuzzDAG)
	if err != nil {
		t.Fatalf("ExecDAGOnDir(fuzzDAG): %v", err)
	}
	if err := FileHashPred("dag_anchor.txt", anchorHash).Check(fuzzRes.Snapshot); err != nil {
		t.Fatalf("fuzzDAG anchor check failed: %v", err)
	}
}

func TestDiffSnapshotsExactAndBlockUsage(t *testing.T) {
	a := &TreeSnapshot{
		TotalBlocks: 4096,
		FreeBlocks:  2596,
		UsedBlocks:  1500,
		Entries: map[string]EntrySnapshot{
			"f.txt": {Type: "reg", Mode: 0o644, Size: 4, Nlink: 1, SHA256: "abc", RawIno: 12, MtimeSec: 100, MtimeNsec: 5},
		},
	}
	b := &TreeSnapshot{
		TotalBlocks: 4096,
		FreeBlocks:  2546,
		UsedBlocks:  1550,
		Entries: map[string]EntrySnapshot{
			"f.txt": {Type: "reg", Mode: 0o644, Size: 4, Nlink: 1, SHA256: "abc", RawIno: 99, MtimeSec: 200, MtimeNsec: 9},
		},
	}
	if diff := DiffSnapshots(a, b); diff != "" {
		t.Fatalf("DiffSnapshots should ignore RawIno and Mtime, got:\n%s", diff)
	}
	if diff := DiffSnapshotsExact(a, b, false); diff == "" {
		t.Fatalf("DiffSnapshotsExact should detect RawIno/Mtime mismatch")
	}
	if err := CheckSimilarBlockUsage(a, b); err != nil {
		t.Fatalf("CheckSimilarBlockUsage(1500 vs 1550) unexpected err: %v", err)
	}
	c := &TreeSnapshot{TotalBlocks: 4096, FreeBlocks: 1596, UsedBlocks: 2500}
	if err := CheckSimilarBlockUsage(a, c); err == nil {
		t.Fatalf("CheckSimilarBlockUsage(1500 vs 2500) expected divergence error")
	}
	// Linux statfs subtracts static metadata overhead from TotalBlocks while
	// keeping FreeBlocks identical; CheckSimilarBlockUsage must compare
	// FreeBlocks and still flag real block leaks.
	linuxSnap := &TreeSnapshot{TotalBlocks: 2811, FreeBlocks: 2803, UsedBlocks: 8}
	gvisorSnap := &TreeSnapshot{TotalBlocks: 4096, FreeBlocks: 2803, UsedBlocks: 1293}
	if err := CheckSimilarBlockUsage(linuxSnap, gvisorSnap); err != nil {
		t.Fatalf("CheckSimilarBlockUsage(overhead difference only) unexpected err: %v", err)
	}
	gvisorLeak := &TreeSnapshot{TotalBlocks: 4096, FreeBlocks: 2753, UsedBlocks: 1343}
	if err := CheckSimilarBlockUsage(linuxSnap, gvisorLeak); err == nil {
		t.Fatalf("CheckSimilarBlockUsage(50-block free leak) expected divergence error")
	}
}

func movedFileSnapshot(hash string) *TreeSnapshot {
	return &TreeSnapshot{
		Entries: map[string]EntrySnapshot{
			"moved.txt": {Type: "reg", Mode: 0o644, Size: 15, Nlink: 1, SHA256: hash},
		},
	}
}

func TestParallelWriteRenameAndFuzzVerification(t *testing.T) {
	initHash := sha256Hex([]byte("initial-version"))
	updHash := sha256Hex([]byte("updated-version"))
	dag := OpDAG{
		Nodes: []OpNode{
			{ID: "seed", Op: Op{Kind: OpWriteFile, Path: "target.txt", Create: true}},
			{ID: "write", After: []string{"seed"}, Op: Op{Kind: OpWriteFile, Path: "target.txt"}},
			{ID: "rename", After: []string{"seed"}, Op: Op{Kind: OpRename, Path: "target.txt", NewPath: "moved.txt"}},
			{ID: "sync", After: []string{"write", "rename"}, Op: Op{Kind: OpFsync}},
		},
	}

	// Write succeeded (errno 0) with updated bytes -> valid.
	if err := verifyWriteRenameDAGResult(dag, DAGResult{
		Results:  map[string]int{"seed": 0, "write": 0, "rename": 0, "sync": 0},
		Snapshot: movedFileSnapshot(updHash),
	}, initHash, updHash); err != nil {
		t.Fatalf("valid write=0+updHash rejected: %v", err)
	}
	// Write lost race (ENOENT) with initial bytes -> valid.
	if err := verifyWriteRenameDAGResult(dag, DAGResult{
		Results:  map[string]int{"seed": 0, "write": int(unix.ENOENT), "rename": 0, "sync": 0},
		Snapshot: movedFileSnapshot(initHash),
	}, initHash, updHash); err != nil {
		t.Fatalf("valid write=ENOENT+initHash rejected: %v", err)
	}
	// Write acknowledged success (errno 0) without updating bytes -> must fail.
	if err := verifyWriteRenameDAGResult(dag, DAGResult{
		Results:  map[string]int{"seed": 0, "write": 0, "rename": 0, "sync": 0},
		Snapshot: movedFileSnapshot(initHash),
	}, initHash, updHash); err == nil {
		t.Fatalf("expected silent write drop (write=0 with initHash) to fail")
	}
	// Deterministic node failure (rename=EIO) -> must fail.
	if err := verifyWriteRenameDAGResult(dag, DAGResult{
		Results:  map[string]int{"seed": 0, "write": 0, "rename": int(unix.EIO), "sync": 0},
		Snapshot: movedFileSnapshot(updHash),
	}, initHash, updHash); err == nil {
		t.Fatalf("expected rename=EIO to fail")
	}

	// Parallel fuzz verification: all worker ops returning EIO must fail even
	// when the anchor succeeds.
	fuzzDAG, anchorHash := GenerateRandomDAG(11, 4, 12, CapRead|CapExtentWrite|CapTruncateOrphan|CapNamespace|CapJBD2Commit)
	anchorSnap := &TreeSnapshot{
		Entries: map[string]EntrySnapshot{
			"dag_anchor.txt": {Type: "reg", Mode: 0o644, Size: 26, Nlink: 1, SHA256: anchorHash},
		},
	}
	allEIO := make(map[string]int, len(fuzzDAG.Nodes))
	allOK := make(map[string]int, len(fuzzDAG.Nodes))
	for _, n := range fuzzDAG.Nodes {
		if strings.HasPrefix(n.ID, "init_") || strings.HasPrefix(n.ID, "anchor_") || n.ID == "root_fsync" {
			allEIO[n.ID] = 0
		} else {
			allEIO[n.ID] = int(unix.EIO)
		}
		allOK[n.ID] = 0
	}
	if err := verifyParallelFuzzDAGResult(fuzzDAG, DAGResult{Results: allEIO, Snapshot: anchorSnap}, anchorHash); err == nil {
		t.Fatalf("expected all-EIO parallel fuzz workers to fail")
	}
	if err := verifyParallelFuzzDAGResult(fuzzDAG, DAGResult{Results: allOK, Snapshot: anchorSnap}, anchorHash); err != nil {
		t.Fatalf("expected clean parallel fuzz results to pass, got: %v", err)
	}
	for _, n := range fuzzDAG.Nodes {
		if n.Op.Kind == OpWriteFile && n.Op.Create && strings.HasPrefix(n.ID, "w") {
			allOK[n.ID] = int(unix.EEXIST)
		}
	}
	if err := verifyParallelFuzzDAGResult(fuzzDAG, DAGResult{Results: allOK, Snapshot: anchorSnap}, anchorHash); err == nil {
		t.Fatal("accepted EEXIST for non-exclusive worker writes")
	}
	for id := range allOK {
		allOK[id] = 0
	}
	delete(allOK, "w0_op0")
	if err := verifyParallelFuzzDAGResult(fuzzDAG, DAGResult{Results: allOK, Snapshot: anchorSnap}, anchorHash); err == nil {
		t.Fatalf("expected missing worker node result to fail")
	}
}

func TestJournalOpResults(t *testing.T) {
	w := buildJournalFuzzOps(7, 10, CapNamespace|CapRead|CapExtentWrite)
	n := len(w.ops)
	want := []Op{
		{Kind: OpWriteFile, Path: "fuzz_anchor.txt"},
		{Kind: OpFsync, Path: "fuzz_anchor.txt"},
		{Kind: OpFsync, Path: "d0"},
		{Kind: OpFsync, Path: "d1"},
		{Kind: OpFsync, Path: ""},
	}
	if n-w.anchorStart != len(want) {
		t.Fatalf("got %d durability operations, want %d", n-w.anchorStart, len(want))
	}
	for i, op := range w.ops[w.anchorStart:] {
		if op.Kind != want[i].Kind || op.Path != want[i].Path {
			t.Errorf("durability op %d = %s %q, want %s %q", i, op.Kind, op.Path, want[i].Kind, want[i].Path)
		}
	}
	var res ExecResult
	for i := range w.ops {
		res.Results = append(res.Results, OpResult{Index: i})
	}
	res.Results[0].Errno = int(unix.ENOENT)
	if err := res.checkOpResults(n, 0); err == nil {
		t.Error("fixed workload accepted a failed operation")
	}
	if err := res.checkOpResults(n, w.anchorStart); err != nil {
		t.Fatalf("random prefix error rejected: %v", err)
	}
	for i := w.anchorStart; i < n; i++ {
		res.Results[i].Errno = int(unix.EIO)
		if err := res.checkOpResults(n, w.anchorStart); err == nil {
			t.Errorf("accepted failure of %s %q", w.ops[i].Kind, w.ops[i].Path)
		}
		res.Results[i].Errno = 0
	}
	res.Results[n-1].Index = n - 2
	if err := res.checkOpResults(n, w.anchorStart); err == nil {
		t.Error("accepted duplicate result index")
	}
	res.Results = res.Results[:n-1]
	if err := res.checkOpResults(n, w.anchorStart); err == nil {
		t.Error("accepted missing final fsync result")
	}
}

func TestParallelFuzzErrno(t *testing.T) {
	for _, tc := range []struct {
		op      Op
		errno   unix.Errno
		allowed bool
	}{
		{Op{Kind: OpWriteFile, Create: true}, unix.ENOENT, false},
		{Op{Kind: OpWriteFile}, unix.ENOENT, true},
		{Op{Kind: OpReadFile}, unix.ENOENT, true},
		{Op{Kind: OpReadFile}, unix.EEXIST, false},
		{Op{Kind: OpLink}, unix.EEXIST, true},
		{Op{Kind: OpRename}, unix.EEXIST, false},
		{Op{Kind: OpRename, Flags: unix.RENAME_NOREPLACE}, unix.EEXIST, true},
		{Op{Kind: OpRename}, unix.EXDEV, false},
		{Op{Kind: OpFsync}, unix.ENOENT, false},
	} {
		if got := isAllowedParallelFuzzErrno(tc.op, int(tc.errno)); got != tc.allowed {
			t.Errorf("isAllowedParallelFuzzErrno(%+v, %v) = %t, want %t", tc.op, tc.errno, got, tc.allowed)
		}
	}
}

func TestCorruptionGeometry(t *testing.T) {
	for _, tc := range []struct {
		name      string
		opts      MkfsOptions
		gdtOffset int64
	}{
		{"1KiB", MkfsOptions{BlockSize: 1024}, 2048},
		{"1KiB_bigalloc", MkfsOptions{BlockSize: 1024, Features: append(DefaultMkfsFeatures(), "bigalloc")}, 2048},
		{"2KiB", MkfsOptions{BlockSize: 2048}, 2048},
		{"4KiB", MkfsOptions{BlockSize: 4096}, 4096},
	} {
		path := filepath.Join(t.TempDir(), "base.ext4")
		r := SuiteRunner{FSParams: tc.opts}
		r.mkfs(t, path, 8<<20)
		image, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		size := int64(tc.opts.BlockSize)
		want := map[string]int64{"random_noise_gdt": tc.gdtOffset, "random_noise_block": 32 * size}
		for _, c := range r.corruptCases(t, image) {
			off, ok := want[c.name]
			if !ok {
				continue
			}
			delete(want, c.name)
			end := off + size
			if !bytes.Equal(c.data[:off], image[:off]) || !bytes.Equal(c.data[end:], image[end:]) {
				t.Errorf("%s: %s changed bytes outside [%d, %d)", tc.name, c.name, off, end)
			}
			for pos := off; pos < end; pos += 512 {
				if bytes.Equal(c.data[pos:pos+512], image[pos:pos+512]) {
					t.Errorf("%s: %s left the sector at %d untouched", tc.name, c.name, pos)
				}
			}
		}
		for name := range want {
			t.Errorf("%s: missing corruption case %s", tc.name, name)
		}
	}
}

type blockSizeSensitiveBackend struct {
	name           string
	divergeOn1KiB  bool
	seenBlockSizes []uint32
}

func (b *blockSizeSensitiveBackend) Name() string { return b.name }
func (b *blockSizeSensitiveBackend) Caps() Capability {
	return CapFormat | CapRead | CapExtentWrite | CapNamespace
}
func (b *blockSizeSensitiveBackend) Format(_ *testing.T, _ string, _ uint64) error {
	return nil
}
func (b *blockSizeSensitiveBackend) Snapshot(_ *testing.T, _ string, _ MountOptions) (*TreeSnapshot, error) {
	return &TreeSnapshot{Entries: map[string]EntrySnapshot{}}, nil
}
func (b *blockSizeSensitiveBackend) ExecOps(_ *testing.T, imgPath string, _ MountOptions, ops []Op) (ExecResult, error) {
	raw, err := os.ReadFile(imgPath)
	if err != nil {
		return ExecResult{}, err
	}
	logBS := binary.LittleEndian.Uint32(raw[ext4abi.SuperBlockOffset+0x18:])
	bs := uint32(1024) << logBS
	b.seenBlockSizes = append(b.seenBlockSizes, bs)

	res := ExecResult{
		Results:  make([]OpResult, len(ops)),
		Snapshot: &TreeSnapshot{Entries: map[string]EntrySnapshot{}},
	}
	for i, op := range ops {
		errno := 0
		if b.divergeOn1KiB && bs == 1024 && op.Kind == OpWriteFile && op.Path == "trigger_1k" {
			errno = int(unix.EIO)
		}
		res.Results[i] = OpResult{Index: i, Errno: errno}
	}
	return res, nil
}

func TestDiffShrinkPredRespectsFSParams(t *testing.T) {
	oracle := &blockSizeSensitiveBackend{name: "oracle", divergeOn1KiB: false}
	impl := &blockSizeSensitiveBackend{name: "impl", divergeOn1KiB: true}
	runner := &SuiteRunner{
		Impl:     impl,
		Oracle:   oracle,
		FSParams: MkfsOptions{BlockSize: 1024},
	}
	ops := []Op{
		{Kind: OpMkdir, Path: "d0", Mode: 0o755},
		{Kind: OpWriteFile, Path: "ok.txt", Data: []byte("ok"), Create: true},
		{Kind: OpWriteFile, Path: "trigger_1k", Data: []byte("boom"), Create: true},
		{Kind: OpUnlink, Path: "ok.txt"},
	}
	minimal := ShrinkOps(ops, &diffShrinkPred{t: t, runner: runner})
	if len(minimal) != 1 || minimal[0].Path != "trigger_1k" {
		t.Fatalf("ShrinkOps with 1 KiB FSParams produced %+v, want single trigger_1k op", minimal)
	}
	if len(impl.seenBlockSizes) == 0 {
		t.Fatalf("expected shrinker to invoke backend")
	}
	for i, bs := range impl.seenBlockSizes {
		if bs != 1024 {
			t.Fatalf("shrink invocation %d formatted image with block size %d, want 1024", i, bs)
		}
	}
}

func TestDiffSnapshotsPreservesEmptySparseExtents(t *testing.T) {
	zeroHash := sha256Hex(make([]byte, 4096))
	holeSnap := &TreeSnapshot{
		ExtentsSupported: true,
		Entries: map[string]EntrySnapshot{
			"f.bin": {Type: "reg", Mode: 0o644, Size: 4096, Nlink: 1, SHA256: zeroHash, DataExtents: nil},
		},
	}
	allocZeroSnap := &TreeSnapshot{
		ExtentsSupported: true,
		Entries: map[string]EntrySnapshot{
			"f.bin": {Type: "reg", Mode: 0o644, Size: 4096, Nlink: 1, SHA256: zeroHash, DataExtents: []ExtentRange{{Offset: 0, Length: 4096}}},
		},
	}
	if diff := DiffSnapshots(holeSnap, allocZeroSnap); diff == "" {
		t.Fatalf("DiffSnapshots failed to distinguish 4 KiB sparse hole from 4 KiB allocated zeroes when ExtentsSupported=true")
	}
	if diff := DiffSnapshotsExact(holeSnap, allocZeroSnap, false); diff == "" {
		t.Fatalf("DiffSnapshotsExact failed to distinguish 4 KiB sparse hole from 4 KiB allocated zeroes when ExtentsSupported=true")
	}
	unsupportedSnap := &TreeSnapshot{
		ExtentsSupported: false,
		Entries: map[string]EntrySnapshot{
			"f.bin": {Type: "reg", Mode: 0o644, Size: 4096, Nlink: 1, SHA256: zeroHash, DataExtents: nil},
		},
	}
	if diff := DiffSnapshots(allocZeroSnap, unsupportedSnap); diff != "" {
		t.Fatalf("DiffSnapshots should still strip extents when one side has ExtentsSupported=false, got:\n%s", diff)
	}

	overlay := &TreeSnapshot{ExtentsSupported: true, Entries: map[string]EntrySnapshot{"work/f.bin": holeSnap.Entries["f.bin"]}}
	subtree := extractSubtree(overlay, "work/")
	if !subtree.ExtentsSupported {
		t.Error("overlay extraction lost extent support")
	}
	if diff := DiffSnapshotsExact(holeSnap, subtree, true); diff != "" {
		t.Errorf("extracted subtree mismatch (-want +got):\n%s", diff)
	}
	for _, wrapped := range []bool{false, true} {
		r := SuiteRunner{OverlayWrapped: wrapped}
		if r.diffSnapshots(holeSnap, allocZeroSnap) == "" {
			t.Errorf("overlay=%t: diffSnapshots missed sparse hole vs written zeroes", wrapped)
		}
		if r.diffResults(ExecResult{Snapshot: holeSnap}, ExecResult{Snapshot: allocZeroSnap}) == "" {
			t.Errorf("overlay=%t: diffResults missed sparse hole vs written zeroes", wrapped)
		}
		if diff := r.diffResults(ExecResult{Snapshot: unsupportedSnap}, ExecResult{Snapshot: allocZeroSnap}); diff != "" {
			t.Errorf("overlay=%t: compared unsupported extents: %s", wrapped, diff)
		}
	}

	// End-to-end SnapshotDir check when the host temp filesystem supports SEEK_DATA.
	holeDir := t.TempDir()
	fHole, err := os.Create(filepath.Join(holeDir, "f.bin"))
	if err != nil {
		t.Fatalf("create hole file: %v", err)
	}
	if err := fHole.Truncate(4096); err != nil {
		_ = fHole.Close()
		t.Fatalf("truncate hole file: %v", err)
	}
	_ = fHole.Close()

	zeroDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(zeroDir, "f.bin"), make([]byte, 4096), 0o644); err != nil {
		t.Fatalf("write zero file: %v", err)
	}

	gotHole, err := SnapshotDir(holeDir)
	if err != nil {
		t.Fatalf("SnapshotDir(holeDir): %v", err)
	}
	gotZero, err := SnapshotDir(zeroDir)
	if err != nil {
		t.Fatalf("SnapshotDir(zeroDir): %v", err)
	}
	if gotHole.ExtentsSupported && gotZero.ExtentsSupported {
		if diff := DiffSnapshots(gotHole, gotZero); diff == "" {
			t.Fatalf("SnapshotDir + DiffSnapshots returned empty diff for 4 KiB hole vs 4 KiB written zeroes")
		}
	}
}

func TestCrashPredicatesValidateStates(t *testing.T) {
	goodData := bytes.Repeat([]byte{0xBB}, 4096)
	staleData := bytes.Repeat([]byte{0xAA}, 4096)
	goodHash := sha256Hex(goodData)
	staleHash := sha256Hex(staleData)

	ordered := &orderedNewFilePred{
		path:     "new.bin",
		wantHash: goodHash,
		wantSize: 4096,
	}
	// Absent, zero-length, and exact-hash states must pass.
	if err := ordered.Check(&TreeSnapshot{Entries: map[string]EntrySnapshot{}}); err != nil {
		t.Fatalf("absent file should satisfy orderedNewFilePred: %v", err)
	}
	if err := ordered.Check(&TreeSnapshot{Entries: map[string]EntrySnapshot{
		"new.bin": {Type: "reg", Size: 0},
	}}); err != nil {
		t.Fatalf("zero-length file should satisfy orderedNewFilePred: %v", err)
	}
	if err := ordered.Check(&TreeSnapshot{Entries: map[string]EntrySnapshot{
		"new.bin": {Type: "reg", Size: 4096, SHA256: goodHash},
	}}); err != nil {
		t.Fatalf("matching file should satisfy orderedNewFilePred: %v", err)
	}
	// Stale data with non-zero length must fail.
	if err := ordered.Check(&TreeSnapshot{Entries: map[string]EntrySnapshot{
		"new.bin": {Type: "reg", Size: 4096, SHA256: staleHash},
	}}); err == nil {
		t.Fatalf("stale data should fail orderedNewFilePred")
	}
}

func TestAtomicRenameCrashPredicates(t *testing.T) {
	steps := buildAtomicRenameScenario().Steps
	cuts := []int{3, 7}
	epochs := []int{1, 3}
	v1 := EntrySnapshot{Type: "reg", SHA256: sha256Hex([]byte("must-survive-v1"))}
	v2 := EntrySnapshot{Type: "reg", SHA256: sha256Hex([]byte("must-survive-v2"))}
	for _, tc := range []struct {
		name             string
		pred             StatePredicate
		allowV1, allowV2 bool
	}{
		{"prefix at first marker", prefixPredicate(steps, cuts, 3), true, false},
		{"prefix between markers", prefixPredicate(steps, cuts, 5), true, true},
		{"prefix at final marker", prefixPredicate(steps, cuts, 7), false, true},
		{"first epoch mask 0", reorderedPredicate(steps, epochs, 1, 0), true, false},
		{"first epoch mask 1", reorderedPredicate(steps, epochs, 1, 1), true, true},
		{"final epoch mask 0", reorderedPredicate(steps, epochs, 3, 0), false, true},
	} {
		if tc.pred == nil {
			t.Fatalf("%s: got nil predicate, want a durability check", tc.name)
		}
		for _, state := range []struct {
			name    string
			entries map[string]EntrySnapshot
			allowed bool
		}{
			{"v1", map[string]EntrySnapshot{"durable.txt": v1}, tc.allowV1},
			{"v2", map[string]EntrySnapshot{"durable.txt": v2}, tc.allowV2},
			{"wrong type", map[string]EntrySnapshot{"durable.txt": {Type: "dir", SHA256: v2.SHA256}}, false},
			{"missing", nil, false},
			{"wrong hash", map[string]EntrySnapshot{"durable.txt": {Type: "reg", SHA256: "other"}}, false},
		} {
			err := tc.pred.Check(&TreeSnapshot{Entries: state.entries})
			if (err == nil) != state.allowed {
				t.Errorf("%s: Check(%s) = %v, want allowed = %t", tc.name, state.name, err, state.allowed)
			}
		}
	}
	leftover := &TreeSnapshot{Entries: map[string]EntrySnapshot{"durable.txt": v2, "tmp.txt": v2}}
	if err := steps[1].RequiredAt.Check(leftover); err == nil {
		t.Error("final rename check accepted v2 with tmp.txt still present")
	}
}
