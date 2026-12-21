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
	args, out, err := formatWithMkfs(wrapper, imgPath, nil)
	if err != nil {
		t.Fatalf("formatWithMkfs fallback %v failed: %v\n%s", args, err, string(out))
	}
	RunE2fsck(t, imgPath)
	// Second call must hit the cached fallback without retrying ^orphan_file.
	args2, out2, err := formatWithMkfs(wrapper, imgPath, nil)
	if err != nil {
		t.Fatalf("formatWithMkfs cached %v failed: %v\n%s", args2, err, string(out2))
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
