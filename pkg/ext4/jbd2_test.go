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

package ext4

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// crashRecordingDevice is an in-memory BlockDevice that records a full disk
// snapshot after every WriteAt call so tests can simulate sudden SIGKILL /
// power loss at every single I/O boundary.
type crashRecordingDevice struct {
	data      []byte
	recording bool
	snapshots [][]byte
}

func newCrashRecordingDevice(initial []byte) *crashRecordingDevice {
	cp := make([]byte, len(initial))
	copy(cp, initial)
	return &crashRecordingDevice{data: cp}
}

func (d *crashRecordingDevice) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= int64(len(d.data)) {
		return 0, io.EOF
	}
	n := copy(p, d.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (d *crashRecordingDevice) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 || off+int64(len(p)) > int64(len(d.data)) {
		return 0, io.ErrShortWrite
	}
	n := copy(d.data[off:], p)
	if d.recording {
		snap := make([]byte, len(d.data))
		copy(snap, d.data)
		d.snapshots = append(d.snapshots, snap)
	}
	return n, nil
}

func (d *crashRecordingDevice) Sync() error  { return nil }
func (d *crashRecordingDevice) Size() int64  { return int64(len(d.data)) }
func (d *crashRecordingDevice) Close() error { return nil }

func TestJBD2CommittedUncheckpointedReplayByBothGVisorAndE2fsck(t *testing.T) {
	imgPath := makeExt4Image(t, "16M", "-b", "4096")
	rawInit, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	dev := newCrashRecordingDevice(rawInit)
	img, err := Open(dev, false)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	now := time.Now().Truncate(time.Second)

	upper, _, err := img.CreateDir(ext4abi.RootIno, "upper", 0755, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateDir(upper): %v", err)
	}
	if err := img.SetXattr(upper.Ino, "trusted.overlay.opaque", "y", 0, now); err != nil {
		t.Fatalf("SetXattr(opaque): %v", err)
	}
	wh, _, err := img.CreateNode(upper.Ino, "whiteout_file", linux.S_IFCHR, 0, 0, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateNode(whiteout): %v", err)
	}
	f, _, err := img.CreateRegularFile(upper.Ino, "draft.txt", 0644, 1000, 1000, now)
	if err != nil {
		t.Fatalf("CreateRegularFile: %v", err)
	}
	payload := []byte("durable-through-jbd2-crash-recovery")
	if _, err := img.WriteData(f.Ino, 0, payload, now); err != nil {
		t.Fatalf("WriteData: %v", err)
	}
	// Create & remove a subdirectory to exercise JBD2 Revoke block emission.
	if _, _, err := img.CreateDir(upper.Ino, "ephemeral_dir", 0755, 0, 0, now); err != nil {
		t.Fatalf("CreateDir(ephemeral_dir): %v", err)
	}
	if _, _, err := img.RemoveDir(upper.Ino, "ephemeral_dir", true, now); err != nil {
		t.Fatalf("RemoveDir(ephemeral_dir): %v", err)
	}
	if _, _, err := img.Rename(upper.Ino, "draft.txt", upper.Ino, "final.txt", true, now); err != nil {
		t.Fatalf("Rename: %v", err)
	}

	// Simulate sudden SIGKILL: snapshot raw device bytes WITHOUT Close() or Sync()!
	crashedBytes := make([]byte, len(dev.data))
	copy(crashedBytes, dev.data)

	replay := jbd2CrashReplayCase{
		crashedBytes: crashedBytes,
		whiteoutIno:  wh.Ino,
		payload:      payload,
	}
	// Path A: Replay using our own pkg/ext4 JBD2 recovery, then verify with e2fsck -fn.
	t.Run("gvisor_jbd2_replay", replay.runGVisorReplay)

	// Path B: Replay OUR JBD2 journal using HOST e2fsprogs (e2fsck -E journal_only + e2fsck -fn)!
	// This proves byte-for-byte Linux JBD2 CSUM_V3 format compatibility.
	t.Run("host_e2fsck_jbd2_replay", replay.runHostE2fsckReplay)
}

type jbd2CrashReplayCase struct {
	crashedBytes []byte
	whiteoutIno  uint32
	payload      []byte
}

func (c jbd2CrashReplayCase) verifyRecovered(t *testing.T, recovered *Image) {
	t.Helper()
	uEnt, err := recovered.Lookup(ext4abi.RootIno, "upper")
	if err != nil {
		t.Fatalf("Lookup(upper) after recovery: %v", err)
	}
	if val, err := recovered.GetXattr(uEnt.Ino, "trusted.overlay.opaque"); err != nil || val != "y" {
		t.Fatalf("GetXattr(opaque) = (%q, %v), want (\"y\", nil)", val, err)
	}
	whEnt, err := recovered.Lookup(uEnt.Ino, "whiteout_file")
	if err != nil {
		t.Fatalf("Lookup(whiteout_file): %v", err)
	}
	whIno, err := recovered.ReadInode(whEnt.Ino)
	if err != nil {
		t.Fatalf("ReadInode(whiteout): %v", err)
	}
	if whIno.FileType() != linux.S_IFCHR || whIno.Ino != c.whiteoutIno {
		t.Fatalf("whiteout mode=0x%x ino=%d", whIno.Mode, whIno.Ino)
	}
	if maj, min := DecodeDev(whIno); maj != 0 || min != 0 {
		t.Fatalf("whiteout dev=(%d,%d), want (0,0)", maj, min)
	}
	if _, err := recovered.Lookup(uEnt.Ino, "ephemeral_dir"); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("ephemeral_dir should not exist after recovery: %v", err)
	}
	if _, err := recovered.Lookup(uEnt.Ino, "draft.txt"); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("draft.txt should have been renamed: %v", err)
	}
	fEnt, err := recovered.Lookup(uEnt.Ino, "final.txt")
	if err != nil {
		t.Fatalf("Lookup(final.txt): %v", err)
	}
	buf := make([]byte, len(c.payload))
	if n, err := recovered.ReadData(fEnt.Ino, 0, buf); err != nil || n != len(c.payload) || !bytes.Equal(buf, c.payload) {
		t.Fatalf("ReadData(final.txt) = (%q, %v), want %q", buf[:n], err, c.payload)
	}
}

func (c jbd2CrashReplayCase) runGVisorReplay(t *testing.T) {
	pathA := filepath.Join(t.TempDir(), "crashed_a.ext4")
	if err := os.WriteFile(pathA, c.crashedBytes, 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	rec := openImageFile(t, pathA, false)
	if rec.ReplayedTransactions() < 7 {
		t.Fatalf("ReplayedTransactions() = %d, want >= 7", rec.ReplayedTransactions())
	}
	c.verifyRecovered(t, rec)
	if err := rec.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	runE2fsck(t, pathA)
}

func (c jbd2CrashReplayCase) runHostE2fsckReplay(t *testing.T) {
	pathB := filepath.Join(t.TempDir(), "crashed_b.ext4")
	if err := os.WriteFile(pathB, c.crashedBytes, 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	fsck := findTool(t, "e2fsck")
	// Replay only the journal using e2fsprogs, without fixing any fs errors.
	cmd := exec.Command(fsck, "-p", "-E", "journal_only", pathB)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("e2fsck journal_only replay of our JBD2 log failed: %v\n%s", err, out)
	}
	// Now verify the resulting filesystem is 100% clean with zero repairs!
	runE2fsck(t, pathB)

	rec := openImageFile(t, pathB, true)
	defer rec.Close()
	c.verifyRecovered(t, rec)
}

func TestJBD2CrashAtEverySingleWrite(t *testing.T) {
	imgPath := makeExt4Image(t, "16M", "-b", "4096")
	rawInit, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	dev := newCrashRecordingDevice(rawInit)
	img, err := Open(dev, false)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	now := time.Now().Truncate(time.Second)
	dev.recording = true

	// Run 4 atomic operations while recording a disk snapshot after EVERY WriteAt.
	d, _, err := img.CreateDir(ext4abi.RootIno, "layer", 0755, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateDir: %v", err)
	}
	if err := img.SetXattr(d.Ino, "trusted.overlay.opaque", "y", 0, now); err != nil {
		t.Fatalf("SetXattr: %v", err)
	}
	f, _, err := img.CreateRegularFile(d.Ino, "a.txt", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile: %v", err)
	}
	if _, err := img.WriteData(f.Ino, 0, []byte("atomic-payload"), now); err != nil {
		t.Fatalf("WriteData: %v", err)
	}
	if _, _, err := img.Rename(d.Ino, "a.txt", d.Ino, "b.txt", true, now); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	// Also record checkpoint write cuts.
	if err := img.Sync(); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	dev.recording = false

	if len(dev.snapshots) < 20 {
		t.Fatalf("expected >= 20 write snapshots, got %d", len(dev.snapshots))
	}
	t.Logf("Validating JBD2 crash recovery at all %d individual WriteAt cut points", len(dev.snapshots))

	tmpFile := filepath.Join(t.TempDir(), "cut.ext4")
	for idx, snap := range dev.snapshots {
		if err := os.WriteFile(tmpFile, snap, 0644); err != nil {
			t.Fatalf("cut %d WriteFile: %v", idx, err)
		}
		rec := openImageFile(t, tmpFile, false)
		// Verify no torn state: if b.txt exists, a.txt must NOT exist and content must match.
		if lEnt, err := rec.Lookup(ext4abi.RootIno, "layer"); err == nil {
			_, aErr := rec.Lookup(lEnt.Ino, "a.txt")
			bEnt, bErr := rec.Lookup(lEnt.Ino, "b.txt")
			if aErr == nil && bErr == nil {
				t.Fatalf("cut %d: torn rename — both a.txt and b.txt exist!", idx)
			}
			if bErr == nil {
				buf := make([]byte, 14)
				if n, err := rec.ReadData(bEnt.Ino, 0, buf); err != nil || string(buf[:n]) != "atomic-payload" {
					t.Fatalf("cut %d: b.txt data corrupted (%q, %v)", idx, buf[:n], err)
				}
			}
		}
		if err := rec.Close(); err != nil {
			t.Fatalf("cut %d Close: %v", idx, err)
		}
		runE2fsck(t, tmpFile)
	}
}

func TestOrphanInodeCrashRecoveryByBothGVisorAndE2fsck(t *testing.T) {
	imgPath := makeExt4Image(t, "16M", "-b", "4096")
	rawInit, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	dev := newCrashRecordingDevice(rawInit)
	img, err := OpenWithOptions(dev, OpenOptions{
		CommitMode: CommitModePerOp,
		SyncMode:   SyncModeNoFsync,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	baseSB := img.SuperBlock()
	now := time.Now().Truncate(time.Second)

	// Create two files, write data to both, then unlink both with freeIfZero=false
	// (simulating open-unlinked files when SIGKILL strikes).
	f1, _, err := img.CreateRegularFile(ext4abi.RootIno, "orphan1.bin", 0600, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile(orphan1): %v", err)
	}
	if _, err := img.WriteData(f1.Ino, 0, bytes.Repeat([]byte("A"), 128*1024), now); err != nil {
		t.Fatalf("WriteData(orphan1): %v", err)
	}
	f2, _, err := img.CreateRegularFile(ext4abi.RootIno, "orphan2.bin", 0600, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile(orphan2): %v", err)
	}
	if _, err := img.WriteData(f2.Ino, 0, bytes.Repeat([]byte("B"), 64*1024), now); err != nil {
		t.Fatalf("WriteData(orphan2): %v", err)
	}

	if _, rem, _, err := img.Unlink(ext4abi.RootIno, "orphan1.bin", false /* freeIfZero */, now); err != nil || rem != 0 {
		t.Fatalf("Unlink(orphan1): rem=%d err=%v", rem, err)
	}
	if _, rem, _, err := img.Unlink(ext4abi.RootIno, "orphan2.bin", false /* freeIfZero */, now); err != nil || rem != 0 {
		t.Fatalf("Unlink(orphan2): rem=%d err=%v", rem, err)
	}

	// Simulate sudden SIGKILL while both unlinked files are still open (FreeInode never called!).
	crashed := make([]byte, len(dev.data))
	copy(crashed, dev.data)

	oc := orphanRecoveryCase{
		crashed:         crashed,
		freeInodesCount: baseSB.FreeInodesCount,
		freeBlocksCount: baseSB.FreeBlocksCount,
	}
	// Path A: Our ext4.Open replays JBD2 AND walks s_last_orphan to reclaim all blocks & inodes.
	t.Run("gvisor_orphan_recovery", oc.runGVisorRecovery)

	// Path B: Host e2fsck -p replays our JBD2 journal + clears our s_last_orphan list natively.
	t.Run("host_e2fsck_orphan_recovery", oc.runHostE2fsckRecovery)
}

type orphanRecoveryCase struct {
	crashed         []byte
	freeInodesCount uint32
	freeBlocksCount uint64
}

func (c orphanRecoveryCase) runGVisorRecovery(t *testing.T) {
	pathA := filepath.Join(t.TempDir(), "orphan_a.ext4")
	if err := os.WriteFile(pathA, c.crashed, 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	rec := openImageFile(t, pathA, false)
	if rec.RecoveredOrphans() != 2 {
		t.Fatalf("RecoveredOrphans() = %d, want 2", rec.RecoveredOrphans())
	}
	afterSB := rec.SuperBlock()
	if afterSB.LastOrphan != 0 {
		t.Fatalf("LastOrphan = %d after recovery, want 0", afterSB.LastOrphan)
	}
	if afterSB.FreeInodesCount != c.freeInodesCount {
		t.Fatalf("FreeInodesCount = %d, want %d (leaked inodes!)", afterSB.FreeInodesCount, c.freeInodesCount)
	}
	if afterSB.FreeBlocksCount != c.freeBlocksCount {
		t.Fatalf("FreeBlocksCount = %d, want %d (leaked blocks!)", afterSB.FreeBlocksCount, c.freeBlocksCount)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	runE2fsck(t, pathA)
}

func (c orphanRecoveryCase) runHostE2fsckRecovery(t *testing.T) {
	pathB := filepath.Join(t.TempDir(), "orphan_b.ext4")
	if err := os.WriteFile(pathB, c.crashed, 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	fsck := findTool(t, "e2fsck")
	cmd := exec.Command(fsck, "-p", pathB)
	out, err := cmd.CombinedOutput()
	// e2fsck exits with 0 (clean) or 1 (errors/orphans cleanly repaired).
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.ExitCode() != 1 {
			t.Fatalf("e2fsck -p failed on crashed orphan image: %v\n%s", err, out)
		}
	}
	if !bytes.Contains(out, []byte("Clearing orphaned inode")) {
		t.Fatalf("expected e2fsck -p to clear our s_last_orphan entries, got:\n%s", out)
	}
	runE2fsck(t, pathB)

	rec := openImageFile(t, pathB, true)
	defer rec.Close()
	afterSB := rec.SuperBlock()
	if afterSB.FreeInodesCount != c.freeInodesCount || afterSB.FreeBlocksCount != c.freeBlocksCount {
		t.Fatalf("post-e2fsck counts mismatch: freeInodes=%d (want %d) freeBlocks=%d (want %d)",
			afterSB.FreeInodesCount, c.freeInodesCount, afterSB.FreeBlocksCount, c.freeBlocksCount)
	}
}

func TestCompoundBatchedJBD2AndRingWrapAround(t *testing.T) {
	imgPath := makeExt4Image(t, "32M", "-b", "4096")
	rawInit, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	dev := newCrashRecordingDevice(rawInit)
	img, err := OpenWithOptions(dev, OpenOptions{
		CommitMode:        CommitModeBatched,
		SyncMode:          SyncModeNoFsync,
		MaxBatchBlocks:    24,
		BufferCacheBlocks: 64, // intentionally small to exercise LRU eviction
	})
	if err != nil {
		t.Fatalf("OpenWithOptions: %v", err)
	}
	now := time.Now().Truncate(time.Second)

	dir, _, err := img.CreateDir(ext4abi.RootIno, "batch", 0755, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateDir: %v", err)
	}
	payload := bytes.Repeat([]byte("batched-jbd2!"), 300) // ~3.9 KiB

	// Perform 500 operations (250 creates + 250 writes) in compound batched mode.
	for i := 0; i < 250; i++ {
		name := fmt.Sprintf("f%03d", i)
		f, _, err := img.CreateRegularFile(dir.Ino, name, 0644, 0, 0, now)
		if err != nil {
			t.Fatalf("CreateRegularFile(%d): %v", i, err)
		}
		if _, err := img.WriteData(f.Ino, 0, payload, now); err != nil {
			t.Fatalf("WriteData(%d): %v", i, err)
		}
	}
	// Commit final batch to journal (without checkpointing), then simulate crash.
	if err := img.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	st := img.Stats()
	t.Logf("250 create+write pairs (500 ops): commits=%d checkpoints=%d jblocks=%d cacheHits=%d cacheMisses=%d",
		st.CommitsTotal, st.CheckpointsTotal, st.JournalBlocksW, st.CacheHits, st.CacheMisses)
	if st.CommitsTotal >= 50 {
		t.Fatalf("expected heavy compound coalescing (<50 commits for 500 ops), got %d", st.CommitsTotal)
	}

	// Simulate sudden SIGKILL right after Commit().
	path := filepath.Join(t.TempDir(), "batched_crash.ext4")
	if err := os.WriteFile(path, dev.data, 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	rec := openImageFile(t, path, false)
	dEnt, err := rec.Lookup(ext4abi.RootIno, "batch")
	if err != nil {
		t.Fatalf("Lookup(batch): %v", err)
	}
	entries, err := rec.ReadDir(dEnt.Ino)
	if err != nil {
		t.Fatalf("ReadDir(batch): %v", err)
	}
	// 250 files + "." + ".." = 252 entries.
	if len(entries) != 252 {
		t.Fatalf("recovered %d entries, want 252", len(entries))
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	runE2fsck(t, path)
}

func TestJBD2RingWrapAroundReplay(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 16*1024*1024)
	rawInit, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	dev := newCrashRecordingDevice(rawInit)
	img, err := OpenWithOptions(dev, OpenOptions{
		CommitMode: CommitModePerOp,
		SyncMode:   SyncModeNoFsync,
	})
	if err != nil {
		t.Fatalf("OpenWithOptions: %v", err)
	}
	now := time.Now().Truncate(time.Second)

	// Position the journal cursor 3 blocks before maxLen so the next committed
	// transactions wrap across maxLen -> first without triggering a checkpoint.
	img.mu.Lock()
	if img.journal == nil {
		img.mu.Unlock()
		t.Fatalf("expected JBD2 journal")
	}
	startPos := img.journal.sb.maxLen - 3
	img.journal.nextBlock = startPos
	img.journal.sb.start = 0
	if err := img.journal.writeSuperblock(img); err != nil {
		img.mu.Unlock()
		t.Fatalf("writeSuperblock: %v", err)
	}
	img.mu.Unlock()

	for i := 0; i < 6; i++ {
		name := fmt.Sprintf("wrap-%d.txt", i)
		f, _, err := img.CreateRegularFile(ext4abi.RootIno, name, 0644, 0, 0, now)
		if err != nil {
			t.Fatalf("CreateRegularFile(%s): %v", name, err)
		}
		if _, err := img.WriteData(f.Ino, 0, []byte(fmt.Sprintf("payload-%d", i)), now); err != nil {
			t.Fatalf("WriteData(%s): %v", name, err)
		}
	}

	img.mu.Lock()
	jStart, jNext, jMax := img.journal.sb.start, img.journal.nextBlock, img.journal.sb.maxLen
	img.mu.Unlock()
	if !(jStart == startPos && jNext < jStart) {
		t.Fatalf("expected journal ring wrap-around (start=%d next=%d maxLen=%d)", jStart, jNext, jMax)
	}

	// Simulate sudden crash without Close() or checkpointing.
	crashed := append([]byte(nil), dev.data...)
	recDev := newCrashRecordingDevice(crashed)
	rec, err := OpenWithOptions(recDev, OpenOptions{CommitMode: CommitModePerOp, SyncMode: SyncModeNoFsync})
	if err != nil {
		t.Fatalf("OpenWithOptions(replay wrapped): %v", err)
	}
	for i := 0; i < 6; i++ {
		name := fmt.Sprintf("wrap-%d.txt", i)
		ent, err := rec.Lookup(ext4abi.RootIno, name)
		if err != nil {
			t.Fatalf("post-replay Lookup(%s): %v", name, err)
		}
		buf := make([]byte, 32)
		n, err := rec.ReadData(ent.Ino, 0, buf)
		if err != nil && err != io.EOF {
			t.Fatalf("post-replay ReadData(%s): %v", name, err)
		}
		want := fmt.Sprintf("payload-%d", i)
		if string(buf[:n]) != want {
			t.Fatalf("post-replay %s = %q, want %q", name, buf[:n], want)
		}
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("rec.Close: %v", err)
	}
	crashedPath := filepath.Join(t.TempDir(), "wrapped.ext4")
	if err := os.WriteFile(crashedPath, recDev.data, 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	runE2fsckOptional(t, crashedPath)
}

func TestUncommittedBlockReuseSafety(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 16*1024*1024)
	rawInit, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	dev := newCrashRecordingDevice(rawInit)
	img, err := OpenWithOptions(dev, OpenOptions{
		CommitMode:     CommitModeBatched,
		SyncMode:       SyncModeNoFsync,
		MaxBatchBlocks: 1024,
	})
	if err != nil {
		t.Fatalf("OpenWithOptions: %v", err)
	}
	now := time.Now().Truncate(time.Second)

	// Create and commit file A with known data.
	aPayload := bytes.Repeat([]byte("A"), 4096*4)
	fA, _, err := img.CreateRegularFile(ext4abi.RootIno, "a.bin", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile(a): %v", err)
	}
	if _, err := img.WriteData(fA.Ino, 0, aPayload, now); err != nil {
		t.Fatalf("WriteData(a): %v", err)
	}
	if err := img.Commit(); err != nil {
		t.Fatalf("Commit(a): %v", err)
	}

	// In a new UNCOMMITTED transaction, unlink A (freeing its blocks) and create B.
	// File B must NOT reuse A's freed blocks on disk before the freeing tx commits.
	if _, _, _, err := img.Unlink(ext4abi.RootIno, "a.bin", true, now); err != nil {
		t.Fatalf("Unlink(a): %v", err)
	}
	bPayload := bytes.Repeat([]byte("B"), 4096*4)
	fB, _, err := img.CreateRegularFile(ext4abi.RootIno, "b.bin", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile(b): %v", err)
	}
	if _, err := img.WriteData(fB.Ino, 0, bPayload, now); err != nil {
		t.Fatalf("WriteData(b): %v", err)
	}

	// Simulate crash BEFORE committing the unlink+B transaction.
	crashed := append([]byte(nil), dev.data...)
	rec, err := OpenWithOptions(newCrashRecordingDevice(crashed), OpenOptions{
		CommitMode: CommitModePerOp,
		SyncMode:   SyncModeNoFsync,
	})
	if err != nil {
		t.Fatalf("Open(replay): %v", err)
	}
	defer rec.Close()

	entA, err := rec.Lookup(ext4abi.RootIno, "a.bin")
	if err != nil {
		t.Fatalf("expected a.bin to survive uncommitted unlink: %v", err)
	}
	got := make([]byte, len(aPayload))
	n, err := rec.ReadData(entA.Ino, 0, got)
	if err != nil && err != io.EOF {
		t.Fatalf("ReadData(a): %v", err)
	}
	if n != len(aPayload) || !bytes.Equal(got, aPayload) {
		t.Fatalf("a.bin data was corrupted by premature block reuse before commit")
	}
}

func TestConcurrentShadowJBD2CommitAndCrashRecovery(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 32*1024*1024)
	f, err := os.OpenFile(imgPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	dev, err := NewFileDevice(f)
	if err != nil {
		f.Close()
		t.Fatalf("NewFileDevice: %v", err)
	}
	img, err := OpenWithOptions(dev, OpenOptions{
		CommitMode:     CommitModeBatched,
		SyncMode:       SyncModeNoFsync,
		MaxBatchBlocks: 16,
		CommitInterval: 2 * time.Millisecond,
	})
	if err != nil {
		dev.Close()
		t.Fatalf("OpenWithOptions: %v", err)
	}

	now := time.Now().Truncate(time.Second)
	dir, _, err := img.CreateDir(ext4abi.RootIno, "conc", 0755, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateDir: %v", err)
	}

	const workers = 4
	const perWorker = 40
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		worker := shadowCommitWorker{
			img:       img,
			dirIno:    dir.Ino,
			now:       now,
			id:        w,
			perWorker: perWorker,
			wg:        &wg,
			errCh:     errCh,
		}
		go worker.run()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	if err := img.Commit(); err != nil {
		t.Fatalf("final Commit: %v", err)
	}
	// Snapshot image before clean Close to verify JBD2 crash recovery.
	crashedBytes, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if err := img.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	runE2fsckOptional(t, imgPath)

	crashedPath := filepath.Join(t.TempDir(), "shadow_crash.ext4")
	if err := os.WriteFile(crashedPath, crashedBytes, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	rec := openImageFile(t, crashedPath, false)
	dEnt, err := rec.Lookup(ext4abi.RootIno, "conc")
	if err != nil {
		t.Fatalf("post-replay Lookup(conc): %v", err)
	}
	entries, err := rec.ReadDir(dEnt.Ino)
	if err != nil {
		t.Fatalf("post-replay ReadDir(conc): %v", err)
	}
	if len(entries) != workers*perWorker+2 {
		t.Fatalf("post-replay entries = %d, want %d", len(entries), workers*perWorker+2)
	}
	// Verify every recovered file's data=ordered payload survived replay intact.
	buf := make([]byte, 4096)
	for w := 0; w < workers; w++ {
		want := bytes.Repeat([]byte{byte('A' + w)}, 4096)
		for i := 0; i < perWorker; i++ {
			name := fmt.Sprintf("w%d-f%03d", w, i)
			ent, err := rec.Lookup(dEnt.Ino, name)
			if err != nil {
				t.Fatalf("post-replay Lookup(%s): %v", name, err)
			}
			n, err := rec.ReadData(ent.Ino, 0, buf)
			if err != nil || n != len(want) || !bytes.Equal(buf[:n], want) {
				t.Fatalf("post-replay ReadData(%s): n=%d err=%v contentMatch=%v", name, n, err, bytes.Equal(buf[:n], want))
			}
		}
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("rec.Close: %v", err)
	}
	runE2fsckOptional(t, crashedPath)
}

// faultBlockDevice wraps a BlockDevice with optional write failure injection.
type faultBlockDevice struct {
	BlockDevice
	failWrites atomic.Bool
}

func (d *faultBlockDevice) WriteAt(p []byte, off int64) (int, error) {
	if d.failWrites.Load() {
		return 0, linuxerr.EIO
	}
	return d.BlockDevice.WriteAt(p, off)
}

func TestClosePreservesIncompatRecoverOnCommitError(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 16*1024*1024)
	f, err := os.OpenFile(imgPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	baseDev, err := NewFileDevice(f)
	if err != nil {
		f.Close()
		t.Fatalf("NewFileDevice: %v", err)
	}
	fdev := &faultBlockDevice{BlockDevice: baseDev}
	img, err := OpenWithOptions(fdev, OpenOptions{
		CommitMode: CommitModeBatched,
		SyncMode:   SyncModeNoFsync,
	})
	if err != nil {
		baseDev.Close()
		t.Fatalf("OpenWithOptions: %v", err)
	}

	now := time.Now().Truncate(time.Second)
	if _, _, err := img.CreateRegularFile(ext4abi.RootIno, "dirty.txt", 0644, 0, 0, now); err != nil {
		t.Fatalf("CreateRegularFile: %v", err)
	}
	fdev.failWrites.Store(true)
	if err := img.Commit(); err == nil {
		t.Fatalf("Commit with failing device unexpectedly succeeded")
	}
	if err := img.Close(); err == nil {
		t.Fatalf("Close after failed Commit unexpectedly returned nil")
	}

	// Verify the on-disk superblock retained INCOMPAT_RECOVER and did not set VALID_FS.
	raw, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	sb, err := ParseSuperBlock(raw[ext4abi.SuperBlockOffset : ext4abi.SuperBlockOffset+ext4abi.SuperBlockSize])
	if err != nil {
		t.Fatalf("ParseSuperBlock: %v", err)
	}
	if sb.FeatureIncompat&ext4abi.IncompatRecover == 0 {
		t.Fatalf("INCOMPAT_RECOVER cleared despite prior commit error")
	}
	if sb.State&ext4abi.StateValidFS != 0 {
		t.Fatalf("StateValidFS set despite prior commit error")
	}
}

func TestBatchedOrphanRecoveryFlushesMidLoop(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 16*1024*1024)
	f, err := os.OpenFile(imgPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	dev, err := NewFileDevice(f)
	if err != nil {
		f.Close()
		t.Fatalf("NewFileDevice: %v", err)
	}
	img, err := OpenWithOptions(dev, OpenOptions{
		CommitMode: CommitModeBatched,
		SyncMode:   SyncModeNoFsync,
	})
	if err != nil {
		dev.Close()
		t.Fatalf("OpenWithOptions: %v", err)
	}

	now := time.Now().Truncate(time.Second)
	const numOrphans = 32
	payload := bytes.Repeat([]byte("O"), 4096)
	for i := 0; i < numOrphans; i++ {
		name := fmt.Sprintf("orph-%02d", i)
		fi, _, err := img.CreateRegularFile(ext4abi.RootIno, name, 0600, 0, 0, now)
		if err != nil {
			t.Fatalf("CreateRegularFile(%s): %v", name, err)
		}
		if _, err := img.WriteData(fi.Ino, 0, payload, now); err != nil {
			t.Fatalf("WriteData(%s): %v", name, err)
		}
		if _, _, _, err := img.Unlink(ext4abi.RootIno, name, false /* freeIfZero */, now); err != nil {
			t.Fatalf("Unlink(%s): %v", name, err)
		}
	}
	if err := img.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	crashedBytes, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	_ = img.Close()

	crashedPath := filepath.Join(t.TempDir(), "orphan_crash.ext4")
	if err := os.WriteFile(crashedPath, crashedBytes, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	rf, err := os.OpenFile(crashedPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("OpenFile(crashed): %v", err)
	}
	rdev, err := NewFileDevice(rf)
	if err != nil {
		rf.Close()
		t.Fatalf("NewFileDevice(crashed): %v", err)
	}
	// Open with a tiny MaxBatchBlocks (no background ticker) so recoverOrphansLocked
	// must flush batches mid-loop instead of overflowing the journal.
	rec, err := OpenWithOptions(rdev, OpenOptions{
		CommitMode:     CommitModeBatched,
		SyncMode:       SyncModeNoFsync,
		MaxBatchBlocks: 4,
	})
	if err != nil {
		rdev.Close()
		t.Fatalf("OpenWithOptions(recover): %v", err)
	}
	if rec.RecoveredOrphans() != numOrphans {
		t.Fatalf("RecoveredOrphans() = %d, want %d", rec.RecoveredOrphans(), numOrphans)
	}
	if rec.Stats().CommitsTotal < 2 {
		t.Fatalf("expected mid-loop batched commits during orphan recovery, got %d commits", rec.Stats().CommitsTotal)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("rec.Close: %v", err)
	}
	runE2fsckOptional(t, crashedPath)
}

func TestShadowCommitPreOpBackpressureBoundsRunningTx(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 16*1024*1024)
	f, err := os.OpenFile(imgPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	dev, err := NewFileDevice(f)
	if err != nil {
		f.Close()
		t.Fatalf("NewFileDevice: %v", err)
	}
	// Pass an oversized MaxBatchBlocks to verify clamping against journal maxLog,
	// then run heavy concurrent writes that repeatedly hit 2*maxBatchBlocks.
	img, err := OpenWithOptions(dev, OpenOptions{
		CommitMode:     CommitModeBatched,
		SyncMode:       SyncModeNoFsync,
		MaxBatchBlocks: 100000,
		CommitInterval: 2 * time.Millisecond,
	})
	if err != nil {
		dev.Close()
		t.Fatalf("OpenWithOptions: %v", err)
	}
	if img.maxBatchBlocks > 256 {
		t.Fatalf("maxBatchBlocks = %d was not clamped to journal maxLog/4", img.maxBatchBlocks)
	}
	// Shrink maxBatchBlocks to 8 for a tight concurrent backpressure stress test.
	img.mu.Lock()
	img.maxBatchBlocks = 8
	img.mu.Unlock()

	now := time.Now().Truncate(time.Second)
	dir, _, err := img.CreateDir(ext4abi.RootIno, "bp", 0755, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateDir: %v", err)
	}
	const workers = 6
	const perWorker = 30
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		worker := backpressureWorker{
			img:       img,
			dirIno:    dir.Ino,
			now:       now,
			id:        w,
			perWorker: perWorker,
			wg:        &wg,
			errCh:     errCh,
		}
		go worker.run()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if err := img.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	runE2fsckOptional(t, imgPath)
}

func TestConcurrentReadersWritersAndShadowCommits(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 16*1024*1024)
	f, err := os.OpenFile(imgPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	dev, err := NewFileDevice(f)
	if err != nil {
		f.Close()
		t.Fatalf("NewFileDevice: %v", err)
	}
	img, err := OpenWithOptions(dev, OpenOptions{
		CommitMode:        CommitModeBatched,
		SyncMode:          SyncModeNoFsync,
		MaxBatchBlocks:    16,
		BufferCacheBlocks: 16, // Small cache to force concurrent misses + evictions.
		CommitInterval:    2 * time.Millisecond,
	})
	if err != nil {
		dev.Close()
		t.Fatalf("OpenWithOptions: %v", err)
	}

	now := time.Now().Truncate(time.Second)
	dir, _, err := img.CreateDir(ext4abi.RootIno, "rw", 0755, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateDir: %v", err)
	}
	// Seed enough entries to promote dir to HTree plus a regular file, xattr, and symlink.
	const seedFiles = 180
	var readInos []uint32
	expected := make(map[uint32][]byte)
	for i := 0; i < seedFiles; i++ {
		name := fmt.Sprintf("seed-%04d", i)
		fi, _, err := img.CreateRegularFile(dir.Ino, name, 0644, 0, 0, now)
		if err != nil {
			t.Fatalf("CreateRegularFile(%s): %v", name, err)
		}
		if i < 12 {
			data := bytes.Repeat([]byte{byte('A' + i)}, 10000)
			if _, err := img.WriteData(fi.Ino, 0, data, now); err != nil {
				t.Fatalf("WriteData(%s): %v", name, err)
			}
			if err := img.SetXattr(fi.Ino, "user.tag", name, 0, now); err != nil {
				t.Fatalf("SetXattr(%s): %v", name, err)
			}
			readInos = append(readInos, fi.Ino)
			expected[fi.Ino] = data
		}
	}
	sym, _, err := img.CreateSymlink(dir.Ino, "link0", "seed-0000", 0, 0, now)
	if err != nil {
		t.Fatalf("CreateSymlink: %v", err)
	}

	const numReaders = 8
	const numWriters = 4
	var wg sync.WaitGroup
	errCh := make(chan error, numReaders+numWriters)

	for r := 0; r < numReaders; r++ {
		wg.Add(1)
		worker := concurrentReaderWorker{
			img:      img,
			dirIno:   dir.Ino,
			symIno:   sym.Ino,
			readInos: readInos,
			expected: expected,
			id:       r,
			wg:       &wg,
			errCh:    errCh,
		}
		go worker.run()
	}

	for w := 0; w < numWriters; w++ {
		wg.Add(1)
		worker := concurrentWriterWorker{
			img:    img,
			dirIno: dir.Ino,
			now:    now,
			id:     w,
			wg:     &wg,
			errCh:  errCh,
		}
		go worker.run()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if err := img.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	runE2fsckOptional(t, imgPath)
}

type shadowCommitWorker struct {
	img       *Image
	dirIno    uint32
	now       time.Time
	id        int
	perWorker int
	wg        *sync.WaitGroup
	errCh     chan<- error
}

func (w shadowCommitWorker) run() {
	defer w.wg.Done()
	payload := bytes.Repeat([]byte{byte('A' + w.id)}, 4096)
	for i := 0; i < w.perWorker; i++ {
		name := fmt.Sprintf("w%d-f%03d", w.id, i)
		fi, _, err := w.img.CreateRegularFile(w.dirIno, name, 0644, 0, 0, w.now)
		if err != nil {
			w.errCh <- fmt.Errorf("create %s: %w", name, err)
			return
		}
		if _, err := w.img.WriteData(fi.Ino, 0, payload, w.now); err != nil {
			w.errCh <- fmt.Errorf("write %s: %w", name, err)
			return
		}
		if i%5 == 0 {
			if err := w.img.Commit(); err != nil {
				w.errCh <- fmt.Errorf("commit: %w", err)
				return
			}
		}
	}
}

type backpressureWorker struct {
	img       *Image
	dirIno    uint32
	now       time.Time
	id        int
	perWorker int
	wg        *sync.WaitGroup
	errCh     chan<- error
}

func (w backpressureWorker) run() {
	defer w.wg.Done()
	payload := bytes.Repeat([]byte{byte('a' + w.id)}, 8192)
	for i := 0; i < w.perWorker; i++ {
		name := fmt.Sprintf("w%d-f%03d", w.id, i)
		fi, _, err := w.img.CreateRegularFile(w.dirIno, name, 0644, 0, 0, w.now)
		if err != nil {
			w.errCh <- fmt.Errorf("create %s: %w", name, err)
			return
		}
		if _, err := w.img.WriteData(fi.Ino, 0, payload, w.now); err != nil {
			w.errCh <- fmt.Errorf("write %s: %w", name, err)
			return
		}
	}
}

type concurrentReaderWorker struct {
	img      *Image
	dirIno   uint32
	symIno   uint32
	readInos []uint32
	expected map[uint32][]byte
	id       int
	wg       *sync.WaitGroup
	errCh    chan<- error
}

func (w concurrentReaderWorker) run() {
	defer w.wg.Done()
	buf := make([]byte, 10000)
	part := make([]byte, 777)
	for iter := 0; iter < 100; iter++ {
		ino := w.readInos[(w.id+iter)%len(w.readInos)]
		want := w.expected[ino]
		n, err := w.img.ReadData(ino, 0, buf)
		if err != nil || n != len(want) || !bytes.Equal(buf[:n], want) {
			w.errCh <- fmt.Errorf("reader %d aligned ReadData(%d): n=%d err=%v", w.id, ino, n, err)
			return
		}
		n, err = w.img.ReadData(ino, 333, part)
		if err != nil || n != len(part) || !bytes.Equal(part[:n], want[333:333+len(part)]) {
			w.errCh <- fmt.Errorf("reader %d partial ReadData(%d): n=%d err=%v", w.id, ino, n, err)
			return
		}
		name := fmt.Sprintf("seed-%04d", (w.id+iter)%len(w.readInos))
		ent, err := w.img.Lookup(w.dirIno, name)
		if err != nil || ent.Ino != ino {
			w.errCh <- fmt.Errorf("reader %d Lookup(%s): ent=%+v err=%v", w.id, name, ent, err)
			return
		}
		val, err := w.img.GetXattr(ino, "user.tag")
		if err != nil || val != name {
			w.errCh <- fmt.Errorf("reader %d GetXattr(%d): got %q want %q err=%v", w.id, ino, val, name, err)
			return
		}
		if iter%10 == 0 {
			if _, err := w.img.ListXattr(ino); err != nil {
				w.errCh <- fmt.Errorf("reader %d ListXattr: %v", w.id, err)
				return
			}
			if target, err := w.img.Readlink(w.symIno); err != nil || target != "seed-0000" {
				w.errCh <- fmt.Errorf("reader %d Readlink: got %q err=%v", w.id, target, err)
				return
			}
			if _, err := w.img.ReadDir(w.dirIno); err != nil {
				w.errCh <- fmt.Errorf("reader %d ReadDir: %v", w.id, err)
				return
			}
			_ = w.img.Stats()
		}
	}
}

type concurrentWriterWorker struct {
	img    *Image
	dirIno uint32
	now    time.Time
	id     int
	wg     *sync.WaitGroup
	errCh  chan<- error
}

func (w concurrentWriterWorker) run() {
	defer w.wg.Done()
	payload := bytes.Repeat([]byte{byte('0' + w.id)}, 4096)
	for iter := 0; iter < 40; iter++ {
		name := fmt.Sprintf("w%d-%03d", w.id, iter)
		fi, _, err := w.img.CreateRegularFile(w.dirIno, name, 0644, 0, 0, w.now)
		if err != nil {
			w.errCh <- fmt.Errorf("writer %d CreateRegularFile(%s): %v", w.id, name, err)
			return
		}
		if _, err := w.img.WriteData(fi.Ino, 0, payload, w.now); err != nil {
			w.errCh <- fmt.Errorf("writer %d WriteData(%s): %v", w.id, name, err)
			return
		}
		if iter%2 == 1 {
			if _, _, _, err := w.img.Unlink(w.dirIno, name, true, w.now); err != nil {
				w.errCh <- fmt.Errorf("writer %d Unlink(%s): %v", w.id, name, err)
				return
			}
		}
	}
}

type countingFaultDevice struct {
	inner     *crashRecordingDevice
	failAfter int
	writes    int
	tripped   bool
}

func (d *countingFaultDevice) ReadAt(p []byte, off int64) (int, error) {
	return d.inner.ReadAt(p, off)
}

func (d *countingFaultDevice) WriteAt(p []byte, off int64) (int, error) {
	if d.tripped {
		return 0, linuxerr.EIO
	}
	d.writes++
	if d.writes >= d.failAfter {
		d.tripped = true
		return 0, linuxerr.EIO
	}
	return d.inner.WriteAt(p, off)
}

func (d *countingFaultDevice) Sync() error {
	if d.tripped {
		return linuxerr.EIO
	}
	return d.inner.Sync()
}

func (d *countingFaultDevice) Size() int64  { return d.inner.Size() }
func (d *countingFaultDevice) Close() error { return d.inner.Close() }

// TestJBD2MidReplayDoubleCrash verifies replay and orphan-recovery idempotency
// when a second sudden power loss (sticky EIO) interrupts Open mid-recovery.
func TestJBD2MidReplayDoubleCrash(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 16*1024*1024)
	rawInit, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	dev := newCrashRecordingDevice(rawInit)
	img, err := OpenWithOptions(dev, OpenOptions{
		CommitMode: CommitModePerOp,
		SyncMode:   SyncModeNoFsync,
	})
	if err != nil {
		t.Fatalf("OpenWithOptions: %v", err)
	}
	now := time.Now().Truncate(time.Second)

	dir, _, err := img.CreateDir(ext4abi.RootIno, "dbl", 0755, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateDir: %v", err)
	}
	p1 := []byte("double-crash-survivor-one")
	f1, _, err := img.CreateRegularFile(dir.Ino, "tx1.txt", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile(tx1): %v", err)
	}
	if _, err := img.WriteData(f1.Ino, 0, p1, now); err != nil {
		t.Fatalf("WriteData(tx1): %v", err)
	}
	p2 := bytes.Repeat([]byte("D"), 8192)
	f2, _, err := img.CreateRegularFile(dir.Ino, "tx2.txt", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile(tx2): %v", err)
	}
	if _, err := img.WriteData(f2.Ino, 0, p2, now); err != nil {
		t.Fatalf("WriteData(tx2): %v", err)
	}
	orph, _, err := img.CreateRegularFile(dir.Ino, "orph.bin", 0600, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile(orph): %v", err)
	}
	if _, err := img.WriteData(orph.Ino, 0, bytes.Repeat([]byte("O"), 16384), now); err != nil {
		t.Fatalf("WriteData(orph): %v", err)
	}
	if _, _, _, err := img.Unlink(dir.Ino, "orph.bin", false /* freeIfZero */, now); err != nil {
		t.Fatalf("Unlink(orph): %v", err)
	}

	// Capture dirty image before checkpoint/Close.
	crashedBytes := append([]byte(nil), dev.data...)

	for _, failAt := range []int{1, 2, 4, 8} {
		sub := &midReplayCrashCase{crashedBytes: crashedBytes, failAt: failAt, p1: p1, p2: p2}
		t.Run(fmt.Sprintf("fail_write_%d", failAt), sub.run)
	}
}

type midReplayCrashCase struct {
	crashedBytes []byte
	failAt       int
	p1           []byte
	p2           []byte
}

func (c *midReplayCrashCase) run(t *testing.T) {
	inner := newCrashRecordingDevice(c.crashedBytes)
	fdev := &countingFaultDevice{inner: inner, failAfter: c.failAt}
	if _, err := OpenWithOptions(fdev, OpenOptions{
		CommitMode: CommitModePerOp,
		SyncMode:   SyncModeNoFsync,
	}); err == nil {
		t.Fatalf("expected interrupted replay (failAt=%d) to fail, got nil", c.failAt)
	}
	if !fdev.tripped {
		t.Fatalf("expected fault device to trip during replay (writes=%d failAt=%d)", fdev.writes, c.failAt)
	}

	// Reopen the half-replayed image on a healthy device and verify full recovery.
	recDev := newCrashRecordingDevice(inner.data)
	rec, err := OpenWithOptions(recDev, OpenOptions{
		CommitMode: CommitModePerOp,
		SyncMode:   SyncModeNoFsync,
	})
	if err != nil {
		t.Fatalf("second Open after mid-replay crash failed: %v", err)
	}
	if rec.SuperBlock().LastOrphan != 0 {
		t.Fatalf("LastOrphan = %d after second recovery, want 0", rec.SuperBlock().LastOrphan)
	}
	dEnt, err := rec.Lookup(ext4abi.RootIno, "dbl")
	if err != nil {
		t.Fatalf("Lookup(dbl): %v", err)
	}
	e1, err := rec.Lookup(dEnt.Ino, "tx1.txt")
	if err != nil {
		t.Fatalf("Lookup(tx1.txt): %v", err)
	}
	b1 := make([]byte, len(c.p1))
	if n, err := rec.ReadData(e1.Ino, 0, b1); err != nil || n != len(c.p1) || !bytes.Equal(b1, c.p1) {
		t.Fatalf("tx1.txt mismatch: n=%d err=%v", n, err)
	}
	e2, err := rec.Lookup(dEnt.Ino, "tx2.txt")
	if err != nil {
		t.Fatalf("Lookup(tx2.txt): %v", err)
	}
	b2 := make([]byte, len(c.p2))
	if n, err := rec.ReadData(e2.Ino, 0, b2); err != nil || n != len(c.p2) || !bytes.Equal(b2, c.p2) {
		t.Fatalf("tx2.txt mismatch: n=%d err=%v", n, err)
	}
	if _, err := rec.Lookup(dEnt.Ino, "orph.bin"); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("orph.bin unexpectedly present: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	outPath := filepath.Join(t.TempDir(), "double_crash.ext4")
	if err := os.WriteFile(outPath, recDev.data, 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	runE2fsckOptional(t, outPath)
}

type tornBlockCase struct {
	crashedBytes []byte
	physBlock    uint64
	blockSize    uint64
	tx1Payload   []byte
}

func (c *tornBlockCase) run(t *testing.T) {
	imgBytes := append([]byte(nil), c.crashedBytes...)
	off := c.physBlock * c.blockSize
	// Corrupt bytes [512:blockSize) to simulate a torn 512-byte sector write.
	for i := uint64(512); i < c.blockSize; i++ {
		imgBytes[off+i] ^= 0xA5
	}

	recDev := newCrashRecordingDevice(imgBytes)
	rec, err := OpenWithOptions(recDev, OpenOptions{
		CommitMode: CommitModePerOp,
		SyncMode:   SyncModeNoFsync,
	})
	if err != nil {
		t.Fatalf("OpenWithOptions on torn JBD2 block failed: %v", err)
	}

	// Tx 1 must survive intact.
	kEnt, err := rec.Lookup(ext4abi.RootIno, "keep.txt")
	if err != nil {
		t.Fatalf("Tx 1 keep.txt missing after torn Tx 2 rollback: %v", err)
	}
	got := make([]byte, len(c.tx1Payload))
	if n, err := rec.ReadData(kEnt.Ino, 0, got); err != nil || n != len(c.tx1Payload) || !bytes.Equal(got, c.tx1Payload) {
		t.Fatalf("keep.txt corrupted: n=%d err=%v got=%q", n, err, got[:n])
	}
	if _, err := rec.Lookup(ext4abi.RootIno, "ephemeral"); err != nil {
		t.Fatalf("Tx 1 ephemeral dir missing after torn Tx 2 rollback: %v", err)
	}
	// Tx 2 must be cleanly rolled back.
	if _, err := rec.Lookup(ext4abi.RootIno, "tx2.txt"); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("torn Tx 2 file tx2.txt unexpectedly survived: %v", err)
	}

	if err := rec.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	outPath := filepath.Join(t.TempDir(), "torn_jbd2.ext4")
	if err := os.WriteFile(outPath, recDev.data, 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	runE2fsckOptional(t, outPath)
}

// TestJBD2TornSpecificBlockTypes tears each individual JBD2 block type
// (descriptor, journaled metadata, revoke, commit) of a second transaction at a
// 512-byte boundary and verifies CSUM_V3 cleanly rolls back Tx 2 while keeping
// Tx 1 intact.
func TestJBD2TornSpecificBlockTypes(t *testing.T) {
	imgPath := makePureGoExt4Image(t, 16*1024*1024)
	rawInit, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	dev := newCrashRecordingDevice(rawInit)
	img, err := OpenWithOptions(dev, OpenOptions{
		CommitMode:     CommitModeBatched,
		SyncMode:       SyncModeNoFsync,
		MaxBatchBlocks: 128,
	})
	if err != nil {
		t.Fatalf("OpenWithOptions: %v", err)
	}
	now := time.Now().Truncate(time.Second)

	// Tx 1: durable file + directory to be removed in Tx 2.
	tx1Payload := []byte("tx1-must-survive-torn-tx2")
	f1, _, err := img.CreateRegularFile(ext4abi.RootIno, "keep.txt", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile(keep): %v", err)
	}
	if _, err := img.WriteData(f1.Ino, 0, tx1Payload, now); err != nil {
		t.Fatalf("WriteData(keep): %v", err)
	}
	if _, _, err := img.CreateDir(ext4abi.RootIno, "ephemeral", 0755, 0, 0, now); err != nil {
		t.Fatalf("CreateDir(ephemeral): %v", err)
	}
	if err := img.Commit(); err != nil {
		t.Fatalf("Commit(Tx1): %v", err)
	}

	img.mu.Lock()
	tx2Seq := img.journal.nextSeq
	tx2StartJBlk := img.journal.nextBlock
	bs := uint64(img.sb.BlockSize)
	img.mu.Unlock()

	// Tx 2: remove dir (emits a JBD2 revoke block) + create tx2.txt.
	if _, _, err := img.RemoveDir(ext4abi.RootIno, "ephemeral", true, now); err != nil {
		t.Fatalf("RemoveDir(ephemeral): %v", err)
	}
	f2, _, err := img.CreateRegularFile(ext4abi.RootIno, "tx2.txt", 0644, 0, 0, now)
	if err != nil {
		t.Fatalf("CreateRegularFile(tx2): %v", err)
	}
	if _, err := img.WriteData(f2.Ino, 0, []byte("tx2-rolled-back"), now); err != nil {
		t.Fatalf("WriteData(tx2): %v", err)
	}
	if err := img.Commit(); err != nil {
		t.Fatalf("Commit(Tx2): %v", err)
	}

	// Locate Tx 2's descriptor, first metadata, revoke, and commit physical blocks.
	img.mu.Lock()
	tx2EndJBlk := img.journal.nextBlock
	var descPhys, metaPhys, revokePhys, commitPhys uint64
	jblk := tx2StartJBlk
	for steps := uint32(0); jblk != tx2EndJBlk && steps < img.journal.sb.maxLen; steps++ {
		phys := img.journal.physBlocks[jblk]
		blk := dev.data[phys*bs : (phys+1)*bs]
		magic := binary.BigEndian.Uint32(blk[0:4])
		btype := binary.BigEndian.Uint32(blk[4:8])
		seq := binary.BigEndian.Uint32(blk[8:12])
		if magic == ext4abi.JBD2MagicNumber && seq == tx2Seq {
			switch btype {
			case ext4abi.JBD2DescriptorBlock:
				if descPhys == 0 {
					descPhys = phys
					nextJ := img.journal.sb.wrap(jblk + 1)
					metaPhys = img.journal.physBlocks[nextJ]
				}
			case ext4abi.JBD2RevokeBlock:
				if revokePhys == 0 {
					revokePhys = phys
				}
			case ext4abi.JBD2CommitBlock:
				if commitPhys == 0 {
					commitPhys = phys
				}
			}
		}
		jblk = img.journal.sb.wrap(jblk + 1)
	}
	img.mu.Unlock()

	if descPhys == 0 || metaPhys == 0 || revokePhys == 0 || commitPhys == 0 {
		t.Fatalf("failed to locate all Tx 2 JBD2 block types: desc=%d meta=%d revoke=%d commit=%d",
			descPhys, metaPhys, revokePhys, commitPhys)
	}

	crashedBytes := append([]byte(nil), dev.data...)
	targets := []struct {
		name string
		phys uint64
	}{
		{"descriptor", descPhys},
		{"metadata", metaPhys},
		{"revoke", revokePhys},
		{"commit", commitPhys},
	}
	for _, tc := range targets {
		sub := &tornBlockCase{
			crashedBytes: crashedBytes,
			physBlock:    tc.phys,
			blockSize:    bs,
			tx1Payload:   tx1Payload,
		}
		t.Run(tc.name, sub.run)
	}
}
