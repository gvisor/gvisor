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
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// CrashPredicate validates a recovered TreeSnapshot against a crash-consistency
// invariant, returning a non-nil error if the invariant is violated.
type CrashPredicate interface {
	Check(snap *TreeSnapshot) error
}

// DurabilityStep pairs an OpDurabilityMarker name with the state predicates
// required at/after that marker (RequiredAt) and permitted during transitions
// between the previous marker and this marker (AllowedDuring).
type DurabilityStep struct {
	Marker        string
	AllowedDuring CrashPredicate
	RequiredAt    CrashPredicate
}

// CrashScenario defines a multi-step workload executed on a
// RecordingBlockDevice with explicit durability-step predicates across prefix,
// reordered-epoch, and torn-sector crash cuts.
type CrashScenario struct {
	Name       string
	Need       Capability
	MountOpts  MountOptions
	MaxSamples int
	Ops        []Op
	Steps      []DurabilityStep
}

type fileHashPred struct {
	path   string
	hashes []string
}

func (p *fileHashPred) Check(snap *TreeSnapshot) error {
	if snap == nil {
		return fmt.Errorf("nil snapshot")
	}
	entry, ok := snap.Entries[p.path]
	if !ok {
		return fmt.Errorf("expected %q to exist after recovery", p.path)
	}
	if entry.Type != "reg" {
		return fmt.Errorf("expected %q to be a regular file, got %q", p.path, entry.Type)
	}
	for _, want := range p.hashes {
		if entry.SHA256 == want {
			return nil
		}
	}
	return fmt.Errorf("%q sha256 = %s, want one of %v", p.path, entry.SHA256, p.hashes)
}

type fileAbsentPred struct {
	path string
}

func (p *fileAbsentPred) Check(snap *TreeSnapshot) error {
	if snap == nil {
		return fmt.Errorf("nil snapshot")
	}
	if _, exists := snap.Entries[p.path]; exists {
		return fmt.Errorf("expected %q to be absent after recovery", p.path)
	}
	return nil
}

type orderedNewFilePred struct {
	path     string
	wantHash string
	wantSize int64
}

// Check enforces data=ordered semantics for a newly created and written file:
// across any crash cut, the file must either not exist, exist with zero length
// (created before WriteData committed), or hold the exact expected payload hash
// (never stale reused block contents or uninitialized zeros of target size).
func (p *orderedNewFilePred) Check(snap *TreeSnapshot) error {
	if snap == nil {
		return fmt.Errorf("nil snapshot")
	}
	entry, ok := snap.Entries[p.path]
	if !ok {
		return nil
	}
	if entry.Type != "reg" {
		return fmt.Errorf("expected %q to be a regular file, got %q", p.path, entry.Type)
	}
	if entry.Size == 0 {
		return nil
	}
	if entry.Size == p.wantSize && entry.SHA256 == p.wantHash {
		return nil
	}
	return fmt.Errorf("data=ordered violation on %q: size=%d sha256=%s (want absent, size=0, or size=%d sha256=%s)",
		p.path, entry.Size, entry.SHA256, p.wantSize, p.wantHash)
}

type filesPresentPred struct {
	paths []string
}

func (p *filesPresentPred) Check(snap *TreeSnapshot) error {
	if snap == nil {
		return fmt.Errorf("nil snapshot")
	}
	for _, path := range p.paths {
		entry, ok := snap.Entries[path]
		if !ok {
			return fmt.Errorf("expected %q to exist after recovery", path)
		}
		if entry.Type != "reg" {
			return fmt.Errorf("expected %q to be a regular file, got %q", path, entry.Type)
		}
	}
	return nil
}

type filesAbsentPred struct {
	paths []string
}

func (p *filesAbsentPred) Check(snap *TreeSnapshot) error {
	if snap == nil {
		return fmt.Errorf("nil snapshot")
	}
	for _, path := range p.paths {
		if _, exists := snap.Entries[path]; exists {
			return fmt.Errorf("expected %q to be absent after recovery", path)
		}
	}
	return nil
}

type fileXattrPred struct {
	path       string
	name       string
	allowedHex []string
}

func (p *fileXattrPred) Check(snap *TreeSnapshot) error {
	if snap == nil {
		return fmt.Errorf("nil snapshot")
	}
	entry, ok := snap.Entries[p.path]
	if !ok {
		return fmt.Errorf("expected %q to exist for xattr %q", p.path, p.name)
	}
	got, ok := entry.Xattrs[p.name]
	if !ok {
		return fmt.Errorf("expected xattr %q on %q after recovery", p.name, p.path)
	}
	for _, want := range p.allowedHex {
		if got == want {
			return nil
		}
	}
	return fmt.Errorf("%q xattr %q = %s, want one of %v", p.path, p.name, got, p.allowedHex)
}

type allPred struct {
	preds []CrashPredicate
}

func (p *allPred) Check(snap *TreeSnapshot) error {
	for _, sub := range p.preds {
		if sub == nil {
			continue
		}
		if err := sub.Check(snap); err != nil {
			return err
		}
	}
	return nil
}

type anyPred struct {
	desc  string
	preds []CrashPredicate
}

func (p *anyPred) Check(snap *TreeSnapshot) error {
	var errs []string
	for _, sub := range p.preds {
		if sub == nil {
			continue
		}
		if err := sub.Check(snap); err == nil {
			return nil
		} else {
			errs = append(errs, err.Error())
		}
	}
	return fmt.Errorf("none of acceptable states (%s) matched: [%s]", p.desc, strings.Join(errs, "; "))
}

func buildCrashScenarios() []CrashScenario {
	return []CrashScenario{
		buildAtomicRenameScenario(),
		buildCrossDirRenameExchangeScenario(),
		buildDataOrderedBlockReuseScenario(),
		buildHTreeAndXattrCoWScenario(),
	}
}

func buildAtomicRenameScenario() CrashScenario {
	v1Data := []byte("must-survive-v1")
	v2Data := []byte("must-survive-v2")
	v1Hash := sha256Hex(v1Data)
	v2Hash := sha256Hex(v2Data)

	return CrashScenario{
		Name:       "atomic_rename_v1_v2",
		Need:       CapFormat | CapRead | CapJBD2Replay | CapJBD2Commit | CapExtentWrite | CapNamespace,
		MountOpts:  MountOptions{FsyncBarriers: true},
		MaxSamples: 48,
		Ops: []Op{
			{Kind: OpWriteFile, Path: "durable.txt", Data: v1Data, Create: true},
			{Kind: OpFsync, Path: "durable.txt"},
			{Kind: OpFsync, Path: ""},
			{Kind: OpDurabilityMarker, Name: "after_v1"},
			{Kind: OpWriteFile, Path: "tmp.txt", Data: v2Data, Create: true},
			{Kind: OpFsync, Path: "tmp.txt"},
			{Kind: OpRename, Path: "tmp.txt", NewPath: "durable.txt"},
			{Kind: OpFsync, Path: ""},
			{Kind: OpDurabilityMarker, Name: "after_atomic_rename"},
		},
		Steps: []DurabilityStep{
			{
				Marker:     "after_v1",
				RequiredAt: &fileHashPred{path: "durable.txt", hashes: []string{v1Hash}},
			},
			{
				Marker:        "after_atomic_rename",
				AllowedDuring: &fileHashPred{path: "durable.txt", hashes: []string{v1Hash, v2Hash}},
				RequiredAt: &allPred{preds: []CrashPredicate{
					&fileHashPred{path: "durable.txt", hashes: []string{v2Hash}},
					&fileAbsentPred{path: "tmp.txt"},
				}},
			},
		},
	}
}

func buildCrossDirRenameExchangeScenario() CrashScenario {
	alphaData := []byte("cross-dir-alpha-payload")
	betaData := []byte("cross-dir-beta-payload")
	alphaHash := sha256Hex(alphaData)
	betaHash := sha256Hex(betaData)

	atOld := &allPred{preds: []CrashPredicate{
		&fileHashPred{path: "d1/alpha", hashes: []string{alphaHash}},
		&fileAbsentPred{path: "d2/alpha"},
		&fileHashPred{path: "d2/beta", hashes: []string{betaHash}},
	}}
	atNew := &allPred{preds: []CrashPredicate{
		&fileAbsentPred{path: "d1/alpha"},
		&fileHashPred{path: "d2/alpha", hashes: []string{alphaHash}},
		&fileHashPred{path: "d2/beta", hashes: []string{betaHash}},
	}}
	exchanged := &allPred{preds: []CrashPredicate{
		&fileAbsentPred{path: "d1/alpha"},
		&fileHashPred{path: "d2/alpha", hashes: []string{betaHash}},
		&fileHashPred{path: "d2/beta", hashes: []string{alphaHash}},
	}}

	return CrashScenario{
		Name:       "cross_dir_rename_and_exchange",
		Need:       CapFormat | CapRead | CapJBD2Replay | CapJBD2Commit | CapExtentWrite | CapNamespace,
		MountOpts:  MountOptions{FsyncBarriers: true},
		MaxSamples: 24,
		Ops: []Op{
			{Kind: OpMkdir, Path: "d1", Mode: 0o755},
			{Kind: OpMkdir, Path: "d2", Mode: 0o755},
			{Kind: OpWriteFile, Path: "d1/alpha", Data: alphaData, Create: true},
			{Kind: OpWriteFile, Path: "d2/beta", Data: betaData, Create: true},
			{Kind: OpFsync, Path: "d1/alpha"},
			{Kind: OpFsync, Path: "d2/beta"},
			{Kind: OpFsync, Path: "d1"},
			{Kind: OpFsync, Path: "d2"},
			{Kind: OpFsync, Path: ""},
			{Kind: OpDurabilityMarker, Name: "after_setup"},
			{Kind: OpRename, Path: "d1/alpha", NewPath: "d2/alpha"},
			{Kind: OpFsync, Path: "d1"},
			{Kind: OpFsync, Path: "d2"},
			{Kind: OpDurabilityMarker, Name: "after_cross_rename"},
			{Kind: OpRename, Path: "d2/alpha", NewPath: "d2/beta", Flags: unix.RENAME_EXCHANGE},
			{Kind: OpFsync, Path: "d2"},
			{Kind: OpDurabilityMarker, Name: "after_exchange"},
		},
		Steps: []DurabilityStep{
			{
				Marker:     "after_setup",
				RequiredAt: atOld,
			},
			{
				Marker:        "after_cross_rename",
				AllowedDuring: &anyPred{desc: "d1/alpha XOR d2/alpha", preds: []CrashPredicate{atOld, atNew}},
				RequiredAt:    atNew,
			},
			{
				Marker:        "after_exchange",
				AllowedDuring: &anyPred{desc: "pre-exchange OR post-exchange", preds: []CrashPredicate{atNew, exchanged}},
				RequiredAt:    exchanged,
			},
		},
	}
}

func buildDataOrderedBlockReuseScenario() CrashScenario {
	oldData := bytes.Repeat([]byte{0xAA}, 64*1024)
	newData := bytes.Repeat([]byte{0xBB}, 64*1024)
	oldHash := sha256Hex(oldData)
	newHash := sha256Hex(newData)

	return CrashScenario{
		Name:       "data_ordered_block_reuse",
		Need:       CapFormat | CapRead | CapJBD2Replay | CapJBD2Commit | CapAlloc | CapExtentWrite | CapTruncateOrphan | CapNamespace,
		MountOpts:  MountOptions{FsyncBarriers: true},
		MaxSamples: 24,
		Ops: []Op{
			{Kind: OpWriteFile, Path: "old.bin", Data: oldData, Create: true},
			{Kind: OpFsync, Path: "old.bin"},
			{Kind: OpFsync, Path: ""},
			{Kind: OpDurabilityMarker, Name: "after_old"},
			{Kind: OpUnlink, Path: "old.bin"},
			{Kind: OpFsync, Path: ""},
			{Kind: OpDurabilityMarker, Name: "after_unlink"},
			{Kind: OpWriteFile, Path: "new.bin", Data: newData, Create: true},
			{Kind: OpFsync, Path: "new.bin"},
			{Kind: OpFsync, Path: ""},
			{Kind: OpDurabilityMarker, Name: "after_new"},
		},
		Steps: []DurabilityStep{
			{
				Marker:     "after_old",
				RequiredAt: &fileHashPred{path: "old.bin", hashes: []string{oldHash}},
			},
			{
				Marker: "after_unlink",
				AllowedDuring: &anyPred{desc: "old.bin intact OR unlinked", preds: []CrashPredicate{
					&fileHashPred{path: "old.bin", hashes: []string{oldHash}},
					&fileAbsentPred{path: "old.bin"},
				}},
				RequiredAt: &fileAbsentPred{path: "old.bin"},
			},
			{
				Marker: "after_new",
				AllowedDuring: &allPred{preds: []CrashPredicate{
					&fileAbsentPred{path: "old.bin"},
					&orderedNewFilePred{path: "new.bin", wantHash: newHash, wantSize: int64(len(newData))},
				}},
				RequiredAt: &allPred{preds: []CrashPredicate{
					&fileAbsentPred{path: "old.bin"},
					&fileHashPred{path: "new.bin", hashes: []string{newHash}},
				}},
			},
		},
	}
}

func buildHTreeAndXattrCoWScenario() CrashScenario {
	const baseCount = 115
	const extraCount = 85
	const delCount = 10

	v1 := []byte("inline-v1")
	v2 := []byte("inline-v2")
	bigX := bytes.Repeat([]byte("X"), 1500)
	bigY := bytes.Repeat([]byte("Y"), 1500)

	ops := make([]Op, 0, baseCount+extraCount+delCount+16)
	ops = append(ops,
		Op{Kind: OpMkdir, Path: "hdir", Mode: 0o755},
		Op{Kind: OpWriteFile, Path: "xfile", Data: []byte("xattr-host"), Create: true},
		Op{Kind: OpSetXattr, Path: "xfile", Name: "user.k1", Data: v1},
		Op{Kind: OpSetXattr, Path: "xfile", Name: "user.big", Data: bigX},
	)

	var basePaths []string
	var keptPaths []string
	var deletedPaths []string
	var finalPresent []string

	for i := 0; i < baseCount; i++ {
		p := fmt.Sprintf("hdir/htree_padding_entry_name_%03d.txt", i)
		ops = append(ops, Op{Kind: OpWriteFile, Path: p, Data: []byte("h"), Create: true})
		basePaths = append(basePaths, p)
		if i < delCount {
			deletedPaths = append(deletedPaths, p)
		} else {
			keptPaths = append(keptPaths, p)
			finalPresent = append(finalPresent, p)
		}
	}
	ops = append(ops,
		Op{Kind: OpFsync, Path: "xfile"},
		Op{Kind: OpFsync, Path: "hdir"},
		Op{Kind: OpFsync, Path: ""},
		Op{Kind: OpDurabilityMarker, Name: "after_base"},
	)

	for i := 0; i < delCount; i++ {
		ops = append(ops, Op{Kind: OpUnlink, Path: deletedPaths[i]})
	}
	for i := baseCount; i < baseCount+extraCount; i++ {
		p := fmt.Sprintf("hdir/htree_padding_entry_name_%03d.txt", i)
		ops = append(ops, Op{Kind: OpWriteFile, Path: p, Data: []byte("h"), Create: true})
		finalPresent = append(finalPresent, p)
	}
	ops = append(ops,
		Op{Kind: OpSetXattr, Path: "xfile", Name: "user.big", Data: bigY},
		Op{Kind: OpSetXattr, Path: "xfile", Name: "user.k2", Data: v2},
		Op{Kind: OpFsync, Path: "xfile"},
		Op{Kind: OpFsync, Path: "hdir"},
		Op{Kind: OpFsync, Path: ""},
		Op{Kind: OpDurabilityMarker, Name: "after_split_and_xattr"},
	)

	v1Hex := hex.EncodeToString(v1)
	v2Hex := hex.EncodeToString(v2)
	bigXHex := hex.EncodeToString(bigX)
	bigYHex := hex.EncodeToString(bigY)

	return CrashScenario{
		Name:       "htree_and_xattr_cow",
		Need:       CapFormat | CapRead | CapJBD2Replay | CapJBD2Commit | CapExtentWrite | CapNamespace | CapXattr | CapHTreeRead | CapHTreeWrite,
		MountOpts:  MountOptions{FsyncBarriers: true, BatchedCommit: true},
		MaxSamples: 20,
		Ops:        ops,
		Steps: []DurabilityStep{
			{
				Marker: "after_base",
				RequiredAt: &allPred{preds: []CrashPredicate{
					&filesPresentPred{paths: basePaths},
					&fileXattrPred{path: "xfile", name: "user.k1", allowedHex: []string{v1Hex}},
					&fileXattrPred{path: "xfile", name: "user.big", allowedHex: []string{bigXHex}},
				}},
			},
			{
				Marker: "after_split_and_xattr",
				AllowedDuring: &allPred{preds: []CrashPredicate{
					&filesPresentPred{paths: keptPaths},
					&fileXattrPred{path: "xfile", name: "user.k1", allowedHex: []string{v1Hex}},
					&fileXattrPred{path: "xfile", name: "user.big", allowedHex: []string{bigXHex, bigYHex}},
				}},
				RequiredAt: &allPred{preds: []CrashPredicate{
					&filesPresentPred{paths: finalPresent},
					&filesAbsentPred{paths: deletedPaths},
					&fileXattrPred{path: "xfile", name: "user.k1", allowedHex: []string{v1Hex}},
					&fileXattrPred{path: "xfile", name: "user.k2", allowedHex: []string{v2Hex}},
					&fileXattrPred{path: "xfile", name: "user.big", allowedHex: []string{bigYHex}},
				}},
			},
		},
	}
}

type crashScenarioSubtest struct {
	runner *SuiteRunner
	dr     DeviceRunner
	sc     CrashScenario
}

func (s *crashScenarioSubtest) run(t *testing.T) {
	RequireCaps(t, s.runner.Impl, s.runner.ExpectedCaps, s.sc.Need)

	const imgSize = 16 << 20
	baseDev := NewMemDevice(imgSize)
	if err := s.dr.FormatDevice(t, baseDev, imgSize); err != nil {
		t.Fatalf("FormatDevice: %v", err)
	}
	baseBytes := baseDev.Bytes()

	rec := NewRecordingBlockDevice(baseDev)
	res, err := s.dr.ExecOpsOnDevice(t, rec, s.sc.MountOpts, s.sc.Ops)
	if err != nil {
		t.Fatalf("ExecOpsOnDevice: %v", err)
	}
	requireAllOpsSucceeded(t, s.sc.Name, res, len(s.sc.Ops))
	if rec.OOBWriteAttempts() != 0 {
		t.Fatalf("recorded %d out-of-bounds write attempts", rec.OOBWriteAttempts())
	}

	steps := s.sc.Steps
	if len(steps) == 0 {
		t.Fatalf("scenario %s has no durability steps", s.sc.Name)
	}
	if err := steps[len(steps)-1].RequiredAt.Check(res.Snapshot); err != nil {
		t.Fatalf("final workload snapshot failed final predicate: %v", err)
	}

	events := rec.Events()
	cuts := make([]int, len(steps))
	stepEpochs := make([]int, len(steps))
	for k, step := range steps {
		cuts[k] = findMarkerEventIndex(t, events, step.Marker)
		stepEpochs[k] = events[cuts[k]].Epoch
		if k == 0 {
			if cuts[0] == 0 {
				t.Fatalf("expected recorded events before %q", step.Marker)
			}
			if !hasSyncEvent(events[:cuts[0]]) {
				t.Fatalf("expected at least one Sync barrier before %q (events[:%d])", step.Marker, cuts[0])
			}
		} else {
			if cuts[k] <= cuts[k-1] {
				t.Fatalf("expected marker %q (%d) after %q (%d)", step.Marker, cuts[k], steps[k-1].Marker, cuts[k-1])
			}
			if !hasSyncEvent(events[cuts[k-1]:cuts[k]]) {
				t.Fatalf("expected at least one Sync barrier between %q and %q (events[%d:%d])",
					steps[k-1].Marker, step.Marker, cuts[k-1], cuts[k])
			}
		}
	}

	tmpDir := t.TempDir()
	implPath := filepath.Join(tmpDir, "crash_impl.ext4")
	rawPath := filepath.Join(tmpDir, "crash_raw.ext4")
	defer removeFileIgnoreErr(implPath)
	defer removeFileIgnoreErr(rawPath)

	maxSamples := s.sc.MaxSamples
	if maxSamples <= 0 {
		maxSamples = 24
	}
	for _, i := range selectPrefixIndices(events, cuts, maxSamples) {
		label := fmt.Sprintf("prefix_%d", i)
		crashImg := MaterializePrefix(baseBytes, events, i)
		implSnap := verifyCrashImage(t, s.dr, s.runner.Oracle, implPath, rawPath, label, crashImg)
		if pred := prefixPredicate(steps, cuts, i); pred != nil {
			if err := pred.Check(implSnap); err != nil {
				t.Fatalf("%s: %v", label, err)
			}
		}
	}

	for _, ep := range sampleCrashEpochs(rec.Epochs(), stepEpochs...) {
		for _, mask := range []uint64{0x0, 0x1, 0x2, 0x5, 0xa} {
			label := fmt.Sprintf("reorder_ep%d_m%x", ep, mask)
			crashImg := MaterializeReordered(baseBytes, events, ep, mask)
			implSnap := verifyCrashImage(t, s.dr, s.runner.Oracle, implPath, rawPath, label, crashImg)
			if pred := reorderedPredicate(steps, stepEpochs, ep, mask); pred != nil {
				if err := pred.Check(implSnap); err != nil {
					t.Fatalf("%s: %v", label, err)
				}
			}
		}
	}

	// Tear one 4 KiB write past the primary superblock in each phase.
	verifyTornBlockRange(t, s.dr, s.runner.Oracle, implPath, rawPath, baseBytes, events, 0, cuts[0], steps[0].AllowedDuring)
	for k := 1; k < len(steps); k++ {
		verifyTornBlockRange(t, s.dr, s.runner.Oracle, implPath, rawPath, baseBytes, events, cuts[k-1]+1, cuts[k], steps[k].AllowedDuring)
	}
	verifyTornBlockRange(t, s.dr, s.runner.Oracle, implPath, rawPath, baseBytes, events, cuts[len(cuts)-1]+1, len(events), steps[len(steps)-1].RequiredAt)
}

func selectPrefixIndices(events []IOEvent, cuts []int, maxSamples int) []int {
	selected := make(map[int]struct{})
	selected[0] = struct{}{}
	selected[len(events)] = struct{}{}
	for _, c := range cuts {
		selected[c] = struct{}{}
	}

	var barriers []int
	for i := 1; i <= len(events); i++ {
		if events[i-1].Kind == EventSync {
			barriers = append(barriers, i)
		}
	}
	if len(barriers) <= maxSamples {
		for _, b := range barriers {
			selected[b] = struct{}{}
		}
	} else {
		bStride := len(barriers) / maxSamples
		if bStride < 1 {
			bStride = 1
		}
		for idx := 0; idx < len(barriers); idx += bStride {
			selected[barriers[idx]] = struct{}{}
		}
	}

	stride := 1
	if len(events) > maxSamples {
		stride = len(events) / maxSamples
	}
	for i := 0; i <= len(events); i += stride {
		selected[i] = struct{}{}
	}

	out := make([]int, 0, len(selected))
	for i := 0; i <= len(events); i++ {
		if _, ok := selected[i]; ok {
			out = append(out, i)
		}
	}
	return out
}

func prefixPredicate(steps []DurabilityStep, cuts []int, idx int) CrashPredicate {
	if idx < cuts[0] {
		return steps[0].AllowedDuring
	}
	for k := 0; k < len(cuts); k++ {
		if idx == cuts[k] {
			return steps[k].RequiredAt
		}
		if k+1 < len(cuts) && idx < cuts[k+1] {
			return steps[k+1].AllowedDuring
		}
	}
	return steps[len(steps)-1].RequiredAt
}

func reorderedPredicate(steps []DurabilityStep, stepEpochs []int, ep int, mask uint64) CrashPredicate {
	last := len(steps) - 1
	if ep >= stepEpochs[last] {
		return steps[last].RequiredAt
	}
	if ep < stepEpochs[0] {
		return steps[0].AllowedDuring
	}
	for k := 0; k < last; k++ {
		if ep == stepEpochs[k] {
			if mask == 0 {
				return steps[k].RequiredAt
			}
			return steps[k+1].AllowedDuring
		}
		if ep > stepEpochs[k] && ep < stepEpochs[k+1] {
			return steps[k+1].AllowedDuring
		}
	}
	return steps[last].RequiredAt
}

func verifyTornBlockRange(t *testing.T, dr DeviceRunner, oracle Backend, implPath, rawPath string, baseBytes []byte, events []IOEvent, start, end int, pred CrashPredicate) {
	t.Helper()
	for i := start; i < end && i < len(events); i++ {
		ev := events[i]
		if ev.Kind != EventWrite || ev.Offset < 4096 || len(ev.Data) != 4096 {
			continue
		}
		label := fmt.Sprintf("torn_%d", i)
		crashImg := MaterializeTornBlock(baseBytes, events, i, 512)
		implSnap := verifyCrashImage(t, dr, oracle, implPath, rawPath, label, crashImg)
		if pred != nil {
			if err := pred.Check(implSnap); err != nil {
				t.Fatalf("%s: %v", label, err)
			}
		}
		return
	}
}
