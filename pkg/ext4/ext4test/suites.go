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
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
)

// SuiteRunner executes the capability-gated ext4 compatibility test suites
// comparing Impl against Oracle.
type SuiteRunner struct {
	Impl         Backend
	Oracle       Backend
	ExpectedCaps Capability
	FixtureDir   string
	// FSParams optionally overrides host mkfs.ext4 parameters (block size,
	// inode size, feature flags) used when initializing test images.
	FSParams MkfsOptions
	// OverlayWrapped indicates that Impl mounts the ext4 image as the upper
	// layer of an overlayfs root at /work, where overlayfs reports directory
	// st_nlink == 1 and virtual inode numbers.
	OverlayWrapped bool
}

func (r *SuiteRunner) mkfs(t *testing.T, imgPath string, sizeBytes uint64) MkfsResult {
	t.Helper()
	opts := r.FSParams
	opts.SizeBytes = sizeBytes
	return MkfsExt4WithOptions(t, imgPath, opts)
}

func (r *SuiteRunner) diffSnapshots(want, got *TreeSnapshot) string {
	return cmpDiffSnapshots(want, got, snapshotNormOpts{stripInoAndTime: true, stripDirNlink: r.OverlayWrapped})
}

func (r *SuiteRunner) diffSnapshotsExact(want, got *TreeSnapshot) string {
	return DiffSnapshotsExact(want, got, r.OverlayWrapped)
}

func (r *SuiteRunner) diffResults(want, got ExecResult) string {
	return cmpDiffResults(want, got, r.OverlayWrapped)
}

func missingExpectedCaps(impl Backend, expected Capability) Capability {
	if impl == nil {
		return 0
	}
	return expected &^ impl.Caps()
}

// RunAll executes all ext4 compatibility test suites as subtests.
func (r *SuiteRunner) RunAll(t *testing.T) {
	if missing := missingExpectedCaps(r.Impl, r.ExpectedCaps); missing != 0 {
		t.Fatalf("regression on %s: expected capabilities %s are not advertised", r.Impl.Name(), missing)
	}
	t.Run("PrimitiveVectors", r.RunPrimitiveVectors)
	t.Run("FormatAndGeometry", r.RunFormatAndGeometry)
	t.Run("DifferentialScenarios", r.RunDifferentialScenarios)
	t.Run("ParallelDAG", r.RunParallelDAG)
	t.Run("BidirectionalJournal", r.RunBidirectionalJournal)
	t.Run("PrefixCrashConsistency", r.RunPrefixCrashConsistency)
	t.Run("SeededDifferentialFuzzer", r.RunSeededDifferentialFuzzer)
	t.Run("BoundaryAndENOSPC", r.RunBoundaryAndENOSPC)
	t.Run("CorruptImageSafety", r.RunCorruptImageSafety)
}

type dxHashVector struct {
	name      string
	version   uint8
	seed      [4]uint32
	input     string
	wantMajor uint32
	wantMinor uint32
}

// Authoritative Linux/e2fsprogs (debugfs dx_hash) golden HTree hash vectors.
var goldenDXHashVectors = []dxHashVector{
	{
		name:      "half_md4_zero_seed",
		version:   ext4abi.DXHashHalfMD4,
		seed:      [4]uint32{0, 0, 0, 0},
		input:     "hello.txt",
		wantMajor: 0xa26e1d86,
		wantMinor: 0x133b3f98,
	},
	{
		name:      "half_md4_nonzero_seed",
		version:   ext4abi.DXHashHalfMD4,
		seed:      [4]uint32{0x01010101, 0x02020202, 0x03030303, 0x04040404},
		input:     "hello.txt",
		wantMajor: 0x99af80b4,
		wantMinor: 0x81e75ede,
	},
	{
		name:      "tea_zero_seed",
		version:   ext4abi.DXHashTea,
		seed:      [4]uint32{0, 0, 0, 0},
		input:     "hello.txt",
		wantMajor: 0x5107c3f2,
		wantMinor: 0x03840cb7,
	},
	{
		name:      "legacy_zero_seed",
		version:   ext4abi.DXHashLegacy,
		seed:      [4]uint32{0, 0, 0, 0},
		input:     "hello.txt",
		wantMajor: 0x65a05776,
		wantMinor: 0x0,
	},
}

// RunPrimitiveVectors checks byte-exact deterministic primitives (Castagnoli
// CRC32C and HTree Half-MD4/TEA/Legacy hashes) against Linux golden vectors.
func (r *SuiteRunner) RunPrimitiveVectors(t *testing.T) {
	po, ok := r.Impl.(PrimitiveOracle)
	if !ok {
		t.Skipf("backend %s does not expose PrimitiveOracle", r.Impl.Name())
	}

	t.Run("CRC32C", (&crcVectorSubtest{runner: r, po: po}).run)
	t.Run("HTreeHash", (&dxHashSubtest{runner: r, po: po}).run)
}

type crcVectorSubtest struct {
	runner *SuiteRunner
	po     PrimitiveOracle
}

func (s *crcVectorSubtest) run(t *testing.T) {
	RequireCaps(t, s.runner.Impl, s.runner.ExpectedCaps, CapSuperblockCsum)
	// Standard iSCSI/Castagnoli check vector ("123456789"): rawCRC32C(~0, data)
	// equals ~0xe3069283 = 0x1cf96d7c.
	const wantCheck = ^uint32(0xe3069283)
	if got := s.po.CRC32C(^uint32(0), []byte("123456789")); got != wantCheck {
		t.Fatalf("CRC32C(123456789) = 0x%08x, want 0x%08x", got, wantCheck)
	}
	wantEmpty := RawCRC32C(^uint32(0), nil)
	if got := s.po.CRC32C(^uint32(0), nil); got != wantEmpty {
		t.Fatalf("CRC32C(empty) = 0x%08x, want 0x%08x", got, wantEmpty)
	}
}

type dxHashSubtest struct {
	runner *SuiteRunner
	po     PrimitiveOracle
}

func (s *dxHashSubtest) run(t *testing.T) {
	RequireCaps(t, s.runner.Impl, s.runner.ExpectedCaps, CapHTreeRead)
	for _, vec := range goldenDXHashVectors {
		gotMajor, gotMinor := s.po.DXHash(vec.version, vec.seed, vec.input)
		if gotMajor != vec.wantMajor || gotMinor != vec.wantMinor {
			t.Errorf("%s: DXHash(%d, %q) = (0x%08x, 0x%08x), want (0x%08x, 0x%08x)",
				vec.name, vec.version, vec.input, gotMajor, gotMinor, vec.wantMajor, vec.wantMinor)
		}
	}
}

type formatSizeSubtest struct {
	runner *SuiteRunner
	name   string
	size   uint64
}

func (s *formatSizeSubtest) run(t *testing.T) {
	imgPath := filepath.Join(t.TempDir(), s.name+".ext4")
	if err := s.runner.Impl.Format(t, imgPath, s.size); err != nil {
		t.Fatalf("%s Format(%d): %v", s.runner.Impl.Name(), s.size, err)
	}
	RunE2fsck(t, imgPath)
	if s.runner.Oracle != nil && s.runner.Oracle.Caps()&CapRead != 0 {
		snap, err := s.runner.Oracle.Snapshot(t, imgPath, MountOptions{ReadOnly: true})
		if err != nil {
			t.Fatalf("oracle %s failed to mount formatted image: %v", s.runner.Oracle.Name(), err)
		}
		if len(snap.Entries) != 0 {
			t.Fatalf("expected empty freshly formatted image, got %d entries", len(snap.Entries))
		}
	}
}

// RunFormatAndGeometry validates formatting across single-group and
// multi-group image sizes with e2fsck -fn and oracle mountability.
func (r *SuiteRunner) RunFormatAndGeometry(t *testing.T) {
	RequireCaps(t, r.Impl, r.ExpectedCaps, CapFormat)
	cases := []formatSizeSubtest{
		{runner: r, name: "16MiB_single_group", size: 16 << 20},
		{runner: r, name: "64MiB_single_group", size: 64 << 20},
		{runner: r, name: "256MiB_multi_group", size: 256 << 20},
	}
	for i := range cases {
		t.Run(cases[i].name, cases[i].run)
	}
}

type diffScenario struct {
	name string
	need Capability
	ops  []Op
}

func buildDifferentialScenarios() []diffScenario {
	fastSym := strings.Repeat("a", ext4abi.FastSymlinkMaxLen)   // 59 bytes
	slowSym := strings.Repeat("b", ext4abi.FastSymlinkMaxLen+1) // 60 bytes

	htreeOps := make([]Op, 0, 260)
	htreeOps = append(htreeOps, Op{Kind: OpMkdir, Path: "bigdir", Mode: 0o755})
	for i := 0; i < 240; i++ {
		htreeOps = append(htreeOps, Op{
			Kind:   OpWriteFile,
			Path:   fmt.Sprintf("bigdir/entry_%04d_name.txt", i),
			Data:   []byte(fmt.Sprintf("payload-%d", i)),
			Create: true,
			Mode:   0o644,
		})
	}
	for i := 0; i < 120; i += 2 {
		htreeOps = append(htreeOps, Op{Kind: OpUnlink, Path: fmt.Sprintf("bigdir/entry_%04d_name.txt", i)})
	}

	return []diffScenario{
		{
			name: "basic_crud_and_hardlinks",
			need: CapFormat | CapRead | CapExtentWrite | CapNamespace,
			ops: []Op{
				{Kind: OpMkdir, Path: "dir", Mode: 0o755},
				{Kind: OpWriteFile, Path: "dir/a.txt", Data: []byte("hello ext4"), Create: true, Mode: 0o644},
				{Kind: OpLink, Path: "dir/a.txt", NewPath: "dir/a_hard.txt"},
				{Kind: OpWriteFile, Path: "dir/a_hard.txt", Offset: 6, Data: []byte("EXT4!"), Create: false},
				{Kind: OpRename, Path: "dir/a.txt", NewPath: "dir/b.txt"},
				{Kind: OpRename, Path: "dir/b.txt", NewPath: "dir/a_hard.txt", Flags: unix.RENAME_NOREPLACE},
				{Kind: OpFsync, Path: "dir/b.txt"},
				{Kind: OpFsync, Path: "dir"},
			},
		},
		{
			name: "sparse_holes_and_truncate",
			need: CapFormat | CapRead,
			ops: []Op{
				{Kind: OpWriteFile, Path: "sparse.bin", Offset: 0, Data: bytes.Repeat([]byte("A"), 4096), Create: true, Mode: 0o644},
				{Kind: OpWriteFile, Path: "sparse.bin", Offset: 64 * 4096, Data: bytes.Repeat([]byte("B"), 4096)},
				{Kind: OpWriteFile, Path: "sparse.bin", Offset: 4 * 4096, Data: bytes.Repeat([]byte("C"), 8192)},
				{Kind: OpTruncate, Path: "sparse.bin", Length: 65*4096 + 123},
				{Kind: OpTruncate, Path: "sparse.bin", Length: 5 * 4096},
				{Kind: OpFsync, Path: "sparse.bin"},
			},
		},
		{
			name: "punch_hole",
			need: CapFormat | CapRead,
			ops: []Op{
				{Kind: OpWriteFile, Path: "hole.bin", Offset: 0, Data: bytes.Repeat([]byte("H"), 16*4096), Create: true, Mode: 0o644},
				{Kind: OpPunchHole, Path: "hole.bin", Offset: 4 * 4096, Length: 8 * 4096},
				{Kind: OpWriteFile, Path: "hole.bin", Offset: 6 * 4096, Data: bytes.Repeat([]byte("P"), 4096)},
				{Kind: OpFsync, Path: "hole.bin"},
			},
		},
		{
			name: "symlinks_59_fast_vs_60_slow",
			need: CapFormat | CapRead | CapNamespace,
			ops: []Op{
				{Kind: OpSymlink, Path: "fast59", Target: fastSym},
				{Kind: OpSymlink, Path: "slow60", Target: slowSym},
				{Kind: OpSymlink, Path: "long200", Target: strings.Repeat("x", 200)},
				{Kind: OpFsync, Path: ""},
			},
		},
		{
			name: "rename_exchange_and_errors",
			need: CapFormat | CapRead | CapNamespace,
			ops: []Op{
				{Kind: OpWriteFile, Path: "x", Data: []byte("one"), Create: true},
				{Kind: OpWriteFile, Path: "y", Data: []byte("two"), Create: true},
				{Kind: OpRename, Path: "x", NewPath: "y", Flags: unix.RENAME_EXCHANGE},
				{Kind: OpUnlink, Path: "does_not_exist"},
				{Kind: OpMkdir, Path: "nonempty", Mode: 0o755},
				{Kind: OpWriteFile, Path: "nonempty/child", Data: []byte("c"), Create: true},
				{Kind: OpRmdir, Path: "nonempty"},
				{Kind: OpUnlink, Path: "nonempty/child"},
				{Kind: OpRmdir, Path: "nonempty"},
			},
		},
		{
			name: "xattrs_inline_and_external",
			need: CapFormat | CapRead | CapNamespace | CapXattr,
			ops: []Op{
				{Kind: OpWriteFile, Path: "xa", Data: []byte("data"), Create: true},
				{Kind: OpSetXattr, Path: "xa", Name: "user.small", Data: []byte("v1")},
				{Kind: OpSetXattr, Path: "xa", Name: "user.large", Data: bytes.Repeat([]byte("Z"), 2048)},
				{Kind: OpSetXattr, Path: "xa", Name: "user.small", Data: []byte("v2-updated")},
				{Kind: OpRemoveXattr, Path: "xa", Name: "user.large"},
				{Kind: OpSetXattr, Path: "xa", Name: "user.ext2", Data: bytes.Repeat([]byte("Q"), 1500)},
				{Kind: OpFsync, Path: "xa"},
			},
		},
		{
			name: "htree_promotion_and_deletes",
			need: CapFormat | CapRead | CapNamespace | CapHTreeRead | CapHTreeWrite,
			ops:  htreeOps,
		},
		{
			name: "open_unlinked_orphan_cleanup",
			need: CapFormat | CapRead | CapExtentWrite | CapTruncateOrphan | CapNamespace,
			ops: []Op{
				{Kind: OpOpenUnlinkKeep, Path: "orphan.bin", Data: bytes.Repeat([]byte("O"), 16384)},
				{Kind: OpWriteFile, Path: "survivor.txt", Data: []byte("still here"), Create: true},
				{Kind: OpFsync, Path: "survivor.txt"},
			},
		},
	}
}

type diffScenarioSubtest struct {
	runner *SuiteRunner
	sc     diffScenario
}

func (s *diffScenarioSubtest) run(t *testing.T) {
	need := s.sc.need | OpsRequiredCaps(s.sc.ops)
	RequireCaps(t, s.runner.Impl, s.runner.ExpectedCaps, need)
	if s.runner.Oracle == nil {
		t.Skip("no oracle backend configured")
	}

	dir := t.TempDir()
	implImg := filepath.Join(dir, "impl.ext4")
	oracleImg := filepath.Join(dir, "oracle.ext4")

	// Start both backends from identical mkfs.ext4 images so only filesystem
	// execution behavior is compared.
	s.runner.mkfs(t, implImg, 16<<20)
	copyFile(t, implImg, oracleImg)

	want, err := s.runner.Oracle.ExecOps(t, oracleImg, MountOptions{}, s.sc.ops)
	if err != nil {
		t.Fatalf("oracle %s ExecOps: %v", s.runner.Oracle.Name(), err)
	}
	got, err := s.runner.Impl.ExecOps(t, implImg, MountOptions{}, s.sc.ops)
	if err != nil {
		t.Fatalf("impl %s ExecOps: %v", s.runner.Impl.Name(), err)
	}

	RunE2fsck(t, oracleImg)
	RunE2fsck(t, implImg)

	if diff := s.runner.diffResults(want, got); diff != "" {
		t.Fatalf("differential mismatch (%s vs %s):\n%s", s.runner.Oracle.Name(), s.runner.Impl.Name(), diff)
	}
	if err := CheckSimilarBlockUsage(want.Snapshot, got.Snapshot); err != nil {
		t.Fatalf("scenario %s: %v", s.sc.name, err)
	}
}

// RunParallelDAG executes concurrent operation DAGs with multi-outcome
// serialization predicates and parallel seeded fuzzing, asserting e2fsck
// integrity, cross-implementation exact tree identity (including inodes and
// timestamps), and post-remount stability.
func (r *SuiteRunner) RunParallelDAG(t *testing.T) {
	RequireCaps(t, r.Impl, r.ExpectedCaps, CapFormat|CapRead|CapExtentWrite|CapNamespace)
	dagImpl, ok := r.Impl.(DAGBackend)
	if !ok {
		t.Skipf("backend %s does not implement DAGBackend", r.Impl.Name())
	}

	t.Run("disjoint_offset_writes", (&parallelDisjointSubtest{runner: r, dagImpl: dagImpl}).run)
	t.Run("concurrent_create_and_write", (&parallelDisjointSubtest{runner: r, dagImpl: dagImpl, create: true}).run)
	t.Run("concurrent_write_and_rename", (&parallelWriteRenameSubtest{runner: r, dagImpl: dagImpl}).run)
	t.Run("concurrent_dir_creates_unlinks", (&parallelDirChurnSubtest{runner: r, dagImpl: dagImpl}).run)
	t.Run("parallel_seeded_fuzz", (&parallelFuzzSubtest{runner: r, dagImpl: dagImpl}).run)
}

func (r *SuiteRunner) verifySameImageMountAndRemount(t *testing.T, label, imgPath string, initialSnap *TreeSnapshot) {
	t.Helper()
	RunE2fsck(t, imgPath)

	remountSnap, err := r.Impl.Snapshot(t, imgPath, MountOptions{ReadOnly: true})
	if err != nil {
		t.Fatalf("%s: impl remount Snapshot: %v", label, err)
	}
	if diff := r.diffSnapshotsExact(initialSnap, remountSnap); diff != "" {
		t.Fatalf("%s: unmount-then-remount mismatch on impl:\n%s", label, diff)
	}

	if r.Oracle != nil && r.Oracle.Caps()&CapRead != 0 {
		oracleSnap, err := r.Oracle.Snapshot(t, imgPath, MountOptions{ReadOnly: true})
		if err != nil {
			t.Fatalf("%s: oracle read-only mount failed: %v", label, err)
		}
		if r.OverlayWrapped {
			oracleSnap = extractSubtree(oracleSnap, "work/")
		}
		if diff := r.diffSnapshotsExact(oracleSnap, remountSnap); diff != "" {
			t.Fatalf("%s: same-image cross-implementation mismatch (oracle vs impl):\n%s", label, diff)
		}
	}
}

func extractSubtree(snap *TreeSnapshot, prefix string) *TreeSnapshot {
	if snap == nil {
		return nil
	}
	out := *snap
	out.Entries = make(map[string]EntrySnapshot)
	for k, v := range snap.Entries {
		if strings.HasPrefix(k, prefix) {
			out.Entries[strings.TrimPrefix(k, prefix)] = v
		}
	}
	return &out
}

type parallelDisjointSubtest struct {
	runner  *SuiteRunner
	dagImpl DAGBackend
	create  bool
}

func (s *parallelDisjointSubtest) run(t *testing.T) {
	dir := t.TempDir()
	imgPath := filepath.Join(dir, "disjoint.ext4")
	s.runner.mkfs(t, imgPath, 16<<20)

	const blockSize = 4096
	var dag OpDAG
	var after, writers []string
	if !s.create {
		dag.Nodes = append(dag.Nodes, OpNode{ID: "init", Op: Op{Kind: OpWriteFile, Path: "shared.bin", Data: make([]byte, 4*blockSize), Create: true, Trunc: true}})
		after = []string{"init"}
	}
	// With O_CREAT all writers start from a missing name. Every open must
	// succeed and contribute its own block, regardless of who creates it.
	var combined []byte
	for i, fill := range []byte("ABCD") {
		id := fmt.Sprintf("w%d", i)
		data := bytes.Repeat([]byte{fill}, blockSize)
		dag.Nodes = append(dag.Nodes, OpNode{
			ID: id, After: after,
			Op: Op{Kind: OpWriteFile, Path: "shared.bin", Offset: int64(i * blockSize), Data: data, Create: s.create},
		})
		writers = append(writers, id)
		combined = append(combined, data...)
	}
	dag.Nodes = append(dag.Nodes, OpNode{ID: "sync", After: writers, Op: Op{Kind: OpFsync, Path: "shared.bin"}})
	wantHash := sha256Hex(combined)
	res, err := s.dagImpl.ExecDAG(t, imgPath, MountOptions{}, dag)
	if err != nil {
		t.Fatalf("ExecDAG(disjoint): %v", err)
	}
	if err := requireDAGNodesSucceeded(dag, res); err != nil {
		t.Fatalf("disjoint offset writes node results failed: %v", err)
	}
	if err := FileHashPred("shared.bin", wantHash).Check(res.Snapshot); err != nil {
		t.Fatalf("disjoint offset writes predicate failed: %v", err)
	}
	s.runner.verifySameImageMountAndRemount(t, t.Name(), imgPath, res.Snapshot)
}

func requireDAGNodesSucceeded(dag OpDAG, res DAGResult) error {
	for _, n := range dag.Nodes {
		errno, ok := res.Results[n.ID]
		if !ok {
			return fmt.Errorf("missing result for node %q", n.ID)
		}
		if errno != 0 {
			return fmt.Errorf("node %q returned errno %d, want 0", n.ID, errno)
		}
	}
	return nil
}

func verifyWriteRenameDAGResult(dag OpDAG, res DAGResult, initHash, updHash string) error {
	for _, n := range dag.Nodes {
		if _, ok := res.Results[n.ID]; !ok {
			return fmt.Errorf("missing result for node %q", n.ID)
		}
	}
	for _, id := range []string{"seed", "rename", "sync"} {
		if errno := res.Results[id]; errno != 0 {
			return fmt.Errorf("node %q returned errno %d, want 0", id, errno)
		}
	}
	writeErrno := res.Results["write"]
	switch writeErrno {
	case 0:
		if err := AllOfPred(FileAbsentPred("target.txt"), FileHashPred("moved.txt", updHash)).Check(res.Snapshot); err != nil {
			return fmt.Errorf("write succeeded (errno=0) but snapshot did not reflect updated contents: %w", err)
		}
	case int(unix.ENOENT):
		if err := AllOfPred(FileAbsentPred("target.txt"), FileHashPred("moved.txt", initHash)).Check(res.Snapshot); err != nil {
			return fmt.Errorf("write returned ENOENT but snapshot did not preserve initial contents: %w", err)
		}
	default:
		return fmt.Errorf("node %q returned unexpected errno %d (want 0 or ENOENT)", "write", writeErrno)
	}
	return nil
}

// GenerateRandomDAG races regular files in fixed directories on one mount.
// Only leaf names can disappear or collide. Writes use O_CREAT without O_EXCL.
func isAllowedParallelFuzzErrno(op Op, errno int) bool {
	switch errno {
	case 0:
		return true
	case int(unix.ENOENT):
		switch op.Kind {
		case OpReadFile, OpTruncate, OpRename, OpLink, OpUnlink, OpSetXattr:
			return true
		case OpWriteFile:
			return !op.Create
		}
	case int(unix.EEXIST):
		return op.Kind == OpLink || (op.Kind == OpRename && op.Flags&unix.RENAME_NOREPLACE != 0)
	}
	return false
}

func verifyParallelFuzzDAGResult(dag OpDAG, res DAGResult, anchorHash string) error {
	workerCount := 0
	workerSucceeded := 0
	for _, n := range dag.Nodes {
		errno, ok := res.Results[n.ID]
		if !ok {
			return fmt.Errorf("missing result for node %q", n.ID)
		}
		if strings.HasPrefix(n.ID, "init_") || strings.HasPrefix(n.ID, "anchor_") || n.ID == "root_fsync" {
			if errno != 0 {
				return fmt.Errorf("deterministic node %q failed with errno %d", n.ID, errno)
			}
			continue
		}
		workerCount++
		if !isAllowedParallelFuzzErrno(n.Op, errno) {
			return fmt.Errorf("worker node %q (%s %q, flags=%#x, create=%t) returned unexpected errno %d", n.ID, n.Op.Kind, n.Op.Path, n.Op.Flags, n.Op.Create, errno)
		}
		if errno == 0 {
			workerSucceeded++
		}
	}
	if workerCount > 0 && workerSucceeded == 0 {
		return fmt.Errorf("all %d parallel fuzz worker nodes returned errors", workerCount)
	}
	if err := FileHashPred("dag_anchor.txt", anchorHash).Check(res.Snapshot); err != nil {
		return fmt.Errorf("anchor check failed: %w", err)
	}
	return nil
}

type parallelWriteRenameSubtest struct {
	runner  *SuiteRunner
	dagImpl DAGBackend
}

func (s *parallelWriteRenameSubtest) run(t *testing.T) {
	dir := t.TempDir()
	imgPath := filepath.Join(dir, "write_rename.ext4")
	s.runner.mkfs(t, imgPath, 16<<20)

	initData := []byte("initial-version")
	updData := []byte("updated-version")
	initHash := sha256Hex(initData)
	updHash := sha256Hex(updData)

	dag := OpDAG{
		Nodes: []OpNode{
			{ID: "seed", Op: Op{Kind: OpWriteFile, Path: "target.txt", Data: initData, Create: true, Trunc: true}},
			{ID: "write", After: []string{"seed"}, Op: Op{Kind: OpWriteFile, Path: "target.txt", Data: updData, Create: false, Trunc: true}},
			{ID: "rename", After: []string{"seed"}, Op: Op{Kind: OpRename, Path: "target.txt", NewPath: "moved.txt"}},
			{ID: "sync", After: []string{"write", "rename"}, Op: Op{Kind: OpFsync, Path: ""}},
		},
	}
	res, err := s.dagImpl.ExecDAG(t, imgPath, MountOptions{}, dag)
	if err != nil {
		t.Fatalf("ExecDAG(write_rename): %v", err)
	}
	// Acceptable serializations:
	//   1) write opened target.txt before rename (errno 0): moved.txt has updData, target.txt absent.
	//   2) rename completed before write opened target.txt (errno ENOENT): moved.txt has initData, target.txt absent.
	if err := verifyWriteRenameDAGResult(dag, res, initHash, updHash); err != nil {
		t.Fatalf("concurrent write+rename verification failed: %v", err)
	}
	s.runner.verifySameImageMountAndRemount(t, "concurrent_write_and_rename", imgPath, res.Snapshot)
}

type parallelDirChurnSubtest struct {
	runner  *SuiteRunner
	dagImpl DAGBackend
}

func (s *parallelDirChurnSubtest) run(t *testing.T) {
	dir := t.TempDir()
	imgPath := filepath.Join(dir, "dir_churn.ext4")
	s.runner.mkfs(t, imgPath, 16<<20)

	nodes := []OpNode{
		{ID: "mk", Op: Op{Kind: OpMkdir, Path: "pdir", Mode: 0o755}},
	}
	var tails []string
	var keepPreds []StatePredicate
	for w := 0; w < 4; w++ {
		prev := "mk"
		for k := 0; k < 8; k++ {
			name := fmt.Sprintf("pdir/w%d_f%d.txt", w, k)
			payload := []byte(fmt.Sprintf("worker-%d-file-%d", w, k))
			cid := fmt.Sprintf("c_%d_%d", w, k)
			nodes = append(nodes, OpNode{
				ID:    cid,
				After: []string{prev},
				Op:    Op{Kind: OpWriteFile, Path: name, Data: payload, Create: true, Trunc: true},
			})
			prev = cid
			if k%2 == 0 {
				uid := fmt.Sprintf("u_%d_%d", w, k)
				nodes = append(nodes, OpNode{
					ID:    uid,
					After: []string{prev},
					Op:    Op{Kind: OpUnlink, Path: name},
				})
				prev = uid
				keepPreds = append(keepPreds, FileAbsentPred(name))
			} else {
				keepPreds = append(keepPreds, FileHashPred(name, sha256Hex(payload)))
			}
		}
		tails = append(tails, prev)
	}
	nodes = append(nodes, OpNode{ID: "sync", After: tails, Op: Op{Kind: OpFsync, Path: "pdir"}})
	dag := OpDAG{Nodes: nodes}

	res, err := s.dagImpl.ExecDAG(t, imgPath, MountOptions{}, dag)
	if err != nil {
		t.Fatalf("ExecDAG(dir_churn): %v", err)
	}
	if err := requireDAGNodesSucceeded(dag, res); err != nil {
		t.Fatalf("dir churn node results failed: %v", err)
	}
	if err := AllOfPred(keepPreds...).Check(res.Snapshot); err != nil {
		t.Fatalf("dir churn predicate failed: %v", err)
	}
	s.runner.verifySameImageMountAndRemount(t, "concurrent_dir_creates_unlinks", imgPath, res.Snapshot)
}

type parallelFuzzSubtest struct {
	runner  *SuiteRunner
	dagImpl DAGBackend
}

func (s *parallelFuzzSubtest) run(t *testing.T) {
	// Only the implementation executes the DAG. The oracle reads the final image.
	caps := s.runner.Impl.Caps()
	for _, seed := range []int64{11, 29} {
		dir := t.TempDir()
		imgPath := filepath.Join(dir, fmt.Sprintf("pfuzz_%d.ext4", seed))
		s.runner.mkfs(t, imgPath, 16<<20)

		dag, anchorHash := GenerateRandomDAG(seed, 4, 12, caps)
		res, err := s.dagImpl.ExecDAG(t, imgPath, MountOptions{BatchedCommit: true}, dag)
		if err != nil {
			t.Fatalf("seed %d ExecDAG: %v", seed, err)
		}
		if err := verifyParallelFuzzDAGResult(dag, res, anchorHash); err != nil {
			t.Fatalf("seed %d parallel fuzz verification failed: %v", seed, err)
		}
		s.runner.verifySameImageMountAndRemount(t, fmt.Sprintf("parallel_fuzz_seed_%d", seed), imgPath, res.Snapshot)
	}
}

// RunDifferentialScenarios compares deterministic workloads step-by-step
// (errnos + normalized TreeSnapshot + e2fsck) between Impl and Oracle.
func (r *SuiteRunner) RunDifferentialScenarios(t *testing.T) {
	scenarios := buildDifferentialScenarios()
	for i := range scenarios {
		sub := &diffScenarioSubtest{runner: r, sc: scenarios[i]}
		t.Run(scenarios[i].name, sub.run)
	}
}

// RunBidirectionalJournal verifies:
//   - Dirty JBD2 journal generated by Impl replays cleanly on Oracle/e2fsck.
//   - Dirty JBD2 journal generated by Linux/Oracle (and checked-in fixtures)
//     replays cleanly on Impl.
//   - Ping-pong alternating clean mounts between Impl and Oracle preserve
//     e2fsck integrity and logical state.
func (r *SuiteRunner) RunBidirectionalJournal(t *testing.T) {
	t.Run("ImplDirtyToOracleReplay", r.runImplDirtyToOracle)
	t.Run("OracleDirtyToImplReplay", r.runOracleDirtyToImpl)
	t.Run("ProgrammaticDirtyFixtures", r.runProgrammaticDirtyFixtures)
	t.Run("CheckedInLinuxFixtures", r.runCheckedInLinuxFixtures)
	t.Run("PingPongAlternatingWriters", r.runPingPong)
}

func (r *SuiteRunner) runImplDirtyToOracle(t *testing.T) {
	RequireCaps(t, r.Impl, r.ExpectedCaps, CapFormat|CapRead|CapJBD2Commit|CapExtentWrite|CapNamespace)
	dir := t.TempDir()
	imgPath := filepath.Join(dir, "impl_dirty.ext4")
	r.mkfs(t, imgPath, 16<<20)

	ops := []Op{
		{Kind: OpMkdir, Path: "jdir", Mode: 0o755},
		{Kind: OpWriteFile, Path: "jdir/f1.txt", Data: []byte("journal-payload-1"), Create: true},
		{Kind: OpWriteFile, Path: "jdir/f2.txt", Data: bytes.Repeat([]byte("J"), 8192), Create: true},
		{Kind: OpRename, Path: "jdir/f1.txt", NewPath: "jdir/f1_renamed.txt"},
		{Kind: OpFsync, Path: "jdir/f1_renamed.txt"},
		{Kind: OpFsync, Path: "jdir/f2.txt"},
		{Kind: OpFsync, Path: "jdir"},
	}

	res, err := r.Impl.ExecOps(t, imgPath, MountOptions{CaptureDirtyJournal: true, FsyncBarriers: true}, ops)
	if err != nil {
		t.Fatalf("impl ExecOps(CaptureDirtyJournal): %v", err)
	}
	requireAllOpsSucceeded(t, "impl dirty journal workload", res, len(ops))
	jsum := DumpJournal(t, imgPath)
	t.Logf("impl dirty journal summary: start=%d seq=%d txs=%d desc=%d rev=%d commit=%d",
		jsum.JournalStart, jsum.SequenceStart, jsum.TransactionCount, jsum.DescriptorCount, jsum.RevokeCount, jsum.CommitCount)
	if jsum.JournalStart == 0 || jsum.TransactionCount == 0 {
		t.Fatalf("expected non-empty dirty impl journal, got start=%d txs=%d\n%s",
			jsum.JournalStart, jsum.TransactionCount, jsum.RawOutput)
	}

	if r.Oracle != nil && r.Oracle.Caps()&CapJBD2Replay != 0 {
		// Replay on real Linux oracle (RW mount triggers kernel JBD2 recovery).
		oracleSnap, err := r.Oracle.Snapshot(t, imgPath, MountOptions{ReadOnly: false})
		if err != nil {
			t.Fatalf("oracle replay mount failed: %v", err)
		}
		RunE2fsck(t, imgPath)
		if diff := r.diffSnapshots(res.Snapshot, oracleSnap); diff != "" {
			t.Fatalf("post-replay snapshot mismatch (impl vs oracle):\n%s", diff)
		}
		// Verify unmount-then-remount and cross-implementation exact identity
		// (including inode numbers and timestamps) on the recovered image.
		oracleRemount, err := r.Oracle.Snapshot(t, imgPath, MountOptions{ReadOnly: true})
		if err != nil {
			t.Fatalf("oracle post-recovery remount failed: %v", err)
		}
		if diff := r.diffSnapshotsExact(oracleSnap, oracleRemount); diff != "" {
			t.Fatalf("post-recovery unmount-then-remount mismatch (oracle):\n%s", diff)
		}
		implRemount, err := r.Impl.Snapshot(t, imgPath, MountOptions{ReadOnly: true})
		if err != nil {
			t.Fatalf("impl post-recovery remount failed: %v", err)
		}
		if diff := r.diffSnapshotsExact(oracleSnap, implRemount); diff != "" {
			t.Fatalf("post-recovery exact snapshot mismatch (oracle vs impl):\n%s", diff)
		}
		return
	}
	ReplayWithE2fsck(t, imgPath)
}

func (r *SuiteRunner) runOracleDirtyToImpl(t *testing.T) {
	RequireCaps(t, r.Impl, r.ExpectedCaps, CapRead|CapJBD2Replay)
	if r.Oracle == nil || r.Oracle.Caps()&CapJBD2Commit == 0 {
		t.Skip("no writable oracle backend configured")
	}

	dir := t.TempDir()
	oracleImg := filepath.Join(dir, "linux_dirty.ext4")
	implImg := filepath.Join(dir, "linux_dirty_for_impl.ext4")
	r.mkfs(t, oracleImg, 16<<20)

	ops := []Op{
		{Kind: OpMkdir, Path: "ldir", Mode: 0o755},
		{Kind: OpWriteFile, Path: "ldir/a.txt", Data: []byte("from-linux-jbd2"), Create: true},
		{Kind: OpWriteFile, Path: "ldir/b.txt", Data: bytes.Repeat([]byte("L"), 12288), Create: true},
		{Kind: OpRename, Path: "ldir/a.txt", NewPath: "ldir/a_moved.txt"},
		{Kind: OpFsync, Path: "ldir/a_moved.txt"},
		{Kind: OpFsync, Path: "ldir/b.txt"},
		{Kind: OpFsync, Path: "ldir"},
	}

	oracleRes, err := r.Oracle.ExecOps(t, oracleImg, MountOptions{CaptureDirtyJournal: true, FsyncBarriers: true}, ops)
	if err != nil {
		t.Fatalf("oracle ExecOps(CaptureDirtyJournal): %v", err)
	}
	requireAllOpsSucceeded(t, "oracle dirty journal workload", oracleRes, len(ops))
	jsum := DumpJournal(t, oracleImg)
	if jsum.JournalStart == 0 || jsum.TransactionCount == 0 {
		t.Fatalf("expected non-empty dirty oracle journal, got start=%d txs=%d\n%s",
			jsum.JournalStart, jsum.TransactionCount, jsum.RawOutput)
	}
	copyFile(t, oracleImg, implImg)

	// Replay one copy with Oracle and the other copy with Impl, then compare.
	wantSnap, err := r.Oracle.Snapshot(t, oracleImg, MountOptions{ReadOnly: false})
	if err != nil {
		t.Fatalf("oracle replay snapshot: %v", err)
	}
	gotSnap, err := r.Impl.Snapshot(t, implImg, MountOptions{ReadOnly: false})
	if err != nil {
		t.Fatalf("impl replay snapshot: %v", err)
	}
	RunE2fsck(t, implImg)
	if diff := r.diffSnapshotsExact(wantSnap, gotSnap); diff != "" {
		t.Fatalf("Linux dirty journal replay exact mismatch (oracle vs impl):\n%s", diff)
	}
	// Verify post-recovery unmount-then-remount yields the exact same view.
	implRemount, err := r.Impl.Snapshot(t, implImg, MountOptions{ReadOnly: true})
	if err != nil {
		t.Fatalf("impl post-recovery remount: %v", err)
	}
	if diff := r.diffSnapshotsExact(gotSnap, implRemount); diff != "" {
		t.Fatalf("post-recovery unmount-then-remount mismatch (impl):\n%s", diff)
	}
}

type dirtyVariantSubtest struct {
	runner  *SuiteRunner
	variant DirtyJournalVariant
}

func (s *dirtyVariantSubtest) run(t *testing.T) {
	dir := t.TempDir()
	imgPath := filepath.Join(dir, string(s.variant)+".ext4")
	MkfsExt4(t, imgPath, 16<<20)
	BuildDirtyJBD2Fixture(t, imgPath, s.variant)

	if _, err := s.runner.Impl.Snapshot(t, imgPath, MountOptions{ReadOnly: false}); err != nil {
		t.Fatalf("impl failed to replay %s dirty fixture: %v", s.variant, err)
	}
	RunE2fsck(t, imgPath)
	raw, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatalf("read replayed image: %v", err)
	}
	var sb ext4abi.SuperBlock
	sb.UnmarshalUnsafe(raw[ext4abi.SuperBlockOffset : ext4abi.SuperBlockOffset+ext4abi.SuperBlockSize])
	volName := strings.TrimRight(string(sb.VolumeName[:]), "\x00")
	if s.variant == DirtyVariantRevoke {
		if volName != "" {
			t.Fatalf("revoke variant must not replay revoked block 0: VolumeName=%q", volName)
		}
	} else if volName != "dirty-replayed" {
		t.Fatalf("%s variant did not replay block 0: VolumeName=%q, want %q", s.variant, volName, "dirty-replayed")
	}
	if s.variant == DirtyVariantEscape {
		gotMagic := binary.BigEndian.Uint32(raw[0:4])
		if gotMagic != ext4abi.JBD2MagicNumber {
			t.Fatalf("escape variant did not restore JBD2 magic 0x%x at block 0[0:4]: got 0x%x", ext4abi.JBD2MagicNumber, gotMagic)
		}
	}
}

func (r *SuiteRunner) runProgrammaticDirtyFixtures(t *testing.T) {
	RequireCaps(t, r.Impl, r.ExpectedCaps, CapRead|CapJBD2Replay)
	variants := []DirtyJournalVariant{
		DirtyVariantBasic,
		DirtyVariantRevoke,
		DirtyVariantWrap,
		DirtyVariantEscape,
	}
	for _, v := range variants {
		sub := &dirtyVariantSubtest{runner: r, variant: v}
		t.Run(string(v), sub.run)
	}
}

func (r *SuiteRunner) runCheckedInLinuxFixtures(t *testing.T) {
	RequireCaps(t, r.Impl, r.ExpectedCaps, CapRead|CapJBD2Replay)
	if r.FixtureDir == "" {
		t.Skip("no FixtureDir configured")
	}
	matches, err := filepath.Glob(filepath.Join(r.FixtureDir, "linux_dirty_*.ext4.gz"))
	if err != nil {
		t.Fatalf("glob fixtures: %v", err)
	}
	if len(matches) == 0 {
		t.Skip("no linux_dirty_*.ext4.gz fixtures present (run testdata/gen_fixtures.sh with sudo to generate)")
	}
	for _, gzPath := range matches {
		sub := &gzipFixtureSubtest{runner: r, gzPath: gzPath}
		t.Run(filepath.Base(gzPath), sub.run)
	}
}

type gzipFixtureSubtest struct {
	runner *SuiteRunner
	gzPath string
}

func (s *gzipFixtureSubtest) run(t *testing.T) {
	dir := t.TempDir()
	implImg := filepath.Join(dir, "impl.ext4")
	refImg := filepath.Join(dir, "ref.ext4")
	LoadGzipFixture(t, s.gzPath, implImg)
	copyFile(t, implImg, refImg)

	gotSnap, err := s.runner.Impl.Snapshot(t, implImg, MountOptions{ReadOnly: false})
	if err != nil {
		t.Fatalf("impl replay of %s failed: %v", s.gzPath, err)
	}
	RunE2fsck(t, implImg)

	if s.runner.Oracle != nil && s.runner.Oracle.Caps()&CapJBD2Replay != 0 {
		wantSnap, err := s.runner.Oracle.Snapshot(t, refImg, MountOptions{ReadOnly: false})
		if err != nil {
			t.Fatalf("oracle replay of %s failed: %v", s.gzPath, err)
		}
		if diff := s.runner.diffSnapshotsExact(wantSnap, gotSnap); diff != "" {
			t.Fatalf("fixture %s mismatch:\n%s", s.gzPath, diff)
		}
	}
}

func (r *SuiteRunner) runPingPong(t *testing.T) {
	RequireCaps(t, r.Impl, r.ExpectedCaps, CapFormat|CapRead|CapJBD2Commit|CapExtentWrite|CapNamespace)
	if r.Oracle == nil || r.Oracle.Caps()&CapNamespace == 0 {
		t.Skip("no writable oracle backend configured")
	}

	dir := t.TempDir()
	imgPath := filepath.Join(dir, "pingpong.ext4")
	if err := r.Impl.Format(t, imgPath, 16<<20); err != nil {
		t.Fatalf("impl Format: %v", err)
	}
	RunE2fsck(t, imgPath)

	for cycle := 0; cycle < 3; cycle++ {
		implOps := []Op{
			{Kind: OpMkdir, Path: fmt.Sprintf("gvisor_%d", cycle), Mode: 0o755},
			{Kind: OpWriteFile, Path: fmt.Sprintf("gvisor_%d/data.bin", cycle), Data: bytes.Repeat([]byte{byte('G' + cycle)}, 8192), Create: true},
			{Kind: OpFsync, Path: fmt.Sprintf("gvisor_%d/data.bin", cycle)},
		}
		implRes, err := r.Impl.ExecOps(t, imgPath, MountOptions{}, implOps)
		if err != nil {
			t.Fatalf("cycle %d impl ExecOps: %v", cycle, err)
		}
		requireAllOpsSucceeded(t, fmt.Sprintf("cycle %d impl", cycle), implRes, len(implOps))
		RunE2fsck(t, imgPath)

		oracleOps := []Op{
			{Kind: OpMkdir, Path: fmt.Sprintf("linux_%d", cycle), Mode: 0o755},
			{Kind: OpWriteFile, Path: fmt.Sprintf("linux_%d/data.bin", cycle), Data: bytes.Repeat([]byte{byte('L' + cycle)}, 8192), Create: true},
			{Kind: OpRename, Path: fmt.Sprintf("gvisor_%d/data.bin", cycle), NewPath: fmt.Sprintf("linux_%d/moved_from_gvisor.bin", cycle)},
			{Kind: OpFsync, Path: fmt.Sprintf("linux_%d", cycle)},
		}
		oracleRes, err := r.Oracle.ExecOps(t, imgPath, MountOptions{}, oracleOps)
		if err != nil {
			t.Fatalf("cycle %d oracle ExecOps: %v", cycle, err)
		}
		requireAllOpsSucceeded(t, fmt.Sprintf("cycle %d oracle", cycle), oracleRes, len(oracleOps))
		RunE2fsck(t, imgPath)

		implSnap, err := r.Impl.Snapshot(t, imgPath, MountOptions{ReadOnly: true})
		if err != nil {
			t.Fatalf("cycle %d impl Snapshot: %v", cycle, err)
		}
		if diff := r.diffSnapshotsExact(oracleRes.Snapshot, implSnap); diff != "" {
			t.Fatalf("cycle %d ping-pong mismatch:\n%s", cycle, diff)
		}
	}
}

// RunPrefixCrashConsistency uses RecordingBlockDevice (for in-process
// DeviceRunner backends) to materialize prefix, intra-epoch reordered, and torn
// block crash images and verify recovery with both Impl and e2fsck/Oracle.
func (r *SuiteRunner) RunPrefixCrashConsistency(t *testing.T) {
	RequireCaps(t, r.Impl, r.ExpectedCaps, CapFormat|CapRead|CapJBD2Replay|CapJBD2Commit|CapExtentWrite|CapNamespace)
	dr, ok := r.Impl.(DeviceRunner)
	if !ok {
		t.Skipf("backend %s does not implement DeviceRunner (block-level prefix replay)", r.Impl.Name())
	}

	const imgSize = 16 << 20
	baseDev := NewMemDevice(imgSize)
	if err := dr.FormatDevice(t, baseDev, imgSize); err != nil {
		t.Fatalf("FormatDevice: %v", err)
	}
	baseBytes := baseDev.Bytes()

	v1Data := []byte("must-survive-v1")
	v2Data := []byte("must-survive-v2")
	v1Hash := sha256Hex(v1Data)
	v2Hash := sha256Hex(v2Data)

	rec := NewRecordingBlockDevice(baseDev)
	ops := []Op{
		{Kind: OpWriteFile, Path: "durable.txt", Data: v1Data, Create: true},
		{Kind: OpFsync, Path: "durable.txt"},
		{Kind: OpFsync, Path: ""},
		{Kind: OpDurabilityMarker, Name: "after_v1"},
		{Kind: OpWriteFile, Path: "tmp.txt", Data: v2Data, Create: true},
		{Kind: OpFsync, Path: "tmp.txt"},
		{Kind: OpRename, Path: "tmp.txt", NewPath: "durable.txt"},
		{Kind: OpFsync, Path: ""},
		{Kind: OpDurabilityMarker, Name: "after_atomic_rename"},
	}
	res, err := dr.ExecOpsOnDevice(t, rec, MountOptions{FsyncBarriers: true}, ops)
	if err != nil {
		t.Fatalf("ExecOpsOnDevice: %v", err)
	}
	requireAllOpsSucceeded(t, "prefix crash workload", res, len(ops))
	requireFileHash(t, "final workload snapshot", res.Snapshot, "durable.txt", v2Hash)
	if _, exists := res.Snapshot.Entries["tmp.txt"]; exists {
		t.Fatalf("final workload snapshot: tmp.txt still exists after rename")
	}
	if rec.OOBWriteAttempts() != 0 {
		t.Fatalf("recorded %d out-of-bounds write attempts", rec.OOBWriteAttempts())
	}

	events := rec.Events()
	cutV1 := findMarkerEventIndex(t, events, "after_v1")
	cutV2 := findMarkerEventIndex(t, events, "after_atomic_rename")
	if cutV1 == 0 || cutV2 <= cutV1 {
		t.Fatalf("expected recorded events before each durability marker, got cutV1=%d cutV2=%d", cutV1, cutV2)
	}
	if !hasSyncEvent(events[:cutV1]) {
		t.Fatalf("expected at least one Sync barrier before %q (events[:%d])", "after_v1", cutV1)
	}
	if !hasSyncEvent(events[cutV1:cutV2]) {
		t.Fatalf("expected at least one Sync barrier between %q and %q (events[%d:%d])", "after_v1", "after_atomic_rename", cutV1, cutV2)
	}

	// Sample prefixes across the full event stream (all events if <= 64, else
	// evenly strided + all Sync barriers and durability markers).
	stride := 1
	if len(events) > 64 {
		stride = len(events) / 64
	}
	tmpDir := t.TempDir()
	implPath := filepath.Join(tmpDir, "crash_impl.ext4")
	rawPath := filepath.Join(tmpDir, "crash_raw.ext4")
	defer removeFileIgnoreErr(implPath)
	defer removeFileIgnoreErr(rawPath)

	for i := 0; i <= len(events); i++ {
		isBarrier := i > 0 && i <= len(events) && events[i-1].Kind == EventSync
		if i%stride != 0 && !isBarrier && i != cutV1 && i != cutV2 && i != len(events) {
			continue
		}
		label := fmt.Sprintf("prefix_%d", i)
		crashImg := MaterializePrefix(baseBytes, events, i)
		implSnap := verifyCrashImage(t, dr, r.Oracle, implPath, rawPath, label, crashImg)
		switch {
		case i == cutV1:
			requireFileHash(t, label, implSnap, "durable.txt", v1Hash)
		case i > cutV1 && i < cutV2:
			requireFileHash(t, label, implSnap, "durable.txt", v1Hash, v2Hash)
		case i >= cutV2:
			requireFileHash(t, label, implSnap, "durable.txt", v2Hash)
			if _, exists := implSnap.Entries["tmp.txt"]; exists {
				t.Fatalf("%s: tmp.txt reappeared after durable rename", label)
			}
		}
	}

	// Verify intra-epoch reordered subsets across early epochs and at both
	// durability marker epochs. Mask 0 drops all unsynced writes in the target
	// epoch, verifying that everything needed at each marker was synced before
	// the marker executed.
	v1Epoch := events[cutV1].Epoch
	v2Epoch := events[cutV2].Epoch
	for _, ep := range sampleCrashEpochs(rec.Epochs(), v1Epoch, v2Epoch) {
		for _, mask := range []uint64{0x0, 0x1, 0x2, 0x5, 0xa} {
			label := fmt.Sprintf("reorder_ep%d_m%x", ep, mask)
			crashImg := MaterializeReordered(baseBytes, events, ep, mask)
			implSnap := verifyCrashImage(t, dr, r.Oracle, implPath, rawPath, label, crashImg)
			switch {
			case ep >= v2Epoch:
				requireFileHash(t, label, implSnap, "durable.txt", v2Hash)
				if _, exists := implSnap.Entries["tmp.txt"]; exists {
					t.Fatalf("%s: tmp.txt reappeared after durable rename", label)
				}
			case ep == v1Epoch && mask == 0:
				requireFileHash(t, label, implSnap, "durable.txt", v1Hash)
			case ep >= v1Epoch:
				requireFileHash(t, label, implSnap, "durable.txt", v1Hash, v2Hash)
			}
		}
	}

	// Tear a 4 KiB block write past the primary superblock (e.g. a JBD2
	// journal or metadata block) at a 512-byte sector boundary in each phase
	// so CSUM_V3 must detect the torn block and cleanly roll back.
	verifyTornBlockPhase(t, dr, r.Oracle, implPath, rawPath, baseBytes, events, 0, cutV1, cutV1, cutV2, v1Hash, v2Hash)
	verifyTornBlockPhase(t, dr, r.Oracle, implPath, rawPath, baseBytes, events, cutV1+1, cutV2, cutV1, cutV2, v1Hash, v2Hash)
	verifyTornBlockPhase(t, dr, r.Oracle, implPath, rawPath, baseBytes, events, cutV2+1, len(events), cutV1, cutV2, v1Hash, v2Hash)
}

func verifyCrashImage(t *testing.T, dr DeviceRunner, oracle Backend, implPath, rawPath, label string, crashBytes []byte) *TreeSnapshot {
	t.Helper()
	implDev := NewMemDeviceFromBytes(crashBytes)
	implSnap, err := dr.SnapshotDevice(t, implDev, MountOptions{ReadOnly: false})
	if err != nil {
		t.Fatalf("%s: impl crash recovery failed: %v", label, err)
	}
	// Verify e2fsck cleanliness and unmount-then-remount stability after recovery.
	if err := os.WriteFile(implPath, implDev.Bytes(), 0o644); err != nil {
		t.Fatalf("write %s: %v", implPath, err)
	}
	RunE2fsck(t, implPath)
	remountSnap, err := dr.SnapshotDevice(t, implDev, MountOptions{ReadOnly: true})
	if err != nil {
		t.Fatalf("%s: impl post-recovery remount failed: %v", label, err)
	}
	if diff := DiffSnapshotsExact(implSnap, remountSnap, false); diff != "" {
		t.Fatalf("%s: post-recovery unmount-then-remount mismatch:\n%s", label, diff)
	}

	// Verify e2fsck/oracle recovery of the raw crashed image agrees with impl
	// (including inode numbers and timestamps).
	if err := os.WriteFile(rawPath, crashBytes, 0o644); err != nil {
		t.Fatalf("write %s: %v", rawPath, err)
	}
	if oracle != nil && oracle.Caps()&CapJBD2Replay != 0 {
		oracleSnap, err := oracle.Snapshot(t, rawPath, MountOptions{ReadOnly: false})
		if err != nil {
			t.Fatalf("%s: oracle crash recovery failed: %v", label, err)
		}
		RunE2fsck(t, rawPath)
		if diff := DiffSnapshotsExact(oracleSnap, implSnap, false); diff != "" {
			t.Fatalf("%s: post-crash exact divergence (oracle vs impl):\n%s", label, diff)
		}
		return implSnap
	}
	ReplayWithE2fsck(t, rawPath)
	return implSnap
}

func requireAllOpsSucceeded(t *testing.T, label string, res ExecResult, expectedCount int) {
	t.Helper()
	if len(res.Results) != expectedCount {
		t.Fatalf("%s: got %d op results, want %d", label, len(res.Results), expectedCount)
	}
	for _, r := range res.Results {
		if r.Errno != 0 {
			t.Fatalf("%s: op %d failed with errno %d", label, r.Index, r.Errno)
		}
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func requireFileHash(t *testing.T, label string, snap *TreeSnapshot, path string, allowedHashes ...string) {
	t.Helper()
	if snap == nil {
		t.Fatalf("%s: nil snapshot", label)
	}
	entry, ok := snap.Entries[path]
	if !ok {
		t.Fatalf("%s: expected %q to exist after recovery", label, path)
	}
	if entry.Type != "reg" {
		t.Fatalf("%s: expected %q to be a regular file, got %q", label, path, entry.Type)
	}
	for _, want := range allowedHashes {
		if entry.SHA256 == want {
			return
		}
	}
	t.Fatalf("%s: %q sha256 = %s, want one of %v", label, path, entry.SHA256, allowedHashes)
}

func hasSyncEvent(events []IOEvent) bool {
	for _, ev := range events {
		if ev.Kind == EventSync {
			return true
		}
	}
	return false
}

func findMarkerEventIndex(t *testing.T, events []IOEvent, name string) int {
	t.Helper()
	idx := -1
	for i, ev := range events {
		if ev.Kind == EventMarker && ev.Name == name {
			if idx >= 0 {
				t.Fatalf("durability marker %q recorded multiple times (indices %d and %d)", name, idx, i)
			}
			idx = i
		}
	}
	if idx < 0 {
		t.Fatalf("durability marker %q was not recorded on device; DeviceRunner must call MarkerDevice.Mark(op.Name) when executing OpDurabilityMarker", name)
	}
	return idx
}

func sampleCrashEpochs(totalEpochs int, mustInclude ...int) []int {
	seen := make(map[int]struct{})
	var epochs []int
	for ep := 0; ep < totalEpochs && ep < 4; ep++ {
		seen[ep] = struct{}{}
		epochs = append(epochs, ep)
	}
	for _, ep := range mustInclude {
		if ep < 0 || ep >= totalEpochs {
			continue
		}
		if _, ok := seen[ep]; ok {
			continue
		}
		seen[ep] = struct{}{}
		epochs = append(epochs, ep)
	}
	return epochs
}

func verifyTornBlockPhase(t *testing.T, dr DeviceRunner, oracle Backend, implPath, rawPath string, baseBytes []byte, events []IOEvent, start, end int, cutV1, cutV2 int, v1Hash, v2Hash string) {
	t.Helper()
	for i := start; i < end && i < len(events); i++ {
		ev := events[i]
		if ev.Kind != EventWrite || ev.Offset < 4096 || len(ev.Data) != 4096 {
			continue
		}
		label := fmt.Sprintf("torn_%d", i)
		crashImg := MaterializeTornBlock(baseBytes, events, i, 512)
		implSnap := verifyCrashImage(t, dr, oracle, implPath, rawPath, label, crashImg)
		if i > cutV2 {
			requireFileHash(t, label, implSnap, "durable.txt", v2Hash)
			if _, exists := implSnap.Entries["tmp.txt"]; exists {
				t.Fatalf("%s: tmp.txt reappeared after durable rename", label)
			}
		} else if i > cutV1 {
			requireFileHash(t, label, implSnap, "durable.txt", v1Hash, v2Hash)
		}
		return
	}
}

func removeFileIgnoreErr(path string) {
	_ = os.Remove(path)
}

type fuzzerSeedSubtest struct {
	runner *SuiteRunner
	seed   int64
	count  int
}

type diffShrinkPred struct {
	t      *testing.T
	runner *SuiteRunner
}

func (p *diffShrinkPred) Fails(ops []Op) bool {
	dir := p.t.TempDir()
	implImg := filepath.Join(dir, "impl.ext4")
	oracleImg := filepath.Join(dir, "oracle.ext4")
	p.runner.mkfs(p.t, implImg, 16<<20)
	copyFile(p.t, implImg, oracleImg)

	want, errW := p.runner.Oracle.ExecOps(p.t, oracleImg, MountOptions{}, ops)
	got, errG := p.runner.Impl.ExecOps(p.t, implImg, MountOptions{}, ops)
	if (errW != nil) != (errG != nil) {
		return true
	}
	if errW != nil {
		return false
	}
	return p.runner.diffResults(want, got) != ""
}

func (s *fuzzerSeedSubtest) run(t *testing.T) {
	caps := s.runner.Impl.Caps() & s.runner.Oracle.Caps()
	ops := GenerateRandomOps(s.seed, s.count, caps)

	dir := t.TempDir()
	implImg := filepath.Join(dir, "impl.ext4")
	oracleImg := filepath.Join(dir, "oracle.ext4")
	s.runner.mkfs(t, implImg, 16<<20)
	copyFile(t, implImg, oracleImg)

	want, err := s.runner.Oracle.ExecOps(t, oracleImg, MountOptions{}, ops)
	if err != nil {
		t.Fatalf("seed %d oracle ExecOps: %v", s.seed, err)
	}
	got, err := s.runner.Impl.ExecOps(t, implImg, MountOptions{}, ops)
	if err != nil {
		t.Fatalf("seed %d impl ExecOps: %v", s.seed, err)
	}

	RunE2fsck(t, implImg)
	if diff := s.runner.diffResults(want, got); diff != "" {
		minimal := ShrinkOps(ops, &diffShrinkPred{t: t, runner: s.runner})
		minJSON, _ := json.MarshalIndent(minimal, "", "  ")
		t.Fatalf("seed %d differential failure (shrunk %d -> %d ops):\n%s\nminimal repro:\n%s",
			s.seed, len(ops), len(minimal), diff, string(minJSON))
	}
	if err := CheckSimilarBlockUsage(want.Snapshot, got.Snapshot); err != nil {
		t.Fatalf("seed %d: %v", s.seed, err)
	}
}

// RunSeededDifferentialFuzzer runs deterministic seeded random POSIX workloads
// against Oracle and Impl, shrinking any divergence to a minimal reproducer.
func (r *SuiteRunner) RunSeededDifferentialFuzzer(t *testing.T) {
	RequireCaps(t, r.Impl, r.ExpectedCaps, CapFormat|CapRead|CapExtentWrite|CapNamespace)
	if r.Oracle == nil || r.Oracle.Caps()&CapNamespace == 0 {
		t.Skip("no writable oracle backend configured")
	}
	for _, seed := range []int64{1, 42, 1337} {
		sub := &fuzzerSeedSubtest{runner: r, seed: seed, count: 60}
		t.Run(fmt.Sprintf("seed_%d", seed), sub.run)
	}
}

// RunBoundaryAndENOSPC exercises tight-image ENOSPC rollback and FaultBlockDevice
// I/O error recovery.
func (r *SuiteRunner) RunBoundaryAndENOSPC(t *testing.T) {
	RequireCaps(t, r.Impl, r.ExpectedCaps, CapFormat|CapRead|CapAlloc|CapExtentWrite|CapNamespace)

	t.Run("TightImageENOSPC", r.runTightImageENOSPC)
	t.Run("TightImageInodeENOSPC", r.runTightImageInodeENOSPC)
	t.Run("FaultInjectionEIO", r.runFaultInjectionEIO)
}

func (r *SuiteRunner) runTightImageInodeENOSPC(t *testing.T) {
	dir := t.TempDir()
	imgPath := filepath.Join(dir, "tight_inodes.ext4")
	opts := r.FSParams
	opts.SizeBytes = 16 << 20
	opts.InodeCount = 256
	MkfsExt4WithOptions(t, imgPath, opts)

	ops := []Op{
		{Kind: OpFillInodes, Path: "inodes_dir", Length: 0},
	}
	res, err := r.Impl.ExecOps(t, imgPath, MountOptions{}, ops)
	if err != nil {
		t.Fatalf("ExecOps(OpFillInodes) fatal error: %v", err)
	}
	if len(res.Results) != 1 || res.Results[0].Errno != int(unix.ENOSPC) {
		t.Fatalf("expected ENOSPC exhausting 256-inode image, got %+v", res.Results)
	}
	RunE2fsck(t, imgPath)

	cleanupOps := make([]Op, 0, 17)
	for i := 0; i < 16; i++ {
		cleanupOps = append(cleanupOps, Op{Kind: OpUnlink, Path: fmt.Sprintf("inodes_dir/i_%06d", i)})
	}
	cleanupOps = append(cleanupOps, Op{
		Kind:   OpWriteFile,
		Path:   "reclaimed_inode.txt",
		Data:   []byte("ok"),
		Create: true,
	})
	cleanupRes, err := r.Impl.ExecOps(t, imgPath, MountOptions{}, cleanupOps)
	if err != nil {
		t.Fatalf("post-inode-ENOSPC cleanup ExecOps: %v", err)
	}
	last := cleanupRes.Results[len(cleanupRes.Results)-1]
	if last.Errno != 0 {
		t.Fatalf("expected file creation after inode reclamation to succeed, got errno %d", last.Errno)
	}
	RunE2fsck(t, imgPath)
}

func (r *SuiteRunner) runTightImageENOSPC(t *testing.T) {
	dir := t.TempDir()
	imgPath := filepath.Join(dir, "tight.ext4")
	// 16 MiB image (minimum 4 KiB-block journaled ext4 size, ~11 MiB usable
	// data space after 4 MiB journal and metadata). Writing 15 MiB guarantees
	// hitting ENOSPC cleanly.
	if err := r.Impl.Format(t, imgPath, 16<<20); err != nil {
		t.Fatalf("Format(16MiB): %v", err)
	}
	chunk := bytes.Repeat([]byte("N"), 256*1024)
	ops := make([]Op, 0, 64)
	for i := 0; i < 60; i++ {
		ops = append(ops, Op{
			Kind:   OpWriteFile,
			Path:   fmt.Sprintf("fill_%02d.bin", i),
			Data:   chunk,
			Create: true,
		})
	}
	res, err := r.Impl.ExecOps(t, imgPath, MountOptions{}, ops)
	if err != nil {
		t.Fatalf("ExecOps during ENOSPC fill returned fatal error: %v", err)
	}
	sawENOSPC := false
	for _, item := range res.Results {
		if item.Errno == int(unix.ENOSPC) {
			sawENOSPC = true
			break
		}
	}
	if !sawENOSPC {
		t.Fatalf("expected at least one ENOSPC when writing 15 MiB into a 16 MiB image")
	}
	RunE2fsck(t, imgPath)

	// Delete filled files and verify space is cleanly reclaimed.
	cleanupOps := make([]Op, 0, 62)
	for i := 0; i < 60; i++ {
		cleanupOps = append(cleanupOps, Op{Kind: OpUnlink, Path: fmt.Sprintf("fill_%02d.bin", i)})
	}
	cleanupOps = append(cleanupOps, Op{
		Kind:   OpWriteFile,
		Path:   "reclaimed.bin",
		Data:   chunk,
		Create: true,
	})
	cleanupRes, err := r.Impl.ExecOps(t, imgPath, MountOptions{}, cleanupOps)
	if err != nil {
		t.Fatalf("post-ENOSPC cleanup ExecOps: %v", err)
	}
	last := cleanupRes.Results[len(cleanupRes.Results)-1]
	if last.Errno != 0 {
		t.Fatalf("expected write after space reclamation to succeed, got errno %d", last.Errno)
	}
	RunE2fsck(t, imgPath)
}

func (r *SuiteRunner) runFaultInjectionEIO(t *testing.T) {
	dr, ok := r.Impl.(DeviceRunner)
	if !ok {
		t.Skipf("backend %s does not implement DeviceRunner", r.Impl.Name())
	}
	const imgSize = 16 << 20
	baseDev := NewMemDevice(imgSize)
	if err := dr.FormatDevice(t, baseDev, imgSize); err != nil {
		t.Fatalf("FormatDevice: %v", err)
	}
	faultDev := NewFaultBlockDevice(baseDev, 3, 0, true /* stickyCutOff */, unix.EIO)
	ops := []Op{
		{Kind: OpWriteFile, Path: "a.bin", Data: bytes.Repeat([]byte("F"), 8192), Create: true},
		{Kind: OpFsync, Path: "a.bin"},
		{Kind: OpWriteFile, Path: "b.bin", Data: bytes.Repeat([]byte("G"), 8192), Create: true},
		{Kind: OpFsync, Path: "b.bin"},
	}
	res, execErr := dr.ExecOpsOnDevice(t, faultDev, MountOptions{FsyncBarriers: true}, ops)
	if !faultDev.Tripped() {
		t.Fatalf("expected FaultBlockDevice to trip during workload (execErr=%v)", execErr)
	}
	sawEIO := errors.Is(execErr, unix.EIO)
	for _, opRes := range res.Results {
		if opRes.Errno == int(unix.EIO) {
			sawEIO = true
			break
		}
	}
	if !sawEIO {
		t.Fatalf("expected injected EIO in ExecOpsOnDevice error (%v) or op results (%+v)", execErr, res.Results)
	}

	// Image must still recover cleanly with e2fsck after mid-write EIO cut-off.
	imgPath := filepath.Join(t.TempDir(), "fault.ext4")
	if err := os.WriteFile(imgPath, baseDev.Bytes(), 0o644); err != nil {
		t.Fatalf("write fault image: %v", err)
	}
	ReplayWithE2fsck(t, imgPath)
}

// RunCorruptImageSafety feeds adversarial/corrupt images to Impl and verifies
// it fails cleanly without panicking, hanging, or writing out of bounds.
func (r *SuiteRunner) RunCorruptImageSafety(t *testing.T) {
	RequireCaps(t, r.Impl, r.ExpectedCaps, CapRead)

	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.ext4")
	r.mkfs(t, basePath, 8<<20)
	baseBytes, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatalf("read base image: %v", err)
	}

	cases := r.corruptCases(t, baseBytes)
	for i := range cases {
		t.Run(cases[i].name, cases[i].run)
	}
}

func (r *SuiteRunner) corruptCases(t *testing.T, baseBytes []byte) []corruptCase {
	t.Helper()
	gdtOffset, blockSize := corruptionGeometry(t, baseBytes)
	return []corruptCase{
		{name: "zeroed_image", runner: r, data: make([]byte, len(baseBytes))},
		{name: "wipe_superblock", runner: r, data: CorruptBytes(baseBytes, ext4abi.SuperBlockOffset, ext4abi.SuperBlockSize, 0)},
		{name: "random_noise_superblock", runner: r, data: CorruptBytes(baseBytes, ext4abi.SuperBlockOffset, ext4abi.SuperBlockSize, 101)},
		{name: "random_noise_gdt", runner: r, data: CorruptBytes(baseBytes, gdtOffset, blockSize, 202)},
		{name: "random_noise_block", runner: r, data: CorruptBytes(baseBytes, 32*blockSize, blockSize, 303)},
		{name: "bad_magic", runner: r, data: mutateSuperblockMagic(baseBytes, 0xDEAD)},
		{name: "huge_log_block_size", runner: r, data: mutateLogBlockSize(baseBytes, 99)},
		{name: "cyclic_orphan_head", runner: r, data: mutateLastOrphan(baseBytes, ext4abi.RootIno)},
	}
}

// corruptionGeometry reads the pristine image. The primary group descriptor
// table starts in the block after the block that contains the superblock.
func corruptionGeometry(t *testing.T, image []byte) (gdtOffset, blockSize int64) {
	t.Helper()
	if len(image) < ext4abi.SuperBlockOffset+ext4abi.SuperBlockSize {
		t.Fatal("formatted image is too short for the superblock")
	}
	var sb ext4abi.SuperBlock
	sb.UnmarshalUnsafe(image[ext4abi.SuperBlockOffset:])
	if sb.LogBlockSize > 6 {
		t.Fatalf("invalid ext4 log block size %d", sb.LogBlockSize)
	}
	blockSize = 1024 << sb.LogBlockSize
	// On 1 KiB bigalloc images, FirstDataBlock is 0 but the superblock is in block 1.
	gdtOffset = (ext4abi.SuperBlockOffset/blockSize + 1) * blockSize
	if gdtOffset+blockSize > int64(len(image)) || 33*blockSize > int64(len(image)) {
		t.Fatalf("GDT or block 32 outside %d-byte image (GDT offset %d, block size %d)", len(image), gdtOffset, blockSize)
	}
	return gdtOffset, blockSize
}

type corruptCase struct {
	name   string
	runner *SuiteRunner
	data   []byte
}

func (c *corruptCase) run(t *testing.T) {
	imgPath := filepath.Join(t.TempDir(), c.name+".ext4")
	if err := os.WriteFile(imgPath, c.data, 0o644); err != nil {
		t.Fatalf("write corrupt image: %v", err)
	}
	// Must not panic; returning an error is expected for corrupt inputs.
	if dr, ok := c.runner.Impl.(DeviceRunner); ok {
		mem := NewMemDeviceFromBytes(c.data)
		rec := NewRecordingBlockDevice(mem)
		_, _ = dr.SnapshotDevice(t, rec, MountOptions{ReadOnly: true})
		if rec.OOBWriteAttempts() != 0 {
			t.Fatalf("corrupt image triggered %d out-of-bounds write attempts", rec.OOBWriteAttempts())
		}
		return
	}
	_, _ = c.runner.Impl.Snapshot(t, imgPath, MountOptions{ReadOnly: true})
}

func mutateSuperblockMagic(base []byte, magic uint16) []byte {
	cp := make([]byte, len(base))
	copy(cp, base)
	binary.LittleEndian.PutUint16(cp[ext4abi.SuperBlockOffset+0x38:], magic)
	return cp
}

func mutateLogBlockSize(base []byte, logBS uint32) []byte {
	cp := make([]byte, len(base))
	copy(cp, base)
	binary.LittleEndian.PutUint32(cp[ext4abi.SuperBlockOffset+0x18:], logBS)
	return cp
}

func mutateLastOrphan(base []byte, ino uint32) []byte {
	cp := make([]byte, len(base))
	copy(cp, base)
	binary.LittleEndian.PutUint32(cp[ext4abi.SuperBlockOffset+0xE8:], ino)
	return cp
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatalf("open %s: %v", src, err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatalf("create %s: %v", dst, err)
	}
	_, copyErr := out.ReadFrom(in)
	closeErr := out.Close()
	if copyErr != nil {
		t.Fatalf("copy %s to %s: %v", src, dst, copyErr)
	}
	if closeErr != nil {
		t.Fatalf("close %s: %v", dst, closeErr)
	}
}
