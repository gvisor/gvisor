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
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
	"gvisor.dev/gvisor/pkg/sync"
)

var castagnoliTable = crc32.MakeTable(crc32.Castagnoli)

// RawCRC32C computes Linux ext4/JBD2 Castagnoli CRC32C without pre/post bit
// inversion.
func RawCRC32C(seed uint32, data []byte) uint32 {
	return ^crc32.Update(^seed, castagnoliTable, data)
}

// FindTool locates an e2fsprogs/system binary. It checks $PATH first via
// exec.LookPath and only falls back to standard system directories because
// Debian/Ubuntu non-root shells and Bazel sandboxes often omit /sbin and
// /usr/sbin where e2fsprogs (mkfs.ext4, e2fsck, debugfs) are installed.
func FindTool(name string) (string, error) {
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	for _, dir := range []string{"/sbin", "/usr/sbin", "/bin", "/usr/bin"} {
		cand := dir + "/" + name
		if _, err := os.Stat(cand); err == nil {
			return cand, nil
		}
	}
	return "", fmt.Errorf("tool %q not found", name)
}

// RequireTool returns the path to name or skips the test if unavailable.
func RequireTool(t *testing.T, name string) string {
	t.Helper()
	p, err := FindTool(name)
	if err != nil {
		t.Skipf("%s not available on host: %v", name, err)
	}
	return p
}

// DefaultMkfsFeatures returns the default ext4 feature list used by MkfsExt4.
func DefaultMkfsFeatures() []string {
	return []string{
		"64bit",
		"extent",
		"flex_bg",
		"dir_index",
		"metadata_csum",
		"metadata_csum_seed",
		"sparse_super",
	}
}

// MkfsOptions configures ext4 filesystem creation via host mkfs.ext4.
type MkfsOptions struct {
	SizeBytes         uint64
	BlockSize         uint32   // defaults to 4096 when 0
	InodeSize         uint32   // defaults to 256 when 0
	InodeCount        uint32   // optional -N inode count override when > 0
	Features          []string // defaults to DefaultMkfsFeatures() when empty
	DisableOrphanFile *bool    // nil auto-probes ^orphan_file support
	ExtraArgs         []string
}

func (o MkfsOptions) withDefaults() MkfsOptions {
	out := o
	if out.BlockSize == 0 {
		out.BlockSize = 4096
	}
	if out.InodeSize == 0 {
		out.InodeSize = 256
	}
	if len(out.Features) == 0 {
		out.Features = DefaultMkfsFeatures()
	} else {
		out.Features = append([]string(nil), out.Features...)
	}
	return out
}

// MkfsResult captures the executed mkfs.ext4 invocation and combined output.
type MkfsResult struct {
	Binary   string
	Args     []string
	Features []string
	Output   []byte
}

var (
	mkfsFeatureMu        sync.Mutex
	mkfsSupportsNoOrphan = make(map[string]bool)
)

func runMkfs(mkfs, imgPath string, opts MkfsOptions, features []string) (MkfsResult, error) {
	args := make([]string, 0, 12+len(opts.ExtraArgs))
	args = append(args,
		"-q", "-F",
		"-b", strconv.FormatUint(uint64(opts.BlockSize), 10),
		"-I", strconv.FormatUint(uint64(opts.InodeSize), 10),
	)
	if opts.InodeCount > 0 {
		args = append(args, "-N", strconv.FormatUint(uint64(opts.InodeCount), 10))
	}
	args = append(args, "-O", strings.Join(features, ","))
	args = append(args, opts.ExtraArgs...)
	args = append(args, imgPath)
	out, err := exec.Command(mkfs, args...).CombinedOutput()
	return MkfsResult{
		Binary:   mkfs,
		Args:     args,
		Features: append([]string(nil), features...),
		Output:   out,
	}, err
}

func formatWithMkfs(mkfs, imgPath string, opts MkfsOptions) (MkfsResult, error) {
	opts = opts.withDefaults()
	baseFeatures := opts.Features
	noOrphanFeatures := append(append([]string(nil), baseFeatures...), "^orphan_file")

	if opts.DisableOrphanFile != nil {
		if *opts.DisableOrphanFile {
			return runMkfs(mkfs, imgPath, opts, noOrphanFeatures)
		}
		return runMkfs(mkfs, imgPath, opts, baseFeatures)
	}

	mkfsFeatureMu.Lock()
	supported, known := mkfsSupportsNoOrphan[mkfs]
	mkfsFeatureMu.Unlock()

	if known {
		if supported {
			return runMkfs(mkfs, imgPath, opts, noOrphanFeatures)
		}
		return runMkfs(mkfs, imgPath, opts, baseFeatures)
	}

	res, err := runMkfs(mkfs, imgPath, opts, noOrphanFeatures)
	if err == nil {
		mkfsFeatureMu.Lock()
		mkfsSupportsNoOrphan[mkfs] = true
		mkfsFeatureMu.Unlock()
		return res, nil
	}
	if strings.Contains(string(res.Output), "Invalid filesystem option set") {
		fallbackRes, fallbackErr := runMkfs(mkfs, imgPath, opts, baseFeatures)
		if fallbackErr == nil {
			mkfsFeatureMu.Lock()
			mkfsSupportsNoOrphan[mkfs] = false
			mkfsFeatureMu.Unlock()
			return fallbackRes, nil
		}
		return fallbackRes, fallbackErr
	}
	return res, err
}

// MkfsExt4WithOptions creates and formats imgPath using host mkfs.ext4 with
// structured filesystem parameters.
func MkfsExt4WithOptions(t *testing.T, imgPath string, opts MkfsOptions) MkfsResult {
	t.Helper()
	mkfs := RequireTool(t, "mkfs.ext4")
	f, err := os.OpenFile(imgPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatalf("create image %s: %v", imgPath, err)
	}
	if err := f.Truncate(int64(opts.SizeBytes)); err != nil {
		_ = f.Close()
		t.Fatalf("truncate image %s: %v", imgPath, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close image %s: %v", imgPath, err)
	}

	res, err := formatWithMkfs(mkfs, imgPath, opts)
	if err != nil {
		t.Fatalf("mkfs.ext4 %v failed: %v\n%s", res.Args, err, string(res.Output))
	}
	return res
}

// MkfsExt4 formats imgPath (truncated to sizeBytes) using host mkfs.ext4 with
// default filesystem options.
func MkfsExt4(t *testing.T, imgPath string, sizeBytes uint64) MkfsResult {
	t.Helper()
	return MkfsExt4WithOptions(t, imgPath, MkfsOptions{SizeBytes: sizeBytes})
}

// RunE2fsck runs `e2fsck -fn` (strict read-only integrity verification) on imgPath.
func RunE2fsck(t *testing.T, imgPath string) {
	t.Helper()
	e2fsck := RequireTool(t, "e2fsck")
	out, err := exec.Command(e2fsck, "-fn", imgPath).CombinedOutput()
	if err != nil {
		t.Fatalf("e2fsck -fn %s failed: %v\n%s", imgPath, err, string(out))
	}
}

// ReplayWithE2fsck replays any dirty JBD2 journal via `e2fsck -p` (which uses
// e2fsprogs's Linux-synced JBD2 recovery engine) and then verifies full
// filesystem integrity via `e2fsck -fn`.
func ReplayWithE2fsck(t *testing.T, imgPath string) {
	t.Helper()
	e2fsck := RequireTool(t, "e2fsck")
	cmd := exec.Command(e2fsck, "-p", imgPath)
	out, err := cmd.CombinedOutput()
	// e2fsck exit code 1 means filesystem errors were corrected (normal when
	// replaying a dirty journal); >= 2 indicates uncorrectable corruption.
	if err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok || exitErr.ExitCode() > 1 {
			t.Fatalf("e2fsck -p %s failed: %v\n%s", imgPath, err, string(out))
		}
	}
	RunE2fsck(t, imgPath)
}

// JournalSummary summarizes parsed JBD2 journal metadata from `debugfs logdump`.
type JournalSummary struct {
	RawOutput           string
	JournalStart        uint32
	SequenceStart       uint32
	TransactionCount    int
	DescriptorCount     int
	RevokeCount         int
	CommitCount         int
	ReplayedBlockCounts []uint64
}

var (
	reJournalStart = regexp.MustCompile(`Journal starts at block (\d+), transaction (\d+)`)
	reTxFound      = regexp.MustCompile(`Found expected sequence (\d+), type (\d+) \(([^)]+)\) at block (\d+)`)
	reFSBlock      = regexp.MustCompile(`FS block (\d+) logged at sequence`)
)

// DumpJournal runs `debugfs -R "logdump -a"` on imgPath and parses the
// committed JBD2 transaction summary.
func DumpJournal(t *testing.T, imgPath string) *JournalSummary {
	t.Helper()
	debugfs := RequireTool(t, "debugfs")
	out, err := exec.Command(debugfs, "-R", "logdump -a", imgPath).CombinedOutput()
	if err != nil {
		t.Fatalf("debugfs logdump %s failed: %v\n%s", imgPath, err, string(out))
	}
	text := string(out)
	sum := &JournalSummary{RawOutput: text}
	if m := reJournalStart.FindStringSubmatch(text); len(m) == 3 {
		if v, err := strconv.ParseUint(m[1], 10, 32); err == nil {
			sum.JournalStart = uint32(v)
		}
		if v, err := strconv.ParseUint(m[2], 10, 32); err == nil {
			sum.SequenceStart = uint32(v)
		}
	}
	for _, m := range reTxFound.FindAllStringSubmatch(text, -1) {
		if len(m) < 4 {
			continue
		}
		switch {
		case strings.Contains(m[3], "descriptor"):
			sum.DescriptorCount++
		case strings.Contains(m[3], "revoke"):
			sum.RevokeCount++
		case strings.Contains(m[3], "commit"):
			sum.CommitCount++
			sum.TransactionCount++
		}
	}
	for _, m := range reFSBlock.FindAllStringSubmatch(text, -1) {
		if len(m) == 2 {
			if blk, err := strconv.ParseUint(m[1], 10, 64); err == nil {
				sum.ReplayedBlockCounts = append(sum.ReplayedBlockCounts, blk)
			}
		}
	}
	return sum
}

// LoadGzipFixture decompresses a .ext4.gz fixture into dstPath using stdlib
// compress/gzip.
func LoadGzipFixture(t *testing.T, gzPath, dstPath string) {
	t.Helper()
	in, err := os.Open(gzPath)
	if err != nil {
		t.Fatalf("open fixture %s: %v", gzPath, err)
	}
	defer in.Close()
	zr, err := gzip.NewReader(in)
	if err != nil {
		t.Fatalf("gzip reader %s: %v", gzPath, err)
	}
	defer zr.Close()
	out, err := os.OpenFile(dstPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatalf("create fixture output %s: %v", dstPath, err)
	}
	defer out.Close()
	if _, err := io.Copy(out, zr); err != nil {
		t.Fatalf("decompress fixture %s: %v", gzPath, err)
	}
}

// DirtyJournalVariant identifies synthetic e2fsprogs-valid dirty JBD2 fixtures
// constructed programmatically for unprivileged unit tests.
type DirtyJournalVariant string

const (
	DirtyVariantBasic  DirtyJournalVariant = "basic"
	DirtyVariantRevoke DirtyJournalVariant = "revoke"
	DirtyVariantWrap   DirtyJournalVariant = "wrap"
	DirtyVariantEscape DirtyJournalVariant = "escape"
)

// BuildDirtyJBD2Fixture injects a valid CSUM_V3 JBD2 transaction into an
// existing 4 KiB-block mkfs.ext4 image (marking INCOMPAT_RECOVER and setting
// jbd2 s_start) so unprivileged unit tests can exercise dirty journal replay
// and verify compatibility with host `e2fsck -p` and `debugfs logdump`.
//
// The injected transaction updates a copy of block 0 (superblock volume name
// set to "dirty-replayed") so replaying the journal visibly mutates the
// superblock while remaining 100% e2fsck-clean.
func BuildDirtyJBD2Fixture(t *testing.T, imgPath string, variant DirtyJournalVariant) {
	t.Helper()
	raw, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatalf("read image %s: %v", imgPath, err)
	}
	const bs = 4096
	if len(raw) < bs*4 {
		t.Fatalf("image %s too small (%d bytes)", imgPath, len(raw))
	}

	// Parse ext4 superblock and locate inode 8 (journal) physical extent start.
	var sb ext4abi.SuperBlock
	sb.UnmarshalUnsafe(raw[ext4abi.SuperBlockOffset : ext4abi.SuperBlockOffset+ext4abi.SuperBlockSize])
	if sb.Magic != ext4abi.SuperMagic {
		t.Fatalf("bad ext4 superblock magic 0x%x", sb.Magic)
	}
	if uint32(1024)<<sb.LogBlockSize != bs {
		t.Fatalf("expected 4096-byte block size, got %d", uint32(1024)<<sb.LogBlockSize)
	}

	var gd32 ext4abi.GroupDesc32
	gd32.UnmarshalUnsafe(raw[bs : bs+ext4abi.MinDescSize])
	var gd64 ext4abi.GroupDesc64Ext
	if sb.DescSize >= ext4abi.DescSize64 {
		gd64.UnmarshalUnsafe(raw[bs+ext4abi.MinDescSize : bs+ext4abi.DescSize64])
	}
	inodeTableBlk := uint64(gd32.InodeTableLo) | (uint64(gd64.InodeTableHi) << 32)
	jInodeOff := inodeTableBlk*bs + uint64(ext4abi.JournalIno-1)*uint64(sb.InodeSize)
	var jInode ext4abi.InodeBase
	jInode.UnmarshalUnsafe(raw[jInodeOff : jInodeOff+ext4abi.MinInodeSize])

	var eh ext4abi.ExtentHeader
	eh.UnmarshalUnsafe(jInode.Block[:ext4abi.ExtentHeaderSize])
	if eh.Magic != ext4abi.ExtentMagic || eh.Depth != 0 || eh.Entries == 0 {
		t.Fatalf("unexpected journal inode extent header: %+v", eh)
	}
	jExtents := make([]ext4abi.ExtentLeaf, eh.Entries)
	for i := uint16(0); i < eh.Entries; i++ {
		off := ext4abi.ExtentHeaderSize + int(i)*ext4abi.ExtentEntrySize
		jExtents[i].UnmarshalUnsafe(jInode.Block[off : off+ext4abi.ExtentEntrySize])
	}
	jPhys0, ok := mapJournalBlock(jExtents, 0)
	if !ok {
		t.Fatalf("journal logical block 0 not mapped")
	}

	// Read JBD2 superblock in journal block 0.
	be := binary.BigEndian
	jsbOff := jPhys0 * bs
	jsbBuf := make([]byte, bs)
	copy(jsbBuf, raw[jsbOff:jsbOff+bs])
	if be.Uint32(jsbBuf[0:4]) != ext4abi.JBD2MagicNumber {
		t.Fatalf("bad JBD2 magic 0x%x at block %d", be.Uint32(jsbBuf[0:4]), jPhys0)
	}
	maxLen := be.Uint32(jsbBuf[16:20])
	first := be.Uint32(jsbBuf[20:24])
	seq := be.Uint32(jsbBuf[24:28])
	if seq == 0 {
		seq = 1
	}
	if maxLen <= first+4 {
		t.Fatalf("journal ring too small: first=%d maxLen=%d", first, maxLen)
	}
	// Ensure CSUM_V3 + 64-bit + Revoke features are enabled on the JBD2 superblock.
	jIncompat := be.Uint32(jsbBuf[40:44])
	jIncompat |= ext4abi.JBD2FeatureIncompatRevoke | ext4abi.JBD2FeatureIncompat64Bit | ext4abi.JBD2FeatureIncompatCsumV3
	jIncompat &^= ext4abi.JBD2FeatureIncompatCsumV2
	be.PutUint32(jsbBuf[40:44], jIncompat)
	jsbBuf[80] = ext4abi.JBD2CRC32CChksum

	var jUUID [16]byte
	copy(jUUID[:], jsbBuf[48:64])
	jSeed := RawCRC32C(^uint32(0), jUUID[:])

	// Prepare updated block 0 (mutated VolumeName + valid superblock checksum)
	// as the journaled payload to be replayed onto home block 0.
	updatedBlk0 := make([]byte, bs)
	copy(updatedBlk0, raw[0:bs])
	var updatedSB ext4abi.SuperBlock
	updatedSB.UnmarshalUnsafe(updatedBlk0[ext4abi.SuperBlockOffset : ext4abi.SuperBlockOffset+ext4abi.SuperBlockSize])
	updatedSB.FeatureIncompat |= ext4abi.IncompatRecover
	clear(updatedSB.VolumeName[:])
	copy(updatedSB.VolumeName[:], "dirty-replayed")
	updatedSB.MarshalUnsafe(updatedBlk0[ext4abi.SuperBlockOffset : ext4abi.SuperBlockOffset+ext4abi.SuperBlockSize])
	sbCsum := RawCRC32C(^uint32(0), updatedBlk0[ext4abi.SuperBlockOffset:ext4abi.SuperBlockOffset+ext4abi.SuperBlockChecksumOffset])
	binary.LittleEndian.PutUint32(updatedBlk0[ext4abi.SuperBlockOffset+ext4abi.SuperBlockChecksumOffset:], sbCsum)

	// Mark INCOMPAT_RECOVER on the un-replayed home superblock too.
	sb.FeatureIncompat |= ext4abi.IncompatRecover
	sb.MarshalUnsafe(raw[ext4abi.SuperBlockOffset : ext4abi.SuperBlockOffset+ext4abi.SuperBlockSize])
	homeCsum := RawCRC32C(^uint32(0), raw[ext4abi.SuperBlockOffset:ext4abi.SuperBlockOffset+ext4abi.SuperBlockChecksumOffset])
	binary.LittleEndian.PutUint32(raw[ext4abi.SuperBlockOffset+ext4abi.SuperBlockChecksumOffset:], homeCsum)

	startPos := first
	if variant == DirtyVariantWrap {
		// Start 2 blocks before the end of the journal ring so the transaction
		// wraps across maxLen -> first.
		startPos = maxLen - 2
	}

	pos := startPos

	// For DirtyVariantEscape, prepend a 4-byte JBD2 magic prefix in the unused
	// boot sector [0:4] of block 0 so the tag must set JBD2FlagEscape and zero
	// [0:4] inside the journal payload.
	payload := make([]byte, bs)
	copy(payload, updatedBlk0)
	var tagFlags uint32 = ext4abi.JBD2FlagSameUUID | ext4abi.JBD2FlagLastTag
	if variant == DirtyVariantEscape {
		be.PutUint32(payload[0:4], ext4abi.JBD2MagicNumber)
		tagFlags |= ext4abi.JBD2FlagEscape
	}

	// Prepare logged on-journal block (zeroing first 4 bytes if escaped).
	// Linux fs/jbd2/journal.c and e2fsprogs e2fsck/recovery.c compute the
	// CSUM_V3 tag checksum over the on-journal (escaped) block bytes.
	onJournal := make([]byte, bs)
	copy(onJournal, payload)
	if variant == DirtyVariantEscape {
		clear(onJournal[0:4])
	}

	// Build descriptor block (CSUM_V3 tag3 + tail checksum).
	descBlk := make([]byte, bs)
	be.PutUint32(descBlk[0:4], ext4abi.JBD2MagicNumber)
	be.PutUint32(descBlk[4:8], ext4abi.JBD2DescriptorBlock)
	be.PutUint32(descBlk[8:12], seq)

	var seqBuf [4]byte
	be.PutUint32(seqBuf[:], seq)
	dataCsum := RawCRC32C(RawCRC32C(jSeed, seqBuf[:]), onJournal)

	// journal_block_tag3_t (16 bytes at offset 12): t_blocknr=0, t_flags, t_blocknr_high=0, t_checksum.
	be.PutUint32(descBlk[12:16], 0)
	be.PutUint32(descBlk[16:20], tagFlags)
	be.PutUint32(descBlk[20:24], 0)
	be.PutUint32(descBlk[24:28], dataCsum)

	descCsum := jbd2MetaBlockCsum(jSeed, descBlk, bs-ext4abi.JBD2TailSize)
	be.PutUint32(descBlk[bs-ext4abi.JBD2TailSize:], descCsum)
	writeJournalBlock(t, raw, jExtents, bs, pos, descBlk)
	pos = wrapJournalPos(pos+1, first, maxLen)

	writeJournalBlock(t, raw, jExtents, bs, pos, onJournal)
	pos = wrapJournalPos(pos+1, first, maxLen)

	// Optional revoke block for DirtyVariantRevoke (revoking home block 0 so
	// replay must skip applying block 0).
	if variant == DirtyVariantRevoke {
		revBlk := make([]byte, bs)
		be.PutUint32(revBlk[0:4], ext4abi.JBD2MagicNumber)
		be.PutUint32(revBlk[4:8], ext4abi.JBD2RevokeBlock)
		be.PutUint32(revBlk[8:12], seq)
		// r_count = 16 (header) + 8 (one 64-bit block number).
		be.PutUint32(revBlk[12:16], 24)
		be.PutUint64(revBlk[16:24], 0)
		revCsum := jbd2MetaBlockCsum(jSeed, revBlk, bs-ext4abi.JBD2TailSize)
		be.PutUint32(revBlk[bs-ext4abi.JBD2TailSize:], revCsum)
		writeJournalBlock(t, raw, jExtents, bs, pos, revBlk)
		pos = wrapJournalPos(pos+1, first, maxLen)
	}

	// Build commit block.
	commitBlk := make([]byte, bs)
	be.PutUint32(commitBlk[0:4], ext4abi.JBD2MagicNumber)
	be.PutUint32(commitBlk[4:8], ext4abi.JBD2CommitBlock)
	be.PutUint32(commitBlk[8:12], seq)
	commitCsum := jbd2MetaBlockCsum(jSeed, commitBlk, 16)
	be.PutUint32(commitBlk[16:20], commitCsum)
	writeJournalBlock(t, raw, jExtents, bs, pos, commitBlk)

	// Update JBD2 superblock s_sequence, s_start, and s_checksum.
	be.PutUint32(jsbBuf[24:28], seq)
	be.PutUint32(jsbBuf[28:32], startPos)
	clear(jsbBuf[ext4abi.JBD2SBCsumOffset : ext4abi.JBD2SBCsumOffset+4])
	jsbCsum := RawCRC32C(^uint32(0), jsbBuf[:ext4abi.JBD2SuperblockSize])
	be.PutUint32(jsbBuf[ext4abi.JBD2SBCsumOffset:ext4abi.JBD2SBCsumOffset+4], jsbCsum)
	copy(raw[jsbOff:jsbOff+bs], jsbBuf)

	if err := os.WriteFile(imgPath, raw, 0o644); err != nil {
		t.Fatalf("write dirty fixture %s: %v", imgPath, err)
	}
}

func mapJournalBlock(extents []ext4abi.ExtentLeaf, jBlk uint32) (uint64, bool) {
	for _, ex := range extents {
		exLen := uint32(ex.Len)
		if exLen > ext4abi.ExtentMaxInitLen {
			exLen -= ext4abi.ExtentMaxInitLen
		}
		if jBlk >= ex.Block && jBlk < ex.Block+exLen {
			physStart := uint64(ex.StartLo) | (uint64(ex.StartHi) << 32)
			return physStart + uint64(jBlk-ex.Block), true
		}
	}
	return 0, false
}

func writeJournalBlock(t *testing.T, raw []byte, extents []ext4abi.ExtentLeaf, bs uint64, jBlk uint32, blk []byte) {
	t.Helper()
	phys, ok := mapJournalBlock(extents, jBlk)
	if !ok {
		t.Fatalf("journal block %d not mapped in journal extents", jBlk)
	}
	off := phys * bs
	copy(raw[off:off+bs], blk)
}

func wrapJournalPos(pos, first, maxLen uint32) uint32 {
	if pos >= maxLen {
		return first
	}
	return pos
}

func jbd2MetaBlockCsum(seed uint32, blk []byte, csumOffset int) uint32 {
	var zero [4]byte
	crc := RawCRC32C(seed, blk[:csumOffset])
	crc = RawCRC32C(crc, zero[:])
	if csumOffset+4 < len(blk) {
		crc = RawCRC32C(crc, blk[csumOffset+4:])
	}
	return crc
}
