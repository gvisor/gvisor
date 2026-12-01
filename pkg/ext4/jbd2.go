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
	"cmp"
	"encoding/binary"
	"fmt"
	"maps"
	"slices"
	"time"
)

// JBD2 on-disk constants (all JBD2 fields are big-endian).
const (
	JournalIno = 8

	jbd2MagicNumber = 0xC03B3998

	jbd2DescriptorBlock = 1
	jbd2CommitBlock     = 2
	jbd2SuperblockV1    = 3
	jbd2SuperblockV2    = 4
	jbd2RevokeBlock     = 5

	jbd2FeatureIncompatRevoke = 0x00000001
	jbd2FeatureIncompat64Bit  = 0x00000002
	jbd2FeatureIncompatCsumV2 = 0x00000008
	jbd2FeatureIncompatCsumV3 = 0x00000010

	jbd2SupportedIncompat = jbd2FeatureIncompatRevoke | jbd2FeatureIncompat64Bit | jbd2FeatureIncompatCsumV2 | jbd2FeatureIncompatCsumV3

	jbd2CRC32CChksum = 4

	jbd2FlagEscape   = 0x01
	jbd2FlagSameUUID = 0x02
	jbd2FlagDeleted  = 0x04
	jbd2FlagLastTag  = 0x08

	jbd2HeaderSize     = 12
	jbd2Tag3Size       = 16
	jbd2TailSize       = 4
	jbd2SuperblockSize = 1024
	jbd2SBCsumOffset   = 0xFC // 252: right before s_users[768] at 0x100
	maxJournalBlocks   = 1 << 20
)

// CommitMode controls how filesystem mutations are grouped into JBD2 transactions.
type CommitMode int

const (
	// CommitModePerOp commits a JBD2 transaction at the end of every filesystem
	// mutation (eager sentry-crash durability: every completed syscall is
	// immediately present in the host page cache JBD2 log).
	CommitModePerOp CommitMode = iota

	// CommitModeBatched coalesces multiple mutations into a compound running
	// transaction until MaxBatchBlocks dirty blocks accumulate or Commit/Sync/Close
	// is called (analogous to Linux ext4's periodic commit interval).
	CommitModeBatched
)

// SyncMode controls whether JBD2 issues host fsync(2) barriers.
type SyncMode int

const (
	// SyncModeNoFsync relies on ordered pwrite(2) into the host page cache for
	// sentry-crash durability (SIGKILL / OOM / panic), avoiding per-commit fsync.
	SyncModeNoFsync SyncMode = iota

	// SyncModeFsync issues host fsync(2) at every JBD2 data/commit/checkpoint
	// barrier for full host power-loss durability.
	SyncModeFsync
)

// jbd2Superblock represents the parsed JBD2 superblock in journal block 0.
type jbd2Superblock struct {
	raw             [jbd2SuperblockSize]byte
	blockType       uint32
	blockSize       uint32
	maxLen          uint32
	first           uint32
	sequence        uint32
	start           uint32
	errno           uint32
	featureCompat   uint32
	featureIncompat uint32
	featureROCompat uint32
	uuid            [16]byte
	checksumType    uint8
	checksum        uint32
	csumSeed        uint32
}

func parseJBD2Superblock(buf []byte) (*jbd2Superblock, error) {
	if len(buf) < jbd2SuperblockSize {
		return nil, errCorrupt("jbd2 superblock too short")
	}
	be := binary.BigEndian
	magic := be.Uint32(buf[0:4])
	if magic != jbd2MagicNumber {
		return nil, errCorrupt(fmt.Sprintf("bad jbd2 magic 0x%x", magic))
	}
	jsb := &jbd2Superblock{
		blockType:       be.Uint32(buf[4:8]),
		blockSize:       be.Uint32(buf[12:16]),
		maxLen:          be.Uint32(buf[16:20]),
		first:           be.Uint32(buf[20:24]),
		sequence:        be.Uint32(buf[24:28]),
		start:           be.Uint32(buf[28:32]),
		errno:           be.Uint32(buf[32:36]),
		featureCompat:   be.Uint32(buf[36:40]),
		featureIncompat: be.Uint32(buf[40:44]),
		featureROCompat: be.Uint32(buf[44:48]),
		checksumType:    buf[80],
		checksum:        be.Uint32(buf[jbd2SBCsumOffset : jbd2SBCsumOffset+4]),
	}
	copy(jsb.raw[:], buf[:jbd2SuperblockSize])
	copy(jsb.uuid[:], buf[48:64])

	if jsb.blockType != jbd2SuperblockV1 && jsb.blockType != jbd2SuperblockV2 {
		return nil, errCorrupt(fmt.Sprintf("unexpected jbd2 superblock type %d", jsb.blockType))
	}
	if jsb.first == 0 || jsb.maxLen <= jsb.first {
		return nil, errCorrupt("invalid jbd2 ring geometry")
	}
	if jsb.start != 0 && (jsb.start < jsb.first || jsb.start >= jsb.maxLen) {
		return nil, errCorrupt("jbd2 s_start out of ring bounds")
	}
	if unsupported := jsb.featureIncompat &^ jbd2SupportedIncompat; unsupported != 0 {
		return nil, errInvalid(fmt.Sprintf("unsupported jbd2 incompat features: 0x%x", unsupported))
	}
	if jsb.start != 0 && jsb.featureIncompat&jbd2FeatureIncompatCsumV2 != 0 && !jsb.hasCsumV3() {
		return nil, errInvalid("replaying JBD2 CSUM_V2 journal without CSUM_V3 is not supported")
	}
	jsb.csumSeed = rawCRC32C(^uint32(0), jsb.uuid[:])

	if jsb.hasCsumV2OrV3() {
		if jsb.checksumType != jbd2CRC32CChksum {
			return nil, errInvalid(fmt.Sprintf("unsupported jbd2 checksum type %d", jsb.checksumType))
		}
		if got := jsb.computeChecksum(); got != jsb.checksum {
			return nil, errCorrupt(fmt.Sprintf("jbd2 superblock checksum mismatch: got 0x%x want 0x%x", got, jsb.checksum))
		}
	}
	return jsb, nil
}

func (jsb *jbd2Superblock) hasCsumV3() bool {
	return jsb.featureIncompat&jbd2FeatureIncompatCsumV3 != 0
}

func (jsb *jbd2Superblock) hasCsumV2OrV3() bool {
	return jsb.featureIncompat&(jbd2FeatureIncompatCsumV2|jbd2FeatureIncompatCsumV3) != 0
}

func (jsb *jbd2Superblock) has64Bit() bool {
	return jsb.featureIncompat&jbd2FeatureIncompat64Bit != 0
}

func (jsb *jbd2Superblock) computeChecksum() uint32 {
	var tmp [jbd2SuperblockSize]byte
	copy(tmp[:], jsb.raw[:])
	tmp[jbd2SBCsumOffset] = 0
	tmp[jbd2SBCsumOffset+1] = 0
	tmp[jbd2SBCsumOffset+2] = 0
	tmp[jbd2SBCsumOffset+3] = 0
	return rawCRC32C(^uint32(0), tmp[:])
}

func (jsb *jbd2Superblock) serialize(blockSize uint32) []byte {
	be := binary.BigEndian
	be.PutUint32(jsb.raw[0:4], jbd2MagicNumber)
	be.PutUint32(jsb.raw[4:8], jsb.blockType)
	be.PutUint32(jsb.raw[8:12], 0)
	be.PutUint32(jsb.raw[12:16], jsb.blockSize)
	be.PutUint32(jsb.raw[16:20], jsb.maxLen)
	be.PutUint32(jsb.raw[20:24], jsb.first)
	be.PutUint32(jsb.raw[24:28], jsb.sequence)
	be.PutUint32(jsb.raw[28:32], jsb.start)
	be.PutUint32(jsb.raw[32:36], jsb.errno)
	be.PutUint32(jsb.raw[36:40], jsb.featureCompat)
	be.PutUint32(jsb.raw[40:44], jsb.featureIncompat)
	be.PutUint32(jsb.raw[44:48], jsb.featureROCompat)
	copy(jsb.raw[48:64], jsb.uuid[:])
	jsb.raw[80] = jsb.checksumType
	if jsb.hasCsumV2OrV3() {
		jsb.checksum = jsb.computeChecksum()
		be.PutUint32(jsb.raw[jbd2SBCsumOffset:jbd2SBCsumOffset+4], jsb.checksum)
	}
	out := make([]byte, blockSize)
	copy(out, jsb.raw[:])
	return out
}

// jbd2Journal manages the on-disk JBD2 journal (inode 8), including compound
// transaction batching and lazy batched checkpointing.
type jbd2Journal struct {
	sb                *jbd2Superblock
	physBlocks        []uint64          // journal logical block [0..maxLen) -> fs physical block
	nextBlock         uint32            // next ring position [first..maxLen)
	nextSeq           uint32            // next transaction sequence number
	latestUncheckpted map[uint64][]byte // O(1) lookup of committed-but-uncheckpointed metadata blocks
	uncheckptedCount  int               // number of committed txs awaiting checkpoint
	commitsTotal      uint64
	checkpointsTotal  uint64
	journalBlocksW    uint64
}

// blockRange identifies a contiguous run of physical filesystem blocks.
type blockRange struct {
	start uint64
	count uint32
}

// journalTx stages metadata block modifications for either a single operation
// (opTx) or a compound group-committed transaction (runningTx).
type journalTx struct {
	dirtyMeta   map[uint64][]byte   // fs physical block -> full block contents
	revoked     map[uint64]bool     // freed metadata blocks requiring revoke records
	freedBlocks map[uint64]struct{} // blocks freed in this tx (pinned until commit)
	freedData   []blockRange        // freed non-metadata data block runs eligible for PunchHole post-commit
	wroteData   bool                // true if ordered file data blocks were written
}

func newJournalTx() *journalTx {
	return &journalTx{
		dirtyMeta:   make(map[uint64][]byte, 8),
		revoked:     make(map[uint64]bool),
		freedBlocks: make(map[uint64]struct{}),
	}
}

func (tx *journalTx) mergeFrom(op *journalTx) {
	for blk, data := range op.dirtyMeta {
		tx.dirtyMeta[blk] = data
		delete(tx.revoked, blk)
	}
	for blk := range op.revoked {
		delete(tx.dirtyMeta, blk)
		tx.revoked[blk] = true
	}
	for blk := range op.freedBlocks {
		tx.freedBlocks[blk] = struct{}{}
	}
	if len(op.freedData) > 0 {
		tx.freedData = append(tx.freedData, op.freedData...)
	}
	if op.wroteData {
		tx.wroteData = true
	}
}

// +checklocks:img.mu
func (img *Image) loadJournalLocked() (*jbd2Journal, error) {
	jInode, err := img.readInodeLocked(JournalIno)
	if err != nil {
		return nil, fmt.Errorf("reading journal inode 8: %w", err)
	}
	numBlocks64 := jInode.Size / uint64(img.sb.BlockSize)
	if numBlocks64 < 2 || numBlocks64 > img.sb.BlocksCount || numBlocks64 > maxJournalBlocks {
		return nil, errCorrupt("invalid journal inode size")
	}
	numBlocks := uint32(numBlocks64)

	phys := make([]uint64, numBlocks)
	for lb := uint32(0); lb < numBlocks; lb++ {
		pb, ok, err := img.lookupBlockLocked(jInode, lb)
		if err != nil {
			return nil, fmt.Errorf("mapping journal block %d: %w", lb, err)
		}
		if !ok {
			return nil, errCorrupt(fmt.Sprintf("sparse hole in journal at block %d", lb))
		}
		phys[lb] = pb
	}

	blk0 := make([]byte, img.sb.BlockSize)
	if err := img.readBlockRaw(phys[0], blk0); err != nil {
		return nil, fmt.Errorf("reading journal superblock: %w", err)
	}
	jsb, err := parseJBD2Superblock(blk0)
	if err != nil {
		return nil, err
	}
	if jsb.blockSize != img.sb.BlockSize {
		return nil, errInvalid(fmt.Sprintf("journal block size %d != fs block size %d", jsb.blockSize, img.sb.BlockSize))
	}
	if jsb.maxLen > numBlocks {
		return nil, errCorrupt("journal s_maxlen exceeds journal inode size")
	}

	startPos := jsb.first
	if jsb.start >= jsb.first && jsb.start < jsb.maxLen {
		startPos = jsb.start
	}
	return &jbd2Journal{
		sb:                jsb,
		physBlocks:        phys[:jsb.maxLen],
		nextBlock:         startPos,
		nextSeq:           jsb.sequence,
		latestUncheckpted: make(map[uint64][]byte),
	}, nil
}

func (jsb *jbd2Superblock) wrap(jblk uint32) uint32 {
	if jblk >= jsb.maxLen {
		return jsb.first + (jblk - jsb.maxLen)
	}
	return jblk
}

// +checklocks:img.mu
func (j *jbd2Journal) readJBlock(img *Image, jblk uint32, buf []byte) error {
	return img.readBlockRaw(j.physBlocks[jblk], buf)
}

// +checklocks:img.mu
func (j *jbd2Journal) writeJBlock(img *Image, jblk uint32, buf []byte) error {
	j.journalBlocksW++
	return img.writeBlockRaw(j.physBlocks[jblk], buf)
}

// +checklocks:img.mu
func (j *jbd2Journal) writeSuperblock(img *Image) error {
	raw := j.sb.serialize(img.sb.BlockSize)
	return j.writeJBlock(img, 0, raw)
}

func (jsb *jbd2Superblock) csumDataBlock(seq uint32, data []byte) uint32 {
	var seqBuf [4]byte
	binary.BigEndian.PutUint32(seqBuf[:], seq)
	crc := rawCRC32C(jsb.csumSeed, seqBuf[:])
	return rawCRC32C(crc, data)
}

func (jsb *jbd2Superblock) csumMetaBlock(blk []byte, csumOffset int) uint32 {
	var zero [4]byte
	crc := rawCRC32C(jsb.csumSeed, blk[:csumOffset])
	crc = rawCRC32C(crc, zero[:])
	if csumOffset+4 < len(blk) {
		crc = rawCRC32C(crc, blk[csumOffset+4:])
	}
	return crc
}

type parsedTxBlock struct {
	homeBlock uint64
	data      []byte
}

type parsedTx struct {
	seq     uint32
	blocks  []parsedTxBlock
	revokes []uint64
}

func tidGeq(a, b uint32) bool {
	return int32(a-b) >= 0
}

// +checklocks:img.mu
func (img *Image) parseDescriptorBlock(j *jbd2Journal, buf []byte, expectedSeq uint32, pos *uint32, visited *uint32, maxLogBlocks uint32, tx *parsedTx) (bool, error) {
	bs := int(img.sb.BlockSize)
	be := binary.BigEndian
	if j.sb.hasCsumV3() {
		got := be.Uint32(buf[bs-jbd2TailSize:])
		if got != j.sb.csumMetaBlock(buf, bs-jbd2TailSize) {
			return false, nil
		}
	}
	tagOff := jbd2HeaderSize
	limit := bs
	if j.sb.hasCsumV2OrV3() {
		limit -= jbd2TailSize
	}
	for tagOff < limit {
		var homeBlk uint64
		var flags uint32
		var tagCsum uint32
		if j.sb.hasCsumV3() {
			if tagOff+jbd2Tag3Size > limit {
				return false, nil
			}
			lo := uint64(be.Uint32(buf[tagOff : tagOff+4]))
			flags = be.Uint32(buf[tagOff+4 : tagOff+8])
			hi := uint64(be.Uint32(buf[tagOff+8 : tagOff+12]))
			tagCsum = be.Uint32(buf[tagOff+12 : tagOff+16])
			homeBlk = lo | (hi << 32)
			tagOff += jbd2Tag3Size
		} else {
			tagSize := 8
			if j.sb.has64Bit() {
				tagSize = 12
			}
			if tagOff+tagSize > limit {
				return false, nil
			}
			lo := uint64(be.Uint32(buf[tagOff : tagOff+4]))
			flags = uint32(be.Uint16(buf[tagOff+6 : tagOff+8]))
			var hi uint64
			if j.sb.has64Bit() {
				hi = uint64(be.Uint32(buf[tagOff+8 : tagOff+12]))
			}
			homeBlk = lo | (hi << 32)
			tagOff += tagSize
		}
		if flags&jbd2FlagSameUUID == 0 {
			tagOff += 16
		}
		if *visited >= maxLogBlocks {
			return false, nil
		}
		dataBlk := make([]byte, bs)
		if err := j.readJBlock(img, *pos, dataBlk); err != nil {
			return false, err
		}
		*pos = j.sb.wrap(*pos + 1)
		*visited++

		if flags&jbd2FlagEscape != 0 {
			be.PutUint32(dataBlk[0:4], jbd2MagicNumber)
		}
		if j.sb.hasCsumV3() {
			if j.sb.csumDataBlock(expectedSeq, dataBlk) != tagCsum {
				return false, nil
			}
		}
		tx.blocks = append(tx.blocks, parsedTxBlock{
			homeBlock: homeBlk,
			data:      dataBlk,
		})
		if flags&jbd2FlagLastTag != 0 {
			break
		}
	}
	return true, nil
}

func parseRevokeBlock(j *jbd2Journal, buf []byte, bs int, tx *parsedTx) bool {
	be := binary.BigEndian
	if j.sb.hasCsumV3() {
		got := be.Uint32(buf[bs-jbd2TailSize:])
		if got != j.sb.csumMetaBlock(buf, bs-jbd2TailSize) {
			return false
		}
	}
	rCount := int(be.Uint32(buf[12:16]))
	entrySize := 4
	if j.sb.has64Bit() {
		entrySize = 8
	}
	limit := bs
	if j.sb.hasCsumV2OrV3() {
		limit -= jbd2TailSize
	}
	if rCount < 16 || rCount > limit {
		return false
	}
	for off := 16; off+entrySize <= rCount; off += entrySize {
		var blk uint64
		if entrySize == 8 {
			blk = be.Uint64(buf[off : off+8])
		} else {
			blk = uint64(be.Uint32(buf[off : off+4]))
		}
		tx.revokes = append(tx.revokes, blk)
	}
	return true
}

func verifyCommitBlock(j *jbd2Journal, buf []byte) bool {
	if !j.sb.hasCsumV3() {
		return true
	}
	got := binary.BigEndian.Uint32(buf[16:20])
	return got == j.sb.csumMetaBlock(buf, 16)
}

// replayJournalLocked scans the JBD2 circular log from s_start, validates every
// transaction's commit block and CRC32C checksums, and replays all committed
// transactions to their home disk blocks (honoring revoke records).
//
// +checklocks:img.mu
func (img *Image) replayJournalLocked(j *jbd2Journal) (int, error) {
	if j.sb.start == 0 {
		return 0, nil
	}
	if j.sb.start < j.sb.first || j.sb.start >= j.sb.maxLen {
		return 0, errCorrupt("jbd2 s_start out of ring bounds")
	}

	bs := int(img.sb.BlockSize)
	be := binary.BigEndian
	pos := j.sb.start
	expectedSeq := j.sb.sequence
	visited := uint32(0)
	maxLogBlocks := j.sb.maxLen - j.sb.first

	var committed []parsedTx
	buf := make([]byte, bs)

	for visited < maxLogBlocks {
		if err := j.readJBlock(img, pos, buf); err != nil {
			return 0, err
		}
		if be.Uint32(buf[0:4]) != jbd2MagicNumber || be.Uint32(buf[8:12]) != expectedSeq {
			break
		}

		tx := parsedTx{seq: expectedSeq}
		txComplete := false
		txValid := true

		for visited < maxLogBlocks {
			if err := j.readJBlock(img, pos, buf); err != nil {
				return 0, err
			}
			if be.Uint32(buf[0:4]) != jbd2MagicNumber || be.Uint32(buf[8:12]) != expectedSeq {
				txValid = false
				break
			}
			btype := be.Uint32(buf[4:8])
			pos = j.sb.wrap(pos + 1)
			visited++

			switch btype {
			case jbd2DescriptorBlock:
				ok, err := img.parseDescriptorBlock(j, buf, expectedSeq, &pos, &visited, maxLogBlocks, &tx)
				if err != nil {
					return 0, err
				}
				txValid = ok
			case jbd2RevokeBlock:
				txValid = parseRevokeBlock(j, buf, bs, &tx)
			case jbd2CommitBlock:
				txValid = verifyCommitBlock(j, buf)
				txComplete = txValid
			default:
				txValid = false
			}

			if !txValid || txComplete {
				break
			}
		}

		if !txValid || !txComplete {
			break
		}
		committed = append(committed, tx)
		expectedSeq++
	}

	revokedAt := make(map[uint64]uint32)
	for _, tx := range committed {
		for _, blk := range tx.revokes {
			revokedAt[blk] = tx.seq
		}
	}

	for _, tx := range committed {
		for _, tb := range tx.blocks {
			if revSeq, ok := revokedAt[tb.homeBlock]; ok && tidGeq(revSeq, tx.seq) {
				continue
			}
			if err := img.writeBlockRaw(tb.homeBlock, tb.data); err != nil {
				return 0, fmt.Errorf("replaying block %d from tx %d: %w", tb.homeBlock, tx.seq, err)
			}
		}
	}

	if len(committed) > 0 {
		if err := img.syncIfNeeded(); err != nil {
			return 0, err
		}
	}

	j.sb.sequence = expectedSeq
	j.sb.start = 0
	j.nextSeq = expectedSeq
	j.nextBlock = j.sb.first
	if err := j.writeSuperblock(img); err != nil {
		return 0, err
	}
	if err := img.syncIfNeeded(); err != nil {
		return 0, err
	}
	return len(committed), nil
}

// +checklocks:img.mu
func (img *Image) enableJournalForRWLocked(j *jbd2Journal) error {
	wantIncompat := uint32(jbd2FeatureIncompatRevoke | jbd2FeatureIncompat64Bit | jbd2FeatureIncompatCsumV3)
	if j.sb.featureIncompat != wantIncompat || j.sb.checksumType != jbd2CRC32CChksum {
		j.sb.blockType = jbd2SuperblockV2
		j.sb.featureIncompat = wantIncompat
		j.sb.checksumType = jbd2CRC32CChksum
		if err := j.writeSuperblock(img); err != nil {
			return err
		}
		if err := img.syncIfNeeded(); err != nil {
			return err
		}
	}
	return nil
}

func (img *Image) syncIfNeeded() error {
	if img.syncMode == SyncModeFsync {
		return img.dev.Sync()
	}
	return nil
}

// shadowCommitPlan captures a snapshotted transaction and journal ring
// parameters so journal/checkpoint disk I/O can execute under Image.commitMu
// without holding Image.mu (or synchronously under Image.mu via commitTxLocked).
type shadowCommitPlan struct {
	// Snapshotted inputs populated by prepareCommitPlanLocked.
	bs               uint32
	blocksCount      uint64
	physBlocks       []uint64
	tx               *journalTx
	metaKeys         []uint64
	revokeKeys       []uint64
	needCheckpoint   bool
	checkpointKeys   []uint64
	checkpointBlocks map[uint64][]byte
	txSeq            uint32
	startBlock       uint32
	needSBStartWrite bool

	// Mutated by executeCommitPlan and published by finalizeCommitLocked.
	sbCopy         jbd2Superblock
	endBlock       uint32
	writtenJBlocks uint64
}

// +checklocks:img.mu
func (img *Image) prepareCommitPlanLocked(tx *journalTx) (*shadowCommitPlan, error) {
	j := img.journal
	bs := int(img.sb.BlockSize)
	metaKeys := slices.Sorted(maps.Keys(tx.dirtyMeta))
	revokeKeys := slices.Sorted(maps.Keys(tx.revoked))
	tagsPerDesc := (bs - jbd2HeaderSize - jbd2TailSize) / jbd2Tag3Size
	numDesc := (len(metaKeys) + tagsPerDesc - 1) / tagsPerDesc
	numRevoke := 0
	if len(revokeKeys) > 0 {
		revPerBlk := (bs - 16 - jbd2TailSize) / 8
		numRevoke = (len(revokeKeys) + revPerBlk - 1) / revPerBlk
	}
	needed := uint32(numDesc + len(metaKeys) + numRevoke + 1)
	maxLog := j.sb.maxLen - j.sb.first
	if needed >= maxLog {
		return nil, fmt.Errorf("jbd2 transaction requires %d blocks (journal max %d)", needed, maxLog)
	}

	plan := &shadowCommitPlan{
		bs:          img.sb.BlockSize,
		blocksCount: img.sb.BlocksCount,
		physBlocks:  j.physBlocks,
		sbCopy:      *j.sb,
		tx:          tx,
		metaKeys:    metaKeys,
		revokeKeys:  revokeKeys,
		txSeq:       j.nextSeq,
	}

	// Checkpoint when journal ring doesn't have enough room (or exceeds 75% full).
	// Checkpoint every block in j.latestUncheckpted before clearing s_start = 0
	// so a crash before tx commits leaves prior committed transactions intact;
	// blocks freed in earlier txs were already removed from latestUncheckpted,
	// and blocks freed in tx remain pinned in uncommittedFree until tx commits.
	if j.uncheckptedCount > 0 && (j.freeBlocksLocked() <= needed || j.freeBlocksLocked() < maxLog/4) {
		plan.needCheckpoint = true
		plan.checkpointBlocks = make(map[uint64][]byte, len(j.latestUncheckpted))
		maps.Copy(plan.checkpointBlocks, j.latestUncheckpted)
		plan.checkpointKeys = slices.Sorted(maps.Keys(plan.checkpointBlocks))
		plan.startBlock = j.sb.first
		plan.needSBStartWrite = true
	} else {
		plan.startBlock = j.nextBlock
		plan.needSBStartWrite = j.sb.start == 0
	}
	return plan, nil
}

// executeCommitPlan performs all JBD2 journal (and optional pre-commit
// checkpoint) I/O from plan and populates plan.sbCopy, plan.endBlock, and
// plan.writtenJBlocks. Callers serialize journal I/O either by holding
// Image.commitMu (with plan.tx frozen in Image.committingTx, without Image.mu)
// or by holding Image.mu exclusively via commitTxLocked (CommitModePerOp /
// mount-time recovery).
func (img *Image) executeCommitPlan(plan *shadowCommitPlan) error {
	bs := int(plan.bs)
	be := binary.BigEndian

	writeRaw := func(blk uint64, data []byte) error {
		if blk >= plan.blocksCount {
			return errCorrupt(fmt.Sprintf("block %d out of range (%d)", blk, plan.blocksCount))
		}
		_, err := img.dev.WriteAt(data[:bs], int64(blk)*int64(bs))
		return err
	}
	writeJ := func(jblk uint32, data []byte) error {
		plan.writtenJBlocks++
		return writeRaw(plan.physBlocks[jblk], data)
	}

	if plan.needCheckpoint {
		for _, blk := range plan.checkpointKeys {
			if err := writeRaw(blk, plan.checkpointBlocks[blk]); err != nil {
				return err
			}
		}
		if err := img.syncIfNeeded(); err != nil {
			return err
		}
		plan.sbCopy.start = 0
		plan.sbCopy.sequence = plan.txSeq
		if err := writeJ(0, plan.sbCopy.serialize(plan.bs)); err != nil {
			return err
		}
		if err := img.syncIfNeeded(); err != nil {
			return err
		}
	}

	// Barrier 0 (data=ordered): ensure new file data blocks are ordered before
	// metadata commit. In SyncModeNoFsync, prior pwrite(2) calls already placed
	// them in host page cache; in SyncModeFsync, flush to disk.
	if plan.tx.wroteData {
		if err := img.syncIfNeeded(); err != nil {
			return err
		}
	}

	if plan.needSBStartWrite {
		plan.sbCopy.start = plan.startBlock
		plan.sbCopy.sequence = plan.txSeq
		if err := writeJ(0, plan.sbCopy.serialize(plan.bs)); err != nil {
			return err
		}
		if err := img.syncIfNeeded(); err != nil {
			return err
		}
	}

	tagsPerDesc := (bs - jbd2HeaderSize - jbd2TailSize) / jbd2Tag3Size
	pos := plan.startBlock
	for i := 0; i < len(plan.metaKeys); i += tagsPerDesc {
		end := i + tagsPerDesc
		if end > len(plan.metaKeys) {
			end = len(plan.metaKeys)
		}
		batch := plan.metaKeys[i:end]

		descBlk := make([]byte, bs)
		be.PutUint32(descBlk[0:4], jbd2MagicNumber)
		be.PutUint32(descBlk[4:8], jbd2DescriptorBlock)
		be.PutUint32(descBlk[8:12], plan.txSeq)

		escapedData := make([][]byte, len(batch))
		for idx, homeBlk := range batch {
			orig := plan.tx.dirtyMeta[homeBlk]
			flags := uint32(jbd2FlagSameUUID)
			if idx == len(batch)-1 {
				flags |= jbd2FlagLastTag
			}
			toWrite := orig
			if be.Uint32(orig[0:4]) == jbd2MagicNumber {
				flags |= jbd2FlagEscape
				cp := make([]byte, bs)
				copy(cp, orig)
				cp[0], cp[1], cp[2], cp[3] = 0, 0, 0, 0
				toWrite = cp
			}
			escapedData[idx] = toWrite

			dataCsum := plan.sbCopy.csumDataBlock(plan.txSeq, orig)
			off := jbd2HeaderSize + idx*jbd2Tag3Size
			be.PutUint32(descBlk[off+0:off+4], uint32(homeBlk))
			be.PutUint32(descBlk[off+4:off+8], flags)
			be.PutUint32(descBlk[off+8:off+12], uint32(homeBlk>>32))
			be.PutUint32(descBlk[off+12:off+16], dataCsum)
		}

		descCsum := plan.sbCopy.csumMetaBlock(descBlk, bs-jbd2TailSize)
		be.PutUint32(descBlk[bs-jbd2TailSize:], descCsum)

		if err := writeJ(pos, descBlk); err != nil {
			return err
		}
		pos = plan.sbCopy.wrap(pos + 1)
		for _, blkData := range escapedData {
			if err := writeJ(pos, blkData); err != nil {
				return err
			}
			pos = plan.sbCopy.wrap(pos + 1)
		}
	}

	if len(plan.revokeKeys) > 0 {
		revPerBlk := (bs - 16 - jbd2TailSize) / 8
		for i := 0; i < len(plan.revokeKeys); i += revPerBlk {
			end := i + revPerBlk
			if end > len(plan.revokeKeys) {
				end = len(plan.revokeKeys)
			}
			batch := plan.revokeKeys[i:end]
			revBlk := make([]byte, bs)
			be.PutUint32(revBlk[0:4], jbd2MagicNumber)
			be.PutUint32(revBlk[4:8], jbd2RevokeBlock)
			be.PutUint32(revBlk[8:12], plan.txSeq)
			be.PutUint32(revBlk[12:16], uint32(16+len(batch)*8))
			for idx, blk := range batch {
				be.PutUint64(revBlk[16+idx*8:16+(idx+1)*8], blk)
			}
			revCsum := plan.sbCopy.csumMetaBlock(revBlk, bs-jbd2TailSize)
			be.PutUint32(revBlk[bs-jbd2TailSize:], revCsum)
			if err := writeJ(pos, revBlk); err != nil {
				return err
			}
			pos = plan.sbCopy.wrap(pos + 1)
		}
	}

	// Barrier 1: journal descriptors, payloads, and revokes ordered before commit.
	if err := img.syncIfNeeded(); err != nil {
		return err
	}

	// Emit Commit block.
	commitBlk := make([]byte, bs)
	be.PutUint32(commitBlk[0:4], jbd2MagicNumber)
	be.PutUint32(commitBlk[4:8], jbd2CommitBlock)
	be.PutUint32(commitBlk[8:12], plan.txSeq)
	now := time.Now()
	be.PutUint64(commitBlk[0x30:0x38], uint64(now.Unix()))
	be.PutUint32(commitBlk[0x38:0x3C], uint32(now.Nanosecond()))
	commitCsum := plan.sbCopy.csumMetaBlock(commitBlk, 16)
	be.PutUint32(commitBlk[16:20], commitCsum)
	if err := writeJ(pos, commitBlk); err != nil {
		return err
	}
	pos = plan.sbCopy.wrap(pos + 1)

	// Barrier 2: transaction commit record durable.
	if err := img.syncIfNeeded(); err != nil {
		return err
	}
	plan.endBlock = pos

	// Reclaim sparse host blocks for freed data extents now that the freeing
	// transaction is durable in JBD2 while blocks remain pinned in uncommittedFree.
	img.punchFreedDataRanges(plan.bs, plan.tx.freedData)
	return nil
}

// punchFreedDataRanges sorts and coalesces freed data block runs outside img.mu
// and issues best-effort FALLOC_FL_PUNCH_HOLE calls on FileDevice.
func (img *Image) punchFreedDataRanges(bs uint32, ranges []blockRange) {
	if len(ranges) == 0 {
		return
	}
	fdev, ok := img.dev.(*FileDevice)
	if !ok || fdev.punchUnsupported.Load() {
		return
	}
	slices.SortFunc(ranges, func(a, b blockRange) int {
		return cmp.Compare(a.start, b.start)
	})
	bs64 := int64(bs)
	runStart := ranges[0].start
	runEnd := runStart + uint64(ranges[0].count)
	for i := 1; i < len(ranges); i++ {
		r := ranges[i]
		rEnd := r.start + uint64(r.count)
		if r.start <= runEnd {
			if rEnd > runEnd {
				runEnd = rEnd
			}
			continue
		}
		_ = fdev.PunchHole(int64(runStart)*bs64, int64(runEnd-runStart)*bs64)
		runStart = r.start
		runEnd = rEnd
	}
	_ = fdev.PunchHole(int64(runStart)*bs64, int64(runEnd-runStart)*bs64)
}

// +checklocks:img.mu
func (img *Image) finalizeCommitLocked(plan *shadowCommitPlan) {
	j := img.journal
	if plan.needCheckpoint {
		for blk, data := range plan.checkpointBlocks {
			img.bufCache.put(blk, data)
		}
		clear(j.latestUncheckpted)
		j.uncheckptedCount = 0
		j.checkpointsTotal++
	}
	*j.sb = plan.sbCopy
	j.nextBlock = plan.endBlock
	j.nextSeq = plan.txSeq + 1
	j.commitsTotal++
	j.uncheckptedCount++
	j.journalBlocksW += plan.writtenJBlocks
	for blk, data := range plan.tx.dirtyMeta {
		j.latestUncheckpted[blk] = data
	}
	for blk := range plan.tx.revoked {
		delete(j.latestUncheckpted, blk)
	}
	bpg := uint64(img.sb.BlocksPerGroup)
	firstData := uint64(img.sb.FirstDataBlock)
	for blk := range plan.tx.freedBlocks {
		delete(img.uncommittedFree, blk)
		if blk >= firstData && blk < img.sb.BlocksCount {
			rel := blk - firstData
			g := uint32(rel / bpg)
			bit := uint32(rel % bpg)
			if int(g) < len(img.groupBlockHint) && bit < img.groupBlockHint[g] {
				img.groupBlockHint[g] = bit
			}
		}
	}
}

// commitTxLocked commits tx synchronously while holding img.mu (used in
// CommitModePerOp and for non-journaled images).
//
// +checklocks:img.mu
func (img *Image) commitTxLocked(tx *journalTx) error {
	if len(tx.dirtyMeta) == 0 && len(tx.revoked) == 0 {
		return nil
	}

	if img.journal == nil {
		for _, blk := range slices.Sorted(maps.Keys(tx.dirtyMeta)) {
			data := tx.dirtyMeta[blk]
			if err := img.writeBlockRaw(blk, data); err != nil {
				return err
			}
			img.bufCache.put(blk, data)
		}
		if err := img.syncIfNeeded(); err != nil {
			return err
		}
		img.punchFreedDataRanges(img.sb.BlockSize, tx.freedData)
		return nil
	}

	plan, err := img.prepareCommitPlanLocked(tx)
	if err != nil {
		return err
	}
	if err := img.executeCommitPlan(plan); err != nil {
		return err
	}
	img.finalizeCommitLocked(plan)
	return nil
}

func (j *jbd2Journal) freeBlocksLocked() uint32 {
	maxLog := j.sb.maxLen - j.sb.first
	if j.sb.start == 0 {
		return maxLog
	}
	var used uint32
	if j.nextBlock >= j.sb.start {
		used = j.nextBlock - j.sb.start
	} else {
		used = (j.sb.maxLen - j.sb.start) + (j.nextBlock - j.sb.first)
	}
	if used >= maxLog {
		return 0
	}
	return maxLog - used
}

// checkpointAllLocked writes all committed-but-uncheckpointed metadata blocks
// to their home locations (coalesced), updates the buffer cache, and resets s_start = 0.
//
// +checklocks:img.mu
func (img *Image) checkpointAllLocked(skipBlocks map[uint64]bool) error {
	j := img.journal
	if j == nil || j.uncheckptedCount == 0 {
		return nil
	}

	for _, blk := range slices.Sorted(maps.Keys(j.latestUncheckpted)) {
		if skipBlocks[blk] {
			continue
		}
		data := j.latestUncheckpted[blk]
		if err := img.writeBlockRaw(blk, data); err != nil {
			return err
		}
		img.bufCache.put(blk, data)
	}
	if err := img.syncIfNeeded(); err != nil {
		return err
	}

	clear(j.latestUncheckpted)
	j.uncheckptedCount = 0
	j.checkpointsTotal++
	j.sb.start = 0
	j.sb.sequence = j.nextSeq
	j.nextBlock = j.sb.first
	if err := j.writeSuperblock(img); err != nil {
		return err
	}
	return img.syncIfNeeded()
}

// ReplayedTransactions returns the number of JBD2 transactions replayed on Open.
func (img *Image) ReplayedTransactions() int {
	return img.replayedTxs
}

// RecoveredOrphans returns the number of orphaned inodes reclaimed on Open.
func (img *Image) RecoveredOrphans() int {
	return img.recoveredOrphans
}

// JournalStats returns observability counters for benchmarking and diagnostics.
type JournalStats struct {
	CommitsTotal     uint64
	CheckpointsTotal uint64
	JournalBlocksW   uint64
	CacheHits        uint64
	CacheMisses      uint64
}

// Stats returns current journal and metadata buffer cache counters.
func (img *Image) Stats() JournalStats {
	img.mu.RLock()
	defer img.mu.RUnlock()
	hits, misses := img.bufCache.stats()
	st := JournalStats{
		CacheHits:   hits,
		CacheMisses: misses,
	}
	if img.journal != nil {
		st.CommitsTotal = img.journal.commitsTotal
		st.CheckpointsTotal = img.journal.checkpointsTotal
		st.JournalBlocksW = img.journal.journalBlocksW
	}
	return st
}
