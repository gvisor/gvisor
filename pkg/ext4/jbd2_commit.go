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

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
)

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
	tagsPerDesc := (bs - ext4abi.JBD2HeaderSize - ext4abi.JBD2TailSize) / ext4abi.JBD2Tag3Size
	numDesc := (len(metaKeys) + tagsPerDesc - 1) / tagsPerDesc
	numRevoke := 0
	if len(revokeKeys) > 0 {
		revPerBlk := (bs - 16 - ext4abi.JBD2TailSize) / 8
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
func (img *Image) writePlanRawBlock(plan *shadowCommitPlan, blk uint64, data []byte) error {
	if blk >= plan.blocksCount {
		return errCorrupt(fmt.Sprintf("block %d out of range (%d)", blk, plan.blocksCount))
	}
	_, err := img.dev.WriteAt(data[:plan.bs], int64(blk)*int64(plan.bs))
	return err
}

func (img *Image) writePlanJournalBlock(plan *shadowCommitPlan, jblk uint32, data []byte) error {
	plan.writtenJBlocks++
	return img.writePlanRawBlock(plan, plan.physBlocks[jblk], data)
}

func (img *Image) executeCommitPlan(plan *shadowCommitPlan) error {
	bs := int(plan.bs)
	be := binary.BigEndian

	if plan.needCheckpoint {
		for _, blk := range plan.checkpointKeys {
			if err := img.writePlanRawBlock(plan, blk, plan.checkpointBlocks[blk]); err != nil {
				return err
			}
		}
		if err := img.syncIfNeeded(); err != nil {
			return err
		}
		plan.sbCopy.start = 0
		plan.sbCopy.sequence = plan.txSeq
		if err := img.writePlanJournalBlock(plan, 0, plan.sbCopy.serialize(plan.bs)); err != nil {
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
		if err := img.writePlanJournalBlock(plan, 0, plan.sbCopy.serialize(plan.bs)); err != nil {
			return err
		}
		if err := img.syncIfNeeded(); err != nil {
			return err
		}
	}

	tagsPerDesc := (bs - ext4abi.JBD2HeaderSize - ext4abi.JBD2TailSize) / ext4abi.JBD2Tag3Size
	pos := plan.startBlock
	for i := 0; i < len(plan.metaKeys); i += tagsPerDesc {
		end := i + tagsPerDesc
		if end > len(plan.metaKeys) {
			end = len(plan.metaKeys)
		}
		batch := plan.metaKeys[i:end]

		descBlk := make([]byte, bs)
		be.PutUint32(descBlk[0:4], ext4abi.JBD2MagicNumber)
		be.PutUint32(descBlk[4:8], ext4abi.JBD2DescriptorBlock)
		be.PutUint32(descBlk[8:12], plan.txSeq)

		escapedData := make([][]byte, len(batch))
		for idx, homeBlk := range batch {
			orig := plan.tx.dirtyMeta[homeBlk]
			flags := uint32(ext4abi.JBD2FlagSameUUID)
			if idx == len(batch)-1 {
				flags |= ext4abi.JBD2FlagLastTag
			}
			toWrite := orig
			if be.Uint32(orig[0:4]) == ext4abi.JBD2MagicNumber {
				flags |= ext4abi.JBD2FlagEscape
				cp := make([]byte, bs)
				copy(cp, orig)
				cp[0], cp[1], cp[2], cp[3] = 0, 0, 0, 0
				toWrite = cp
			}
			escapedData[idx] = toWrite

			// Linux fs/jbd2/journal.c computes the CSUM_V3 tag checksum over
			// the on-journal (escaped) block bytes.
			dataCsum := plan.sbCopy.csumDataBlock(plan.txSeq, toWrite)
			off := ext4abi.JBD2HeaderSize + idx*ext4abi.JBD2Tag3Size
			be.PutUint32(descBlk[off+0:off+4], uint32(homeBlk))
			be.PutUint32(descBlk[off+4:off+8], flags)
			be.PutUint32(descBlk[off+8:off+12], uint32(homeBlk>>32))
			be.PutUint32(descBlk[off+12:off+16], dataCsum)
		}

		descCsum := plan.sbCopy.csumMetaBlock(descBlk, bs-ext4abi.JBD2TailSize)
		be.PutUint32(descBlk[bs-ext4abi.JBD2TailSize:], descCsum)

		if err := img.writePlanJournalBlock(plan, pos, descBlk); err != nil {
			return err
		}
		pos = plan.sbCopy.wrap(pos + 1)
		for _, blkData := range escapedData {
			if err := img.writePlanJournalBlock(plan, pos, blkData); err != nil {
				return err
			}
			pos = plan.sbCopy.wrap(pos + 1)
		}
	}

	if len(plan.revokeKeys) > 0 {
		revPerBlk := (bs - 16 - ext4abi.JBD2TailSize) / 8
		for i := 0; i < len(plan.revokeKeys); i += revPerBlk {
			end := i + revPerBlk
			if end > len(plan.revokeKeys) {
				end = len(plan.revokeKeys)
			}
			batch := plan.revokeKeys[i:end]
			revBlk := make([]byte, bs)
			be.PutUint32(revBlk[0:4], ext4abi.JBD2MagicNumber)
			be.PutUint32(revBlk[4:8], ext4abi.JBD2RevokeBlock)
			be.PutUint32(revBlk[8:12], plan.txSeq)
			be.PutUint32(revBlk[12:16], uint32(16+len(batch)*8))
			for idx, blk := range batch {
				be.PutUint64(revBlk[16+idx*8:16+(idx+1)*8], blk)
			}
			revCsum := plan.sbCopy.csumMetaBlock(revBlk, bs-ext4abi.JBD2TailSize)
			be.PutUint32(revBlk[bs-ext4abi.JBD2TailSize:], revCsum)
			if err := img.writePlanJournalBlock(plan, pos, revBlk); err != nil {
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
	be.PutUint32(commitBlk[0:4], ext4abi.JBD2MagicNumber)
	be.PutUint32(commitBlk[4:8], ext4abi.JBD2CommitBlock)
	be.PutUint32(commitBlk[8:12], plan.txSeq)
	now := time.Now()
	be.PutUint64(commitBlk[0x30:0x38], uint64(now.Unix()))
	be.PutUint32(commitBlk[0x38:0x3C], uint32(now.Nanosecond()))
	commitCsum := plan.sbCopy.csumMetaBlock(commitBlk, 16)
	be.PutUint32(commitBlk[16:20], commitCsum)
	if err := img.writePlanJournalBlock(plan, pos, commitBlk); err != nil {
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
	slices.SortFunc(ranges, compareBlockRanges)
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

func compareBlockRanges(a, b blockRange) int {
	return cmp.Compare(a.start, b.start)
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
