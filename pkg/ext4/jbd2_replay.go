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
	"encoding/binary"
	"fmt"

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
)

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

// +checklocks:img.mu
func (img *Image) loadJournalLocked() (*jbd2Journal, error) {
	jInode, err := img.readInodeLocked(ext4abi.JournalIno)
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
		got := be.Uint32(buf[bs-ext4abi.JBD2TailSize:])
		if got != j.sb.csumMetaBlock(buf, bs-ext4abi.JBD2TailSize) {
			return false, nil
		}
	}
	tagOff := ext4abi.JBD2HeaderSize
	limit := bs
	if j.sb.hasCsumV2OrV3() {
		limit -= ext4abi.JBD2TailSize
	}
	for tagOff < limit {
		var homeBlk uint64
		var flags uint32
		var tagCsum uint32
		if j.sb.hasCsumV3() {
			if tagOff+ext4abi.JBD2Tag3Size > limit {
				return false, nil
			}
			lo := uint64(be.Uint32(buf[tagOff : tagOff+4]))
			flags = be.Uint32(buf[tagOff+4 : tagOff+8])
			hi := uint64(be.Uint32(buf[tagOff+8 : tagOff+12]))
			tagCsum = be.Uint32(buf[tagOff+12 : tagOff+16])
			homeBlk = lo | (hi << 32)
			tagOff += ext4abi.JBD2Tag3Size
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
		if flags&ext4abi.JBD2FlagSameUUID == 0 {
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

		// Linux fs/jbd2/journal.c and e2fsprogs e2fsck/recovery.c compute the
		// CSUM_V3 tag checksum over the on-journal (escaped) block bytes before
		// restoring JBD2MagicNumber at [0:4].
		if j.sb.hasCsumV3() {
			if j.sb.csumDataBlock(expectedSeq, dataBlk) != tagCsum {
				return false, nil
			}
		}
		if flags&ext4abi.JBD2FlagEscape != 0 {
			be.PutUint32(dataBlk[0:4], ext4abi.JBD2MagicNumber)
		}
		tx.blocks = append(tx.blocks, parsedTxBlock{
			homeBlock: homeBlk,
			data:      dataBlk,
		})
		if flags&ext4abi.JBD2FlagLastTag != 0 {
			break
		}
	}
	return true, nil
}

func parseRevokeBlock(j *jbd2Journal, buf []byte, bs int, tx *parsedTx) bool {
	be := binary.BigEndian
	if j.sb.hasCsumV3() {
		got := be.Uint32(buf[bs-ext4abi.JBD2TailSize:])
		if got != j.sb.csumMetaBlock(buf, bs-ext4abi.JBD2TailSize) {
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
		limit -= ext4abi.JBD2TailSize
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
		if be.Uint32(buf[0:4]) != ext4abi.JBD2MagicNumber || be.Uint32(buf[8:12]) != expectedSeq {
			break
		}

		tx := parsedTx{seq: expectedSeq}
		txComplete := false
		txValid := true

		for visited < maxLogBlocks {
			if err := j.readJBlock(img, pos, buf); err != nil {
				return 0, err
			}
			if be.Uint32(buf[0:4]) != ext4abi.JBD2MagicNumber || be.Uint32(buf[8:12]) != expectedSeq {
				txValid = false
				break
			}
			btype := be.Uint32(buf[4:8])
			pos = j.sb.wrap(pos + 1)
			visited++

			switch btype {
			case ext4abi.JBD2DescriptorBlock:
				ok, err := img.parseDescriptorBlock(j, buf, expectedSeq, &pos, &visited, maxLogBlocks, &tx)
				if err != nil {
					return 0, err
				}
				txValid = ok
			case ext4abi.JBD2RevokeBlock:
				txValid = parseRevokeBlock(j, buf, bs, &tx)
			case ext4abi.JBD2CommitBlock:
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
	wantIncompat := uint32(ext4abi.JBD2FeatureIncompatRevoke | ext4abi.JBD2FeatureIncompat64Bit | ext4abi.JBD2FeatureIncompatCsumV3)
	if j.sb.featureIncompat != wantIncompat || j.sb.checksumType != ext4abi.JBD2CRC32CChksum {
		j.sb.blockType = ext4abi.JBD2SuperblockV2
		j.sb.featureIncompat = wantIncompat
		j.sb.checksumType = ext4abi.JBD2CRC32CChksum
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

// ReplayedTransactions returns the number of JBD2 transactions replayed on Open.
func (img *Image) ReplayedTransactions() int {
	return img.replayedTxs
}

// RecoveredOrphans returns the number of orphaned inodes reclaimed on Open.
func (img *Image) RecoveredOrphans() int {
	return img.recoveredOrphans
}
