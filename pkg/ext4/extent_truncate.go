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
	"math"
	"time"

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// Truncate resizes regular file inode ino to newSize inside a JBD2 transaction.
func (img *Image) Truncate(ino uint32, newSize uint64, now time.Time) error {
	if img.readOnly {
		return linuxerr.EROFS
	}
	img.lockForMutation(false /* mayAlloc */)
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		return err
	}
	di, err := img.readInodeLocked(ino)
	if err == nil {
		err = img.truncateLocked(di, newSize, now)
	}
	return img.finishOpTxAndUnlock(tx, err)
}

// +checklocks:img.mu
func (img *Image) truncateLocked(di *DiskInode, newSize uint64, now time.Time) error {
	if di.IsDir() {
		return linuxerr.EISDIR
	}
	if !di.IsRegular() {
		return linuxerr.EINVAL
	}
	bs := uint64(img.sb.BlockSize)
	maxBytes := uint64(math.MaxUint32) * bs
	if newSize > maxBytes {
		return linuxerr.EFBIG
	}
	if newSize < di.Size {
		keepBlocks := uint32((newSize + bs - 1) / bs)
		if !di.UsesExtents() {
			return errInvalid("truncating non-extent inodes is not supported")
		}
		_, _, freedBlocks, err := img.truncateExtentNodeLocked(di, 0, di.Block[:], -1, keepBlocks)
		if err != nil {
			return err
		}
		if freedBlocks > 0 {
			di.SubFSBlocks(freedBlocks, img.sb.BlockSize)
		}

		if rem := newSize % bs; rem != 0 {
			lastLBlock := uint32(newSize / bs)
			phys, ok, err := img.lookupBlockLocked(di, lastLBlock)
			if err != nil {
				return err
			}
			if ok {
				buf := make([]byte, bs)
				if err := img.readBlockRaw(phys, buf); err != nil {
					return err
				}
				clear(buf[rem:])
				if err := img.writeDataBlockLocked(phys, buf); err != nil {
					return err
				}
			}
		}
	}

	di.Size = newSize
	di.Mtime = now
	di.Ctime = now
	return img.writeInodeLocked(di)
}

// truncateExtentNodeLocked recursively removes or trims extents >= keepBlocks
// across an arbitrary-depth extent tree (depth 0..5), freeing vacated data and
// interior/leaf metadata blocks, and returning the remaining entry count, new
// leftmost logical key, and total freed filesystem blocks.
//
// +checklocks:img.mu
func (img *Image) truncateExtentNodeLocked(di *DiskInode, blk uint64, buf []byte, expectedDepth int, keepBlocks uint32) (uint16, uint32, uint64, error) {
	hdr, err := parseExtentHeader(buf)
	if err != nil {
		return 0, 0, 0, err
	}
	if expectedDepth >= 0 && int(hdr.depth) != expectedDepth {
		return 0, 0, 0, errCorrupt("extent child depth mismatch during truncate")
	}
	if hdr.depth == 0 {
		leaves := readNodeLeaves(buf, hdr.entries)
		var kept []extentLeaf
		var freed uint64
		changed := false
		for _, e := range leaves {
			cnt := e.blockCount()
			if cnt == 0 {
				return 0, 0, freed, errCorrupt("zero-length extent leaf during truncate")
			}
			eEnd := uint64(e.logical) + uint64(cnt)
			if eEnd > math.MaxUint32+1 {
				return 0, 0, freed, errCorrupt("extent leaf range overflow during truncate")
			}
			if e.logical >= keepBlocks {
				if err := img.freeBlockRangeLocked(e.physStart, cnt, false /* isMeta */); err != nil {
					return 0, 0, freed, err
				}
				freed += uint64(cnt)
				changed = true
				continue
			}
			if eEnd > uint64(keepBlocks) {
				newCnt := keepBlocks - e.logical
				dropCnt := cnt - newCnt
				if err := img.freeBlockRangeLocked(e.physStart+uint64(newCnt), dropCnt, false /* isMeta */); err != nil {
					return 0, 0, freed, err
				}
				freed += uint64(dropCnt)
				if e.isUnwritten() {
					e.len = uint16(newCnt) + ext4abi.ExtentMaxInitLen
				} else {
					e.len = uint16(newCnt)
				}
				changed = true
			}
			kept = append(kept, e)
		}
		if len(kept) == 0 && blk != 0 {
			if err := img.freeBlockLocked(blk, true /* isMeta */); err != nil {
				return 0, 0, freed, err
			}
			return 0, 0, freed + 1, nil
		}
		if changed {
			writeNodeLeaves(buf, hdr.max, kept)
			if err := img.persistExtentLevelLocked(di, blk, buf); err != nil {
				return 0, 0, freed, err
			}
		}
		var firstLog uint32
		if len(kept) > 0 {
			firstLog = kept[0].logical
		}
		return uint16(len(kept)), firstLog, freed, nil
	}

	indices := readNodeIndices(buf, hdr.entries)
	var keptIdx []extentIdx
	var freed uint64
	changed := false
	childBuf := make([]byte, img.sb.BlockSize)

	for i, idx := range indices {
		if idx.logical >= keepBlocks {
			if img.isBlockPinnedFreeLocked(idx.leaf) {
				return 0, 0, freed, errCorrupt("duplicate extent metadata block reference during truncate")
			}
			if err := img.readMetaBlockLocked(idx.leaf, childBuf); err != nil {
				return 0, 0, freed, err
			}
			if err := img.verifyExtentBlock(di, childBuf); err != nil {
				return 0, 0, freed, err
			}
			subFreed, err := img.freeExtentSubtreeLocked(di, childBuf, false /* leafIsMeta */, int(hdr.depth)-1)
			if err != nil {
				return 0, 0, freed, err
			}
			if err := img.freeBlockLocked(idx.leaf, true /* isMeta */); err != nil {
				return 0, 0, freed, err
			}
			freed += subFreed + 1
			changed = true
			continue
		}
		// Only descend if this child's logical range can reach keepBlocks.
		if i == len(indices)-1 || indices[i+1].logical >= keepBlocks {
			if err := img.readMetaBlockLocked(idx.leaf, childBuf); err != nil {
				return 0, 0, freed, err
			}
			if err := img.verifyExtentBlock(di, childBuf); err != nil {
				return 0, 0, freed, err
			}
			childEntries, childFirst, subFreed, err := img.truncateExtentNodeLocked(di, idx.leaf, childBuf, int(hdr.depth)-1, keepBlocks)
			if err != nil {
				return 0, 0, freed, err
			}
			freed += subFreed
			if childEntries == 0 {
				changed = true
				continue
			}
			if childFirst != idx.logical {
				idx.logical = childFirst
				changed = true
			}
		}
		keptIdx = append(keptIdx, idx)
	}

	if len(keptIdx) == 0 {
		if blk != 0 {
			if err := img.freeBlockLocked(blk, true /* isMeta */); err != nil {
				return 0, 0, freed, err
			}
			return 0, 0, freed + 1, nil
		}
		initEmptyExtentHeader(buf, ext4abi.ExtentMaxInodeItems)
		return 0, 0, freed, nil
	}
	if changed {
		writeNodeIndices(buf, hdr.max, hdr.depth, keptIdx)
		if err := img.persistExtentLevelLocked(di, blk, buf); err != nil {
			return 0, 0, freed, err
		}
	}
	return uint16(len(keptIdx)), keptIdx[0].logical, freed, nil
}

// +checklocks:img.mu
func (img *Image) freeInodeBlocksLocked(di *DiskInode) error {
	if err := img.freeExternalXattrBlockLocked(di); err != nil {
		return err
	}
	if !di.UsesExtents() {
		return nil
	}
	_, err := img.freeExtentSubtreeLocked(di, di.Block[:], di.IsDir(), -1)
	return err
}

// +checklocks:img.mu
func (img *Image) freeExtentSubtreeLocked(di *DiskInode, node []byte, leafIsMeta bool, expectedDepth int) (uint64, error) {
	hdr, err := parseExtentHeader(node)
	if err != nil {
		return 0, err
	}
	if expectedDepth >= 0 && int(hdr.depth) != expectedDepth {
		return 0, errCorrupt("extent child depth mismatch during free")
	}
	var freed uint64
	if hdr.depth == 0 {
		for i := uint16(0); i < hdr.entries; i++ {
			off := ext4abi.ExtentHeaderSize + int(i)*ext4abi.ExtentEntrySize
			leaf := parseExtentLeaf(node[off : off+ext4abi.ExtentEntrySize])
			cnt := leaf.blockCount()
			if err := img.freeBlockRangeLocked(leaf.physStart, cnt, leafIsMeta); err != nil {
				return freed, err
			}
			freed += uint64(cnt)
		}
		return freed, nil
	}
	buf := make([]byte, img.sb.BlockSize)
	for i := uint16(0); i < hdr.entries; i++ {
		off := ext4abi.ExtentHeaderSize + int(i)*ext4abi.ExtentEntrySize
		idx := parseExtentIdx(node[off : off+ext4abi.ExtentEntrySize])
		if img.isBlockPinnedFreeLocked(idx.leaf) {
			return freed, errCorrupt("duplicate extent metadata block reference during free")
		}
		if err := img.readMetaBlockLocked(idx.leaf, buf); err != nil {
			return freed, err
		}
		if err := img.verifyExtentBlock(di, buf); err != nil {
			return freed, err
		}
		sub, err := img.freeExtentSubtreeLocked(di, buf, leafIsMeta, int(hdr.depth)-1)
		if err != nil {
			return freed, err
		}
		if err := img.freeBlockLocked(idx.leaf, true /* isMeta */); err != nil {
			return freed, err
		}
		freed += sub + 1
	}
	return freed, nil
}
