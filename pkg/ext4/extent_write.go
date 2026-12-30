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

// extentPathLevel captures one level along a root-to-leaf walk of an extent tree.
type extentPathLevel struct {
	blk uint64 // 0 for root inside di.Block[:], else physical metadata block
	buf []byte // di.Block[:] for level 0, or full block buffer
	hdr extentHeader
	idx int // selected child index for interior levels
}

func readNodeLeaves(buf []byte, entries uint16) []extentLeaf {
	out := make([]extentLeaf, entries)
	for i := uint16(0); i < entries; i++ {
		off := ext4abi.ExtentHeaderSize + int(i)*ext4abi.ExtentEntrySize
		out[i] = parseExtentLeaf(buf[off : off+ext4abi.ExtentEntrySize])
	}
	return out
}

func writeNodeLeaves(buf []byte, maxEntries uint16, leaves []extentLeaf) {
	clear(buf)
	writeExtentHeader(buf, extentHeader{
		magic:   ext4abi.ExtentMagic,
		entries: uint16(len(leaves)),
		max:     maxEntries,
		depth:   0,
	})
	for i, e := range leaves {
		off := ext4abi.ExtentHeaderSize + i*ext4abi.ExtentEntrySize
		writeExtentLeaf(buf[off:off+ext4abi.ExtentEntrySize], e)
	}
}

func readNodeIndices(buf []byte, entries uint16) []extentIdx {
	out := make([]extentIdx, entries)
	for i := uint16(0); i < entries; i++ {
		off := ext4abi.ExtentHeaderSize + int(i)*ext4abi.ExtentEntrySize
		out[i] = parseExtentIdx(buf[off : off+ext4abi.ExtentEntrySize])
	}
	return out
}

func writeNodeIndices(buf []byte, maxEntries, depth uint16, indices []extentIdx) {
	clear(buf)
	writeExtentHeader(buf, extentHeader{
		magic:   ext4abi.ExtentMagic,
		entries: uint16(len(indices)),
		max:     maxEntries,
		depth:   depth,
	})
	for i, idx := range indices {
		off := ext4abi.ExtentHeaderSize + i*ext4abi.ExtentEntrySize
		writeExtentIdx(buf[off:off+ext4abi.ExtentEntrySize], idx)
	}
}

// +checklocks:img.mu
func (img *Image) persistExtentLevelLocked(di *DiskInode, blk uint64, buf []byte) error {
	if blk == 0 {
		return nil
	}
	img.stampExtentBlock(di, buf)
	return img.writeMetaBlockLocked(blk, buf)
}

// findExtentPathLocked walks di's extent tree from root (depth D) down to the
// leaf node (depth 0) that contains or would contain lblock.
//
// +checklocks:img.mu
func (img *Image) findExtentPathLocked(di *DiskInode, lblock uint32) ([]extentPathLevel, error) {
	if !di.UsesExtents() {
		return nil, errInvalid("mutating non-extent inodes is not supported")
	}
	hdr, err := parseExtentHeader(di.Block[:])
	if err != nil {
		return nil, err
	}
	if hdr.max > ext4abi.ExtentMaxInodeItems {
		return nil, errCorrupt("root extent header max exceeds inode capacity")
	}
	// Normalize an empty interior root back to depth 0.
	if hdr.depth > 0 && hdr.entries == 0 {
		initEmptyExtentHeader(di.Block[:], ext4abi.ExtentMaxInodeItems)
		hdr, _ = parseExtentHeader(di.Block[:])
	}

	maxBlock := img.maxBlockExtents()
	path := make([]extentPathLevel, 0, hdr.depth+1)
	curBlk := uint64(0)
	curBuf := di.Block[:]
	curHdr := hdr

	for level := 0; level <= ext4abi.MaxExtentDepth; level++ {
		if curHdr.depth == 0 {
			path = append(path, extentPathLevel{
				blk: curBlk,
				buf: curBuf,
				hdr: curHdr,
			})
			return path, nil
		}
		if curHdr.entries == 0 {
			return nil, errCorrupt("empty interior extent node")
		}
		chosen := 0
		for i := uint16(0); i < curHdr.entries; i++ {
			off := ext4abi.ExtentHeaderSize + int(i)*ext4abi.ExtentEntrySize
			idx := parseExtentIdx(curBuf[off : off+ext4abi.ExtentEntrySize])
			if idx.logical <= lblock {
				chosen = int(i)
			} else {
				break
			}
		}
		path = append(path, extentPathLevel{
			blk: curBlk,
			buf: curBuf,
			hdr: curHdr,
			idx: chosen,
		})

		off := ext4abi.ExtentHeaderSize + chosen*ext4abi.ExtentEntrySize
		chosenIdx := parseExtentIdx(curBuf[off : off+ext4abi.ExtentEntrySize])
		childBuf := make([]byte, img.sb.BlockSize)
		if err := img.readMetaBlockLocked(chosenIdx.leaf, childBuf); err != nil {
			return nil, err
		}
		if err := img.verifyExtentBlock(di, childBuf); err != nil {
			return nil, err
		}
		childHdr, err := parseExtentHeader(childBuf)
		if err != nil {
			return nil, err
		}
		if childHdr.max > maxBlock {
			return nil, errCorrupt("extent block max exceeds block capacity")
		}
		if childHdr.depth != curHdr.depth-1 {
			return nil, errCorrupt("extent child depth mismatch")
		}
		curBlk = chosenIdx.leaf
		curBuf = childBuf
		curHdr = childHdr
	}
	return nil, errCorrupt("extent tree depth exceeds limit")
}

// +checklocks:img.mu
func (img *Image) updateExtentIndexKeysLocked(di *DiskInode, path []extentPathLevel, newFirstLogical uint32) error {
	for lvl := len(path) - 2; lvl >= 0; lvl-- {
		p := &path[lvl]
		off := ext4abi.ExtentHeaderSize + p.idx*ext4abi.ExtentEntrySize
		idx := parseExtentIdx(p.buf[off : off+ext4abi.ExtentEntrySize])
		if idx.logical == newFirstLogical {
			return nil
		}
		idx.logical = newFirstLogical
		writeExtentIdx(p.buf[off:off+ext4abi.ExtentEntrySize], idx)
		if err := img.persistExtentLevelLocked(di, p.blk, p.buf); err != nil {
			return err
		}
		if p.idx != 0 {
			return nil
		}
	}
	return nil
}

// replaceLeavesInPathLocked writes leaves into the leaf node at path[len-1],
// splitting leaf and interior nodes (up to maxExtentDepth) as needed, and
// returns the count of newly allocated extent tree metadata blocks.
//
// +checklocks:img.mu
func (img *Image) replaceLeavesInPathLocked(di *DiskInode, path []extentPathLevel, leaves []extentLeaf) (uint64, error) {
	leafLvl := &path[len(path)-1]
	if len(leaves) <= int(leafLvl.hdr.max) {
		writeNodeLeaves(leafLvl.buf, leafLvl.hdr.max, leaves)
		if err := img.persistExtentLevelLocked(di, leafLvl.blk, leafLvl.buf); err != nil {
			return 0, err
		}
		if len(leaves) > 0 && len(path) > 1 {
			if err := img.updateExtentIndexKeysLocked(di, path, leaves[0].logical); err != nil {
				return 0, err
			}
		}
		return 0, nil
	}

	maxBlock := img.maxBlockExtents()
	if len(path) == 1 {
		// Root leaf in di.Block[:] overflowed 4 entries: promote depth 0 -> 1.
		leafBlk, err := img.allocBlockLocked(0, true /* isMeta */)
		if err != nil {
			return 0, err
		}
		leafBuf := make([]byte, img.sb.BlockSize)
		writeNodeLeaves(leafBuf, maxBlock, leaves)
		if err := img.persistExtentLevelLocked(di, leafBlk, leafBuf); err != nil {
			return 0, err
		}
		writeNodeIndices(di.Block[:], ext4abi.ExtentMaxInodeItems, 1, []extentIdx{
			{logical: leaves[0].logical, leaf: leafBlk},
		})
		return 1, nil
	}

	// Non-root leaf block overflowed: split in half and propagate right sibling up.
	if len(leaves) < 2 {
		return 0, errCorrupt("cannot split extent leaf with fewer than 2 entries")
	}
	mid := len(leaves) / 2
	leftLeaves := leaves[:mid]
	rightLeaves := leaves[mid:]

	writeNodeLeaves(leafLvl.buf, leafLvl.hdr.max, leftLeaves)
	if err := img.persistExtentLevelLocked(di, leafLvl.blk, leafLvl.buf); err != nil {
		return 0, err
	}
	if err := img.updateExtentIndexKeysLocked(di, path, leftLeaves[0].logical); err != nil {
		return 0, err
	}

	rightBlk, err := img.allocBlockLocked(leafLvl.blk+1, true /* isMeta */)
	if err != nil {
		return 0, err
	}
	rightBuf := make([]byte, img.sb.BlockSize)
	writeNodeLeaves(rightBuf, maxBlock, rightLeaves)
	if err := img.persistExtentLevelLocked(di, rightBlk, rightBuf); err != nil {
		return 0, err
	}
	addedMeta := uint64(1)
	promoted := extentIdx{logical: rightLeaves[0].logical, leaf: rightBlk}

	for lvl := len(path) - 2; lvl >= 0; lvl-- {
		p := &path[lvl]
		indices := readNodeIndices(p.buf, p.hdr.entries)
		insertPos := p.idx + 1
		indices = append(indices, extentIdx{})
		copy(indices[insertPos+1:], indices[insertPos:])
		indices[insertPos] = promoted

		if len(indices) <= int(p.hdr.max) {
			writeNodeIndices(p.buf, p.hdr.max, p.hdr.depth, indices)
			if err := img.persistExtentLevelLocked(di, p.blk, p.buf); err != nil {
				return addedMeta, err
			}
			return addedMeta, nil
		}

		// Interior node overflowed: split in half.
		if len(indices) < 2 {
			return addedMeta, errCorrupt("cannot split extent interior node with fewer than 2 entries")
		}
		imid := len(indices) / 2
		leftIdx := indices[:imid]
		rightIdx := indices[imid:]

		if lvl == 0 {
			if p.hdr.depth >= ext4abi.MaxExtentDepth {
				return addedMeta, linuxerr.ENOSPC
			}
			leftBlk, err := img.allocBlockLocked(0, true /* isMeta */)
			if err != nil {
				return addedMeta, err
			}
			leftBuf := make([]byte, img.sb.BlockSize)
			writeNodeIndices(leftBuf, maxBlock, p.hdr.depth, leftIdx)
			if err := img.persistExtentLevelLocked(di, leftBlk, leftBuf); err != nil {
				return addedMeta, err
			}
			addedMeta++

			newRightBlk, err := img.allocBlockLocked(leftBlk+1, true /* isMeta */)
			if err != nil {
				return addedMeta, err
			}
			newRightBuf := make([]byte, img.sb.BlockSize)
			writeNodeIndices(newRightBuf, maxBlock, p.hdr.depth, rightIdx)
			if err := img.persistExtentLevelLocked(di, newRightBlk, newRightBuf); err != nil {
				return addedMeta, err
			}
			addedMeta++

			writeNodeIndices(di.Block[:], ext4abi.ExtentMaxInodeItems, p.hdr.depth+1, []extentIdx{
				{logical: leftIdx[0].logical, leaf: leftBlk},
				{logical: rightIdx[0].logical, leaf: newRightBlk},
			})
			return addedMeta, nil
		}

		writeNodeIndices(p.buf, p.hdr.max, p.hdr.depth, leftIdx)
		if err := img.persistExtentLevelLocked(di, p.blk, p.buf); err != nil {
			return addedMeta, err
		}
		newRightBlk, err := img.allocBlockLocked(p.blk+1, true /* isMeta */)
		if err != nil {
			return addedMeta, err
		}
		newRightBuf := make([]byte, img.sb.BlockSize)
		writeNodeIndices(newRightBuf, maxBlock, p.hdr.depth, rightIdx)
		if err := img.persistExtentLevelLocked(di, newRightBlk, newRightBuf); err != nil {
			return addedMeta, err
		}
		addedMeta++
		promoted = extentIdx{logical: rightIdx[0].logical, leaf: newRightBlk}
	}
	return addedMeta, nil
}

// coalesceWrittenLeaves merges adjacent written extents that are contiguous in
// both logical and physical block space and fit within ExtentMaxInitLen.
func coalesceWrittenLeaves(leaves []extentLeaf) []extentLeaf {
	if len(leaves) <= 1 {
		return leaves
	}
	out := leaves[:1]
	for i := 1; i < len(leaves); i++ {
		prev := &out[len(out)-1]
		cur := leaves[i]
		if !prev.isUnwritten() && !cur.isUnwritten() &&
			uint64(prev.logical)+uint64(prev.blockCount()) == uint64(cur.logical) &&
			prev.physStart+uint64(prev.blockCount()) == cur.physStart &&
			prev.blockCount()+cur.blockCount() <= ext4abi.ExtentMaxInitLen {
			prev.len += cur.len
			continue
		}
		out = append(out, cur)
	}
	return out
}

// convertUnwrittenRangeLocked converts unwritten extents overlapping
// [lblock, lblock+length) into written extents, splitting leading/trailing
// unwritten edges as needed, and returns any newly allocated extent metadata blocks.
//
// +checklocks:img.mu
func (img *Image) convertUnwrittenRangeLocked(di *DiskInode, lblock, length uint32) (uint64, error) {
	var totalMeta uint64
	for length > 0 {
		path, err := img.findExtentPathLocked(di, lblock)
		if err != nil {
			return totalMeta, err
		}
		leafLvl := &path[len(path)-1]
		leaves := readNodeLeaves(leafLvl.buf, leafLvl.hdr.entries)
		target := -1
		for i, e := range leaves {
			cnt := e.blockCount()
			if cnt == 0 {
				return totalMeta, errCorrupt("zero-length extent leaf")
			}
			eEnd := uint64(e.logical) + uint64(cnt)
			if eEnd > math.MaxUint32+1 {
				return totalMeta, errCorrupt("extent leaf range overflow")
			}
			if uint64(lblock) >= uint64(e.logical) && uint64(lblock) < eEnd {
				target = i
				break
			}
		}
		if target < 0 || !leaves[target].isUnwritten() {
			return totalMeta, errCorrupt("expected unwritten extent during conversion")
		}
		e := leaves[target]
		eEnd := uint64(e.logical) + uint64(e.blockCount())
		convEnd := min(uint64(lblock)+uint64(length), eEnd)
		convLen := uint32(convEnd - uint64(lblock))

		var repl [3]extentLeaf
		nRepl := 0
		if lblock > e.logical {
			repl[nRepl] = extentLeaf{
				logical:   e.logical,
				len:       uint16(lblock-e.logical) + ext4abi.ExtentMaxInitLen,
				physStart: e.physStart,
			}
			nRepl++
		}
		repl[nRepl] = extentLeaf{
			logical:   lblock,
			len:       uint16(convLen),
			physStart: e.physStart + uint64(lblock-e.logical),
		}
		nRepl++
		if convEnd < eEnd {
			repl[nRepl] = extentLeaf{
				logical:   uint32(convEnd),
				len:       uint16(eEnd-convEnd) + ext4abi.ExtentMaxInitLen,
				physStart: e.physStart + (convEnd - uint64(e.logical)),
			}
			nRepl++
		}

		updated := make([]extentLeaf, 0, len(leaves)-1+nRepl)
		updated = append(updated, leaves[:target]...)
		updated = append(updated, repl[:nRepl]...)
		updated = append(updated, leaves[target+1:]...)
		updated = coalesceWrittenLeaves(updated)

		addedMeta, err := img.replaceLeavesInPathLocked(di, path, updated)
		if err != nil {
			return totalMeta, err
		}
		totalMeta += addedMeta
		length -= convLen
		if length > 0 {
			lblock = uint32(convEnd)
		}
	}
	return totalMeta, nil
}

// hintFromLeavesLocked derives a contiguous physical allocation hint for lblock
// from the already-loaded leaf slice, falling back to lookupRunLocked only when
// lblock precedes the leaf's first entry.
//
// +checklocks:img.mu
func (img *Image) hintFromLeavesLocked(di *DiskInode, leaves []extentLeaf, lblock uint32) uint64 {
	if lblock == 0 {
		return 0
	}
	for _, e := range leaves {
		if e.logical >= lblock {
			break
		}
		if !e.isUnwritten() && uint64(e.logical)+uint64(e.blockCount()) == uint64(lblock) {
			return e.physStart + uint64(e.blockCount())
		}
	}
	if len(leaves) == 0 || lblock <= leaves[0].logical {
		phys, _, found, _, err := img.lookupRunLocked(di, lblock-1, 1)
		if err == nil && found {
			return phys + 1
		}
	}
	return 0
}

// +checklocks:img.mu
func (img *Image) ensureBlockLocked(di *DiskInode, lblock uint32, isMeta bool) (uint64, error) {
	phys, _, found, unwritten, err := img.lookupRunLocked(di, lblock, 1)
	if err != nil {
		return 0, err
	}
	if found {
		return phys, nil
	}
	if unwritten {
		zero := make([]byte, img.sb.BlockSize)
		if isMeta {
			if err := img.writeMetaBlockLocked(phys, zero); err != nil {
				return 0, err
			}
		} else {
			if err := img.writeDataBlockLocked(phys, zero); err != nil {
				return 0, err
			}
		}
		addedMeta, err := img.convertUnwrittenRangeLocked(di, lblock, 1)
		if err != nil {
			return 0, err
		}
		if addedMeta > 0 {
			di.AddFSBlocks(addedMeta, img.sb.BlockSize)
		}
		if err := img.writeInodeLocked(di); err != nil {
			return 0, err
		}
		return phys, nil
	}

	path, err := img.findExtentPathLocked(di, lblock)
	if err != nil {
		return 0, err
	}
	leafLvl := &path[len(path)-1]
	leaves := readNodeLeaves(leafLvl.buf, leafLvl.hdr.entries)
	hint := img.hintFromLeavesLocked(di, leaves, lblock)
	phys, err = img.allocBlockLocked(hint, isMeta)
	if err != nil {
		return 0, err
	}

	leaves = insertExtentRun(leaves, lblock, phys, 1)
	addedMeta, err := img.replaceLeavesInPathLocked(di, path, leaves)
	if err != nil {
		return 0, err
	}
	di.AddFSBlocks(1+addedMeta, img.sb.BlockSize)
	if err := img.writeInodeLocked(di); err != nil {
		return 0, err
	}
	return phys, nil
}

func (img *Image) WriteData(ino uint32, offset uint64, src []byte, now time.Time) (int, error) {
	if img.readOnly {
		return 0, linuxerr.EROFS
	}
	img.lockForMutation(true /* mayAlloc */)
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		return 0, err
	}
	var written int
	di, err := img.readInodeLocked(ino)
	if err == nil {
		if di.IsDir() {
			err = linuxerr.EISDIR
		} else if !di.IsRegular() {
			err = linuxerr.EINVAL
		} else {
			written, err = img.writeDataLocked(di, offset, src, now)
		}
	}
	if err := img.finishOpTxAndUnlock(tx, err); err != nil {
		return 0, err
	}
	return written, nil
}

// insertExtentRun merges a newly allocated contiguous run [lblock, lblock+got)
// -> [phys, phys+got) into sorted leaf extents slice.
func insertExtentRun(extents []extentLeaf, lblock uint32, phys uint64, got uint32) []extentLeaf {
	insertIdx := len(extents)
	for i, e := range extents {
		if lblock < e.logical {
			insertIdx = i
			break
		}
	}

	merged := false
	if insertIdx > 0 {
		prev := &extents[insertIdx-1]
		if !prev.isUnwritten() && prev.logical+prev.blockCount() == lblock &&
			prev.physStart+uint64(prev.blockCount()) == phys &&
			prev.blockCount()+got <= ext4abi.ExtentMaxInitLen {
			prev.len += uint16(got)
			merged = true
		}
	}
	if !merged && insertIdx < len(extents) {
		next := &extents[insertIdx]
		if !next.isUnwritten() && lblock+got == next.logical &&
			phys+uint64(got) == next.physStart &&
			next.blockCount()+got <= ext4abi.ExtentMaxInitLen {
			next.logical = lblock
			next.physStart = phys
			next.len += uint16(got)
			merged = true
		}
	}
	if !merged {
		newLeaf := extentLeaf{logical: lblock, len: uint16(got), physStart: phys}
		extents = append(extents, extentLeaf{})
		copy(extents[insertIdx+1:], extents[insertIdx:])
		extents[insertIdx] = newLeaf
	} else if insertIdx > 0 && insertIdx < len(extents) {
		prev := &extents[insertIdx-1]
		next := extents[insertIdx]
		if !prev.isUnwritten() && !next.isUnwritten() &&
			prev.logical+prev.blockCount() == next.logical &&
			prev.physStart+uint64(prev.blockCount()) == next.physStart &&
			prev.blockCount()+next.blockCount() <= ext4abi.ExtentMaxInitLen {
			prev.len += next.len
			extents = append(extents[:insertIdx], extents[insertIdx+1:]...)
		}
	}
	return extents
}

// lookupRunLocked resolves a contiguous run of mapped, unwritten, or hole
// blocks starting at lblock up to maxBlocks, validating physical block bounds.
//

// +checklocks:img.mu
func (img *Image) writeDataLocked(di *DiskInode, offset uint64, src []byte, now time.Time) (int, error) {
	if len(src) == 0 {
		return 0, nil
	}
	bs := uint64(img.sb.BlockSize)
	maxBytes := uint64(math.MaxUint32) * bs
	if uint64(len(src)) > maxBytes || offset > maxBytes-uint64(len(src)) {
		return 0, linuxerr.EFBIG
	}
	startLBlock := uint32(offset / bs)
	endLBlock64 := (offset + uint64(len(src)) + bs - 1) / bs
	if endLBlock64 > math.MaxUint32 {
		return 0, linuxerr.EFBIG
	}
	endLBlock := uint32(endLBlock64)

	// Pre-allocate missing blocks and convert unwritten extents in
	// [startLBlock, endLBlock) in contiguous runs.
	for lb := startLBlock; lb < endLBlock; {
		phys, runLen, found, unwritten, err := img.lookupRunLocked(di, lb, endLBlock-lb)
		if err != nil {
			return 0, err
		}
		if found {
			lb += runLen
			continue
		}
		partialFirst := lb == startLBlock && offset%bs != 0
		partialLast := lb+runLen == endLBlock && (offset+uint64(len(src)))%bs != 0

		if unwritten {
			if partialFirst || partialLast {
				zero := make([]byte, bs)
				if partialFirst {
					if err := img.writeDataBlockLocked(phys, zero); err != nil {
						return 0, err
					}
				}
				if partialLast && (!partialFirst || runLen > 1) {
					if err := img.writeDataBlockLocked(phys+uint64(runLen-1), zero); err != nil {
						return 0, err
					}
				}
			}
			addedMeta, err := img.convertUnwrittenRangeLocked(di, lb, runLen)
			if err != nil {
				return 0, err
			}
			if addedMeta > 0 {
				di.AddFSBlocks(addedMeta, img.sb.BlockSize)
			}
			lb += runLen
			continue
		}

		path, err := img.findExtentPathLocked(di, lb)
		if err != nil {
			return 0, err
		}
		leafLvl := &path[len(path)-1]
		leaves := readNodeLeaves(leafLvl.buf, leafLvl.hdr.entries)
		hint := img.hintFromLeavesLocked(di, leaves, lb)
		newPhys, got, err := img.allocContiguousBlocksLocked(hint, runLen, false /* isMeta */, false /* zeroBlocks */)
		if err != nil {
			return 0, err
		}
		if partialFirst || (partialLast && lb+got == endLBlock) {
			zero := make([]byte, bs)
			if partialFirst {
				if err := img.writeDataBlockLocked(newPhys, zero); err != nil {
					return 0, err
				}
			}
			if partialLast && lb+got == endLBlock && (!partialFirst || got > 1) {
				if err := img.writeDataBlockLocked(newPhys+uint64(got-1), zero); err != nil {
					return 0, err
				}
			}
		}
		leaves = insertExtentRun(leaves, lb, newPhys, got)
		addedMeta, err := img.replaceLeavesInPathLocked(di, path, leaves)
		if err != nil {
			return 0, err
		}
		di.AddFSBlocks(uint64(got)+addedMeta, img.sb.BlockSize)
		lb += got
	}

	// Write payload directly to contiguous physical runs (one WriteAt per run).
	total := 0
	for total < len(src) {
		curOff := offset + uint64(total)
		lblock := uint32(curOff / bs)
		blkOff := curOff % bs
		remBytes := uint64(len(src) - total)

		if blkOff == 0 && remBytes >= bs {
			fullBlocks := uint32(remBytes / bs)
			phys, runLen, found, _, err := img.lookupRunLocked(di, lblock, fullBlocks)
			if err != nil || !found {
				return total, errCorrupt("allocated block missing during writeData")
			}
			chunk := int(uint64(runLen) * bs)
			if _, err := img.dev.WriteAt(src[total:total+chunk], int64(phys*bs)); err != nil {
				return total, err
			}
			if img.activeTx != nil {
				img.activeTx.wroteData = true
			}
			total += chunk
			continue
		}

		// Partial first or last block: read-modify-write.
		toWrite := bs - blkOff
		if remBytes < toWrite {
			toWrite = remBytes
		}
		phys, found, err := img.lookupBlockLocked(di, lblock)
		if err != nil || !found {
			return total, errCorrupt("allocated block missing during partial writeData")
		}
		buf := img.scratchBlk
		if err := img.readBlockRaw(phys, buf); err != nil {
			return total, err
		}
		copy(buf[blkOff:blkOff+toWrite], src[total:total+int(toWrite)])
		if err := img.writeDataBlockLocked(phys, buf); err != nil {
			return total, err
		}
		total += int(toWrite)
	}

	end := offset + uint64(total)
	if end > di.Size {
		di.Size = end
	}
	di.Mtime = now
	di.Ctime = now
	if err := img.writeInodeLocked(di); err != nil {
		return total, err
	}
	return total, nil
}
