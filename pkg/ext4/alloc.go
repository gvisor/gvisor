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
	"fmt"
	"time"

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// +checklocks:img.mu
func (img *Image) blocksInGroup(g uint32) uint32 {
	start := uint64(img.sb.FirstDataBlock) + uint64(g)*uint64(img.sb.BlocksPerGroup)
	rem := img.sb.BlocksCount - start
	if rem < uint64(img.sb.BlocksPerGroup) {
		return uint32(rem)
	}
	return img.sb.BlocksPerGroup
}

// +checklocks:img.mu
func (img *Image) hasBackupSuper(g uint32) bool {
	if g == 0 {
		return true
	}
	if img.sb.FeatureROCompat&ext4abi.ROCompatSparseSuper == 0 {
		return true
	}
	return g == 1 || isPowerOf(g, 3) || isPowerOf(g, 5) || isPowerOf(g, 7)
}

// +checklocks:img.mu
func (img *Image) inodeTableBlocks() uint64 {
	return (uint64(img.sb.InodesPerGroup)*uint64(img.sb.InodeSize) + uint64(img.sb.BlockSize) - 1) / uint64(img.sb.BlockSize)
}

// +checklocks:img.mu
func (img *Image) loadBlockBitmapLocked(g uint32) ([]byte, error) {
	gd := img.groups[g]
	bm := make([]byte, img.sb.BlockSize)
	if gd.Flags&ext4abi.BGBlockUninit == 0 {
		if err := img.readMetaBlockLocked(gd.BlockBitmap, bm); err != nil {
			return nil, err
		}
		return bm, nil
	}

	img.snapshotGroupLocked(g)
	groupStart := uint64(img.sb.FirstDataBlock) + uint64(g)*uint64(img.sb.BlocksPerGroup)
	groupLen := img.blocksInGroup(g)

	if img.hasBackupSuper(g) {
		gdtBlocks := (uint64(img.sb.GroupCount)*uint64(img.sb.DescSize) + uint64(img.sb.BlockSize) - 1) / uint64(img.sb.BlockSize)
		reservedGDT := uint64(img.sb.ReservedGDTBlocks)
		metaBlocks := 1 + gdtBlocks + reservedGDT
		for i := uint64(0); i < metaBlocks && i < uint64(groupLen); i++ {
			setBit(bm, uint32(i))
		}
	}

	// Under INCOMPAT_FLEX_BG, a group may host bitmaps and inode tables for
	// sibling groups; mark metadata blocks belonging to any group that fall
	// within this group's range.
	itBlocks := img.inodeTableBlocks()
	for _, ogd := range img.groups {
		markBlockIfInGroup(bm, ogd.BlockBitmap, groupStart, groupLen)
		markBlockIfInGroup(bm, ogd.InodeBitmap, groupStart, groupLen)
		if ogd.InodeTable+itBlocks > groupStart && ogd.InodeTable < groupStart+uint64(groupLen) {
			for i := uint64(0); i < itBlocks; i++ {
				markBlockIfInGroup(bm, ogd.InodeTable+i, groupStart, groupLen)
			}
		}
	}

	totalBits := img.sb.BlockSize * 8
	for bit := groupLen; bit < totalBits; bit++ {
		setBit(bm, bit)
	}

	gd.Flags &^= ext4abi.BGBlockUninit
	return bm, nil
}

func markBlockIfInGroup(bm []byte, blk, groupStart uint64, groupLen uint32) {
	if blk >= groupStart && blk < groupStart+uint64(groupLen) {
		setBit(bm, uint32(blk-groupStart))
	}
}

// +checklocks:img.mu
func (img *Image) saveBlockBitmapLocked(g uint32, bm []byte) error {
	img.snapshotGroupLocked(g)
	gd := img.groups[g]
	if err := img.writeMetaBlockLocked(gd.BlockBitmap, bm); err != nil {
		return err
	}
	if img.sb.HasMetadataCsum() {
		nbytes := int(img.sb.ClustersPerGrp / 8)
		gd.BlockBitmapCsum = bitmapChecksum(img.sb, bm, nbytes)
	}
	return img.writeGroupDescLocked(g)
}

// +checklocks:img.mu
func (img *Image) loadInodeBitmapLocked(g uint32) ([]byte, error) {
	gd := img.groups[g]
	bm := make([]byte, img.sb.BlockSize)
	if gd.Flags&ext4abi.BGInodeUninit == 0 {
		if err := img.readMetaBlockLocked(gd.InodeBitmap, bm); err != nil {
			return nil, err
		}
		return bm, nil
	}

	img.snapshotGroupLocked(g)
	if gd.Flags&ext4abi.BGInodeZeroed == 0 {
		zeroBlk := make([]byte, img.sb.BlockSize)
		itBlocks := img.inodeTableBlocks()
		for i := uint64(0); i < itBlocks; i++ {
			if err := img.writeMetaBlockLocked(gd.InodeTable+i, zeroBlk); err != nil {
				return nil, err
			}
		}
		gd.Flags |= ext4abi.BGInodeZeroed
	}

	totalBits := img.sb.BlockSize * 8
	for bit := img.sb.InodesPerGroup; bit < totalBits; bit++ {
		setBit(bm, bit)
	}
	gd.Flags &^= ext4abi.BGInodeUninit
	return bm, nil
}

// +checklocks:img.mu
func (img *Image) saveInodeBitmapLocked(g uint32, bm []byte) error {
	img.snapshotGroupLocked(g)
	gd := img.groups[g]
	if err := img.writeMetaBlockLocked(gd.InodeBitmap, bm); err != nil {
		return err
	}
	if img.sb.HasMetadataCsum() {
		nbytes := int(img.sb.InodesPerGroup / 8)
		gd.InodeBitmapCsum = bitmapChecksum(img.sb, bm, nbytes)
	}
	return img.writeGroupDescLocked(g)
}

// +checklocks:img.mu
func (img *Image) isBlockPinnedFreeLocked(blk uint64) bool {
	if _, ok := img.uncommittedFree[blk]; ok {
		return true
	}
	if img.activeTx != nil {
		if _, ok := img.activeTx.freedBlocks[blk]; ok {
			return true
		}
	}
	return false
}

// allocContiguousBlocksLocked allocates up to maxCount contiguous free data
// blocks in a single block group, updating bitmap/GDT/SB once. If zeroBlocks is
// true, newly allocated blocks are zeroed on disk (skip when caller will
// immediately overwrite all bytes of the allocated blocks).
//
// +checklocks:img.mu
func (img *Image) allocContiguousBlocksLocked(hintBlock uint64, maxCount uint32, isMeta, zeroBlocks bool) (uint64, uint32, error) {
	if img.readOnly {
		return 0, 0, linuxerr.EROFS
	}
	if img.sb.FreeBlocksCount == 0 || maxCount == 0 {
		return 0, 0, linuxerr.ENOSPC
	}
	if maxCount > ext4abi.ExtentMaxInitLen {
		maxCount = ext4abi.ExtentMaxInitLen
	}

	startGroup := uint32(0)
	var preferredBit uint32
	hasPreferred := false
	if hintBlock >= uint64(img.sb.FirstDataBlock) && hintBlock < img.sb.BlocksCount {
		rel := hintBlock - uint64(img.sb.FirstDataBlock)
		startGroup = uint32(rel / uint64(img.sb.BlocksPerGroup))
		preferredBit = uint32(rel % uint64(img.sb.BlocksPerGroup))
		hasPreferred = true
	}

	for offset := uint32(0); offset < img.sb.GroupCount; offset++ {
		g := (startGroup + offset) % img.sb.GroupCount
		gd := img.groups[g]
		if gd.FreeBlocksCount == 0 {
			continue
		}
		bm, err := img.loadBlockBitmapLocked(g)
		if err != nil {
			return 0, 0, err
		}
		groupBase := uint64(img.sb.FirstDataBlock) + uint64(g)*uint64(img.sb.BlocksPerGroup)
		limit := img.blocksInGroup(g)
		startBit := ^uint32(0)
		if offset == 0 && hasPreferred && preferredBit < limit && !testBit(bm, preferredBit) && !img.isBlockPinnedFreeLocked(groupBase+uint64(preferredBit)) {
			startBit = preferredBit
		} else {
			hintBit := img.groupBlockHint[g]
			if hintBit >= limit {
				hintBit = 0
			}
			for b := hintBit; b < limit; b++ {
				if !testBit(bm, b) && !img.isBlockPinnedFreeLocked(groupBase+uint64(b)) {
					startBit = b
					break
				}
			}
			if startBit == ^uint32(0) && hintBit > 0 {
				for b := uint32(0); b < hintBit; b++ {
					if !testBit(bm, b) && !img.isBlockPinnedFreeLocked(groupBase+uint64(b)) {
						startBit = b
						break
					}
				}
			}
		}
		if startBit == ^uint32(0) {
			continue
		}

		// Extend contiguously up to maxCount free, unpinned bits.
		got := uint32(1)
		for got < maxCount && startBit+got < limit && !testBit(bm, startBit+got) && !img.isBlockPinnedFreeLocked(groupBase+uint64(startBit+got)) {
			got++
		}
		nextHint := startBit + got
		if nextHint >= limit {
			nextHint = 0
		}
		img.groupBlockHint[g] = nextHint

		firstBlk := groupBase + uint64(startBit)
		if zeroBlocks {
			zero := make([]byte, img.sb.BlockSize)
			for i := uint32(0); i < got; i++ {
				if isMeta {
					if err := img.writeMetaBlockLocked(firstBlk+uint64(i), zero); err != nil {
						return 0, 0, err
					}
				} else {
					if err := img.writeDataBlockLocked(firstBlk+uint64(i), zero); err != nil {
						return 0, 0, err
					}
				}
			}
		}

		img.snapshotGroupLocked(g)
		for i := uint32(0); i < got; i++ {
			setBit(bm, startBit+i)
		}
		gd.FreeBlocksCount -= got
		img.sb.FreeBlocksCount -= uint64(got)
		if err := img.saveBlockBitmapLocked(g, bm); err != nil {
			return 0, 0, err
		}
		if err := img.writeSuperBlockLocked(); err != nil {
			return 0, 0, err
		}
		return firstBlk, got, nil
	}
	return 0, 0, linuxerr.ENOSPC
}

// +checklocks:img.mu
func (img *Image) allocBlockLocked(hintBlock uint64, isMeta bool) (uint64, error) {
	blk, _, err := img.allocContiguousBlocksLocked(hintBlock, 1, isMeta, true)
	return blk, err
}

// +checklocks:img.mu
func (img *Image) freeBlockLocked(blk uint64, isMeta bool) error {
	return img.freeBlockRangeLocked(blk, 1, isMeta)
}

// freeBlockRangeLocked frees count contiguous blocks starting at startBlk,
// batching bitmap/GDT/SB writes once per affected block group.
//
// +checklocks:img.mu
func (img *Image) freeBlockRangeLocked(startBlk uint64, count uint32, isMeta bool) error {
	if img.readOnly {
		return linuxerr.EROFS
	}
	if count == 0 {
		return nil
	}
	if startBlk < uint64(img.sb.FirstDataBlock) || startBlk > img.sb.BlocksCount || uint64(count) > img.sb.BlocksCount-startBlk {
		return errCorrupt(fmt.Sprintf("freeBlockRange out of range: %d+%d", startBlk, count))
	}

	bpg := uint64(img.sb.BlocksPerGroup)
	var totalFreed uint64
	rem := uint64(count)
	cur := startBlk
	for rem > 0 {
		rel := cur - uint64(img.sb.FirstDataBlock)
		g := uint32(rel / bpg)
		bit := uint32(rel % bpg)
		inGroup := uint64(img.blocksInGroup(g) - bit)
		if inGroup > rem {
			inGroup = rem
		}

		bm, err := img.loadBlockBitmapLocked(g)
		if err != nil {
			return err
		}
		var groupFreed uint32
		var runStart uint64
		var runCount uint32
		for i := uint64(0); i < inGroup; i++ {
			blk := cur + i
			if isMeta {
				img.revokeMetaBlockLocked(blk)
			}
			if img.activeTx != nil {
				img.activeTx.freedBlocks[blk] = struct{}{}
			}
			b := bit + uint32(i)
			if testBit(bm, b) {
				clearBit(bm, b)
				groupFreed++
				if !isMeta && img.activeTx != nil {
					if runCount == 0 {
						runStart = blk
						runCount = 1
					} else if blk == runStart+uint64(runCount) {
						runCount++
					} else {
						img.activeTx.freedData = append(img.activeTx.freedData, blockRange{start: runStart, count: runCount})
						runStart = blk
						runCount = 1
					}
				}
			}
		}
		if runCount > 0 && img.activeTx != nil {
			img.activeTx.freedData = append(img.activeTx.freedData, blockRange{start: runStart, count: runCount})
		}
		if groupFreed > 0 {
			// In batched mode, freed blocks remain pinned in uncommittedFree until
			// finalizeCommitLocked; rewinding here would point scans at pinned bits.
			if (img.commitMode != CommitModeBatched || img.journal == nil) && bit < img.groupBlockHint[g] {
				img.groupBlockHint[g] = bit
			}
			img.snapshotGroupLocked(g)
			img.groups[g].FreeBlocksCount += groupFreed
			img.sb.FreeBlocksCount += uint64(groupFreed)
			totalFreed += uint64(groupFreed)
			if err := img.saveBlockBitmapLocked(g, bm); err != nil {
				return err
			}
		}
		cur += inGroup
		rem -= inGroup
	}
	if totalFreed > 0 {
		return img.writeSuperBlockLocked()
	}
	return nil
}

// +checklocks:img.mu
func (img *Image) allocInodeLocked(mode uint16, uid, gid uint32, isDir bool, now time.Time) (*DiskInode, error) {
	if img.readOnly {
		return nil, linuxerr.EROFS
	}
	if img.sb.FreeInodesCount == 0 {
		return nil, linuxerr.ENOSPC
	}

	for g := uint32(0); g < img.sb.GroupCount; g++ {
		gd := img.groups[g]
		if gd.FreeInodesCount == 0 {
			continue
		}
		bm, err := img.loadInodeBitmapLocked(g)
		if err != nil {
			return nil, err
		}
		minBit := uint32(0)
		if g == 0 && img.sb.FirstIno > 1 {
			minBit = img.sb.FirstIno - 1
		}
		hintBit := img.groupInodeHint[g]
		if hintBit < minBit || hintBit >= img.sb.InodesPerGroup {
			hintBit = minBit
		}
		bit := ^uint32(0)
		for b := hintBit; b < img.sb.InodesPerGroup; b++ {
			if !testBit(bm, b) {
				bit = b
				break
			}
		}
		if bit == ^uint32(0) && hintBit > minBit {
			for b := minBit; b < hintBit; b++ {
				if !testBit(bm, b) {
					bit = b
					break
				}
			}
		}
		if bit == ^uint32(0) {
			continue
		}
		nextHint := bit + 1
		if nextHint >= img.sb.InodesPerGroup {
			nextHint = minBit
		}
		img.groupInodeHint[g] = nextHint

		img.snapshotGroupLocked(g)
		setBit(bm, bit)
		gd.FreeInodesCount--
		if isDir {
			gd.UsedDirsCount++
		}
		maxUnused := img.sb.InodesPerGroup - (bit + 1)
		if gd.ItableUnused > maxUnused {
			gd.ItableUnused = maxUnused
		}
		img.sb.FreeInodesCount--
		if err := img.saveInodeBitmapLocked(g, bm); err != nil {
			return nil, err
		}
		if err := img.writeSuperBlockLocked(); err != nil {
			return nil, err
		}

		ino := g*img.sb.InodesPerGroup + bit + 1
		extraISize := uint16(0)
		if img.sb.InodeSize > ext4abi.MinInodeSize {
			extraISize = img.sb.WantExtraISize
			if extraISize == 0 {
				extraISize = 32
			}
			if int(ext4abi.MinInodeSize)+int(extraISize) > int(img.sb.InodeSize) {
				extraISize = img.sb.InodeSize - ext4abi.MinInodeSize
			}
		}

		di := &DiskInode{
			Ino:        ino,
			Raw:        make([]byte, img.sb.InodeSize),
			Mode:       mode,
			UID:        uid,
			GID:        gid,
			Atime:      now,
			Ctime:      now,
			Mtime:      now,
			Crtime:     now,
			Dtime:      0,
			LinksCount: 1,
			Generation: 1,
			ExtraISize: extraISize,
		}
		if di.IsRegular() || di.IsDir() {
			di.Flags |= ext4abi.InodeExtentsFl
			initEmptyExtentHeader(di.Block[:], ext4abi.ExtentMaxInodeItems)
		}
		if err := img.writeInodeLocked(di); err != nil {
			return nil, err
		}
		return di, nil
	}
	return nil, linuxerr.ENOSPC
}

// +checklocks:img.mu
func (img *Image) freeInodeLocked(di *DiskInode) error {
	if img.readOnly {
		return linuxerr.EROFS
	}
	if di.Ino < img.sb.FirstIno {
		return errInvalid("cannot free reserved inode")
	}
	isDir := di.IsDir()
	if err := img.freeInodeBlocksLocked(di); err != nil {
		return err
	}

	di.LinksCount = 0
	di.Size = 0
	di.Blocks = 0
	di.Dtime = uint32(time.Now().Unix())
	if err := img.writeInodeLocked(di); err != nil {
		return err
	}

	g := (di.Ino - 1) / img.sb.InodesPerGroup
	bit := (di.Ino - 1) % img.sb.InodesPerGroup
	bm, err := img.loadInodeBitmapLocked(g)
	if err != nil {
		return err
	}
	if !testBit(bm, bit) {
		return nil
	}
	img.snapshotGroupLocked(g)
	clearBit(bm, bit)
	if bit < img.groupInodeHint[g] {
		img.groupInodeHint[g] = bit
	}
	gd := img.groups[g]
	gd.FreeInodesCount++
	if isDir && gd.UsedDirsCount > 0 {
		gd.UsedDirsCount--
	}
	img.sb.FreeInodesCount++
	if err := img.saveInodeBitmapLocked(g, bm); err != nil {
		return err
	}
	return img.writeSuperBlockLocked()
}
