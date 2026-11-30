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
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"os"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
)

const (
	// DefaultFormatSizeBytes is the default virtual size of a sparse ext4
	// overlay upper image when no explicit size is specified (1 GiB).
	DefaultFormatSizeBytes = 1 << 30 // 1 GiB

	minFormatSizeBytes = 16 << 20 // 16 MiB (4096 blocks at 4 KiB)
	formatBlockSize    = 4096
	formatLogBlockSize = 2 // 1024 << 2 = 4096
	formatInodeSize    = 256
	formatExtraISize   = 32
	formatDescSize     = 64
	formatBlocksPerGrp = formatBlockSize * 8 // 32768 blocks = 128 MiB/group
)

// FormatOptions configures pure-Go ext4 image creation.
type FormatOptions struct {
	// SizeBytes is the virtual size of the filesystem image (must be >= 16 MiB).
	// Defaults to DefaultFormatSizeBytes (1 GiB) when zero.
	SizeBytes uint64

	// JournalBlocks is the size of the JBD2 journal in 4 KiB blocks.
	// Defaults to 1024 (4 MiB) for images < 512 MiB, or 2048 (8 MiB) for >= 512 MiB.
	JournalBlocks uint32

	// Label is an optional volume name (truncated to 16 bytes).
	Label string
}

// FormatFile truncates/extends f to a sparse image of opts.SizeBytes and writes
// a clean 64-bit ext4 filesystem with CRC32C metadata checksums and a JBD2
// CSUM_V3 journal (inode 8), requiring no external mkfs.ext4 binary.
func FormatFile(f *os.File, opts FormatOptions) error {
	sizeBytes := opts.SizeBytes
	if sizeBytes == 0 {
		sizeBytes = DefaultFormatSizeBytes
	}
	if sizeBytes < minFormatSizeBytes {
		return fmt.Errorf("ext4 image size %d is below minimum %d bytes", sizeBytes, minFormatSizeBytes)
	}
	// Align down to 4 KiB block boundary.
	sizeBytes &^= uint64(formatBlockSize - 1)
	if err := f.Truncate(int64(sizeBytes)); err != nil {
		return fmt.Errorf("sizing ext4 image to %d bytes: %w", sizeBytes, err)
	}
	dev, err := NewFileDevice(f)
	if err != nil {
		return err
	}
	opts.SizeBytes = sizeBytes
	return FormatDevice(dev, opts)
}

// FormatDevice formats dev with a clean 64-bit ext4 filesystem (4 KiB blocks,
// 256-byte inodes, metadata_csum, csum_seed, extents, and a JBD2 CSUM_V3 journal).
func FormatDevice(dev BlockDevice, opts FormatOptions) error {
	sizeBytes := opts.SizeBytes
	if sizeBytes == 0 {
		sizeBytes = uint64(dev.Size())
	}
	if sizeBytes < minFormatSizeBytes {
		return fmt.Errorf("ext4 device size %d is below minimum %d bytes", sizeBytes, minFormatSizeBytes)
	}

	bs := uint64(formatBlockSize)
	totalBlocks := sizeBytes / bs
	blocksPerGroup := uint32(formatBlocksPerGrp)
	groupCount := uint32((totalBlocks + uint64(blocksPerGroup) - 1) / uint64(blocksPerGroup))

	// Ensure the trailing group isn't tiny (< 256 blocks) by trimming totalBlocks if needed.
	if groupCount > 1 {
		lastBlocks := totalBlocks - uint64(groupCount-1)*uint64(blocksPerGroup)
		if lastBlocks < 512 {
			totalBlocks -= lastBlocks
			groupCount--
		}
	}

	// Pick inodes per group (multiple of 16 so inode table is block-aligned).
	firstGroupBlocks := uint32(min(totalBlocks, uint64(blocksPerGroup)))
	inodesPerGroup := uint32(8192)
	if firstGroupBlocks < blocksPerGroup {
		// Scale down for small (<128 MiB) single-group images.
		inodesPerGroup = (firstGroupBlocks / 4) &^ 15
		if inodesPerGroup < 1024 {
			inodesPerGroup = 1024
		}
	}
	// Ensure inode table fits cleanly in the smallest group.
	lastGroupBlocks := uint32(totalBlocks - uint64(groupCount-1)*uint64(blocksPerGroup))
	maxInodesForLast := ((lastGroupBlocks / 8) * uint32(formatBlockSize/formatInodeSize)) &^ 15
	if maxInodesForLast < inodesPerGroup {
		inodesPerGroup = max(maxInodesForLast, 128)
	}

	totalInodes := groupCount * inodesPerGroup
	itableBlocks := uint64(inodesPerGroup) * uint64(formatInodeSize) / bs
	gdtBlocks := (uint64(groupCount)*uint64(formatDescSize) + bs - 1) / bs

	journalBlocks := opts.JournalBlocks
	if journalBlocks == 0 {
		if sizeBytes >= 512<<20 {
			journalBlocks = 2048 // 8 MiB
		} else {
			journalBlocks = 1024 // 4 MiB
		}
	}

	// Verify group 0 has enough space for SB + GDT + bitmaps + itable + root dir + journal.
	g0FixedMeta := 1 + gdtBlocks + 2 + itableBlocks // SB + GDT + blk_bm + ino_bm + itable
	if g0FixedMeta+1+uint64(journalBlocks)+64 > uint64(firstGroupBlocks) {
		return fmt.Errorf("ext4 image too small for %d-block journal", journalBlocks)
	}

	now := time.Now().Truncate(time.Second)
	nowSec := uint32(now.Unix())

	var fsUUID, jUUID, hashSeed [16]byte
	_, _ = rand.Read(fsUUID[:])
	_, _ = rand.Read(jUUID[:])
	_, _ = rand.Read(hashSeed[:])
	// Set RFC 4122 version 4 UUID bits.
	fsUUID[6] = (fsUUID[6] & 0x0f) | 0x40
	fsUUID[8] = (fsUUID[8] & 0x3f) | 0x80
	jUUID[6] = (jUUID[6] & 0x0f) | 0x40
	jUUID[8] = (jUUID[8] & 0x3f) | 0x80

	csumSeed := rawCRC32C(^uint32(0), fsUUID[:])

	// Build SuperBlock.
	sb := &SuperBlock{
		InodesCount:     totalInodes,
		BlocksCount:     totalBlocks,
		ReservedBlocks:  0,
		FirstDataBlock:  0,
		LogBlockSize:    formatLogBlockSize,
		BlockSize:       formatBlockSize,
		BlocksPerGroup:  blocksPerGroup,
		ClustersPerGrp:  blocksPerGroup,
		InodesPerGroup:  inodesPerGroup,
		MTime:           0,
		WTime:           nowSec,
		MntCount:        0,
		MaxMntCount:     0xFFFF,
		Magic:           SuperMagic,
		State:           StateValidFS,
		RevLevel:        1,
		FirstIno:        GoodOldFirstIno,
		InodeSize:       formatInodeSize,
		DescSize:        formatDescSize,
		FeatureCompat:   CompatHasJournal | CompatExtAttr,
		FeatureIncompat: IncompatFiletype | IncompatExtents | Incompat64Bit | IncompatFlexBG | IncompatCsumSeed,
		FeatureROCompat: ROCompatSparseSuper | ROCompatLargeFile | ROCompatHugeFile | ROCompatDirNlink | ROCompatExtraISize | ROCompatMetadataCsum,
		UUID:            fsUUID,
		WantExtraISize:  formatExtraISize,
		ChecksumType:    CsumTypeCRC32C,
		ChecksumSeed:    csumSeed,
		GroupCount:      groupCount,
		CsumSeed:        csumSeed,
	}

	le := binary.LittleEndian
	le.PutUint32(sb.Raw[0x000:], sb.InodesCount)
	le.PutUint32(sb.Raw[0x004:], uint32(sb.BlocksCount))
	le.PutUint32(sb.Raw[0x008:], uint32(sb.ReservedBlocks))
	le.PutUint32(sb.Raw[0x014:], sb.FirstDataBlock)
	le.PutUint32(sb.Raw[0x018:], sb.LogBlockSize)
	le.PutUint32(sb.Raw[0x01C:], sb.LogBlockSize) // s_log_cluster_size
	le.PutUint32(sb.Raw[0x020:], sb.BlocksPerGroup)
	le.PutUint32(sb.Raw[0x024:], sb.ClustersPerGrp)
	le.PutUint32(sb.Raw[0x028:], sb.InodesPerGroup)
	le.PutUint16(sb.Raw[0x036:], sb.MaxMntCount)
	le.PutUint16(sb.Raw[0x038:], sb.Magic)
	le.PutUint16(sb.Raw[0x03C:], 1) // s_errors = EXT4_ERRORS_CONTINUE
	le.PutUint32(sb.Raw[0x040:], nowSec)
	le.PutUint32(sb.Raw[0x048:], 0) // s_creator_os = Linux
	le.PutUint32(sb.Raw[0x04C:], sb.RevLevel)
	le.PutUint32(sb.Raw[0x054:], sb.FirstIno)
	le.PutUint16(sb.Raw[0x058:], sb.InodeSize)
	le.PutUint32(sb.Raw[0x05C:], sb.FeatureCompat)
	le.PutUint32(sb.Raw[0x060:], sb.FeatureIncompat)
	le.PutUint32(sb.Raw[0x064:], sb.FeatureROCompat)
	copy(sb.Raw[0x068:0x078], sb.UUID[:])
	if opts.Label != "" {
		copy(sb.Raw[0x078:0x088], opts.Label)
	}
	le.PutUint32(sb.Raw[0x0E0:], JournalIno)
	copy(sb.Raw[0x0EC:0x0FC], hashSeed[:])
	sb.Raw[0x0FC] = 1 // s_def_hash_version = DX_HASH_HALF_MD4
	le.PutUint16(sb.Raw[0x0FE:], sb.DescSize)
	le.PutUint32(sb.Raw[0x150:], uint32(sb.BlocksCount>>32))
	le.PutUint32(sb.Raw[0x154:], uint32(sb.ReservedBlocks>>32))
	le.PutUint16(sb.Raw[0x15C:], formatExtraISize) // s_min_extra_isize
	le.PutUint16(sb.Raw[0x15E:], formatExtraISize) // s_want_extra_isize
	le.PutUint32(sb.Raw[0x160:], 1)                // s_flags = EXT2_FLAGS_SIGNED_DIRECTORY_HASH
	sb.Raw[0x175] = CsumTypeCRC32C
	le.PutUint32(sb.Raw[0x178:], nowSec) // s_mkfs_time
	le.PutUint32(sb.Raw[0x270:], sb.ChecksumSeed)

	hasBackup := func(g uint32) bool {
		return g == 0 || g == 1 || isPowerOf(g, 3) || isPowerOf(g, 5) || isPowerOf(g, 7)
	}
	blocksInGrp := func(g uint32) uint32 {
		start := uint64(g) * uint64(blocksPerGroup)
		rem := totalBlocks - start
		if rem < uint64(blocksPerGroup) {
			return uint32(rem)
		}
		return blocksPerGroup
	}

	// Lay out all block groups.
	groups := make([]*GroupDesc, groupCount)
	var totalFreeBlocks uint64
	var totalFreeInodes uint32

	rootDirBlock := g0FixedMeta
	journalStartBlock := rootDirBlock + 1

	for g := uint32(0); g < groupCount; g++ {
		grpStart := uint64(g) * uint64(blocksPerGroup)
		grpLen := blocksInGrp(g)
		metaOff := uint64(0)
		if hasBackup(g) {
			metaOff = 1 + gdtBlocks
		}
		blkBM := grpStart + metaOff
		inoBM := blkBM + 1
		inoTbl := inoBM + 1
		usedMeta := metaOff + 2 + itableBlocks

		gd := &GroupDesc{
			Raw:         make([]byte, formatDescSize),
			GroupNum:    g,
			BlockBitmap: blkBM,
			InodeBitmap: inoBM,
			InodeTable:  inoTbl,
		}
		if g == 0 {
			usedBlocks := usedMeta + 1 + uint64(journalBlocks) // + rootDirBlock + journal
			gd.FreeBlocksCount = grpLen - uint32(usedBlocks)
			gd.FreeInodesCount = inodesPerGroup - (GoodOldFirstIno - 1) // inodes 1..10 reserved
			gd.UsedDirsCount = 1                                        // root dir (ino 2)
			gd.Flags = BGInodeZeroed
			gd.ItableUnused = inodesPerGroup - (GoodOldFirstIno - 1)
		} else {
			gd.FreeBlocksCount = grpLen - uint32(usedMeta)
			gd.FreeInodesCount = inodesPerGroup
			gd.UsedDirsCount = 0
			// Sparse zero-filled file guarantees inode table blocks are already zero.
			gd.Flags = BGInodeUninit | BGBlockUninit | BGInodeZeroed
			gd.ItableUnused = inodesPerGroup
		}
		totalFreeBlocks += uint64(gd.FreeBlocksCount)
		totalFreeInodes += gd.FreeInodesCount
		groups[g] = gd
	}

	sb.FreeBlocksCount = totalFreeBlocks
	sb.FreeInodesCount = totalFreeInodes

	// 1. Write Group 0 Block Bitmap.
	g0BlkBM := make([]byte, formatBlockSize)
	g0UsedEnd := uint32(journalStartBlock + uint64(journalBlocks))
	for b := uint32(0); b < g0UsedEnd; b++ {
		setBit(g0BlkBM, b)
	}
	for b := firstGroupBlocks; b < formatBlockSize*8; b++ {
		setBit(g0BlkBM, b)
	}
	if _, err := dev.WriteAt(g0BlkBM, int64(groups[0].BlockBitmap*bs)); err != nil {
		return err
	}
	groups[0].BlockBitmapCsum = bitmapChecksum(sb, g0BlkBM, int(sb.ClustersPerGrp/8))

	// 2. Write Group 0 Inode Bitmap (inodes 1..10 reserved, padding past inodesPerGroup set).
	g0InoBM := make([]byte, formatBlockSize)
	for b := uint32(0); b < GoodOldFirstIno-1; b++ {
		setBit(g0InoBM, b)
	}
	for b := inodesPerGroup; b < formatBlockSize*8; b++ {
		setBit(g0InoBM, b)
	}
	if _, err := dev.WriteAt(g0InoBM, int64(groups[0].InodeBitmap*bs)); err != nil {
		return err
	}
	groups[0].InodeBitmapCsum = bitmapChecksum(sb, g0InoBM, int(sb.InodesPerGroup/8))

	// 3. Write Root Directory Block (inode 2: "." and ".." + 12-byte csum tail).
	rootInode := &DiskInode{
		Ino:        RootIno,
		Raw:        make([]byte, formatInodeSize),
		Mode:       linux.S_IFDIR | 0755,
		UID:        0,
		GID:        0,
		Size:       bs,
		Atime:      now,
		Ctime:      now,
		Mtime:      now,
		Crtime:     now,
		LinksCount: 2,
		Flags:      InodeExtentsFl,
		Generation: 0,
		ExtraISize: formatExtraISize,
	}
	writeExtentHeader(rootInode.Block[:], extentHeader{
		magic:   ExtentMagic,
		entries: 1,
		max:     ExtentMaxInodeItems,
		depth:   0,
	})
	writeExtentLeaf(rootInode.Block[ExtentHeaderSize:ExtentHeaderSize+ExtentEntrySize], extentLeaf{
		logical:   0,
		len:       1,
		physStart: rootDirBlock,
	})
	rootInode.SetDataBlockCount(1, formatBlockSize)

	rootDirBuf := make([]byte, formatBlockSize)
	usable := formatBlockSize - DirEntryTailSize
	dotLen := dirEntryMinRecLen(1)
	writeDirEntry(rootDirBuf[0:], RootIno, dotLen, ".", FTDir)
	writeDirEntry(rootDirBuf[dotLen:], RootIno, usable-dotLen, "..", FTDir)
	tailOff := formatBlockSize - DirEntryTailSize
	le.PutUint32(rootDirBuf[tailOff+0:], 0)
	le.PutUint16(rootDirBuf[tailOff+4:], DirEntryTailSize)
	rootDirBuf[tailOff+6] = 0
	rootDirBuf[tailOff+7] = FTChecksum
	le.PutUint32(rootDirBuf[tailOff+8:], dirBlockChecksum(sb, rootInode.Ino, rootInode.Generation, rootDirBuf))
	if _, err := dev.WriteAt(rootDirBuf, int64(rootDirBlock*bs)); err != nil {
		return err
	}

	// 4. Build & Write Journal Inode (inode 8) + JBD2 CSUM_V3 Superblock in journal block 0.
	journalInode := &DiskInode{
		Ino:        JournalIno,
		Raw:        make([]byte, formatInodeSize),
		Mode:       linux.S_IFREG | 0600,
		UID:        0,
		GID:        0,
		Size:       uint64(journalBlocks) * bs,
		Atime:      now,
		Ctime:      now,
		Mtime:      now,
		Crtime:     now,
		LinksCount: 1,
		Flags:      InodeExtentsFl,
		Generation: 0,
		ExtraISize: formatExtraISize,
	}
	writeExtentHeader(journalInode.Block[:], extentHeader{
		magic:   ExtentMagic,
		entries: 1,
		max:     ExtentMaxInodeItems,
		depth:   0,
	})
	writeExtentLeaf(journalInode.Block[ExtentHeaderSize:ExtentHeaderSize+ExtentEntrySize], extentLeaf{
		logical:   0,
		len:       uint16(journalBlocks),
		physStart: journalStartBlock,
	})
	journalInode.SetDataBlockCount(uint64(journalBlocks), formatBlockSize)

	jsb := &jbd2Superblock{
		blockType:       jbd2SuperblockV2,
		blockSize:       formatBlockSize,
		maxLen:          journalBlocks,
		first:           1,
		sequence:        1,
		start:           0,
		featureIncompat: jbd2FeatureIncompatRevoke | jbd2FeatureIncompat64Bit | jbd2FeatureIncompatCsumV3,
		uuid:            jUUID,
		checksumType:    jbd2CRC32CChksum,
	}
	// s_nr_users = 1 at offset 0x40 (matches mke2fs).
	binary.BigEndian.PutUint32(jsb.raw[0x40:0x44], 1)
	if _, err := dev.WriteAt(jsb.serialize(formatBlockSize), int64(journalStartBlock*bs)); err != nil {
		return err
	}

	// Write root inode (ino 2) and journal inode (ino 8) into Group 0 inode table.
	g0InoTableByteOff := int64(groups[0].InodeTable * bs)
	if _, err := dev.WriteAt(rootInode.Serialize(sb), g0InoTableByteOff+int64(RootIno-1)*formatInodeSize); err != nil {
		return err
	}
	if _, err := dev.WriteAt(journalInode.Serialize(sb), g0InoTableByteOff+int64(JournalIno-1)*formatInodeSize); err != nil {
		return err
	}

	// 5. Serialize GDT once (shared between primary and backup GDT copies).
	gdtBuf := make([]byte, gdtBlocks*bs)
	for g, gd := range groups {
		copy(gdtBuf[g*formatDescSize:], gd.Serialize(sb))
	}

	// 6. Write Primary Superblock (offset 1024 in block 0) and Primary GDT (block 1).
	le.PutUint16(sb.Raw[0x05A:], 0) // s_block_group_nr = 0
	if _, err := dev.WriteAt(sb.Serialize(), SuperBlockOffset); err != nil {
		return err
	}
	if _, err := dev.WriteAt(gdtBuf, int64(sb.GDTBlock()*bs)); err != nil {
		return err
	}

	// 7. Write Sparse-Super Backup Superblocks + Backup GDTs for groups > 0.
	backupSB := *sb
	for g := uint32(1); g < groupCount; g++ {
		if !hasBackup(g) {
			continue
		}
		grpStart := uint64(g) * uint64(blocksPerGroup)
		le.PutUint16(backupSB.Raw[0x05A:], uint16(g)) // s_block_group_nr = g
		if _, err := dev.WriteAt(backupSB.Serialize(), int64(grpStart*bs)); err != nil {
			return err
		}
		if _, err := dev.WriteAt(gdtBuf, int64((grpStart+1)*bs)); err != nil {
			return err
		}
	}

	return dev.Sync()
}
