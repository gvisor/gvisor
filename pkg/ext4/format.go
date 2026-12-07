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

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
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

	var fsUUID, jUUID, hashSeedBytes [16]byte
	_, _ = rand.Read(fsUUID[:])
	_, _ = rand.Read(jUUID[:])
	_, _ = rand.Read(hashSeedBytes[:])
	// Set RFC 4122 version 4 UUID bits.
	fsUUID[6] = (fsUUID[6] & 0x0f) | 0x40
	fsUUID[8] = (fsUUID[8] & 0x3f) | 0x80
	jUUID[6] = (jUUID[6] & 0x0f) | 0x40
	jUUID[8] = (jUUID[8] & 0x3f) | 0x80

	csumSeed := rawCRC32C(^uint32(0), fsUUID[:])

	var hashSeed [4]uint32
	for i := range hashSeed {
		hashSeed[i] = binary.LittleEndian.Uint32(hashSeedBytes[i*4:])
	}

	var volumeName [16]byte
	copy(volumeName[:], opts.Label)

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
		Magic:           ext4abi.SuperMagic,
		State:           ext4abi.StateValidFS,
		RevLevel:        ext4abi.DynamicRev,
		FirstIno:        ext4abi.GoodOldFirstIno,
		InodeSize:       formatInodeSize,
		DescSize:        formatDescSize,
		FeatureCompat:   ext4abi.CompatHasJournal | ext4abi.CompatExtAttr | ext4abi.CompatDirIndex,
		FeatureIncompat: ext4abi.IncompatFiletype | ext4abi.IncompatExtents | ext4abi.Incompat64Bit | ext4abi.IncompatFlexBG | ext4abi.IncompatCsumSeed,
		FeatureROCompat: ext4abi.ROCompatSparseSuper | ext4abi.ROCompatLargeFile | ext4abi.ROCompatHugeFile | ext4abi.ROCompatDirNlink | ext4abi.ROCompatExtraISize | ext4abi.ROCompatMetadataCsum,
		UUID:            fsUUID,
		HashSeed:        hashSeed,
		DefHashVersion:  ext4abi.DXHashHalfMD4,
		WantExtraISize:  formatExtraISize,
		Flags:           ext4abi.SBFlagSignedDirHash,
		ChecksumType:    ext4abi.CsumTypeCRC32C,
		ChecksumSeed:    csumSeed,
		GroupCount:      groupCount,
		CsumSeed:        csumSeed,
	}
	sb.raw = ext4abi.SuperBlock{
		InodesCount:       sb.InodesCount,
		BlocksCountLo:     uint32(sb.BlocksCount),
		RBlocksCountLo:    uint32(sb.ReservedBlocks),
		FirstDataBlock:    sb.FirstDataBlock,
		LogBlockSize:      sb.LogBlockSize,
		LogClusterSize:    sb.LogBlockSize,
		BlocksPerGroup:    sb.BlocksPerGroup,
		ClustersPerGroup:  sb.ClustersPerGrp,
		InodesPerGroup:    sb.InodesPerGroup,
		MaxMntCount:       sb.MaxMntCount,
		Magic:             sb.Magic,
		Errors:            ext4abi.ErrorsContinue,
		LastCheck:         nowSec,
		CreatorOS:         ext4abi.CreatorOSLinux,
		RevLevel:          sb.RevLevel,
		FirstIno:          sb.FirstIno,
		InodeSize:         sb.InodeSize,
		FeatureCompat:     sb.FeatureCompat,
		FeatureIncompat:   sb.FeatureIncompat,
		FeatureROCompat:   sb.FeatureROCompat,
		UUID:              sb.UUID,
		VolumeName:        volumeName,
		JournalInum:       ext4abi.JournalIno,
		HashSeed:          sb.HashSeed,
		DefHashVersion:    sb.DefHashVersion,
		DescSize:          sb.DescSize,
		MkfsTime:          nowSec,
		BlocksCountHi:     uint32(sb.BlocksCount >> 32),
		RBlocksCountHi:    uint32(sb.ReservedBlocks >> 32),
		MinExtraISize:     formatExtraISize,
		WantExtraISize:    sb.WantExtraISize,
		Flags:             sb.Flags,
		ChecksumType:      sb.ChecksumType,
		ChecksumSeed:      sb.ChecksumSeed,
	}

	// Lay out all block groups.
	groups := make([]*GroupDesc, groupCount)
	var totalFreeBlocks uint64
	var totalFreeInodes uint32

	rootDirBlock := g0FixedMeta
	journalStartBlock := rootDirBlock + 1

	for g := uint32(0); g < groupCount; g++ {
		grpStart := uint64(g) * uint64(blocksPerGroup)
		grpLen := formatBlocksInGroup(g, blocksPerGroup, totalBlocks)
		metaOff := uint64(0)
		if hasSparseBackupSuper(g) {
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
			gd.FreeInodesCount = inodesPerGroup - (ext4abi.GoodOldFirstIno - 1) // inodes 1..10 reserved
			gd.UsedDirsCount = 1                                        // root dir (ino 2)
			gd.Flags = ext4abi.BGInodeZeroed
			gd.ItableUnused = inodesPerGroup - (ext4abi.GoodOldFirstIno - 1)
		} else {
			gd.FreeBlocksCount = grpLen - uint32(usedMeta)
			gd.FreeInodesCount = inodesPerGroup
			gd.UsedDirsCount = 0
			// Sparse zero-filled file guarantees inode table blocks are already zero.
			gd.Flags = ext4abi.BGInodeUninit | ext4abi.BGBlockUninit | ext4abi.BGInodeZeroed
			gd.ItableUnused = inodesPerGroup
		}
		totalFreeBlocks += uint64(gd.FreeBlocksCount)
		totalFreeInodes += gd.FreeInodesCount
		groups[g] = gd
	}

	sb.FreeBlocksCount = totalFreeBlocks
	sb.FreeInodesCount = totalFreeInodes

	// Write group 0 block bitmap.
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

	// Write group 0 inode bitmap (inodes 1..10 reserved, padding past inodesPerGroup set).
	g0InoBM := make([]byte, formatBlockSize)
	for b := uint32(0); b < ext4abi.GoodOldFirstIno-1; b++ {
		setBit(g0InoBM, b)
	}
	for b := inodesPerGroup; b < formatBlockSize*8; b++ {
		setBit(g0InoBM, b)
	}
	if _, err := dev.WriteAt(g0InoBM, int64(groups[0].InodeBitmap*bs)); err != nil {
		return err
	}
	groups[0].InodeBitmapCsum = bitmapChecksum(sb, g0InoBM, int(sb.InodesPerGroup/8))

	// Write root directory block (inode 2: "." and ".." + 12-byte csum tail).
	rootInode := &DiskInode{
		Ino:        ext4abi.RootIno,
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
		Flags:      ext4abi.InodeExtentsFl,
		Generation: 0,
		ExtraISize: formatExtraISize,
	}
	writeExtentHeader(rootInode.Block[:], extentHeader{
		magic:   ext4abi.ExtentMagic,
		entries: 1,
		max:     ext4abi.ExtentMaxInodeItems,
		depth:   0,
	})
	writeExtentLeaf(rootInode.Block[ext4abi.ExtentHeaderSize:ext4abi.ExtentHeaderSize+ext4abi.ExtentEntrySize], extentLeaf{
		logical:   0,
		len:       1,
		physStart: rootDirBlock,
	})
	rootInode.SetDataBlockCount(1, formatBlockSize)

	rootDirBuf := make([]byte, formatBlockSize)
	usable := formatBlockSize - ext4abi.DirEntryTailSize
	dotLen := dirEntryMinRecLen(1)
	writeDirEntry(rootDirBuf[0:], ext4abi.RootIno, dotLen, ".", ext4abi.FTDir)
	writeDirEntry(rootDirBuf[dotLen:], ext4abi.RootIno, usable-dotLen, "..", ext4abi.FTDir)
	tailOff := formatBlockSize - ext4abi.DirEntryTailSize
	tail := ext4abi.DirEntryTail{
		RecLen:     ext4abi.DirEntryTailSize,
		ReservedFT: ext4abi.FTChecksum,
		Checksum:   dirBlockChecksum(sb, rootInode.Ino, rootInode.Generation, rootDirBuf),
	}
	tail.MarshalBytes(rootDirBuf[tailOff:])
	if _, err := dev.WriteAt(rootDirBuf, int64(rootDirBlock*bs)); err != nil {
		return err
	}

	// Build and write journal inode (inode 8) + JBD2 CSUM_V3 superblock in journal block 0.
	journalInode := &DiskInode{
		Ino:        ext4abi.JournalIno,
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
		Flags:      ext4abi.InodeExtentsFl,
		Generation: 0,
		ExtraISize: formatExtraISize,
	}
	writeExtentHeader(journalInode.Block[:], extentHeader{
		magic:   ext4abi.ExtentMagic,
		entries: 1,
		max:     ext4abi.ExtentMaxInodeItems,
		depth:   0,
	})
	writeExtentLeaf(journalInode.Block[ext4abi.ExtentHeaderSize:ext4abi.ExtentHeaderSize+ext4abi.ExtentEntrySize], extentLeaf{
		logical:   0,
		len:       uint16(journalBlocks),
		physStart: journalStartBlock,
	})
	journalInode.SetDataBlockCount(uint64(journalBlocks), formatBlockSize)

	jsb := &jbd2Superblock{
		blockType:       ext4abi.JBD2SuperblockV2,
		blockSize:       formatBlockSize,
		maxLen:          journalBlocks,
		first:           1,
		sequence:        1,
		start:           0,
		featureIncompat: ext4abi.JBD2FeatureIncompatRevoke | ext4abi.JBD2FeatureIncompat64Bit | ext4abi.JBD2FeatureIncompatCsumV3,
		uuid:            jUUID,
		checksumType:    ext4abi.JBD2CRC32CChksum,
	}
	// Set s_nr_users = 1 in the journal superblock.
	binary.BigEndian.PutUint32(jsb.raw[ext4abi.JBD2SBNrUsersOffset:ext4abi.JBD2SBNrUsersOffset+4], 1)
	if _, err := dev.WriteAt(jsb.serialize(formatBlockSize), int64(journalStartBlock*bs)); err != nil {
		return err
	}

	// Write root inode (ino 2) and journal inode (ino 8) into Group 0 inode table.
	g0InoTableByteOff := int64(groups[0].InodeTable * bs)
	if _, err := dev.WriteAt(rootInode.Serialize(sb), g0InoTableByteOff+int64(ext4abi.RootIno-1)*formatInodeSize); err != nil {
		return err
	}
	if _, err := dev.WriteAt(journalInode.Serialize(sb), g0InoTableByteOff+int64(ext4abi.JournalIno-1)*formatInodeSize); err != nil {
		return err
	}

	// Serialize GDT once (shared between primary and backup GDT copies).
	gdtBuf := make([]byte, gdtBlocks*bs)
	for g, gd := range groups {
		copy(gdtBuf[g*formatDescSize:], gd.Serialize(sb))
	}

	// Write primary superblock (offset 1024 in block 0) and primary GDT (block 1).
	sb.raw.BlockGroupNr = 0
	if _, err := dev.WriteAt(sb.Serialize(), ext4abi.SuperBlockOffset); err != nil {
		return err
	}
	if _, err := dev.WriteAt(gdtBuf, int64(sb.GDTBlock()*bs)); err != nil {
		return err
	}

	// Write sparse-super backup superblocks + backup GDTs for groups > 0.
	backupSB := *sb
	for g := uint32(1); g < groupCount; g++ {
		if !hasSparseBackupSuper(g) {
			continue
		}
		grpStart := uint64(g) * uint64(blocksPerGroup)
		backupSB.raw.BlockGroupNr = uint16(g)
		if _, err := dev.WriteAt(backupSB.Serialize(), int64(grpStart*bs)); err != nil {
			return err
		}
		if _, err := dev.WriteAt(gdtBuf, int64((grpStart+1)*bs)); err != nil {
			return err
		}
	}

	return dev.Sync()
}

// hasSparseBackupSuper reports whether block group g carries a backup
// superblock and GDT under SPARSE_SUPER (groups 0, 1, and powers of 3, 5, 7).
func hasSparseBackupSuper(g uint32) bool {
	return g == 0 || g == 1 || isPowerOf(g, 3) || isPowerOf(g, 5) || isPowerOf(g, 7)
}

func formatBlocksInGroup(g, blocksPerGroup uint32, totalBlocks uint64) uint32 {
	start := uint64(g) * uint64(blocksPerGroup)
	rem := totalBlocks - start
	if rem < uint64(blocksPerGroup) {
		return uint32(rem)
	}
	return blocksPerGroup
}
