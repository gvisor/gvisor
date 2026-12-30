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

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
)

// SuperBlock holds parsed fields plus the raw 1024-byte on-disk superblock
// so untouched fields are preserved losslessly on write-back.
type SuperBlock struct {
	raw ext4abi.SuperBlock

	InodesCount       uint32
	BlocksCount       uint64
	ReservedBlocks    uint64
	FreeBlocksCount   uint64
	FreeInodesCount   uint32
	FirstDataBlock    uint32
	LogBlockSize      uint32
	BlockSize         uint32
	BlocksPerGroup    uint32
	ClustersPerGrp    uint32
	InodesPerGroup    uint32
	MTime             uint32
	WTime             uint32
	MntCount          uint16
	MaxMntCount       uint16
	Magic             uint16
	State             uint16
	RevLevel          uint32
	FirstIno          uint32
	InodeSize         uint16
	DescSize          uint16
	FeatureCompat     uint32
	FeatureIncompat   uint32
	FeatureROCompat   uint32
	UUID              [16]byte
	ReservedGDTBlocks uint16
	LastOrphan        uint32
	HashSeed          [4]uint32
	DefHashVersion    uint8
	WantExtraISize    uint16
	Flags             uint32
	ChecksumType      uint8
	ChecksumSeed      uint32
	Checksum          uint32

	// Derived fields.
	GroupCount uint32
	CsumSeed   uint32
}

// ParseSuperBlock parses a raw 1024-byte superblock buffer.
func ParseSuperBlock(raw []byte) (*SuperBlock, error) {
	if len(raw) < ext4abi.SuperBlockSize {
		return nil, errCorrupt("superblock buffer too short")
	}
	sb := &SuperBlock{}
	sb.raw.UnmarshalBytes(raw[:ext4abi.SuperBlockSize])
	r := &sb.raw

	sb.InodesCount = r.InodesCount
	sb.FreeInodesCount = r.FreeInodesCount
	sb.FirstDataBlock = r.FirstDataBlock
	sb.LogBlockSize = r.LogBlockSize
	sb.BlocksPerGroup = r.BlocksPerGroup
	sb.ClustersPerGrp = r.ClustersPerGroup
	sb.InodesPerGroup = r.InodesPerGroup
	sb.MTime = r.MTime
	sb.WTime = r.WTime
	sb.MntCount = r.MntCount
	sb.MaxMntCount = r.MaxMntCount
	sb.Magic = r.Magic
	sb.State = r.State
	sb.RevLevel = r.RevLevel

	if sb.Magic != ext4abi.SuperMagic {
		return nil, errInvalid("bad ext4 superblock magic")
	}
	if sb.LogBlockSize > 6 {
		return nil, errInvalid("unsupported block size shift")
	}
	sb.BlockSize = 1024 << sb.LogBlockSize

	if sb.RevLevel == 0 {
		sb.FirstIno = ext4abi.GoodOldFirstIno
		sb.InodeSize = ext4abi.MinInodeSize
	} else {
		sb.FirstIno = r.FirstIno
		sb.InodeSize = r.InodeSize
		sb.FeatureCompat = r.FeatureCompat
		sb.FeatureIncompat = r.FeatureIncompat
		sb.FeatureROCompat = r.FeatureROCompat
		sb.UUID = r.UUID
	}

	if sb.InodeSize < ext4abi.MinInodeSize || uint32(sb.InodeSize) > sb.BlockSize || (sb.InodeSize&(sb.InodeSize-1)) != 0 {
		return nil, errInvalid("invalid inode size")
	}

	if sb.FeatureIncompat&ext4abi.Incompat64Bit != 0 {
		sb.DescSize = r.DescSize
		if sb.DescSize == 0 {
			sb.DescSize = ext4abi.DescSize64
		}
		if sb.DescSize < ext4abi.DescSize64 || uint32(sb.DescSize) > sb.BlockSize || (sb.DescSize&(sb.DescSize-1)) != 0 {
			return nil, errInvalid("invalid 64-bit group descriptor size")
		}
		sb.BlocksCount = uint64(r.BlocksCountLo) | (uint64(r.BlocksCountHi) << 32)
		sb.ReservedBlocks = uint64(r.RBlocksCountLo) | (uint64(r.RBlocksCountHi) << 32)
		sb.FreeBlocksCount = uint64(r.FreeBlocksCountLo) | (uint64(r.FreeBlocksCountHi) << 32)
	} else {
		sb.DescSize = ext4abi.MinDescSize
		sb.BlocksCount = uint64(r.BlocksCountLo)
		sb.ReservedBlocks = uint64(r.RBlocksCountLo)
		sb.FreeBlocksCount = uint64(r.FreeBlocksCountLo)
	}

	sb.ReservedGDTBlocks = r.ReservedGDTBlocks
	sb.LastOrphan = r.LastOrphan
	sb.HashSeed = r.HashSeed
	sb.DefHashVersion = r.DefHashVersion
	sb.WantExtraISize = r.WantExtraISize
	sb.Flags = r.Flags
	sb.ChecksumType = r.ChecksumType
	sb.ChecksumSeed = r.ChecksumSeed
	sb.Checksum = r.Checksum

	maxBitsPerBlock := sb.BlockSize * 8
	if sb.BlocksPerGroup == 0 || sb.BlocksPerGroup > maxBitsPerBlock ||
		sb.InodesPerGroup == 0 || sb.InodesPerGroup > maxBitsPerBlock ||
		sb.BlocksCount <= uint64(sb.FirstDataBlock) {
		return nil, errCorrupt("invalid group geometry in superblock")
	}
	if sb.ClustersPerGrp == 0 {
		sb.ClustersPerGrp = sb.BlocksPerGroup
	}
	if sb.ClustersPerGrp > maxBitsPerBlock {
		return nil, errCorrupt("clusters per group exceeds bitmap block capacity")
	}
	dataBlocks := sb.BlocksCount - uint64(sb.FirstDataBlock)
	if dataBlocks > math.MaxUint64-uint64(sb.BlocksPerGroup)+1 {
		return nil, errCorrupt("block count overflow")
	}
	groupCount64 := (dataBlocks + uint64(sb.BlocksPerGroup) - 1) / uint64(sb.BlocksPerGroup)
	if groupCount64 == 0 || groupCount64 > math.MaxUint32 {
		return nil, errCorrupt("group count out of range")
	}
	sb.GroupCount = uint32(groupCount64)
	if sb.InodesCount == 0 || uint64(sb.InodesCount) > groupCount64*uint64(sb.InodesPerGroup) {
		return nil, errCorrupt("invalid inode count in superblock")
	}

	if sb.HasMetadataCsum() {
		if sb.ChecksumType != ext4abi.CsumTypeCRC32C {
			return nil, errInvalid("unsupported superblock checksum type")
		}
		if sb.FeatureIncompat&ext4abi.IncompatCsumSeed != 0 {
			sb.CsumSeed = sb.ChecksumSeed
		} else {
			sb.CsumSeed = rawCRC32C(^uint32(0), sb.UUID[:])
		}
		if expected := superBlockChecksum(raw[:ext4abi.SuperBlockSize]); expected != sb.Checksum {
			return nil, errCorrupt("superblock checksum mismatch")
		}
	}

	return sb, nil
}

// HasMetadataCsum reports whether RO_COMPAT_METADATA_CSUM is enabled.
func (sb *SuperBlock) HasMetadataCsum() bool {
	return sb.FeatureROCompat&ext4abi.ROCompatMetadataCsum != 0
}

// Is64Bit reports whether INCOMPAT_64BIT is enabled.
func (sb *SuperBlock) Is64Bit() bool {
	return sb.FeatureIncompat&ext4abi.Incompat64Bit != 0
}

// GDTBlock returns the starting block number of the Block Group Descriptor Table.
func (sb *SuperBlock) GDTBlock() uint64 {
	return uint64(sb.FirstDataBlock) + 1
}

// Serialize writes mutable fields back into sb.raw, updates s_checksum, and
// returns the marshalled 1024-byte superblock.
func (sb *SuperBlock) Serialize() []byte {
	r := &sb.raw
	r.FreeBlocksCountLo = uint32(sb.FreeBlocksCount)
	r.FreeInodesCount = sb.FreeInodesCount
	r.MTime = sb.MTime
	r.WTime = sb.WTime
	r.MntCount = sb.MntCount
	r.State = sb.State
	r.FeatureCompat = sb.FeatureCompat
	r.FeatureIncompat = sb.FeatureIncompat
	r.LastOrphan = sb.LastOrphan
	if sb.Is64Bit() {
		r.FreeBlocksCountHi = uint32(sb.FreeBlocksCount >> 32)
	}
	out := make([]byte, ext4abi.SuperBlockSize)
	r.MarshalBytes(out)
	if sb.HasMetadataCsum() {
		sb.Checksum = superBlockChecksum(out)
		r.Checksum = sb.Checksum
		r.MarshalBytes(out)
	}
	return out
}

// GroupDesc represents a parsed 32-byte or 64-byte ext4 block group descriptor.
type GroupDesc struct {
	Raw             []byte
	GroupNum        uint32
	BlockBitmap     uint64
	InodeBitmap     uint64
	InodeTable      uint64
	FreeBlocksCount uint32
	FreeInodesCount uint32
	UsedDirsCount   uint32
	Flags           uint16
	BlockBitmapCsum uint32
	InodeBitmapCsum uint32
	ItableUnused    uint32
	Checksum        uint16
}

// ParseGroupDesc parses a block group descriptor of length sb.DescSize.
func ParseGroupDesc(sb *SuperBlock, groupNum uint32, raw []byte) (*GroupDesc, error) {
	if len(raw) < int(sb.DescSize) {
		return nil, errCorrupt("group descriptor buffer too short")
	}
	gd := &GroupDesc{
		Raw:      make([]byte, sb.DescSize),
		GroupNum: groupNum,
	}
	copy(gd.Raw, raw[:sb.DescSize])

	var r32 ext4abi.GroupDesc32
	r32.UnmarshalBytes(gd.Raw[:ext4abi.MinDescSize])
	gd.BlockBitmap = uint64(r32.BlockBitmapLo)
	gd.InodeBitmap = uint64(r32.InodeBitmapLo)
	gd.InodeTable = uint64(r32.InodeTableLo)
	gd.FreeBlocksCount = uint32(r32.FreeBlocksCountLo)
	gd.FreeInodesCount = uint32(r32.FreeInodesCountLo)
	gd.UsedDirsCount = uint32(r32.UsedDirsCountLo)
	gd.Flags = r32.Flags
	gd.BlockBitmapCsum = uint32(r32.BlockBitmapCsumLo)
	gd.InodeBitmapCsum = uint32(r32.InodeBitmapCsumLo)
	gd.ItableUnused = uint32(r32.ItableUnusedLo)
	gd.Checksum = r32.Checksum

	if sb.Is64Bit() && sb.DescSize >= ext4abi.DescSize64 {
		var r64 ext4abi.GroupDesc64Ext
		r64.UnmarshalBytes(gd.Raw[ext4abi.MinDescSize:ext4abi.DescSize64])
		gd.BlockBitmap |= uint64(r64.BlockBitmapHi) << 32
		gd.InodeBitmap |= uint64(r64.InodeBitmapHi) << 32
		gd.InodeTable |= uint64(r64.InodeTableHi) << 32
		gd.FreeBlocksCount |= uint32(r64.FreeBlocksCountHi) << 16
		gd.FreeInodesCount |= uint32(r64.FreeInodesCountHi) << 16
		gd.UsedDirsCount |= uint32(r64.UsedDirsCountHi) << 16
		gd.ItableUnused |= uint32(r64.ItableUnusedHi) << 16
		gd.BlockBitmapCsum |= uint32(r64.BlockBitmapCsumHi) << 16
		gd.InodeBitmapCsum |= uint32(r64.InodeBitmapCsumHi) << 16
	}

	if sb.HasMetadataCsum() {
		expected := groupDescChecksum(sb, groupNum, gd.Raw)
		if expected != gd.Checksum {
			return nil, errCorrupt("group descriptor checksum mismatch")
		}
	}
	return gd, nil
}

// Serialize updates gd.Raw with current fields and recomputes bg_checksum.
func (gd *GroupDesc) Serialize(sb *SuperBlock) []byte {
	var r32 ext4abi.GroupDesc32
	r32.UnmarshalBytes(gd.Raw[:ext4abi.MinDescSize])
	r32.BlockBitmapLo = uint32(gd.BlockBitmap)
	r32.InodeBitmapLo = uint32(gd.InodeBitmap)
	r32.InodeTableLo = uint32(gd.InodeTable)
	r32.FreeBlocksCountLo = uint16(gd.FreeBlocksCount)
	r32.FreeInodesCountLo = uint16(gd.FreeInodesCount)
	r32.UsedDirsCountLo = uint16(gd.UsedDirsCount)
	r32.Flags = gd.Flags
	r32.BlockBitmapCsumLo = uint16(gd.BlockBitmapCsum)
	r32.InodeBitmapCsumLo = uint16(gd.InodeBitmapCsum)
	r32.ItableUnusedLo = uint16(gd.ItableUnused)
	r32.MarshalBytes(gd.Raw[:ext4abi.MinDescSize])

	if sb.Is64Bit() && sb.DescSize >= ext4abi.DescSize64 {
		var r64 ext4abi.GroupDesc64Ext
		r64.UnmarshalBytes(gd.Raw[ext4abi.MinDescSize:ext4abi.DescSize64])
		r64.BlockBitmapHi = uint32(gd.BlockBitmap >> 32)
		r64.InodeBitmapHi = uint32(gd.InodeBitmap >> 32)
		r64.InodeTableHi = uint32(gd.InodeTable >> 32)
		r64.FreeBlocksCountHi = uint16(gd.FreeBlocksCount >> 16)
		r64.FreeInodesCountHi = uint16(gd.FreeInodesCount >> 16)
		r64.UsedDirsCountHi = uint16(gd.UsedDirsCount >> 16)
		r64.ItableUnusedHi = uint16(gd.ItableUnused >> 16)
		r64.BlockBitmapCsumHi = uint16(gd.BlockBitmapCsum >> 16)
		r64.InodeBitmapCsumHi = uint16(gd.InodeBitmapCsum >> 16)
		r64.MarshalBytes(gd.Raw[ext4abi.MinDescSize:ext4abi.DescSize64])
	}

	if sb.HasMetadataCsum() {
		gd.Checksum = groupDescChecksum(sb, gd.GroupNum, gd.Raw)
		r32.Checksum = gd.Checksum
		r32.MarshalBytes(gd.Raw[:ext4abi.MinDescSize])
	}
	return gd.Raw
}
