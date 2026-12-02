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

// Package ext4 implements a pure-Go ext4 filesystem on-disk engine supporting
// 64-bit block group descriptors, CRC32C metadata checksums, JBD2 CSUM_V3
// journaling, orphan recovery, arbitrary-depth extent B-trees, linear and
// HTree-indexed directories, inline and external extended attributes, and
// sparse hole reclamation.
//
// On-disk structures and constants match Linux's fs/ext4/ext4.h,
// fs/ext4/ext4_extents.h, fs/ext4/xattr.h, and include/linux/jbd2.h.
package ext4

import (
	"encoding/binary"
	"fmt"
	"math"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

func errCorrupt(msg string) error {
	return fmt.Errorf("ext4 corrupt: %s: %w", msg, linuxerr.EUCLEAN)
}

func errInvalid(msg string) error {
	return fmt.Errorf("ext4 invalid: %s: %w", msg, linuxerr.EINVAL)
}

// Core ext4 geometry, reserved inode, and superblock constants.
// Sources: include/uapi/linux/magic.h (EXT4_SUPER_MAGIC) and fs/ext4/ext4.h.
const (
	// SuperBlockOffset is the byte offset of the primary ext4 superblock.
	SuperBlockOffset = 1024
	// SuperBlockSize is the byte length of struct ext4_super_block (fs/ext4/ext4.h).
	SuperBlockSize = 1024
	// SuperMagic is EXT4_SUPER_MAGIC (include/uapi/linux/magic.h).
	SuperMagic = 0xEF53

	// RootIno is EXT4_ROOT_INO (fs/ext4/ext4.h).
	RootIno = 2
	// GoodOldFirstIno is EXT4_GOOD_OLD_FIRST_INO (fs/ext4/ext4.h).
	GoodOldFirstIno = 11

	// MaxNameLen is EXT4_NAME_LEN (fs/ext4/ext4.h).
	MaxNameLen = 255

	// FastSymlinkMaxLen is the maximum target length stored inline in i_block
	// (EXT4_N_BLOCKS * sizeof(__le32) in fs/ext4/ext4.h).
	FastSymlinkMaxLen = 60

	// MinInodeSize is EXT4_GOOD_OLD_INODE_SIZE (fs/ext4/ext4.h).
	MinInodeSize = 128
	// MinDescSize is EXT4_MIN_DESC_SIZE (fs/ext4/ext4.h).
	MinDescSize = 32
	// DescSize64 is EXT4_MIN_DESC_SIZE_64BIT (fs/ext4/ext4.h).
	DescSize64 = 64

	// Superblock state flags (EXT4_*_FS in fs/ext4/ext4.h).
	StateValidFS  = 0x0001
	StateErrorFS  = 0x0002
	StateOrphanFS = 0x0004

	// Superblock checksum algorithm type (EXT4_CRC32C_CHKSUM in fs/ext4/ext4.h).
	CsumTypeCRC32C = 1

	// HTree directory hash versions (DX_HASH_* in fs/ext4/ext4.h).
	DXHashLegacy          = 0
	DXHashHalfMD4         = 1
	DXHashTea             = 2
	DXHashLegacyUnsigned  = 3
	DXHashHalfMD4Unsigned = 4
	DXHashTeaUnsigned     = 5

	// Superblock s_flags bits (EXT2_FLAGS_*_HASH in fs/ext4/ext4.h).
	SBFlagSignedDirHash   = 0x0001
	SBFlagUnsignedDirHash = 0x0002
)

// Feature flags for s_feature_compat (EXT4_FEATURE_COMPAT_* in fs/ext4/ext4.h).
const (
	CompatDirPrealloc  = 0x0001
	CompatImagicInodes = 0x0002
	CompatHasJournal   = 0x0004
	CompatExtAttr      = 0x0008
	CompatResizeInode  = 0x0010
	CompatDirIndex     = 0x0020
	CompatSparseSuper2 = 0x0200
	CompatFastCommit   = 0x0400
	CompatStableInodes = 0x0800
	CompatOrphanFile   = 0x1000
)

// Feature flags for s_feature_incompat (EXT4_FEATURE_INCOMPAT_* in fs/ext4/ext4.h).
const (
	IncompatCompression = 0x0001
	IncompatFiletype    = 0x0002
	IncompatRecover     = 0x0004
	IncompatJournalDev  = 0x0008
	IncompatMetaBG      = 0x0010
	IncompatExtents     = 0x0040
	Incompat64Bit       = 0x0080
	IncompatMMP         = 0x0100
	IncompatFlexBG      = 0x0200
	IncompatEAInode     = 0x0400
	IncompatDirdata     = 0x1000
	IncompatCsumSeed    = 0x2000
	IncompatLargeDir    = 0x4000
	IncompatInlineData  = 0x8000
	IncompatEncrypt     = 0x10000
	IncompatCasefold    = 0x20000

	// SupportedIncompat is the mask of INCOMPAT features supported by this engine.
	SupportedIncompat = IncompatFiletype | IncompatRecover | IncompatExtents | Incompat64Bit | IncompatFlexBG | IncompatCsumSeed
)

// Feature flags for s_feature_ro_compat (EXT4_FEATURE_RO_COMPAT_* in fs/ext4/ext4.h).
const (
	ROCompatSparseSuper   = 0x0001
	ROCompatLargeFile     = 0x0002
	ROCompatBtreeDir      = 0x0004
	ROCompatHugeFile      = 0x0008
	ROCompatGDTCSum       = 0x0010
	ROCompatDirNlink      = 0x0020
	ROCompatExtraISize    = 0x0040
	ROCompatQuota         = 0x0100
	ROCompatBigalloc      = 0x0200
	ROCompatMetadataCsum  = 0x0400
	ROCompatReadonly      = 0x1000
	ROCompatProject       = 0x2000
	ROCompatVerity        = 0x8000
	ROCompatOrphanPresent = 0x10000

	// SupportedROCompatRW is the mask of RO_COMPAT features safe for RW mounts.
	SupportedROCompatRW = ROCompatSparseSuper | ROCompatLargeFile | ROCompatHugeFile |
		ROCompatDirNlink | ROCompatExtraISize | ROCompatMetadataCsum
)

// Block group flags for bg_flags (EXT4_BG_* in fs/ext4/ext4.h).
const (
	BGInodeUninit = 0x0001
	BGBlockUninit = 0x0002
	BGInodeZeroed = 0x0004
)

// Inode flags for i_flags (EXT4_*_FL in fs/ext4/ext4.h).
const (
	InodeIndexFl    = 0x00001000 // EXT4_INDEX_FL: hash-indexed directory (HTree)
	InodeExtentsFl  = 0x00080000 // EXT4_EXTENTS_FL: inode uses extents
	InodeHugeFileFl = 0x00040000 // EXT4_HUGE_FILE_FL: i_blocks in fs blocks, not 512B sectors
)

// Directory entry file types for ext4_dir_entry_2.file_type
// (EXT4_FT_* and EXT4_FT_DIR_CSUM in fs/ext4/ext4.h).
const (
	FTUnknown  = 0
	FTRegFile  = 1
	FTDir      = 2
	FTChrDev   = 3
	FTBlkDev   = 4
	FTFifo     = 5
	FTSock     = 6
	FTSymlink  = 7
	FTChecksum = 0xDE
)

// Extent tree constants (fs/ext4/ext4_extents.h).
const (
	ExtentMagic         = 0xF30A // EXT4_EXT_MAGIC
	ExtentHeaderSize    = 12     // sizeof(struct ext4_extent_header)
	ExtentEntrySize     = 12     // sizeof(struct ext4_extent) / sizeof(struct ext4_extent_idx)
	ExtentTailSize      = 4      // sizeof(struct ext4_extent_tail)
	ExtentMaxInitLen    = 32768  // EXT_INIT_MAX_LEN
	ExtentMaxInodeItems = 4      // (60 - 12) / 12 entries fitting in ext4_inode.i_block
)

// DirEntryTailSize is sizeof(struct ext4_dir_entry_tail) (fs/ext4/ext4.h).
const DirEntryTailSize = 12

// rawSuperBlock is the 1024-byte little-endian on-disk struct ext4_super_block
// (fs/ext4/ext4.h).
//
// +marshal
type rawSuperBlock struct {
	InodesCount          uint32
	BlocksCountLo        uint32
	RBlocksCountLo       uint32
	FreeBlocksCountLo    uint32
	FreeInodesCount      uint32
	FirstDataBlock       uint32
	LogBlockSize         uint32
	LogClusterSize       uint32
	BlocksPerGroup       uint32
	ClustersPerGroup     uint32
	InodesPerGroup       uint32
	MTime                uint32
	WTime                uint32
	MntCount             uint16
	MaxMntCount          uint16
	Magic                uint16
	State                uint16
	Errors               uint16
	MinorRevLevel        uint16
	LastCheck            uint32
	CheckInterval        uint32
	CreatorOS            uint32
	RevLevel             uint32
	DefResUID            uint16
	DefResGID            uint16
	FirstIno             uint32
	InodeSize            uint16
	BlockGroupNr         uint16
	FeatureCompat        uint32
	FeatureIncompat      uint32
	FeatureROCompat      uint32
	UUID                 [16]byte
	VolumeName           [16]byte
	LastMounted          [64]byte
	AlgorithmUsageBitmap uint32
	PreallocBlocks       uint8
	PreallocDirBlocks    uint8
	ReservedGDTBlocks    uint16
	JournalUUID          [16]byte
	JournalInum          uint32
	JournalDev           uint32
	LastOrphan           uint32
	HashSeed             [4]uint32
	DefHashVersion       uint8
	JnlBackupType        uint8
	DescSize             uint16
	DefaultMountOpts     uint32
	FirstMetaBG          uint32
	MkfsTime             uint32
	JnlBlocks            [17]uint32
	BlocksCountHi        uint32
	RBlocksCountHi       uint32
	FreeBlocksCountHi    uint32
	MinExtraISize        uint16
	WantExtraISize       uint16
	Flags                uint32
	RaidStride           uint16
	MMPUpdateInterval    uint16
	MMPBlock             uint64
	RaidStripeWidth      uint32
	LogGroupsPerFlex     uint8
	ChecksumType         uint8
	EncryptionLevel      uint8
	ReservedPad          uint8
	KbytesWritten        uint64
	Reserved1            [240]byte
	ChecksumSeed         uint32
	Reserved2            [392]byte
	Checksum             uint32
}

// rawGroupDesc32 is the 32-byte base struct ext4_group_desc (bytes 0x00..0x1F,
// fs/ext4/ext4.h).
//
// +marshal
type rawGroupDesc32 struct {
	BlockBitmapLo     uint32
	InodeBitmapLo     uint32
	InodeTableLo      uint32
	FreeBlocksCountLo uint16
	FreeInodesCountLo uint16
	UsedDirsCountLo   uint16
	Flags             uint16
	ExcludeBitmapLo   uint32
	BlockBitmapCsumLo uint16
	InodeBitmapCsumLo uint16
	ItableUnusedLo    uint16
	Checksum          uint16
}

// rawGroupDesc64Ext is the upper 32 bytes of a 64-bit struct ext4_group_desc
// (bytes 0x20..0x3F, fs/ext4/ext4.h).
//
// +marshal
type rawGroupDesc64Ext struct {
	BlockBitmapHi     uint32
	InodeBitmapHi     uint32
	InodeTableHi      uint32
	FreeBlocksCountHi uint16
	FreeInodesCountHi uint16
	UsedDirsCountHi   uint16
	ItableUnusedHi    uint16
	ExcludeBitmapHi   uint32
	BlockBitmapCsumHi uint16
	InodeBitmapCsumHi uint16
	Reserved          uint32
}

// rawInodeBase is the 128-byte base struct ext4_inode (bytes 0x00..0x7F,
// fs/ext4/ext4.h).
//
// +marshal
type rawInodeBase struct {
	Mode       uint16
	UIDLo      uint16
	SizeLo     uint32
	AtimeLo    uint32
	CtimeLo    uint32
	MtimeLo    uint32
	Dtime      uint32
	GIDLo      uint16
	LinksCount uint16
	BlocksLo   uint32
	Flags      uint32
	OSD1       uint32
	Block      [60]byte
	Generation uint32
	FileACLLo  uint32
	SizeHi     uint32
	ObsoFaddr  uint32
	BlocksHi   uint16
	FileACLHi  uint16
	UIDHi      uint16
	GIDHi      uint16
	ChecksumLo uint16
	Reserved   uint16
}

// rawInodeExtra is the extended timestamp and checksum fields of a >128-byte
// struct ext4_inode (bytes 0x80..0x97, fs/ext4/ext4.h).
//
// +marshal
type rawInodeExtra struct {
	ExtraISize  uint16
	ChecksumHi  uint16
	CtimeExtra  uint32
	MtimeExtra  uint32
	AtimeExtra  uint32
	CrtimeLo    uint32
	CrtimeExtra uint32
}

// rawDirEntryHeader is the 8-byte fixed header of struct ext4_dir_entry_2
// (fs/ext4/ext4.h).
//
// +marshal
type rawDirEntryHeader struct {
	Inode    uint32
	RecLen   uint16
	NameLen  uint8
	FileType uint8
}

// rawDirEntryTail is the 12-byte checksum tail of a directory block
// (struct ext4_dir_entry_tail in fs/ext4/ext4.h).
//
// +marshal
type rawDirEntryTail struct {
	ReservedZero1 uint32
	RecLen        uint16
	ReservedZero2 uint8
	ReservedFT    uint8
	Checksum      uint32
}

// rawExtentHeader is struct ext4_extent_header (fs/ext4/ext4_extents.h).
//
// +marshal
type rawExtentHeader struct {
	Magic      uint16
	Entries    uint16
	Max        uint16
	Depth      uint16
	Generation uint32
}

// rawExtentLeaf is struct ext4_extent (fs/ext4/ext4_extents.h).
//
// +marshal
type rawExtentLeaf struct {
	Block   uint32
	Len     uint16
	StartHi uint16
	StartLo uint32
}

// rawExtentIdx is struct ext4_extent_idx (fs/ext4/ext4_extents.h).
//
// +marshal
type rawExtentIdx struct {
	Block  uint32
	LeafLo uint32
	LeafHi uint16
	Unused uint16
}

// SuperBlock holds parsed fields plus the raw 1024-byte on-disk superblock
// so untouched fields are preserved losslessly on write-back.
type SuperBlock struct {
	raw rawSuperBlock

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
	if len(raw) < SuperBlockSize {
		return nil, errCorrupt("superblock buffer too short")
	}
	sb := &SuperBlock{}
	sb.raw.UnmarshalBytes(raw[:SuperBlockSize])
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

	if sb.Magic != SuperMagic {
		return nil, errInvalid("bad ext4 superblock magic")
	}
	if sb.LogBlockSize > 6 {
		return nil, errInvalid("unsupported block size shift")
	}
	sb.BlockSize = 1024 << sb.LogBlockSize

	if sb.RevLevel == 0 {
		sb.FirstIno = GoodOldFirstIno
		sb.InodeSize = MinInodeSize
	} else {
		sb.FirstIno = r.FirstIno
		sb.InodeSize = r.InodeSize
		sb.FeatureCompat = r.FeatureCompat
		sb.FeatureIncompat = r.FeatureIncompat
		sb.FeatureROCompat = r.FeatureROCompat
		sb.UUID = r.UUID
	}

	if sb.InodeSize < MinInodeSize || uint32(sb.InodeSize) > sb.BlockSize || (sb.InodeSize&(sb.InodeSize-1)) != 0 {
		return nil, errInvalid("invalid inode size")
	}

	if sb.FeatureIncompat&Incompat64Bit != 0 {
		sb.DescSize = r.DescSize
		if sb.DescSize == 0 {
			sb.DescSize = DescSize64
		}
		if sb.DescSize < DescSize64 || uint32(sb.DescSize) > sb.BlockSize || (sb.DescSize&(sb.DescSize-1)) != 0 {
			return nil, errInvalid("invalid 64-bit group descriptor size")
		}
		sb.BlocksCount = uint64(r.BlocksCountLo) | (uint64(r.BlocksCountHi) << 32)
		sb.ReservedBlocks = uint64(r.RBlocksCountLo) | (uint64(r.RBlocksCountHi) << 32)
		sb.FreeBlocksCount = uint64(r.FreeBlocksCountLo) | (uint64(r.FreeBlocksCountHi) << 32)
	} else {
		sb.DescSize = MinDescSize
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
		if sb.ChecksumType != CsumTypeCRC32C {
			return nil, errInvalid("unsupported superblock checksum type")
		}
		if sb.FeatureIncompat&IncompatCsumSeed != 0 {
			sb.CsumSeed = sb.ChecksumSeed
		} else {
			sb.CsumSeed = rawCRC32C(^uint32(0), sb.UUID[:])
		}
		if expected := superBlockChecksum(raw[:SuperBlockSize]); expected != sb.Checksum {
			return nil, errCorrupt("superblock checksum mismatch")
		}
	}

	return sb, nil
}

// HasMetadataCsum reports whether RO_COMPAT_METADATA_CSUM is enabled.
func (sb *SuperBlock) HasMetadataCsum() bool {
	return sb.FeatureROCompat&ROCompatMetadataCsum != 0
}

// Is64Bit reports whether INCOMPAT_64BIT is enabled.
func (sb *SuperBlock) Is64Bit() bool {
	return sb.FeatureIncompat&Incompat64Bit != 0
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
	out := make([]byte, SuperBlockSize)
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

	var r32 rawGroupDesc32
	r32.UnmarshalBytes(gd.Raw[:MinDescSize])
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

	if sb.Is64Bit() && sb.DescSize >= DescSize64 {
		var r64 rawGroupDesc64Ext
		r64.UnmarshalBytes(gd.Raw[MinDescSize:DescSize64])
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
	var r32 rawGroupDesc32
	r32.UnmarshalBytes(gd.Raw[:MinDescSize])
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
	r32.MarshalBytes(gd.Raw[:MinDescSize])

	if sb.Is64Bit() && sb.DescSize >= DescSize64 {
		var r64 rawGroupDesc64Ext
		r64.UnmarshalBytes(gd.Raw[MinDescSize:DescSize64])
		r64.BlockBitmapHi = uint32(gd.BlockBitmap >> 32)
		r64.InodeBitmapHi = uint32(gd.InodeBitmap >> 32)
		r64.InodeTableHi = uint32(gd.InodeTable >> 32)
		r64.FreeBlocksCountHi = uint16(gd.FreeBlocksCount >> 16)
		r64.FreeInodesCountHi = uint16(gd.FreeInodesCount >> 16)
		r64.UsedDirsCountHi = uint16(gd.UsedDirsCount >> 16)
		r64.ItableUnusedHi = uint16(gd.ItableUnused >> 16)
		r64.BlockBitmapCsumHi = uint16(gd.BlockBitmapCsum >> 16)
		r64.InodeBitmapCsumHi = uint16(gd.InodeBitmapCsum >> 16)
		r64.MarshalBytes(gd.Raw[MinDescSize:DescSize64])
	}

	if sb.HasMetadataCsum() {
		gd.Checksum = groupDescChecksum(sb, gd.GroupNum, gd.Raw)
		r32.Checksum = gd.Checksum
		r32.MarshalBytes(gd.Raw[:MinDescSize])
	}
	return gd.Raw
}

// DiskInode represents an ext4 inode parsed from disk, preserving raw trailing
// bytes (e.g., inline xattrs) across read-modify-write.
type DiskInode struct {
	Ino        uint32
	Raw        []byte
	Mode       uint16
	UID        uint32
	GID        uint32
	Size       uint64
	Atime      time.Time
	Ctime      time.Time
	Mtime      time.Time
	Crtime     time.Time
	Dtime      uint32
	LinksCount uint16
	Blocks     uint64 // in 512-byte sectors (unless InodeHugeFileFl)
	Flags      uint32
	Block      [60]byte
	Generation uint32
	FileACL    uint64
	ExtraISize uint16
}

// ParseInode parses raw inode bytes for inode number ino.
func ParseInode(sb *SuperBlock, ino uint32, raw []byte) (*DiskInode, error) {
	if len(raw) < int(sb.InodeSize) {
		return nil, errCorrupt("inode buffer too short")
	}
	di := &DiskInode{
		Ino: ino,
		Raw: make([]byte, sb.InodeSize),
	}
	copy(di.Raw, raw[:sb.InodeSize])

	var base rawInodeBase
	base.UnmarshalBytes(di.Raw[:MinInodeSize])
	di.Mode = base.Mode
	di.Dtime = base.Dtime
	di.LinksCount = base.LinksCount
	di.Flags = base.Flags
	di.Block = base.Block
	di.Generation = base.Generation
	di.UID = uint32(base.UIDLo) | (uint32(base.UIDHi) << 16)
	di.GID = uint32(base.GIDLo) | (uint32(base.GIDHi) << 16)
	di.Blocks = uint64(base.BlocksLo) | (uint64(base.BlocksHi) << 32)
	di.FileACL = uint64(base.FileACLLo) | (uint64(base.FileACLHi) << 32)
	if di.Mode&linux.S_IFMT == linux.S_IFREG {
		di.Size = uint64(base.SizeLo) | (uint64(base.SizeHi) << 32)
	} else {
		di.Size = uint64(base.SizeLo)
	}

	var extra rawInodeExtra
	if sb.InodeSize > MinInodeSize {
		var extraBuf [24]byte
		copy(extraBuf[:], di.Raw[MinInodeSize:])
		extra.UnmarshalBytes(extraBuf[:])
		di.ExtraISize = extra.ExtraISize
	}

	var atimeExtra, ctimeExtra, mtimeExtra, crtimeLo, crtimeExtra uint32
	var csumHi uint32
	if sb.InodeSize > MinInodeSize {
		if di.ExtraISize >= 4 {
			csumHi = uint32(extra.ChecksumHi)
		}
		if di.ExtraISize >= 8 {
			ctimeExtra = extra.CtimeExtra
		}
		if di.ExtraISize >= 12 {
			mtimeExtra = extra.MtimeExtra
		}
		if di.ExtraISize >= 16 {
			atimeExtra = extra.AtimeExtra
		}
		if di.ExtraISize >= 24 {
			crtimeLo = extra.CrtimeLo
			crtimeExtra = extra.CrtimeExtra
		}
	}

	di.Atime = decodeExt4Time(base.AtimeLo, atimeExtra)
	di.Ctime = decodeExt4Time(base.CtimeLo, ctimeExtra)
	di.Mtime = decodeExt4Time(base.MtimeLo, mtimeExtra)
	di.Crtime = decodeExt4Time(crtimeLo, crtimeExtra)

	if sb.HasMetadataCsum() {
		expected := inodeChecksum(sb, ino, di.Generation, di.Raw, di.ExtraISize)
		stored := uint32(base.ChecksumLo)
		if sb.InodeSize > MinInodeSize && di.ExtraISize >= 4 {
			stored |= csumHi << 16
		} else {
			expected &= 0xFFFF
		}
		if expected != stored {
			return nil, errCorrupt("inode checksum mismatch")
		}
	}

	return di, nil
}

// Serialize encodes di into di.Raw and recomputes the inode checksum.
func (di *DiskInode) Serialize(sb *SuperBlock) []byte {
	if len(di.Raw) < int(sb.InodeSize) {
		di.Raw = make([]byte, sb.InodeSize)
	}
	var base rawInodeBase
	base.UnmarshalBytes(di.Raw[:MinInodeSize])

	atimeLo, atimeExtra := encodeExt4Time(di.Atime)
	ctimeLo, ctimeExtra := encodeExt4Time(di.Ctime)
	mtimeLo, mtimeExtra := encodeExt4Time(di.Mtime)
	crtimeLo, crtimeExtra := encodeExt4Time(di.Crtime)

	base.Mode = di.Mode
	base.UIDLo = uint16(di.UID)
	base.SizeLo = uint32(di.Size)
	base.AtimeLo = atimeLo
	base.CtimeLo = ctimeLo
	base.MtimeLo = mtimeLo
	base.Dtime = di.Dtime
	base.GIDLo = uint16(di.GID)
	base.LinksCount = di.LinksCount
	base.BlocksLo = uint32(di.Blocks)
	base.Flags = di.Flags
	base.Block = di.Block
	base.Generation = di.Generation
	base.FileACLLo = uint32(di.FileACL)
	if di.Mode&linux.S_IFMT == linux.S_IFREG {
		base.SizeHi = uint32(di.Size >> 32)
	} else {
		base.SizeHi = 0
	}
	base.BlocksHi = uint16(di.Blocks >> 32)
	base.FileACLHi = uint16(di.FileACL >> 32)
	base.UIDHi = uint16(di.UID >> 16)
	base.GIDHi = uint16(di.GID >> 16)
	base.MarshalBytes(di.Raw[:MinInodeSize])

	var extra rawInodeExtra
	var extraBuf [24]byte
	extraWriteLen := 0
	if sb.InodeSize > MinInodeSize {
		extraAvail := min(len(di.Raw)-MinInodeSize, len(extraBuf))
		copy(extraBuf[:extraAvail], di.Raw[MinInodeSize:MinInodeSize+extraAvail])
		extra.UnmarshalBytes(extraBuf[:])
		extra.ExtraISize = di.ExtraISize
		extraWriteLen = min(max(2, int(di.ExtraISize)), extraAvail)
		if di.ExtraISize >= 8 {
			extra.CtimeExtra = ctimeExtra
		}
		if di.ExtraISize >= 12 {
			extra.MtimeExtra = mtimeExtra
		}
		if di.ExtraISize >= 16 {
			extra.AtimeExtra = atimeExtra
		}
		if di.ExtraISize >= 24 {
			extra.CrtimeLo = crtimeLo
			extra.CrtimeExtra = crtimeExtra
		}
		extra.MarshalBytes(extraBuf[:])
		copy(di.Raw[MinInodeSize:MinInodeSize+extraWriteLen], extraBuf[:extraWriteLen])
	}

	if sb.HasMetadataCsum() {
		csum := inodeChecksum(sb, di.Ino, di.Generation, di.Raw, di.ExtraISize)
		base.ChecksumLo = uint16(csum)
		base.MarshalBytes(di.Raw[:MinInodeSize])
		if sb.InodeSize > MinInodeSize && di.ExtraISize >= 4 {
			extra.ChecksumHi = uint16(csum >> 16)
			extra.MarshalBytes(extraBuf[:])
			copy(di.Raw[MinInodeSize:MinInodeSize+extraWriteLen], extraBuf[:extraWriteLen])
		}
	}
	return di.Raw
}

// FileType returns the S_IFMT portion of Mode.
func (di *DiskInode) FileType() uint16 {
	return di.Mode & linux.S_IFMT
}

// IsDir reports whether the inode is a directory.
func (di *DiskInode) IsDir() bool { return di.FileType() == linux.S_IFDIR }

// IsRegular reports whether the inode is a regular file.
func (di *DiskInode) IsRegular() bool { return di.FileType() == linux.S_IFREG }

// IsSymlink reports whether the inode is a symbolic link.
func (di *DiskInode) IsSymlink() bool { return di.FileType() == linux.S_IFLNK }

// UsesExtents reports whether EXT4_EXTENTS_FL is set.
func (di *DiskInode) UsesExtents() bool { return di.Flags&InodeExtentsFl != 0 }

// Sectors returns the block count expressed in 512-byte sectors.
func (di *DiskInode) Sectors(blockSize uint32) uint64 {
	if di.Flags&InodeHugeFileFl != 0 {
		return di.Blocks * uint64(blockSize/512)
	}
	return di.Blocks
}

// SetDataBlockCount updates di.Blocks given a count of filesystem blocks.
func (di *DiskInode) SetDataBlockCount(fsBlocks uint64, blockSize uint32) {
	di.Flags &^= InodeHugeFileFl
	di.Blocks = fsBlocks * uint64(blockSize/512)
}

// AddFSBlocks adds delta filesystem blocks to di.Blocks.
func (di *DiskInode) AddFSBlocks(delta uint64, blockSize uint32) {
	sectors := di.Sectors(blockSize)
	di.Flags &^= InodeHugeFileFl
	di.Blocks = sectors + delta*uint64(blockSize/512)
}

// SubFSBlocks subtracts delta filesystem blocks from di.Blocks (clamped at 0).
func (di *DiskInode) SubFSBlocks(delta uint64, blockSize uint32) {
	sectors := di.Sectors(blockSize)
	di.Flags &^= InodeHugeFileFl
	sub := delta * uint64(blockSize/512)
	if sub >= sectors {
		di.Blocks = 0
		return
	}
	di.Blocks = sectors - sub
}

// encodeExt4Time matches Linux fs/ext4/ext4.h:ext4_encode_extra_time().
func encodeExt4Time(t time.Time) (lo uint32, extra uint32) {
	if t.IsZero() {
		return 0, 0
	}
	sec := t.Unix()
	nsec := uint32(t.Nanosecond())
	epoch := uint32(((sec - int64(int32(sec))) >> 32) & 3)
	return uint32(sec), epoch | (nsec << 2)
}

// decodeExt4Time matches Linux fs/ext4/ext4.h:ext4_decode_extra_time().
func decodeExt4Time(lo uint32, extra uint32) time.Time {
	sec := int64(int32(lo)) + (int64(extra&3) << 32)
	nsec := int64(extra >> 2)
	return time.Unix(sec, nsec)
}

// ModeToExt4FileType converts an S_IFMT mode to an ext4_dir_entry_2 file_type.
func ModeToExt4FileType(mode uint16) uint8 {
	switch mode & linux.S_IFMT {
	case linux.S_IFREG:
		return FTRegFile
	case linux.S_IFDIR:
		return FTDir
	case linux.S_IFCHR:
		return FTChrDev
	case linux.S_IFBLK:
		return FTBlkDev
	case linux.S_IFIFO:
		return FTFifo
	case linux.S_IFSOCK:
		return FTSock
	case linux.S_IFLNK:
		return FTSymlink
	default:
		return FTUnknown
	}
}

// Ext4FileTypeToDT converts an ext4_dir_entry_2 file_type to a Linux DT_* constant.
func Ext4FileTypeToDT(ft uint8) uint8 {
	switch ft {
	case FTRegFile:
		return linux.DT_REG
	case FTDir:
		return linux.DT_DIR
	case FTChrDev:
		return linux.DT_CHR
	case FTBlkDev:
		return linux.DT_BLK
	case FTFifo:
		return linux.DT_FIFO
	case FTSock:
		return linux.DT_SOCK
	case FTSymlink:
		return linux.DT_LNK
	default:
		return linux.DT_UNKNOWN
	}
}

func isPowerOf(n, base uint32) bool {
	if n == 0 {
		return false
	}
	for n%base == 0 {
		n /= base
	}
	return n == 1
}

func setBit(bm []byte, bit uint32) {
	bm[bit/8] |= 1 << (bit % 8)
}

func clearBit(bm []byte, bit uint32) {
	bm[bit/8] &^= 1 << (bit % 8)
}

func testBit(bm []byte, bit uint32) bool {
	return bm[bit/8]&(1<<(bit%8)) != 0
}

func align4(n int) int {
	return (n + 3) &^ 3
}

// dirEntryMinRecLen matches EXT4_DIR_REC_LEN() in fs/ext4/ext4.h.
func dirEntryMinRecLen(nameLen int) int {
	return align4(8 + nameLen)
}

// decodeRecLen matches ext4_rec_len_from_disk() (EXT4_MAX_REC_LEN in fs/ext4/ext4.h).
func decodeRecLen(raw uint16) int {
	if raw == 0xFFFF {
		return 65536
	}
	return int(raw)
}

// encodeRecLen matches ext4_rec_len_to_disk() (EXT4_MAX_REC_LEN in fs/ext4/ext4.h).
func encodeRecLen(n int) uint16 {
	if n == 65536 {
		return 0xFFFF
	}
	return uint16(n)
}

func writeDirEntry(dst []byte, ino uint32, recLen int, name string, fileType uint8) {
	hdr := rawDirEntryHeader{
		Inode:    ino,
		RecLen:   encodeRecLen(recLen),
		NameLen:  uint8(len(name)),
		FileType: fileType,
	}
	hdr.MarshalBytes(dst)
	copy(dst[8:], name)
	clear(dst[8+len(name) : align4(8+len(name))])
}

// maxExtentDepth is the maximum depth of an ext4 extent tree (fs/ext4/ext4_extents.h).
const maxExtentDepth = 5

type extentHeader struct {
	magic      uint16
	entries    uint16
	max        uint16
	depth      uint16
	generation uint32
}

type extentLeaf struct {
	logical   uint32
	len       uint16 // > ExtentMaxInitLen => unwritten (actual len = len - ExtentMaxInitLen)
	physStart uint64
}

func (e extentLeaf) isUnwritten() bool {
	return e.len > ExtentMaxInitLen
}

func (e extentLeaf) blockCount() uint32 {
	if e.len > ExtentMaxInitLen {
		return uint32(e.len - ExtentMaxInitLen)
	}
	return uint32(e.len)
}

type extentIdx struct {
	logical uint32
	leaf    uint64
}

func parseExtentHeader(buf []byte) (extentHeader, error) {
	if len(buf) < ExtentHeaderSize {
		return extentHeader{}, errCorrupt("extent header too short")
	}
	var rh rawExtentHeader
	rh.UnmarshalBytes(buf[:ExtentHeaderSize])
	h := extentHeader{
		magic:      rh.Magic,
		entries:    rh.Entries,
		max:        rh.Max,
		depth:      rh.Depth,
		generation: rh.Generation,
	}
	if h.magic != ExtentMagic {
		return extentHeader{}, errCorrupt(fmt.Sprintf("bad extent magic 0x%x", h.magic))
	}
	if h.max == 0 {
		return extentHeader{}, errCorrupt("extent header max == 0")
	}
	if h.entries > h.max {
		return extentHeader{}, errCorrupt("extent entries > max")
	}
	if h.depth > maxExtentDepth {
		return extentHeader{}, errCorrupt("extent tree depth exceeds limit")
	}
	if ExtentHeaderSize+int(h.max)*ExtentEntrySize > len(buf) {
		return extentHeader{}, errCorrupt("extent header max exceeds buffer length")
	}
	return h, nil
}

func writeExtentHeader(buf []byte, h extentHeader) {
	rh := rawExtentHeader{
		Magic:      h.magic,
		Entries:    h.entries,
		Max:        h.max,
		Depth:      h.depth,
		Generation: h.generation,
	}
	rh.MarshalBytes(buf)
}

func initEmptyExtentHeader(buf []byte, maxEntries uint16) {
	clear(buf)
	writeExtentHeader(buf, extentHeader{
		magic:   ExtentMagic,
		entries: 0,
		max:     maxEntries,
		depth:   0,
	})
}

func parseExtentLeaf(buf []byte) extentLeaf {
	var rl rawExtentLeaf
	rl.UnmarshalBytes(buf[:ExtentEntrySize])
	return extentLeaf{
		logical:   rl.Block,
		len:       rl.Len,
		physStart: uint64(rl.StartLo) | (uint64(rl.StartHi) << 32),
	}
}

func writeExtentLeaf(buf []byte, e extentLeaf) {
	rl := rawExtentLeaf{
		Block:   e.logical,
		Len:     e.len,
		StartHi: uint16(e.physStart >> 32),
		StartLo: uint32(e.physStart),
	}
	rl.MarshalBytes(buf)
}

func parseExtentIdx(buf []byte) extentIdx {
	var ri rawExtentIdx
	ri.UnmarshalBytes(buf[:ExtentEntrySize])
	return extentIdx{
		logical: ri.Block,
		leaf:    uint64(ri.LeafLo) | (uint64(ri.LeafHi) << 32),
	}
}

func writeExtentIdx(buf []byte, idx extentIdx) {
	ri := rawExtentIdx{
		Block:  idx.logical,
		LeafLo: uint32(idx.leaf),
		LeafHi: uint16(idx.leaf >> 32),
	}
	ri.MarshalBytes(buf)
}

// JBD2 on-disk constants from fs/ext4/ext4.h (EXT4_JOURNAL_INO) and
// include/linux/jbd2.h. Unlike ext4's little-endian structures above (which
// use +marshal), all JBD2 on-disk headers and superblock fields are big-endian.
const (
	// JournalIno is EXT4_JOURNAL_INO (fs/ext4/ext4.h).
	JournalIno = 8

	// JBD2_MAGIC_NUMBER (include/linux/jbd2.h).
	jbd2MagicNumber = 0xC03B3998

	// JBD2 block types (JBD2_*_BLOCK / JBD2_SUPERBLOCK_V* in include/linux/jbd2.h).
	jbd2DescriptorBlock = 1
	jbd2CommitBlock     = 2
	jbd2SuperblockV1    = 3
	jbd2SuperblockV2    = 4
	jbd2RevokeBlock     = 5

	// JBD2 incompatible feature flags (JBD2_FEATURE_INCOMPAT_* in include/linux/jbd2.h).
	jbd2FeatureIncompatRevoke = 0x00000001
	jbd2FeatureIncompat64Bit  = 0x00000002
	jbd2FeatureIncompatCsumV2 = 0x00000008
	jbd2FeatureIncompatCsumV3 = 0x00000010

	jbd2SupportedIncompat = jbd2FeatureIncompatRevoke | jbd2FeatureIncompat64Bit | jbd2FeatureIncompatCsumV2 | jbd2FeatureIncompatCsumV3

	// JBD2_CRC32C_CHKSUM (include/linux/jbd2.h).
	jbd2CRC32CChksum = 4

	// Journal block tag flags (JBD2_FLAG_* in include/linux/jbd2.h).
	jbd2FlagEscape   = 0x01
	jbd2FlagSameUUID = 0x02
	jbd2FlagDeleted  = 0x04
	jbd2FlagLastTag  = 0x08

	// On-disk structure sizes from include/linux/jbd2.h.
	jbd2HeaderSize     = 12   // sizeof(journal_header_t)
	jbd2Tag3Size       = 16   // sizeof(journal_block_tag3_t)
	jbd2TailSize       = 4    // sizeof(struct jbd2_journal_block_tail)
	jbd2SuperblockSize = 1024 // sizeof(journal_superblock_t)
	jbd2SBCsumOffset   = 0xFC // offsetof(journal_superblock_t, s_checksum)
	maxJournalBlocks   = 1 << 20
)

// jbd2Superblock represents the parsed JBD2 superblock in journal block 0
// (struct journal_superblock_s / journal_superblock_t in include/linux/jbd2.h).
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

// computeChecksum matches fs/jbd2/journal.c:jbd2_superblock_csum()
// (s_checksum in include/linux/jbd2.h:struct journal_superblock_s).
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
