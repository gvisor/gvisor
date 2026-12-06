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
	"fmt"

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
