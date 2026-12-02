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

// Package ext4 implements a pure-Go ext4 filesystem on-disk engine (superblock,
// 64-bit block group descriptors, CRC32C metadata checksums, JBD2 CSUM_V3
// journaling, orphan recovery, inode tables, extent trees, linear directories,
// inline xattrs, and bitmap allocation).
package ext4

import (
	"encoding/binary"
	"fmt"
	"math"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
)

const (
	// SuperBlockOffset is the byte offset of the primary ext4 superblock.
	SuperBlockOffset = 1024
	// SuperBlockSize is the byte length of the ext4 superblock.
	SuperBlockSize = 1024
	// SuperMagic is the ext2/3/4 superblock magic number.
	SuperMagic = 0xEF53

	// RootIno is the reserved inode number of the root directory.
	RootIno = 2
	// GoodOldFirstIno is the first non-reserved inode in rev 0 filesystems.
	GoodOldFirstIno = 11

	// MaxNameLen is the maximum length of a directory entry name in ext4.
	MaxNameLen = 255

	// FastSymlinkMaxLen is the maximum target length stored inline in i_block.
	FastSymlinkMaxLen = 60

	// MinInodeSize is the base ext2/ext4 inode size.
	MinInodeSize = 128
	// MinDescSize is the 32-bit block group descriptor size.
	MinDescSize = 32
	// DescSize64 is the 64-bit block group descriptor size.
	DescSize64 = 64

	// Superblock state flags.
	StateValidFS  = 0x0001
	StateErrorFS  = 0x0002
	StateOrphanFS = 0x0004

	// Superblock checksum algorithm type.
	CsumTypeCRC32C = 1

	// HTree directory hash versions (s_def_hash_version / dx_root_info.hash_version).
	DXHashLegacy          = 0
	DXHashHalfMD4         = 1
	DXHashTea             = 2
	DXHashLegacyUnsigned  = 3
	DXHashHalfMD4Unsigned = 4
	DXHashTeaUnsigned     = 5

	// Superblock s_flags bits.
	SBFlagSignedDirHash   = 0x0001
	SBFlagUnsignedDirHash = 0x0002
)

// Feature flags (s_feature_compat).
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

// Feature flags (s_feature_incompat).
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

// Feature flags (s_feature_ro_compat).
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

// Block group flags (bg_flags).
const (
	BGInodeUninit = 0x0001
	BGBlockUninit = 0x0002
	BGInodeZeroed = 0x0004
)

// Inode flags (i_flags).
const (
	InodeIndexFl    = 0x00001000 // Hash-indexed directory (HTree)
	InodeExtentsFl  = 0x00080000 // Inode uses extents
	InodeHugeFileFl = 0x00040000 // i_blocks in fs blocks, not 512B sectors
)

// Directory entry file types (ext4_dir_entry_2.file_type).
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

// Extent constants.
const (
	ExtentMagic         = 0xF30A
	ExtentHeaderSize    = 12
	ExtentEntrySize     = 12
	ExtentTailSize      = 4
	ExtentMaxInitLen    = 32768
	ExtentMaxInodeItems = 4 // (60 - 12) / 12
)

// DirEntryTailSize is the size of ext4_dir_entry_tail at the end of a dir block.
const DirEntryTailSize = 12

// SuperBlock holds parsed fields plus the raw 1024-byte on-disk superblock
// so untouched fields are preserved losslessly on write-back.
type SuperBlock struct {
	Raw [SuperBlockSize]byte

	InodesCount     uint32
	BlocksCount     uint64
	ReservedBlocks  uint64
	FreeBlocksCount uint64
	FreeInodesCount uint32
	FirstDataBlock  uint32
	LogBlockSize    uint32
	BlockSize       uint32
	BlocksPerGroup  uint32
	ClustersPerGrp  uint32
	InodesPerGroup  uint32
	MTime           uint32
	WTime           uint32
	MntCount        uint16
	MaxMntCount     uint16
	Magic           uint16
	State           uint16
	RevLevel        uint32
	FirstIno        uint32
	InodeSize       uint16
	DescSize        uint16
	FeatureCompat   uint32
	FeatureIncompat uint32
	FeatureROCompat uint32
	UUID            [16]byte
	LastOrphan      uint32
	HashSeed        [4]uint32
	DefHashVersion  uint8
	WantExtraISize  uint16
	Flags           uint32
	ChecksumType    uint8
	ChecksumSeed    uint32
	Checksum        uint32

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
	copy(sb.Raw[:], raw[:SuperBlockSize])

	le := binary.LittleEndian
	sb.InodesCount = le.Uint32(sb.Raw[0x000:])
	blocksLo := uint64(le.Uint32(sb.Raw[0x004:]))
	rblocksLo := uint64(le.Uint32(sb.Raw[0x008:]))
	freeBlocksLo := uint64(le.Uint32(sb.Raw[0x00C:]))
	sb.FreeInodesCount = le.Uint32(sb.Raw[0x010:])
	sb.FirstDataBlock = le.Uint32(sb.Raw[0x014:])
	sb.LogBlockSize = le.Uint32(sb.Raw[0x018:])
	sb.BlocksPerGroup = le.Uint32(sb.Raw[0x020:])
	sb.ClustersPerGrp = le.Uint32(sb.Raw[0x024:])
	sb.InodesPerGroup = le.Uint32(sb.Raw[0x028:])
	sb.MTime = le.Uint32(sb.Raw[0x02C:])
	sb.WTime = le.Uint32(sb.Raw[0x030:])
	sb.MntCount = le.Uint16(sb.Raw[0x034:])
	sb.MaxMntCount = le.Uint16(sb.Raw[0x036:])
	sb.Magic = le.Uint16(sb.Raw[0x038:])
	sb.State = le.Uint16(sb.Raw[0x03A:])
	sb.RevLevel = le.Uint32(sb.Raw[0x04C:])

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
		sb.FirstIno = le.Uint32(sb.Raw[0x054:])
		sb.InodeSize = le.Uint16(sb.Raw[0x058:])
		sb.FeatureCompat = le.Uint32(sb.Raw[0x05C:])
		sb.FeatureIncompat = le.Uint32(sb.Raw[0x060:])
		sb.FeatureROCompat = le.Uint32(sb.Raw[0x064:])
		copy(sb.UUID[:], sb.Raw[0x068:0x078])
	}

	if sb.InodeSize < MinInodeSize || uint32(sb.InodeSize) > sb.BlockSize || (sb.InodeSize&(sb.InodeSize-1)) != 0 {
		return nil, errInvalid("invalid inode size")
	}

	if sb.FeatureIncompat&Incompat64Bit != 0 {
		sb.DescSize = le.Uint16(sb.Raw[0x0FE:])
		if sb.DescSize == 0 {
			sb.DescSize = DescSize64
		}
		if sb.DescSize < DescSize64 || uint32(sb.DescSize) > sb.BlockSize || (sb.DescSize&(sb.DescSize-1)) != 0 {
			return nil, errInvalid("invalid 64-bit group descriptor size")
		}
		blocksHi := uint64(le.Uint32(sb.Raw[0x150:]))
		rblocksHi := uint64(le.Uint32(sb.Raw[0x154:]))
		freeBlocksHi := uint64(le.Uint32(sb.Raw[0x158:]))
		sb.BlocksCount = blocksLo | (blocksHi << 32)
		sb.ReservedBlocks = rblocksLo | (rblocksHi << 32)
		sb.FreeBlocksCount = freeBlocksLo | (freeBlocksHi << 32)
	} else {
		sb.DescSize = MinDescSize
		sb.BlocksCount = blocksLo
		sb.ReservedBlocks = rblocksLo
		sb.FreeBlocksCount = freeBlocksLo
	}

	sb.LastOrphan = le.Uint32(sb.Raw[0x0E8:])
	for i := 0; i < 4; i++ {
		sb.HashSeed[i] = le.Uint32(sb.Raw[0x0EC+i*4:])
	}
	sb.DefHashVersion = sb.Raw[0x0FC]
	sb.WantExtraISize = le.Uint16(sb.Raw[0x15E:])
	sb.Flags = le.Uint32(sb.Raw[0x160:])
	sb.ChecksumType = sb.Raw[0x175]
	sb.ChecksumSeed = le.Uint32(sb.Raw[0x270:])
	sb.Checksum = le.Uint32(sb.Raw[0x3FC:])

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
		expected := sb.computeChecksum()
		if expected != sb.Checksum {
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

// Serialize writes mutable fields back into sb.Raw and updates s_checksum.
func (sb *SuperBlock) Serialize() []byte {
	le := binary.LittleEndian
	le.PutUint32(sb.Raw[0x00C:], uint32(sb.FreeBlocksCount))
	le.PutUint32(sb.Raw[0x010:], sb.FreeInodesCount)
	le.PutUint32(sb.Raw[0x02C:], sb.MTime)
	le.PutUint32(sb.Raw[0x030:], sb.WTime)
	le.PutUint16(sb.Raw[0x034:], sb.MntCount)
	le.PutUint16(sb.Raw[0x03A:], sb.State)
	le.PutUint32(sb.Raw[0x05C:], sb.FeatureCompat)
	le.PutUint32(sb.Raw[0x060:], sb.FeatureIncompat)
	le.PutUint32(sb.Raw[0x0E8:], sb.LastOrphan)
	if sb.Is64Bit() {
		le.PutUint32(sb.Raw[0x158:], uint32(sb.FreeBlocksCount>>32))
	}
	if sb.HasMetadataCsum() {
		sb.Checksum = sb.computeChecksum()
		le.PutUint32(sb.Raw[0x3FC:], sb.Checksum)
	}
	return sb.Raw[:]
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

	le := binary.LittleEndian
	gd.BlockBitmap = uint64(le.Uint32(gd.Raw[0x00:]))
	gd.InodeBitmap = uint64(le.Uint32(gd.Raw[0x04:]))
	gd.InodeTable = uint64(le.Uint32(gd.Raw[0x08:]))
	gd.FreeBlocksCount = uint32(le.Uint16(gd.Raw[0x0C:]))
	gd.FreeInodesCount = uint32(le.Uint16(gd.Raw[0x0E:]))
	gd.UsedDirsCount = uint32(le.Uint16(gd.Raw[0x10:]))
	gd.Flags = le.Uint16(gd.Raw[0x12:])
	gd.BlockBitmapCsum = uint32(le.Uint16(gd.Raw[0x18:]))
	gd.InodeBitmapCsum = uint32(le.Uint16(gd.Raw[0x1A:]))
	gd.ItableUnused = uint32(le.Uint16(gd.Raw[0x1C:]))
	gd.Checksum = le.Uint16(gd.Raw[0x1E:])

	if sb.Is64Bit() && sb.DescSize >= DescSize64 {
		gd.BlockBitmap |= uint64(le.Uint32(gd.Raw[0x20:])) << 32
		gd.InodeBitmap |= uint64(le.Uint32(gd.Raw[0x24:])) << 32
		gd.InodeTable |= uint64(le.Uint32(gd.Raw[0x28:])) << 32
		gd.FreeBlocksCount |= uint32(le.Uint16(gd.Raw[0x2C:])) << 16
		gd.FreeInodesCount |= uint32(le.Uint16(gd.Raw[0x2E:])) << 16
		gd.UsedDirsCount |= uint32(le.Uint16(gd.Raw[0x30:])) << 16
		gd.ItableUnused |= uint32(le.Uint16(gd.Raw[0x32:])) << 16
		gd.BlockBitmapCsum |= uint32(le.Uint16(gd.Raw[0x38:])) << 16
		gd.InodeBitmapCsum |= uint32(le.Uint16(gd.Raw[0x3A:])) << 16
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
	le := binary.LittleEndian
	le.PutUint32(gd.Raw[0x00:], uint32(gd.BlockBitmap))
	le.PutUint32(gd.Raw[0x04:], uint32(gd.InodeBitmap))
	le.PutUint32(gd.Raw[0x08:], uint32(gd.InodeTable))
	le.PutUint16(gd.Raw[0x0C:], uint16(gd.FreeBlocksCount))
	le.PutUint16(gd.Raw[0x0E:], uint16(gd.FreeInodesCount))
	le.PutUint16(gd.Raw[0x10:], uint16(gd.UsedDirsCount))
	le.PutUint16(gd.Raw[0x12:], gd.Flags)
	le.PutUint16(gd.Raw[0x18:], uint16(gd.BlockBitmapCsum))
	le.PutUint16(gd.Raw[0x1A:], uint16(gd.InodeBitmapCsum))
	le.PutUint16(gd.Raw[0x1C:], uint16(gd.ItableUnused))

	if sb.Is64Bit() && sb.DescSize >= DescSize64 {
		le.PutUint32(gd.Raw[0x20:], uint32(gd.BlockBitmap>>32))
		le.PutUint32(gd.Raw[0x24:], uint32(gd.InodeBitmap>>32))
		le.PutUint32(gd.Raw[0x28:], uint32(gd.InodeTable>>32))
		le.PutUint16(gd.Raw[0x2C:], uint16(gd.FreeBlocksCount>>16))
		le.PutUint16(gd.Raw[0x2E:], uint16(gd.FreeInodesCount>>16))
		le.PutUint16(gd.Raw[0x30:], uint16(gd.UsedDirsCount>>16))
		le.PutUint16(gd.Raw[0x32:], uint16(gd.ItableUnused>>16))
		le.PutUint16(gd.Raw[0x38:], uint16(gd.BlockBitmapCsum>>16))
		le.PutUint16(gd.Raw[0x3A:], uint16(gd.InodeBitmapCsum>>16))
	}

	if sb.HasMetadataCsum() {
		gd.Checksum = groupDescChecksum(sb, gd.GroupNum, gd.Raw)
		le.PutUint16(gd.Raw[0x1E:], gd.Checksum)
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

	le := binary.LittleEndian
	di.Mode = le.Uint16(di.Raw[0x00:])
	uidLo := uint32(le.Uint16(di.Raw[0x02:]))
	sizeLo := uint64(le.Uint32(di.Raw[0x04:]))
	atimeLo := le.Uint32(di.Raw[0x08:])
	ctimeLo := le.Uint32(di.Raw[0x0C:])
	mtimeLo := le.Uint32(di.Raw[0x10:])
	di.Dtime = le.Uint32(di.Raw[0x14:])
	gidLo := uint32(le.Uint16(di.Raw[0x18:]))
	di.LinksCount = le.Uint16(di.Raw[0x1A:])
	blocksLo := uint64(le.Uint32(di.Raw[0x1C:]))
	di.Flags = le.Uint32(di.Raw[0x20:])
	copy(di.Block[:], di.Raw[0x28:0x64])
	di.Generation = le.Uint32(di.Raw[0x64:])
	aclLo := uint64(le.Uint32(di.Raw[0x68:]))
	sizeHi := uint64(le.Uint32(di.Raw[0x6C:]))

	blocksHi := uint64(le.Uint16(di.Raw[0x74:]))
	aclHi := uint64(le.Uint16(di.Raw[0x76:]))
	uidHi := uint32(le.Uint16(di.Raw[0x78:]))
	gidHi := uint32(le.Uint16(di.Raw[0x7A:]))
	csumLo := uint32(le.Uint16(di.Raw[0x7C:]))

	di.UID = uidLo | (uidHi << 16)
	di.GID = gidLo | (gidHi << 16)
	di.Blocks = blocksLo | (blocksHi << 32)
	di.FileACL = aclLo | (aclHi << 32)
	if di.Mode&linux.S_IFMT == linux.S_IFREG {
		di.Size = sizeLo | (sizeHi << 32)
	} else {
		di.Size = sizeLo
	}

	var atimeExtra, ctimeExtra, mtimeExtra, crtimeLo, crtimeExtra uint32
	var csumHi uint32
	if sb.InodeSize > MinInodeSize {
		di.ExtraISize = le.Uint16(di.Raw[0x80:])
		if di.ExtraISize >= 4 {
			csumHi = uint32(le.Uint16(di.Raw[0x82:]))
		}
		if di.ExtraISize >= 8 {
			ctimeExtra = le.Uint32(di.Raw[0x84:])
		}
		if di.ExtraISize >= 12 {
			mtimeExtra = le.Uint32(di.Raw[0x88:])
		}
		if di.ExtraISize >= 16 {
			atimeExtra = le.Uint32(di.Raw[0x8C:])
		}
		if di.ExtraISize >= 24 {
			crtimeLo = le.Uint32(di.Raw[0x90:])
			crtimeExtra = le.Uint32(di.Raw[0x94:])
		}
	}

	di.Atime = decodeExt4Time(atimeLo, atimeExtra)
	di.Ctime = decodeExt4Time(ctimeLo, ctimeExtra)
	di.Mtime = decodeExt4Time(mtimeLo, mtimeExtra)
	di.Crtime = decodeExt4Time(crtimeLo, crtimeExtra)

	if sb.HasMetadataCsum() {
		expected := inodeChecksum(sb, ino, di.Generation, di.Raw, di.ExtraISize)
		stored := csumLo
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
	le := binary.LittleEndian
	le.PutUint16(di.Raw[0x00:], di.Mode)
	le.PutUint16(di.Raw[0x02:], uint16(di.UID))
	le.PutUint32(di.Raw[0x04:], uint32(di.Size))

	atimeLo, atimeExtra := encodeExt4Time(di.Atime)
	ctimeLo, ctimeExtra := encodeExt4Time(di.Ctime)
	mtimeLo, mtimeExtra := encodeExt4Time(di.Mtime)
	crtimeLo, crtimeExtra := encodeExt4Time(di.Crtime)

	le.PutUint32(di.Raw[0x08:], atimeLo)
	le.PutUint32(di.Raw[0x0C:], ctimeLo)
	le.PutUint32(di.Raw[0x10:], mtimeLo)
	le.PutUint32(di.Raw[0x14:], di.Dtime)
	le.PutUint16(di.Raw[0x18:], uint16(di.GID))
	le.PutUint16(di.Raw[0x1A:], di.LinksCount)
	le.PutUint32(di.Raw[0x1C:], uint32(di.Blocks))
	le.PutUint32(di.Raw[0x20:], di.Flags)
	copy(di.Raw[0x28:0x64], di.Block[:])
	le.PutUint32(di.Raw[0x64:], di.Generation)
	le.PutUint32(di.Raw[0x68:], uint32(di.FileACL))
	if di.Mode&linux.S_IFMT == linux.S_IFREG {
		le.PutUint32(di.Raw[0x6C:], uint32(di.Size>>32))
	} else {
		le.PutUint32(di.Raw[0x6C:], 0)
	}

	le.PutUint16(di.Raw[0x74:], uint16(di.Blocks>>32))
	le.PutUint16(di.Raw[0x76:], uint16(di.FileACL>>32))
	le.PutUint16(di.Raw[0x78:], uint16(di.UID>>16))
	le.PutUint16(di.Raw[0x7A:], uint16(di.GID>>16))

	if sb.InodeSize > MinInodeSize {
		le.PutUint16(di.Raw[0x80:], di.ExtraISize)
		if di.ExtraISize >= 8 {
			le.PutUint32(di.Raw[0x84:], ctimeExtra)
		}
		if di.ExtraISize >= 12 {
			le.PutUint32(di.Raw[0x88:], mtimeExtra)
		}
		if di.ExtraISize >= 16 {
			le.PutUint32(di.Raw[0x8C:], atimeExtra)
		}
		if di.ExtraISize >= 24 {
			le.PutUint32(di.Raw[0x90:], crtimeLo)
			le.PutUint32(di.Raw[0x94:], crtimeExtra)
		}
	}

	if sb.HasMetadataCsum() {
		csum := inodeChecksum(sb, di.Ino, di.Generation, di.Raw, di.ExtraISize)
		le.PutUint16(di.Raw[0x7C:], uint16(csum))
		if sb.InodeSize > MinInodeSize && di.ExtraISize >= 4 {
			le.PutUint16(di.Raw[0x82:], uint16(csum>>16))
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

func encodeExt4Time(t time.Time) (lo uint32, extra uint32) {
	if t.IsZero() {
		return 0, 0
	}
	sec := t.Unix()
	nsec := uint32(t.Nanosecond())
	epoch := uint32(((sec - int64(int32(sec))) >> 32) & 3)
	return uint32(sec), epoch | (nsec << 2)
}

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

func dirEntryMinRecLen(nameLen int) int {
	return align4(8 + nameLen)
}

func decodeRecLen(raw uint16) int {
	if raw == 0xFFFF {
		return 65536
	}
	return int(raw)
}

func encodeRecLen(n int) uint16 {
	if n == 65536 {
		return 0xFFFF
	}
	return uint16(n)
}

func writeDirEntry(dst []byte, ino uint32, recLen int, name string, fileType uint8) {
	binary.LittleEndian.PutUint32(dst[0:4], ino)
	binary.LittleEndian.PutUint16(dst[4:6], encodeRecLen(recLen))
	dst[6] = uint8(len(name))
	dst[7] = fileType
	copy(dst[8:], name)
	clear(dst[8+len(name) : align4(8+len(name))])
}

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
	le := binary.LittleEndian
	h := extentHeader{
		magic:      le.Uint16(buf[0:2]),
		entries:    le.Uint16(buf[2:4]),
		max:        le.Uint16(buf[4:6]),
		depth:      le.Uint16(buf[6:8]),
		generation: le.Uint32(buf[8:12]),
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
	le := binary.LittleEndian
	le.PutUint16(buf[0:2], h.magic)
	le.PutUint16(buf[2:4], h.entries)
	le.PutUint16(buf[4:6], h.max)
	le.PutUint16(buf[6:8], h.depth)
	le.PutUint32(buf[8:12], h.generation)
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
	le := binary.LittleEndian
	logical := le.Uint32(buf[0:4])
	length := le.Uint16(buf[4:6])
	startHi := uint64(le.Uint16(buf[6:8]))
	startLo := uint64(le.Uint32(buf[8:12]))
	return extentLeaf{
		logical:   logical,
		len:       length,
		physStart: startLo | (startHi << 32),
	}
}

func writeExtentLeaf(buf []byte, e extentLeaf) {
	le := binary.LittleEndian
	le.PutUint32(buf[0:4], e.logical)
	le.PutUint16(buf[4:6], e.len)
	le.PutUint16(buf[6:8], uint16(e.physStart>>32))
	le.PutUint32(buf[8:12], uint32(e.physStart))
}

func parseExtentIdx(buf []byte) extentIdx {
	le := binary.LittleEndian
	logical := le.Uint32(buf[0:4])
	leafLo := uint64(le.Uint32(buf[4:8]))
	leafHi := uint64(le.Uint16(buf[8:10]))
	return extentIdx{
		logical: logical,
		leaf:    leafLo | (leafHi << 32),
	}
}

func writeExtentIdx(buf []byte, idx extentIdx) {
	le := binary.LittleEndian
	le.PutUint32(buf[0:4], idx.logical)
	le.PutUint32(buf[4:8], uint32(idx.leaf))
	le.PutUint16(buf[8:10], uint16(idx.leaf>>32))
	le.PutUint16(buf[10:12], 0)
}

// JBD2 on-disk constants (all JBD2 fields are big-endian).
const (
	JournalIno = 8

	jbd2MagicNumber = 0xC03B3998

	jbd2DescriptorBlock = 1
	jbd2CommitBlock     = 2
	jbd2SuperblockV1    = 3
	jbd2SuperblockV2    = 4
	jbd2RevokeBlock     = 5

	jbd2FeatureIncompatRevoke = 0x00000001
	jbd2FeatureIncompat64Bit  = 0x00000002
	jbd2FeatureIncompatCsumV2 = 0x00000008
	jbd2FeatureIncompatCsumV3 = 0x00000010

	jbd2SupportedIncompat = jbd2FeatureIncompatRevoke | jbd2FeatureIncompat64Bit | jbd2FeatureIncompatCsumV2 | jbd2FeatureIncompatCsumV3

	jbd2CRC32CChksum = 4

	jbd2FlagEscape   = 0x01
	jbd2FlagSameUUID = 0x02
	jbd2FlagDeleted  = 0x04
	jbd2FlagLastTag  = 0x08

	jbd2HeaderSize     = 12
	jbd2Tag3Size       = 16
	jbd2TailSize       = 4
	jbd2SuperblockSize = 1024
	jbd2SBCsumOffset   = 0xFC // 252: right before s_users[768] at 0x100
	maxJournalBlocks   = 1 << 20
)

// jbd2Superblock represents the parsed JBD2 superblock in journal block 0.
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
