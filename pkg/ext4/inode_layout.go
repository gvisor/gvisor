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
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
)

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
