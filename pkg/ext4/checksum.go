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
	"encoding/binary"
	"hash/crc32"
)

var castagnoliTable = crc32.MakeTable(crc32.Castagnoli)

// rawCRC32C computes Linux's ext4_chksum() (fs/ext4/ext4.h): CRC32C without
// pre/post bit inversion. Go's crc32.Update(crc, tab, p) computes
// ~raw(~crc, p), so inverting on entry and exit yields raw(crc, p).
func rawCRC32C(crc uint32, data []byte) uint32 {
	return ^crc32.Update(^crc, castagnoliTable, data)
}

// superBlockChecksum matches fs/ext4/super.c:ext4_superblock_csum(), hashing
// struct ext4_super_block up to offsetof(s_checksum) == 0x3FC (fs/ext4/ext4.h).
func superBlockChecksum(raw []byte) uint32 {
	return rawCRC32C(^uint32(0), raw[:0x3FC])
}

// inodeSeed computes the per-inode CRC32C seed (fs/ext4/inode.c:ext4_iget()).
func inodeSeed(sb *SuperBlock, ino uint32, gen uint32) uint32 {
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], ino)
	crc := rawCRC32C(sb.CsumSeed, buf[:])
	binary.LittleEndian.PutUint32(buf[:], gen)
	return rawCRC32C(crc, buf[:])
}

// groupDescChecksum matches fs/ext4/super.c:ext4_group_desc_csum() with
// bg_checksum at offset 0x1E in struct ext4_group_desc (fs/ext4/ext4.h) zeroed.
func groupDescChecksum(sb *SuperBlock, groupNum uint32, raw []byte) uint16 {
	var gbuf [4]byte
	binary.LittleEndian.PutUint32(gbuf[:], groupNum)
	crc := rawCRC32C(sb.CsumSeed, gbuf[:])

	// bg_checksum is at offset 0x1E (2 bytes) and treated as zero during hashing.
	var zero [2]byte
	crc = rawCRC32C(crc, raw[:0x1E])
	crc = rawCRC32C(crc, zero[:])
	if len(raw) > 0x20 {
		crc = rawCRC32C(crc, raw[0x20:])
	}
	return uint16(crc)
}

// bitmapChecksum matches fs/ext4/bitmap.c:ext4_block_bitmap_csum_set() and
// ext4_inode_bitmap_csum_set().
func bitmapChecksum(sb *SuperBlock, bitmap []byte, nbytes int) uint32 {
	return rawCRC32C(sb.CsumSeed, bitmap[:nbytes])
}

// inodeChecksum matches fs/ext4/inode.c:ext4_inode_csum() with
// l_i_checksum_lo (0x7C) and i_checksum_hi (0x82) in struct ext4_inode
// (fs/ext4/ext4.h) treated as zero.
func inodeChecksum(sb *SuperBlock, ino uint32, gen uint32, raw []byte, extraISize uint16) uint32 {
	seed := inodeSeed(sb, ino, gen)
	var zero [2]byte

	// Hash [0x00, 0x7C), zeroed l_i_checksum_lo [0x7C, 0x7E), [0x7E, 0x80).
	crc := rawCRC32C(seed, raw[:0x7C])
	crc = rawCRC32C(crc, zero[:])
	crc = rawCRC32C(crc, raw[0x7E:0x80])

	if len(raw) > MinInodeSize {
		crc = rawCRC32C(crc, raw[0x80:0x82])
		if extraISize >= 4 {
			// Zeroed i_checksum_hi [0x82, 0x84).
			crc = rawCRC32C(crc, zero[:])
			crc = rawCRC32C(crc, raw[0x84:])
		} else {
			crc = rawCRC32C(crc, raw[0x82:])
		}
	}
	return crc
}

// dirBlockChecksum matches fs/ext4/namei.c:ext4_dirent_csum() over the block
// bytes preceding struct ext4_dir_entry_tail (fs/ext4/ext4.h).
func dirBlockChecksum(sb *SuperBlock, ino uint32, gen uint32, block []byte) uint32 {
	seed := inodeSeed(sb, ino, gen)
	return rawCRC32C(seed, block[:len(block)-DirEntryTailSize])
}

// extentBlockChecksum matches fs/ext4/extents.c:ext4_extent_block_csum() over
// the block bytes preceding struct ext4_extent_tail (fs/ext4/ext4_extents.h).
func extentBlockChecksum(sb *SuperBlock, ino uint32, gen uint32, block []byte) uint32 {
	seed := inodeSeed(sb, ino, gen)
	return rawCRC32C(seed, block[:len(block)-ExtentTailSize])
}

// xattrBlockChecksum matches fs/ext4/xattr.c:ext4_xattr_block_csum(): CRC32C
// over the 64-bit physical block number followed by the xattr block with
// h_checksum (offset 0x10..0x14 in fs/ext4/xattr.h:struct ext4_xattr_header)
// zeroed.
func xattrBlockChecksum(sb *SuperBlock, blk uint64, block []byte) uint32 {
	var bbuf [8]byte
	binary.LittleEndian.PutUint64(bbuf[:], blk)
	crc := rawCRC32C(sb.CsumSeed, bbuf[:])
	var zero [4]byte
	crc = rawCRC32C(crc, block[:0x10])
	crc = rawCRC32C(crc, zero[:])
	return rawCRC32C(crc, block[0x14:])
}

// dxBlockChecksum matches fs/ext4/namei.c:ext4_dx_csum() for HTree dx_root and
// dx_node blocks: CRC32C over inode seed, bytes [0 : entriesEnd], and the
// 8-byte struct dx_tail (fs/ext4/namei.c) with dt_checksum zeroed.
func dxBlockChecksum(sb *SuperBlock, ino uint32, gen uint32, block []byte, entriesEnd int) uint32 {
	seed := inodeSeed(sb, ino, gen)
	crc := rawCRC32C(seed, block[:entriesEnd])
	var zeroTail [8]byte
	return rawCRC32C(crc, zeroTail[:])
}
