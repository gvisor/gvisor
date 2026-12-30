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

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
)

var castagnoliTable = crc32.MakeTable(crc32.Castagnoli)

// rawCRC32C computes Castagnoli CRC32C without pre/post bit inversion.
// Go's crc32.Update(crc, tab, p) computes ~raw(~crc, p), so inverting on
// entry and exit yields raw(crc, p).
func rawCRC32C(crc uint32, data []byte) uint32 {
	return ^crc32.Update(^crc, castagnoliTable, data)
}

// RawCRC32C computes Linux ext4/JBD2 Castagnoli CRC32C without pre/post bit
// inversion.
func RawCRC32C(crc uint32, data []byte) uint32 {
	return rawCRC32C(crc, data)
}

// superBlockChecksum hashes the superblock bytes preceding s_checksum.
func superBlockChecksum(raw []byte) uint32 {
	return rawCRC32C(^uint32(0), raw[:ext4abi.SuperBlockChecksumOffset])
}

// inodeSeed computes the per-inode CRC32C seed from the superblock seed,
// inode number, and generation.
func inodeSeed(sb *SuperBlock, ino uint32, gen uint32) uint32 {
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], ino)
	crc := rawCRC32C(sb.CsumSeed, buf[:])
	binary.LittleEndian.PutUint32(buf[:], gen)
	return rawCRC32C(crc, buf[:])
}

// groupDescChecksum computes the 16-bit group descriptor CRC32C with
// bg_checksum zeroed.
func groupDescChecksum(sb *SuperBlock, groupNum uint32, raw []byte) uint16 {
	var gbuf [4]byte
	binary.LittleEndian.PutUint32(gbuf[:], groupNum)
	crc := rawCRC32C(sb.CsumSeed, gbuf[:])

	var zero [2]byte
	crc = rawCRC32C(crc, raw[:ext4abi.GroupDescChecksumOffset])
	crc = rawCRC32C(crc, zero[:])
	if len(raw) > ext4abi.MinDescSize {
		crc = rawCRC32C(crc, raw[ext4abi.MinDescSize:])
	}
	return uint16(crc)
}

// bitmapChecksum computes the CRC32C of the first nbytes of a block or inode bitmap.
func bitmapChecksum(sb *SuperBlock, bitmap []byte, nbytes int) uint32 {
	return rawCRC32C(sb.CsumSeed, bitmap[:nbytes])
}

// inodeChecksum computes the 32-bit inode CRC32C with l_i_checksum_lo and
// i_checksum_hi treated as zero.
func inodeChecksum(sb *SuperBlock, ino uint32, gen uint32, raw []byte, extraISize uint16) uint32 {
	seed := inodeSeed(sb, ino, gen)
	var zero [2]byte

	crc := rawCRC32C(seed, raw[:ext4abi.InodeChecksumLoOffset])
	crc = rawCRC32C(crc, zero[:])
	crc = rawCRC32C(crc, raw[ext4abi.InodeChecksumLoOffset+2:ext4abi.MinInodeSize])

	if len(raw) > ext4abi.MinInodeSize {
		crc = rawCRC32C(crc, raw[ext4abi.MinInodeSize:ext4abi.InodeChecksumHiOffset])
		if extraISize >= 4 {
			crc = rawCRC32C(crc, zero[:])
			crc = rawCRC32C(crc, raw[ext4abi.InodeChecksumHiOffset+2:])
		} else {
			crc = rawCRC32C(crc, raw[ext4abi.InodeChecksumHiOffset:])
		}
	}
	return crc
}

// dirBlockChecksum computes the CRC32C over the directory block bytes
// preceding DirEntryTail.
func dirBlockChecksum(sb *SuperBlock, ino uint32, gen uint32, block []byte) uint32 {
	seed := inodeSeed(sb, ino, gen)
	return rawCRC32C(seed, block[:len(block)-ext4abi.DirEntryTailSize])
}

// extentBlockChecksum computes the CRC32C over the extent block bytes
// preceding ExtentTail.
func extentBlockChecksum(sb *SuperBlock, ino uint32, gen uint32, block []byte) uint32 {
	seed := inodeSeed(sb, ino, gen)
	return rawCRC32C(seed, block[:len(block)-ext4abi.ExtentTailSize])
}

// xattrBlockChecksum computes the CRC32C over the physical block number and
// external xattr block bytes with h_checksum zeroed.
func xattrBlockChecksum(sb *SuperBlock, blk uint64, block []byte) uint32 {
	var bbuf [8]byte
	binary.LittleEndian.PutUint64(bbuf[:], blk)
	crc := rawCRC32C(sb.CsumSeed, bbuf[:])
	var zero [4]byte
	crc = rawCRC32C(crc, block[:ext4abi.XattrChecksumOffset])
	crc = rawCRC32C(crc, zero[:])
	return rawCRC32C(crc, block[ext4abi.XattrChecksumOffset+4:])
}

// dxBlockChecksum computes the CRC32C for an HTree dx_root or dx_node block
// over the inode seed, bytes [0 : entriesEnd], and a zeroed 8-byte DXTail.
func dxBlockChecksum(sb *SuperBlock, ino uint32, gen uint32, block []byte, entriesEnd int) uint32 {
	seed := inodeSeed(sb, ino, gen)
	crc := rawCRC32C(seed, block[:entriesEnd])
	var zeroTail [ext4abi.DXTailSize]byte
	return rawCRC32C(crc, zeroTail[:])
}
