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

	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

const (
	dxRootInfoOff = 0x18
	dxRootOff     = 0x20
	dxNodeOff     = 0x08
	dxTailSize    = 8
	dxMaxIndirect = 1          // 2-level HTree: up to ~258k leaf blocks (~25M entries)
	dxMaxBlockNum = 0x00FFFFFF // 24-bit logical block field in dx_entry.block
)

type dxEntry struct {
	hash  uint32 // entry 0 has implicit hash 0
	block uint32 // logical directory block number
}

type dxFrame struct {
	lblock  uint32
	phys    uint64
	buf     []byte
	baseOff int
	limit   uint16
	count   uint16
	at      int // selected entry index in [0, count)
}

func (f *dxFrame) entryAt(i int) dxEntry {
	le := binary.LittleEndian
	if i == 0 {
		return dxEntry{
			hash:  0,
			block: le.Uint32(f.buf[f.baseOff+4:f.baseOff+8]) & dxMaxBlockNum,
		}
	}
	off := f.baseOff + i*8
	return dxEntry{
		hash:  le.Uint32(f.buf[off : off+4]),
		block: le.Uint32(f.buf[off+4:off+8]) & dxMaxBlockNum,
	}
}

func (f *dxFrame) decodeEntries() []dxEntry {
	entries := make([]dxEntry, f.count)
	for i := 0; i < int(f.count); i++ {
		entries[i] = f.entryAt(i)
	}
	return entries
}

func dxMaxEntries(bs, baseOff int, hasCsum bool) uint16 {
	space := bs - baseOff
	if hasCsum {
		space -= dxTailSize
	}
	return uint16(space / 8)
}

// dxVerifyHeader validates dx_countlimit (requiring limit >= 2 and
// 1 <= count <= limit <= maxLimit) and the dx_tail CRC32C checksum in place.
func dxVerifyHeader(sb *SuperBlock, dir *DiskInode, buf []byte, baseOff int) (limit, count uint16, err error) {
	bs := len(buf)
	if baseOff+8 > bs {
		return 0, 0, errCorrupt("dx block too short")
	}
	le := binary.LittleEndian
	limit = le.Uint16(buf[baseOff : baseOff+2])
	count = le.Uint16(buf[baseOff+2 : baseOff+4])
	maxLimit := dxMaxEntries(bs, baseOff, sb.HasMetadataCsum())
	if limit < 2 || count == 0 || count > limit || limit > maxLimit {
		return 0, 0, errCorrupt("invalid dx_countlimit")
	}
	if sb.HasMetadataCsum() {
		tailOff := baseOff + int(limit)*8
		if tailOff+dxTailSize > bs {
			return 0, 0, errCorrupt("dx_tail out of bounds")
		}
		entriesEnd := baseOff + int(count)*8
		got := le.Uint32(buf[tailOff+4 : tailOff+8])
		want := dxBlockChecksum(sb, dir.Ino, dir.Generation, buf, entriesEnd)
		if got != want {
			return 0, 0, errCorrupt("dx block checksum mismatch")
		}
	}
	return limit, count, nil
}

// dxSearchBuf binary-searches the 8-byte LE dx_entry records directly in buf
// without allocating a slice, returning the largest index in [0, count) whose
// hash is <= target (entry 0 has implicit hash 0).
func dxSearchBuf(buf []byte, baseOff int, count uint16, target uint32) int {
	le := binary.LittleEndian
	lo, hi := 1, int(count)-1
	res := 0
	for lo <= hi {
		mid := lo + (hi-lo)/2
		h := le.Uint32(buf[baseOff+mid*8 : baseOff+mid*8+4])
		if h <= target {
			res = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return res
}

func dxWriteEntries(sb *SuperBlock, dir *DiskInode, buf []byte, baseOff int, limit uint16, entries []dxEntry) {
	le := binary.LittleEndian
	clear(buf[baseOff:])
	le.PutUint16(buf[baseOff:baseOff+2], limit)
	le.PutUint16(buf[baseOff+2:baseOff+4], uint16(len(entries)))
	le.PutUint32(buf[baseOff+4:baseOff+8], entries[0].block)
	for i := 1; i < len(entries); i++ {
		off := baseOff + i*8
		le.PutUint32(buf[off:off+4], entries[i].hash)
		le.PutUint32(buf[off+4:off+8], entries[i].block)
	}
	if sb.HasMetadataCsum() {
		tailOff := baseOff + int(limit)*8
		entriesEnd := baseOff + len(entries)*8
		le.PutUint32(buf[tailOff:tailOff+4], 0)
		le.PutUint32(buf[tailOff+4:tailOff+8], dxBlockChecksum(sb, dir.Ino, dir.Generation, buf, entriesEnd))
	}
}

// dxProbeLocked descends an HTree directory from dx_root (block 0) to the
// target leaf logical block for name using zero-alloc binary search on the
// raw DX block buffers.
//
// +checklocksread:img.mu
func (img *Image) dxProbeLocked(dir *DiskInode, name string) (hash uint32, hashVer uint8, indirect uint8, frames []dxFrame, err error) {
	bs := int(img.sb.BlockSize)
	rootPhys, ok, err := img.lookupBlockLocked(dir, 0)
	if err != nil {
		return 0, 0, 0, nil, err
	}
	if !ok {
		return 0, 0, 0, nil, errCorrupt("HTree directory missing logical block 0")
	}
	rootBuf := make([]byte, bs)
	if err := img.readMetaBlockLocked(rootPhys, rootBuf); err != nil {
		return 0, 0, 0, nil, err
	}

	le := binary.LittleEndian
	if le.Uint32(rootBuf[dxRootInfoOff:dxRootInfoOff+4]) != 0 {
		return 0, 0, 0, nil, errCorrupt("non-zero dx_root_info reserved_zero")
	}
	hashVer = rootBuf[dxRootInfoOff+4]
	infoLen := rootBuf[dxRootInfoOff+5]
	indirect = rootBuf[dxRootInfoOff+6]
	if infoLen != 8 || indirect > dxMaxIndirect {
		return 0, 0, 0, nil, errInvalid("unsupported HTree dx_root_info parameters")
	}
	hash, _, err = dirHash(name, hashVer, img.sb.HashSeed, img.sb.Flags)
	if err != nil {
		return 0, 0, 0, nil, err
	}

	limit, count, err := dxVerifyHeader(img.sb, dir, rootBuf, dxRootOff)
	if err != nil {
		return 0, 0, 0, nil, err
	}
	frames = make([]dxFrame, 0, int(indirect)+1)
	at := dxSearchBuf(rootBuf, dxRootOff, count, hash)
	frames = append(frames, dxFrame{
		lblock:  0,
		phys:    rootPhys,
		buf:     rootBuf,
		baseOff: dxRootOff,
		limit:   limit,
		count:   count,
		at:      at,
	})

	if indirect == 1 {
		nodeLBlock := frames[0].entryAt(at).block
		nodePhys, ok, err := img.lookupBlockLocked(dir, nodeLBlock)
		if err != nil {
			return 0, 0, 0, nil, err
		}
		if !ok {
			return 0, 0, 0, nil, errCorrupt("HTree dx_node block missing")
		}
		nodeBuf := make([]byte, bs)
		if err := img.readMetaBlockLocked(nodePhys, nodeBuf); err != nil {
			return 0, 0, 0, nil, err
		}
		nLimit, nCount, err := dxVerifyHeader(img.sb, dir, nodeBuf, dxNodeOff)
		if err != nil {
			return 0, 0, 0, nil, err
		}
		nAt := dxSearchBuf(nodeBuf, dxNodeOff, nCount, hash)
		frames = append(frames, dxFrame{
			lblock:  nodeLBlock,
			phys:    nodePhys,
			buf:     nodeBuf,
			baseOff: dxNodeOff,
			limit:   nLimit,
			count:   nCount,
			at:      nAt,
		})
	}
	return hash, hashVer, indirect, frames, nil
}

// dxNextCollisionLeafLocked advances frames to the next leaf block if and only
// if the next HTree entry carries the hash-collision continuation bit (bit 0).
//
// +checklocksread:img.mu
func (img *Image) dxNextCollisionLeafLocked(dir *DiskInode, frames []dxFrame) (uint32, bool, error) {
	bs := int(img.sb.BlockSize)
	leafFrame := &frames[len(frames)-1]
	if leafFrame.at+1 < int(leafFrame.count) {
		next := leafFrame.entryAt(leafFrame.at + 1)
		if next.hash&1 == 0 {
			return 0, false, nil
		}
		leafFrame.at++
		return next.block, true, nil
	}
	if len(frames) == 1 {
		return 0, false, nil
	}
	// Advance to the next dx_node in dx_root if it is a continuation node.
	rootFrame := &frames[0]
	if rootFrame.at+1 >= int(rootFrame.count) {
		return 0, false, nil
	}
	nextNode := rootFrame.entryAt(rootFrame.at + 1)
	if nextNode.hash&1 == 0 {
		return 0, false, nil
	}
	rootFrame.at++
	nodePhys, ok, err := img.lookupBlockLocked(dir, nextNode.block)
	if err != nil {
		return 0, false, err
	}
	if !ok {
		return 0, false, errCorrupt("HTree continuation dx_node missing")
	}
	nodeBuf := make([]byte, bs)
	if err := img.readMetaBlockLocked(nodePhys, nodeBuf); err != nil {
		return 0, false, err
	}
	nLimit, nCount, err := dxVerifyHeader(img.sb, dir, nodeBuf, dxNodeOff)
	if err != nil {
		return 0, false, err
	}
	*leafFrame = dxFrame{
		lblock:  nextNode.block,
		phys:    nodePhys,
		buf:     nodeBuf,
		baseOff: dxNodeOff,
		limit:   nLimit,
		count:   nCount,
		at:      0,
	}
	return leafFrame.entryAt(0).block, true, nil
}

// +checklocksread:img.mu
func (img *Image) htreeLookupLocked(dir *DiskInode, name string) (DirEntry, error) {
	bs := int(img.sb.BlockSize)
	if name == "." || name == ".." {
		phys, ok, err := img.lookupBlockLocked(dir, 0)
		if err != nil {
			return DirEntry{}, err
		}
		if !ok {
			return DirEntry{}, linuxerr.ENOENT
		}
		bp := img.getBlockBuf()
		defer img.putBlockBuf(bp)
		buf := *bp
		if err := img.readMetaBlockLocked(phys, buf); err != nil {
			return DirEntry{}, err
		}
		ent, found, err := lookupInBlock(buf, 0, bs, name)
		if err != nil {
			return DirEntry{}, err
		}
		if !found {
			return DirEntry{}, linuxerr.ENOENT
		}
		return ent, nil
	}

	_, _, _, frames, err := img.dxProbeLocked(dir, name)
	if err != nil {
		return DirEntry{}, err
	}
	leafFrame := &frames[len(frames)-1]
	leafLBlock := leafFrame.entryAt(leafFrame.at).block
	bp := img.getBlockBuf()
	defer img.putBlockBuf(bp)
	buf := *bp
	for {
		phys, ok, err := img.lookupBlockLocked(dir, leafLBlock)
		if err != nil {
			return DirEntry{}, err
		}
		if ok {
			if err := img.readMetaBlockLocked(phys, buf); err != nil {
				return DirEntry{}, err
			}
			ent, found, err := lookupInBlock(buf, leafLBlock, bs, name)
			if err != nil {
				return DirEntry{}, err
			}
			if found {
				return ent, nil
			}
		}
		nextBlk, more, err := img.dxNextCollisionLeafLocked(dir, frames)
		if err != nil {
			return DirEntry{}, err
		}
		if !more {
			return DirEntry{}, linuxerr.ENOENT
		}
		leafLBlock = nextBlk
	}
}
