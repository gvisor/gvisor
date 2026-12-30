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

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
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
	var raw ext4abi.DXEntry
	off := f.baseOff + i*ext4abi.DXEntrySize
	raw.UnmarshalBytes(f.buf[off : off+ext4abi.DXEntrySize])
	if i == 0 {
		return dxEntry{
			hash:  0,
			block: raw.Block & ext4abi.DXMaxBlockNum,
		}
	}
	return dxEntry{
		hash:  raw.Hash,
		block: raw.Block & ext4abi.DXMaxBlockNum,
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
		space -= ext4abi.DXTailSize
	}
	return uint16(space / ext4abi.DXEntrySize)
}

// dxVerifyHeader validates dx_countlimit (requiring limit >= 2 and
// 1 <= count <= limit <= maxLimit) and the dx_tail CRC32C checksum in place.
func dxVerifyHeader(sb *SuperBlock, dir *DiskInode, buf []byte, baseOff int) (limit, count uint16, err error) {
	bs := len(buf)
	if baseOff+ext4abi.DXEntrySize > bs {
		return 0, 0, errCorrupt("dx block too short")
	}
	var cl ext4abi.DXCountLimit
	cl.UnmarshalBytes(buf[baseOff : baseOff+4])
	limit, count = cl.Limit, cl.Count
	maxLimit := dxMaxEntries(bs, baseOff, sb.HasMetadataCsum())
	if limit < 2 || count == 0 || count > limit || limit > maxLimit {
		return 0, 0, errCorrupt("invalid dx_countlimit")
	}
	if sb.HasMetadataCsum() {
		tailOff := baseOff + int(limit)*ext4abi.DXEntrySize
		if tailOff+ext4abi.DXTailSize > bs {
			return 0, 0, errCorrupt("dx_tail out of bounds")
		}
		entriesEnd := baseOff + int(count)*ext4abi.DXEntrySize
		var tail ext4abi.DXTail
		tail.UnmarshalBytes(buf[tailOff : tailOff+ext4abi.DXTailSize])
		want := dxBlockChecksum(sb, dir.Ino, dir.Generation, buf, entriesEnd)
		if tail.Checksum != want {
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
		h := le.Uint32(buf[baseOff+mid*ext4abi.DXEntrySize : baseOff+mid*ext4abi.DXEntrySize+4])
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
	clear(buf[baseOff:])
	cl := ext4abi.DXCountLimit{
		Limit: limit,
		Count: uint16(len(entries)),
	}
	cl.MarshalBytes(buf[baseOff : baseOff+4])
	binary.LittleEndian.PutUint32(buf[baseOff+4:baseOff+8], entries[0].block)
	for i := 1; i < len(entries); i++ {
		off := baseOff + i*ext4abi.DXEntrySize
		raw := ext4abi.DXEntry{
			Hash:  entries[i].hash,
			Block: entries[i].block,
		}
		raw.MarshalBytes(buf[off : off+ext4abi.DXEntrySize])
	}
	if sb.HasMetadataCsum() {
		tailOff := baseOff + int(limit)*ext4abi.DXEntrySize
		entriesEnd := baseOff + len(entries)*ext4abi.DXEntrySize
		tail := ext4abi.DXTail{
			Checksum: dxBlockChecksum(sb, dir.Ino, dir.Generation, buf, entriesEnd),
		}
		tail.MarshalBytes(buf[tailOff : tailOff+ext4abi.DXTailSize])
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

	var info ext4abi.DXRootInfo
	info.UnmarshalBytes(rootBuf[ext4abi.DXRootInfoOff : ext4abi.DXRootInfoOff+8])
	if info.ReservedZero != 0 {
		return 0, 0, 0, nil, errCorrupt("non-zero dx_root_info reserved_zero")
	}
	hashVer = info.HashVersion
	indirect = info.IndirectLevels
	if info.InfoLength != 8 || indirect > ext4abi.DXMaxIndirect {
		return 0, 0, 0, nil, errInvalid("unsupported HTree dx_root_info parameters")
	}
	hash, _, err = dirHash(name, hashVer, img.sb.HashSeed, img.sb.Flags)
	if err != nil {
		return 0, 0, 0, nil, err
	}

	limit, count, err := dxVerifyHeader(img.sb, dir, rootBuf, ext4abi.DXRootOff)
	if err != nil {
		return 0, 0, 0, nil, err
	}
	frames = make([]dxFrame, 0, int(indirect)+1)
	at := dxSearchBuf(rootBuf, ext4abi.DXRootOff, count, hash)
	frames = append(frames, dxFrame{
		lblock:  0,
		phys:    rootPhys,
		buf:     rootBuf,
		baseOff: ext4abi.DXRootOff,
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
		nLimit, nCount, err := dxVerifyHeader(img.sb, dir, nodeBuf, ext4abi.DXNodeOff)
		if err != nil {
			return 0, 0, 0, nil, err
		}
		nAt := dxSearchBuf(nodeBuf, ext4abi.DXNodeOff, nCount, hash)
		frames = append(frames, dxFrame{
			lblock:  nodeLBlock,
			phys:    nodePhys,
			buf:     nodeBuf,
			baseOff: ext4abi.DXNodeOff,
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
	nLimit, nCount, err := dxVerifyHeader(img.sb, dir, nodeBuf, ext4abi.DXNodeOff)
	if err != nil {
		return 0, false, err
	}
	*leafFrame = dxFrame{
		lblock:  nextNode.block,
		phys:    nodePhys,
		buf:     nodeBuf,
		baseOff: ext4abi.DXNodeOff,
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
