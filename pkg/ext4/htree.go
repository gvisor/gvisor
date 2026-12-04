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
	"cmp"
	"encoding/binary"
	"slices"
	"time"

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

type rawDirEntry struct {
	ino      uint32
	name     string
	fileType uint8
	hash     uint32
	minor    uint32
}

func parseAllBlockEntries(buf []byte, bs, usable int) ([]rawDirEntry, error) {
	var out []rawDirEntry
	it := dirBlockIter{buf: buf, bs: bs, usable: usable}
	for {
		rec, ok, err := it.next()
		if err != nil {
			return nil, err
		}
		if !ok {
			return out, nil
		}
		if rec.ino != 0 {
			out = append(out, rawDirEntry{
				ino:      rec.ino,
				name:     string(buf[rec.off+8 : rec.off+8+rec.nameLen]),
				fileType: rec.ft,
			})
		}
	}
}

// +checklocks:img.mu
func (img *Image) packDirEntries(dir *DiskInode, entries []rawDirEntry) ([]byte, error) {
	bs := int(img.sb.BlockSize)
	usable := img.dirUsableBlockSize()
	buf := make([]byte, bs)
	if len(entries) == 0 {
		img.initEmptyDirBlock(dir, buf)
		img.stampDirBlock(dir, buf)
		return buf, nil
	}
	off := 0
	for i, e := range entries {
		minLen := dirEntryMinRecLen(len(e.name))
		if off+minLen > usable {
			return nil, errCorrupt("packed directory entries exceed block capacity")
		}
		recLen := minLen
		if i == len(entries)-1 {
			recLen = usable - off
		}
		writeDirEntry(buf[off:], e.ino, recLen, e.name, e.fileType)
		off += recLen
	}
	img.stampDirBlock(dir, buf)
	return buf, nil
}

// allocNextHTreeBlockLocked allocates the next logical directory block and
// verifies it fits within the 24-bit dx_entry.block range.
//
// +checklocks:img.mu
func (img *Image) allocNextHTreeBlockLocked(dir *DiskInode) (uint32, uint64, error) {
	bs := uint64(img.sb.BlockSize)
	if dir.Size > uint64(dxMaxBlockNum)*bs {
		return 0, 0, linuxerr.ENOSPC
	}
	nextLBlock64 := (dir.Size + bs - 1) / bs
	if nextLBlock64 > dxMaxBlockNum {
		return 0, 0, linuxerr.ENOSPC
	}
	nextLBlock := uint32(nextLBlock64)
	phys, err := img.ensureBlockLocked(dir, nextLBlock, true /* isMeta */)
	if err != nil {
		return 0, 0, err
	}
	dir.Size = (nextLBlock64 + 1) * bs
	return nextLBlock, phys, nil
}

// convertDirToHTreeLocked promotes a single-block linear directory whose block
// 0 is full into a 1-level HTree directory (block 0 = dx_root, block 1 = leaf).
//
// +checklocks:img.mu
func (img *Image) convertDirToHTreeLocked(dir *DiskInode, blk0Phys uint64, blk0 []byte, now time.Time) error {
	bs := int(img.sb.BlockSize)
	usable := img.dirUsableBlockSize()
	all, err := parseAllBlockEntries(blk0, bs, usable)
	if err != nil {
		return err
	}
	dotIno := dir.Ino
	dotDotIno := dir.Ino
	var leafEntries []rawDirEntry
	for _, e := range all {
		switch e.name {
		case ".":
			dotIno = e.ino
		case "..":
			dotDotIno = e.ino
		default:
			leafEntries = append(leafEntries, e)
		}
	}

	leafBuf, err := img.packDirEntries(dir, leafEntries)
	if err != nil {
		return err
	}
	leafPhys, err := img.ensureBlockLocked(dir, 1, true /* isMeta */)
	if err != nil {
		return err
	}
	if err := img.writeMetaBlockLocked(leafPhys, leafBuf); err != nil {
		return err
	}

	hashVer := img.sb.DefHashVersion
	if hashVer == 0 && img.sb.Flags&(SBFlagSignedDirHash|SBFlagUnsignedDirHash) != 0 {
		hashVer = DXHashHalfMD4
	}
	if hashVer > DXHashTeaUnsigned {
		hashVer = DXHashHalfMD4
	}

	rootBuf := make([]byte, bs)
	dotLen := dirEntryMinRecLen(1)
	writeDirEntry(rootBuf[0:], dotIno, dotLen, ".", FTDir)
	writeDirEntry(rootBuf[dotLen:], dotDotIno, bs-dotLen, "..", FTDir)
	// dx_root_info at 0x18..0x20.
	rootBuf[dxRootInfoOff+4] = hashVer
	rootBuf[dxRootInfoOff+5] = 8 // info_length
	rootBuf[dxRootInfoOff+6] = 0 // indirect_levels = 0
	rootLimit := dxMaxEntries(bs, dxRootOff, img.sb.HasMetadataCsum())
	dxWriteEntries(img.sb, dir, rootBuf, dxRootOff, rootLimit, []dxEntry{{hash: 0, block: 1}})
	if err := img.writeMetaBlockLocked(blk0Phys, rootBuf); err != nil {
		return err
	}

	dir.Flags |= InodeIndexFl
	dir.Size = uint64(2 * bs)
	dir.Mtime = now
	dir.Ctime = now
	return img.writeInodeLocked(dir)
}

// +checklocks:img.mu
func (img *Image) htreeAddEntryLocked(dir *DiskInode, name string, childIno uint32, fileType uint8, now time.Time) error {
	bs := int(img.sb.BlockSize)
	usable := img.dirUsableBlockSize()

	hash, hashVer, indirect, frames, err := img.dxProbeLocked(dir, name)
	if err != nil {
		return err
	}
	parentFrame := &frames[len(frames)-1]
	leafLBlock := parentFrame.entryAt(parentFrame.at).block
	leafPhys, ok, err := img.lookupBlockLocked(dir, leafLBlock)
	if err != nil {
		return err
	}
	if !ok {
		return errCorrupt("HTree leaf block missing")
	}
	leafBuf := make([]byte, bs)
	if err := img.readMetaBlockLocked(leafPhys, leafBuf); err != nil {
		return err
	}

	inserted, err := tryInsertDirEntryInBlock(leafBuf, bs, usable, childIno, name, fileType)
	if err != nil {
		return err
	}
	if inserted {
		img.stampDirBlock(dir, leafBuf)
		if err := img.writeMetaBlockLocked(leafPhys, leafBuf); err != nil {
			return err
		}
		dir.Mtime = now
		dir.Ctime = now
		return img.writeInodeLocked(dir)
	}

	// Check whether compacting fragmented deleted slots in leafBuf makes room
	// without splitting (also handles leaf blocks with 0 or 1 live entries).
	entries, err := parseAllBlockEntries(leafBuf, bs, usable)
	if err != nil {
		return err
	}
	totalBytes := 0
	for _, e := range entries {
		totalBytes += dirEntryMinRecLen(len(e.name))
	}
	if totalBytes+dirEntryMinRecLen(len(name)) <= usable {
		entries = append(entries, rawDirEntry{ino: childIno, name: name, fileType: fileType})
		compacted, err := img.packDirEntries(dir, entries)
		if err != nil {
			return err
		}
		if err := img.writeMetaBlockLocked(leafPhys, compacted); err != nil {
			return err
		}
		dir.Mtime = now
		dir.Ctime = now
		return img.writeInodeLocked(dir)
	}
	if len(entries) < 2 {
		return errCorrupt("HTree leaf block has fewer than 2 entries and cannot fit new entry")
	}

	// Leaf block is genuinely full: ensure parent DX index frame has space for a
	// new entry BEFORE splitting the leaf.
	if parentFrame.count >= parentFrame.limit {
		if err := img.dxSplitIndexLocked(dir, indirect, frames); err != nil {
			return err
		}
		// Re-probe to get updated frames after index growth/split.
		hash, hashVer, _, frames, err = img.dxProbeLocked(dir, name)
		if err != nil {
			return err
		}
		parentFrame = &frames[len(frames)-1]
		leafLBlock = parentFrame.entryAt(parentFrame.at).block
		leafPhys, ok, err = img.lookupBlockLocked(dir, leafLBlock)
		if err != nil {
			return err
		}
		if !ok {
			return errCorrupt("HTree leaf block missing after index split")
		}
		if err := img.readMetaBlockLocked(leafPhys, leafBuf); err != nil {
			return err
		}
		entries, err = parseAllBlockEntries(leafBuf, bs, usable)
		if err != nil {
			return err
		}
		if len(entries) < 2 {
			return errCorrupt("HTree leaf block has fewer than 2 entries after index split")
		}
		totalBytes = 0
		for _, e := range entries {
			totalBytes += dirEntryMinRecLen(len(e.name))
		}
	}

	for i := range entries {
		h, m, err := dirHash(entries[i].name, hashVer, img.sb.HashSeed, img.sb.Flags)
		if err != nil {
			return err
		}
		entries[i].hash = h
		entries[i].minor = m
	}
	slices.SortFunc(entries, compareRawDirEntries)

	// Choose byte-balanced split point so both halves are non-empty.
	acc := 0
	split := len(entries) / 2
	for i, e := range entries {
		acc += dirEntryMinRecLen(len(e.name))
		if acc >= totalBytes/2 && i+1 < len(entries) {
			split = i + 1
			break
		}
	}
	if split < 1 {
		split = 1
	}
	if split >= len(entries) {
		split = len(entries) - 1
	}

	splitHash := entries[split].hash &^ 1
	continued := uint32(0)
	if entries[split-1].hash == entries[split].hash {
		continued = 1
	}

	newLBlock, newPhys, err := img.allocNextHTreeBlockLocked(dir)
	if err != nil {
		return err
	}

	leftBuf, err := img.packDirEntries(dir, entries[:split])
	if err != nil {
		return err
	}
	rightBuf, err := img.packDirEntries(dir, entries[split:])
	if err != nil {
		return err
	}

	// Insert the new entry into the appropriate half.
	var okIns bool
	if hash >= splitHash {
		okIns, err = tryInsertDirEntryInBlock(rightBuf, bs, usable, childIno, name, fileType)
		if err == nil && !okIns && hash == splitHash && continued == 1 {
			okIns, err = tryInsertDirEntryInBlock(leftBuf, bs, usable, childIno, name, fileType)
		}
	} else {
		okIns, err = tryInsertDirEntryInBlock(leftBuf, bs, usable, childIno, name, fileType)
	}
	if err != nil {
		return err
	}

	img.stampDirBlock(dir, leftBuf)
	img.stampDirBlock(dir, rightBuf)
	if err := img.writeMetaBlockLocked(leafPhys, leftBuf); err != nil {
		return err
	}
	if err := img.writeMetaBlockLocked(newPhys, rightBuf); err != nil {
		return err
	}
	if err := img.dxInsertEntryLocked(dir, parentFrame, dxEntry{hash: splitHash | continued, block: newLBlock}); err != nil {
		return err
	}
	if !okIns {
		// Retry on the newly split tree when a long name still did not fit in the chosen half.
		return img.htreeAddEntryLocked(dir, name, childIno, fileType, now)
	}

	dir.Mtime = now
	dir.Ctime = now
	return img.writeInodeLocked(dir)
}

// +checklocks:img.mu
func (img *Image) dxInsertEntryLocked(dir *DiskInode, frame *dxFrame, entry dxEntry) error {
	if frame.count >= frame.limit {
		return errCorrupt("HTree index block has no room for split entry")
	}
	entries := frame.decodeEntries()
	pos := frame.at + 1
	entries = append(entries, dxEntry{})
	copy(entries[pos+1:], entries[pos:])
	entries[pos] = entry
	frame.count = uint16(len(entries))
	dxWriteEntries(img.sb, dir, frame.buf, frame.baseOff, frame.limit, entries)
	return img.writeMetaBlockLocked(frame.phys, frame.buf)
}

func compareRawDirEntries(a, b rawDirEntry) int {
	if c := cmp.Compare(a.hash, b.hash); c != 0 {
		return c
	}
	if c := cmp.Compare(a.minor, b.minor); c != 0 {
		return c
	}
	return cmp.Compare(a.name, b.name)
}

// +checklocks:img.mu
func (img *Image) buildDXNodeBlockLocked(dir *DiskInode, nodeLimit uint16, entries []dxEntry) []byte {
	bs := int(img.sb.BlockSize)
	buf := make([]byte, bs)
	// Fake empty directory entry covering the full block so linear readers skip dx_node.
	binary.LittleEndian.PutUint32(buf[0:4], 0)
	binary.LittleEndian.PutUint16(buf[4:6], encodeRecLen(bs))
	dxWriteEntries(img.sb, dir, buf, dxNodeOff, nodeLimit, entries)
	return buf
}

// dxSplitIndexLocked makes room in the bottom DX index frame either by
// promoting indirect_levels 0 -> 1 (splitting dx_root across two dx_nodes) or
// by splitting a full dx_node and inserting into dx_root.
//
// +checklocks:img.mu
func (img *Image) dxSplitIndexLocked(dir *DiskInode, indirect uint8, frames []dxFrame) error {
	bs := int(img.sb.BlockSize)
	nodeLimit := dxMaxEntries(bs, dxNodeOff, img.sb.HasMetadataCsum())

	if indirect == 0 {
		root := &frames[0]
		if root.limit < 2 || root.count < 2 {
			return errCorrupt("HTree dx_root cannot be split")
		}
		rootEntries := root.decodeEntries()
		mid := len(rootEntries) / 2
		leftEntries := rootEntries[:mid]
		rightEntries := rootEntries[mid:]

		leftLBlock, leftPhys, err := img.allocNextHTreeBlockLocked(dir)
		if err != nil {
			return err
		}
		rightLBlock, rightPhys, err := img.allocNextHTreeBlockLocked(dir)
		if err != nil {
			return err
		}

		leftBuf := img.buildDXNodeBlockLocked(dir, nodeLimit, leftEntries)
		rightBuf := img.buildDXNodeBlockLocked(dir, nodeLimit, rightEntries)
		if err := img.writeMetaBlockLocked(leftPhys, leftBuf); err != nil {
			return err
		}
		if err := img.writeMetaBlockLocked(rightPhys, rightBuf); err != nil {
			return err
		}

		root.buf[dxRootInfoOff+6] = 1 // indirect_levels = 1
		newRootEntries := []dxEntry{
			{hash: 0, block: leftLBlock},
			{hash: rightEntries[0].hash, block: rightLBlock},
		}
		root.count = 2
		dxWriteEntries(img.sb, dir, root.buf, dxRootOff, root.limit, newRootEntries)
		return img.writeMetaBlockLocked(root.phys, root.buf)
	}

	// indirect == 1: split the full dx_node frame and insert right sibling into dx_root.
	root := &frames[0]
	node := &frames[1]
	if root.count >= root.limit {
		return linuxerr.ENOSPC
	}
	if node.count < 2 {
		return errCorrupt("HTree dx_node cannot be split")
	}
	nodeEntries := node.decodeEntries()
	mid := len(nodeEntries) / 2
	leftEntries := nodeEntries[:mid]
	rightEntries := nodeEntries[mid:]

	rightLBlock, rightPhys, err := img.allocNextHTreeBlockLocked(dir)
	if err != nil {
		return err
	}

	node.count = uint16(len(leftEntries))
	dxWriteEntries(img.sb, dir, node.buf, dxNodeOff, node.limit, leftEntries)
	if err := img.writeMetaBlockLocked(node.phys, node.buf); err != nil {
		return err
	}
	rightBuf := img.buildDXNodeBlockLocked(dir, nodeLimit, rightEntries)
	if err := img.writeMetaBlockLocked(rightPhys, rightBuf); err != nil {
		return err
	}
	return img.dxInsertEntryLocked(dir, root, dxEntry{hash: rightEntries[0].hash, block: rightLBlock})
}

// +checklocks:img.mu
func (img *Image) htreeRemoveEntryLocked(dir *DiskInode, name string, now time.Time) (DirEntry, error) {
	bs := int(img.sb.BlockSize)
	usable := img.dirUsableBlockSize()

	_, _, _, frames, err := img.dxProbeLocked(dir, name)
	if err != nil {
		return DirEntry{}, err
	}
	leafFrame := &frames[len(frames)-1]
	leafLBlock := leafFrame.entryAt(leafFrame.at).block
	buf := make([]byte, bs)

	for {
		phys, ok, err := img.lookupBlockLocked(dir, leafLBlock)
		if err != nil {
			return DirEntry{}, err
		}
		if ok {
			if err := img.readMetaBlockLocked(phys, buf); err != nil {
				return DirEntry{}, err
			}
			removed, found, err := removeDirEntryFromBlock(buf, leafLBlock, bs, usable, name)
			if err != nil {
				return DirEntry{}, err
			}
			if found {
				img.stampDirBlock(dir, buf)
				if err := img.writeMetaBlockLocked(phys, buf); err != nil {
					return DirEntry{}, err
				}
				dir.Mtime = now
				dir.Ctime = now
				if err := img.writeInodeLocked(dir); err != nil {
					return DirEntry{}, err
				}
				return removed, nil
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

// +checklocks:img.mu
func (img *Image) htreeUpdateEntryLocked(dir *DiskInode, name string, newIno uint32, newFileType uint8, now time.Time) error {
	bs := int(img.sb.BlockSize)
	usable := img.dirUsableBlockSize()

	// "." and ".." live in dx_root (block 0) and require re-stamping dx_tail.
	if name == "." || name == ".." {
		rootPhys, ok, err := img.lookupBlockLocked(dir, 0)
		if err != nil {
			return err
		}
		if !ok {
			return errCorrupt("HTree directory missing logical block 0")
		}
		rootBuf := make([]byte, bs)
		if err := img.readMetaBlockLocked(rootPhys, rootBuf); err != nil {
			return err
		}
		limit, count, err := dxVerifyHeader(img.sb, dir, rootBuf, dxRootOff)
		if err != nil {
			return err
		}
		off := 0
		if name == ".." {
			off = decodeRecLen(binary.LittleEndian.Uint16(rootBuf[4:6]))
		}
		if off+8 > dxRootInfoOff {
			return errCorrupt("HTree dot/dotdot offset invalid")
		}
		binary.LittleEndian.PutUint32(rootBuf[off:off+4], newIno)
		rootBuf[off+7] = newFileType
		if img.sb.HasMetadataCsum() {
			tailOff := dxRootOff + int(limit)*8
			entriesEnd := dxRootOff + int(count)*8
			binary.LittleEndian.PutUint32(rootBuf[tailOff:tailOff+4], 0)
			binary.LittleEndian.PutUint32(rootBuf[tailOff+4:tailOff+8], dxBlockChecksum(img.sb, dir.Ino, dir.Generation, rootBuf, entriesEnd))
		}
		if err := img.writeMetaBlockLocked(rootPhys, rootBuf); err != nil {
			return err
		}
		dir.Mtime = now
		dir.Ctime = now
		return img.writeInodeLocked(dir)
	}

	_, _, _, frames, err := img.dxProbeLocked(dir, name)
	if err != nil {
		return err
	}
	leafFrame := &frames[len(frames)-1]
	leafLBlock := leafFrame.entryAt(leafFrame.at).block
	buf := make([]byte, bs)

	for {
		phys, ok, err := img.lookupBlockLocked(dir, leafLBlock)
		if err != nil {
			return err
		}
		if ok {
			if err := img.readMetaBlockLocked(phys, buf); err != nil {
				return err
			}
			updated, err := updateDirEntryInBlock(buf, bs, usable, name, newIno, newFileType)
			if err != nil {
				return err
			}
			if updated {
				img.stampDirBlock(dir, buf)
				if err := img.writeMetaBlockLocked(phys, buf); err != nil {
					return err
				}
				dir.Mtime = now
				dir.Ctime = now
				return img.writeInodeLocked(dir)
			}
		}
		nextBlk, more, err := img.dxNextCollisionLeafLocked(dir, frames)
		if err != nil {
			return err
		}
		if !more {
			return linuxerr.ENOENT
		}
		leafLBlock = nextBlk
	}
}
