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
	"fmt"
	"io"
	"math"
	"time"

	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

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
	if h.entries > h.max {
		return extentHeader{}, errCorrupt("extent entries > max")
	}
	if h.depth > maxExtentDepth {
		return extentHeader{}, errCorrupt("extent tree depth exceeds limit")
	}
	if ExtentHeaderSize+int(h.entries)*ExtentEntrySize > len(buf) {
		return extentHeader{}, errCorrupt("extent entries exceed buffer length")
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

// +checklocks:img.mu
func (img *Image) maxBlockExtents() uint16 {
	avail := int(img.sb.BlockSize) - ExtentHeaderSize
	if img.sb.HasMetadataCsum() {
		avail -= ExtentTailSize
	}
	return uint16(avail / ExtentEntrySize)
}

// +checklocks:img.mu
func (img *Image) stampExtentBlock(di *DiskInode, blkBuf []byte) {
	if img.sb.HasMetadataCsum() {
		csum := extentBlockChecksum(img.sb, di.Ino, di.Generation, blkBuf)
		binary.LittleEndian.PutUint32(blkBuf[len(blkBuf)-ExtentTailSize:], csum)
	}
}

// +checklocks:img.mu
func (img *Image) verifyExtentBlock(di *DiskInode, blkBuf []byte) error {
	if img.sb.HasMetadataCsum() {
		got := binary.LittleEndian.Uint32(blkBuf[len(blkBuf)-ExtentTailSize:])
		want := extentBlockChecksum(img.sb, di.Ino, di.Generation, blkBuf)
		if got != want {
			return errCorrupt("extent block checksum mismatch")
		}
	}
	return nil
}

// lookupBlockLocked maps logical block lblock of di to its physical block.
//
// +checklocks:img.mu
func (img *Image) lookupBlockLocked(di *DiskInode, lblock uint32) (uint64, bool, error) {
	phys, _, found, _, err := img.lookupRunLocked(di, lblock, 1)
	return phys, found, err
}

// +checklocks:img.mu
func (img *Image) collectWritableExtentsLocked(di *DiskInode) ([]extentLeaf, uint64, error) {
	if !di.UsesExtents() {
		return nil, 0, errInvalid("mutating non-extent inodes is not supported")
	}
	hdr, err := parseExtentHeader(di.Block[:])
	if err != nil {
		return nil, 0, err
	}
	if hdr.depth == 0 {
		out := make([]extentLeaf, hdr.entries)
		for i := uint16(0); i < hdr.entries; i++ {
			off := ExtentHeaderSize + int(i)*ExtentEntrySize
			out[i] = parseExtentLeaf(di.Block[off : off+ExtentEntrySize])
		}
		return out, 0, nil
	}
	if hdr.depth == 1 && hdr.entries == 1 {
		idx := parseExtentIdx(di.Block[ExtentHeaderSize : ExtentHeaderSize+ExtentEntrySize])
		buf := make([]byte, img.sb.BlockSize)
		if err := img.readMetaBlockLocked(idx.leaf, buf); err != nil {
			return nil, 0, err
		}
		if err := img.verifyExtentBlock(di, buf); err != nil {
			return nil, 0, err
		}
		lhdr, err := parseExtentHeader(buf)
		if err != nil {
			return nil, 0, err
		}
		if lhdr.depth != 0 {
			return nil, 0, errCorrupt("expected depth 0 in leaf extent block")
		}
		out := make([]extentLeaf, lhdr.entries)
		for i := uint16(0); i < lhdr.entries; i++ {
			off := ExtentHeaderSize + int(i)*ExtentEntrySize
			out[i] = parseExtentLeaf(buf[off : off+ExtentEntrySize])
		}
		return out, idx.leaf, nil
	}
	return nil, 0, errInvalid("multi-leaf/depth>1 extent tree mutation is not supported")
}

// +checklocks:img.mu
func (img *Image) writeExtentsLocked(di *DiskInode, extents []extentLeaf, leafBlk uint64) (uint64, error) {
	var dataBlocks uint64
	for _, e := range extents {
		dataBlocks += uint64(e.blockCount())
	}

	if len(extents) <= ExtentMaxInodeItems {
		if leafBlk != 0 {
			if err := img.freeBlockLocked(leafBlk, true /* isMeta */); err != nil {
				return 0, err
			}
			leafBlk = 0
		}
		clear(di.Block[:])
		writeExtentHeader(di.Block[:], extentHeader{
			magic:   ExtentMagic,
			entries: uint16(len(extents)),
			max:     ExtentMaxInodeItems,
			depth:   0,
		})
		for i, e := range extents {
			off := ExtentHeaderSize + i*ExtentEntrySize
			writeExtentLeaf(di.Block[off:off+ExtentEntrySize], e)
		}
		return dataBlocks, nil
	}

	maxLeaf := int(img.maxBlockExtents())
	if len(extents) > maxLeaf {
		return 0, linuxerr.ENOSPC
	}
	if leafBlk == 0 {
		var err error
		leafBlk, err = img.allocBlockLocked(0, true /* isMeta */)
		if err != nil {
			return 0, err
		}
	}

	leafBuf := make([]byte, img.sb.BlockSize)
	writeExtentHeader(leafBuf, extentHeader{
		magic:   ExtentMagic,
		entries: uint16(len(extents)),
		max:     uint16(maxLeaf),
		depth:   0,
	})
	for i, e := range extents {
		off := ExtentHeaderSize + i*ExtentEntrySize
		writeExtentLeaf(leafBuf[off:off+ExtentEntrySize], e)
	}
	img.stampExtentBlock(di, leafBuf)
	if err := img.writeMetaBlockLocked(leafBlk, leafBuf); err != nil {
		return 0, err
	}

	clear(di.Block[:])
	writeExtentHeader(di.Block[:], extentHeader{
		magic:   ExtentMagic,
		entries: 1,
		max:     ExtentMaxInodeItems,
		depth:   1,
	})
	writeExtentIdx(di.Block[ExtentHeaderSize:ExtentHeaderSize+ExtentEntrySize], extentIdx{
		logical: extents[0].logical,
		leaf:    leafBlk,
	})
	return dataBlocks + 1, nil
}

// +checklocks:img.mu
func (img *Image) ensureBlockLocked(di *DiskInode, lblock uint32, isMeta bool) (uint64, error) {
	phys, _, found, unwritten, err := img.lookupRunLocked(di, lblock, 1)
	if err != nil {
		return 0, err
	}
	if found {
		return phys, nil
	}
	if unwritten {
		return 0, linuxerr.EOPNOTSUPP
	}

	extents, leafBlk, err := img.collectWritableExtentsLocked(di)
	if err != nil {
		return 0, err
	}

	var hint uint64
	for _, e := range extents {
		if lblock < e.logical {
			break
		}
		if lblock == e.logical+e.blockCount() && !e.isUnwritten() {
			hint = e.physStart + uint64(e.blockCount())
		}
	}

	phys, err = img.allocBlockLocked(hint, isMeta)
	if err != nil {
		return 0, err
	}

	extents = insertExtentRun(extents, lblock, phys, 1)

	totalBlocks, err := img.writeExtentsLocked(di, extents, leafBlk)
	if err != nil {
		return 0, err
	}
	di.SetDataBlockCount(totalBlocks, img.sb.BlockSize)
	if err := img.writeInodeLocked(di); err != nil {
		return 0, err
	}
	return phys, nil
}

// ReadData reads up to len(dst) bytes from inode ino starting at offset.
func (img *Image) ReadData(ino uint32, offset uint64, dst []byte) (int, error) {
	img.mu.Lock()
	defer img.mu.Unlock()
	di, err := img.readInodeLocked(ino)
	if err != nil {
		return 0, err
	}
	return img.readDataLocked(di, offset, dst)
}

// +checklocks:img.mu
func (img *Image) readDataLocked(di *DiskInode, offset uint64, dst []byte) (int, error) {
	if offset >= di.Size {
		return 0, io.EOF
	}
	avail := di.Size - offset
	if uint64(len(dst)) > avail {
		dst = dst[:avail]
	}
	if len(dst) == 0 {
		return 0, nil
	}

	bs := uint64(img.sb.BlockSize)
	maxBytes := uint64(math.MaxUint32) * bs
	if offset >= maxBytes {
		return 0, io.EOF
	}
	if uint64(len(dst)) > maxBytes-offset {
		dst = dst[:maxBytes-offset]
	}
	total := 0
	for total < len(dst) {
		curOff := offset + uint64(total)
		lblock := uint32(curOff / bs)
		blkOff := curOff % bs
		remBytes := uint64(len(dst) - total)

		if blkOff == 0 && remBytes >= bs {
			fullBlocks := uint32(min(remBytes/bs, uint64(math.MaxUint32-lblock)+1))
			phys, runLen, found, _, err := img.lookupRunLocked(di, lblock, fullBlocks)
			if err != nil {
				return total, err
			}
			chunk := int(uint64(runLen) * bs)
			if !found {
				clear(dst[total : total+chunk])
			} else {
				if _, err := img.dev.ReadAt(dst[total:total+chunk], int64(phys*bs)); err != nil {
					return total, err
				}
			}
			total += chunk
			continue
		}

		toRead := bs - blkOff
		if remBytes < toRead {
			toRead = remBytes
		}
		phys, found, err := img.lookupBlockLocked(di, lblock)
		if err != nil {
			return total, err
		}
		if !found {
			clear(dst[total : total+int(toRead)])
		} else {
			buf := img.scratchBlk
			if err := img.readBlockRaw(phys, buf); err != nil {
				return total, err
			}
			copy(dst[total:total+int(toRead)], buf[blkOff:blkOff+toRead])
		}
		total += int(toRead)
	}
	return total, nil
}

// WriteData writes src to inode ino at offset inside a data=ordered JBD2 transaction.
func (img *Image) WriteData(ino uint32, offset uint64, src []byte, now time.Time) (int, error) {
	if err := img.flushPinnedFreeIfNeeded(); err != nil {
		return 0, err
	}
	img.mu.Lock()
	if img.readOnly {
		img.mu.Unlock()
		return 0, linuxerr.EROFS
	}
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		return 0, err
	}
	var written int
	di, err := img.readInodeLocked(ino)
	if err == nil {
		written, err = img.writeDataLocked(di, offset, src, now)
	}
	needCommit, err := img.finishOpTxLocked(tx, err)
	img.mu.Unlock()
	if err != nil {
		return 0, err
	}
	if needCommit {
		if err := img.Commit(); err != nil {
			return 0, err
		}
	}
	return written, nil
}

// insertExtentRun merges a newly allocated contiguous run [lblock, lblock+got)
// -> [phys, phys+got) into sorted leaf extents slice.
func insertExtentRun(extents []extentLeaf, lblock uint32, phys uint64, got uint32) []extentLeaf {
	insertIdx := len(extents)
	for i, e := range extents {
		if lblock < e.logical {
			insertIdx = i
			break
		}
	}

	merged := false
	if insertIdx > 0 {
		prev := &extents[insertIdx-1]
		if !prev.isUnwritten() && prev.logical+prev.blockCount() == lblock &&
			prev.physStart+uint64(prev.blockCount()) == phys &&
			prev.blockCount()+got <= ExtentMaxInitLen {
			prev.len += uint16(got)
			merged = true
		}
	}
	if !merged && insertIdx < len(extents) {
		next := &extents[insertIdx]
		if !next.isUnwritten() && lblock+got == next.logical &&
			phys+uint64(got) == next.physStart &&
			next.blockCount()+got <= ExtentMaxInitLen {
			next.logical = lblock
			next.physStart = phys
			next.len += uint16(got)
			merged = true
		}
	}
	if !merged {
		newLeaf := extentLeaf{logical: lblock, len: uint16(got), physStart: phys}
		extents = append(extents, extentLeaf{})
		copy(extents[insertIdx+1:], extents[insertIdx:])
		extents[insertIdx] = newLeaf
	} else if insertIdx > 0 && insertIdx < len(extents) {
		prev := &extents[insertIdx-1]
		next := extents[insertIdx]
		if !prev.isUnwritten() && !next.isUnwritten() &&
			prev.logical+prev.blockCount() == next.logical &&
			prev.physStart+uint64(prev.blockCount()) == next.physStart &&
			prev.blockCount()+next.blockCount() <= ExtentMaxInitLen {
			prev.len += next.len
			extents = append(extents[:insertIdx], extents[insertIdx+1:]...)
		}
	}
	return extents
}

// lookupRunLocked returns the contiguous physical run starting at lblock, up to
// maxBlocks blocks. If found == false, runLen is the number of consecutive hole
// lookupRunLocked resolves a contiguous run of mapped, unwritten, or hole
// blocks starting at lblock up to maxBlocks, validating physical block bounds.
//
// +checklocks:img.mu
func (img *Image) lookupRunLocked(di *DiskInode, lblock, maxBlocks uint32) (physStart uint64, runLen uint32, found bool, unwritten bool, err error) {
	if maxBlocks == 0 {
		return 0, 0, false, false, nil
	}
	if !di.UsesExtents() {
		if lblock < 12 {
			phys := uint64(binary.LittleEndian.Uint32(di.Block[lblock*4:]))
			if phys == 0 {
				return 0, 1, false, false, nil
			}
			if phys >= img.sb.BlocksCount {
				return 0, 0, false, false, errCorrupt("direct block out of range")
			}
			return phys, 1, true, false, nil
		}
		return 0, 0, false, false, errInvalid("indirect block maps are not supported")
	}

	node := di.Block[:]
	var blkBuf []byte
	var expectedDepth uint16
	for level := 0; level <= maxExtentDepth; level++ {
		hdr, err := parseExtentHeader(node)
		if err != nil {
			return 0, 0, false, false, err
		}
		if level > 0 && hdr.depth != expectedDepth {
			return 0, 0, false, false, errCorrupt("extent child depth mismatch")
		}
		if hdr.depth == 0 {
			for i := uint16(0); i < hdr.entries; i++ {
				off := ExtentHeaderSize + int(i)*ExtentEntrySize
				leaf := parseExtentLeaf(node[off : off+ExtentEntrySize])
				cnt := leaf.blockCount()
				if cnt == 0 || uint64(leaf.logical)+uint64(cnt) > math.MaxUint32+1 {
					return 0, 0, false, false, errCorrupt("invalid extent leaf range")
				}
				if lblock >= leaf.logical && lblock < leaf.logical+cnt {
					avail := (leaf.logical + cnt) - lblock
					if avail > maxBlocks {
						avail = maxBlocks
					}
					if leaf.isUnwritten() {
						return 0, avail, false, true, nil
					}
					phys := leaf.physStart + uint64(lblock-leaf.logical)
					if phys < leaf.physStart || phys >= img.sb.BlocksCount || uint64(avail) > img.sb.BlocksCount-phys {
						return 0, 0, false, false, errCorrupt("extent physical block range out of bounds")
					}
					return phys, avail, true, false, nil
				}
				if lblock < leaf.logical {
					gap := leaf.logical - lblock
					if gap > maxBlocks {
						gap = maxBlocks
					}
					return 0, gap, false, false, nil
				}
			}
			return 0, maxBlocks, false, false, nil
		}

		if hdr.entries == 0 {
			return 0, maxBlocks, false, false, nil
		}
		var chosen *extentIdx
		for i := uint16(0); i < hdr.entries; i++ {
			off := ExtentHeaderSize + int(i)*ExtentEntrySize
			idx := parseExtentIdx(node[off : off+ExtentEntrySize])
			if idx.logical <= lblock {
				c := idx
				chosen = &c
			} else {
				// Cap hole length so we never skip past this subsequent sibling subtree.
				if gap := idx.logical - lblock; gap < maxBlocks {
					maxBlocks = gap
				}
				break
			}
		}
		if chosen == nil {
			return 0, maxBlocks, false, false, nil
		}
		if blkBuf == nil {
			blkBuf = make([]byte, img.sb.BlockSize)
		}
		if err := img.readMetaBlockLocked(chosen.leaf, blkBuf); err != nil {
			return 0, 0, false, false, err
		}
		if err := img.verifyExtentBlock(di, blkBuf); err != nil {
			return 0, 0, false, false, err
		}
		expectedDepth = hdr.depth - 1
		node = blkBuf
	}
	return 0, 0, false, false, errCorrupt("extent tree depth exceeds limit")
}

// +checklocks:img.mu
func (img *Image) writeDataLocked(di *DiskInode, offset uint64, src []byte, now time.Time) (int, error) {
	if len(src) == 0 {
		return 0, nil
	}
	bs := uint64(img.sb.BlockSize)
	maxBytes := uint64(math.MaxUint32) * bs
	if uint64(len(src)) > maxBytes || offset > maxBytes-uint64(len(src)) {
		return 0, linuxerr.EFBIG
	}
	startLBlock := uint32(offset / bs)
	endLBlock64 := (offset + uint64(len(src)) + bs - 1) / bs
	if endLBlock64 > math.MaxUint32 {
		return 0, linuxerr.EFBIG
	}
	endLBlock := uint32(endLBlock64)

	// Pre-allocate missing blocks in [startLBlock, endLBlock) in contiguous runs,
	// updating extents/bitmap/GDT/SB once per run.
	var extents []extentLeaf
	var leafBlk uint64
	extentsDirty := false

	for lb := startLBlock; lb < endLBlock; {
		_, runLen, found, unwritten, err := img.lookupRunLocked(di, lb, endLBlock-lb)
		if err != nil {
			return 0, err
		}
		if unwritten {
			return 0, linuxerr.EOPNOTSUPP
		}
		if found {
			lb += runLen
			continue
		}
		if !extentsDirty {
			extents, leafBlk, err = img.collectWritableExtentsLocked(di)
			if err != nil {
				return 0, err
			}
		}
		var hint uint64
		for _, e := range extents {
			if e.logical >= lb {
				break
			}
			if lb == e.logical+e.blockCount() && !e.isUnwritten() {
				hint = e.physStart + uint64(e.blockCount())
			}
		}
		partialFirst := lb == startLBlock && offset%bs != 0
		partialLast := lb+runLen == endLBlock && (offset+uint64(len(src)))%bs != 0
		phys, got, err := img.allocContiguousBlocksLocked(hint, runLen, false /* isMeta */, false /* zeroBlocks */)
		if err != nil {
			return 0, err
		}
		if partialFirst || (partialLast && lb+got == endLBlock) {
			zero := make([]byte, bs)
			if partialFirst {
				if err := img.writeDataBlockLocked(phys, zero); err != nil {
					return 0, err
				}
			}
			if partialLast && lb+got == endLBlock && (!partialFirst || got > 1) {
				if err := img.writeDataBlockLocked(phys+uint64(got-1), zero); err != nil {
					return 0, err
				}
			}
		}
		extents = insertExtentRun(extents, lb, phys, got)
		extentsDirty = true
		lb += got
	}

	if extentsDirty {
		totalBlocks, err := img.writeExtentsLocked(di, extents, leafBlk)
		if err != nil {
			return 0, err
		}
		di.SetDataBlockCount(totalBlocks, img.sb.BlockSize)
	}

	// Write payload directly to contiguous physical runs (one WriteAt per run).
	total := 0
	for total < len(src) {
		curOff := offset + uint64(total)
		lblock := uint32(curOff / bs)
		blkOff := curOff % bs
		remBytes := uint64(len(src) - total)

		if blkOff == 0 && remBytes >= bs {
			fullBlocks := uint32(remBytes / bs)
			phys, runLen, found, _, err := img.lookupRunLocked(di, lblock, fullBlocks)
			if err != nil || !found {
				return total, errCorrupt("allocated block missing during writeData")
			}
			chunk := int(uint64(runLen) * bs)
			if _, err := img.dev.WriteAt(src[total:total+chunk], int64(phys*bs)); err != nil {
				return total, err
			}
			if img.activeTx != nil {
				img.activeTx.wroteData = true
			}
			total += chunk
			continue
		}

		// Partial first or last block: read-modify-write.
		toWrite := bs - blkOff
		if remBytes < toWrite {
			toWrite = remBytes
		}
		phys, found, err := img.lookupBlockLocked(di, lblock)
		if err != nil || !found {
			return total, errCorrupt("allocated block missing during partial writeData")
		}
		buf := img.scratchBlk
		if err := img.readBlockRaw(phys, buf); err != nil {
			return total, err
		}
		copy(buf[blkOff:blkOff+toWrite], src[total:total+int(toWrite)])
		if err := img.writeDataBlockLocked(phys, buf); err != nil {
			return total, err
		}
		total += int(toWrite)
	}

	end := offset + uint64(total)
	if end > di.Size {
		di.Size = end
	}
	di.Mtime = now
	di.Ctime = now
	if err := img.writeInodeLocked(di); err != nil {
		return total, err
	}
	return total, nil
}

// Truncate resizes regular file inode ino to newSize inside a JBD2 transaction.
func (img *Image) Truncate(ino uint32, newSize uint64, now time.Time) error {
	if err := img.flushPinnedFreeIfNeeded(); err != nil {
		return err
	}
	img.mu.Lock()
	if img.readOnly {
		img.mu.Unlock()
		return linuxerr.EROFS
	}
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		return err
	}
	di, err := img.readInodeLocked(ino)
	if err == nil {
		err = img.truncateLocked(di, newSize, now)
	}
	needCommit, err := img.finishOpTxLocked(tx, err)
	img.mu.Unlock()
	if err != nil {
		return err
	}
	if needCommit {
		return img.Commit()
	}
	return nil
}

// +checklocks:img.mu
func (img *Image) truncateLocked(di *DiskInode, newSize uint64, now time.Time) error {
	bs := uint64(img.sb.BlockSize)
	maxBytes := uint64(math.MaxUint32) * bs
	if newSize > maxBytes {
		return linuxerr.EFBIG
	}
	if newSize < di.Size {
		keepBlocks := uint32((newSize + bs - 1) / bs)
		extents, leafBlk, err := img.collectWritableExtentsLocked(di)
		if err != nil {
			return err
		}

		var kept []extentLeaf
		for _, e := range extents {
			cnt := e.blockCount()
			if e.logical >= keepBlocks {
				if err := img.freeBlockRangeLocked(e.physStart, cnt, false /* isMeta */); err != nil {
					return err
				}
				continue
			}
			if e.logical+cnt > keepBlocks {
				newCnt := keepBlocks - e.logical
				if err := img.freeBlockRangeLocked(e.physStart+uint64(newCnt), cnt-newCnt, false /* isMeta */); err != nil {
					return err
				}
				if e.isUnwritten() {
					e.len = uint16(newCnt) + ExtentMaxInitLen
				} else {
					e.len = uint16(newCnt)
				}
			}
			kept = append(kept, e)
		}

		totalBlocks, err := img.writeExtentsLocked(di, kept, leafBlk)
		if err != nil {
			return err
		}
		di.SetDataBlockCount(totalBlocks, img.sb.BlockSize)

		if rem := newSize % bs; rem != 0 {
			lastLBlock := uint32(newSize / bs)
			phys, ok, err := img.lookupBlockLocked(di, lastLBlock)
			if err != nil {
				return err
			}
			if ok {
				buf := make([]byte, bs)
				if err := img.readBlockRaw(phys, buf); err != nil {
					return err
				}
				clear(buf[rem:])
				if err := img.writeDataBlockLocked(phys, buf); err != nil {
					return err
				}
			}
		}
	}

	di.Size = newSize
	di.Mtime = now
	di.Ctime = now
	return img.writeInodeLocked(di)
}

// +checklocks:img.mu
func (img *Image) freeInodeBlocksLocked(di *DiskInode) error {
	if di.FileACL != 0 {
		return errInvalid("freeing inode with external xattr block (i_file_acl) is not supported")
	}
	if !di.UsesExtents() {
		return nil
	}
	return img.freeExtentSubtreeLocked(di, di.Block[:], di.IsDir(), -1)
}

// +checklocks:img.mu
func (img *Image) freeExtentSubtreeLocked(di *DiskInode, node []byte, leafIsMeta bool, expectedDepth int) error {
	hdr, err := parseExtentHeader(node)
	if err != nil {
		return err
	}
	if expectedDepth >= 0 && int(hdr.depth) != expectedDepth {
		return errCorrupt("extent child depth mismatch during free")
	}
	if hdr.depth == 0 {
		for i := uint16(0); i < hdr.entries; i++ {
			off := ExtentHeaderSize + int(i)*ExtentEntrySize
			leaf := parseExtentLeaf(node[off : off+ExtentEntrySize])
			if err := img.freeBlockRangeLocked(leaf.physStart, leaf.blockCount(), leafIsMeta); err != nil {
				return err
			}
		}
		return nil
	}
	buf := make([]byte, img.sb.BlockSize)
	for i := uint16(0); i < hdr.entries; i++ {
		off := ExtentHeaderSize + int(i)*ExtentEntrySize
		idx := parseExtentIdx(node[off : off+ExtentEntrySize])
		if err := img.readMetaBlockLocked(idx.leaf, buf); err != nil {
			return err
		}
		if err := img.verifyExtentBlock(di, buf); err != nil {
			return err
		}
		if err := img.freeExtentSubtreeLocked(di, buf, leafIsMeta, int(hdr.depth)-1); err != nil {
			return err
		}
		if err := img.freeBlockLocked(idx.leaf, true /* isMeta */); err != nil {
			return err
		}
	}
	return nil
}
