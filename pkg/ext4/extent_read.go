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
	"io"
	"math"

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// +checklocks:img.mu
func (img *Image) maxBlockExtents() uint16 {
	avail := int(img.sb.BlockSize) - ext4abi.ExtentHeaderSize
	if img.sb.HasMetadataCsum() {
		avail -= ext4abi.ExtentTailSize
	}
	return uint16(avail / ext4abi.ExtentEntrySize)
}

// +checklocks:img.mu
func (img *Image) stampExtentBlock(di *DiskInode, blkBuf []byte) {
	if img.sb.HasMetadataCsum() {
		csum := extentBlockChecksum(img.sb, di.Ino, di.Generation, blkBuf)
		binary.LittleEndian.PutUint32(blkBuf[len(blkBuf)-ext4abi.ExtentTailSize:], csum)
	}
}

// +checklocksread:img.mu
func (img *Image) verifyExtentBlock(di *DiskInode, blkBuf []byte) error {
	if img.sb.HasMetadataCsum() {
		got := binary.LittleEndian.Uint32(blkBuf[len(blkBuf)-ext4abi.ExtentTailSize:])
		want := extentBlockChecksum(img.sb, di.Ino, di.Generation, blkBuf)
		if got != want {
			return errCorrupt("extent block checksum mismatch")
		}
	}
	return nil
}

// lookupBlockLocked maps logical block lblock of di to its physical block.
//
// +checklocksread:img.mu
func (img *Image) lookupBlockLocked(di *DiskInode, lblock uint32) (uint64, bool, error) {
	phys, _, found, _, err := img.lookupRunLocked(di, lblock, 1)
	return phys, found, err
}

// ReadData reads up to len(dst) bytes from inode ino starting at offset.
func (img *Image) ReadData(ino uint32, offset uint64, dst []byte) (int, error) {
	img.mu.RLock()
	defer img.mu.RUnlock()
	di, err := img.readInodeLocked(ino)
	if err != nil {
		return 0, err
	}
	if di.IsDir() {
		return 0, linuxerr.EISDIR
	}
	if !di.IsRegular() {
		return 0, linuxerr.EINVAL
	}
	return img.readDataLocked(di, offset, dst)
}

// +checklocksread:img.mu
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
			bp := img.getBlockBuf()
			buf := *bp
			err := img.readBlockRaw(phys, buf)
			if err == nil {
				copy(dst[total:total+int(toRead)], buf[blkOff:blkOff+toRead])
			}
			img.putBlockBuf(bp)
			if err != nil {
				return total, err
			}
		}
		total += int(toRead)
	}
	return total, nil
}

// WriteData writes src to inode ino at offset inside a data=ordered JBD2 transaction.

// +checklocksread:img.mu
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
	var blkBufPtr *[]byte
	defer img.putBlockBufPtr(&blkBufPtr)
	var expectedDepth uint16
	for level := 0; level <= ext4abi.MaxExtentDepth; level++ {
		hdr, err := parseExtentHeader(node)
		if err != nil {
			return 0, 0, false, false, err
		}
		if level > 0 && hdr.depth != expectedDepth {
			return 0, 0, false, false, errCorrupt("extent child depth mismatch")
		}
		if hdr.depth == 0 {
			for i := uint16(0); i < hdr.entries; i++ {
				off := ext4abi.ExtentHeaderSize + int(i)*ext4abi.ExtentEntrySize
				leaf := parseExtentLeaf(node[off : off+ext4abi.ExtentEntrySize])
				cnt := leaf.blockCount()
				if cnt == 0 || uint64(leaf.logical)+uint64(cnt) > math.MaxUint32+1 {
					return 0, 0, false, false, errCorrupt("invalid extent leaf range")
				}
				if lblock >= leaf.logical && lblock < leaf.logical+cnt {
					avail := (leaf.logical + cnt) - lblock
					if avail > maxBlocks {
						avail = maxBlocks
					}
					phys := leaf.physStart + uint64(lblock-leaf.logical)
					if phys < leaf.physStart || phys >= img.sb.BlocksCount || uint64(avail) > img.sb.BlocksCount-phys {
						return 0, 0, false, false, errCorrupt("extent physical block range out of bounds")
					}
					if leaf.isUnwritten() {
						return phys, avail, false, true, nil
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
			off := ext4abi.ExtentHeaderSize + int(i)*ext4abi.ExtentEntrySize
			idx := parseExtentIdx(node[off : off+ext4abi.ExtentEntrySize])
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
		if blkBufPtr == nil {
			blkBufPtr = img.getBlockBuf()
		}
		blkBuf := *blkBufPtr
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

func (img *Image) putBlockBufPtr(p **[]byte) {
	if *p != nil {
		img.putBlockBuf(*p)
	}
}
