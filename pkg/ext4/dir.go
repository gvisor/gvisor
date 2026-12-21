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
	"time"

	ext4abi "gvisor.dev/gvisor/pkg/abi/ext4"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// DirEntry represents a parsed linear ext4 directory entry.
type DirEntry struct {
	Ino      uint32
	Name     string
	FileType uint8
	// Offset is the entry's stable byte offset within the directory (lblock*bs + off).
	Offset uint64
}

// +checklocks:img.mu
func (img *Image) incDirLinksLocked(dir *DiskInode) error {
	if dir.LinksCount == 1 && img.sb.FeatureROCompat&ext4abi.ROCompatDirNlink != 0 {
		// Directory already overflowed link count under DIR_NLINK; stays pinned at 1.
		return nil
	}
	if dir.LinksCount >= ext4abi.DirMaxLinks {
		if img.sb.FeatureROCompat&ext4abi.ROCompatDirNlink != 0 {
			dir.LinksCount = 1
			return nil
		}
		return linuxerr.EMLINK
	}
	dir.LinksCount++
	return nil
}

// +checklocks:img.mu
func (img *Image) decDirLinksLocked(dir *DiskInode) {
	if dir.LinksCount == 1 && img.sb.FeatureROCompat&ext4abi.ROCompatDirNlink != 0 {
		// Saturated directory link count remains 1 until the directory is removed.
		return
	}
	if dir.LinksCount > 0 {
		dir.LinksCount--
	}
}

// +checklocks:img.mu
func (img *Image) dirUsableBlockSize() int {
	bs := int(img.sb.BlockSize)
	if img.sb.HasMetadataCsum() {
		return bs - ext4abi.DirEntryTailSize
	}
	return bs
}

// +checklocks:img.mu
func (img *Image) stampDirBlock(dir *DiskInode, blkBuf []byte) {
	if !img.sb.HasMetadataCsum() {
		return
	}
	tailOff := len(blkBuf) - ext4abi.DirEntryTailSize
	tail := ext4abi.DirEntryTail{
		RecLen:     ext4abi.DirEntryTailSize,
		ReservedFT: ext4abi.FTChecksum,
		Checksum:   dirBlockChecksum(img.sb, dir.Ino, dir.Generation, blkBuf),
	}
	tail.MarshalBytes(blkBuf[tailOff:])
}

// +checklocks:img.mu
func (img *Image) initEmptyDirBlock(dir *DiskInode, blkBuf []byte) {
	clear(blkBuf)
	usable := img.dirUsableBlockSize()
	binary.LittleEndian.PutUint32(blkBuf[0:4], 0)
	binary.LittleEndian.PutUint16(blkBuf[4:6], encodeRecLen(usable))
	img.stampDirBlock(dir, blkBuf)
}

type dirBlockRecord struct {
	off     int
	ino     uint32
	recLen  int
	nameLen int
	ft      uint8
}

type dirBlockIter struct {
	buf    []byte
	bs     int
	usable int
	off    int
}

func (it *dirBlockIter) next() (dirBlockRecord, bool, error) {
	if it.off+8 > it.usable {
		return dirBlockRecord{}, false, nil
	}
	off := it.off
	ino := binary.LittleEndian.Uint32(it.buf[off : off+4])
	recLen := decodeRecLen(binary.LittleEndian.Uint16(it.buf[off+4 : off+6]))
	nameLen := int(it.buf[off+6])
	ft := it.buf[off+7]
	if recLen < 8 || recLen%4 != 0 || off+recLen > it.bs {
		return dirBlockRecord{}, false, errCorrupt("invalid directory entry rec_len")
	}
	if ino == 0 && ft == ext4abi.FTChecksum && recLen == ext4abi.DirEntryTailSize {
		return dirBlockRecord{}, false, nil
	}
	if off+recLen > it.usable {
		return dirBlockRecord{}, false, errCorrupt("directory entry overlaps checksum tail")
	}
	if ino != 0 && 8+nameLen > recLen {
		return dirBlockRecord{}, false, errCorrupt("directory entry name_len exceeds rec_len")
	}
	it.off = off + recLen
	return dirBlockRecord{
		off:     off,
		ino:     ino,
		recLen:  recLen,
		nameLen: nameLen,
		ft:      ft,
	}, true, nil
}

// lookupInBlock scans a single linear directory block for name.
func lookupInBlock(buf []byte, lblock uint32, bs int, name string) (DirEntry, bool, error) {
	it := dirBlockIter{buf: buf, bs: bs, usable: bs}
	for {
		rec, ok, err := it.next()
		if err != nil {
			return DirEntry{}, false, err
		}
		if !ok {
			return DirEntry{}, false, nil
		}
		if rec.ino != 0 && rec.nameLen == len(name) && string(buf[rec.off+8:rec.off+8+rec.nameLen]) == name {
			return DirEntry{
				Ino:      rec.ino,
				Name:     name,
				FileType: rec.ft,
				Offset:   uint64(lblock)*uint64(bs) + uint64(rec.off),
			}, true, nil
		}
	}
}

// tryInsertDirEntryInBlock attempts to insert (childIno, name, fileType) into
// an existing directory leaf block buffer by reusing deleted space or slack.
func tryInsertDirEntryInBlock(buf []byte, bs, usable int, childIno uint32, name string, fileType uint8) (bool, error) {
	needed := dirEntryMinRecLen(len(name))
	it := dirBlockIter{buf: buf, bs: bs, usable: usable}
	for {
		rec, ok, err := it.next()
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
		if rec.ino == 0 && rec.recLen >= needed {
			writeDirEntry(buf[rec.off:], childIno, rec.recLen, name, fileType)
			return true, nil
		}
		if rec.ino != 0 {
			actualLen := dirEntryMinRecLen(rec.nameLen)
			slack := rec.recLen - actualLen
			if slack >= needed {
				binary.LittleEndian.PutUint16(buf[rec.off+4:rec.off+6], encodeRecLen(actualLen))
				writeDirEntry(buf[rec.off+actualLen:], childIno, slack, name, fileType)
				return true, nil
			}
		}
	}
}

func removeDirEntryFromBlock(buf []byte, lblock uint32, bs, usable int, name string) (DirEntry, bool, error) {
	prevOff := -1
	it := dirBlockIter{buf: buf, bs: bs, usable: usable}
	for {
		rec, ok, err := it.next()
		if err != nil {
			return DirEntry{}, false, err
		}
		if !ok {
			return DirEntry{}, false, nil
		}
		if rec.ino != 0 && rec.nameLen == len(name) && string(buf[rec.off+8:rec.off+8+rec.nameLen]) == name {
			removed := DirEntry{Ino: rec.ino, Name: name, FileType: rec.ft, Offset: uint64(lblock)*uint64(bs) + uint64(rec.off)}
			if prevOff >= 0 {
				prevRecLen := decodeRecLen(binary.LittleEndian.Uint16(buf[prevOff+4 : prevOff+6]))
				binary.LittleEndian.PutUint16(buf[prevOff+4:prevOff+6], encodeRecLen(prevRecLen+rec.recLen))
			} else {
				binary.LittleEndian.PutUint32(buf[rec.off:rec.off+4], 0)
				buf[rec.off+6] = 0
				buf[rec.off+7] = 0
			}
			return removed, true, nil
		}
		prevOff = rec.off
	}
}

func updateDirEntryInBlock(buf []byte, bs, usable int, name string, newIno uint32, newFileType uint8) (bool, error) {
	it := dirBlockIter{buf: buf, bs: bs, usable: usable}
	for {
		rec, ok, err := it.next()
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
		if rec.ino != 0 && rec.nameLen == len(name) && string(buf[rec.off+8:rec.off+8+rec.nameLen]) == name {
			binary.LittleEndian.PutUint32(buf[rec.off:rec.off+4], newIno)
			buf[rec.off+7] = newFileType
			return true, nil
		}
	}
}

// ReadDir returns all active directory entries in dirIno.
func (img *Image) ReadDir(dirIno uint32) ([]DirEntry, error) {
	img.mu.RLock()
	defer img.mu.RUnlock()
	dir, err := img.readInodeLocked(dirIno)
	if err != nil {
		return nil, err
	}
	if !dir.IsDir() {
		return nil, linuxerr.ENOTDIR
	}
	return img.readDirLocked(dir)
}

// +checklocksread:img.mu
func (img *Image) readDirLocked(dir *DiskInode) ([]DirEntry, error) {
	bs := int(img.sb.BlockSize)
	numBlocks := uint32((dir.Size + uint64(bs) - 1) / uint64(bs))
	bp := img.getBlockBuf()
	defer img.putBlockBuf(bp)
	buf := *bp
	var entries []DirEntry

	for lblock := uint32(0); lblock < numBlocks; lblock++ {
		phys, ok, err := img.lookupBlockLocked(dir, lblock)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if err := img.readMetaBlockLocked(phys, buf); err != nil {
			return nil, err
		}
		it := dirBlockIter{buf: buf, bs: bs, usable: bs}
		for {
			rec, ok, err := it.next()
			if err != nil {
				return nil, err
			}
			if !ok {
				break
			}
			if rec.ino != 0 {
				entries = append(entries, DirEntry{
					Ino:      rec.ino,
					Name:     string(buf[rec.off+8 : rec.off+8+rec.nameLen]),
					FileType: rec.ft,
					Offset:   uint64(lblock)*uint64(bs) + uint64(rec.off),
				})
			}
		}
	}
	return entries, nil
}

// Lookup searches dirIno for a direct child named name.
func (img *Image) Lookup(dirIno uint32, name string) (DirEntry, error) {
	img.mu.RLock()
	defer img.mu.RUnlock()
	dir, err := img.readInodeLocked(dirIno)
	if err != nil {
		return DirEntry{}, err
	}
	if !dir.IsDir() {
		return DirEntry{}, linuxerr.ENOTDIR
	}
	return img.lookupInDirLocked(dir, name)
}

// +checklocksread:img.mu
func (img *Image) lookupInDirLocked(dir *DiskInode, name string) (DirEntry, error) {
	if dir.Flags&ext4abi.InodeIndexFl != 0 {
		return img.htreeLookupLocked(dir, name)
	}
	bs := int(img.sb.BlockSize)
	numBlocks := uint32((dir.Size + uint64(bs) - 1) / uint64(bs))
	bp := img.getBlockBuf()
	defer img.putBlockBuf(bp)
	buf := *bp

	for lblock := uint32(0); lblock < numBlocks; lblock++ {
		phys, ok, err := img.lookupBlockLocked(dir, lblock)
		if err != nil {
			return DirEntry{}, err
		}
		if !ok {
			continue
		}
		if err := img.readMetaBlockLocked(phys, buf); err != nil {
			return DirEntry{}, err
		}
		ent, found, err := lookupInBlock(buf, lblock, bs, name)
		if err != nil {
			return DirEntry{}, err
		}
		if found {
			return ent, nil
		}
	}
	return DirEntry{}, linuxerr.ENOENT
}

// +checklocks:img.mu
func (img *Image) addDirEntryLocked(dir *DiskInode, name string, childIno uint32, fileType uint8, now time.Time) error {
	if len(name) == 0 || len(name) > ext4abi.MaxNameLen {
		return linuxerr.ENAMETOOLONG
	}
	if dir.Flags&ext4abi.InodeIndexFl != 0 {
		return img.htreeAddEntryLocked(dir, name, childIno, fileType, now)
	}

	bs := int(img.sb.BlockSize)
	usable := img.dirUsableBlockSize()
	numBlocks := uint32((dir.Size + uint64(bs) - 1) / uint64(bs))
	buf := make([]byte, bs)
	var blk0Phys uint64

	for lblock := uint32(0); lblock < numBlocks; lblock++ {
		phys, ok, err := img.lookupBlockLocked(dir, lblock)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if lblock == 0 {
			blk0Phys = phys
		}
		if err := img.readMetaBlockLocked(phys, buf); err != nil {
			return err
		}
		inserted, err := tryInsertDirEntryInBlock(buf, bs, usable, childIno, name, fileType)
		if err != nil {
			return err
		}
		if inserted {
			img.stampDirBlock(dir, buf)
			if err := img.writeMetaBlockLocked(phys, buf); err != nil {
				return err
			}
			dir.Mtime = now
			dir.Ctime = now
			return img.writeInodeLocked(dir)
		}
	}

	// Promote single-block linear directories to HTree (dir_index) when block 0 fills.
	if numBlocks == 1 && blk0Phys != 0 && img.sb.FeatureCompat&ext4abi.CompatDirIndex != 0 {
		if err := img.convertDirToHTreeLocked(dir, blk0Phys, buf, now); err != nil {
			return err
		}
		return img.htreeAddEntryLocked(dir, name, childIno, fileType, now)
	}

	phys, err := img.ensureBlockLocked(dir, numBlocks, true /* isMeta */)
	if err != nil {
		return err
	}
	img.initEmptyDirBlock(dir, buf)
	writeDirEntry(buf[0:], childIno, usable, name, fileType)
	img.stampDirBlock(dir, buf)
	if err := img.writeMetaBlockLocked(phys, buf); err != nil {
		return err
	}
	dir.Size = uint64(numBlocks+1) * uint64(bs)
	dir.Mtime = now
	dir.Ctime = now
	return img.writeInodeLocked(dir)
}

// +checklocks:img.mu
func (img *Image) removeDirEntryLocked(dir *DiskInode, name string, now time.Time) (DirEntry, error) {
	if dir.Flags&ext4abi.InodeIndexFl != 0 {
		return img.htreeRemoveEntryLocked(dir, name, now)
	}

	bs := int(img.sb.BlockSize)
	usable := img.dirUsableBlockSize()
	numBlocks := uint32((dir.Size + uint64(bs) - 1) / uint64(bs))
	buf := make([]byte, bs)

	for lblock := uint32(0); lblock < numBlocks; lblock++ {
		phys, ok, err := img.lookupBlockLocked(dir, lblock)
		if err != nil {
			return DirEntry{}, err
		}
		if !ok {
			continue
		}
		if err := img.readMetaBlockLocked(phys, buf); err != nil {
			return DirEntry{}, err
		}
		removed, found, err := removeDirEntryFromBlock(buf, lblock, bs, usable, name)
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
	return DirEntry{}, linuxerr.ENOENT
}

// +checklocks:img.mu
func (img *Image) updateDirEntryLocked(dir *DiskInode, name string, newIno uint32, newFileType uint8, now time.Time) error {
	if dir.Flags&ext4abi.InodeIndexFl != 0 {
		return img.htreeUpdateEntryLocked(dir, name, newIno, newFileType, now)
	}
	bs := int(img.sb.BlockSize)
	usable := img.dirUsableBlockSize()
	numBlocks := uint32((dir.Size + uint64(bs) - 1) / uint64(bs))
	buf := make([]byte, bs)

	for lblock := uint32(0); lblock < numBlocks; lblock++ {
		phys, ok, err := img.lookupBlockLocked(dir, lblock)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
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
	return linuxerr.ENOENT
}

// CreateRegularFile creates a new regular file in parentIno inside a JBD2
