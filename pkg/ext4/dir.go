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

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// DirEntry represents a parsed linear ext4 directory entry.
type DirEntry struct {
	Ino      uint32
	Name     string
	FileType uint8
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

func (img *Image) dirUsableBlockSize() int {
	bs := int(img.sb.BlockSize)
	if img.sb.HasMetadataCsum() {
		return bs - DirEntryTailSize
	}
	return bs
}

func (img *Image) stampDirBlock(dir *DiskInode, blkBuf []byte) {
	if !img.sb.HasMetadataCsum() {
		return
	}
	tailOff := len(blkBuf) - DirEntryTailSize
	le := binary.LittleEndian
	le.PutUint32(blkBuf[tailOff+0:], 0)
	le.PutUint16(blkBuf[tailOff+4:], DirEntryTailSize)
	blkBuf[tailOff+6] = 0
	blkBuf[tailOff+7] = FTChecksum
	csum := dirBlockChecksum(img.sb, dir.Ino, dir.Generation, blkBuf)
	le.PutUint32(blkBuf[tailOff+8:], csum)
}

func (img *Image) initEmptyDirBlock(dir *DiskInode, blkBuf []byte) {
	clear(blkBuf)
	usable := img.dirUsableBlockSize()
	binary.LittleEndian.PutUint32(blkBuf[0:4], 0)
	binary.LittleEndian.PutUint16(blkBuf[4:6], encodeRecLen(usable))
	img.stampDirBlock(dir, blkBuf)
}

// ReadDir returns all active directory entries in dirIno.
func (img *Image) ReadDir(dirIno uint32) ([]DirEntry, error) {
	img.mu.Lock()
	defer img.mu.Unlock()
	dir, err := img.readInodeLocked(dirIno)
	if err != nil {
		return nil, err
	}
	if !dir.IsDir() {
		return nil, linuxerr.ENOTDIR
	}
	return img.readDirLocked(dir)
}

func (img *Image) readDirLocked(dir *DiskInode) ([]DirEntry, error) {
	bs := int(img.sb.BlockSize)
	numBlocks := uint32((dir.Size + uint64(bs) - 1) / uint64(bs))
	buf := make([]byte, bs)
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
		off := 0
		for off+8 <= bs {
			ino := binary.LittleEndian.Uint32(buf[off : off+4])
			recLen := decodeRecLen(binary.LittleEndian.Uint16(buf[off+4 : off+6]))
			nameLen := int(buf[off+6])
			ft := buf[off+7]
			if recLen < 8 || off+recLen > bs {
				return nil, errCorrupt("invalid directory entry rec_len")
			}
			if ino == 0 && ft == FTChecksum && recLen == DirEntryTailSize {
				break
			}
			if ino != 0 {
				if 8+nameLen > recLen {
					return nil, errCorrupt("directory entry name_len exceeds rec_len")
				}
				entries = append(entries, DirEntry{
					Ino:      ino,
					Name:     string(buf[off+8 : off+8+nameLen]),
					FileType: ft,
				})
			}
			off += recLen
		}
	}
	return entries, nil
}

// Lookup searches dirIno for a direct child named name.
func (img *Image) Lookup(dirIno uint32, name string) (DirEntry, error) {
	img.mu.Lock()
	defer img.mu.Unlock()
	dir, err := img.readInodeLocked(dirIno)
	if err != nil {
		return DirEntry{}, err
	}
	if !dir.IsDir() {
		return DirEntry{}, linuxerr.ENOTDIR
	}
	return img.lookupInDirLocked(dir, name)
}

func (img *Image) lookupInDirLocked(dir *DiskInode, name string) (DirEntry, error) {
	entries, err := img.readDirLocked(dir)
	if err != nil {
		return DirEntry{}, err
	}
	for _, e := range entries {
		if e.Name == name {
			return e, nil
		}
	}
	return DirEntry{}, linuxerr.ENOENT
}

func (img *Image) addDirEntryLocked(dir *DiskInode, name string, childIno uint32, fileType uint8, now time.Time) error {
	if len(name) == 0 || len(name) > MaxNameLen {
		return linuxerr.ENAMETOOLONG
	}
	if dir.Flags&InodeIndexFl != 0 {
		return errInvalid("mutating HTree-indexed directory (EXT4_INDEX_FL) not supported in spike")
	}

	bs := int(img.sb.BlockSize)
	usable := img.dirUsableBlockSize()
	needed := dirEntryMinRecLen(len(name))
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

		off := 0
		for off+8 <= usable {
			ino := binary.LittleEndian.Uint32(buf[off : off+4])
			recLen := decodeRecLen(binary.LittleEndian.Uint16(buf[off+4 : off+6]))
			nameLen := int(buf[off+6])
			ft := buf[off+7]
			if recLen < 8 || off+recLen > bs {
				return errCorrupt("invalid directory entry rec_len")
			}
			if ino == 0 && ft == FTChecksum && recLen == DirEntryTailSize {
				break
			}

			if ino == 0 && recLen >= needed {
				writeDirEntry(buf[off:], childIno, recLen, name, fileType)
				img.stampDirBlock(dir, buf)
				if err := img.writeMetaBlockLocked(phys, buf); err != nil {
					return err
				}
				dir.Mtime = now
				dir.Ctime = now
				return img.writeInodeLocked(dir)
			}

			if ino != 0 {
				actualLen := dirEntryMinRecLen(nameLen)
				slack := recLen - actualLen
				if slack >= needed {
					binary.LittleEndian.PutUint16(buf[off+4:off+6], encodeRecLen(actualLen))
					writeDirEntry(buf[off+actualLen:], childIno, slack, name, fileType)
					img.stampDirBlock(dir, buf)
					if err := img.writeMetaBlockLocked(phys, buf); err != nil {
						return err
					}
					dir.Mtime = now
					dir.Ctime = now
					return img.writeInodeLocked(dir)
				}
			}
			off += recLen
		}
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

func writeDirEntry(dst []byte, ino uint32, recLen int, name string, fileType uint8) {
	binary.LittleEndian.PutUint32(dst[0:4], ino)
	binary.LittleEndian.PutUint16(dst[4:6], encodeRecLen(recLen))
	dst[6] = uint8(len(name))
	dst[7] = fileType
	copy(dst[8:], name)
	clear(dst[8+len(name) : align4(8+len(name))])
}

func (img *Image) removeDirEntryLocked(dir *DiskInode, name string, now time.Time) (DirEntry, error) {
	if dir.Flags&InodeIndexFl != 0 {
		return DirEntry{}, errInvalid("mutating HTree-indexed directory (EXT4_INDEX_FL) not supported in spike")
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

		prevOff := -1
		off := 0
		for off+8 <= usable {
			ino := binary.LittleEndian.Uint32(buf[off : off+4])
			recLen := decodeRecLen(binary.LittleEndian.Uint16(buf[off+4 : off+6]))
			nameLen := int(buf[off+6])
			ft := buf[off+7]
			if recLen < 8 || off+recLen > bs {
				return DirEntry{}, errCorrupt("invalid directory entry rec_len")
			}
			if ino == 0 && ft == FTChecksum && recLen == DirEntryTailSize {
				break
			}
			if ino != 0 && string(buf[off+8:off+8+nameLen]) == name {
				removed := DirEntry{Ino: ino, Name: name, FileType: ft}
				if prevOff >= 0 {
					prevRecLen := decodeRecLen(binary.LittleEndian.Uint16(buf[prevOff+4 : prevOff+6]))
					binary.LittleEndian.PutUint16(buf[prevOff+4:prevOff+6], encodeRecLen(prevRecLen+recLen))
				} else {
					binary.LittleEndian.PutUint32(buf[off:off+4], 0)
					buf[off+6] = 0
					buf[off+7] = 0
				}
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
			prevOff = off
			off += recLen
		}
	}
	return DirEntry{}, linuxerr.ENOENT
}

func (img *Image) updateDirEntryLocked(dir *DiskInode, name string, newIno uint32, newFileType uint8, now time.Time) error {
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
		off := 0
		for off+8 <= usable {
			ino := binary.LittleEndian.Uint32(buf[off : off+4])
			recLen := decodeRecLen(binary.LittleEndian.Uint16(buf[off+4 : off+6]))
			nameLen := int(buf[off+6])
			ft := buf[off+7]
			if recLen < 8 || off+recLen > bs {
				return errCorrupt("invalid directory entry rec_len")
			}
			if ino == 0 && ft == FTChecksum && recLen == DirEntryTailSize {
				break
			}
			if ino != 0 && string(buf[off+8:off+8+nameLen]) == name {
				binary.LittleEndian.PutUint32(buf[off:off+4], newIno)
				buf[off+7] = newFileType
				img.stampDirBlock(dir, buf)
				if err := img.writeMetaBlockLocked(phys, buf); err != nil {
					return err
				}
				dir.Mtime = now
				dir.Ctime = now
				return img.writeInodeLocked(dir)
			}
			off += recLen
		}
	}
	return linuxerr.ENOENT
}

// CreateRegularFile creates a new regular file in parentIno inside a JBD2 transaction.
func (img *Image) CreateRegularFile(parentIno uint32, name string, mode uint16, uid, gid uint32, now time.Time) (*DiskInode, error) {
	img.mu.Lock()
	defer img.mu.Unlock()
	if img.readOnly {
		return nil, linuxerr.EROFS
	}
	var child *DiskInode
	err := img.withTxLocked(func() error {
		parent, err := img.readInodeLocked(parentIno)
		if err != nil {
			return err
		}
		if !parent.IsDir() {
			return linuxerr.ENOTDIR
		}
		if _, err := img.lookupInDirLocked(parent, name); err == nil {
			return linuxerr.EEXIST
		}
		child, err = img.allocInodeLocked(linux.S_IFREG|(mode&07777), uid, gid, false, now)
		if err != nil {
			return err
		}
		return img.addDirEntryLocked(parent, name, child.Ino, FTRegFile, now)
	})
	if err != nil {
		return nil, err
	}
	return child, nil
}

// CreateDir creates a new subdirectory in parentIno inside a JBD2 transaction.
func (img *Image) CreateDir(parentIno uint32, name string, mode uint16, uid, gid uint32, now time.Time) (*DiskInode, error) {
	img.mu.Lock()
	defer img.mu.Unlock()
	if img.readOnly {
		return nil, linuxerr.EROFS
	}
	var child *DiskInode
	err := img.withTxLocked(func() error {
		parent, err := img.readInodeLocked(parentIno)
		if err != nil {
			return err
		}
		if !parent.IsDir() {
			return linuxerr.ENOTDIR
		}
		if _, err := img.lookupInDirLocked(parent, name); err == nil {
			return linuxerr.EEXIST
		}

		child, err = img.allocInodeLocked(linux.S_IFDIR|(mode&07777), uid, gid, true, now)
		if err != nil {
			return err
		}
		child.LinksCount = 2

		phys, err := img.ensureBlockLocked(child, 0, true /* isMeta */)
		if err != nil {
			return err
		}
		bs := int(img.sb.BlockSize)
		usable := img.dirUsableBlockSize()
		buf := make([]byte, bs)
		dotLen := dirEntryMinRecLen(1)
		writeDirEntry(buf[0:], child.Ino, dotLen, ".", FTDir)
		writeDirEntry(buf[dotLen:], parent.Ino, usable-dotLen, "..", FTDir)
		img.stampDirBlock(child, buf)
		if err := img.writeMetaBlockLocked(phys, buf); err != nil {
			return err
		}
		child.Size = uint64(bs)
		if err := img.writeInodeLocked(child); err != nil {
			return err
		}

		if err := img.addDirEntryLocked(parent, name, child.Ino, FTDir, now); err != nil {
			return err
		}
		parent.LinksCount++
		parent.Mtime = now
		parent.Ctime = now
		return img.writeInodeLocked(parent)
	})
	if err != nil {
		return nil, err
	}
	return child, nil
}

// CreateSymlink creates a symbolic link in parentIno inside a JBD2 transaction.
func (img *Image) CreateSymlink(parentIno uint32, name, target string, uid, gid uint32, now time.Time) (*DiskInode, error) {
	img.mu.Lock()
	defer img.mu.Unlock()
	if img.readOnly {
		return nil, linuxerr.EROFS
	}
	var child *DiskInode
	err := img.withTxLocked(func() error {
		parent, err := img.readInodeLocked(parentIno)
		if err != nil {
			return err
		}
		if !parent.IsDir() {
			return linuxerr.ENOTDIR
		}
		if _, err := img.lookupInDirLocked(parent, name); err == nil {
			return linuxerr.EEXIST
		}

		child, err = img.allocInodeLocked(linux.S_IFLNK|0777, uid, gid, false, now)
		if err != nil {
			return err
		}
		if len(target) <= FastSymlinkMaxLen {
			child.Flags &^= InodeExtentsFl
			clear(child.Block[:])
			copy(child.Block[:], target)
			child.Size = uint64(len(target))
			child.Blocks = 0
			if err := img.writeInodeLocked(child); err != nil {
				return err
			}
		} else {
			child.Flags |= InodeExtentsFl
			initEmptyExtentHeader(child.Block[:], ExtentMaxInodeItems)
			if _, err := img.writeDataLocked(child, 0, []byte(target), now); err != nil {
				return err
			}
		}
		return img.addDirEntryLocked(parent, name, child.Ino, FTSymlink, now)
	})
	if err != nil {
		return nil, err
	}
	return child, nil
}

// Readlink returns the target of a symbolic link inode.
func (img *Image) Readlink(ino uint32) (string, error) {
	img.mu.Lock()
	defer img.mu.Unlock()
	di, err := img.readInodeLocked(ino)
	if err != nil {
		return "", err
	}
	if !di.IsSymlink() {
		return "", linuxerr.EINVAL
	}
	if !di.UsesExtents() && di.Blocks == 0 && di.Size <= FastSymlinkMaxLen {
		return string(di.Block[:di.Size]), nil
	}
	buf := make([]byte, di.Size)
	n, err := img.readDataLocked(di, 0, buf)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

// Link creates a hard link to targetIno inside parentIno inside a JBD2 transaction.
func (img *Image) Link(parentIno uint32, name string, targetIno uint32, now time.Time) error {
	img.mu.Lock()
	defer img.mu.Unlock()
	if img.readOnly {
		return linuxerr.EROFS
	}
	return img.withTxLocked(func() error {
		parent, err := img.readInodeLocked(parentIno)
		if err != nil {
			return err
		}
		if !parent.IsDir() {
			return linuxerr.ENOTDIR
		}
		target, err := img.readInodeLocked(targetIno)
		if err != nil {
			return err
		}
		if target.IsDir() {
			return linuxerr.EPERM
		}
		if _, err := img.lookupInDirLocked(parent, name); err == nil {
			return linuxerr.EEXIST
		}
		if err := img.addDirEntryLocked(parent, name, target.Ino, ModeToExt4FileType(target.Mode), now); err != nil {
			return err
		}
		target.LinksCount++
		target.Ctime = now
		return img.writeInodeLocked(target)
	})
}

// Unlink removes a non-directory entry from parentIno inside a JBD2 transaction.
func (img *Image) Unlink(parentIno uint32, name string, freeIfZero bool, now time.Time) (childIno uint32, remainingLinks uint16, err error) {
	img.mu.Lock()
	defer img.mu.Unlock()
	if img.readOnly {
		return 0, 0, linuxerr.EROFS
	}
	err = img.withTxLocked(func() error {
		parent, err := img.readInodeLocked(parentIno)
		if err != nil {
			return err
		}
		entry, err := img.lookupInDirLocked(parent, name)
		if err != nil {
			return err
		}
		child, err := img.readInodeLocked(entry.Ino)
		if err != nil {
			return err
		}
		if child.IsDir() {
			return linuxerr.EISDIR
		}
		if _, err := img.removeDirEntryLocked(parent, name, now); err != nil {
			return err
		}
		if child.LinksCount > 0 {
			child.LinksCount--
		}
		child.Ctime = now
		childIno = child.Ino
		remainingLinks = child.LinksCount
		if child.LinksCount == 0 {
			if freeIfZero {
				return img.freeInodeLocked(child)
			}
			return img.addOrphanLocked(child)
		}
		return img.writeInodeLocked(child)
	})
	return childIno, remainingLinks, err
}

// RemoveDir removes an empty subdirectory from parentIno inside a JBD2 transaction.
func (img *Image) RemoveDir(parentIno uint32, name string, freeIfZero bool, now time.Time) (uint32, error) {
	img.mu.Lock()
	defer img.mu.Unlock()
	if img.readOnly {
		return 0, linuxerr.EROFS
	}
	if name == "." {
		return 0, linuxerr.EINVAL
	}
	if name == ".." {
		return 0, linuxerr.ENOTEMPTY
	}
	var childIno uint32
	err := img.withTxLocked(func() error {
		parent, err := img.readInodeLocked(parentIno)
		if err != nil {
			return err
		}
		entry, err := img.lookupInDirLocked(parent, name)
		if err != nil {
			return err
		}
		child, err := img.readInodeLocked(entry.Ino)
		if err != nil {
			return err
		}
		if !child.IsDir() {
			return linuxerr.ENOTDIR
		}
		entries, err := img.readDirLocked(child)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if e.Name != "." && e.Name != ".." {
				return linuxerr.ENOTEMPTY
			}
		}

		if _, err := img.removeDirEntryLocked(parent, name, now); err != nil {
			return err
		}
		if parent.LinksCount > 0 {
			parent.LinksCount--
		}
		parent.Mtime = now
		parent.Ctime = now
		if err := img.writeInodeLocked(parent); err != nil {
			return err
		}

		childIno = child.Ino
		child.LinksCount = 0
		child.Ctime = now
		if freeIfZero {
			return img.freeInodeLocked(child)
		}
		return img.addOrphanLocked(child)
	})
	return childIno, err
}

// Rename moves oldParentIno/oldName to newParentIno/newName atomically inside
// a single JBD2 transaction.
func (img *Image) Rename(oldParentIno uint32, oldName string, newParentIno uint32, newName string, freeReplacedIfZero bool, now time.Time) (replacedIno uint32, replacedZeroLinks bool, err error) {
	img.mu.Lock()
	defer img.mu.Unlock()
	if img.readOnly {
		return 0, false, linuxerr.EROFS
	}
	if oldParentIno == newParentIno && oldName == newName {
		return 0, false, nil
	}
	err = img.withTxLocked(func() error {
		oldParent, err := img.readInodeLocked(oldParentIno)
		if err != nil {
			return err
		}
		srcEntry, err := img.lookupInDirLocked(oldParent, oldName)
		if err != nil {
			return err
		}
		srcInode, err := img.readInodeLocked(srcEntry.Ino)
		if err != nil {
			return err
		}

		newParent := oldParent
		if newParentIno != oldParentIno {
			newParent, err = img.readInodeLocked(newParentIno)
			if err != nil {
				return err
			}
		}

		var dstInode *DiskInode
		dstEntry, dstErr := img.lookupInDirLocked(newParent, newName)
		if dstErr == nil {
			if dstEntry.Ino == srcEntry.Ino {
				return nil
			}
			dstInode, err = img.readInodeLocked(dstEntry.Ino)
			if err != nil {
				return err
			}
			if srcInode.IsDir() {
				if !dstInode.IsDir() {
					return linuxerr.ENOTDIR
				}
				entries, err := img.readDirLocked(dstInode)
				if err != nil {
					return err
				}
				for _, e := range entries {
					if e.Name != "." && e.Name != ".." {
						return linuxerr.ENOTEMPTY
					}
				}
			} else if dstInode.IsDir() {
				return linuxerr.EISDIR
			}
		} else if !linuxerr.Equals(linuxerr.ENOENT, dstErr) {
			return dstErr
		}

		srcFT := ModeToExt4FileType(srcInode.Mode)
		if dstInode != nil {
			if err := img.updateDirEntryLocked(newParent, newName, srcInode.Ino, srcFT, now); err != nil {
				return err
			}
			replacedIno = dstInode.Ino
			if dstInode.IsDir() {
				dstInode.LinksCount = 0
			} else if dstInode.LinksCount > 0 {
				dstInode.LinksCount--
			}
			dstInode.Ctime = now
			replacedZeroLinks = dstInode.LinksCount == 0
			if replacedZeroLinks {
				if freeReplacedIfZero {
					if err := img.freeInodeLocked(dstInode); err != nil {
						return err
					}
				} else {
					if err := img.addOrphanLocked(dstInode); err != nil {
						return err
					}
				}
			} else {
				if err := img.writeInodeLocked(dstInode); err != nil {
					return err
				}
			}
			if dstInode.IsDir() && newParent.LinksCount > 0 {
				newParent.LinksCount--
			}
		} else {
			if err := img.addDirEntryLocked(newParent, newName, srcInode.Ino, srcFT, now); err != nil {
				return err
			}
		}

		if oldParentIno == newParentIno {
			oldParent = newParent
		}
		if _, err := img.removeDirEntryLocked(oldParent, oldName, now); err != nil {
			return err
		}

		if srcInode.IsDir() && oldParentIno != newParentIno {
			if err := img.updateDirEntryLocked(srcInode, "..", newParentIno, FTDir, now); err != nil {
				return err
			}
			if oldParent.LinksCount > 0 {
				oldParent.LinksCount--
			}
			newParent.LinksCount++
			if err := img.writeInodeLocked(oldParent); err != nil {
				return err
			}
			if err := img.writeInodeLocked(newParent); err != nil {
				return err
			}
		} else if dstInode != nil && dstInode.IsDir() {
			if err := img.writeInodeLocked(newParent); err != nil {
				return err
			}
		}

		srcInode.Ctime = now
		return img.writeInodeLocked(srcInode)
	})
	return replacedIno, replacedZeroLinks, err
}

// Exchange atomically swaps two existing directory entries (RENAME_EXCHANGE)
// inside a single JBD2 transaction, updating ".." and parent link counts when
// either exchanged entry is a directory moved across parents.
func (img *Image) Exchange(oldParentIno uint32, oldName string, newParentIno uint32, newName string, now time.Time) error {
	img.mu.Lock()
	defer img.mu.Unlock()
	if img.readOnly {
		return linuxerr.EROFS
	}
	if len(oldName) == 0 || len(oldName) > MaxNameLen || len(newName) == 0 || len(newName) > MaxNameLen {
		return linuxerr.ENAMETOOLONG
	}
	if oldParentIno == newParentIno && oldName == newName {
		return nil
	}
	return img.withTxLocked(func() error {
		oldParent, err := img.readInodeLocked(oldParentIno)
		if err != nil {
			return err
		}
		if !oldParent.IsDir() {
			return linuxerr.ENOTDIR
		}
		newParent := oldParent
		if newParentIno != oldParentIno {
			newParent, err = img.readInodeLocked(newParentIno)
			if err != nil {
				return err
			}
			if !newParent.IsDir() {
				return linuxerr.ENOTDIR
			}
		}

		srcEntry, err := img.lookupInDirLocked(oldParent, oldName)
		if err != nil {
			return err
		}
		dstEntry, err := img.lookupInDirLocked(newParent, newName)
		if err != nil {
			return err
		}
		if srcEntry.Ino == dstEntry.Ino {
			return nil
		}

		srcInode, err := img.readInodeLocked(srcEntry.Ino)
		if err != nil {
			return err
		}
		dstInode, err := img.readInodeLocked(dstEntry.Ino)
		if err != nil {
			return err
		}

		srcFT := ModeToExt4FileType(srcInode.Mode)
		dstFT := ModeToExt4FileType(dstInode.Mode)

		if err := img.updateDirEntryLocked(oldParent, oldName, dstInode.Ino, dstFT, now); err != nil {
			return err
		}
		if oldParentIno == newParentIno {
			newParent = oldParent
		}
		if err := img.updateDirEntryLocked(newParent, newName, srcInode.Ino, srcFT, now); err != nil {
			return err
		}

		if oldParentIno != newParentIno {
			if srcInode.IsDir() {
				if err := img.updateDirEntryLocked(srcInode, "..", newParentIno, FTDir, now); err != nil {
					return err
				}
			}
			if dstInode.IsDir() {
				if err := img.updateDirEntryLocked(dstInode, "..", oldParentIno, FTDir, now); err != nil {
					return err
				}
			}
			if srcInode.IsDir() && !dstInode.IsDir() {
				if oldParent.LinksCount > 0 {
					oldParent.LinksCount--
				}
				newParent.LinksCount++
			} else if !srcInode.IsDir() && dstInode.IsDir() {
				if newParent.LinksCount > 0 {
					newParent.LinksCount--
				}
				oldParent.LinksCount++
			}
			if err := img.writeInodeLocked(oldParent); err != nil {
				return err
			}
			if err := img.writeInodeLocked(newParent); err != nil {
				return err
			}
		} else {
			if err := img.writeInodeLocked(oldParent); err != nil {
				return err
			}
		}

		srcInode.Ctime = now
		if err := img.writeInodeLocked(srcInode); err != nil {
			return err
		}
		dstInode.Ctime = now
		return img.writeInodeLocked(dstInode)
	})
}

// FreeInode removes an unlinked inode from the orphan list and frees all of
// its blocks inside a JBD2 transaction.
func (img *Image) FreeInode(ino uint32) error {
	img.mu.Lock()
	defer img.mu.Unlock()
	if img.readOnly {
		return linuxerr.EROFS
	}
	return img.withTxLocked(func() error {
		if err := img.removeOrphanLocked(ino); err != nil {
			return err
		}
		di, err := img.readInodeLocked(ino)
		if err != nil {
			return err
		}
		return img.freeInodeLocked(di)
	})
}
