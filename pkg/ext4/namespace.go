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
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// CreateRegularFile creates a new regular file in parentIno inside a JBD2
// transaction and returns the new child and updated parent inodes.
func (img *Image) CreateRegularFile(parentIno uint32, name string, mode uint16, uid, gid uint32, now time.Time) (child, parent *DiskInode, err error) {
	if img.readOnly {
		return nil, nil, linuxerr.EROFS
	}
	img.lockForMutation(true /* mayAlloc */)
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		return nil, nil, err
	}
	child, parent, err = img.createRegularFileLocked(parentIno, name, mode, uid, gid, now)
	if err := img.finishOpTxAndUnlock(tx, err); err != nil {
		return nil, nil, err
	}
	return child, parent, nil
}

// +checklocks:img.mu
func (img *Image) createRegularFileLocked(parentIno uint32, name string, mode uint16, uid, gid uint32, now time.Time) (*DiskInode, *DiskInode, error) {
	parent, err := img.readInodeLocked(parentIno)
	if err != nil {
		return nil, nil, err
	}
	if !parent.IsDir() {
		return nil, nil, linuxerr.ENOTDIR
	}
	if _, err := img.lookupInDirLocked(parent, name); err == nil {
		return nil, nil, linuxerr.EEXIST
	}
	child, err := img.allocInodeLocked(linux.S_IFREG|(mode&07777), uid, gid, false, now)
	if err != nil {
		return nil, nil, err
	}
	if err := img.addDirEntryLocked(parent, name, child.Ino, ext4abi.FTRegFile, now); err != nil {
		return nil, nil, err
	}
	return child, parent, nil
}

// CreateDir creates a new subdirectory in parentIno inside a JBD2 transaction
// and returns the new child and updated parent inodes.
func (img *Image) CreateDir(parentIno uint32, name string, mode uint16, uid, gid uint32, now time.Time) (child, parent *DiskInode, err error) {
	if img.readOnly {
		return nil, nil, linuxerr.EROFS
	}
	img.lockForMutation(true /* mayAlloc */)
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		return nil, nil, err
	}
	child, parent, err = img.createDirLocked(parentIno, name, mode, uid, gid, now)
	if err := img.finishOpTxAndUnlock(tx, err); err != nil {
		return nil, nil, err
	}
	return child, parent, nil
}

// +checklocks:img.mu
func (img *Image) createDirLocked(parentIno uint32, name string, mode uint16, uid, gid uint32, now time.Time) (*DiskInode, *DiskInode, error) {
	parent, err := img.readInodeLocked(parentIno)
	if err != nil {
		return nil, nil, err
	}
	if !parent.IsDir() {
		return nil, nil, linuxerr.ENOTDIR
	}
	if _, err := img.lookupInDirLocked(parent, name); err == nil {
		return nil, nil, linuxerr.EEXIST
	}

	child, err := img.allocInodeLocked(linux.S_IFDIR|(mode&07777), uid, gid, true, now)
	if err != nil {
		return nil, nil, err
	}
	child.LinksCount = 2

	phys, err := img.ensureBlockLocked(child, 0, true /* isMeta */)
	if err != nil {
		return nil, nil, err
	}
	bs := int(img.sb.BlockSize)
	usable := img.dirUsableBlockSize()
	buf := make([]byte, bs)
	dotLen := dirEntryMinRecLen(1)
	writeDirEntry(buf[0:], child.Ino, dotLen, ".", ext4abi.FTDir)
	writeDirEntry(buf[dotLen:], parent.Ino, usable-dotLen, "..", ext4abi.FTDir)
	img.stampDirBlock(child, buf)
	if err := img.writeMetaBlockLocked(phys, buf); err != nil {
		return nil, nil, err
	}
	child.Size = uint64(bs)
	if err := img.writeInodeLocked(child); err != nil {
		return nil, nil, err
	}

	if err := img.addDirEntryLocked(parent, name, child.Ino, ext4abi.FTDir, now); err != nil {
		return nil, nil, err
	}
	if err := img.incDirLinksLocked(parent); err != nil {
		return nil, nil, err
	}
	parent.Mtime = now
	parent.Ctime = now
	if err := img.writeInodeLocked(parent); err != nil {
		return nil, nil, err
	}
	return child, parent, nil
}

// CreateSymlink creates a symbolic link in parentIno inside a JBD2 transaction
// and returns the new child and updated parent inodes.
func (img *Image) CreateSymlink(parentIno uint32, name, target string, uid, gid uint32, now time.Time) (child, parent *DiskInode, err error) {
	if img.readOnly {
		return nil, nil, linuxerr.EROFS
	}
	if len(target) == 0 {
		return nil, nil, linuxerr.ENOENT
	}
	if len(target) > linux.PATH_MAX {
		return nil, nil, linuxerr.ENAMETOOLONG
	}
	img.lockForMutation(true /* mayAlloc */)
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		return nil, nil, err
	}
	child, parent, err = img.createSymlinkLocked(parentIno, name, target, uid, gid, now)
	if err := img.finishOpTxAndUnlock(tx, err); err != nil {
		return nil, nil, err
	}
	return child, parent, nil
}

// +checklocks:img.mu
func (img *Image) createSymlinkLocked(parentIno uint32, name, target string, uid, gid uint32, now time.Time) (*DiskInode, *DiskInode, error) {
	parent, err := img.readInodeLocked(parentIno)
	if err != nil {
		return nil, nil, err
	}
	if !parent.IsDir() {
		return nil, nil, linuxerr.ENOTDIR
	}
	if _, err := img.lookupInDirLocked(parent, name); err == nil {
		return nil, nil, linuxerr.EEXIST
	}

	child, err := img.allocInodeLocked(linux.S_IFLNK|0777, uid, gid, false, now)
	if err != nil {
		return nil, nil, err
	}
	if len(target) <= ext4abi.FastSymlinkMaxLen {
		child.Flags &^= ext4abi.InodeExtentsFl
		clear(child.Block[:])
		copy(child.Block[:], target)
		child.Size = uint64(len(target))
		child.Blocks = 0
		if err := img.writeInodeLocked(child); err != nil {
			return nil, nil, err
		}
	} else {
		child.Flags |= ext4abi.InodeExtentsFl
		initEmptyExtentHeader(child.Block[:], ext4abi.ExtentMaxInodeItems)
		if _, err := img.writeDataLocked(child, 0, []byte(target), now); err != nil {
			return nil, nil, err
		}
	}
	if err := img.addDirEntryLocked(parent, name, child.Ino, ext4abi.FTSymlink, now); err != nil {
		return nil, nil, err
	}
	return child, parent, nil
}

// Readlink returns the target of a symbolic link inode.
func (img *Image) Readlink(ino uint32) (string, error) {
	img.mu.RLock()
	defer img.mu.RUnlock()
	di, err := img.readInodeLocked(ino)
	if err != nil {
		return "", err
	}
	if !di.IsSymlink() {
		return "", linuxerr.EINVAL
	}
	// Subtract any external xattr block (i_file_acl) before checking for zero
	// data blocks to distinguish fast inline symlinks from block-backed ones.
	var eaSectors uint64
	if di.FileACL != 0 {
		eaSectors = uint64(img.sb.BlockSize / 512)
	}
	if !di.UsesExtents() && di.Sectors(img.sb.BlockSize) <= eaSectors && di.Size <= ext4abi.FastSymlinkMaxLen {
		return string(di.Block[:di.Size]), nil
	}
	if di.Size > linux.PATH_MAX {
		return "", errCorrupt("symlink target exceeds PATH_MAX")
	}
	buf := make([]byte, di.Size)
	n, err := img.readDataLocked(di, 0, buf)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

// Link creates a hard link to targetIno inside parentIno inside a JBD2
// transaction and returns the updated parent and target inodes.
func (img *Image) Link(parentIno uint32, name string, targetIno uint32, now time.Time) (parent, target *DiskInode, err error) {
	if img.readOnly {
		return nil, nil, linuxerr.EROFS
	}
	img.lockForMutation(true /* mayAlloc */)
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		return nil, nil, err
	}
	parent, target, err = img.linkLocked(parentIno, name, targetIno, now)
	if err := img.finishOpTxAndUnlock(tx, err); err != nil {
		return nil, nil, err
	}
	return parent, target, nil
}

// +checklocks:img.mu
func (img *Image) linkLocked(parentIno uint32, name string, targetIno uint32, now time.Time) (*DiskInode, *DiskInode, error) {
	parent, err := img.readInodeLocked(parentIno)
	if err != nil {
		return nil, nil, err
	}
	if !parent.IsDir() {
		return nil, nil, linuxerr.ENOTDIR
	}
	target, err := img.readInodeLocked(targetIno)
	if err != nil {
		return nil, nil, err
	}
	if target.IsDir() {
		return nil, nil, linuxerr.EPERM
	}
	if target.LinksCount == 0 {
		return nil, nil, linuxerr.ENOENT
	}
	if target.LinksCount >= ext4abi.DirMaxLinks {
		return nil, nil, linuxerr.EMLINK
	}
	if _, err := img.lookupInDirLocked(parent, name); err == nil {
		return nil, nil, linuxerr.EEXIST
	}
	if err := img.addDirEntryLocked(parent, name, target.Ino, ModeToExt4FileType(target.Mode), now); err != nil {
		return nil, nil, err
	}
	target.LinksCount++
	target.Ctime = now
	if err := img.writeInodeLocked(target); err != nil {
		return nil, nil, err
	}
	return parent, target, nil
}

// Unlink removes a non-directory entry from parentIno inside a JBD2 transaction
// and returns the unlinked inode number, remaining link count, and updated parent inode.
func (img *Image) Unlink(parentIno uint32, name string, freeIfZero bool, now time.Time) (childIno uint32, remainingLinks uint16, parent *DiskInode, err error) {
	if img.readOnly {
		return 0, 0, nil, linuxerr.EROFS
	}
	img.lockForMutation(false /* mayAlloc */)
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		return 0, 0, nil, err
	}
	childIno, remainingLinks, parent, err = img.unlinkLocked(parentIno, name, freeIfZero, now)
	if err := img.finishOpTxAndUnlock(tx, err); err != nil {
		return 0, 0, nil, err
	}
	return childIno, remainingLinks, parent, nil
}

// +checklocks:img.mu
func (img *Image) unlinkLocked(parentIno uint32, name string, freeIfZero bool, now time.Time) (uint32, uint16, *DiskInode, error) {
	parent, err := img.readInodeLocked(parentIno)
	if err != nil {
		return 0, 0, nil, err
	}
	entry, err := img.lookupInDirLocked(parent, name)
	if err != nil {
		return 0, 0, nil, err
	}
	child, err := img.readInodeLocked(entry.Ino)
	if err != nil {
		return 0, 0, nil, err
	}
	if child.IsDir() {
		return 0, 0, nil, linuxerr.EISDIR
	}
	if _, err := img.removeDirEntryLocked(parent, name, now); err != nil {
		return 0, 0, nil, err
	}
	if child.LinksCount > 0 {
		child.LinksCount--
	}
	child.Ctime = now
	if child.LinksCount == 0 {
		if freeIfZero {
			err = img.freeInodeLocked(child)
		} else {
			err = img.addOrphanLocked(child)
		}
		return child.Ino, 0, parent, err
	}
	if err := img.writeInodeLocked(child); err != nil {
		return 0, 0, nil, err
	}
	return child.Ino, child.LinksCount, parent, nil
}

// RemoveDir removes an empty subdirectory from parentIno inside a JBD2
// transaction and returns the removed inode number and updated parent inode.
func (img *Image) RemoveDir(parentIno uint32, name string, freeIfZero bool, now time.Time) (childIno uint32, parent *DiskInode, err error) {
	if img.readOnly {
		return 0, nil, linuxerr.EROFS
	}
	if name == "." {
		return 0, nil, linuxerr.EINVAL
	}
	if name == ".." {
		return 0, nil, linuxerr.ENOTEMPTY
	}
	img.lockForMutation(false /* mayAlloc */)
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		return 0, nil, err
	}
	childIno, parent, err = img.removeDirLocked(parentIno, name, freeIfZero, now)
	if err := img.finishOpTxAndUnlock(tx, err); err != nil {
		return 0, nil, err
	}
	return childIno, parent, nil
}

// +checklocks:img.mu
func (img *Image) removeDirLocked(parentIno uint32, name string, freeIfZero bool, now time.Time) (uint32, *DiskInode, error) {
	parent, err := img.readInodeLocked(parentIno)
	if err != nil {
		return 0, nil, err
	}
	entry, err := img.lookupInDirLocked(parent, name)
	if err != nil {
		return 0, nil, err
	}
	child, err := img.readInodeLocked(entry.Ino)
	if err != nil {
		return 0, nil, err
	}
	if !child.IsDir() {
		return 0, nil, linuxerr.ENOTDIR
	}
	entries, err := img.readDirLocked(child)
	if err != nil {
		return 0, nil, err
	}
	for _, e := range entries {
		if e.Name != "." && e.Name != ".." {
			return 0, nil, linuxerr.ENOTEMPTY
		}
	}

	if _, err := img.removeDirEntryLocked(parent, name, now); err != nil {
		return 0, nil, err
	}
	img.decDirLinksLocked(parent)
	parent.Mtime = now
	parent.Ctime = now
	if err := img.writeInodeLocked(parent); err != nil {
		return 0, nil, err
	}

	child.LinksCount = 0
	child.Ctime = now
	if freeIfZero {
		return child.Ino, parent, img.freeInodeLocked(child)
	}
	return child.Ino, parent, img.addOrphanLocked(child)
}

// Rename moves oldParentIno/oldName to newParentIno/newName atomically inside
// a single JBD2 transaction.
func (img *Image) Rename(oldParentIno uint32, oldName string, newParentIno uint32, newName string, freeReplacedIfZero bool, now time.Time) (replacedIno uint32, replacedZeroLinks bool, err error) {
	if img.readOnly {
		return 0, false, linuxerr.EROFS
	}
	if oldParentIno == newParentIno && oldName == newName {
		return 0, false, nil
	}
	img.lockForMutation(true /* mayAlloc */)
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		return 0, false, err
	}
	replacedIno, replacedZeroLinks, err = img.renameLocked(oldParentIno, oldName, newParentIno, newName, freeReplacedIfZero, now)
	if err := img.finishOpTxAndUnlock(tx, err); err != nil {
		return 0, false, err
	}
	return replacedIno, replacedZeroLinks, nil
}

// +checklocks:img.mu
func (img *Image) renameLocked(oldParentIno uint32, oldName string, newParentIno uint32, newName string, freeReplacedIfZero bool, now time.Time) (replacedIno uint32, replacedZeroLinks bool, err error) {
	oldParent, err := img.readInodeLocked(oldParentIno)
	if err != nil {
		return 0, false, err
	}
	srcEntry, err := img.lookupInDirLocked(oldParent, oldName)
	if err != nil {
		return 0, false, err
	}
	srcInode, err := img.readInodeLocked(srcEntry.Ino)
	if err != nil {
		return 0, false, err
	}

	newParent := oldParent
	if newParentIno != oldParentIno {
		newParent, err = img.readInodeLocked(newParentIno)
		if err != nil {
			return 0, false, err
		}
	}

	var dstInode *DiskInode
	dstEntry, dstErr := img.lookupInDirLocked(newParent, newName)
	if dstErr == nil {
		if dstEntry.Ino == srcEntry.Ino {
			return 0, false, nil
		}
		dstInode, err = img.readInodeLocked(dstEntry.Ino)
		if err != nil {
			return 0, false, err
		}
		if srcInode.IsDir() {
			if !dstInode.IsDir() {
				return 0, false, linuxerr.ENOTDIR
			}
			entries, err := img.readDirLocked(dstInode)
			if err != nil {
				return 0, false, err
			}
			for _, e := range entries {
				if e.Name != "." && e.Name != ".." {
					return 0, false, linuxerr.ENOTEMPTY
				}
			}
		} else if dstInode.IsDir() {
			return 0, false, linuxerr.EISDIR
		}
	} else if !linuxerr.Equals(linuxerr.ENOENT, dstErr) {
		return 0, false, dstErr
	}

	srcFT := ModeToExt4FileType(srcInode.Mode)
	if dstInode != nil {
		if err := img.updateDirEntryLocked(newParent, newName, srcInode.Ino, srcFT, now); err != nil {
			return 0, false, err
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
					return 0, false, err
				}
			} else {
				if err := img.addOrphanLocked(dstInode); err != nil {
					return 0, false, err
				}
			}
		} else {
			if err := img.writeInodeLocked(dstInode); err != nil {
				return 0, false, err
			}
		}
		if dstInode.IsDir() {
			img.decDirLinksLocked(newParent)
		}
	} else {
		if err := img.addDirEntryLocked(newParent, newName, srcInode.Ino, srcFT, now); err != nil {
			return 0, false, err
		}
	}

	if oldParentIno == newParentIno {
		oldParent = newParent
	}
	if _, err := img.removeDirEntryLocked(oldParent, oldName, now); err != nil {
		return 0, false, err
	}

	if srcInode.IsDir() && oldParentIno != newParentIno {
		if err := img.updateDirEntryLocked(srcInode, "..", newParentIno, ext4abi.FTDir, now); err != nil {
			return 0, false, err
		}
		img.decDirLinksLocked(oldParent)
		if err := img.incDirLinksLocked(newParent); err != nil {
			return 0, false, err
		}
		if err := img.writeInodeLocked(oldParent); err != nil {
			return 0, false, err
		}
		if err := img.writeInodeLocked(newParent); err != nil {
			return 0, false, err
		}
	} else if dstInode != nil && dstInode.IsDir() {
		if err := img.writeInodeLocked(newParent); err != nil {
			return 0, false, err
		}
	}

	srcInode.Ctime = now
	if err := img.writeInodeLocked(srcInode); err != nil {
		return 0, false, err
	}
	return replacedIno, replacedZeroLinks, nil
}

// Exchange atomically swaps two existing directory entries (RENAME_EXCHANGE)
// inside a single JBD2 transaction, updating ".." and parent link counts when
// either exchanged entry is a directory moved across parents.
func (img *Image) Exchange(oldParentIno uint32, oldName string, newParentIno uint32, newName string, now time.Time) error {
	if img.readOnly {
		return linuxerr.EROFS
	}
	if len(oldName) == 0 || len(oldName) > ext4abi.MaxNameLen || len(newName) == 0 || len(newName) > ext4abi.MaxNameLen {
		return linuxerr.ENAMETOOLONG
	}
	if oldParentIno == newParentIno && oldName == newName {
		return nil
	}
	img.lockForMutation(false /* mayAlloc */)
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		return err
	}
	err = img.exchangeLocked(oldParentIno, oldName, newParentIno, newName, now)
	return img.finishOpTxAndUnlock(tx, err)
}

// +checklocks:img.mu
func (img *Image) exchangeLocked(oldParentIno uint32, oldName string, newParentIno uint32, newName string, now time.Time) error {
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
			if err := img.updateDirEntryLocked(srcInode, "..", newParentIno, ext4abi.FTDir, now); err != nil {
				return err
			}
		}
		if dstInode.IsDir() {
			if err := img.updateDirEntryLocked(dstInode, "..", oldParentIno, ext4abi.FTDir, now); err != nil {
				return err
			}
		}
		if srcInode.IsDir() && !dstInode.IsDir() {
			img.decDirLinksLocked(oldParent)
			if err := img.incDirLinksLocked(newParent); err != nil {
				return err
			}
		} else if !srcInode.IsDir() && dstInode.IsDir() {
			img.decDirLinksLocked(newParent)
			if err := img.incDirLinksLocked(oldParent); err != nil {
				return err
			}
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
}

// FreeInode removes an unlinked inode from the orphan list and frees all of
// its blocks inside a JBD2 transaction.
func (img *Image) FreeInode(ino uint32) error {
	if img.readOnly {
		return linuxerr.EROFS
	}
	img.lockForMutation(false /* mayAlloc */)
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		return err
	}
	err = img.freeInodeByNumLocked(ino)
	return img.finishOpTxAndUnlock(tx, err)
}

// +checklocks:img.mu
func (img *Image) freeInodeByNumLocked(ino uint32) error {
	if err := img.removeOrphanLocked(ino); err != nil {
		return err
	}
	di, err := img.readInodeLocked(ino)
	if err != nil {
		return err
	}
	return img.freeInodeLocked(di)
}

// EncodeDev encodes Linux (major, minor) into ext4 i_block[0..1] (old/new format).
func EncodeDev(di *DiskInode, major, minor uint32) {
	clear(di.Block[:])
	if major < 256 && minor < 256 {
		oldDev := (major << 8) | minor
		binary.LittleEndian.PutUint32(di.Block[0:4], oldDev)
	} else {
		newDev := (minor & 0xff) | (major << 8) | ((minor &^ 0xff) << 12)
		binary.LittleEndian.PutUint32(di.Block[4:8], newDev)
	}
}

// DecodeDev extracts (major, minor) from an ext4 S_IFCHR or S_IFBLK inode.
func DecodeDev(di *DiskInode) (major, minor uint32) {
	oldDev := binary.LittleEndian.Uint32(di.Block[0:4])
	if oldDev != 0 {
		return (oldDev >> 8) & 0xff, oldDev & 0xff
	}
	newDev := binary.LittleEndian.Uint32(di.Block[4:8])
	major = (newDev >> 8) & 0xfff
	minor = (newDev & 0xff) | ((newDev >> 12) &^ 0xff)
	return major, minor
}

// CreateNode creates a special file (char/block device, FIFO, socket) in
// parentIno inside a JBD2 transaction and returns the new child and updated
// parent inodes.
func (img *Image) CreateNode(parentIno uint32, name string, mode uint16, uid, gid, major, minor uint32, now time.Time) (child, parent *DiskInode, err error) {
	if img.readOnly {
		return nil, nil, linuxerr.EROFS
	}
	img.lockForMutation(true /* mayAlloc */)
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		return nil, nil, err
	}
	child, parent, err = img.createNodeLocked(parentIno, name, mode, uid, gid, major, minor, now)
	if err := img.finishOpTxAndUnlock(tx, err); err != nil {
		return nil, nil, err
	}
	return child, parent, nil
}

// +checklocks:img.mu
func (img *Image) createNodeLocked(parentIno uint32, name string, mode uint16, uid, gid, major, minor uint32, now time.Time) (*DiskInode, *DiskInode, error) {
	parent, err := img.readInodeLocked(parentIno)
	if err != nil {
		return nil, nil, err
	}
	if !parent.IsDir() {
		return nil, nil, linuxerr.ENOTDIR
	}
	if _, err := img.lookupInDirLocked(parent, name); err == nil {
		return nil, nil, linuxerr.EEXIST
	}
	ft := mode & linux.S_IFMT
	if ft != linux.S_IFCHR && ft != linux.S_IFBLK && ft != linux.S_IFIFO && ft != linux.S_IFSOCK {
		return nil, nil, linuxerr.EINVAL
	}
	child, err := img.allocInodeLocked(mode, uid, gid, false, now)
	if err != nil {
		return nil, nil, err
	}
	child.Flags &^= ext4abi.InodeExtentsFl
	if ft == linux.S_IFCHR || ft == linux.S_IFBLK {
		EncodeDev(child, major, minor)
	}
	if err := img.writeInodeLocked(child); err != nil {
		return nil, nil, err
	}
	if err := img.addDirEntryLocked(parent, name, child.Ino, ModeToExt4FileType(mode), now); err != nil {
		return nil, nil, err
	}
	return child, parent, nil
}
