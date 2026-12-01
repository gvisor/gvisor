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
	"strings"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

const (
	xattrMagic     = 0xEA020000
	xattrEntryBase = 16

	xattrIndexUser            = 1
	xattrIndexPosixACLAccess  = 2
	xattrIndexPosixACLDefault = 3
	xattrIndexTrusted         = 4
	xattrIndexSecurity        = 6
	xattrIndexSystem          = 7
)

type xattrNamespace struct {
	index  uint8
	prefix string
}

var xattrNamespaces = []xattrNamespace{
	{xattrIndexPosixACLAccess, "system.posix_acl_access"},
	{xattrIndexPosixACLDefault, "system.posix_acl_default"},
	{xattrIndexUser, "user."},
	{xattrIndexTrusted, "trusted."},
	{xattrIndexSecurity, "security."},
	{xattrIndexSystem, "system."},
}

func splitXattrName(full string) (uint8, string, error) {
	for _, ns := range xattrNamespaces {
		if ns.index == xattrIndexPosixACLAccess || ns.index == xattrIndexPosixACLDefault {
			if full == ns.prefix {
				return ns.index, "", nil
			}
			continue
		}
		if strings.HasPrefix(full, ns.prefix) {
			suffix := full[len(ns.prefix):]
			if len(suffix) == 0 {
				return 0, "", linuxerr.EINVAL
			}
			if len(suffix) > 255 {
				return 0, "", linuxerr.ERANGE
			}
			return ns.index, suffix, nil
		}
	}
	return 0, "", linuxerr.EOPNOTSUPP
}

func joinXattrName(index uint8, suffix string) (string, bool) {
	for _, ns := range xattrNamespaces {
		if ns.index == index {
			return ns.prefix + suffix, true
		}
	}
	return "", false
}

type inlineXattr struct {
	index  uint8
	suffix string
	value  []byte
}

// parseInlineXattrs reads ext4 inline xattrs stored in the extra inode space
// (bytes [128 + ExtraISize : InodeSize]).
func parseInlineXattrs(sb *SuperBlock, di *DiskInode) ([]inlineXattr, error) {
	if sb.InodeSize <= MinInodeSize {
		return nil, nil
	}
	ibodyOff := MinInodeSize + int(di.ExtraISize)
	if ibodyOff+8 > len(di.Raw) {
		return nil, nil
	}
	le := binary.LittleEndian
	if le.Uint32(di.Raw[ibodyOff:ibodyOff+4]) != xattrMagic {
		return nil, nil
	}

	area := di.Raw[ibodyOff+4:]
	var out []inlineXattr
	off := 0
	for off+4 <= len(area) {
		if le.Uint32(area[off:off+4]) == 0 {
			break
		}
		if off+xattrEntryBase > len(area) {
			return nil, errCorrupt("truncated inline xattr entry")
		}
		nameLen := int(area[off+0])
		nameIdx := area[off+1]
		valOff := int(le.Uint16(area[off+2 : off+4]))
		valInum := le.Uint32(area[off+4 : off+8])
		valSize := int(le.Uint32(area[off+8 : off+12]))
		if valInum != 0 {
			return nil, errInvalid("EA_INODE xattrs are not supported")
		}
		entrySize := align4(xattrEntryBase + nameLen)
		if off+entrySize > len(area) {
			return nil, errCorrupt("inline xattr name out of bounds")
		}
		suffix := string(area[off+xattrEntryBase : off+xattrEntryBase+nameLen])
		if valOff+valSize > len(area) {
			return nil, errCorrupt("inline xattr value out of bounds")
		}
		val := make([]byte, valSize)
		copy(val, area[valOff:valOff+valSize])
		out = append(out, inlineXattr{
			index:  nameIdx,
			suffix: suffix,
			value:  val,
		})
		off += entrySize
	}
	return out, nil
}

// encodeInlineXattrs packs attrs into di.Raw[128+di.ExtraISize:].
func encodeInlineXattrs(sb *SuperBlock, di *DiskInode, attrs []inlineXattr) error {
	if sb.InodeSize <= MinInodeSize {
		return linuxerr.ENOSPC
	}
	ibodyOff := MinInodeSize + int(di.ExtraISize)
	if ibodyOff+8 > len(di.Raw) {
		return linuxerr.ENOSPC
	}
	if len(attrs) == 0 {
		clear(di.Raw[ibodyOff:])
		return nil
	}

	areaLen := len(di.Raw) - (ibodyOff + 4)
	entriesBytes := 4 // trailing uint32(0) terminator
	valuesBytes := 0
	for _, a := range attrs {
		entriesBytes += align4(xattrEntryBase + len(a.suffix))
		valuesBytes += align4(len(a.value))
	}
	if entriesBytes+valuesBytes > areaLen {
		return linuxerr.ENOSPC
	}

	clear(di.Raw[ibodyOff:])
	le := binary.LittleEndian
	le.PutUint32(di.Raw[ibodyOff:ibodyOff+4], xattrMagic)
	area := di.Raw[ibodyOff+4:]

	valCursor := areaLen
	off := 0
	for _, a := range attrs {
		valAligned := align4(len(a.value))
		valCursor -= valAligned
		copy(area[valCursor:valCursor+len(a.value)], a.value)

		area[off+0] = uint8(len(a.suffix))
		area[off+1] = a.index
		le.PutUint16(area[off+2:off+4], uint16(valCursor))
		le.PutUint32(area[off+4:off+8], 0) // e_value_inum
		le.PutUint32(area[off+8:off+12], uint32(len(a.value)))
		le.PutUint32(area[off+12:off+16], 0) // e_hash (0 for ibody)
		copy(area[off+xattrEntryBase:], a.suffix)
		off += align4(xattrEntryBase + len(a.suffix))
	}
	// Terminator uint32(0) is already zero from clear().
	return nil
}

// GetXattr returns the value of extended attribute name on ino.
func (img *Image) GetXattr(ino uint32, name string) (string, error) {
	idx, suffix, err := splitXattrName(name)
	if err != nil {
		return "", err
	}
	img.mu.Lock()
	defer img.mu.Unlock()
	di, err := img.readInodeLocked(ino)
	if err != nil {
		return "", err
	}
	attrs, err := parseInlineXattrs(img.sb, di)
	if err != nil {
		return "", err
	}
	for _, a := range attrs {
		if a.index == idx && a.suffix == suffix {
			return string(a.value), nil
		}
	}
	return "", linuxerr.ENODATA
}

// ListXattr returns all extended attribute names stored on ino.
func (img *Image) ListXattr(ino uint32) ([]string, error) {
	img.mu.Lock()
	defer img.mu.Unlock()
	di, err := img.readInodeLocked(ino)
	if err != nil {
		return nil, err
	}
	attrs, err := parseInlineXattrs(img.sb, di)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(attrs))
	for _, a := range attrs {
		if full, ok := joinXattrName(a.index, a.suffix); ok {
			names = append(names, full)
		}
	}
	return names, nil
}

// SetXattr sets extended attribute name to value on ino inside a JBD2 transaction.
func (img *Image) SetXattr(ino uint32, name, value string, flags uint32, now time.Time) error {
	idx, suffix, err := splitXattrName(name)
	if err != nil {
		return err
	}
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
	err = img.setXattrLocked(ino, idx, suffix, value, flags, now)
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
func (img *Image) setXattrLocked(ino uint32, idx uint8, suffix, value string, flags uint32, now time.Time) error {
	di, err := img.readInodeLocked(ino)
	if err != nil {
		return err
	}
	attrs, err := parseInlineXattrs(img.sb, di)
	if err != nil {
		return err
	}
	found := -1
	for i, a := range attrs {
		if a.index == idx && a.suffix == suffix {
			found = i
			break
		}
	}
	if flags&linux.XATTR_CREATE != 0 && found >= 0 {
		return linuxerr.EEXIST
	}
	if flags&linux.XATTR_REPLACE != 0 && found < 0 {
		return linuxerr.ENODATA
	}
	if found >= 0 {
		attrs[found].value = []byte(value)
	} else {
		attrs = append(attrs, inlineXattr{index: idx, suffix: suffix, value: []byte(value)})
	}
	if err := encodeInlineXattrs(img.sb, di, attrs); err != nil {
		return err
	}
	di.Ctime = now
	return img.writeInodeLocked(di)
}

// RemoveXattr deletes extended attribute name from ino inside a JBD2 transaction.
func (img *Image) RemoveXattr(ino uint32, name string, now time.Time) error {
	idx, suffix, err := splitXattrName(name)
	if err != nil {
		return err
	}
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
	err = img.removeXattrLocked(ino, idx, suffix, now)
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
func (img *Image) removeXattrLocked(ino uint32, idx uint8, suffix string, now time.Time) error {
	di, err := img.readInodeLocked(ino)
	if err != nil {
		return err
	}
	attrs, err := parseInlineXattrs(img.sb, di)
	if err != nil {
		return err
	}
	found := -1
	for i, a := range attrs {
		if a.index == idx && a.suffix == suffix {
			found = i
			break
		}
	}
	if found < 0 {
		return linuxerr.ENODATA
	}
	attrs = append(attrs[:found], attrs[found+1:]...)
	if err := encodeInlineXattrs(img.sb, di, attrs); err != nil {
		return err
	}
	di.Ctime = now
	return img.writeInodeLocked(di)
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
// parentIno inside a JBD2 transaction.
func (img *Image) CreateNode(parentIno uint32, name string, mode uint16, uid, gid, major, minor uint32, now time.Time) (*DiskInode, error) {
	if err := img.flushPinnedFreeIfNeeded(); err != nil {
		return nil, err
	}
	img.mu.Lock()
	if img.readOnly {
		img.mu.Unlock()
		return nil, linuxerr.EROFS
	}
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		return nil, err
	}
	child, err := img.createNodeLocked(parentIno, name, mode, uid, gid, major, minor, now)
	needCommit, err := img.finishOpTxLocked(tx, err)
	img.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if needCommit {
		if err := img.Commit(); err != nil {
			return nil, err
		}
	}
	return child, nil
}

// +checklocks:img.mu
func (img *Image) createNodeLocked(parentIno uint32, name string, mode uint16, uid, gid, major, minor uint32, now time.Time) (*DiskInode, error) {
	parent, err := img.readInodeLocked(parentIno)
	if err != nil {
		return nil, err
	}
	if !parent.IsDir() {
		return nil, linuxerr.ENOTDIR
	}
	if _, err := img.lookupInDirLocked(parent, name); err == nil {
		return nil, linuxerr.EEXIST
	}
	ft := mode & linux.S_IFMT
	if ft != linux.S_IFCHR && ft != linux.S_IFBLK && ft != linux.S_IFIFO && ft != linux.S_IFSOCK {
		return nil, linuxerr.EINVAL
	}
	child, err := img.allocInodeLocked(mode, uid, gid, false, now)
	if err != nil {
		return nil, err
	}
	child.Flags &^= InodeExtentsFl
	if ft == linux.S_IFCHR || ft == linux.S_IFBLK {
		EncodeDev(child, major, minor)
	}
	if err := img.writeInodeLocked(child); err != nil {
		return nil, err
	}
	if err := img.addDirEntryLocked(parent, name, child.Ino, ModeToExt4FileType(mode), now); err != nil {
		return nil, err
	}
	return child, nil
}
