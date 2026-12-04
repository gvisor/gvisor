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
	"strings"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

const (
	xattrMagic           = 0xEA020000
	xattrEntryBase       = 16
	xattrBlockHeaderSize = 32

	xattrNameHashShift  = 5
	xattrValueHashShift = 16
	xattrBlockHashShift = 16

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

type xattrEntry struct {
	index  uint8
	suffix string
	value  []byte
}

// parseInlineXattrs reads ext4 inline xattrs stored in the extra inode space
// (bytes [128 + ExtraISize : InodeSize]).
func parseInlineXattrs(sb *SuperBlock, di *DiskInode) ([]xattrEntry, error) {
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
	var out []xattrEntry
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
		out = append(out, xattrEntry{
			index:  nameIdx,
			suffix: suffix,
			value:  val,
		})
		off += entrySize
	}
	return out, nil
}

// encodeInlineXattrs packs attrs into di.Raw[128+di.ExtraISize:].
func encodeInlineXattrs(sb *SuperBlock, di *DiskInode, attrs []xattrEntry) error {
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

// xattrEntryHash matches Linux fs/ext4/xattr.c:ext4_xattr_hash_entry.
func xattrEntryHash(suffix string, value []byte) uint32 {
	var hash uint32
	for i := 0; i < len(suffix); i++ {
		hash = (hash << xattrNameHashShift) ^ (hash >> (32 - xattrNameHashShift)) ^ uint32(suffix[i])
	}
	if len(value) > 0 {
		padded := align4(len(value))
		for off := 0; off < padded; off += 4 {
			var word uint32
			for b := 0; b < 4 && off+b < len(value); b++ {
				word |= uint32(value[off+b]) << (8 * b)
			}
			hash = (hash << xattrValueHashShift) ^ (hash >> (32 - xattrValueHashShift)) ^ word
		}
	}
	return hash
}

func xattrBlockHash(hashes []uint32) uint32 {
	var h uint32
	for _, eh := range hashes {
		if eh == 0 {
			return 0
		}
		h = (h << xattrBlockHashShift) ^ (h >> (32 - xattrBlockHashShift)) ^ eh
	}
	return h
}

// parseExternalXattrsLocked reads and validates the external xattr block
// pointed to by di.FileACL, returning its entries and h_refcount. If keepRaw is
// false, the temporary block buffer is returned to img.blkPool and nil is returned
// for the raw slice.
//
// +checklocksread:img.mu
func (img *Image) parseExternalXattrsLocked(di *DiskInode, keepRaw bool) ([]xattrEntry, uint32, []byte, error) {
	if di.FileACL == 0 {
		return nil, 0, nil, nil
	}
	bs := int(img.sb.BlockSize)
	var buf []byte
	if keepRaw {
		buf = make([]byte, bs)
	} else {
		bp := img.getBlockBuf()
		defer img.putBlockBuf(bp)
		buf = *bp
	}
	if err := img.readMetaBlockLocked(di.FileACL, buf); err != nil {
		return nil, 0, nil, err
	}
	le := binary.LittleEndian
	if le.Uint32(buf[0x00:0x04]) != xattrMagic {
		return nil, 0, nil, errCorrupt("bad external xattr block magic")
	}
	refcount := le.Uint32(buf[0x04:0x08])
	blocks := le.Uint32(buf[0x08:0x0C])
	if blocks != 1 || refcount == 0 {
		return nil, 0, nil, errCorrupt("invalid external xattr block header")
	}
	if img.sb.HasMetadataCsum() {
		got := le.Uint32(buf[0x10:0x14])
		want := xattrBlockChecksum(img.sb, di.FileACL, buf)
		if got != want {
			return nil, 0, nil, errCorrupt("external xattr block checksum mismatch")
		}
	}

	var out []xattrEntry
	off := xattrBlockHeaderSize
	for off+4 <= bs {
		if le.Uint32(buf[off:off+4]) == 0 {
			break
		}
		if off+xattrEntryBase > bs {
			return nil, 0, nil, errCorrupt("truncated external xattr entry")
		}
		nameLen := int(buf[off+0])
		nameIdx := buf[off+1]
		valOff := int(le.Uint16(buf[off+2 : off+4]))
		valInum := le.Uint32(buf[off+4 : off+8])
		valSize := int(le.Uint32(buf[off+8 : off+12]))
		if valInum != 0 {
			return nil, 0, nil, errInvalid("EA_INODE xattrs are not supported")
		}
		entrySize := align4(xattrEntryBase + nameLen)
		if off+entrySize > bs {
			return nil, 0, nil, errCorrupt("external xattr name out of bounds")
		}
		suffix := string(buf[off+xattrEntryBase : off+xattrEntryBase+nameLen])
		if valSize > 0 && (valOff < xattrBlockHeaderSize || valOff+valSize > bs) {
			return nil, 0, nil, errCorrupt("external xattr value out of bounds")
		}
		val := make([]byte, valSize)
		if valSize > 0 {
			copy(val, buf[valOff:valOff+valSize])
		}
		out = append(out, xattrEntry{
			index:  nameIdx,
			suffix: suffix,
			value:  val,
		})
		off += entrySize
	}
	if !keepRaw {
		return out, refcount, nil, nil
	}
	return out, refcount, buf, nil
}

func compareXattrEntries(a, b xattrEntry) int {
	if c := cmp.Compare(a.index, b.index); c != 0 {
		return c
	}
	if c := cmp.Compare(len(a.suffix), len(b.suffix)); c != 0 {
		return c
	}
	return cmp.Compare(a.suffix, b.suffix)
}

// encodeExternalXattrBlock serializes attrs into a full block-sized ext4
// external xattr block with Linux-compatible entry ordering, e_hash, h_hash,
// and CRC32C h_checksum.
func encodeExternalXattrBlock(sb *SuperBlock, blk uint64, refcount uint32, attrs []xattrEntry) ([]byte, error) {
	bs := int(sb.BlockSize)
	sorted := make([]xattrEntry, len(attrs))
	copy(sorted, attrs)
	slices.SortFunc(sorted, compareXattrEntries)

	entriesBytes := 4 // uint32(0) terminator
	valuesBytes := 0
	for _, a := range sorted {
		entriesBytes += align4(xattrEntryBase + len(a.suffix))
		valuesBytes += align4(len(a.value))
	}
	if xattrBlockHeaderSize+entriesBytes+valuesBytes > bs {
		return nil, linuxerr.ENOSPC
	}

	buf := make([]byte, bs)
	le := binary.LittleEndian
	le.PutUint32(buf[0x00:0x04], xattrMagic)
	le.PutUint32(buf[0x04:0x08], refcount)
	le.PutUint32(buf[0x08:0x0C], 1) // h_blocks

	valCursor := bs
	off := xattrBlockHeaderSize
	hashes := make([]uint32, len(sorted))
	for i, a := range sorted {
		var valOff uint16
		if len(a.value) > 0 {
			valAligned := align4(len(a.value))
			valCursor -= valAligned
			copy(buf[valCursor:valCursor+len(a.value)], a.value)
			valOff = uint16(valCursor)
		}
		eh := xattrEntryHash(a.suffix, a.value)
		hashes[i] = eh
		buf[off+0] = uint8(len(a.suffix))
		buf[off+1] = a.index
		le.PutUint16(buf[off+2:off+4], valOff)
		le.PutUint32(buf[off+4:off+8], 0) // e_value_inum
		le.PutUint32(buf[off+8:off+12], uint32(len(a.value)))
		le.PutUint32(buf[off+12:off+16], eh)
		copy(buf[off+xattrEntryBase:], a.suffix)
		off += align4(xattrEntryBase + len(a.suffix))
	}
	le.PutUint32(buf[0x0C:0x10], xattrBlockHash(hashes))
	if sb.HasMetadataCsum() {
		le.PutUint32(buf[0x10:0x14], xattrBlockChecksum(sb, blk, buf))
	}
	return buf, nil
}

// freeExternalXattrBlockLocked decrements h_refcount on di.FileACL (freeing the
// block when refcount drops to 0), clears di.FileACL, and subtracts 1 fs block
// from di.Blocks.
//
// +checklocks:img.mu
func (img *Image) freeExternalXattrBlockLocked(di *DiskInode) error {
	if di.FileACL == 0 {
		return nil
	}
	blk := di.FileACL
	_, refcount, raw, err := img.parseExternalXattrsLocked(di, true /* keepRaw */)
	if err != nil {
		return err
	}
	if refcount > 1 {
		le := binary.LittleEndian
		le.PutUint32(raw[0x04:0x08], refcount-1)
		if img.sb.HasMetadataCsum() {
			le.PutUint32(raw[0x10:0x14], xattrBlockChecksum(img.sb, blk, raw))
		}
		if err := img.writeMetaBlockLocked(blk, raw); err != nil {
			return err
		}
	} else {
		if err := img.freeBlockLocked(blk, true /* isMeta */); err != nil {
			return err
		}
	}
	di.FileACL = 0
	di.SubFSBlocks(1, img.sb.BlockSize)
	return nil
}

// GetXattr returns the value of extended attribute name on ino.
func (img *Image) GetXattr(ino uint32, name string) (string, error) {
	idx, suffix, err := splitXattrName(name)
	if err != nil {
		return "", err
	}
	img.mu.RLock()
	defer img.mu.RUnlock()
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
	if di.FileACL != 0 {
		extAttrs, _, _, err := img.parseExternalXattrsLocked(di, false /* keepRaw */)
		if err != nil {
			return "", err
		}
		for _, a := range extAttrs {
			if a.index == idx && a.suffix == suffix {
				return string(a.value), nil
			}
		}
	}
	return "", linuxerr.ENODATA
}

// ListXattr returns all extended attribute names stored on ino.
func (img *Image) ListXattr(ino uint32) ([]string, error) {
	img.mu.RLock()
	defer img.mu.RUnlock()
	di, err := img.readInodeLocked(ino)
	if err != nil {
		return nil, err
	}
	attrs, err := parseInlineXattrs(img.sb, di)
	if err != nil {
		return nil, err
	}
	var extAttrs []xattrEntry
	if di.FileACL != 0 {
		extAttrs, _, _, err = img.parseExternalXattrsLocked(di, false /* keepRaw */)
		if err != nil {
			return nil, err
		}
	}
	names := make([]string, 0, len(attrs)+len(extAttrs))
	for _, a := range attrs {
		if full, ok := joinXattrName(a.index, a.suffix); ok {
			names = append(names, full)
		}
	}
	for _, a := range extAttrs {
		if full, ok := joinXattrName(a.index, a.suffix); ok {
			names = append(names, full)
		}
	}
	return names, nil
}

// SetXattr sets extended attribute name to value on ino inside a JBD2 transaction.
func (img *Image) SetXattr(ino uint32, name, value string, flags uint32, now time.Time) error {
	if img.readOnly {
		return linuxerr.EROFS
	}
	idx, suffix, err := splitXattrName(name)
	if err != nil {
		return err
	}
	img.lockForMutation(true /* mayAlloc */)
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		return err
	}
	err = img.setXattrLocked(ino, idx, suffix, value, flags, now)
	return img.finishOpTxAndUnlock(tx, err)
}

func findXattrIndex(attrs []xattrEntry, idx uint8, suffix string) int {
	for i, a := range attrs {
		if a.index == idx && a.suffix == suffix {
			return i
		}
	}
	return -1
}

// +checklocks:img.mu
func (img *Image) writeExternalXattrsLocked(di *DiskInode, extAttrs []xattrEntry, oldRefcount uint32, oldRaw []byte) error {
	if len(extAttrs) == 0 {
		return img.freeExternalXattrBlockLocked(di)
	}
	if di.FileACL != 0 && oldRefcount == 1 {
		blkBuf, err := encodeExternalXattrBlock(img.sb, di.FileACL, 1, extAttrs)
		if err != nil {
			return err
		}
		return img.writeMetaBlockLocked(di.FileACL, blkBuf)
	}

	// Allocate a fresh external xattr block (either first external xattr or CoW
	// from a shared block with h_refcount > 1).
	newBlk, err := img.allocBlockLocked(0, true /* isMeta */)
	if err != nil {
		return err
	}
	blkBuf, err := encodeExternalXattrBlock(img.sb, newBlk, 1, extAttrs)
	if err != nil {
		return err
	}
	if err := img.writeMetaBlockLocked(newBlk, blkBuf); err != nil {
		return err
	}
	if di.FileACL != 0 {
		// Decrement h_refcount on the previously shared block; di.Blocks already
		// counts 1 fs block for the external xattr block.
		oldBlk := di.FileACL
		le := binary.LittleEndian
		le.PutUint32(oldRaw[0x04:0x08], oldRefcount-1)
		if img.sb.HasMetadataCsum() {
			le.PutUint32(oldRaw[0x10:0x14], xattrBlockChecksum(img.sb, oldBlk, oldRaw))
		}
		if err := img.writeMetaBlockLocked(oldBlk, oldRaw); err != nil {
			return err
		}
	} else {
		di.AddFSBlocks(1, img.sb.BlockSize)
	}
	di.FileACL = newBlk
	if img.sb.FeatureCompat&CompatExtAttr == 0 {
		img.sb.FeatureCompat |= CompatExtAttr
		if err := img.writeSuperBlockLocked(); err != nil {
			return err
		}
	}
	return nil
}

// +checklocks:img.mu
func (img *Image) setXattrLocked(ino uint32, idx uint8, suffix, value string, flags uint32, now time.Time) error {
	di, err := img.readInodeLocked(ino)
	if err != nil {
		return err
	}
	inlineAttrs, err := parseInlineXattrs(img.sb, di)
	if err != nil {
		return err
	}
	extAttrs, extRef, extRaw, err := img.parseExternalXattrsLocked(di, true /* keepRaw */)
	if err != nil {
		return err
	}

	inIdx := findXattrIndex(inlineAttrs, idx, suffix)
	exIdx := findXattrIndex(extAttrs, idx, suffix)
	exists := inIdx >= 0 || exIdx >= 0
	if flags&linux.XATTR_CREATE != 0 && exists {
		return linuxerr.EEXIST
	}
	if flags&linux.XATTR_REPLACE != 0 && !exists {
		return linuxerr.ENODATA
	}

	// Remove any existing copy from both locations before placing the new value.
	extChanged := false
	if inIdx >= 0 {
		inlineAttrs = append(inlineAttrs[:inIdx], inlineAttrs[inIdx+1:]...)
	}
	if exIdx >= 0 {
		extAttrs = append(extAttrs[:exIdx], extAttrs[exIdx+1:]...)
		extChanged = true
	}

	entry := xattrEntry{index: idx, suffix: suffix, value: []byte(value)}
	// Prefer inline ibody when it fits; spill to external xattr block otherwise.
	inlineTry := append(append([]xattrEntry(nil), inlineAttrs...), entry)
	if err := encodeInlineXattrs(img.sb, di, inlineTry); err == nil {
		if extChanged {
			if err := img.writeExternalXattrsLocked(di, extAttrs, extRef, extRaw); err != nil {
				return err
			}
		}
	} else {
		if err := encodeInlineXattrs(img.sb, di, inlineAttrs); err != nil && len(inlineAttrs) > 0 {
			return err
		}
		extAttrs = append(extAttrs, entry)
		if err := img.writeExternalXattrsLocked(di, extAttrs, extRef, extRaw); err != nil {
			return err
		}
	}
	di.Ctime = now
	return img.writeInodeLocked(di)
}

// RemoveXattr deletes extended attribute name from ino inside a JBD2 transaction.
func (img *Image) RemoveXattr(ino uint32, name string, now time.Time) error {
	if img.readOnly {
		return linuxerr.EROFS
	}
	idx, suffix, err := splitXattrName(name)
	if err != nil {
		return err
	}
	img.lockForMutation(true /* mayAlloc */)
	tx, err := img.beginOpTxLocked()
	if err != nil {
		img.mu.Unlock()
		return err
	}
	err = img.removeXattrLocked(ino, idx, suffix, now)
	return img.finishOpTxAndUnlock(tx, err)
}

// +checklocks:img.mu
func (img *Image) removeXattrLocked(ino uint32, idx uint8, suffix string, now time.Time) error {
	di, err := img.readInodeLocked(ino)
	if err != nil {
		return err
	}
	inlineAttrs, err := parseInlineXattrs(img.sb, di)
	if err != nil {
		return err
	}
	if inIdx := findXattrIndex(inlineAttrs, idx, suffix); inIdx >= 0 {
		inlineAttrs = append(inlineAttrs[:inIdx], inlineAttrs[inIdx+1:]...)
		if err := encodeInlineXattrs(img.sb, di, inlineAttrs); err != nil {
			return err
		}
		di.Ctime = now
		return img.writeInodeLocked(di)
	}
	if di.FileACL != 0 {
		extAttrs, extRef, extRaw, err := img.parseExternalXattrsLocked(di, true /* keepRaw */)
		if err != nil {
			return err
		}
		if exIdx := findXattrIndex(extAttrs, idx, suffix); exIdx >= 0 {
			extAttrs = append(extAttrs[:exIdx], extAttrs[exIdx+1:]...)
			if err := img.writeExternalXattrsLocked(di, extAttrs, extRef, extRaw); err != nil {
				return err
			}
			di.Ctime = now
			return img.writeInodeLocked(di)
		}
	}
	return linuxerr.ENODATA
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
	child.Flags &^= InodeExtentsFl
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
