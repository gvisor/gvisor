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

package erofs

import (
	"bytes"
	"strings"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/log"
)

// On-disk extended attribute format:
// https://github.com/erofs/erofs-utils/blob/v1.7.1/include/erofs_fs.h#L194-L261

// Extended attribute name indexes from EROFS_XATTR_INDEX_*:
// https://github.com/erofs/erofs-utils/blob/v1.7.1/include/erofs_fs.h#L212-L218
const (
	xattrIndexUser            = 1
	xattrIndexPosixACLAccess  = 2
	xattrIndexPosixACLDefault = 3
	xattrIndexTrusted         = 4
	// Index 5 (EROFS_XATTR_INDEX_LUSTRE) is omitted because gVisor does not
	// expose Lustre attributes.
	xattrIndexSecurity = 6
)

// xattrIbodyHeader is the fixed prefix of struct erofs_xattr_ibody_header,
// preceding the variable-length h_shared_xattrs array of 32-bit shared xattr
// IDs:
// https://github.com/erofs/erofs-utils/blob/v1.7.1/include/erofs_fs.h#L205-L210
type xattrIbodyHeader struct {
	// h_name_filter, an optional filter of the names, is not used.
	_           uint32
	sharedCount uint8
	_           [7]byte
}

// xattrEntryHeader is struct erofs_xattr_entry, preceding the inline name and
// value bytes:
// https://github.com/erofs/erofs-utils/blob/v1.7.1/include/erofs_fs.h#L231-L238
type xattrEntryHeader struct {
	nameLen   uint8
	nameIndex uint8
	valueSize uint16
}

// xattrPrefixes maps name indexes to the name prefixes they stand for.
var xattrPrefixes = [...]string{
	xattrIndexUser:     linux.XATTR_USER_PREFIX,
	xattrIndexTrusted:  linux.XATTR_TRUSTED_PREFIX,
	xattrIndexSecurity: linux.XATTR_SECURITY_PREFIX,
}

// xattrPrefix returns the name prefix for a name index, or "" if the index is
// not supported.
func xattrPrefix(index uint8) string {
	if int(index) >= len(xattrPrefixes) {
		return ""
	}
	return xattrPrefixes[index]
}

// xattrIbodySize returns the size in bytes of an inode's xattr area, matching
// erofs_xattr_ibody_size:
// https://github.com/erofs/erofs-utils/blob/v1.7.1/include/erofs_fs.h#L194-L204
// https://github.com/erofs/erofs-utils/blob/v1.7.1/include/erofs_fs.h#L246-L253
func xattrIbodySize(xattrCount uint16) uint64 {
	if xattrCount == 0 {
		return 0
	}
	return xattrIbodyHeaderSize + uint64(xattrCount-1)*xattrIbodyUnitSize
}

// xattrIbodyOff returns the image offset of the inode's xattr area.
func (i *Inode) xattrIbodyOff() uint64 {
	if i.Layout() == InodeLayoutExtended {
		return i.image.sb.NidToOffset(i.nid) + InodeExtendedSize
	}
	return i.image.sb.NidToOffset(i.nid) + InodeCompactSize
}

// xattrEntry is a decoded extended attribute whose name and value slices point
// into the image bytes following struct erofs_xattr_entry:
// https://github.com/erofs/erofs-utils/blob/v1.7.1/include/erofs_fs.h#L231-L238
type xattrEntry struct {
	index uint8
	name  []byte
	value []byte
}

// validXattrName reports whether entry has a valid name for a supported
// prefix: non-empty suffix, no NUL bytes, and total length within
// XATTR_NAME_MAX. Unsupported and ACL indexes are not constrained here.
func validXattrName(entry xattrEntry) bool {
	prefix := xattrPrefix(entry.index)
	if prefix == "" {
		return true
	}
	return len(entry.name) != 0 &&
		len(prefix)+len(entry.name) <= linux.XATTR_NAME_MAX &&
		bytes.IndexByte(entry.name, 0) == -1
}

// xattrEntryAt returns the xattr entry at image offset off and its size
// rounded up to xattrEntrySize, matching EROFS_XATTR_ALIGN and
// erofs_xattr_entry_size:
// https://github.com/erofs/erofs-utils/blob/v1.7.1/include/erofs_fs.h#L255-L261
func (i *Image) xattrEntryAt(off uint64) (xattrEntry, uint64, error) {
	if off&(xattrEntrySize-1) != 0 || !i.checkRange(off, xattrEntrySize) {
		return xattrEntry{}, 0, linuxerr.EUCLEAN
	}
	header := (*xattrEntryHeader)(i.pointerAt(off))
	nameLen := uint64(header.nameLen)
	valueSize := uint64(header.valueSize)
	size := xattrEntrySize + nameLen + valueSize
	if !i.checkRange(off, size) {
		return xattrEntry{}, 0, linuxerr.EUCLEAN
	}
	nameOff := off + xattrEntrySize
	valueOff := nameOff + nameLen
	return xattrEntry{
		index: header.nameIndex,
		name:  i.bytes[nameOff:valueOff],
		value: i.bytes[valueOff : valueOff+valueSize],
	}, (size + xattrEntrySize - 1) &^ (xattrEntrySize - 1), nil
}

// forEachXattr calls fn for each xattr entry until fn returns false.
func (i *Inode) forEachXattr(fn func(xattrEntry) bool) error {
	if i.xattrCount == 0 {
		return nil
	}
	ibodySize := xattrIbodySize(i.xattrCount)
	ibodyOff := i.xattrIbodyOff()
	// Validate the declared xattr area before treating count 1 as header-only;
	// this walk is the single bounds check for the xattr area.
	if !i.image.checkRange(ibodyOff, ibodySize) {
		log.Warningf("Xattr area out of range at inode (nid=%v)", i.nid)
		return linuxerr.EUCLEAN
	}
	if i.xattrCount == 1 {
		// The format reserves a header-only area, so it is unsupported, not
		// corrupt.
		return linuxerr.ENOTSUP
	}
	header := (*xattrIbodyHeader)(i.image.pointerAt(ibodyOff))
	sharedCount := uint64(header.sharedCount)
	pos := xattrIbodyHeaderSize + sharedCount*xattrSharedIDSize
	if pos > ibodySize {
		log.Warningf("Shared xattr IDs exceed xattr area at inode (nid=%v)", i.nid)
		return linuxerr.EUCLEAN
	}
	for pos < ibodySize {
		entry, size, err := i.image.xattrEntryAt(ibodyOff + pos)
		if err != nil {
			log.Warningf("Corrupted inline xattr at inode (nid=%v): %v", i.nid, err)
			return err
		}
		if size > ibodySize-pos {
			log.Warningf("Inline xattr exceeds xattr area at inode (nid=%v)", i.nid)
			return linuxerr.EUCLEAN
		}
		if !validXattrName(entry) {
			log.Warningf("Invalid inline xattr name at inode (nid=%v)", i.nid)
			return linuxerr.EUCLEAN
		}
		if !fn(entry) {
			return nil
		}
		pos += size
	}
	sharedBase := i.image.sb.BlockAddrToOffset(i.image.sb.XattrBlockAddr)
	for j := uint64(0); j < sharedCount; j++ {
		id := *(*uint32)(i.image.pointerAt(ibodyOff + xattrIbodyHeaderSize + j*xattrSharedIDSize))
		// Shared xattr IDs are in 4-byte units from XattrBlockAddr; see
		// xattrblock_addr and xattrblock_offset:
		// https://github.com/erofs/erofs-utils/blob/v1.7.1/include/erofs/xattr.h#L27-L38
		entry, _, err := i.image.xattrEntryAt(sharedBase + uint64(id)*xattrSharedIDSize)
		if err != nil {
			log.Warningf("Corrupted shared xattr at inode (nid=%v): %v", i.nid, err)
			return err
		}
		if !validXattrName(entry) {
			log.Warningf("Invalid shared xattr name at inode (nid=%v)", i.nid)
			return linuxerr.EUCLEAN
		}
		if !fn(entry) {
			return nil
		}
	}
	return nil
}

// validateXattrs validates the inode's xattr area and rejects inodes with
// POSIX ACLs.
func (i *Inode) validateXattrs() error {
	var hasACL bool
	err := i.forEachXattr(func(entry xattrEntry) bool {
		hasACL = entry.index == xattrIndexPosixACLAccess || entry.index == xattrIndexPosixACLDefault
		return !hasACL
	})
	if linuxerr.Equals(linuxerr.ENOTSUP, err) {
		// A valid header-only xattr area holds no entries, so no ACL.
		return nil
	}
	if err != nil {
		return err
	}
	if hasACL {
		log.Warningf("Unsupported POSIX ACL at inode (nid=%v)", i.nid)
		return linuxerr.ENOTSUP
	}
	return nil
}

// ListXattrs returns the names of the user, trusted, and security xattrs.
func (i *Inode) ListXattrs() ([]string, error) {
	if i.xattrCount == 0 {
		return nil, nil
	}
	var names []string
	if err := i.forEachXattr(func(entry xattrEntry) bool {
		if prefix := xattrPrefix(entry.index); prefix != "" {
			names = append(names, prefix+string(entry.name))
		}
		return true
	}); err != nil {
		return nil, err
	}
	return names, nil
}

// Xattr returns the value of the extended attribute with the given name.
func (i *Inode) Xattr(name string) (string, error) {
	for index, prefix := range xattrPrefixes {
		if prefix == "" {
			continue
		}
		suffix, ok := strings.CutPrefix(name, prefix)
		if !ok {
			continue
		}
		if suffix == "" {
			return "", linuxerr.EINVAL
		}
		if i.xattrCount == 0 {
			return "", linuxerr.ENODATA
		}
		var (
			value string
			found bool
		)
		if err := i.forEachXattr(func(entry xattrEntry) bool {
			if int(entry.index) == index && string(entry.name) == suffix {
				value, found = string(entry.value), true
			}
			return !found
		}); err != nil {
			return "", err
		}
		if !found {
			return "", linuxerr.ENODATA
		}
		return value, nil
	}
	return "", linuxerr.ENOTSUP
}
