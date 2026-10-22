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
	"strings"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/log"
)

// Extended attribute name indexes.
const (
	xattrIndexUser            = 1
	xattrIndexPosixACLAccess  = 2
	xattrIndexPosixACLDefault = 3
	xattrIndexTrusted         = 4
	xattrIndexSecurity        = 6
)

// Sizes of on-disk extended attribute structures in bytes.
const (
	xattrIbodyHeaderSize = 12
	xattrEntrySize       = 4
	xattrSharedIDSize    = 4
)

// xattrIbodyHeader is the on-disk header of an inode's extended attributes.
type xattrIbodyHeader struct {
	// h_name_filter, an optional filter of the names, is not used.
	_           uint32
	SharedCount uint8
	_           [7]byte
}

// xattrEntryHeader is the on-disk header of one extended attribute.
type xattrEntryHeader struct {
	NameLen   uint8
	NameIndex uint8
	ValueSize uint16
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

// xattrIbodySize returns the size of the xattr area for a nonzero XattrCount.
func xattrIbodySize(xattrCount uint16) uint64 {
	return xattrIbodyHeaderSize + uint64(xattrCount-1)*xattrEntrySize
}

// xattrIbodyOff returns the image offset of the inode's xattr area.
func (i *Inode) xattrIbodyOff() uint64 {
	if i.Layout() == InodeLayoutExtended {
		return i.image.sb.NidToOffset(i.nid) + InodeExtendedSize
	}
	return i.image.sb.NidToOffset(i.nid) + InodeCompactSize
}

// xattrEntry is an extended attribute entry within the image.
type xattrEntry struct {
	index uint8
	name  []byte
	value []byte
}

// xattrEntryAt returns the xattr entry at image offset off and its padded size.
func (i *Image) xattrEntryAt(off uint64) (xattrEntry, uint64, error) {
	if !i.checkRange(off, xattrEntrySize) {
		return xattrEntry{}, 0, linuxerr.EUCLEAN
	}
	header := (*xattrEntryHeader)(i.pointerAt(off))
	nameLen := uint64(header.NameLen)
	valueSize := uint64(header.ValueSize)
	size := xattrEntrySize + nameLen + valueSize
	if !i.checkRange(off, size) {
		return xattrEntry{}, 0, linuxerr.EUCLEAN
	}
	nameOff := off + xattrEntrySize
	valueOff := nameOff + nameLen
	return xattrEntry{
		index: header.NameIndex,
		name:  i.bytes[nameOff:valueOff],
		value: i.bytes[valueOff : valueOff+valueSize],
	}, (size + xattrEntrySize - 1) &^ (xattrEntrySize - 1), nil
}

// forEachXattr calls fn for each xattr entry until fn returns false.
func (i *Inode) forEachXattr(fn func(xattrEntry) bool) error {
	corruptionErr := func() error {
		log.Warningf("Corrupted xattrs at inode (nid=%v)", i.nid)
		return linuxerr.EUCLEAN
	}
	switch i.xattrCount {
	case 0:
		return nil
	case 1:
		// The format reserves a header-only area, so it is unsupported, not
		// corrupt.
		return linuxerr.ENOTSUP
	}
	ibodySize := xattrIbodySize(i.xattrCount)
	ibodyOff := i.xattrIbodyOff()
	// Check on every walk, since a restore can replace the image under inodes
	// loaded before it.
	if !i.image.checkRange(ibodyOff, ibodySize) {
		return corruptionErr()
	}
	header := (*xattrIbodyHeader)(i.image.pointerAt(ibodyOff))
	sharedCount := uint64(header.SharedCount)
	pos := xattrIbodyHeaderSize + sharedCount*xattrSharedIDSize
	if pos > ibodySize {
		return corruptionErr()
	}
	for pos < ibodySize {
		entry, size, err := i.image.xattrEntryAt(ibodyOff + pos)
		if err != nil || size > ibodySize-pos {
			return corruptionErr()
		}
		if !fn(entry) {
			return nil
		}
		pos += size
	}
	sharedBase := i.image.sb.BlockAddrToOffset(i.image.sb.XattrBlockAddr)
	for j := uint64(0); j < sharedCount; j++ {
		id := *(*uint32)(i.image.pointerAt(ibodyOff + xattrIbodyHeaderSize + j*xattrSharedIDSize))
		entry, _, err := i.image.xattrEntryAt(sharedBase + uint64(id)*xattrSharedIDSize)
		if err != nil {
			return corruptionErr()
		}
		if !fn(entry) {
			return nil
		}
	}
	return nil
}

// hasPosixACL reports whether the inode has a POSIX access or default ACL.
func (i *Inode) hasPosixACL() (bool, error) {
	// An xattr area with only its header holds no entries, so no ACL.
	if i.xattrCount == 1 {
		return false, nil
	}
	var found bool
	err := i.forEachXattr(func(entry xattrEntry) bool {
		found = entry.index == xattrIndexPosixACLAccess || entry.index == xattrIndexPosixACLDefault
		return !found
	})
	return found, err
}

// ListXattrs returns the names of the user, trusted, and security xattrs.
func (i *Inode) ListXattrs() ([]string, error) {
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
		suffix, ok := strings.CutPrefix(name, prefix)
		if prefix == "" || !ok {
			continue
		}
		if suffix == "" {
			return "", linuxerr.EINVAL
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
