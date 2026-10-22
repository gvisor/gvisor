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
	"encoding/binary"
	"fmt"
	"maps"
	"slices"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
)

const (
	inlineNid      = 0
	chunkNid       = 32
	chunkDataBlock = 2
	// sharedUserID is not 0, so it must be scaled to find the entry.
	sharedUserID = 1
)

var (
	inlineInodeOff = int(hostarch.PageSize)
	chunkInodeOff  = int(hostarch.PageSize) + chunkNid<<InodeSlotBits
	inlineIbodyOff = inlineInodeOff + InodeCompactSize
	chunkIbodyOff  = chunkInodeOff + InodeExtendedSize
	sharedXattrOff = 3 * int(hostarch.PageSize)
)

var inlineData = bytes.Repeat([]byte("inline"), 20)

type testXattr struct {
	index uint8
	name  string
	value []byte
}

// putXattrEntry writes an entry at data[off:] and returns its padded end.
func putXattrEntry(data []byte, off int, x testXattr) int {
	data[off] = uint8(len(x.name))
	data[off+1] = x.index
	binary.LittleEndian.PutUint16(data[off+2:], uint16(len(x.value)))
	off += 4
	off += copy(data[off:], x.name)
	off += copy(data[off:], x.value)
	return (off + 3) &^ 3
}

// putXattrIbody writes an xattr body at data[off:] and returns its count and
// end.
func putXattrIbody(data []byte, off int, shared []uint32, inline []testXattr) (uint16, int) {
	clear(data[off : off+12])
	data[off+4] = uint8(len(shared))
	end := off + 12
	for _, id := range shared {
		binary.LittleEndian.PutUint32(data[end:], id)
		end += 4
	}
	for _, x := range inline {
		end = putXattrEntry(data, end, x)
	}
	return uint16((end-off-12)/4 + 1), end
}

// setInlineXattrCount sets the xattr count of the inline inode in data.
func setInlineXattrCount(data []byte, count uint16) {
	var ino InodeCompact
	ino.UnmarshalUnsafe(data[inlineInodeOff:])
	ino.XattrCount = count
	ino.MarshalUnsafe(data[inlineInodeOff:])
}

// xattrImage builds an image with xattrs on two inodes, applying mutate first.
func xattrImage(t *testing.T, mutate func([]byte)) *Image {
	t.Helper()
	data := make([]byte, 4*hostarch.PageSize)
	sb := SuperBlock{Magic: SuperBlockMagicV1, BlockSizeBits: uint8(hostarch.PageShift), Blocks: 4, MetaBlockAddr: 1, XattrBlockAddr: 3, FeatureIncompat: FeatureIncompatChunkedFile}
	sb.MarshalUnsafe(data[SuperBlockOffset:])

	putXattrEntry(data, sharedXattrOff+sharedUserID*4, testXattr{index: xattrIndexUser, name: "shared", value: []byte("s")})

	count, end := putXattrIbody(data, inlineIbodyOff, []uint32{sharedUserID}, []testXattr{
		{index: xattrIndexUser, name: "inline", value: []byte("inline-value")},
		{index: xattrIndexTrusted, name: "t", value: []byte("trusted-value")},
		{index: xattrIndexSecurity, name: "s", value: []byte("security-value")},
		{index: 0, name: "none", value: []byte("v")},
		{index: 5, name: "lustre", value: []byte("v")},
		{index: 0x80 | xattrIndexUser, name: "long", value: []byte("v")},
	})
	ino := InodeCompact{Format: InodeDataLayoutFlatInline << InodeDataLayoutBit, XattrCount: count, Mode: linux.S_IFREG | 0755, Nlink: 1, Size: uint32(len(inlineData))}
	ino.MarshalUnsafe(data[inlineInodeOff:])
	copy(data[end:], inlineData)

	count, end = putXattrIbody(data, chunkIbodyOff, []uint32{sharedUserID}, []testXattr{
		{index: xattrIndexUser, name: "chunk", value: []byte("c")},
	})
	ext := InodeExtended{Format: InodeLayoutExtended<<InodeLayoutBit | InodeDataLayoutChunkBased<<InodeDataLayoutBit, XattrCount: count, Mode: linux.S_IFREG | 0644, Nlink: 1, Size: uint64(hostarch.PageSize), RawBlockAddr: ChunkFormatIndexes}
	ext.MarshalUnsafe(data[chunkInodeOff:])
	// This xattr body requires padding before the 8-byte chunk indexes.
	index := ChunkIndex{StartBlkLo: chunkDataBlock}
	index.MarshalUnsafe(data[(end+7)&^7:])

	if mutate != nil {
		mutate(data)
	}
	image, err := OpenImage(tempFile(t, data))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(image.Close)
	return image
}

func TestXattrs(t *testing.T) {
	image := xattrImage(t, nil)
	for _, tc := range []struct {
		nid    uint64
		values map[string]string
	}{
		{
			nid: inlineNid,
			values: map[string]string{
				"user.inline": "inline-value",
				"trusted.t":   "trusted-value",
				"security.s":  "security-value",
				"user.shared": "s",
			},
		},
		{
			nid:    chunkNid,
			values: map[string]string{"user.chunk": "c", "user.shared": "s"},
		},
	} {
		t.Run(fmt.Sprintf("nid=%d", tc.nid), func(t *testing.T) {
			inode, err := image.Inode(tc.nid)
			if err != nil {
				t.Fatal(err)
			}
			names, err := inode.ListXattrs()
			slices.Sort(names)
			if want := slices.Sorted(maps.Keys(tc.values)); err != nil || !slices.Equal(names, want) {
				t.Errorf("ListXattrs() = %q, %v, want %q", names, err, want)
			}
			for name, want := range tc.values {
				if got, err := inode.Xattr(name); err != nil || got != want {
					t.Errorf("Xattr(%q) = %q, %v, want %q", name, got, err, want)
				}
			}
		})
	}
}

func TestXattrNames(t *testing.T) {
	image := xattrImage(t, nil)
	inode, err := image.Inode(inlineNid)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		err  *errors.Error
	}{
		{name: "user.", err: linuxerr.EINVAL},
		{name: "user.inl", err: linuxerr.ENODATA},
		{name: "user.long", err: linuxerr.ENODATA},
		{name: "trusted.inline", err: linuxerr.ENODATA},
		{name: "system.posix_acl_access", err: linuxerr.ENOTSUP},
		{name: "foo.bar", err: linuxerr.ENOTSUP},
	} {
		if _, err := inode.Xattr(tc.name); !linuxerr.Equals(tc.err, err) {
			t.Errorf("Xattr(%q) error = %v, want %v", tc.name, err, tc.err)
		}
	}
}

func TestXattrDataOffsets(t *testing.T) {
	image := xattrImage(t, nil)
	inline, err := image.Inode(inlineNid)
	if err != nil {
		t.Fatal(err)
	}
	extent, err := inline.MapBlocks(0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := image.BytesAt(extent.ImageOff, uint64(len(inlineData)))
	if err != nil || !bytes.Equal(got, inlineData) {
		t.Errorf("inline data = %q, %v, want %q", got, err, inlineData)
	}
	chunk, err := image.Inode(chunkNid)
	if err != nil {
		t.Fatal(err)
	}
	if extent, err := chunk.MapBlocks(0); err != nil || extent.ImageOff != chunkDataBlock*uint64(hostarch.PageSize) {
		t.Errorf("MapBlocks(0) = %v, %v, want image offset %d", extent, err, chunkDataBlock*uint64(hostarch.PageSize))
	}
}

func TestInvalidXattrs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		nid    uint64
		mutate func([]byte)
	}{
		{
			// The id past the xattr area is valid. Only the SharedCount bound
			// rejects it.
			name: "shared ids past xattr area",
			nid:  inlineNid,
			mutate: func(data []byte) {
				count, _ := putXattrIbody(data, inlineIbodyOff, []uint32{sharedUserID, sharedUserID}, nil)
				setInlineXattrCount(data, count-1)
			},
		},
		{
			name: "inline entry past xattr area",
			nid:  inlineNid,
			mutate: func(data []byte) {
				count, _ := putXattrIbody(data, inlineIbodyOff, nil, []testXattr{{index: xattrIndexUser, name: "x"}})
				setInlineXattrCount(data, count-1)
			},
		},
		{
			name: "shared value past image",
			nid:  inlineNid,
			mutate: func(data []byte) {
				binary.LittleEndian.PutUint16(data[sharedXattrOff+sharedUserID*4+2:], 0xffff)
			},
		},
		{
			name: "shared id past image",
			nid:  chunkNid,
			mutate: func(data []byte) {
				binary.LittleEndian.PutUint32(data[chunkIbodyOff+12:], ^uint32(0))
			},
		},
		{
			// The inode is in the last slot of the image.
			name: "xattr area past image",
			nid:  uint64(3*hostarch.PageSize/InodeCompactSize - 1),
			mutate: func(data []byte) {
				ino := InodeCompact{XattrCount: 2, Mode: linux.S_IFREG | 0644, Nlink: 1}
				ino.MarshalUnsafe(data[len(data)-InodeCompactSize:])
			},
		},
		{
			name: "inline data past its block after the xattr area",
			nid:  inlineNid,
			mutate: func(data []byte) {
				var ino InodeCompact
				ino.UnmarshalUnsafe(data[inlineInodeOff:])
				ino.Size = uint32(hostarch.PageSize) - InodeCompactSize - 4
				ino.MarshalUnsafe(data[inlineInodeOff:])
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image := xattrImage(t, tc.mutate)
			if _, err := image.Inode(tc.nid); !linuxerr.Equals(linuxerr.EUCLEAN, err) {
				t.Errorf("Inode(%d) error = %v, want EUCLEAN", tc.nid, err)
			}
		})
	}
}

func TestInodeWithoutXattrEntries(t *testing.T) {
	for _, tc := range []struct {
		name    string
		count   uint16
		listErr *errors.Error
		getErr  *errors.Error
	}{
		{name: "no xattr area", count: 0, getErr: linuxerr.ENODATA},
		{name: "header only", count: 1, listErr: linuxerr.ENOTSUP, getErr: linuxerr.ENOTSUP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image := xattrImage(t, func(data []byte) { setInlineXattrCount(data, tc.count) })
			inode, err := image.Inode(inlineNid)
			if err != nil {
				t.Fatal(err)
			}
			if names, err := inode.ListXattrs(); len(names) != 0 || !linuxerr.Equals(tc.listErr, err) {
				t.Errorf("ListXattrs() = %q, %v, want no names, %v", names, err, tc.listErr)
			}
			if _, err := inode.Xattr("user.inline"); !linuxerr.Equals(tc.getErr, err) {
				t.Errorf("Xattr() error = %v, want %v", err, tc.getErr)
			}
		})
	}
}

func TestPosixACLRejected(t *testing.T) {
	x := linux.PosixACLXattr{Version: linux.POSIX_ACL_XATTR_VERSION, Entries: []linux.PosixACLXattrEntry{
		{Tag: linux.ACL_USER_OBJ, Perm: linux.ACL_READ | linux.ACL_WRITE, ID: linux.ACL_UNDEFINED_ID},
		{Tag: linux.ACL_USER, Perm: linux.ACL_READ, ID: 1000},
		{Tag: linux.ACL_GROUP_OBJ, Perm: linux.ACL_READ, ID: linux.ACL_UNDEFINED_ID},
		{Tag: linux.ACL_MASK, Perm: linux.ACL_READ, ID: linux.ACL_UNDEFINED_ID},
		{Tag: linux.ACL_OTHER, Perm: linux.ACL_READ, ID: linux.ACL_UNDEFINED_ID},
	}}
	acl := make([]byte, x.SizeBytes())
	x.MarshalBytes(acl)
	user := testXattr{index: xattrIndexUser, name: "u"}
	access := testXattr{index: xattrIndexPosixACLAccess, value: acl}
	for _, tc := range []struct {
		name   string
		shared []testXattr
		inline []testXattr
	}{
		{name: "access", inline: []testXattr{access}},
		{name: "default", inline: []testXattr{{index: xattrIndexPosixACLDefault, value: acl}}},
		{name: "after another entry", inline: []testXattr{user, access}},
		{name: "before another entry", inline: []testXattr{access, user}},
		{name: "shared", shared: []testXattr{user, access}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image := xattrImage(t, func(data []byte) {
				var ids []uint32
				off := sharedXattrOff
				for _, x := range tc.shared {
					ids = append(ids, uint32((off-sharedXattrOff)/4))
					off = putXattrEntry(data, off, x)
				}
				count, _ := putXattrIbody(data, inlineIbodyOff, ids, tc.inline)
				setInlineXattrCount(data, count)
			})
			if _, err := image.Inode(inlineNid); !linuxerr.Equals(linuxerr.ENOTSUP, err) {
				t.Errorf("Inode(%d) error = %v, want ENOTSUP", inlineNid, err)
			}
		})
	}
}
