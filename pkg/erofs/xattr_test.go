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
	"math"
	"slices"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
)

const (
	inlineNid      = 0
	chunkNid       = 32
	sharedOnlyNid  = 64
	chunkDataBlock = 2
	// sharedUserID is not 0, so it must be scaled to find the entry.
	sharedUserID  = 1
	sharedUserID2 = 6
)

var (
	inlineInodeOff     = int(hostarch.PageSize)
	chunkInodeOff      = int(hostarch.PageSize) + chunkNid<<InodeSlotBits
	sharedOnlyInodeOff = int(hostarch.PageSize) + sharedOnlyNid<<InodeSlotBits
	inlineIbodyOff     = inlineInodeOff + InodeCompactSize
	chunkIbodyOff      = chunkInodeOff + InodeExtendedSize
	sharedOnlyIbodyOff = sharedOnlyInodeOff + InodeCompactSize
	sharedXattrOff     = 3 * int(hostarch.PageSize)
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

// xattrImage builds an image with xattrs on three inodes, applying mutate
// first.
func xattrImage(t *testing.T, mutate func([]byte)) *Image {
	t.Helper()
	data := make([]byte, 4*hostarch.PageSize)
	sb := SuperBlock{Magic: SuperBlockMagicV1, BlockSizeBits: uint8(hostarch.PageShift), Blocks: 4, MetaBlockAddr: 1, XattrBlockAddr: 3, FeatureIncompat: FeatureIncompatChunkedFile}
	sb.MarshalUnsafe(data[SuperBlockOffset:])

	_ = putXattrEntry(data, sharedXattrOff+sharedUserID*4, testXattr{index: xattrIndexUser, name: "shared", value: []byte("s")})
	_ = putXattrEntry(data, sharedXattrOff+sharedUserID2*4, testXattr{index: xattrIndexUser, name: "shared2", value: []byte("s2")})

	count, end := putXattrIbody(data, inlineIbodyOff, []uint32{sharedUserID}, []testXattr{
		// 4-byte-aligned entry (4+4+0=8) with empty value, followed by another
		// entry.
		{index: xattrIndexUser, name: "empt", value: nil},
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

	count, _ = putXattrIbody(data, sharedOnlyIbodyOff, []uint32{sharedUserID, sharedUserID2}, nil)
	sharedOnly := InodeCompact{Format: InodeDataLayoutFlatPlain << InodeDataLayoutBit, XattrCount: count, Mode: linux.S_IFREG | 0644, Nlink: 1}
	sharedOnly.MarshalUnsafe(data[sharedOnlyInodeOff:])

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

func TestXattrLayout(t *testing.T) {
	// Verify the on-disk structure sizes independently of unsafe.Sizeof.
	if xattrIbodyHeaderSize != 12 {
		t.Errorf("xattrIbodyHeaderSize = %d, want 12", xattrIbodyHeaderSize)
	}
	if xattrEntrySize != 4 {
		t.Errorf("xattrEntrySize = %d, want 4", xattrEntrySize)
	}
	if xattrSharedIDSize != 4 {
		t.Errorf("xattrSharedIDSize = %d, want 4", xattrSharedIDSize)
	}
	if xattrIbodyUnitSize != 4 {
		t.Errorf("xattrIbodyUnitSize = %d, want 4", xattrIbodyUnitSize)
	}
	for _, tc := range []struct {
		count uint16
		want  uint64
	}{
		{count: 0, want: 0},
		{count: 1, want: 12},
		{count: 2, want: 16},
		{count: math.MaxUint16, want: 12 + (math.MaxUint16-1)*4},
	} {
		if got := xattrIbodySize(tc.count); got != tc.want {
			t.Errorf("xattrIbodySize(%d) = %d, want %d", tc.count, got, tc.want)
		}
	}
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
				"user.empt":   "",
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
		{
			nid:    sharedOnlyNid,
			values: map[string]string{"user.shared": "s", "user.shared2": "s2"},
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
	// Verify that a supported xattr whose total length is exactly XATTR_NAME_MAX
	// is accepted on load and readable.
	maxSuffix := strings.Repeat("a", linux.XATTR_NAME_MAX-len(linux.XATTR_USER_PREFIX))
	maxImg := xattrImage(t, func(data []byte) {
		count, _ := putXattrIbody(data, inlineIbodyOff, nil, []testXattr{
			{index: xattrIndexUser, name: maxSuffix, value: []byte("max")},
		})
		setInlineXattrCount(data, count)
	})
	maxInode, err := maxImg.Inode(inlineNid)
	if err != nil {
		t.Fatalf("Inode() with XATTR_NAME_MAX name failed: %v", err)
	}
	if got, err := maxInode.Xattr(linux.XATTR_USER_PREFIX + maxSuffix); err != nil || got != "max" {
		t.Errorf("Xattr(max) = %q, %v, want %q", got, err, "max")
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

	// An inode whose xattr area straddles a block boundary keeps its inline
	// tail in the following block. Build a standalone 3-block image with the
	// compact inode 64 bytes before the end of block 1 so its 36-byte xattr
	// area extends into block 2 without overlapping any other inode's data.
	straddleNid := uint64(hostarch.PageSize/InodeCompactSize - 2)
	straddleOff := int(hostarch.PageSize) + int(straddleNid)<<InodeSlotBits
	straddleData := make([]byte, 3*hostarch.PageSize)
	sb := SuperBlock{
		Magic:         SuperBlockMagicV1,
		BlockSizeBits: uint8(hostarch.PageShift),
		Blocks:        3,
		MetaBlockAddr: 1,
	}
	sb.MarshalUnsafe(straddleData[SuperBlockOffset:])
	count, end := putXattrIbody(straddleData, straddleOff+InodeCompactSize, nil, []testXattr{
		// 12-byte header + 24-byte entry = 36 bytes, straddling the boundary.
		{index: xattrIndexUser, name: "straddle", value: []byte("straddle-val")},
	})
	ino := InodeCompact{
		Format:     InodeDataLayoutFlatInline << InodeDataLayoutBit,
		XattrCount: count,
		Mode:       linux.S_IFREG | 0644,
		Nlink:      1,
		Size:       uint32(len(inlineData)),
	}
	ino.MarshalUnsafe(straddleData[straddleOff:])
	copy(straddleData[end:], inlineData)
	straddleImg, err := OpenImage(tempFile(t, straddleData))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(straddleImg.Close)
	straddle, err := straddleImg.Inode(straddleNid)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := straddle.Xattr("user.straddle"); err != nil || got != "straddle-val" {
		t.Errorf("straddling Xattr(user.straddle) = %q, %v, want %q", got, err, "straddle-val")
	}
	extent, err = straddle.MapBlocks(0)
	if err != nil {
		t.Fatal(err)
	}
	got, err = straddleImg.BytesAt(extent.ImageOff, uint64(len(inlineData)))
	if err != nil || !bytes.Equal(got, inlineData) {
		t.Errorf("straddling inline data = %q, %v, want %q", got, err, inlineData)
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
			// Place the inode near the end of the image so the inline entry's
			// declared value extends past len(data), exercising xattrEntryAt's
			// error path in the inline loop at any page size.
			name: "inline entry past image",
			nid:  uint64(3*hostarch.PageSize/InodeCompactSize - 2),
			mutate: func(data []byte) {
				off := len(data) - 2*InodeCompactSize
				ibodyOff := off + InodeCompactSize
				count, _ := putXattrIbody(data, ibodyOff, nil, []testXattr{{index: xattrIndexUser, name: "x"}})
				binary.LittleEndian.PutUint16(data[ibodyOff+12+2:], 0xffff)
				ino := InodeCompact{XattrCount: count, Mode: linux.S_IFREG | 0644, Nlink: 1}
				ino.MarshalUnsafe(data[off:])
			},
		},
		{
			name: "embedded NUL in xattr name",
			nid:  inlineNid,
			mutate: func(data []byte) {
				count, _ := putXattrIbody(data, inlineIbodyOff, nil, []testXattr{
					{index: xattrIndexUser, name: "a\x00trusted.b", value: []byte("v")},
				})
				setInlineXattrCount(data, count)
			},
		},
		{
			name: "embedded NUL in shared xattr name",
			nid:  sharedOnlyNid,
			mutate: func(data []byte) {
				_ = putXattrEntry(data, sharedXattrOff+sharedUserID*4, testXattr{
					index: xattrIndexUser,
					name:  "a\x00b",
					value: []byte("v"),
				})
			},
		},
		{
			name: "empty suffix on supported prefix",
			nid:  inlineNid,
			mutate: func(data []byte) {
				count, _ := putXattrIbody(data, inlineIbodyOff, nil, []testXattr{
					{index: xattrIndexUser, name: "", value: []byte("v")},
				})
				setInlineXattrCount(data, count)
			},
		},
		{
			name: "xattr name exceeds XATTR_NAME_MAX",
			nid:  inlineNid,
			mutate: func(data []byte) {
				tooLong := strings.Repeat("a", linux.XATTR_NAME_MAX-len(linux.XATTR_USER_PREFIX)+1)
				count, _ := putXattrIbody(data, inlineIbodyOff, nil, []testXattr{
					{index: xattrIndexUser, name: tooLong, value: []byte("v")},
				})
				setInlineXattrCount(data, count)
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
			// A compact flat-plain inode in the last slot has no room for its
			// declared 12-byte xattr header.
			name: "header-only xattr area past image",
			nid:  uint64(3*hostarch.PageSize/InodeCompactSize - 1),
			mutate: func(data []byte) {
				ino := InodeCompact{XattrCount: 1, Mode: linux.S_IFREG | 0644, Nlink: 1}
				ino.MarshalUnsafe(data[len(data)-InodeCompactSize:])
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
	lastSlotNid := uint64(3*hostarch.PageSize/InodeCompactSize - 1)
	for _, tc := range []struct {
		name     string
		nid      uint64
		mutate   func([]byte)
		wantData []byte
		listErr  *errors.Error
		getErr   *errors.Error
	}{
		{
			name: "no xattr area",
			nid:  inlineNid,
			mutate: func(data []byte) {
				setInlineXattrCount(data, 0)
				copy(data[inlineIbodyOff:], inlineData)
			},
			wantData: inlineData,
			getErr:   linuxerr.ENODATA,
		},
		{
			name: "no xattr area in last slot",
			nid:  lastSlotNid,
			mutate: func(data []byte) {
				ino := InodeCompact{XattrCount: 0, Mode: linux.S_IFREG | 0644, Nlink: 1}
				ino.MarshalUnsafe(data[len(data)-InodeCompactSize:])
			},
			getErr: linuxerr.ENODATA,
		},
		{
			name: "header only",
			nid:  inlineNid,
			mutate: func(data []byte) {
				count, end := putXattrIbody(data, inlineIbodyOff, nil, nil)
				setInlineXattrCount(data, count)
				copy(data[end:], inlineData)
			},
			wantData: inlineData,
			listErr:  linuxerr.ENOTSUP,
			getErr:   linuxerr.ENOTSUP,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image := xattrImage(t, tc.mutate)
			inode, err := image.Inode(tc.nid)
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantData != nil {
				extent, err := inode.MapBlocks(0)
				if err != nil {
					t.Fatal(err)
				}
				if got, err := image.BytesAt(extent.ImageOff, uint64(len(tc.wantData))); err != nil || !bytes.Equal(got, tc.wantData) {
					t.Errorf("inline data = %q, %v, want %q", got, err, tc.wantData)
				}
			}
			if names, err := inode.ListXattrs(); len(names) != 0 || !linuxerr.Equals(tc.listErr, err) {
				t.Errorf("ListXattrs() = %q, %v, want no names, %v", names, err, tc.listErr)
			}
			if _, err := inode.Xattr("user.inline"); !linuxerr.Equals(tc.getErr, err) {
				t.Errorf("Xattr() error = %v, want %v", err, tc.getErr)
			}
			if _, err := inode.Xattr("user."); !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Errorf("Xattr(user.) error = %v, want EINVAL", err)
			}
			if _, err := inode.Xattr("foo.bar"); !linuxerr.Equals(linuxerr.ENOTSUP, err) {
				t.Errorf("Xattr(foo.bar) error = %v, want ENOTSUP", err)
			}
		})
	}
}

func TestPosixACLRejected(t *testing.T) {
	x := linux.PosixACLXattr{
		Version: linux.POSIX_ACL_XATTR_VERSION,
		Entries: []linux.PosixACLXattrEntry{
			{Tag: linux.ACL_USER_OBJ, Perm: linux.ACL_READ | linux.ACL_WRITE, ID: linux.ACL_UNDEFINED_ID},
			{Tag: linux.ACL_USER, Perm: linux.ACL_READ, ID: 1000},
			{Tag: linux.ACL_GROUP_OBJ, Perm: linux.ACL_READ, ID: linux.ACL_UNDEFINED_ID},
			{Tag: linux.ACL_MASK, Perm: linux.ACL_READ, ID: linux.ACL_UNDEFINED_ID},
			{Tag: linux.ACL_OTHER, Perm: linux.ACL_READ, ID: linux.ACL_UNDEFINED_ID},
		},
	}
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
				off := sharedXattrOff + 4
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
