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

// Package erofs builds and mounts a fixture EROFS image for syscall tests.
package erofs

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/erofs"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/test/testutil"
)

// On-disk EROFS xattr name indexes:
// https://github.com/erofs/erofs-utils/blob/v1.7.1/include/erofs_fs.h#L212-L218
const (
	xattrIndexUser     = 1
	xattrIndexTrusted  = 4
	xattrIndexSecurity = 6
)

// Fixed on-disk EROFS xattr layout sizes in bytes:
// https://github.com/erofs/erofs-utils/blob/v1.7.1/include/erofs_fs.h#L205-L210
// https://github.com/erofs/erofs-utils/blob/v1.7.1/include/erofs_fs.h#L231-L261
const (
	xattrIbodyHeaderSize = 12
	xattrEntrySize       = 4
	xattrUnitSize        = 4
)

type xattrSpec struct {
	index uint8
	name  string
	value []byte
}

type direntSpec struct {
	name     string
	nid      uint64
	fileType uint8
}

// encodeXattrEntry appends one aligned EROFS xattr entry to buf.
func encodeXattrEntry(buf []byte, x xattrSpec) []byte {
	buf = append(buf, uint8(len(x.name)), x.index)
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(x.value)))
	buf = append(buf, x.name...)
	buf = append(buf, x.value...)
	for len(buf)%xattrEntrySize != 0 {
		buf = append(buf, 0)
	}
	return buf
}

// encodeXattrIbody encodes an inode's xattr body and returns its bytes and
// on-disk i_xattr_icount value.
func encodeXattrIbody(shared []uint32, inline []xattrSpec) ([]byte, uint16) {
	if len(shared) == 0 && len(inline) == 0 {
		return nil, 0
	}
	buf := make([]byte, xattrIbodyHeaderSize)
	buf[4] = uint8(len(shared))
	for _, id := range shared {
		buf = binary.LittleEndian.AppendUint32(buf, id)
	}
	for _, x := range inline {
		buf = encodeXattrEntry(buf, x)
	}
	count := uint16((len(buf)-xattrIbodyHeaderSize)/xattrUnitSize + 1)
	return buf, count
}

// dirBlockSize returns the encoded byte size of a single-block directory.
func dirBlockSize(entries []direntSpec) int {
	size := len(entries) * erofs.DirentSize
	for _, e := range entries {
		size += len(e.name)
	}
	return size
}

// encodeDirBlock encodes a sorted single-block EROFS directory.
func encodeDirBlock(entries []direntSpec) []byte {
	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b direntSpec) int {
		return cmp.Compare(a.name, b.name)
	})
	nameOff := uint16(len(sorted) * erofs.DirentSize)
	var names []byte
	dirBytes := make([]byte, int(nameOff))
	for i, e := range sorted {
		d := erofs.Dirent{
			NidLow:   uint32(e.nid),
			NidHigh:  uint32(e.nid >> 32),
			NameOff:  nameOff + uint16(len(names)),
			FileType: e.fileType,
		}
		d.MarshalUnsafe(dirBytes[i*erofs.DirentSize:])
		names = append(names, e.name...)
	}
	return append(dirBytes, names...)
}

// fileCapV3NetRaw returns a v3 security.capability granting CAP_NET_RAW with
// root ID 0.
func fileCapV3NetRaw() []byte {
	caps := linux.VfsNsCapData{
		VfsCapData: linux.VfsCapData{
			MagicEtc:    linux.VFS_CAP_REVISION_3 | linux.VFS_CAP_FLAGS_EFFECTIVE,
			PermittedLo: 1 << linux.CAP_NET_RAW,
		},
		RootID: 0,
	}
	return []byte(caps.ToString())
}

// imageBuilder writes compact and extended inodes into block-aligned metadata
// blocks followed by shared xattrs and flat-plain data blocks.
type imageBuilder struct {
	blockSize int
	meta      []byte
	inos      uint64
}

// newImageBuilder returns a builder with slot 0 reserved so every inode gets a
// nonzero nid and inode number.
func newImageBuilder(blockSize int) *imageBuilder {
	return &imageBuilder{
		blockSize: blockSize,
		meta:      make([]byte, 1<<erofs.InodeSlotBits),
	}
}

// allocInode reserves space in the metadata area for an inode, its xattr body,
// and any inline data, advancing to the next block when inline data would cross
// a block boundary. It returns the inode nid and byte offset inside meta.
func (b *imageBuilder) allocInode(inodeSize, xattrSize, inlineSize int) (uint64, int) {
	const slotSize = 1 << erofs.InodeSlotBits
	off := (len(b.meta) + slotSize - 1) &^ (slotSize - 1)
	if inlineSize > 0 {
		inlineStart := off + inodeSize + xattrSize
		rem := b.blockSize - (inlineStart % b.blockSize)
		if inlineSize > rem {
			off = (off + b.blockSize - 1) &^ (b.blockSize - 1)
		}
	}
	end := off + inodeSize + xattrSize + inlineSize
	if end > len(b.meta) {
		b.meta = append(b.meta, make([]byte, end-len(b.meta))...)
	}
	b.inos++
	return uint64(off >> erofs.InodeSlotBits), off
}

// writeCompactAt writes a compact inode, xattr body, and optional inline data
// at byte offset off inside meta.
func (b *imageBuilder) writeCompactAt(off int, ino erofs.InodeCompact, xattrBytes, inlineData []byte) {
	ino.MarshalUnsafe(b.meta[off:])
	copy(b.meta[off+erofs.InodeCompactSize:], xattrBytes)
	copy(b.meta[off+erofs.InodeCompactSize+len(xattrBytes):], inlineData)
}

// addCompact adds a compact inode with nlink 1 and returns its nid.
func (b *imageBuilder) addCompact(mode uint16, shared []uint32, inlineXattrs []xattrSpec, inlineData []byte) uint64 {
	xattrBytes, xattrCount := encodeXattrIbody(shared, inlineXattrs)
	nid, off := b.allocInode(erofs.InodeCompactSize, len(xattrBytes), len(inlineData))
	layout := uint16(erofs.InodeDataLayoutFlatPlain)
	if len(inlineData) > 0 {
		layout = erofs.InodeDataLayoutFlatInline
	}
	b.writeCompactAt(off, erofs.InodeCompact{
		Format:     layout << erofs.InodeDataLayoutBit,
		XattrCount: xattrCount,
		Mode:       mode,
		Size:       uint32(len(inlineData)),
		Nlink:      1,
		Ino:        uint32(nid),
	}, xattrBytes, inlineData)
	return nid
}

// addExtendedEmpty adds an empty extended regular inode with shared xattrs and
// returns its nid.
func (b *imageBuilder) addExtendedEmpty(mode uint16, shared []uint32) uint64 {
	xattrBytes, xattrCount := encodeXattrIbody(shared, nil)
	nid, off := b.allocInode(erofs.InodeExtendedSize, len(xattrBytes), 0)
	ino := erofs.InodeExtended{
		Format:     erofs.InodeLayoutExtended<<erofs.InodeLayoutBit | erofs.InodeDataLayoutFlatPlain<<erofs.InodeDataLayoutBit,
		XattrCount: xattrCount,
		Mode:       mode,
		Nlink:      1,
		Ino:        uint32(nid),
	}
	ino.MarshalUnsafe(b.meta[off:])
	copy(b.meta[off+erofs.InodeExtendedSize:], xattrBytes)
	return nid
}

// buildFixtureImage builds an EROFS image containing regular, extended,
// directory, FIFO, symlink, and executable capability fixtures.
func buildFixtureImage() ([]byte, error) {
	capBinPath, err := testutil.FindFile("test/syscalls/linux/exec_check_creds")
	if err != nil {
		return nil, fmt.Errorf("finding exec_check_creds: %w", err)
	}
	capBinBytes, err := os.ReadFile(capBinPath)
	if err != nil {
		return nil, fmt.Errorf("reading exec_check_creds: %w", err)
	}

	blockSize := int(hostarch.PageSize)

	// Encode shared xattrs starting at offset 4 (ID 1) so shared IDs are
	// nonzero and must be scaled by 4.
	sharedBlock := make([]byte, 4)
	const sharedID1 = uint32(1)
	sharedBlock = encodeXattrEntry(sharedBlock, xattrSpec{
		index: xattrIndexUser,
		name:  "shared",
		value: []byte("shared-value"),
	})
	sharedID2 := uint32(len(sharedBlock) / xattrUnitSize)
	sharedBlock = encodeXattrEntry(sharedBlock, xattrSpec{
		index: xattrIndexUser,
		name:  "shared2",
		value: []byte("shared-value-2"),
	})
	if len(sharedBlock) > blockSize {
		return nil, fmt.Errorf("shared xattr block too large: %d > %d", len(sharedBlock), blockSize)
	}

	capV3 := fileCapV3NetRaw()
	b := newImageBuilder(blockSize)

	// Define root directory entries once so reserved and written sizes match.
	rootEntries := []direntSpec{
		{name: ".", fileType: linux.FT_DIR},
		{name: "..", fileType: linux.FT_DIR},
		{name: "capbin", fileType: linux.FT_REG_FILE},
		{name: "fifo", fileType: linux.FT_FIFO},
		{name: "noxattr", fileType: linux.FT_REG_FILE},
		{name: "opaque", fileType: linux.FT_DIR},
		{name: "reg", fileType: linux.FT_REG_FILE},
		{name: "shared", fileType: linux.FT_REG_FILE},
		{name: "symlink", fileType: linux.FT_SYMLINK},
		{name: "unreadable", fileType: linux.FT_REG_FILE},
	}
	rootXattrBytes, rootXattrCount := encodeXattrIbody(nil, []xattrSpec{
		{index: xattrIndexUser, name: "dir", value: []byte("dir-value")},
	})
	rootDirSize := dirBlockSize(rootEntries)
	rootNid, rootOff := b.allocInode(erofs.InodeCompactSize, len(rootXattrBytes), rootDirSize)

	// Reserve capbin; its flat-plain RawBlockAddr is filled once the metadata
	// block count is known.
	capBinXattrs, capBinXattrCount := encodeXattrIbody(nil, []xattrSpec{
		{index: xattrIndexSecurity, name: "capability", value: capV3},
	})
	capBinNid, capBinOff := b.allocInode(erofs.InodeCompactSize, len(capBinXattrs), 0)

	fifoNid := b.addCompact(linux.S_IFIFO|0200, nil, []xattrSpec{
		{index: xattrIndexUser, name: "u", value: []byte("u")},
		{index: xattrIndexTrusted, name: "t", value: []byte("t")},
		{index: xattrIndexSecurity, name: "s", value: []byte("s")},
	}, nil)

	noXattrNid := b.addCompact(linux.S_IFREG|0644, nil, nil, []byte("plain"))

	// Opaque directory for overlay lower-layer testing. Reserve its nid before
	// encoding "." so "." points to itself.
	opaqueXattrBytes, opaqueXattrCount := encodeXattrIbody(nil, []xattrSpec{
		{index: xattrIndexTrusted, name: "overlay.opaque", value: []byte("y")},
	})
	opaqueEntries := []direntSpec{
		{name: ".", fileType: linux.FT_DIR},
		{name: "..", nid: rootNid, fileType: linux.FT_DIR},
	}
	opaqueNid, opaqueOff := b.allocInode(erofs.InodeCompactSize, len(opaqueXattrBytes), dirBlockSize(opaqueEntries))
	opaqueEntries[0].nid = opaqueNid
	opaqueDirBytes := encodeDirBlock(opaqueEntries)
	b.writeCompactAt(opaqueOff, erofs.InodeCompact{
		Format:     erofs.InodeDataLayoutFlatInline << erofs.InodeDataLayoutBit,
		XattrCount: opaqueXattrCount,
		Mode:       linux.S_IFDIR | 0755,
		Size:       uint32(len(opaqueDirBytes)),
		Nlink:      2,
		Ino:        uint32(opaqueNid),
	}, opaqueXattrBytes, opaqueDirBytes)

	regNid := b.addCompact(linux.S_IFREG|0644, []uint32{sharedID1}, []xattrSpec{
		{index: xattrIndexUser, name: "empty", value: nil},
		{index: xattrIndexUser, name: "inline", value: []byte("inline-value")},
		{index: xattrIndexTrusted, name: "t", value: []byte("trusted-value")},
		{index: xattrIndexSecurity, name: "s", value: []byte("security-value")},
		{index: xattrIndexSecurity, name: "capability", value: capV3},
	}, []byte("inline-data"))

	sharedNid := b.addExtendedEmpty(linux.S_IFREG|0644, []uint32{sharedID1, sharedID2})

	symlinkNid := b.addCompact(linux.S_IFLNK|0777, nil, []xattrSpec{
		{index: xattrIndexUser, name: "sym", value: []byte("sym")},
		{index: xattrIndexTrusted, name: "sym", value: []byte("tsym")},
		{index: xattrIndexSecurity, name: "sym", value: []byte("ssym")},
	}, []byte("reg"))

	unreadableNid := b.addCompact(linux.S_IFREG|0200, nil, []xattrSpec{
		{index: xattrIndexUser, name: "u", value: []byte("u")},
		{index: xattrIndexTrusted, name: "t", value: []byte("t")},
		{index: xattrIndexSecurity, name: "s", value: []byte("s")},
	}, nil)

	nids := map[string]uint64{
		".":          rootNid,
		"..":         rootNid,
		"capbin":     capBinNid,
		"fifo":       fifoNid,
		"noxattr":    noXattrNid,
		"opaque":     opaqueNid,
		"reg":        regNid,
		"shared":     sharedNid,
		"symlink":    symlinkNid,
		"unreadable": unreadableNid,
	}
	for i := range rootEntries {
		rootEntries[i].nid = nids[rootEntries[i].name]
	}
	rootDirBytes := encodeDirBlock(rootEntries)
	if len(rootDirBytes) != rootDirSize {
		return nil, fmt.Errorf("root dir size mismatch: got %d, want %d", len(rootDirBytes), rootDirSize)
	}
	b.writeCompactAt(rootOff, erofs.InodeCompact{
		Format:     erofs.InodeDataLayoutFlatInline << erofs.InodeDataLayoutBit,
		XattrCount: rootXattrCount,
		Mode:       linux.S_IFDIR | 0755,
		Size:       uint32(len(rootDirBytes)),
		Nlink:      3,
		Ino:        uint32(rootNid),
	}, rootXattrBytes, rootDirBytes)

	// Lay out blocks: [0: superblock] [1..metaBlocks: metadata]
	// [xattrBlockAddr: shared xattrs] [capDataBlockAddr..: capbin].
	const metaBlockAddr = uint32(1)
	metaBlocks := uint32((len(b.meta) + blockSize - 1) / blockSize)
	xattrBlockAddr := metaBlockAddr + metaBlocks
	capDataBlockAddr := xattrBlockAddr + 1
	capDataBlocks := uint32((len(capBinBytes) + blockSize - 1) / blockSize)
	totalBlocks := capDataBlockAddr + capDataBlocks

	b.writeCompactAt(capBinOff, erofs.InodeCompact{
		Format:       erofs.InodeDataLayoutFlatPlain << erofs.InodeDataLayoutBit,
		XattrCount:   capBinXattrCount,
		Mode:         linux.S_IFREG | 0755,
		Size:         uint32(len(capBinBytes)),
		RawBlockAddr: capDataBlockAddr,
		Nlink:        1,
		Ino:          uint32(capBinNid),
	}, capBinXattrs, nil)

	img := make([]byte, int(totalBlocks)*blockSize)
	sb := erofs.SuperBlock{
		Magic:          erofs.SuperBlockMagicV1,
		BlockSizeBits:  uint8(hostarch.PageShift),
		RootNid:        uint16(rootNid),
		Inodes:         b.inos,
		Blocks:         totalBlocks,
		MetaBlockAddr:  metaBlockAddr,
		XattrBlockAddr: xattrBlockAddr,
	}
	sb.MarshalUnsafe(img[erofs.SuperBlockOffset:])
	copy(img[int(metaBlockAddr)*blockSize:], b.meta)
	copy(img[int(xattrBlockAddr)*blockSize:], sharedBlock)
	copy(img[int(capDataBlockAddr)*blockSize:], capBinBytes)
	return img, nil
}

// WriteImage creates a temporary directory containing the fixture EROFS image
// and returns the image path and a cleanup function.
func WriteImage(parentDir string) (string, func(), error) {
	img, err := buildFixtureImage()
	if err != nil {
		return "", nil, err
	}
	dir, err := os.MkdirTemp(parentDir, "erofs-*")
	if err != nil {
		return "", nil, fmt.Errorf("creating EROFS image dir: %w", err)
	}
	imgPath := filepath.Join(dir, "image.erofs")
	if err := os.WriteFile(imgPath, img, 0600); err != nil {
		os.RemoveAll(dir)
		return "", nil, fmt.Errorf("writing EROFS image: %w", err)
	}
	return imgPath, func() { os.RemoveAll(dir) }, nil
}

// configureLoop attaches imgFD to loopFD with read-only and autoclear flags,
// using atomic LOOP_CONFIGURE when supported and falling back to LOOP_SET_FD
// plus LOOP_SET_STATUS64 on older kernels.
func configureLoop(loopFD, imgFD int) error {
	cfg := &unix.LoopConfig{
		Fd: uint32(imgFD),
		Info: unix.LoopInfo64{
			Flags: unix.LO_FLAGS_READ_ONLY | unix.LO_FLAGS_AUTOCLEAR,
		},
	}
	err := unix.IoctlLoopConfigure(loopFD, cfg)
	if err == nil || (!errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOTTY)) {
		return err
	}
	if err := unix.IoctlSetInt(loopFD, unix.LOOP_SET_FD, imgFD); err != nil {
		return err
	}
	if err := unix.IoctlLoopSetStatus64(loopFD, &cfg.Info); err != nil {
		_ = unix.IoctlSetInt(loopFD, unix.LOOP_CLR_FD, 0)
		return err
	}
	return nil
}

// mountLoop attaches imgPath to a read-only autoclear loop device and mounts it
// as EROFS at mntDir.
func mountLoop(imgPath, mntDir string) error {
	imgFD, err := unix.Open(imgPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("opening %s: %w", imgPath, err)
	}
	defer unix.Close(imgFD)

	ctlFD, err := unix.Open("/dev/loop-control", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("opening /dev/loop-control: %w", err)
	}
	defer unix.Close(ctlFD)

	// Retry loop allocation if another concurrent process claims the free loop
	// device between LOOP_CTL_GET_FREE and attaching imgFD.
	const maxAttempts = 8
	for attempt := 0; attempt < maxAttempts; attempt++ {
		loopNum, err := unix.IoctlRetInt(ctlFD, unix.LOOP_CTL_GET_FREE)
		if err != nil {
			return fmt.Errorf("LOOP_CTL_GET_FREE: %w", err)
		}
		loopPath := fmt.Sprintf("/dev/loop%d", loopNum)
		loopFD, err := unix.Open(loopPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return fmt.Errorf("opening %s: %w", loopPath, err)
		}
		if err := configureLoop(loopFD, imgFD); err != nil {
			unix.Close(loopFD)
			if errors.Is(err, unix.EBUSY) {
				continue
			}
			return fmt.Errorf("configuring %s: %w", loopPath, err)
		}
		if err := unix.Mount(loopPath, mntDir, "erofs", unix.MS_RDONLY|unix.MS_NODEV, ""); err != nil {
			_ = unix.IoctlSetInt(loopFD, unix.LOOP_CLR_FD, 0)
			unix.Close(loopFD)
			return fmt.Errorf("mounting %s on %s: %w", loopPath, mntDir, err)
		}
		// LO_FLAGS_AUTOCLEAR keeps the loop device attached while mounted and
		// detaches it automatically when mntDir is unmounted.
		unix.Close(loopFD)
		return nil
	}
	return fmt.Errorf("could not attach loop device after %d attempts", maxAttempts)
}

// MountNative writes and mounts the fixture EROFS image on the host kernel for
// native syscall tests. When the kernel lacks EROFS support (or when
// dedicatedKernel is false and the host lacks mount privileges), it logs a
// warning and returns an empty mount path and nil error so the test can skip.
func MountNative(canMount, dedicatedKernel bool) (string, func(), error) {
	if !canMount {
		if dedicatedKernel {
			return "", nil, fmt.Errorf("mounting native EROFS requires root and CAP_SYS_ADMIN on a dedicated kernel")
		}
		log.Warningf("Skipping native EROFS fixture mount: process lacks root CAP_SYS_ADMIN")
		return "", func() {}, nil
	}
	// Place the mount under /tmp with mode 0755 so unprivileged test threads
	// can traverse it regardless of TEST_TMPDIR's permissions.
	imgPath, rmDir, err := WriteImage("/tmp")
	if err != nil {
		return "", nil, err
	}
	dir := filepath.Dir(imgPath)
	mntDir := filepath.Join(dir, "mnt")
	if err := os.Mkdir(mntDir, 0755); err != nil {
		rmDir()
		return "", nil, fmt.Errorf("mkdir %s: %w", mntDir, err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		rmDir()
		return "", nil, fmt.Errorf("chmod %s: %w", dir, err)
	}
	// Try Linux 6.12+ file-backed EROFS first, then fall back to a loop device.
	err = unix.Mount(imgPath, mntDir, "erofs", unix.MS_RDONLY|unix.MS_NODEV, "")
	if errors.Is(err, unix.ENOTBLK) || errors.Is(err, unix.EINVAL) {
		err = mountLoop(imgPath, mntDir)
	}
	if err != nil {
		rmDir()
		if errors.Is(err, unix.ENODEV) || (!dedicatedKernel && (errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.ENOENT))) {
			log.Warningf("Skipping native EROFS fixture mount: %v", err)
			return "", func() {}, nil
		}
		return "", nil, fmt.Errorf("mounting native EROFS image: %w", err)
	}
	cleanup := func() {
		if err := unix.Unmount(mntDir, 0); errors.Is(err, unix.EBUSY) {
			_ = unix.Unmount(mntDir, unix.MNT_DETACH)
		}
		rmDir()
	}
	return mntDir, cleanup, nil
}
