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
	"io"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/erofs"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/bpffs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

const (
	testRootNid = 96
	testFileNid = 127
)

// newTestImage returns a 10-block image whose root directory contains the
// regular file "file", described by the compact inode file.
func newTestImage(features uint32, file erofs.InodeCompact) []byte {
	data := make([]byte, 10*hostarch.PageSize)
	sb := erofs.SuperBlock{Magic: erofs.SuperBlockMagicV1, BlockSizeBits: uint8(hostarch.PageShift), RootNid: testRootNid, Blocks: 10, FeatureIncompat: features}
	sb.MarshalUnsafe(data[erofs.SuperBlockOffset:])
	rootOff := testRootNid << erofs.InodeSlotBits
	root := erofs.InodeCompact{Format: erofs.InodeDataLayoutFlatInline << erofs.InodeDataLayoutBit, Mode: linux.S_IFDIR | 0755, Size: 16, Nlink: 2}
	root.MarshalUnsafe(data[rootOff:])
	dirent := erofs.Dirent{NidLow: testFileNid, NameOff: erofs.DirentSize, FileType: linux.FT_REG_FILE}
	dirent.MarshalUnsafe(data[rootOff+erofs.InodeCompactSize:])
	copy(data[rootOff+erofs.InodeCompactSize+erofs.DirentSize:], "file")
	file.Mode = linux.S_IFREG | 0444
	file.Nlink = 1
	file.MarshalUnsafe(data[testFileNid<<erofs.InodeSlotBits:])
	return data
}

// mountTestImage mounts image with a locally writable mount.
func mountTestImage(t *testing.T, image []byte) (context.Context, *vfs.VirtualFilesystem, vfs.VirtualDentry) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "image")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(image); err != nil {
		f.Close()
		t.Fatal(err)
	}
	imageFD, err := unix.Dup(int(f.Fd()))
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	ctx := contexttest.Context(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	t.Cleanup(mf.Destroy)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	vfsObj.MustRegisterFilesystemType(Name, &FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mntns, err := vfsObj.NewMountNamespace(ctx, auth.CredentialsFromContext(ctx), "", Name, &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{Data: fmt.Sprintf("ifd=%d", imageFD)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mntns.DecRef(ctx) })
	rootVD := mntns.Root(ctx)
	t.Cleanup(func() { rootVD.DecRef(ctx) })
	return vfs.WithRoot(vfs.WithMountNamespace(ctx, mntns), rootVD), vfsObj, rootVD
}

// openTestFile mounts image and opens its file "file".
func openTestFile(t *testing.T, image []byte) *regularFileFD {
	t.Helper()
	ctx, vfsObj, rootVD := mountTestImage(t, image)
	vfsfd, err := vfsObj.OpenAt(ctx, auth.CredentialsFromContext(ctx), &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse("file")}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { vfsfd.DecRef(ctx) })
	return vfsfd.Impl().(*regularFileFD)
}

func newPermissionTestImage(specialMode uint16) []byte {
	const regularName, specialName = "file", "special"
	const specialNid = testFileNid + 1
	const namesOffset = 2 * erofs.DirentSize
	image := newTestImage(0, erofs.InodeCompact{})
	rootOff := testRootNid << erofs.InodeSlotBits
	root := erofs.InodeCompact{
		Format: erofs.InodeDataLayoutFlatInline << erofs.InodeDataLayoutBit,
		Mode:   linux.S_IFDIR | 0755,
		Size:   uint32(namesOffset + len(regularName) + len(specialName)),
		Nlink:  2,
	}
	root.MarshalUnsafe(image[rootOff:])
	dir := image[rootOff+erofs.InodeCompactSize:]
	regular := erofs.Dirent{NidLow: testFileNid, NameOff: namesOffset, FileType: linux.FT_REG_FILE}
	regular.MarshalUnsafe(dir)
	special := erofs.Dirent{NidLow: specialNid, NameOff: uint16(namesOffset + len(regularName)), FileType: linux.FT_CHRDEV}
	special.MarshalUnsafe(dir[erofs.DirentSize:])
	copy(dir[namesOffset:], regularName+specialName)
	device := erofs.InodeCompact{Mode: linux.S_IFCHR | specialMode, Nlink: 1}
	device.MarshalUnsafe(image[specialNid<<erofs.InodeSlotBits:])
	return image
}

func TestReadOnlySuperblockPermissions(t *testing.T) {
	ctx, vfsObj, root := mountTestImage(t, newPermissionTestImage(0222))
	creds := auth.CredentialsFromContext(ctx)
	for _, tc := range []struct {
		name string
		mode vfs.AccessTypes
		want error
	}{
		{"file", vfs.MayRead | vfs.MayWrite, linuxerr.EROFS},
		{"file", vfs.MayWrite, linuxerr.EROFS},
		{"file", vfs.MayRead, linuxerr.EACCES},
		{".", vfs.MayRead | vfs.MayWrite, linuxerr.EROFS},
		{".", vfs.MayWrite, linuxerr.EROFS},
		{".", vfs.MayRead, linuxerr.EACCES},
		{"special", vfs.MayWrite, linuxerr.EACCES},
	} {
		pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(tc.name)}
		vd, err := vfsObj.GetDentryAt(ctx, creds, pop, &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("resolving %q: %v", tc.name, err)
		}
		_, err = bpffs.ProgramOf(ctx, creds, vd, tc.mode)
		vd.DecRef(ctx)
		if err != tc.want {
			t.Errorf("ProgramOf(%q, access %d) = %v, want %v", tc.name, tc.mode, err, tc.want)
		}
	}

	file := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("file")}
	if err := vfsObj.AccessAt(ctx, creds, vfs.MayWrite, file); err != linuxerr.EROFS {
		t.Errorf("AccessAt(W_OK) on regular file = %v, want EROFS", err)
	}
	special := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("special")}
	if err := vfsObj.SetMountReadOnly(root.Mount(), true); err != nil {
		t.Fatalf("setting local readonly: %v", err)
	}
	if err := vfsObj.AccessAt(ctx, creds, vfs.MayWrite, special); err != nil {
		t.Errorf("AccessAt(W_OK) on writable character device: %v", err)
	}
	if err := vfsObj.AccessAt(ctx, creds, vfs.MayRead|vfs.MayWrite, special); err != linuxerr.EACCES {
		t.Errorf("AccessAt(R_OK|W_OK) on write-only character device = %v, want EACCES", err)
	}
	deniedCtx, deniedVFS, deniedRoot := mountTestImage(t, newPermissionTestImage(0444))
	denied := &vfs.PathOperation{Root: deniedRoot, Start: deniedRoot, Path: fspath.Parse("special")}
	if err := deniedVFS.AccessAt(deniedCtx, auth.CredentialsFromContext(deniedCtx), vfs.MayWrite, denied); err != linuxerr.EACCES {
		t.Errorf("AccessAt(W_OK) on read-only character device = %v, want EACCES", err)
	}
}

func TestReadOnlySuperblockRemount(t *testing.T) {
	ctx, vfsObj, root := mountTestImage(t, newPermissionTestImage(0222))
	creds := auth.CredentialsFromContext(ctx)
	mnt := root.Mount()
	pop := &vfs.PathOperation{Root: root, Start: root}
	for _, scope := range []vfs.RemountScope{vfs.MountOnly, vfs.FilesystemAndMount} {
		if err := vfsObj.SetMountReadOnly(mnt, true); err != nil {
			t.Fatalf("setting local readonly: %v", err)
		}
		if err := vfsObj.RemountAt(ctx, creds, pop, &vfs.MountOptions{Flags: vfs.MountFlags{NoSUID: true}}, scope); err != nil {
			t.Fatalf("remount scope %d: %v", scope, err)
		}
		if opts := mnt.Options(); opts.ReadOnly || !opts.Flags.NoSUID {
			t.Errorf("remount scope %d did not apply local options: %+v", scope, opts)
		}
		err := mnt.CheckBeginWrite()
		if err == nil {
			mnt.EndWrite()
		}
		if err != linuxerr.EROFS {
			t.Errorf("remount scope %d left write admission = %v, want EROFS", scope, err)
		}
	}

	stat, err := vfsObj.StatFSAt(ctx, creds, pop)
	if err != nil {
		t.Fatalf("StatFSAt: %v", err)
	}
	if want := uint64(linux.ST_RDONLY | linux.ST_NOSUID); stat.Flags&want != want {
		t.Errorf("statfs flags = %#x, missing %#x", stat.Flags, want)
	}
	var buf bytes.Buffer
	if err := vfsObj.GenerateProcMounts(ctx, root, &buf); err != nil {
		t.Fatalf("generating /proc/mounts: %v", err)
	}
	if fields := strings.Fields(buf.String()); len(fields) < 4 || !strings.HasPrefix(fields[3], "ro,") {
		t.Errorf("/proc/mounts does not show the effective ro flag: %q", buf.String())
	}

	buf.Reset()
	if err := vfsObj.GenerateProcMountInfo(ctx, root, &buf); err != nil {
		t.Fatalf("generating mountinfo: %v", err)
	}
	local, superblock, ok := strings.Cut(buf.String(), " - ")
	mntFields, sbFields := strings.Fields(local), strings.Fields(superblock)
	if !ok || len(mntFields) < 6 || len(sbFields) < 3 ||
		!strings.HasPrefix(mntFields[5], "rw,") || !strings.HasPrefix(sbFields[2], "ro,") {
		t.Errorf("mountinfo does not show local rw and superblock ro: %q", buf.String())
	}
}

func TestResolvedInodePermissionsIgnoreMountPromise(t *testing.T) {
	ctx, vfsObj, root := mountTestImage(t, newPermissionTestImage(0222))
	creds := auth.CredentialsFromContext(ctx)
	file := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("file")}
	special := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("special")}
	retained, err := vfsObj.GetDentryAt(ctx, creds, file, &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("resolving file: %v", err)
	}
	defer retained.DecRef(ctx)
	replacement, err := vfsObj.GetDentryAt(ctx, creds, special, &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("resolving character device: %v", err)
	}
	defer replacement.DecRef(ctx)
	mnt := vfsObj.NewDisconnectedMount(replacement.Mount().Filesystem(), replacement.Dentry(), &vfs.MountOptions{})
	defer mnt.DecRef(ctx)
	if err := vfsObj.RegisterMountPromise(retained, vfs.MountPromiseOptions{}); err != nil {
		t.Fatalf("registering mount promise: %v", err)
	}
	if err := vfsObj.ConnectMountAt(ctx, creds, mnt, file); err != nil {
		t.Fatalf("resolving mount promise with device bind: %v", err)
	}
	stat, err := vfsObj.StatAt(ctx, creds, &vfs.PathOperation{Root: retained, Start: retained}, &vfs.StatOptions{Mask: linux.STATX_TYPE})
	if err != nil || linux.FileMode(stat.Mode).FileType() != linux.ModeCharacterDevice {
		t.Fatalf("public StatAt on retained start = mode %#o, %v; want promised device", stat.Mode, err)
	}
	if err := vfs.CheckResolvedInodePermissions(ctx, creds, retained, vfs.MayRead); err != nil {
		t.Errorf("reading retained regular inode: %v", err)
	}
	if _, err := bpffs.ProgramOf(ctx, creds, retained, vfs.MayWrite); err != linuxerr.EROFS {
		t.Errorf("ProgramOf write on retained regular inode = %v, want EROFS", err)
	}
}

func TestReadSpansInlineTail(t *testing.T) {
	size := int64(hostarch.PageSize) + 904
	for _, useRead := range []bool{false, true} {
		t.Run(fmt.Sprintf("read=%t", useRead), func(t *testing.T) {
			data := newTestImage(0, erofs.InodeCompact{Format: erofs.InodeDataLayoutFlatInline << erofs.InodeDataLayoutBit, Size: uint32(size), RawBlockAddr: 4})
			want := make([]byte, size)
			for i := range want {
				want[i] = byte(i % 251)
			}
			copy(data[4*hostarch.PageSize:], want[:hostarch.PageSize])
			copy(data[testFileNid<<erofs.InodeSlotBits+erofs.InodeCompactSize:], want[hostarch.PageSize:])
			fd := openTestFile(t, data)
			fd.inode().fs.useReadForIO = useRead
			got := make([]byte, 2*hostarch.PageSize)
			n, err := fd.PRead(contexttest.Context(t), usermem.BytesIOSequence(got), 0, vfs.ReadOptions{})
			if err != nil && err != io.EOF {
				t.Fatalf("PRead: %v", err)
			}
			if n != size || !bytes.Equal(got[:n], want) {
				t.Fatalf("PRead returned %d bytes, want all %d", n, size)
			}
		})
	}
}

func newInlineTailImage(blockBits uint8, data []byte) []byte {
	const rootNid, fileNid = 96, 100
	blockSize := 1 << blockBits
	tailOff := len(data) &^ (blockSize - 1)
	blocks := 1 + tailOff/blockSize
	image := make([]byte, blocks*blockSize)
	sb := erofs.SuperBlock{Magic: erofs.SuperBlockMagicV1, BlockSizeBits: blockBits, RootNid: rootNid, Blocks: uint32(blocks)}
	sb.MarshalUnsafe(image[erofs.SuperBlockOffset:])
	rootOff := rootNid << erofs.InodeSlotBits
	root := erofs.InodeCompact{Format: erofs.InodeDataLayoutFlatInline << erofs.InodeDataLayoutBit, Mode: linux.S_IFDIR | 0755, Size: 16, Nlink: 2}
	root.MarshalUnsafe(image[rootOff:])
	dirent := erofs.Dirent{NidLow: fileNid, NameOff: erofs.DirentSize, FileType: 1}
	dirent.MarshalUnsafe(image[rootOff+erofs.InodeCompactSize:])
	copy(image[rootOff+erofs.InodeCompactSize+erofs.DirentSize:], "file")
	fileOff := fileNid << erofs.InodeSlotBits
	file := erofs.InodeCompact{Format: erofs.InodeDataLayoutFlatInline << erofs.InodeDataLayoutBit, Mode: linux.S_IFREG | 0444, Nlink: 1, Size: uint32(len(data)), RawBlockAddr: 1}
	file.MarshalUnsafe(image[fileOff:])
	copy(image[blockSize:], data[:tailOff])
	tail := image[fileOff+erofs.InodeCompactSize : blockSize]
	for i := copy(tail, data[tailOff:]); i < len(tail); i++ {
		tail[i] = 0xff
	}
	return image
}

func checkMapping(t *testing.T, fd *regularFileFD, r memmap.MappableRange, want []byte) []memmap.Translation {
	t.Helper()
	ts, err := fd.inode().Translate(contexttest.Context(t), r, r, hostarch.Read)
	if err := memmap.CheckTranslateResult(r, r, hostarch.Read, ts, err); err != nil {
		t.Fatalf("Translate(%v): %v", r, err)
	}
	got := make([]byte, r.Length())
	for _, tr := range ts {
		blocks, err := tr.File.MapInternal(tr.FileRange(), hostarch.Read)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(got[tr.Source.Start-r.Start:tr.Source.End-r.Start])), blocks); err != nil {
			t.Fatal(err)
		}
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("mapped byte %d = %#x, want %#x", r.Start+uint64(i), got[i], want[i])
		}
	}
	return ts
}

func TestMMapInlineTail(t *testing.T) {
	page := int(hostarch.PageSize)
	for _, tc := range []struct {
		blockBits uint8
		size      int
	}{
		{blockBits: uint8(hostarch.PageShift), size: 800},
		{blockBits: uint8(hostarch.PageShift), size: page + 800},
		{blockBits: uint8(hostarch.PageShift) + 2, size: 2*page + 800},
		{blockBits: uint8(hostarch.PageShift) + 2, size: 4*page + 2*page + 800},
	} {
		t.Run(fmt.Sprintf("block=%d/size=%d", 1<<tc.blockBits, tc.size), func(t *testing.T) {
			if tc.blockBits > 16 {
				t.Skipf("block size %d is larger than EROFS supports", 1<<tc.blockBits)
			}
			data := make([]byte, tc.size)
			for i := range data {
				data[i] = byte(i % 251)
			}
			fd := openTestFile(t, newInlineTailImage(tc.blockBits, data))
			end, _ := hostarch.PageRoundUp(uint64(tc.size))
			want := make([]byte, end)
			copy(want, data)
			ts := checkMapping(t, fd, memmap.MappableRange{Start: 0, End: end}, want)

			tailOff := uint64(tc.size &^ (1<<tc.blockBits - 1))
			var tailTr memmap.Translation
			for _, tr := range ts {
				if tr.Source.Start == tailOff {
					tailTr = tr
				}
			}
			for off := tailOff; off < end; off += uint64(page) {
				r := memmap.MappableRange{Start: off, End: off + uint64(page)}
				tailTS := checkMapping(t, fd, r, want[off:])
				if got, wantOff := tailTS[0].Offset, tailTr.Offset+(off-tailOff); tailTS[0].File != tailTr.File || got != wantOff {
					t.Errorf("page at %#x translated to %+v, want offset %#x in the tail copy", off, tailTS[0], wantOff)
				}
			}
		})
	}
}

func TestTranslateBeyondEOF(t *testing.T) {
	file := erofs.InodeCompact{Format: erofs.InodeDataLayoutFlatPlain << erofs.InodeDataLayoutBit, Size: uint32(hostarch.PageSize) + 17, RawBlockAddr: 4}
	fd := openTestFile(t, newTestImage(0, file))
	ctx := contexttest.Context(t)
	end := uint64(2 * hostarch.PageSize)
	r := memmap.MappableRange{Start: end - uint64(hostarch.PageSize), End: end + uint64(hostarch.PageSize)}
	ts, err := fd.inode().Translate(ctx, r, r, hostarch.Read)
	if err := memmap.CheckTranslateResult(r, r, hostarch.Read, ts, err); err != nil {
		t.Fatal(err)
	}
	if err == nil {
		t.Fatalf("Translate(%v) returned no error", r)
	}
}

func TestChunkReadAndMMap(t *testing.T) {
	page := int(hostarch.PageSize)
	chunk := 2 * page
	size := 3*chunk + 17
	for _, indexes := range []bool{false, true} {
		for _, useRead := range []bool{false, true} {
			t.Run(fmt.Sprintf("indexes=%t/read=%t", indexes, useRead), func(t *testing.T) {
				format := uint32(1)
				unit := erofs.BlockMapEntrySize
				if indexes {
					format |= erofs.ChunkFormatIndexes
					unit = erofs.ChunkIndexSize
				}
				data := newTestImage(erofs.FeatureIncompatChunkedFile, erofs.InodeCompact{Format: erofs.InodeDataLayoutChunkBased << erofs.InodeDataLayoutBit, Size: uint32(size), RawBlockAddr: format})
				off := testFileNid<<erofs.InodeSlotBits + erofs.InodeCompactSize
				for _, block := range []uint32{4, 6, erofs.NullAddr, 4} {
					binary.LittleEndian.PutUint32(data[off+unit-4:], block)
					off += unit
				}
				for j := 0; j < 2*chunk; j++ {
					data[4*page+j] = byte(j % 251)
				}
				want := make([]byte, size)
				copy(want, data[4*page:8*page])
				copy(want[3*chunk:], data[4*page:])
				fd := openTestFile(t, data)
				ctx := contexttest.Context(t)
				fd.inode().fs.useReadForIO = useRead

				for _, offset := range []int{0, 1, chunk - 1, chunk, chunk + 1, 2*chunk - 1, 2 * chunk, size - 1, size, size + 1} {
					got := make([]byte, size+1)
					n, err := fd.PRead(ctx, usermem.BytesIOSequence(got), int64(offset), vfs.ReadOptions{})
					if err != nil && err != io.EOF {
						t.Fatalf("PRead(%d): %v", offset, err)
					}
					if start := min(offset, size); n != int64(size-start) || !bytes.Equal(got[:n], want[start:]) {
						t.Fatalf("PRead(%d) returned %d incorrect bytes", offset, n)
					}
				}

				end, _ := hostarch.PageRoundUp(uint64(size))
				required := memmap.MappableRange{Start: 0, End: end}
				ts, err := fd.inode().Translate(ctx, required, required, hostarch.Read)
				if err := memmap.CheckTranslateResult(required, required, hostarch.Read, ts, err); err != nil {
					t.Fatal(err)
				}
				if ts[0].Source.End != uint64(2*chunk) {
					t.Errorf("contiguous chunks translated separately: %+v", ts[0])
				}
				got := make([]byte, end)
				for _, tr := range ts {
					blocks, err := tr.File.MapInternal(tr.FileRange(), hostarch.Read)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(got[tr.Source.Start:tr.Source.End])), blocks); err != nil {
						t.Fatal(err)
					}
				}
				if !bytes.Equal(got[:size], want) {
					t.Fatal("mmap contents differ")
				}
				// Like Linux's DAX path, the final page exposes the rest of its
				// backing block.
				if !bytes.Equal(got[size:], data[4*page+size-3*chunk:5*page]) {
					t.Fatal("mmap padding differs from the backing block")
				}
				for off := uint64(0); off < end; off += uint64(page) {
					r := memmap.MappableRange{Start: off, End: off + uint64(page)}
					ts, err := fd.inode().Translate(ctx, r, required, hostarch.Read)
					if err := memmap.CheckTranslateResult(r, required, hostarch.Read, ts, err); err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	}
}

func TestMountFailureClosesImageFD(t *testing.T) {
	ctx := contexttest.Context(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	defer mf.Destroy()

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatal(err)
	}
	defer vfsObj.Release(ctx)
	vfsObj.MustRegisterFilesystemType(Name, &FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	rootImage := newTestImage(0, erofs.InodeCompact{Format: erofs.InodeDataLayoutFlatInline << erofs.InodeDataLayoutBit})
	rootFile, err := os.CreateTemp(t.TempDir(), "root-image")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rootFile.Write(rootImage); err != nil {
		rootFile.Close()
		t.Fatal(err)
	}
	rootImageFD, err := unix.Dup(int(rootFile.Fd()))
	rootFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	mntns, err := vfsObj.NewMountNamespace(ctx, auth.CredentialsFromContext(ctx), "", Name, &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{Data: fmt.Sprintf("ifd=%d", rootImageFD)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mntns.DecRef(ctx)
	rootVD := mntns.Root(ctx)
	defer rootVD.DecRef(ctx)

	t.Run("MountAtNonexistentTarget", func(t *testing.T) {
		f, err := os.CreateTemp(t.TempDir(), "image")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(rootImage); err != nil {
			f.Close()
			t.Fatal(err)
		}
		imageFD, err := unix.Dup(int(f.Fd()))
		f.Close()
		if err != nil {
			t.Fatal(err)
		}

		pop := vfs.PathOperation{
			Root:  rootVD,
			Start: rootVD,
			Path:  fspath.Parse("nonexistent"),
		}
		opts := vfs.MountOptions{
			ReadOnly: true,
			GetFilesystemOptions: vfs.GetFilesystemOptions{
				InternalMount: true,
				Data:          fmt.Sprintf("ifd=%d", imageFD),
			},
		}
		if _, err := vfsObj.MountAt(ctx, auth.CredentialsFromContext(ctx), "", &pop, Name, &opts); err == nil {
			t.Fatal("MountAt succeeded on nonexistent target, want error")
		}
		if _, err := unix.FcntlInt(uintptr(imageFD), unix.F_GETFD, 0); err != unix.EBADF {
			t.Errorf("FcntlInt(imageFD, F_GETFD) got err = %v, want %v (closed FD)", err, unix.EBADF)
		}
	})

	t.Run("GetFilesystemRootInodeFailure", func(t *testing.T) {
		badRootImage := make([]byte, len(rootImage))
		copy(badRootImage, rootImage)
		const rootNid = 96
		badRoot := erofs.InodeCompact{Format: 7 << erofs.InodeDataLayoutBit, Mode: linux.S_IFDIR | 0755, Size: 16, Nlink: 2}
		badRoot.MarshalUnsafe(badRootImage[rootNid<<erofs.InodeSlotBits:])

		f, err := os.CreateTemp(t.TempDir(), "bad-root-image")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(badRootImage); err != nil {
			f.Close()
			t.Fatal(err)
		}
		imageFD, err := unix.Dup(int(f.Fd()))
		f.Close()
		if err != nil {
			t.Fatal(err)
		}

		if _, err := vfsObj.NewMountNamespace(ctx, auth.CredentialsFromContext(ctx), "", Name, &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{Data: fmt.Sprintf("ifd=%d", imageFD)}}, nil); err == nil {
			t.Fatal("NewMountNamespace succeeded with invalid root inode format, want error")
		}
		if _, err := unix.FcntlInt(uintptr(imageFD), unix.F_GETFD, 0); err != unix.EBADF {
			t.Errorf("FcntlInt(imageFD, F_GETFD) got err = %v, want %v (closed FD)", err, unix.EBADF)
		}
	})
}
