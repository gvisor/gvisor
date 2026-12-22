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
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/erofs"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/devices/memdev"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/overlay"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

type testDirent struct {
	name     string
	nid      uint32
	fileType uint8
}

// writeInlineDir writes a compact inline directory at dirNid with ".", "..",
// and children sorted alphabetically.
func writeInlineDir(data []byte, dirNid, parentNid uint32, children []testDirent) {
	entries := make([]testDirent, 0, 2+len(children))
	entries = append(entries,
		testDirent{name: ".", nid: dirNid, fileType: linux.FT_DIR},
		testDirent{name: "..", nid: parentNid, fileType: linux.FT_DIR},
	)
	entries = append(entries, children...)
	slices.SortFunc(entries, func(a, b testDirent) int {
		return strings.Compare(a.name, b.name)
	})

	dirOff := int(dirNid) << erofs.InodeSlotBits
	dataOff := dirOff + erofs.InodeCompactSize
	nameOff := len(entries) * erofs.DirentSize
	for i, e := range entries {
		d := erofs.Dirent{
			NidLow:   e.nid,
			NameOff:  uint16(nameOff),
			FileType: e.fileType,
		}
		d.MarshalUnsafe(data[dataOff+i*erofs.DirentSize:])
		copy(data[dataOff+nameOff:], e.name)
		nameOff += len(e.name)
	}
	dir := erofs.InodeCompact{
		Format: erofs.InodeDataLayoutFlatInline << erofs.InodeDataLayoutBit,
		Mode:   linux.S_IFDIR | 0755,
		Size:   uint32(nameOff),
		Nlink:  2,
	}
	dir.MarshalUnsafe(data[dirOff:])
}

// mountEROFS mounts image read-only in vfsObj and registers cleanup on t.
func mountEROFS(t *testing.T, ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, image []byte) vfs.VirtualDentry {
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
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
		ReadOnly: true,
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data: fmt.Sprintf("ifd=%d", imageFD),
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rootVD := mntns.Root(ctx)
	t.Cleanup(func() {
		rootVD.DecRef(ctx)
		mntns.DecRef(ctx)
	})
	return rootVD
}

// testBlockDevice is a stub vfs.Device for S_IFBLK dispatch.
type testBlockDevice struct{}

// Open implements vfs.Device.Open.
func (testBlockDevice) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &testBlockFD{}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// testBlockFD is a stub FileDescriptionImpl opened by testBlockDevice.
type testBlockFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
}

// Release implements vfs.FileDescriptionImpl.Release.
func (*testBlockFD) Release(context.Context) {}

// listDir returns a map of entry names to dirent types in root.
func listDir(t *testing.T, ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry) map[string]uint8 {
	t.Helper()
	fd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root}, &vfs.OpenOptions{
		Flags: linux.O_RDONLY | linux.O_DIRECTORY,
	})
	if err != nil {
		t.Fatalf("OpenAt(dir): %v", err)
	}
	defer fd.DecRef(ctx)
	got := make(map[string]uint8)
	if err := fd.IterDirents(ctx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
		got[d.Name] = d.Type
		return nil
	})); err != nil {
		t.Fatalf("IterDirents: %v", err)
	}
	return got
}

func TestDeviceFiles(t *testing.T) {
	const (
		rootNid   = 64
		subDevNid = 80
		subWoNid  = 88
		firstNid  = 96
	)
	cases := []struct {
		name     string
		mode     uint16
		ft       uint8
		addr     uint32
		major    uint32
		minor    uint32
		wantDT   uint8
		openErr  error
		whiteout bool
	}{
		{name: "null", mode: linux.S_IFCHR | 0666, ft: linux.FT_CHRDEV, addr: 0x103, major: 1, minor: 3, wantDT: linux.DT_CHR},
		{name: "blk-null", mode: linux.S_IFBLK | 0666, ft: linux.FT_BLKDEV, addr: 0x103, major: 1, minor: 3, wantDT: linux.DT_BLK},
		{name: "blk-unreg", mode: linux.S_IFBLK | 0666, ft: linux.FT_BLKDEV, addr: 0x204, major: 2, minor: 4, wantDT: linux.DT_BLK, openErr: linuxerr.ENXIO},
		{name: "chr-large", mode: linux.S_IFCHR | 0666, ft: linux.FT_CHRDEV, addr: 0x11110370, major: 259, minor: 0x11170, wantDT: linux.DT_CHR, openErr: linuxerr.ENXIO},
		{name: "whiteout", mode: linux.S_IFCHR | 0666, ft: linux.FT_CHRDEV, wantDT: linux.DT_CHR, openErr: linuxerr.ENXIO, whiteout: true},
		{name: "fifo", mode: linux.S_IFIFO | 0666, ft: linux.FT_FIFO, addr: 0x103, wantDT: linux.DT_FIFO, openErr: linuxerr.ENXIO},
	}

	data := make([]byte, 2*hostarch.PageSize)
	sb := erofs.SuperBlock{
		Magic:         erofs.SuperBlockMagicV1,
		BlockSizeBits: uint8(hostarch.PageShift),
		RootNid:       rootNid,
		Blocks:        2,
	}
	sb.MarshalUnsafe(data[erofs.SuperBlockOffset:])
	rootChildren := []testDirent{
		{name: "subdev", nid: subDevNid, fileType: linux.FT_DIR},
		{name: "subwo", nid: subWoNid, fileType: linux.FT_DIR},
	}
	for i, tc := range cases {
		nid := uint32(firstNid + i)
		rootChildren = append(rootChildren, testDirent{name: tc.name, nid: nid, fileType: tc.ft})
		ino := erofs.InodeCompact{Mode: tc.mode, Nlink: 1, RawBlockAddr: tc.addr}
		ino.MarshalUnsafe(data[nid<<erofs.InodeSlotBits:])
	}
	writeInlineDir(data, rootNid, rootNid, rootChildren)

	subNullNid := uint32(firstNid + len(cases))
	subWoFileNid := subNullNid + 1
	writeInlineDir(data, subDevNid, rootNid, []testDirent{{name: "null", nid: subNullNid, fileType: linux.FT_CHRDEV}})
	writeInlineDir(data, subWoNid, rootNid, []testDirent{{name: "gone", nid: subWoFileNid, fileType: linux.FT_CHRDEV}})
	(&erofs.InodeCompact{Mode: linux.S_IFCHR | 0666, Nlink: 1, RawBlockAddr: 0x103}).MarshalUnsafe(data[subNullNid<<erofs.InodeSlotBits:])
	(&erofs.InodeCompact{Mode: linux.S_IFCHR | 0666, Nlink: 1}).MarshalUnsafe(data[subWoFileNid<<erofs.InodeSlotBits:])

	// Bottom lower layer holds a regular file named "whiteout" so the overlay
	// proves the 0:0 whiteout in the upper-lower EROFS layer hides it.
	bottom := make([]byte, 2*hostarch.PageSize)
	sb.MarshalUnsafe(bottom[erofs.SuperBlockOffset:])
	writeInlineDir(bottom, rootNid, rootNid, []testDirent{{name: "whiteout", nid: firstNid, fileType: linux.FT_REG_FILE}})
	(&erofs.InodeCompact{Mode: linux.S_IFREG | 0444, Nlink: 1}).MarshalUnsafe(bottom[firstNid<<erofs.InodeSlotBits:])

	ctx := contexttest.Context(t)
	mf := pgalloc.MemoryFileFromContext(ctx)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		mf.Destroy()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		vfsObj.Release(ctx)
		mf.Destroy()
	})
	vfsObj.MustRegisterFilesystemType(Name, &FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(overlay.Name, &overlay.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{})
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, &tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	if err := memdev.Register(vfsObj); err != nil {
		t.Fatal(err)
	}
	// Register a block device at 1:3 alongside memdev's char device at 1:3 to
	// verify S_IFBLK dispatches to BlockDevice rather than CharDevice.
	if err := vfsObj.RegisterDevice(vfs.BlockDevice, 1, 3, testBlockDevice{}, &vfs.RegisterDeviceOptions{}); err != nil {
		t.Fatal(err)
	}

	rootCreds := auth.NewRootCredentials(auth.CredentialsFromContext(ctx).UserNamespace)
	erofsVD := mountEROFS(t, ctx, vfsObj, rootCreds, data)
	bottomVD := mountEROFS(t, ctx, vfsObj, rootCreds, bottom)
	upperMntns, err := vfsObj.NewMountNamespace(ctx, rootCreds, "", tmpfs.Name, &vfs.MountOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer upperMntns.DecRef(ctx)
	upperVD := upperMntns.Root(ctx)
	defer upperVD.DecRef(ctx)

	layers := overlay.FilesystemOptions{
		UpperRoot:  upperVD,
		LowerRoots: []vfs.VirtualDentry{erofsVD, bottomVD},
	}
	ovlMntns, err := vfsObj.NewMountNamespace(ctx, rootCreds, "", overlay.Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{InternalData: layers},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ovlMntns.DecRef(ctx)
	ovlVD := ovlMntns.Root(ctx)
	defer ovlVD.DecRef(ctx)

	for _, root := range []vfs.VirtualDentry{erofsVD, ovlVD} {
		fsName := root.Mount().Filesystem().FilesystemType().Name()
		entries := listDir(t, ctx, vfsObj, rootCreds, root)

		for _, tc := range cases {
			pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(tc.name)}
			gotDT, listed := entries[tc.name]
			if tc.whiteout && root == ovlVD {
				if listed {
					t.Errorf("%s: IterDirents() listed whiteout with type %d", fsName, gotDT)
				}
				if _, err := vfsObj.StatAt(ctx, rootCreds, pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}); err != linuxerr.ENOENT {
					t.Errorf("%s/%s: StatAt() error = %v, want ENOENT", fsName, tc.name, err)
				}
				continue
			}
			if !listed || gotDT != tc.wantDT {
				t.Errorf("%s/%s: IterDirents() = (%t, %d), want (true, %d)", fsName, tc.name, listed, gotDT, tc.wantDT)
			}
			stat, err := vfsObj.StatAt(ctx, rootCreds, pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
			if err != nil {
				t.Errorf("%s/%s: StatAt() failed: %v", fsName, tc.name, err)
				continue
			}
			if stat.Mode != tc.mode || stat.RdevMajor != tc.major || stat.RdevMinor != tc.minor {
				t.Errorf("%s/%s: StatAt() = (%#o, %d:%d), want (%#o, %d:%d)", fsName, tc.name, stat.Mode, stat.RdevMajor, stat.RdevMinor, tc.mode, tc.major, tc.minor)
			}

			openModes := []uint32{linux.O_RDONLY}
			if ft := tc.mode & linux.S_IFMT; ft == linux.S_IFCHR || ft == linux.S_IFBLK {
				// Writable opens of device files must succeed on a read-only
				// EROFS mount and must not trigger copy-up on an overlay.
				openModes = append(openModes, linux.O_RDWR|linux.O_CREAT|linux.O_TRUNC)
			}
			for _, openFlags := range openModes {
				fd, err := vfsObj.OpenAt(ctx, rootCreds, pop, &vfs.OpenOptions{Flags: openFlags})
				if err != tc.openErr {
					if fd != nil {
						fd.DecRef(ctx)
					}
					t.Errorf("%s/%s: OpenAt(%#x) error = %v, want %v", fsName, tc.name, openFlags, err, tc.openErr)
					continue
				}
				if err != nil {
					continue
				}
				fstat, err := fd.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
				if err != nil {
					t.Errorf("%s/%s: fstat(%#x) failed: %v", fsName, tc.name, openFlags, err)
				} else if fstat.Mode != tc.mode || fstat.RdevMajor != tc.major || fstat.RdevMinor != tc.minor {
					t.Errorf("%s/%s: fstat(%#x) = (%#o, %d:%d), want (%#o, %d:%d)", fsName, tc.name, openFlags, fstat.Mode, fstat.RdevMajor, fstat.RdevMinor, tc.mode, tc.major, tc.minor)
				}
				switch tc.name {
				case "null":
					if n, err := fd.Read(ctx, usermem.BytesIOSequence(make([]byte, 1)), vfs.ReadOptions{}); n != 0 || err != io.EOF {
						t.Errorf("%s/null: Read() = %d, %v, want 0, %v", fsName, n, err, io.EOF)
					}
					if openFlags&linux.O_ACCMODE == linux.O_RDWR {
						if n, err := fd.Write(ctx, usermem.BytesIOSequence([]byte("x")), vfs.WriteOptions{}); n != 1 || err != nil {
							t.Errorf("%s/null: Write() = %d, %v, want 1, <nil>", fsName, n, err)
						}
					}
				case "blk-null":
					if _, ok := fd.Impl().(*testBlockFD); !ok {
						t.Errorf("%s/blk-null: opened %T, want *testBlockFD", fsName, fd.Impl())
					}
				}
				fd.DecRef(ctx)
			}
		}
	}

	upperNullPop := &vfs.PathOperation{Root: upperVD, Start: upperVD, Path: fspath.Parse("null")}
	if _, err := vfsObj.StatAt(ctx, rootCreds, upperNullPop, &vfs.StatOptions{}); err != linuxerr.ENOENT {
		t.Errorf("upper StatAt(null) after writable open error = %v, want ENOENT", err)
	}

	ovlNullPop := &vfs.PathOperation{Root: ovlVD, Start: ovlVD, Path: fspath.Parse("null")}
	if err := vfsObj.SetStatAt(ctx, rootCreds, ovlNullPop, &vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0600},
	}); err != nil {
		t.Fatalf("SetStatAt(null) failed: %v", err)
	}
	for _, root := range []vfs.VirtualDentry{ovlVD, upperVD} {
		fsName := root.Mount().Filesystem().FilesystemType().Name()
		stat, err := vfsObj.StatAt(ctx, rootCreds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("null")}, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if err != nil {
			t.Errorf("%s: StatAt(null) after copy-up failed: %v", fsName, err)
			continue
		}
		if stat.Mode != linux.S_IFCHR|0600 || stat.RdevMajor != 1 || stat.RdevMinor != 3 {
			t.Errorf("%s: StatAt(null) after copy-up = (%#o, %d:%d), want (%#o, 1:3)", fsName, stat.Mode, stat.RdevMajor, stat.RdevMinor, linux.S_IFCHR|0600)
		}
	}

	ovlCtx := vfs.WithMountNamespace(ctx, ovlMntns)
	if err := vfsObj.RmdirAt(ovlCtx, rootCreds, &vfs.PathOperation{Root: ovlVD, Start: ovlVD, Path: fspath.Parse("subdev")}); err != linuxerr.ENOTEMPTY {
		t.Errorf("RmdirAt(subdev) error = %v, want ENOTEMPTY", err)
	}
	if err := vfsObj.RmdirAt(ovlCtx, rootCreds, &vfs.PathOperation{Root: ovlVD, Start: ovlVD, Path: fspath.Parse("subwo")}); err != nil {
		t.Errorf("RmdirAt(subwo) failed: %v", err)
	}
}
