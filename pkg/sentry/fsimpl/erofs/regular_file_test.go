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
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/erofs"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/kernel/pipe"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/state"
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
	dirent := erofs.Dirent{NidLow: testFileNid, NameOff: erofs.DirentSize, FileType: 1}
	dirent.MarshalUnsafe(data[rootOff+erofs.InodeCompactSize:])
	copy(data[rootOff+erofs.InodeCompactSize+erofs.DirentSize:], "file")
	file.Mode = linux.S_IFREG | 0444
	file.Nlink = 1
	file.MarshalUnsafe(data[testFileNid<<erofs.InodeSlotBits:])
	return data
}

// mountTestImage mounts image and returns its context, filesystem, and root.
func mountTestImage(t testing.TB, image []byte) (context.Context, *vfs.VirtualFilesystem, vfs.VirtualDentry) {
	t.Helper()
	ctx := contexttest.Context(t)
	t.Cleanup(pgalloc.MemoryFileFromContext(ctx).Destroy)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	vfsObj.MustRegisterFilesystemType(Name, &FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	imagePath := filepath.Join(t.TempDir(), "image")
	if err := os.WriteFile(imagePath, image, 0o600); err != nil {
		t.Fatal(err)
	}
	imageFD, err := unix.Open(imagePath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	mntns, err := vfsObj.NewMountNamespace(ctx, auth.CredentialsFromContext(ctx), "", Name, &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{Data: fmt.Sprintf("ifd=%d", imageFD)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mntns.DecRef(ctx) })
	rootVD := mntns.Root(ctx)
	t.Cleanup(func() { rootVD.DecRef(ctx) })
	return ctx, vfsObj, rootVD
}

// openTestFile mounts image and opens its file "file".
func openTestFile(t testing.TB, image []byte) *regularFileFD {
	t.Helper()
	ctx, vfsObj, rootVD := mountTestImage(t, image)
	vfsfd, err := vfsObj.OpenAt(ctx, auth.CredentialsFromContext(ctx), &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse("file")}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { vfsfd.DecRef(ctx) })
	return vfsfd.Impl().(*regularFileFD)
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
			ctx := context.Background()
			got := make([]byte, 2*hostarch.PageSize)
			dst := usermem.BytesIOSequence(got)
			for _, op := range []string{"PRead", "Read"} {
				clear(got)
				var n int64
				var err error
				if op == "PRead" {
					n, err = fd.PRead(ctx, dst, 0, vfs.ReadOptions{})
				} else {
					n, err = fd.Read(ctx, dst, vfs.ReadOptions{})
				}
				if n != size || err != io.EOF || !bytes.Equal(got[:n], want) {
					t.Fatalf("%s across inline tail = (%d, %v), want (%d, EOF) and intact payload", op, n, err, size)
				}
			}
		})
	}
}

func TestReadCopyFaultsAroundEOF(t *testing.T) {
	const payload = "abc"
	const unsupportedFlags = ^uint32(linux.RWF_VALID)
	fd := &openTestFile(t, newInlineTailImage(uint8(hostarch.PageShift), []byte(payload))).vfsfd
	ctx := context.Background()
	const end = int64(len(payload))
	valid := usermem.BytesIOSequence(make([]byte, 1))
	invalid := usermem.IOSequence{
		IO:    &usermem.BytesIO{},
		Addrs: valid.Addrs,
	}
	for _, tc := range []struct {
		name     string
		readOff  int64
		preadOff int64
		dst      usermem.IOSequence
		opts     vfs.ReadOptions
		want     error
	}{
		{name: "fault_before_eof", readOff: end - 1, preadOff: end - 1, dst: invalid, want: linuxerr.EFAULT},
		{name: "inaccessible", readOff: end, preadOff: end + 1, dst: invalid, want: io.EOF},
		{name: "valid", readOff: end, preadOff: end + 1, dst: valid, opts: vfs.ReadOptions{Flags: linux.RWF_HIPRI}, want: io.EOF},
		{name: "empty", readOff: end, preadOff: end + 1},
		{name: "unsupported_even_if_empty", readOff: end, preadOff: end + 1, opts: vfs.ReadOptions{Flags: unsupportedFlags}, want: linuxerr.EOPNOTSUPP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := fd.Seek(ctx, tc.readOff, linux.SEEK_SET); err != nil {
				t.Fatal(err)
			}
			if n, err := fd.Read(ctx, tc.dst, tc.opts); n != 0 || !errors.Is(err, tc.want) {
				t.Errorf("Read at %d = (%d, %v), want (0, %v)", tc.readOff, n, err, tc.want)
			}
			if n, err := fd.PRead(ctx, tc.dst, tc.preadOff, tc.opts); n != 0 || !errors.Is(err, tc.want) {
				t.Errorf("PRead at %d = (%d, %v), want (0, %v)", tc.preadOff, n, err, tc.want)
			}
			if off, err := fd.Seek(ctx, 0, linux.SEEK_CUR); err != nil || off != tc.readOff {
				t.Errorf("offset after reads = (%d, %v), want (%d, nil)", off, err, tc.readOff)
			}
		})
	}
	if n, err := fd.PRead(ctx, usermem.IOSequence{}, -1, vfs.ReadOptions{Flags: unsupportedFlags}); n != 0 || !errors.Is(err, linuxerr.EINVAL) {
		t.Errorf("PRead at negative offset with unsupported flags = (%d, %v), want (0, EINVAL)", n, err)
	}
}

func TestSpliceAtEOFReportsPipeErrors(t *testing.T) {
	var signals []linux.Signal
	ctx := context.WithValue(context.Background(), linux.CtxSignalNoInfoFunc, func(sig linux.Signal) error {
		signals = append(signals, sig)
		return nil
	})
	fd := &openTestFile(t, newInlineTailImage(uint8(hostarch.PageShift), []byte("abc"))).vfsfd
	end, err := fd.Seek(ctx, 0, linux.SEEK_END)
	if err != nil {
		t.Fatal(err)
	}

	vd := fd.Mount().Filesystem().VirtualFilesystem().NewAnonVirtualDentry("pipe")
	defer vd.DecRef(ctx)
	p := pipe.NewVFSPipe(false /* isNamed */, pipe.MinimumPipeSize)
	r, w, err := p.ReaderWriterPair(ctx, vd.Mount(), vd.Dentry(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.DecRef(ctx)
	writer := w.Impl().(*pipe.VFSPipeFD)
	checkSplice := func(want error) {
		t.Helper()
		for _, off := range []int64{-1, end + 1} {
			signals = signals[:0]
			src := pipe.NewSpliceSource(ctx, fd, off)
			if n, err := writer.SpliceFromNonPipe(ctx, &src, 1, linux.SPLICE_F_NONBLOCK); n != 0 || !errors.Is(err, want) {
				t.Errorf("SpliceFromNonPipe at offset %d = (%d, %v), want (0, %v)", off, n, err, want)
			}
			if want == unix.EPIPE {
				if len(signals) != 1 || signals[0] != linux.SIGPIPE {
					t.Errorf("SpliceFromNonPipe at offset %d sent %v, want [SIGPIPE]", off, signals)
				}
			} else if len(signals) != 0 {
				t.Errorf("SpliceFromNonPipe at offset %d unexpectedly sent %v", off, signals)
			}
		}
	}

	checkSplice(io.EOF)
	if n, err := w.Write(ctx, usermem.BytesIOSequence([]byte{0}), vfs.WriteOptions{}); n != 1 || err != nil {
		t.Fatalf("writing one byte = (%d, %v), want (1, nil)", n, err)
	}
	checkSplice(linuxerr.ErrWouldBlock)
	r.DecRef(ctx)
	checkSplice(unix.EPIPE)
}

func newSplicePipe(t *testing.T, fd *vfs.FileDescription, size int64) (*vfs.FileDescription, *vfs.FileDescription) {
	t.Helper()
	ctx := context.Background()
	vd := fd.Mount().Filesystem().VirtualFilesystem().NewAnonVirtualDentry("pipe")
	defer vd.DecRef(ctx)
	p := pipe.NewVFSPipe(false, size)
	r, w, err := p.ReaderWriterPair(ctx, vd.Mount(), vd.Dentry(), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		r.DecRef(ctx)
		w.DecRef(ctx)
	})
	return r, w
}

func TestSpliceRetainsPartiallyConsumedBuffers(t *testing.T) {
	ctx := context.Background()
	fd := &openTestFile(t, newInlineTailImage(uint8(hostarch.PageShift), []byte("abcd"))).vfsfd
	r, w := newSplicePipe(t, fd, 2*pipe.MinimumPipeSize)
	writer := w.Impl().(*pipe.VFSPipeFD)
	splice := func(off, count, want int64, wantErr error) {
		t.Helper()
		src := pipe.NewSpliceSource(ctx, fd, off)
		n, err := writer.SpliceFromNonPipe(ctx, &src, count, linux.SPLICE_F_NONBLOCK)
		if n != want || !errors.Is(err, wantErr) {
			t.Fatalf("splice at %d = (%d, %v), want (%d, %v)", off, n, err, want, wantErr)
		}
	}
	splice(-1, 2, 2, nil)
	splice(-1, 1, 1, nil)
	splice(4, 1, 0, linuxerr.ErrWouldBlock)
	if _, err := writer.SetPipeSize(pipe.MinimumPipeSize); !errors.Is(err, linuxerr.EBUSY) {
		t.Fatalf("shrink with two occupied buffers: got %v, want EBUSY", err)
	}
	for _, want := range []byte("ab") {
		splice(-1, 1, 0, linuxerr.ErrWouldBlock)
		var got [1]byte
		if n, err := r.Read(ctx, usermem.BytesIOSequence(got[:]), vfs.ReadOptions{}); n != 1 || err != nil || got[0] != want {
			t.Fatalf("read = (%d, %v, %q), want (1, nil, %q)", n, err, got[0], want)
		}
	}
	splice(-1, 1, 1, nil)
	splice(-1, 1, 0, linuxerr.ErrWouldBlock)
}

func TestSpliceLimitedByFreeSlotsAndSourceOffset(t *testing.T) {
	page := int64(hostarch.PageSize)
	for _, off := range []int64{0, page - 1} {
		for _, explicit := range []bool{false, true} {
			t.Run(fmt.Sprintf("offset=%d/explicit=%t", off, explicit), func(t *testing.T) {
				ctx := context.Background()
				fd := &openTestFile(t, newTestImage(0, erofs.InodeCompact{Size: uint32(3 * page), RawBlockAddr: 4})).vfsfd
				_, w := newSplicePipe(t, fd, 2*page)
				if n, err := w.Write(ctx, usermem.BytesIOSequence([]byte{1}), vfs.WriteOptions{}); n != 1 || err != nil {
					t.Fatalf("Write = (%d, %v), want (1, nil)", n, err)
				}
				pos, wantPos := off, int64(0)
				if !explicit {
					if _, err := fd.Seek(ctx, off, linux.SEEK_SET); err != nil {
						t.Fatal(err)
					}
					pos, wantPos = -1, page
				}
				writer := w.Impl().(*pipe.VFSPipeFD)
				src := pipe.NewSpliceSource(ctx, fd, pos)
				n, err := writer.SpliceFromNonPipe(ctx, &src, 2*page, linux.SPLICE_F_NONBLOCK)
				if n != page-off || err != nil {
					t.Fatalf("splice = (%d, %v), want (%d, nil)", n, err, page-off)
				}
				if got, err := fd.Seek(ctx, 0, linux.SEEK_CUR); got != wantPos || err != nil {
					t.Errorf("offset = (%d, %v), want (%d, nil)", got, err, wantPos)
				}
			})
		}
	}
}

func TestDirectSpliceFillsOnePageAtUnalignedOffset(t *testing.T) {
	ctx := context.Background()
	page := int64(hostarch.PageSize)
	fd := &openTestFile(t, newTestImage(0, erofs.InodeCompact{Size: uint32(2 * page), RawBlockAddr: 4})).vfsfd
	if err := fd.SetStatusFlags(ctx, auth.CredentialsFromContext(ctx), linux.O_DIRECT); err != nil {
		t.Fatal(err)
	}
	_, w := newSplicePipe(t, fd, page)
	writer := w.Impl().(*pipe.VFSPipeFD)
	src := pipe.NewSpliceSource(ctx, fd, page/2)
	if n, err := writer.SpliceFromNonPipe(ctx, &src, page, linux.SPLICE_F_NONBLOCK); n != page || err != nil {
		t.Fatalf("direct splice = (%d, %v), want (%d, nil)", n, err, page)
	}
}

func TestSpliceAtEOFDoesNotGrowPipeCheckpoint(t *testing.T) {
	ctx := context.Background()
	fd := &openTestFile(t, newTestImage(0, erofs.InodeCompact{})).vfsfd
	vd := fd.Mount().Filesystem().VirtualFilesystem().NewAnonVirtualDentry("pipe")
	defer vd.DecRef(ctx)
	p := pipe.NewVFSPipe(false, pipe.DefaultPipeSize)
	r, w, err := p.ReaderWriterPair(ctx, vd.Mount(), vd.Dentry(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer r.DecRef(ctx)
	defer w.DecRef(ctx)
	checkpointSize := func() int {
		t.Helper()
		var buf bytes.Buffer
		if _, err := state.Save(ctx, &buf, p.Pipe()); err != nil {
			t.Fatal(err)
		}
		return buf.Len()
	}
	before := checkpointSize()
	writer := w.Impl().(*pipe.VFSPipeFD)
	for _, off := range []int64{-1, 0} {
		src := pipe.NewSpliceSource(ctx, fd, off)
		if n, err := writer.SpliceFromNonPipe(ctx, &src, pipe.DefaultPipeSize, 0); n != 0 || err != io.EOF {
			t.Fatalf("SpliceFromNonPipe at offset %d = (%d, %v), want (0, EOF)", off, n, err)
		}
		if after := checkpointSize(); after != before {
			t.Errorf("empty pipe checkpoint after splice at offset %d grew from %d to %d bytes", off, before, after)
		}
	}
}

type spliceWaitContext struct {
	context.Context
	block func(<-chan struct{}) error
}

// Block implements context.Blocker.Block.
func (c spliceWaitContext) Block(ch <-chan struct{}) error {
	return c.block(ch)
}

func TestSpliceSnapshotsPositionBeforeWaitingForSpace(t *testing.T) {
	page := int64(hostarch.PageSize)
	image := newTestImage(0, erofs.InodeCompact{Size: uint32(2 * page), RawBlockAddr: 4})
	image[4*page], image[5*page] = 'a', 'b'
	fd := &openTestFile(t, image).vfsfd
	r, w := newSplicePipe(t, fd, page)
	bg := context.Background()
	if n, err := w.Write(bg, usermem.BytesIOSequence([]byte{'x'}), vfs.WriteOptions{}); n != 1 || err != nil {
		t.Fatalf("Write = (%d, %v), want (1, nil)", n, err)
	}
	var got [1]byte
	ctx := spliceWaitContext{Context: bg, block: func(ch <-chan struct{}) error {
		if _, err := fd.Seek(bg, page, linux.SEEK_SET); err != nil {
			t.Fatal(err)
		}
		if n, err := r.Read(bg, usermem.BytesIOSequence(got[:]), vfs.ReadOptions{}); n != 1 || err != nil || got[0] != 'x' {
			t.Fatalf("drain = (%d, %v, %q), want (1, nil, 'x')", n, err, got[0])
		}
		select {
		case <-ch:
			return nil
		default:
			return linuxerr.ErrInterrupted
		}
	}}
	writer := w.Impl().(*pipe.VFSPipeFD)
	src := pipe.NewSpliceSource(ctx, fd, -1)
	if n, err := writer.SpliceFromNonPipe(ctx, &src, 1, 0); n != 1 || err != nil {
		t.Fatalf("splice = (%d, %v), want (1, nil)", n, err)
	}
	if n, err := r.Read(bg, usermem.BytesIOSequence(got[:]), vfs.ReadOptions{}); n != 1 || err != nil || got[0] != 'a' {
		t.Errorf("read after splice = (%d, %v, %q), want (1, nil, 'a')", n, err, got[0])
	}
	if pos, err := fd.Seek(bg, 0, linux.SEEK_CUR); pos != 1 || err != nil {
		t.Errorf("position after splice = (%d, %v), want (1, nil)", pos, err)
	}
}

func TestSpliceAtEOFWakesOnPipeGrowth(t *testing.T) {
	fd := &openTestFile(t, newTestImage(0, erofs.InodeCompact{})).vfsfd
	_, w := newSplicePipe(t, fd, pipe.MinimumPipeSize)
	bg := context.Background()
	if n, err := w.Write(bg, usermem.BytesIOSequence([]byte{1}), vfs.WriteOptions{}); n != 1 || err != nil {
		t.Fatalf("Write = (%d, %v), want (1, nil)", n, err)
	}
	writer := w.Impl().(*pipe.VFSPipeFD)
	ctx := spliceWaitContext{Context: bg, block: func(ch <-chan struct{}) error {
		size := 2 * pipe.MinimumPipeSize
		if got, err := writer.SetPipeSize(size); got != size || err != nil {
			t.Errorf("SetPipeSize = (%d, %v), want (%d, nil)", got, err, size)
			return linuxerr.ErrInterrupted
		}
		select {
		case <-ch:
			return nil
		default:
			return linuxerr.ErrInterrupted
		}
	}}
	src := pipe.NewSpliceSource(ctx, fd, -1)
	if n, err := writer.SpliceFromNonPipe(ctx, &src, 1, 0); n != 0 || err != io.EOF {
		t.Errorf("splice after pipe growth = (%d, %v), want (0, EOF)", n, err)
	}
	if got := writer.PipeSize(); got != 2*pipe.MinimumPipeSize {
		t.Errorf("splice did not wait for pipe growth: size = %d", got)
	}
}

func TestSpliceWaiterSurvivesPartialDrain(t *testing.T) {
	fd := &openTestFile(t, newInlineTailImage(uint8(hostarch.PageShift), []byte("c"))).vfsfd
	r, w := newSplicePipe(t, fd, pipe.MinimumPipeSize)
	bg := context.Background()
	if n, err := w.Write(bg, usermem.BytesIOSequence([]byte("ab")), vfs.WriteOptions{}); n != 2 || err != nil {
		t.Fatalf("Write = (%d, %v), want (2, nil)", n, err)
	}
	var wake <-chan struct{}
	var got [1]byte
	ctx := spliceWaitContext{Context: bg, block: func(ch <-chan struct{}) error {
		if wake == nil {
			wake = ch
		}
		if n, err := r.Read(bg, usermem.BytesIOSequence(got[:]), vfs.ReadOptions{}); n != 1 || err != nil {
			t.Errorf("drain = (%d, %v), want (1, nil)", n, err)
			return linuxerr.ErrInterrupted
		}
		select {
		case <-wake:
			return nil
		default:
			return linuxerr.ErrInterrupted
		}
	}}
	writer := w.Impl().(*pipe.VFSPipeFD)
	src := pipe.NewSpliceSource(ctx, fd, -1)
	if n, err := writer.SpliceFromNonPipe(ctx, &src, 1, 0); n != 1 || err != nil {
		t.Fatalf("splice across partial drains = (%d, %v), want (1, nil)", n, err)
	}
	if n, err := r.Read(bg, usermem.BytesIOSequence(got[:]), vfs.ReadOptions{}); n != 1 || err != nil || got[0] != 'c' {
		t.Fatalf("read after splice = (%d, %v, %q), want (1, nil, 'c')", n, err, got[0])
	}
	select {
	case <-wake:
		t.Error("completed splice still receiving writable notifications")
	default:
	}
}

func TestSpliceAtEOFWaitsOnlyForBlockingPipe(t *testing.T) {
	for _, tc := range []struct {
		name        string
		statusFlags uint32
		flags       int32
		want        error
	}{
		{name: "blocking", want: io.EOF},
		{name: "O_NONBLOCK", statusFlags: linux.O_NONBLOCK, want: linuxerr.ErrWouldBlock},
		{name: "SPLICE_F_NONBLOCK", flags: linux.SPLICE_F_NONBLOCK, want: linuxerr.ErrWouldBlock},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fd := &openTestFile(t, newTestImage(0, erofs.InodeCompact{})).vfsfd
			bg := context.Background()
			vd := fd.Mount().Filesystem().VirtualFilesystem().NewAnonVirtualDentry("pipe")
			defer vd.DecRef(bg)
			p := pipe.NewVFSPipe(false, pipe.MinimumPipeSize)
			r, w, err := p.ReaderWriterPair(bg, vd.Mount(), vd.Dentry(), tc.statusFlags)
			if err != nil {
				t.Fatal(err)
			}
			defer r.DecRef(bg)
			defer w.DecRef(bg)
			if n, err := w.Write(bg, usermem.BytesIOSequence([]byte{0}), vfs.WriteOptions{}); n != 1 || err != nil {
				t.Fatalf("writing one byte = (%d, %v), want (1, nil)", n, err)
			}
			drained := false
			ctx := spliceWaitContext{Context: bg, block: func(ch <-chan struct{}) error {
				n, err := r.Read(bg, usermem.BytesIOSequence(make([]byte, 1)), vfs.ReadOptions{})
				drained = n == 1 && err == nil
				return bg.Block(ch)
			}}
			src := pipe.NewSpliceSource(ctx, fd, -1)
			n, err := w.Impl().(*pipe.VFSPipeFD).SpliceFromNonPipe(ctx, &src, 1, tc.flags)
			if n != 0 || !errors.Is(err, tc.want) {
				t.Errorf("SpliceFromNonPipe = (%d, %v), want (0, %v)", n, err, tc.want)
			}
			if wantDrained := tc.want == io.EOF; drained != wantDrained {
				t.Errorf("SpliceFromNonPipe waited for a reader: %t, want %t", drained, wantDrained)
			}
		})
	}
}

type readCopyIO struct {
	usermem.IO
	copyFrom func(safemem.Reader) (int64, error)
}

func (d *readCopyIO) CopyOutFrom(_ context.Context, _ hostarch.AddrRangeSeq, src safemem.Reader, _ usermem.IOOpts) (int64, error) {
	return d.copyFrom(src)
}

func TestReadResumesAfterPartialCopyFault(t *testing.T) {
	const payload = "0123456789"
	fd := &openTestFile(t, newInlineTailImage(uint8(hostarch.PageShift), []byte(payload))).vfsfd
	ctx := context.Background()
	var got, scratch [4]byte
	dst := usermem.BytesIOSequence(got[:])
	dst.IO = &readCopyIO{IO: dst.IO, copyFrom: func(src safemem.Reader) (int64, error) {
		n, err := src.ReadToBlocks(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(scratch[:])))
		if n != uint64(len(scratch)) || err != nil {
			return 0, fmt.Errorf("read into bounce buffer = (%d, %v), want (%d, nil)", n, err, len(scratch))
		}
		return int64(copy(got[:2], scratch[:2])), linuxerr.EFAULT
	}}
	if n, err := fd.Read(ctx, dst, vfs.ReadOptions{}); n != 2 || !errors.Is(err, linuxerr.EFAULT) || string(got[:2]) != "01" {
		t.Fatalf("partial Read = (%d, %q, %v), want (2, \"01\", EFAULT)", n, got[:2], err)
	}
	if n, err := fd.Read(ctx, usermem.BytesIOSequence(got[:]), vfs.ReadOptions{}); n != 4 || err != nil || string(got[:]) != "2345" {
		t.Fatalf("resumed Read = (%d, %q, %v), want (4, \"2345\", nil)", n, got, err)
	}
}

func TestRegularFileConcurrentReadCursors(t *testing.T) {
	const payload = "0123456789"
	image := newInlineTailImage(uint8(hostarch.PageShift), []byte(payload))
	for _, op := range []string{"Read", "PRead"} {
		t.Run(op, func(t *testing.T) {
			fd := &openTestFile(t, image).vfsfd
			ctx := context.Background()
			var first, second [3]byte
			waiting, resume := make(chan struct{}), make(chan struct{})
			firstDst := usermem.BytesIOSequence(first[:])
			backing := firstDst.IO
			firstDst.IO = &readCopyIO{IO: backing, copyFrom: func(src safemem.Reader) (int64, error) {
				close(waiting)
				<-resume
				return backing.CopyOutFrom(ctx, firstDst.Addrs, src, firstDst.Opts)
			}}
			type result struct {
				n   int64
				err error
			}
			firstDone, secondDone := make(chan result, 1), make(chan result, 1)
			go func() {
				var r result
				if op == "Read" {
					r.n, r.err = fd.Read(ctx, firstDst, vfs.ReadOptions{})
				} else {
					r.n, r.err = fd.PRead(ctx, firstDst, 0, vfs.ReadOptions{})
				}
				firstDone <- r
			}()

			select {
			case <-waiting:
			case r := <-firstDone:
				t.Fatalf("%s returned (%d, %v) before copying", op, r.n, r.err)
			}
			go func() {
				n, err := fd.PRead(ctx, usermem.BytesIOSequence(second[:]), 6, vfs.ReadOptions{})
				secondDone <- result{n, err}
			}()
			deadline := time.NewTimer(10 * time.Second)
			defer deadline.Stop()
			var gotSecond result
			select {
			case gotSecond = <-secondDone:
				close(resume)
			case <-deadline.C:
				close(resume)
				<-firstDone
				<-secondDone
				t.Fatalf("PRead waited for the paused %s", op)
			}
			gotFirst := <-firstDone
			if gotSecond.n != 3 || gotSecond.err != nil || string(second[:]) != "678" {
				t.Errorf("concurrent PRead = (%d, %q, %v), want (3, \"678\", nil)", gotSecond.n, second, gotSecond.err)
			}
			if gotFirst.n != 3 || gotFirst.err != nil || string(first[:]) != "012" {
				t.Errorf("resumed %s = (%d, %q, %v), want (3, \"012\", nil)", op, gotFirst.n, first, gotFirst.err)
			}
			var wantOff int64
			if op == "Read" {
				wantOff = int64(len(first))
			}
			if off, err := fd.Seek(ctx, 0, linux.SEEK_CUR); err != nil || off != wantOff {
				t.Errorf("offset after concurrent %s and PRead = (%d, %v), want (%d, nil)", op, off, err, wantOff)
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
