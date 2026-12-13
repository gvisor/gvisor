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

package gofer

import (
	"bytes"
	"os"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

type admissionProbe struct {
	testIOAccountant
	acquire func(uint32, kernel.BackingIOOperation) error
	charged []kernel.BackingIOStats
}

func (*admissionProbe) ControlsIO(uint32) bool { return true }

func (p *admissionProbe) ChargeIO(_ uint32, stats kernel.BackingIOStats) {
	p.charged = append(p.charged, stats)
}

func (p *admissionProbe) AcquireIO(_ context.Context, minor uint32, op kernel.BackingIOOperation) (kernel.BackingIOCompletion, error) {
	if err := p.acquire(minor, op); err != nil {
		return nil, err
	}
	return func(_ context.Context, stats kernel.BackingIOStats) {
		p.charged = append(p.charged, stats)
	}, nil
}

func openCachedGofer(t *testing.T, dev uint32) (context.Context, *vfs.FileDescription) {
	t.Helper()
	ctx, creds, _, vfsObj, root := mountTestLisafsFSWithOpts(t, lisafs.Statx{
		Mask: linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
		Mode: linux.S_IFREG | 0666, Ino: 50, DevMinor: dev, Size: uint64(hostarch.PageSize),
	}, "cache=fscache")
	pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
	fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_DIRECT})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fd.DecRef(ctx) })
	return ctx, fd
}

type mappedIO struct {
	usermem.IO
	d *dentry
}

func (m mappedIO) blocks(ctx context.Context, at hostarch.AccessType) (safemem.BlockSeq, error) {
	mr := memmap.MappableRange{End: uint64(hostarch.PageSize)}
	ts, err := m.d.Translate(ctx, mr, mr, at)
	if err != nil {
		return safemem.BlockSeq{}, err
	}
	start := ts[0].Offset
	return ts[0].File.MapInternal(memmap.FileRange{Start: start, End: start + mr.End}, at)
}

func (m mappedIO) CopyOutFrom(ctx context.Context, _ hostarch.AddrRangeSeq, src safemem.Reader, _ usermem.IOOpts) (int64, error) {
	dst, err := m.blocks(ctx, hostarch.Write)
	if err != nil {
		return 0, err
	}
	n, err := src.ReadToBlocks(dst)
	return int64(n), err
}

func (m mappedIO) CopyInTo(ctx context.Context, _ hostarch.AddrRangeSeq, dst safemem.Writer, _ usermem.IOOpts) (int64, error) {
	src, err := m.blocks(ctx, hostarch.Read)
	if err != nil {
		return 0, err
	}
	n, err := dst.WriteFromBlocks(src)
	return int64(n), err
}

func TestColdSourceDoesNotAdmitBackingWrite(t *testing.T) {
	ctx, fd := openCachedGofer(t, 1)
	d := fd.Dentry().Impl().(*dentry)
	probe := &admissionProbe{}
	probe.acquire = func(minor uint32, op kernel.BackingIOOperation) error {
		if minor != d.inode.devMinor {
			t.Fatalf("unexpected device %d", minor)
		}
		if op == kernel.BackingWrite {
			return linuxerr.EINTR
		}
		if probe.reads != 0 {
			t.Fatal("faulted the source more than once")
		}
		return nil
	}
	ctx = context.WithValue(ctx, kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{Cgroup: probe})
	page := uint64(hostarch.PageSize)
	src := usermem.BytesIOSequence(make([]byte, page))
	src.IO = mappedIO{IO: src.IO, d: d}
	if n, err := fd.PWrite(ctx, src, int64(page), vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EINTR, err) {
		t.Fatalf("write with only a read grant = (%d, %v), want (0, EINTR)", n, err)
	}
	if probe.reads != 1 || probe.readBytes != page || probe.writes != 0 {
		t.Fatalf("backing transfers = %+v, want a single page read", probe.testIOAccountant)
	}
}

func TestAIOCopyFaultUnwindsBeforeAdmission(t *testing.T) {
	ctx, fd := openCachedGofer(t, 1)
	d := fd.Dentry().Impl().(*dentry)
	copying := true
	probe := &admissionProbe{acquire: func(minor uint32, op kernel.BackingIOOperation) error {
		if copying || minor != d.inode.devMinor || op != kernel.BackingRead {
			t.Fatalf("admission during copy=%t on minor %d for %v", copying, minor, op)
		}
		return nil
	}}
	ctx = context.WithValue(ctx, kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{Cgroup: probe})
	ctx = context.WithValue(ctx, kernel.CtxAIODrain, (<-chan struct{})(make(chan struct{})))
	page := memmap.MappableRange{End: uint64(hostarch.PageSize)}
	fault := func(ctx context.Context) error {
		_, err := d.Translate(ctx, page, page, hostarch.Read)
		return err
	}
	err := fault(ctx)
	wait, ok := err.(memmap.BackingIOWait)
	if !ok {
		t.Fatalf("cold page returned %v, want admission wait", err)
	}
	err = memmap.RetryBackingIO(context.WithValue(ctx, memmap.UserCopyIOKey{}, true), wait, fault)
	copying = false
	wait, ok = err.(memmap.BackingIOWait)
	if !ok {
		t.Fatalf("copy returned %v, want the worker to handle admission", err)
	}
	if err := memmap.RetryBackingIO(ctx, wait, fault); err != nil {
		t.Fatal(err)
	}
	if len(probe.charged) != 1 || probe.charged[0].ReadBytes != page.Length() {
		t.Fatalf("worker completed with charges %+v, want one page read", probe.charged)
	}
}

func TestBackingAdmissionWithoutProgress(t *testing.T) {
	var attempts int
	probe := &admissionProbe{acquire: func(uint32, kernel.BackingIOOperation) error {
		attempts++
		if attempts > 64 {
			return linuxerr.EINTR
		}
		return nil
	}}
	wait := &backingIO{account: kernel.TaskIOAccounting{Cgroup: probe}}
	err := memmap.RetryBackingIO(context.Background(), wait, func(context.Context) error { return wait })
	if !linuxerr.Equals(linuxerr.EAGAIN, err) || len(probe.charged) != attempts {
		t.Fatalf("stalled admission: err = %v, released %d of %d grants", err, len(probe.charged), attempts)
	}
}

func TestDirectWriteFromOverlappingMapping(t *testing.T) {
	ctx, fd := openCachedGofer(t, 1)
	d := fd.Dentry().Impl().(*dentry)
	probe := &admissionProbe{}
	probe.acquire = func(_ uint32, op kernel.BackingIOOperation) error {
		if len(probe.charged) >= 2 {
			t.Fatalf("repeated admission for %v after %v", op, probe.charged)
		}
		return nil
	}
	ctx = context.WithValue(ctx, kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{Cgroup: probe})
	page := uint64(hostarch.PageSize)
	src := usermem.BytesIOSequence(make([]byte, page))
	src.IO = mappedIO{IO: src.IO, d: d}
	if n, err := fd.PWrite(ctx, src, 0, vfs.WriteOptions{}); n != int64(page) || err != nil {
		t.Fatalf("overlapping direct write = (%d, %v), want one page", n, err)
	}
	if probe.readBytes != page || probe.writeBytes != page || probe.reads != 1 || probe.writes != 1 {
		t.Fatalf("backing transfers = %+v, want one read and one write", probe.testIOAccountant)
	}
	d.inode.dataMu.RLock()
	cached := d.inode.cache.FindSegment(0).Ok()
	d.inode.dataMu.RUnlock()
	if cached {
		t.Fatal("direct write left its source page cached")
	}
}

type dirtyingSource struct {
	mappedIO
	value byte
}

func (s dirtyingSource) CopyInTo(ctx context.Context, ars hostarch.AddrRangeSeq, dst safemem.Writer, opts usermem.IOOpts) (int64, error) {
	page, err := s.blocks(ctx, hostarch.ReadWrite)
	if err != nil {
		return 0, err
	}
	if _, err := safemem.CopySeq(page.DropFirst64(1024), safemem.BlockSeqOf(safemem.BlockFromSafeSlice([]byte{s.value}))); err != nil {
		return 0, err
	}
	return s.IO.CopyInTo(ctx, ars, dst, opts)
}

func TestDirectWritePreservesMappedStoreAfterPreflush(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "mapped")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	if err := file.Truncate(int64(hostarch.PageSize)); err != nil {
		t.Fatal(err)
	}
	server := &recycledInoConnImpl{
		backingFile: file,
		targetStat: lisafs.Statx{
			Mask: linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
			Mode: linux.S_IFREG | 0666, Ino: 50, DevMinor: 1, Size: uint64(hostarch.PageSize),
		},
	}
	ctx, creds, vfsObj, root := mountTestGoferFS(t, server, "cache=fscache")
	pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
	fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_DIRECT})
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(ctx)
	d := fd.Dentry().Impl().(*dentry)
	want := make([]byte, hostarch.PageSize)
	for j, off := range []int64{0, int64(hostarch.PageSize) - 512} {
		value := byte(0x7e + j)
		data := bytes.Repeat([]byte{0x5a}, 512)
		src := usermem.BytesIOSequence(data)
		src.IO = dirtyingSource{mappedIO: mappedIO{IO: src.IO, d: d}, value: value}
		if n, err := fd.PWrite(ctx, src, off, vfs.WriteOptions{}); n != int64(len(data)) || err != nil {
			t.Fatalf("direct write at %d = (%d, %v), want (512, nil)", off, n, err)
		}
		if err := fd.Sync(ctx); err != nil {
			t.Fatal(err)
		}
		copy(want[off:], data)
		want[1024] = value
		got, err := os.ReadFile(file.Name())
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("file after direct write at %d and sync lost direct or mapped data: %v", off, err)
		}
	}
}

func TestDirectReadStagesDirtyWritebackBeforeDestinationFault(t *testing.T) {
	ctx, src := openCachedGofer(t, 1)
	_, dst := openCachedGofer(t, 2)
	a, b := src.Dentry().Impl().(*dentry), dst.Dentry().Impl().(*dentry)
	if a.inode.devMinor == b.inode.devMinor {
		t.Fatal("test requires distinct backing devices")
	}
	probe := &admissionProbe{}
	probe.acquire = func(minor uint32, op kernel.BackingIOOperation) error {
		if len(probe.charged) >= 3 {
			t.Fatalf("repeated admission on %d for %v after %v", minor, op, probe.charged)
		}
		return nil
	}
	ctx = context.WithValue(ctx, kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{Cgroup: probe})
	page := uint64(hostarch.PageSize)
	mr := memmap.MappableRange{End: page}
	if err := memmap.WithBackingIO(ctx, func(ctx context.Context) error {
		_, err := a.Translate(ctx, mr, mr, hostarch.ReadWrite)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	probe.charged = nil
	buf := usermem.BytesIOSequence(make([]byte, page))
	buf.IO = mappedIO{IO: buf.IO, d: b}
	if n, err := src.PRead(ctx, buf, 0, vfs.ReadOptions{}); n != int64(page) || err != nil {
		t.Fatalf("direct read = (%d, %v), want one page", n, err)
	}
	if probe.writes != 1 || probe.writeBytes != page || probe.reads != 3 || probe.readBytes != 3*page {
		t.Fatalf("unexpected backing transfers: %+v", probe.testIOAccountant)
	}
}

type migratingWriter struct {
	admissionProbe
	account *kernel.TaskIOAccounting
	next    *admissionProbe
}

func (w *migratingWriter) ControlsIO(uint32) bool {
	w.account.Cgroup = w.next
	return false
}

func TestSyncAppendRetainsAdmittedWriter(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "append")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.WriteString("a"); err != nil {
		t.Fatal(err)
	}
	server := &recycledInoConnImpl{
		backingFile: file,
		targetStat: lisafs.Statx{
			Mask: linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
			Mode: linux.S_IFREG | 0666, Ino: 50, DevMinor: 1, Size: 1,
		},
	}
	ctx, creds, vfsObj, root := mountTestGoferFS(t, server, "cache=fscache")
	pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
	fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_SYNC | linux.O_APPEND})
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(ctx)
	d := fd.Dentry().Impl().(*dentry)
	mr := memmap.MappableRange{End: uint64(hostarch.PageSize)}
	if _, err := d.Translate(ctx, mr, mr, hostarch.Read); err != nil {
		t.Fatal(err)
	}
	account := &kernel.TaskIOAccounting{}
	writer := &migratingWriter{account: account, next: &admissionProbe{
		acquire: func(uint32, kernel.BackingIOOperation) error { return linuxerr.EINTR },
	}}
	account.Cgroup = writer
	ctx = context.WithValue(ctx, kernel.CtxTaskIOAccounting, account)
	if n, err := fd.Write(ctx, usermem.BytesIOSequence([]byte("b")), vfs.WriteOptions{}); n != 1 || err != nil {
		t.Fatalf("synchronous append = (%d, %v), want (1, nil)", n, err)
	}
	if account.Cgroup != writer.next || writer.writeBytes != 1 || writer.next.writeBytes != 0 {
		t.Fatalf("writer after migration = %v, charges = %d/%d, want 1/0", account.Cgroup, writer.writeBytes, writer.next.writeBytes)
	}
	data, err := os.ReadFile(file.Name())
	if err != nil || string(data) != "ab" || d.inode.size.Load() != 2 {
		t.Fatalf("file after append = %q, size %d, err %v", data, d.inode.size.Load(), err)
	}
}

func TestCachedPrefixAdmission(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "prefix")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	size := uint64(hostarch.PageSize) - 2
	if err := file.Truncate(int64(size)); err != nil {
		t.Fatal(err)
	}
	server := &recycledInoConnImpl{
		backingFile: file,
		targetStat: lisafs.Statx{
			Mask: linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
			Mode: linux.S_IFREG | 0666, Ino: 50, DevMinor: 1, Size: size,
		},
	}
	ctx, creds, vfsObj, root := mountTestGoferFS(t, server, "cache=fscache")
	pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
	fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_APPEND})
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(ctx)
	d := fd.Dentry().Impl().(*dentry)
	mr := memmap.MappableRange{End: uint64(hostarch.PageSize)}
	if _, err := d.Translate(ctx, mr, mr, hostarch.Read); err != nil {
		t.Fatal(err)
	}

	probe := &admissionProbe{acquire: func(_ uint32, op kernel.BackingIOOperation) error {
		if op == kernel.BackingWrite && d.inode.size.Load() != size+1 {
			t.Fatal("append changed file size before admission")
		}
		return nil
	}}
	ctx = context.WithValue(ctx, kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{Cgroup: probe})
	for _, data := range []string{"a", "bc"} {
		n, err := fd.Write(ctx, usermem.BytesIOSequence([]byte(data)), vfs.WriteOptions{})
		if n != int64(len(data)) || err != nil {
			t.Fatalf("append %q = (%d, %v)", data, n, err)
		}
	}
	buf := make([]byte, 3)
	n, err := fd.PRead(ctx, usermem.BytesIOSequence(buf), int64(size), vfs.ReadOptions{})
	if n != 3 || err != nil || string(buf) != "abc" {
		t.Fatalf("read across cache gap = (%d, %v, %q), want (3, nil, abc)", n, err, buf)
	}
	if len(probe.charged) != 2 || probe.charged[0] != (kernel.BackingIOStats{Writes: 1, WriteBytes: 1}) || probe.charged[1] != (kernel.BackingIOStats{Reads: 1, ReadBytes: 1}) {
		t.Fatalf("charges = %+v, want one byte written and one read", probe.charged)
	}
}

func TestInterruptedAppendKeepsPosition(t *testing.T) {
	for _, opts := range []string{"", moptDisableFileHandleSharing} {
		t.Run(opts, func(t *testing.T) {
			ctx, creds, _, vfsObj, root := mountTestLisafsFSWithOpts(t, lisafs.Statx{
				Mask: linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
				Mode: linux.S_IFREG | 0666, Ino: 50, DevMinor: 1, Size: 23,
			}, opts)
			pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
			fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_APPEND})
			if err != nil {
				t.Fatal(err)
			}
			defer fd.DecRef(ctx)
			if off, err := fd.Seek(ctx, 0, linux.SEEK_SET); off != 0 || err != nil {
				t.Fatalf("seek to start = (%d, %v)", off, err)
			}
			probe := &admissionProbe{acquire: func(uint32, kernel.BackingIOOperation) error {
				return linuxerr.EINTR
			}}
			ctx = context.WithValue(ctx, kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{Cgroup: probe})
			if n, err := fd.Write(ctx, usermem.BytesIOSequence([]byte("x")), vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EINTR, err) {
				t.Fatalf("interrupted append = (%d, %v), want (0, EINTR)", n, err)
			}
			if off, err := fd.Seek(ctx, 0, linux.SEEK_CUR); off != 0 || err != nil {
				t.Fatalf("position after interrupted append = (%d, %v), want (0, nil)", off, err)
			}
		})
	}
}

func TestMaintenanceWritebackChargesDirtyOwner(t *testing.T) {
	for _, op := range []string{"evict", "checkpoint"} {
		t.Run(op, func(t *testing.T) {
			ctx, fd := openCachedGofer(t, 1)
			d := fd.Dentry().Impl().(*dentry)
			page := uint64(hostarch.PageSize)
			mr := memmap.MappableRange{End: page}
			if _, err := d.Translate(ctx, mr, mr, hostarch.Read); err != nil {
				t.Fatal(err)
			}
			owner := &admissionProbe{acquire: func(uint32, kernel.BackingIOOperation) error {
				t.Fatal("maintenance waited for admission")
				return linuxerr.EINTR
			}}
			task := context.WithValue(ctx, kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{Cgroup: owner})
			if _, err := d.Translate(task, mr, mr, hostarch.ReadWrite); err != nil {
				t.Fatal(err)
			}
			if op == "evict" {
				d.inode.Evict(ctx, pgalloc.EvictableRange{End: page})
			} else if err := d.InvalidateUnsavable(ctx); err != nil {
				t.Fatal(err)
			}
			want := kernel.BackingIOStats{WriteBytes: page, Writes: 1}
			if len(owner.charged) != 1 || owner.charged[0] != want || owner.writeBytes != page {
				t.Fatalf("maintenance charged %v, accounted %d, want %+v", owner.charged, owner.writeBytes, want)
			}
		})
	}
}

func TestGoferBackingAdmission(t *testing.T) {
	for _, opts := range []string{"", moptDisableFileHandleSharing} {
		t.Run(opts, func(t *testing.T) {
			ctx, creds, _, vfsObj, root := mountTestLisafsFSWithOpts(t, lisafs.Statx{
				Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
				Mode:     linux.S_IFREG | 0666,
				Ino:      50,
				DevMinor: 1,
				Size:     23,
			}, opts)
			pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
			fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_DIRECT})
			if err != nil {
				t.Fatal(err)
			}
			defer fd.DecRef(ctx)
			d := fd.Dentry().Impl().(*dentry)
			probe := &admissionProbe{}
			ctx = context.WithValue(ctx, kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{Cgroup: probe})
			probe.acquire = func(minor uint32, op kernel.BackingIOOperation) error {
				if minor != d.inode.devMinor || op != kernel.BackingWrite {
					t.Fatalf("write admission = (%d, %v)", minor, op)
				}
				d.inode.metadataMu.Lock()
				size := d.inode.size.Load()
				d.inode.metadataMu.Unlock()
				if size != 23 {
					t.Fatalf("file size before admitting write = %d, want 23", size)
				}
				return linuxerr.EINTR
			}
			buf := usermem.BytesIOSequence(make([]byte, 4096))
			if n, err := fd.PWrite(ctx, buf, 4096, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.EINTR, err) {
				t.Fatalf("denied write = (%d, %v), want (0, EINTR)", n, err)
			}
			if probe.writeBytes != 0 || len(probe.charged) != 0 {
				t.Fatal("interrupted write performed backing I/O")
			}
			probe.acquire = func(minor uint32, op kernel.BackingIOOperation) error {
				if minor != d.inode.devMinor || op != kernel.BackingRead {
					t.Fatalf("read admission = (%d, %v)", minor, op)
				}
				d.inode.handleMu.Lock()
				d.inode.dataMu.Lock()
				size := d.inode.size.Load()
				d.inode.dataMu.Unlock()
				d.inode.handleMu.Unlock()
				if size != 23 {
					t.Fatalf("file size after denied write = %d, want 23", size)
				}
				return nil
			}
			if n, err := fd.PRead(ctx, buf, 0, vfs.ReadOptions{}); n != 23 || err != nil {
				t.Fatalf("short read = (%d, %v), want (23, nil)", n, err)
			}
			want := kernel.BackingIOStats{ReadBytes: 23, Reads: 1}
			if len(probe.charged) != 1 || probe.charged[0] != want || probe.readBytes != 23 {
				t.Fatalf("charged %v, accounted %d bytes, want %v", probe.charged, probe.readBytes, want)
			}
			if n, err := fd.PRead(maintenanceIO(ctx), buf, 0, vfs.ReadOptions{}); n != 23 || err != nil {
				t.Fatalf("maintenance read = (%d, %v)", n, err)
			}
			if len(probe.charged) != 1 || probe.readBytes != 23 {
				t.Fatal("maintenance consumed guest service")
			}
		})
	}
}
