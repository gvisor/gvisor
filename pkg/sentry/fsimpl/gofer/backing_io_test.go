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
	"gvisor.dev/gvisor/pkg/sentry/kernel/pipe"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
)

type admissionProbe struct {
	testIOAccountant
	acquire  func(uint32, kernel.BackingIOOperation) error
	dispatch func(uint64)
	complete func(kernel.BackingIOStats)
	charged  []kernel.BackingIOStats
}

func (*admissionProbe) ControlsIO(uint32) bool { return true }

func TestBackingDispatchBoundsHostTransfers(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "backing")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	in := &inode{devMinor: 42}
	in.mode.Store(linux.S_IFREG)
	h := handle{fd: int32(file.Fd()), storage: in}
	const size = 2*maxBackingIOBytes + 17
	data := make([]byte, size)
	for i := range data {
		data[i] = 1
	}
	blocks := safemem.BlockSeqOf(safemem.BlockFromSafeSlice(data))
	for _, op := range []kernel.BackingIOOperation{kernel.BackingWrite, kernel.BackingRead} {
		call := h.writeFromBlocksAt
		if op == kernel.BackingRead {
			clear(data)
			call = h.readToBlocksAt
		}
		issued := uint64(0)
		probe := &admissionProbe{acquire: func(minor uint32, got kernel.BackingIOOperation) error {
			if got != op || minor != in.devMinor {
				t.Fatalf("admission = (%d, %v), want (%d, %v)", minor, got, in.devMinor, op)
			}
			return nil
		}}
		probe.dispatch = func(n uint64) {
			if n == 0 || n > maxBackingIOBytes || issued+n > size {
				t.Fatalf("operation %v: dispatch of %d bytes at %d", op, n, issued)
			}
			if op == kernel.BackingWrite {
				stat, err := file.Stat()
				if err != nil {
					t.Fatal(err)
				}
				if stat.Size() != int64(issued) {
					t.Fatalf("host file has %d bytes before dispatch, admitted %d", stat.Size(), issued)
				}
			} else if data[issued] != 0 || (issued != 0 && data[issued-1] != 1) {
				t.Fatalf("host read crossed the dispatch boundary at %d", issued)
			}
			issued += n
		}
		ctx := context.WithValue(context.Background(), kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{Cgroup: probe})
		var n uint64
		err := memmap.WithBackingIO(ctx, func(ctx context.Context) error {
			var err error
			n, err = call(ctx, blocks, 0)
			return err
		})
		if err != nil || n != size || issued != size || data[size-1] != 1 {
			t.Fatalf("operation %v: transferred %d of %d, admitted %d, last byte %d, err %v", op, n, size, issued, data[size-1], err)
		}
	}
}

type probeGrant struct {
	p     *admissionProbe
	stats kernel.BackingIOStats
}

func (g *probeGrant) Dispatch(_ context.Context, bytes, _ uint64) {
	if g.p.dispatch != nil {
		g.p.dispatch(bytes)
	}
}

func (g *probeGrant) Complete(stats kernel.BackingIOStats) {
	g.stats.ReadBytes += stats.ReadBytes
	g.stats.WriteBytes += stats.WriteBytes
	g.stats.Reads += stats.Reads
	g.stats.Writes += stats.Writes
}

func (g *probeGrant) Release() {
	g.p.charged = append(g.p.charged, g.stats)
	if g.p.complete != nil {
		g.p.complete(g.stats)
	}
}

func (p *admissionProbe) AcquireIO(_ context.Context, minor uint32, op kernel.BackingIOOperation, bytes uint64) (kernel.BackingIOGrant, error) {
	if err := p.acquire(minor, op); err != nil {
		return nil, err
	}
	return &probeGrant{p: p}, nil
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

func TestDirectReadStagesDirtyWritebackBeforeDestinationFault(t *testing.T) {
	ctx, src := openCachedGofer(t, 1)
	_, dst := openCachedGofer(t, 2)
	a, b := src.Dentry().Impl().(*dentry), dst.Dentry().Impl().(*dentry)
	if a.inode.devMinor == b.inode.devMinor {
		t.Fatal("test requires distinct backing devices")
	}
	probe := &admissionProbe{}
	done := false
	probe.acquire = func(minor uint32, op kernel.BackingIOOperation) error {
		if done {
			return nil
		}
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
	done = true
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
			owner := &admissionProbe{acquire: func(minor uint32, op kernel.BackingIOOperation) error {
				if minor != d.inode.devMinor || op != kernel.BackingWrite {
					t.Fatalf("writeback admission = (%d, %v)", minor, op)
				}
				return nil
			}}
			var admitted uint64
			owner.dispatch = func(bytes uint64) {
				if owner.writeBytes != 0 {
					t.Fatalf("dispatched after writing %d bytes", owner.writeBytes)
				}
				admitted += bytes
			}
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
			if admitted != page || len(owner.charged) != 1 || owner.charged[0] != want || owner.writeBytes != page {
				t.Fatalf("maintenance admitted %d, charged %v, accounted %d, want %+v", admitted, owner.charged, owner.writeBytes, want)
			}
		})
	}
}

func TestBackingIORevalidatesOffsetsAndPipeState(t *testing.T) {
	for _, opts := range []string{"", moptDisableFileHandleSharing} {
		t.Run(opts, func(t *testing.T) {
			ctx, creds, _, vfsObj, root := mountTestLisafsFSWithOpts(t, lisafs.Statx{
				Mask: linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
				Mode: linux.S_IFREG | 0666, Ino: 50, DevMinor: 1, Size: 23,
			}, opts)
			pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
			fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_DIRECT})
			if err != nil {
				t.Fatal(err)
			}
			defer fd.DecRef(ctx)
			var mu *sync.Mutex
			switch impl := fd.Impl().(type) {
			case *regularFileFD:
				mu = &impl.mu
			case *specialFileFD:
				mu = &impl.mu
			default:
				t.Fatalf("unexpected FD %T", impl)
			}
			vd := vfsObj.NewAnonVirtualDentry("pipe")
			defer vd.DecRef(ctx)
			r, w, err := pipe.NewVFSPipe(false, pipe.DefaultPipeSize).ReaderWriterPair(ctx, vd.Mount(), vd.Dentry(), 0)
			if err != nil {
				t.Fatal(err)
			}
			defer r.DecRef(ctx)
			defer w.DecRef(ctx)
			probe := &admissionProbe{}
			ctx = context.WithValue(ctx, kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{Cgroup: probe})
			seek := func(off int64, whence int32) int64 {
				t.Helper()
				if !mu.TryLock() {
					t.Fatal("descriptor locked during backing I/O wait")
				}
				mu.Unlock()
				pos, err := fd.Seek(ctx, off, whence)
				if err != nil {
					t.Fatal(err)
				}
				return pos
			}
			push := func(data string) {
				t.Helper()
				if n, err := w.Write(ctx, usermem.BytesIOSequence([]byte(data)), vfs.WriteOptions{}); n != int64(len(data)) || err != nil {
					t.Fatalf("pipe write = (%d, %v)", n, err)
				}
			}
			popBytes := func(want string) {
				t.Helper()
				buf := make([]byte, len(want))
				n, err := r.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
				if n != int64(len(want)) || err != nil || string(buf) != want {
					t.Fatalf("pipe read = (%q, %d, %v), want %q", buf, n, err, want)
				}
			}
			for _, splice := range []bool{false, true} {
				seek(0, linux.SEEK_SET)
				probe.acquire = func(_ uint32, op kernel.BackingIOOperation) error {
					seek(17, linux.SEEK_SET)
					if splice {
						if op == kernel.BackingRead {
							push("a")
						} else {
							popBytes("b")
						}
					}
					return nil
				}
				probe.complete = func(stats kernel.BackingIOStats) {
					pos := seek(0, linux.SEEK_CUR)
					if want := 17 + int64(stats.ReadBytes+stats.WriteBytes); pos != want {
						t.Fatalf("offset during completion = %d, want %d", pos, want)
					}
					if splice && stats.ReadBytes != 0 {
						popBytes("axxxxxx")
					}
					if splice && stats.WriteBytes != 0 {
						if n, err := r.Read(ctx, usermem.BytesIOSequence(make([]byte, 1)), vfs.ReadOptions{}); n != 0 || err != linuxerr.ErrWouldBlock {
							t.Fatalf("pipe after splice = (%d, %v), want empty", n, err)
						}
					}
				}
				var n int64
				if splice {
					n, err = w.Impl().(*pipe.VFSPipeFD).SpliceFromNonPipe(ctx, fd, -1, 8)
				} else {
					n, err = fd.Read(ctx, usermem.BytesIOSequence(make([]byte, 8)), vfs.ReadOptions{})
				}
				if n != 6 || err != nil {
					t.Fatalf("read after seek = (%d, %v), want (6, nil)", n, err)
				}
				if splice {
					push("bcd")
					n, err = r.Impl().(*pipe.VFSPipeFD).SpliceToNonPipe(ctx, fd, -1, 3)
				} else {
					n, err = fd.Write(ctx, usermem.BytesIOSequence([]byte("cd")), vfs.WriteOptions{})
				}
				if n != 2 || err != nil || seek(0, linux.SEEK_CUR) != 19 {
					t.Fatalf("write after seek = (%d, %v), want (2, nil) at offset 19", n, err)
				}
			}
			if probe.readBytes != 12 || probe.writeBytes != 4 || len(probe.charged) != 4 {
				t.Fatalf("unexpected service: %+v", probe.charged)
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
