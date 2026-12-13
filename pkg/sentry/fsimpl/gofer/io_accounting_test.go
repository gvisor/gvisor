// Copyright 2020 The gVisor Authors.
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
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/overlay"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

type testIOAccountant struct {
	readBytes, writeBytes   uint64
	reads, writes           int
	readDevice, writeDevice [2]uint32
}

func (a *testIOAccountant) AccountRead(major, minor uint32, n uint64) {
	a.readBytes += n
	a.reads++
	a.readDevice = [2]uint32{major, minor}
}

func (a *testIOAccountant) AccountWrite(major, minor uint32, n uint64) {
	a.writeBytes += n
	a.writes++
	a.writeDevice = [2]uint32{major, minor}
}

func openCachedMappingFile(t *testing.T, size uint64) (context.Context, *vfs.FileDescription, *recycledInoConnImpl) {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "data")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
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
	ctx, creds, vfsObj, root := mountTestGoferFS(t, server, "cache=fscache,"+moptForcePageCache)
	pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
	fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fd.DecRef(ctx) })
	return ctx, fd, server
}

func TestGoferCachedMappingWritebackChargesDirtyingGroup(t *testing.T) {
	page := uint64(hostarch.PageSize)
	size := 2 * page
	ctx, fd, server := openCachedMappingFile(t, size)
	d := fd.Dentry().Impl().(*dentry)
	writer, flusher := &testIOAccountant{}, &testIOAccountant{}
	account := &kernel.TaskIOAccounting{Cgroup: writer}
	task := context.WithValue(ctx, kernel.CtxTaskIOAccounting, account)
	ms := &recordingMappingSpace{}
	ar := hostarch.AddrRange{End: hostarch.Addr(size)}
	if err := d.AddMapping(ctx, ms, ar, 0, true); err != nil {
		t.Fatal(err)
	}
	required := memmap.MappableRange{End: page}
	optional := memmap.MappableRange{End: size}
	if _, err := d.Translate(task, required, optional, hostarch.ReadWrite); err != nil {
		t.Fatal(err)
	}
	account.Cgroup = flusher
	for range 2 {
		if err := fd.Sync(task); err != nil {
			t.Fatal(err)
		}
	}
	if len(ms.inv) != 1 || ms.inv[0] != (hostarch.AddrRange{End: hostarch.Addr(page)}) {
		t.Fatalf("fsync invalidations = %v, want only the faulted page", ms.inv)
	}
	if server.writeCalls.Load() != 1 || writer.writeBytes != page || writer.writes != 1 || flusher.writes != 0 {
		t.Fatalf("two fsyncs: writes = %d, writer = %+v, flusher = %+v, want one page charged to writer", server.writeCalls.Load(), writer, flusher)
	}
	account.Cgroup = writer
	if _, err := d.Translate(task, required, optional, hostarch.ReadWrite); err != nil {
		t.Fatal(err)
	}
	account.Cgroup = flusher
	d.RemoveMapping(ctx, ms, ar, 0, true)
	d.inode.Evict(task, pgalloc.EvictableRange{End: size})
	if writer.writeBytes != 2*page || writer.writes != 2 || flusher.writes != 0 {
		t.Fatalf("eviction after a second write fault: writer = %+v, flusher = %+v, want two pages charged to writer", writer, flusher)
	}
}

func TestGoferSyncRewritesOnlyPinnedPages(t *testing.T) {
	for _, tc := range []struct {
		name   string
		pinned []uint64
	}{
		{"middle", []uint64{7}},
		{"separated", []uint64{0, 7, 15}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page := uint64(hostarch.PageSize)
			size := 16 * page
			ctx, fd, server := openCachedMappingFile(t, page+size)
			d := fd.Dentry().Impl().(*dentry)
			ms := &recordingMappingSpace{}
			ar := hostarch.AddrRange{End: hostarch.Addr(size)}
			if err := d.AddMapping(ctx, ms, ar, page, true); err != nil {
				t.Fatal(err)
			}
			defer d.RemoveMapping(ctx, ms, ar, page, true)
			writer := &testIOAccountant{}
			task := context.WithValue(ctx, kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{Cgroup: writer})
			mr := memmap.MappableRange{Start: page, End: page + size}
			ts, err := d.Translate(task, mr, mr, hostarch.ReadWrite)
			if err != nil || len(ts) != 1 {
				t.Fatalf("Translate = (%v, %v), want one contiguous extent", ts, err)
			}
			for _, index := range tc.pinned {
				start := ts[0].Offset + index*page
				pin := memmap.FileRange{Start: start, End: start + page}
				ts[0].File.IncRef(pin, 0)
				defer ts[0].File.DecRef(pin)
			}
			if err := fd.Sync(ctx); err != nil {
				t.Fatal(err)
			}
			if writer.writeBytes != size {
				t.Fatalf("first sync charged %d bytes, want %d", writer.writeBytes, size)
			}
			calls := server.writeCalls.Load()
			ms.inv = nil
			if err := fd.Sync(ctx); err != nil {
				t.Fatal(err)
			}
			n := uint64(len(tc.pinned))
			if got := server.writeCalls.Load() - calls; got != n || writer.writeBytes-size != n*page {
				t.Fatalf("second sync: %d writes, %d bytes charged, want %d writes and %d bytes", got, writer.writeBytes-size, n, n*page)
			}
			if len(ms.inv) != len(tc.pinned) {
				t.Fatalf("second sync invalidated %v, want pages %v", ms.inv, tc.pinned)
			}
			for j, index := range tc.pinned {
				want := hostarch.AddrRange{Start: hostarch.Addr(index * page), End: hostarch.Addr((index + 1) * page)}
				if ms.inv[j] != want {
					t.Errorf("invalidation %d = %v, want %v", j, ms.inv[j], want)
				}
			}
		})
	}
}

func TestGoferWritebackCoalescesDirtyingTasks(t *testing.T) {
	size := uint64(hostarch.PageSize)
	ctx, creds, server, vfsObj, root := mountTestLisafsFSWithOpts(t, lisafs.Statx{
		Mask: linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
		Mode: linux.S_IFREG | 0666, Ino: 50, DevMinor: 1, Size: size,
	}, "cache=fscache")
	pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
	fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(ctx)
	d := fd.Dentry().Impl().(*dentry)
	mr := memmap.MappableRange{End: size}
	if _, err := d.Translate(ctx, mr, mr, hostarch.Read); err != nil {
		t.Fatal(err)
	}
	group, flusher := &testIOAccountant{}, &testIOAccountant{}
	var writers [2]usage.IO
	var tasks [2]context.Context
	for i := range tasks {
		tasks[i] = context.WithValue(ctx, kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{Usage: &writers[i], Cgroup: group})
	}
	const data = "abcdefgh"
	for i := range len(data) {
		if n, err := fd.PWrite(tasks[i%2], usermem.BytesIOSequence([]byte(data[i:i+1])), int64(i), vfs.WriteOptions{}); n != 1 || err != nil {
			t.Fatalf("pwrite at %d = (%d, %v), want (1, nil)", i, n, err)
		}
	}
	file, err := os.CreateTemp(t.TempDir(), "partial")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	server.partialIO.Store(file)
	flush := context.WithValue(ctx, kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{Cgroup: flusher})
	if err := d.writeback(flush, 0, int64(len(data))); !linuxerr.Equals(linuxerr.ECANCELED, err) {
		t.Fatalf("partial writeback: got %v, want ECANCELED", err)
	}
	if calls := server.writeCalls.Load(); calls != 1 || group.writes != 1 || group.writeBytes != partialIOSize || flusher.writes != 0 {
		t.Fatalf("partial writeback: %d backing calls, group %+v, flusher %+v; want one %d-byte write charged to group", calls, group, flusher, partialIOSize)
	}
	if a, b := writers[0].BytesWritten.Load(), writers[1].BytesWritten.Load(); a != 3 || b != 2 {
		t.Fatalf("partial writeback charged tasks %d and %d bytes, want 3 and 2", a, b)
	}

	server.partialIO.Store(nil)
	if err := d.writeback(flush, 0, int64(len(data))); err != nil {
		t.Fatal(err)
	}
	if calls := server.writeCalls.Load(); calls != 2 || group.writes != 2 || group.writeBytes != uint64(len(data)) || flusher.writes != 0 {
		t.Fatalf("retry: %d backing calls, group %+v, flusher %+v; want only the unwritten suffix charged to group", calls, group, flusher)
	}
	if a, b := writers[0].BytesWritten.Load(), writers[1].BytesWritten.Load(); a != 4 || b != 4 {
		t.Errorf("final writeback charged tasks %d and %d bytes, want 4 each", a, b)
	}
}

func TestGoferAccountsOnlyTransferredBytes(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "data")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	taskStats, account := &usage.IO{}, &testIOAccountant{}
	ctx := context.WithValue(contexttest.Context(t), kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{Usage: taskStats, Cgroup: account})
	in := &inode{devMinor: 42}
	in.mode.Store(linux.S_IFREG)
	h := handle{fd: int32(f.Fd()), storage: in}
	src := safemem.BlockSeqOf(safemem.BlockFromSafeSlice([]byte("short")))
	if n, err := h.writeFromBlocksAt(ctx, src, 0); err != nil || n != 5 {
		t.Fatalf("write = (%d, %v), want 5 bytes", n, err)
	}
	dst := safemem.BlockSeqOf(safemem.BlockFromSafeSlice(make([]byte, 32)))
	if n, _ := h.readToBlocksAt(ctx, dst, 0); n != 5 {
		t.Fatalf("short read = %d, want 5 bytes", n)
	}
	if n, _ := h.readToBlocksAt(ctx, dst, 5); n != 0 {
		t.Fatalf("read at EOF = %d, want 0", n)
	}
	if n, err := h.readToBlocksAt(ctx, safemem.BlockSeq{}, 0); n != 0 || err != nil {
		t.Fatalf("empty read = (%d, %v), want (0, nil)", n, err)
	}
	if n, err := h.writeFromBlocksAt(ctx, safemem.BlockSeq{}, 0); n != 0 || err != nil {
		t.Fatalf("empty write = (%d, %v), want (0, nil)", n, err)
	}
	readOnly, err := os.Open(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer readOnly.Close()
	h.fd = int32(readOnly.Fd())
	if n, err := h.writeFromBlocksAt(ctx, src, 0); n != 0 || !linuxerr.Equals(linuxerr.EBADF, err) {
		t.Fatalf("write to read-only fd = (%d, %v), want (0, EBADF)", n, err)
	}
	if account.readBytes != 5 || account.writeBytes != 5 {
		t.Fatalf("accounted read/write = %d/%d; want 5/5 despite short read and EOF", account.readBytes, account.writeBytes)
	}
	if account.reads != 1 || account.writes != 1 {
		t.Fatalf("accounted reads/writes = %d/%d; want 1/1 despite short read, EOF, and failed write", account.reads, account.writes)
	}
	want := [2]uint32{linux.UNNAMED_MAJOR, 42}
	if account.readDevice != want || account.writeDevice != want {
		t.Errorf("accounted devices = read %v, write %v; want %v for both", account.readDevice, account.writeDevice, want)
	}
	r, w := taskStats.BytesRead.Load(), taskStats.BytesWritten.Load()
	if r != 5 || w != 5 {
		t.Errorf("task storage read/write bytes = %d/%d, want 5/5", r, w)
	}
}

func TestGoferOverlayReadsUseBackingDevice(t *testing.T) {
	size := uint64(hostarch.PageSize)
	ctx, creds, _, vfsObj, lower := mountTestLisafsFSWithOpts(t, lisafs.Statx{
		Mask: linux.STATX_BASIC_STATS,
		Mode: linux.S_IFREG | 0644, Ino: 50, DevMinor: 1, Size: size,
	}, moptForcePageCache)
	fs, root, err := overlay.FilesystemType{}.GetFilesystem(ctx, vfsObj, creds, "", vfs.GetFilesystemOptions{
		InternalData: overlay.FilesystemOptions{LowerRoots: []vfs.VirtualDentry{lower, lower}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer fs.DecRef(ctx)
	mnt := vfsObj.NewDisconnectedMount(fs, root, &vfs.MountOptions{})
	vd := vfs.MakeVirtualDentry(mnt, root)
	defer vd.DecRef(ctx)
	pop := vfs.PathOperation{Root: vd, Start: vd, Path: fspath.Parse("target")}
	fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatal(err)
	}
	defer fd.DecRef(ctx)
	backing := vfs.PathOperation{Root: lower, Start: lower, Path: fspath.Parse("target")}
	stat, err := vfsObj.StatAt(ctx, creds, &backing, &vfs.StatOptions{Mask: linux.STATX_INO})
	if err != nil {
		t.Fatal(err)
	}
	want := [2]uint32{stat.DevMajor, stat.DevMinor}
	group := &testIOAccountant{}
	task := context.WithValue(ctx, kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{Cgroup: group})
	buf := usermem.BytesIOSequence(make([]byte, 1))
	if n, err := fd.Read(task, buf, vfs.ReadOptions{}); n != 1 || err != nil || group.reads != 1 || group.readDevice != want {
		t.Fatalf("read = (%d, %v), account = %+v, want device %v", n, err, group, want)
	}
	if n, err := fd.PRead(task, buf, 0, vfs.ReadOptions{}); n != 1 || err != nil || group.reads != 2 || group.readDevice != want {
		t.Fatalf("pread = (%d, %v), account = %+v, want device %v", n, err, group, want)
	}
	opts := memmap.MMapOpts{Perms: hostarch.Read, MaxPerms: hostarch.Read}
	if err := fd.ConfigureMMap(task, &opts); err != nil {
		t.Fatal(err)
	}
	defer opts.MappingIdentity.DecRef(ctx)
	ms := &recordingMappingSpace{}
	ar := hostarch.AddrRange{End: hostarch.Addr(size)}
	if err := opts.Mappable.AddMapping(task, ms, ar, 0, false); err != nil {
		t.Fatal(err)
	}
	defer opts.Mappable.RemoveMapping(task, ms, ar, 0, false)
	mr := memmap.MappableRange{End: size}
	if _, err := opts.Mappable.Translate(task, mr, mr, hostarch.Read); err != nil {
		t.Fatal(err)
	}
	if group.reads != 3 || group.readDevice != want {
		t.Fatalf("mapped read: account = %+v, want device %v", group, want)
	}
}

func TestGoferPerFDAccountingCountsLogicalTransfers(t *testing.T) {
	for _, name := range []string{"open", "create", "restore reopen"} {
		t.Run(name, func(t *testing.T) {
			// This exceeds both PRead and PWrite payload limits. Each
			// logical transfer must still count as one operation.
			size := int(lisafs.MaxMessageSize()) + 17
			ctx, creds, _, vfsObj, root := mountTestLisafsFSWithOpts(t, lisafs.Statx{
				Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
				Mode:     linux.S_IFREG | 0666,
				Ino:      50,
				DevMinor: 1,
				Size:     uint64(size),
			}, moptDisableFileHandleSharing)
			path, flags := "target", uint32(linux.O_RDWR)
			if name == "create" {
				path, flags = "created", flags|linux.O_CREAT|linux.O_EXCL
			}
			pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
			fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: flags, Mode: 0666})
			if err != nil {
				t.Fatalf("OpenAt(%s): %v", path, err)
			}
			defer fd.DecRef(ctx)
			special, ok := fd.Impl().(*specialFileFD)
			if !ok {
				t.Fatalf("disable_file_handle_sharing did not select a per-FD handle: %T", fd.Impl())
			}
			if name == "restore reopen" {
				// The pre-checkpoint wire handle is unavailable on restore.
				special.handle.close(ctx)
				if err := special.completeRestore(ctx); err != nil {
					t.Fatalf("reopening restored FD: %v", err)
				}
			}
			stat, err := fd.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
			if err != nil {
				t.Fatalf("Stat(%s): %v", path, err)
			}
			taskStats, account := &usage.IO{}, &testIOAccountant{}
			ctx = context.WithValue(ctx, kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{Usage: taskStats, Cgroup: account})
			buf := make([]byte, size+1)
			wantRead := 0
			if name != "create" {
				if n, err := fd.PRead(ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{}); n != int64(size) || err != nil {
					t.Fatalf("fragmented short read = (%d, %v), want (%d, nil)", n, err, size)
				}
				if n, err := fd.PRead(ctx, usermem.BytesIOSequence(buf[:1]), int64(size), vfs.ReadOptions{}); n != 0 {
					t.Fatalf("read at EOF = (%d, %v), want no bytes", n, err)
				}
				wantRead = size
				if account.reads != 1 || account.readBytes != uint64(size) {
					t.Errorf("fragmented read accounting = %d operations, %d bytes; want 1, %d", account.reads, account.readBytes, size)
				}
			}
			if n, err := fd.PWrite(ctx, usermem.BytesIOSequence(buf[:size]), 0, vfs.WriteOptions{}); n != int64(size) || err != nil {
				t.Fatalf("fragmented write = (%d, %v), want (%d, nil)", n, err, size)
			}
			if account.writes != 1 || account.writeBytes != uint64(size) {
				t.Errorf("fragmented write accounting = %d operations, %d bytes; want 1, %d", account.writes, account.writeBytes, size)
			}
			device := [2]uint32{stat.DevMajor, stat.DevMinor}
			if name != "create" && account.readDevice != device {
				t.Errorf("accounted read device = %v, want guest st_dev %v", account.readDevice, device)
			}
			if account.writeDevice != device {
				t.Errorf("accounted write device = %v, want guest st_dev %v", account.writeDevice, device)
			}
			if r, w := taskStats.BytesRead.Load(), taskStats.BytesWritten.Load(); r != uint64(wantRead) || w != uint64(size) {
				t.Errorf("submitting task bytes = %d read, %d written; want %d, %d", r, w, wantRead, size)
			}
		})
	}
}

func TestGoferAccountsPartialTransferOnCancellation(t *testing.T) {
	size := int(lisafs.MaxMessageSize()) + 17
	ctx, creds, server, vfsObj, root := mountTestLisafsFSWithOpts(t, lisafs.Statx{
		Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
		Mode:     linux.S_IFREG | 0666,
		Ino:      51,
		DevMinor: 1,
	}, moptDisableFileHandleSharing)
	server.cancelWriteAt.Store(1)
	pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
	fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_WRONLY})
	if err != nil {
		t.Fatalf("OpenAt: %v", err)
	}
	defer fd.DecRef(ctx)
	taskStats, account := &usage.IO{}, &testIOAccountant{}
	ctx = context.WithValue(ctx, kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{Usage: taskStats, Cgroup: account})
	src := usermem.BytesIOSequence(make([]byte, size))

	if n, err := fd.PWrite(ctx, src, 1, vfs.WriteOptions{}); n != 0 || !linuxerr.Equals(linuxerr.ECANCELED, err) {
		t.Fatalf("cancellation before transfer = (%d, %v), want (0, ECANCELED)", n, err)
	}
	if account.writes != 0 || account.writeBytes != 0 || taskStats.BytesWritten.Load() != 0 {
		t.Fatal("cancellation before transfer charged storage I/O")
	}

	n, err := fd.PWrite(ctx, src, 0, vfs.WriteOptions{})
	committed := server.written.Load()
	if !linuxerr.Equals(linuxerr.ECANCELED, err) || committed == 0 || committed >= uint64(size) || n != int64(committed) {
		t.Fatalf("cancellation after transfer = (%d, %v), backend committed %d/%d bytes; want ECANCELED after first fragment", n, err, committed, size)
	}
	if taskBytes := taskStats.BytesWritten.Load(); account.writes != 1 || account.writeBytes != committed || taskBytes != committed {
		t.Errorf("partial write accounted %d operations, %d cgroup bytes, %d task bytes; want 1, %d, %d", account.writes, account.writeBytes, taskBytes, committed, committed)
	}
}

func TestGoferNamedPipeTransferIsNotStorageIO(t *testing.T) {
	ctx, creds, _, vfsObj, root := mountTestLisafsFS(t, lisafs.Statx{
		Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO,
		Mode:     linux.S_IFIFO | 0666,
		Ino:      52,
		DevMinor: 1,
	})
	pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
	fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_NONBLOCK})
	if err != nil {
		t.Fatalf("OpenAt(FIFO): %v", err)
	}
	defer fd.DecRef(ctx)
	taskStats, account := &usage.IO{}, &testIOAccountant{}
	ctx = context.WithValue(ctx, kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{Usage: taskStats, Cgroup: account})
	if n, err := fd.Read(ctx, usermem.BytesIOSequence(make([]byte, 1)), vfs.ReadOptions{}); n != 1 || err != nil {
		t.Fatalf("FIFO read = (%d, %v), want (1, nil)", n, err)
	}
	if account.reads != 0 || taskStats.BytesRead.Load() != 0 {
		t.Error("a successful gofer FIFO transfer was counted as storage I/O")
	}
}

func TestGoferAccountsPartialResultInsideSingleRPC(t *testing.T) {
	const contents = "original contents"
	const payload = "new contents"
	for _, direction := range []string{"read", "write"} {
		t.Run(direction, func(t *testing.T) {
			file, err := os.CreateTemp(t.TempDir(), "data")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { file.Close() })
			if _, err := file.WriteString(contents); err != nil {
				t.Fatal(err)
			}

			ctx, creds, server, vfsObj, root := mountTestLisafsFSWithOpts(t, lisafs.Statx{
				Mask:     linux.STATX_TYPE | linux.STATX_MODE | linux.STATX_INO | linux.STATX_SIZE,
				Mode:     linux.S_IFREG | 0666,
				Ino:      53,
				DevMinor: 1,
				Size:     uint64(len(contents)),
			}, moptDisableFileHandleSharing)
			server.partialIO.Store(file)
			pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("target")}
			fd, err := vfsObj.OpenAt(ctx, creds, &pop, &vfs.OpenOptions{Flags: linux.O_RDWR})
			if err != nil {
				t.Fatalf("OpenAt: %v", err)
			}
			defer fd.DecRef(ctx)
			account := &testIOAccountant{}
			ctx = context.WithValue(ctx, kernel.CtxTaskIOAccounting, &kernel.TaskIOAccounting{Cgroup: account})

			if direction == "read" {
				buf := make([]byte, len(contents))
				n, err := fd.PRead(ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{})
				if n != partialIOSize || !linuxerr.Equals(linuxerr.ECANCELED, err) {
					t.Fatalf("single RPC read = (%d, %v), want (%d, ECANCELED)", n, err, partialIOSize)
				}
				if got, want := string(buf[:n]), contents[:partialIOSize]; got != want {
					t.Errorf("read prefix = %q, want %q", got, want)
				}
				if account.reads != 1 || account.readBytes != uint64(n) {
					t.Errorf("accounted reads = %d operations, %d bytes; want 1, %d", account.reads, account.readBytes, n)
				}
				return
			}

			n, err := fd.PWrite(ctx, usermem.BytesIOSequence([]byte(payload)), 0, vfs.WriteOptions{})
			if n != partialIOSize || !linuxerr.Equals(linuxerr.ECANCELED, err) {
				t.Fatalf("single RPC write = (%d, %v), want (%d, ECANCELED)", n, err, partialIOSize)
			}
			buf := make([]byte, len(contents))
			if _, err := file.ReadAt(buf, 0); err != nil {
				t.Fatal(err)
			}
			if got, want := string(buf), payload[:partialIOSize]+contents[partialIOSize:]; got != want {
				t.Errorf("backing content after partial write = %q, want %q", got, want)
			}
			if account.writes != 1 || account.writeBytes != uint64(n) {
				t.Errorf("accounted writes = %d operations, %d bytes; want 1, %d", account.writes, account.writeBytes, n)
			}
		})
	}
}
