// Copyright 2019 The gVisor Authors.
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

package tmpfs

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/lock"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/kernel/shm"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

func newTestMemoryManager(t *testing.T, ctx context.Context, policy *mm.VMPolicy) *mm.MemoryManager {
	t.Helper()
	m, err := mm.NewMemoryManager(platform.FromContext(ctx), pgalloc.MemoryFileFromContext(ctx), policy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.DecUsers(ctx) })
	if _, err := m.SetMmapLayout(&arch.Context64{}, limits.FromContext(ctx)); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSharedAnonymousNoReserveFaults(t *testing.T) {
	ctx := contexttest.Context(t)
	_, root, cleanup, err := newTmpfsRootWithOpts(ctx, "nr_blocks=2")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	policy := mm.NewVMPolicy()
	policy.OvercommitMemory.Store(1)
	policy.OvercommitRatio.Store(0)
	m := newTestMemoryManager(t, ctx, policy)
	page := uint64(hostarch.PageSize)
	opts := memmap.MMapOpts{
		Length:    2 * page,
		NoReserve: true,
		Perms:     hostarch.ReadWrite,
		MaxPerms:  hostarch.AnyAccess,
	}
	var addrs [2]hostarch.Addr
	func() {
		fd, err := NewZeroFile(ctx, auth.CredentialsFromContext(ctx), root.Mount(), &opts, policy)
		if err != nil {
			t.Fatal(err)
		}
		defer fd.DecRef(ctx)
		if err := fd.ConfigureMMap(ctx, &opts); err != nil {
			t.Fatal(err)
		}
		defer opts.MappingIdentity.DecRef(ctx)
		for i := range addrs {
			addrs[i], err = m.MMap(ctx, opts)
			if err != nil {
				t.Fatal(err)
			}
		}
	}()
	if got := policy.CommittedBytes(); got != 0 {
		t.Fatalf("mapping MAP_NORESERVE charged %d bytes", got)
	}

	policy.OvercommitMemory.Store(2)
	err = m.HandleUserFault(ctx, addrs[0], hostarch.Write, 0)
	if bus, ok := err.(*memmap.BusError); !ok || !linuxerr.Equals(linuxerr.ENOSPC, bus.Err) {
		t.Fatalf("fault at zero commit limit: got %v, want BusError(ENOSPC)", err)
	}
	policy.OvercommitMemory.Store(1)
	if _, err := m.CopyOut(ctx, addrs[0], []byte{42}, usermem.IOOpts{}); err != nil {
		t.Fatal(err)
	}
	policy.OvercommitMemory.Store(2)
	var buf [1]byte
	if _, err := m.CopyIn(ctx, addrs[1], buf[:], usermem.IOOpts{}); err != nil || buf[0] != 42 {
		t.Fatalf("read through alias: got %v, %v, want [42], nil", buf, err)
	}
	if got := policy.CommittedBytes(); got != page {
		t.Fatalf("one page through two aliases charged %d bytes, want %d", got, page)
	}
	policy.OvercommitMemory.Store(1)
	if _, err := m.CopyIn(ctx, addrs[1]+hostarch.Addr(page), buf[:], usermem.IOOpts{}); err != nil {
		t.Fatalf("second page after rejected fault: %v", err)
	}
	for i, addr := range addrs {
		if err := m.MUnmap(ctx, addr, opts.Length); err != nil {
			t.Fatal(err)
		}
		if got, want := policy.CommittedBytes(), uint64(1-i)*opts.Length; got != want {
			t.Fatalf("commitment after unmapping alias %d: got %d, want %d", i, got, want)
		}
	}
}

// Test that we can write some data to a file and read it back.`
func TestSimpleWriteRead(t *testing.T) {
	ctx := contexttest.Context(t)
	fd, cleanup, err := newFileFD(ctx, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	// Write.
	data := []byte("foobarbaz")
	n, err := fd.Write(ctx, usermem.BytesIOSequence(data), vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("fd.Write failed: %v", err)
	}
	if n != int64(len(data)) {
		t.Errorf("fd.Write got short write length %d, want %d", n, len(data))
	}
	if got, want := fd.Impl().(*regularFileFD).off, int64(len(data)); got != want {
		t.Errorf("fd.Write left offset at %d, want %d", got, want)
	}

	// Seek back to beginning.
	if _, err := fd.Seek(ctx, 0, linux.SEEK_SET); err != nil {
		t.Fatalf("fd.Seek failed: %v", err)
	}
	if got, want := fd.Impl().(*regularFileFD).off, int64(0); got != want {
		t.Errorf("fd.Seek(0) left offset at %d, want %d", got, want)
	}

	// Read.
	buf := make([]byte, len(data))
	n, err = fd.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
	if err != nil && err != io.EOF {
		t.Fatalf("fd.Read failed: %v", err)
	}
	if n != int64(len(data)) {
		t.Errorf("fd.Read got short read length %d, want %d", n, len(data))
	}
	if got, want := string(buf), string(data); got != want {
		t.Errorf("Read got %q want %s", got, want)
	}
	if got, want := fd.Impl().(*regularFileFD).off, int64(len(data)); got != want {
		t.Errorf("fd.Write left offset at %d, want %d", got, want)
	}
}

func TestPWrite(t *testing.T) {
	ctx := contexttest.Context(t)
	fd, cleanup, err := newFileFD(ctx, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	// Fill file with 1k 'a's.
	data := bytes.Repeat([]byte{'a'}, 1000)
	n, err := fd.Write(ctx, usermem.BytesIOSequence(data), vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("fd.Write failed: %v", err)
	}
	if n != int64(len(data)) {
		t.Errorf("fd.Write got short write length %d, want %d", n, len(data))
	}

	// Write "gVisor is awesome" at various offsets.
	buf := []byte("gVisor is awesome")
	offsets := []int{0, 1, 2, 10, 20, 50, 100, len(data) - 100, len(data) - 1, len(data), len(data) + 1}
	for _, offset := range offsets {
		name := fmt.Sprintf("PWrite offset=%d", offset)
		t.Run(name, func(t *testing.T) {
			n, err := fd.PWrite(ctx, usermem.BytesIOSequence(buf), int64(offset), vfs.WriteOptions{})
			if err != nil {
				t.Errorf("fd.PWrite got err %v want nil", err)
			}
			if n != int64(len(buf)) {
				t.Errorf("fd.PWrite got %d bytes want %d", n, len(buf))
			}

			// Update data to reflect expected file contents.
			if len(data) < offset+len(buf) {
				data = append(data, make([]byte, (offset+len(buf))-len(data))...)
			}
			copy(data[offset:], buf)

			// Read the whole file and compare with data.
			readBuf := make([]byte, len(data))
			n, err = fd.PRead(ctx, usermem.BytesIOSequence(readBuf), 0, vfs.ReadOptions{})
			if err != nil {
				t.Fatalf("fd.PRead failed: %v", err)
			}
			if n != int64(len(data)) {
				t.Errorf("fd.PRead got short read length %d, want %d", n, len(data))
			}
			if got, want := string(readBuf), string(data); got != want {
				t.Errorf("PRead got %q want %s", got, want)
			}

		})
	}
}

func TestLocks(t *testing.T) {
	ctx := contexttest.Context(t)
	fd, cleanup, err := newFileFD(ctx, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	uid1 := 123
	uid2 := 456
	if err := fd.Impl().LockBSD(ctx, uid1, 0 /* ownerPID */, lock.ReadLock, false /* block */); err != nil {
		t.Fatalf("fd.Impl().LockBSD failed: err = %v", err)
	}
	if err := fd.Impl().LockBSD(ctx, uid2, 0 /* ownerPID */, lock.ReadLock, false /* block */); err != nil {
		t.Fatalf("fd.Impl().LockBSD failed: err = %v", err)
	}
	if got, want := fd.Impl().LockBSD(ctx, uid2, 0 /* ownerPID */, lock.WriteLock, false /* block */), linuxerr.ErrWouldBlock; got != want {
		t.Fatalf("fd.Impl().LockBSD failed: got = %v, want = %v", got, want)
	}
	if err := fd.Impl().UnlockBSD(ctx, uid1); err != nil {
		t.Fatalf("fd.Impl().UnlockBSD failed: err = %v", err)
	}
	if err := fd.Impl().LockBSD(ctx, uid2, 0 /* ownerPID */, lock.WriteLock, false /* block */); err != nil {
		t.Fatalf("fd.Impl().LockBSD failed: err = %v", err)
	}

	if err := fd.Impl().LockPOSIX(ctx, uid1, 0 /* ownerPID */, lock.ReadLock, lock.LockRange{Start: 0, End: 1}, false /* block */); err != nil {
		t.Fatalf("fd.Impl().LockPOSIX failed: err = %v", err)
	}
	if err := fd.Impl().LockPOSIX(ctx, uid2, 0 /* ownerPID */, lock.ReadLock, lock.LockRange{Start: 1, End: 2}, false /* block */); err != nil {
		t.Fatalf("fd.Impl().LockPOSIX failed: err = %v", err)
	}
	if err := fd.Impl().LockPOSIX(ctx, uid1, 0 /* ownerPID */, lock.WriteLock, lock.LockRange{Start: 0, End: 1}, false /* block */); err != nil {
		t.Fatalf("fd.Impl().LockPOSIX failed: err = %v", err)
	}
	if got, want := fd.Impl().LockPOSIX(ctx, uid2, 0 /* ownerPID */, lock.ReadLock, lock.LockRange{Start: 0, End: 1}, false /* block */), linuxerr.ErrWouldBlock; got != want {
		t.Fatalf("fd.Impl().LockPOSIX failed: got = %v, want = %v", got, want)
	}
	if err := fd.Impl().UnlockPOSIX(ctx, uid1, lock.LockRange{Start: 0, End: 1}); err != nil {
		t.Fatalf("fd.Impl().UnlockPOSIX failed: err = %v", err)
	}
}

func TestPReadChargesOnlyCopiedSysVPages(t *testing.T) {
	ctx := contexttest.Context(t).(*contexttest.TestContext)
	policy := mm.NewVMPolicy()
	policy.OvercommitMemory.Store(1)
	policy.OvercommitRatio.Store(0)
	ctx.RegisterValue(auth.CtxThreadGroupID, int32(1))
	ctx.RegisterValue(shm.CtxDeviceID, uint32(1))
	ctx.RegisterValue(shm.CtxCommitPolicy, policy)
	r := shm.NewRegistry(auth.CredentialsFromContext(ctx).UserNamespace)
	t.Cleanup(func() { r.Release(ctx) })
	m := newTestMemoryManager(t, ctx, policy)
	page := uint64(hostarch.PageSize)
	s, err := r.FindOrCreate(ctx, 1, linux.IPC_PRIVATE, 2*page, 0600|linux.SHM_NORESERVE)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DecRef(ctx)
	opts, err := s.ConfigureAttach(ctx, 0, shm.AttachOpts{})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := m.MMap(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	dst := usermem.IOSequence{
		IO:    m,
		Addrs: hostarch.AddrRangeSeqOf(hostarch.AddrRange{Start: addr, End: addr + hostarch.Addr(2*page)}),
	}
	fd, cleanup, err := newFileFD(ctx, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	defer fd.DecRef(ctx)

	policy.OvercommitMemory.Store(2)
	if n, err := fd.PRead(ctx, dst, 0, vfs.ReadOptions{}); n != 0 || err != io.EOF {
		t.Errorf("empty file at zero commit limit: got %d, %v, want 0, EOF", n, err)
	}
	policy.OvercommitMemory.Store(1)
	if n, err := fd.PWrite(ctx, usermem.BytesIOSequence([]byte{1, 2}), 0, vfs.WriteOptions{}); n != 2 || err != nil {
		t.Fatalf("PWrite: got %d, %v, want 2, nil", n, err)
	}
	if n, err := fd.PRead(ctx, dst, 2, vfs.ReadOptions{}); n != 0 || err != io.EOF {
		t.Fatalf("read at EOF: got %d, %v, want 0, EOF", n, err)
	}
	if got := policy.CommittedBytes(); got != 0 {
		t.Fatalf("read at EOF charged %d bytes", got)
	}
	if n, err := fd.PRead(ctx, dst, 1, vfs.ReadOptions{}); n != 1 || err != nil {
		t.Fatalf("short read: got %d, %v, want 1, nil", n, err)
	}
	if got := policy.CommittedBytes(); got != page {
		t.Errorf("short read charged %d bytes, want %d", got, page)
	}
}

// TestCopyOutFromLeavesUnreadSharedPagesUncommitted covers EOF and short reads.
func TestCopyOutFromLeavesUnreadSharedPagesUncommitted(t *testing.T) {
	length := 2 * uint64(hostarch.PageSize)
	t.Run("SysV", func(t *testing.T) {
		ctx := contexttest.Context(t).(*contexttest.TestContext)
		policy := mm.NewVMPolicy()
		policy.OvercommitMemory.Store(1)
		ctx.RegisterValue(auth.CtxThreadGroupID, int32(1))
		ctx.RegisterValue(shm.CtxDeviceID, uint32(1))
		ctx.RegisterValue(shm.CtxCommitPolicy, policy)
		r := shm.NewRegistry(auth.CredentialsFromContext(ctx).UserNamespace)
		t.Cleanup(func() { r.Release(ctx) })
		s, err := r.FindOrCreate(ctx, 1, linux.IPC_PRIVATE, length, 0600|linux.SHM_NORESERVE)
		if err != nil {
			t.Fatal(err)
		}
		defer s.DecRef(ctx)
		opts, err := s.ConfigureAttach(ctx, 0, shm.AttachOpts{})
		if err != nil {
			t.Fatal(err)
		}
		checkShortSharedRead(t, ctx, policy, opts)
	})
	t.Run("SharedAnonymous", func(t *testing.T) {
		ctx := contexttest.Context(t)
		policy := mm.NewVMPolicy()
		policy.OvercommitMemory.Store(1)
		_, root, cleanup, err := newTmpfsRootWithOpts(ctx, "nr_blocks=2")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(cleanup)
		opts := memmap.MMapOpts{
			Length:    length,
			NoReserve: true,
			Perms:     hostarch.ReadWrite,
			MaxPerms:  hostarch.AnyAccess,
		}
		fd, err := NewZeroFile(ctx, auth.CredentialsFromContext(ctx), root.Mount(), &opts, policy)
		if err != nil {
			t.Fatal(err)
		}
		defer fd.DecRef(ctx)
		if err := fd.ConfigureMMap(ctx, &opts); err != nil {
			t.Fatal(err)
		}
		defer opts.MappingIdentity.DecRef(ctx)
		checkShortSharedRead(t, ctx, policy, opts)
	})
}

func checkShortSharedRead(t *testing.T, ctx context.Context, policy *mm.VMPolicy, opts memmap.MMapOpts) {
	t.Helper()
	page := uint64(hostarch.PageSize)
	m := newTestMemoryManager(t, ctx, policy)
	addr, err := m.MMap(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	second := addr + hostarch.Addr(page)
	end := addr + hostarch.Addr(opts.Length)
	dst := usermem.IOSequence{IO: m, Addrs: hostarch.AddrRangeSeqOf(hostarch.AddrRange{Start: addr, End: end})}

	policy.OvercommitRatio.Store(0)
	policy.OvercommitMemory.Store(2)
	if n, err := dst.CopyOutFrom(ctx, safemem.FromIOReader{Reader: bytes.NewReader(nil)}); n != 0 || err != io.EOF {
		t.Errorf("empty read at zero commit limit: got %d, %v, want 0, EOF", n, err)
	}
	policy.OvercommitRatio.Store(50)
	empty := safemem.ReaderFunc(func(safemem.BlockSeq) (uint64, error) {
		return 0, linuxerr.EAGAIN
	})
	if n, err := dst.CopyOutFrom(ctx, empty); n != 0 || err != linuxerr.EAGAIN {
		t.Fatalf("empty receive: got %d, %v, want 0, EAGAIN", n, err)
	}
	if got := policy.CommittedBytes(); got != 0 {
		t.Fatalf("empty receive charged %d bytes", got)
	}
	short := safemem.ReaderFunc(func(dsts safemem.BlockSeq) (uint64, error) {
		return safemem.ZeroSeq(dsts.TakeFirst64(1))
	})
	if n, err := dst.CopyOutFrom(ctx, short); n != 1 || err != nil {
		t.Fatalf("short receive: got %d, %v, want 1, nil", n, err)
	}
	if got := policy.CommittedBytes(); got != page {
		t.Fatalf("short receive charged %d bytes, want %d", got, page)
	}
	if n, err := dst.CopyOutFrom(ctx, safemem.FromIOReader{Reader: bytes.NewReader([]byte{1})}); n != 1 || err != nil {
		t.Fatalf("short read: got %d, %v, want 1, nil", n, err)
	}
	if got := policy.CommittedBytes(); got != page {
		t.Errorf("short read charged %d bytes, want %d", got, page)
	}

	dst.Addrs = hostarch.AddrRangeSeqFromSlice([]hostarch.AddrRange{
		{Start: addr, End: second},
		{Start: second, End: end},
	})
	src := &safemem.BlockSeqReader{Blocks: safemem.BlockSeqOf(safemem.BlockFromSafeSlice([]byte{42}))}
	if n, err := dst.CopyOutFrom(ctx, src); n != 1 || err != io.EOF {
		t.Fatalf("short vector read: got %d, %v, want 1, EOF", n, err)
	}
	policy.OvercommitRatio.Store(0)
	var buf [1]byte
	if _, err := m.CopyIn(ctx, addr, buf[:], usermem.IOOpts{}); err != nil || buf[0] != 42 {
		t.Errorf("copied byte: got %v, %v, want [42], nil", buf, err)
	}
	err = m.HandleUserFault(ctx, second, hostarch.Write, 0)
	if bus, ok := err.(*memmap.BusError); !ok || !linuxerr.Equals(linuxerr.ENOSPC, bus.Err) {
		t.Errorf("fault on unread page: got %v, want BusError(ENOSPC)", err)
	}
}

func TestPRead(t *testing.T) {
	ctx := contexttest.Context(t)
	fd, cleanup, err := newFileFD(ctx, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	// Write 100 sequences of 'gVisor is awesome'.
	data := bytes.Repeat([]byte("gVisor is awesome"), 100)
	n, err := fd.Write(ctx, usermem.BytesIOSequence(data), vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("fd.Write failed: %v", err)
	}
	if n != int64(len(data)) {
		t.Errorf("fd.Write got short write length %d, want %d", n, len(data))
	}

	// Read various sizes from various offsets.
	sizes := []int{0, 1, 2, 10, 20, 50, 100, 1000}
	offsets := []int{0, 1, 2, 10, 20, 50, 100, 1000, len(data) - 100, len(data) - 1, len(data), len(data) + 1}

	for _, size := range sizes {
		for _, offset := range offsets {
			name := fmt.Sprintf("PRead offset=%d size=%d", offset, size)
			t.Run(name, func(t *testing.T) {
				var (
					wantRead []byte
					wantErr  error
				)
				if offset < len(data) {
					wantRead = data[offset:]
				} else if size > 0 {
					wantErr = io.EOF
				}
				if offset+size < len(data) {
					wantRead = wantRead[:size]
				}
				buf := make([]byte, size)
				n, err := fd.PRead(ctx, usermem.BytesIOSequence(buf), int64(offset), vfs.ReadOptions{})
				if err != wantErr {
					t.Errorf("fd.PRead got err %v want %v", err, wantErr)
				}
				if n != int64(len(wantRead)) {
					t.Errorf("fd.PRead got %d bytes want %d", n, len(wantRead))
				}
				if got := string(buf[:n]); got != string(wantRead) {
					t.Errorf("fd.PRead got %q want %q", got, string(wantRead))
				}
			})
		}
	}
}

func TestTruncate(t *testing.T) {
	ctx := contexttest.Context(t)
	fd, cleanup, err := newFileFD(ctx, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	// Fill the file with some data.
	data := bytes.Repeat([]byte("gVisor is awesome"), 100)
	written, err := fd.Write(ctx, usermem.BytesIOSequence(data), vfs.WriteOptions{})
	if err != nil {
		t.Fatalf("fd.Write failed: %v", err)
	}

	// Size should be same as written.
	sizeStatOpts := vfs.StatOptions{Mask: linux.STATX_SIZE}
	stat, err := fd.Stat(ctx, sizeStatOpts)
	if err != nil {
		t.Fatalf("fd.Stat failed: %v", err)
	}
	if got, want := int64(stat.Size), written; got != want {
		t.Errorf("fd.Stat got size %d, want %d", got, want)
	}

	// Truncate down.
	newSize := uint64(10)
	if err := fd.SetStat(ctx, vfs.SetStatOptions{
		Stat: linux.Statx{
			Mask: linux.STATX_SIZE,
			Size: newSize,
		},
	}); err != nil {
		t.Errorf("fd.Truncate failed: %v", err)
	}
	// Size should be updated.
	statAfterTruncateDown, err := fd.Stat(ctx, sizeStatOpts)
	if err != nil {
		t.Fatalf("fd.Stat failed: %v", err)
	}
	if got, want := statAfterTruncateDown.Size, newSize; got != want {
		t.Errorf("fd.Stat got size %d, want %d", got, want)
	}
	// We should only read newSize worth of data.
	buf := make([]byte, 1000)
	if n, err := fd.PRead(ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{}); err != nil && err != io.EOF {
		t.Fatalf("fd.PRead failed: %v", err)
	} else if uint64(n) != newSize {
		t.Errorf("fd.PRead got size %d, want %d", n, newSize)
	}
	// Mtime and Ctime should be bumped.
	if got := statAfterTruncateDown.Mtime.ToNsec(); got <= stat.Mtime.ToNsec() {
		t.Errorf("fd.Stat got Mtime %v, want > %v", got, stat.Mtime)
	}
	if got := statAfterTruncateDown.Ctime.ToNsec(); got <= stat.Ctime.ToNsec() {
		t.Errorf("fd.Stat got Ctime %v, want > %v", got, stat.Ctime)
	}

	// Truncate up.
	newSize = 100
	if err := fd.SetStat(ctx, vfs.SetStatOptions{
		Stat: linux.Statx{
			Mask: linux.STATX_SIZE,
			Size: newSize,
		},
	}); err != nil {
		t.Errorf("fd.Truncate failed: %v", err)
	}
	// Size should be updated.
	statAfterTruncateUp, err := fd.Stat(ctx, sizeStatOpts)
	if err != nil {
		t.Fatalf("fd.Stat failed: %v", err)
	}
	if got, want := statAfterTruncateUp.Size, newSize; got != want {
		t.Errorf("fd.Stat got size %d, want %d", got, want)
	}
	// We should read newSize worth of data.
	buf = make([]byte, 1000)
	if n, err := fd.PRead(ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{}); err != nil && err != io.EOF {
		t.Fatalf("fd.PRead failed: %v", err)
	} else if uint64(n) != newSize {
		t.Errorf("fd.PRead got size %d, want %d", n, newSize)
	}
	// Bytes should be null after 10, since we previously truncated to 10.
	for i := uint64(10); i < newSize; i++ {
		if buf[i] != 0 {
			t.Errorf("fd.PRead got byte %d=%x, want 0", i, buf[i])
			break
		}
	}
	// Mtime and Ctime should be bumped.
	if got := statAfterTruncateUp.Mtime.ToNsec(); got <= statAfterTruncateDown.Mtime.ToNsec() {
		t.Errorf("fd.Stat got Mtime %v, want > %v", got, statAfterTruncateDown.Mtime)
	}
	if got := statAfterTruncateUp.Ctime.ToNsec(); got <= statAfterTruncateDown.Ctime.ToNsec() {
		t.Errorf("fd.Stat got Ctime %v, want > %v", got, stat.Ctime)
	}
}

// newDiskBackedFileFD creates a new file in a new tmpfs mount that stores file
// data in a disk-backed MemoryFile. It returns the FD and the MemoryFile.
func newDiskBackedFileFD(ctx context.Context, tb testing.TB) (*vfs.FileDescription, *pgalloc.MemoryFile) {
	tb.Helper()
	file, err := os.CreateTemp(tb.TempDir(), "tmpfs-disk-backed")
	if err != nil {
		tb.Fatalf("os.CreateTemp failed: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(file, pgalloc.MemoryFileOpts{
		DelayedEviction:         pgalloc.DelayedEvictionDisabled,
		DisableMemoryAccounting: true,
		DiskBackedFile:          true,
	})
	if err != nil {
		file.Close()
		tb.Fatalf("pgalloc.NewMemoryFile failed: %v", err)
	}
	tb.Cleanup(mf.Destroy)

	creds := auth.CredentialsFromContext(ctx)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		tb.Fatalf("VFS init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType("tmpfs", FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{
		AllowUserMount: true,
	})
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", "tmpfs", &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: FilesystemOpts{MemoryFile: mf},
		},
	}, nil)
	if err != nil {
		tb.Fatalf("failed to create tmpfs root mount: %v", err)
	}
	tb.Cleanup(func() { mntns.DecRef(ctx) })
	root := mntns.Root(ctx)
	tb.Cleanup(func() { root.DecRef(ctx) })

	fd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse("file"),
	}, &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
		Mode:  linux.ModeRegular | 0644,
	})
	if err != nil {
		tb.Fatalf("failed to create file: %v", err)
	}
	tb.Cleanup(func() { fd.DecRef(ctx) })
	return fd, mf
}

// TestDiskBackedWriteHostFault tests a write to a file in a disk-backed
// MemoryFile, when the host raises SIGBUS for some of the pages that the
// write touches.
func TestDiskBackedWriteHostFault(t *testing.T) {
	// The write is smaller than hostWriteThreshold, so it is copied through
	// the internal mappings of the MemoryFile.
	size := 2 * int(hostarch.PageSize)
	for _, okPages := range []int{0, 1} {
		t.Run(fmt.Sprintf("SIGBUS after %d pages", okPages), func(t *testing.T) {
			ctx := contexttest.Context(t)
			fd, mf := newDiskBackedFileFD(ctx, t)

			// Allocate the file data.
			if n, err := fd.PWrite(ctx, usermem.BytesIOSequence(make([]byte, size)), 0, vfs.WriteOptions{}); err != nil || n != int64(size) {
				t.Fatalf("fd.PWrite: got (%d, %v), want (%d, nil)", n, err, size)
			}
			rf := fd.Impl().(*regularFileFD).inode().impl.(*regularFile)
			rf.dataMu.RLock()
			fr := rf.data.FirstSegment().FileRange()
			rf.dataMu.RUnlock()
			if fr.Length() != uint64(size) {
				t.Fatalf("got file data in MemoryFile range %v, want one range of %d bytes", fr, size)
			}

			// The host raises SIGBUS when a page of a file mapping after the
			// end of the file is touched. Truncate the backing file so that
			// only the first okPages pages of the file data are before its
			// end.
			if err := mf.File().Truncate(int64(fr.Start) + int64(okPages)*int64(hostarch.PageSize)); err != nil {
				t.Fatalf("Truncate failed: %v", err)
			}

			// Overwrite the file data.
			data := make([]byte, size)
			for i := range data {
				data[i] = byte(i%255 + 1)
			}
			if n, err := fd.PWrite(ctx, usermem.BytesIOSequence(data), 0, vfs.WriteOptions{}); err != nil || n != int64(size) {
				t.Fatalf("fd.PWrite: got (%d, %v), want (%d, nil)", n, err, size)
			}

			// Read the file data.
			got := make([]byte, size)
			if n, err := fd.PRead(ctx, usermem.BytesIOSequence(got), 0, vfs.ReadOptions{}); err != nil || n != int64(size) {
				t.Fatalf("fd.PRead: got (%d, %v), want (%d, nil)", n, err, size)
			}
			if !bytes.Equal(got, data) {
				t.Errorf("fd.PRead got data different from the written data")
			}
		})
	}
}

func TestRegularFilePagesAccounting(t *testing.T) {
	ctx := contexttest.Context(t)
	fd, cleanup, err := newFileFD(ctx, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	rf := fd.Impl().(*regularFileFD).inode().impl.(*regularFile)
	fs := rf.inode.fs
	pgSize := uint64(hostarch.PageSize)
	blocksPerPage := pgSize / 512

	checkPages := func(step string, wantPages uint64) {
		t.Helper()
		if got := rf.pages.Load(); got != wantPages {
			t.Errorf("%s: rf.pages = %d, want %d", step, got, wantPages)
		}
		rf.dataMu.RLock()
		spanPages := rf.data.Span() >> hostarch.PageShift
		rf.dataMu.RUnlock()
		if spanPages != wantPages {
			t.Errorf("%s: rf.data.Span()/PageSize = %d, want %d", step, spanPages, wantPages)
		}
		if got := fs.pagesUsed.Load(); got != wantPages {
			t.Errorf("%s: fs.pagesUsed = %d, want %d", step, got, wantPages)
		}
		stat, err := fd.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_BLOCKS})
		if err != nil {
			t.Fatalf("%s: fd.Stat failed: %v", step, err)
		}
		if wantBlocks := wantPages * blocksPerPage; stat.Blocks != wantBlocks {
			t.Errorf("%s: stat.Blocks = %d, want %d", step, stat.Blocks, wantBlocks)
		}
	}

	checkPages("initial", 0)

	// Sparse grow allocates no pages.
	if err := fd.SetStat(ctx, vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: 16 * pgSize},
	}); err != nil {
		t.Fatalf("SetStat grow failed: %v", err)
	}
	checkPages("sparse grow", 0)

	// Scattered writes allocate one page each; overwriting does not double-count.
	oneByte := []byte{'x'}
	if _, err := fd.PWrite(ctx, usermem.BytesIOSequence(oneByte), int64(2*pgSize), vfs.WriteOptions{}); err != nil {
		t.Fatalf("PWrite page 2 failed: %v", err)
	}
	checkPages("write page 2", 1)

	if _, err := fd.PWrite(ctx, usermem.BytesIOSequence(oneByte), int64(10*pgSize), vfs.WriteOptions{}); err != nil {
		t.Fatalf("PWrite page 10 failed: %v", err)
	}
	checkPages("write page 10", 2)

	if _, err := fd.PWrite(ctx, usermem.BytesIOSequence(oneByte), int64(2*pgSize+10), vfs.WriteOptions{}); err != nil {
		t.Fatalf("PWrite overwrite page 2 failed: %v", err)
	}
	checkPages("overwrite page 2", 2)

	// Allocate fills only missing pages; repeating is a no-op.
	if err := fd.Allocate(ctx, 0, 4*pgSize, 3*pgSize); err != nil {
		t.Fatalf("Allocate failed: %v", err)
	}
	checkPages("fallocate 3 pages", 5)

	if err := fd.Allocate(ctx, 0, 4*pgSize, 3*pgSize); err != nil {
		t.Fatalf("repeat Allocate failed: %v", err)
	}
	checkPages("repeat fallocate", 5)

	// Shrink into the middle of page 4 drops pages 5, 6, and 10, keeping pages 2 and 4.
	if err := fd.SetStat(ctx, vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: 4*pgSize + 100},
	}); err != nil {
		t.Fatalf("SetStat shrink failed: %v", err)
	}
	checkPages("partial-page shrink", 2)

	if err := fd.SetStat(ctx, vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: 8 * pgSize},
	}); err != nil {
		t.Fatalf("SetStat regrow failed: %v", err)
	}
	checkPages("regrow", 2)

	// Truncating to zero frees all pages.
	if err := fd.SetStat(ctx, vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: 0},
	}); err != nil {
		t.Fatalf("SetStat zero failed: %v", err)
	}
	checkPages("truncate to 0", 0)

	// Translate accounts faulted pages accurately.
	if err := fd.SetStat(ctx, vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: 4 * pgSize},
	}); err != nil {
		t.Fatalf("SetStat grow for Translate failed: %v", err)
	}
	mr := memmap.MappableRange{Start: pgSize, End: 2 * pgSize}
	if _, err := rf.Translate(ctx, mr, mr, hostarch.Read); err != nil {
		t.Fatalf("Translate failed: %v", err)
	}
	rf.dataMu.RLock()
	wantAfterFault := rf.data.Span() >> hostarch.PageShift
	rf.dataMu.RUnlock()
	if wantAfterFault == 0 {
		t.Fatalf("Translate allocated 0 pages")
	}
	checkPages("after Translate", wantAfterFault)
}

func TestAllocateGrowSealedPreservesPages(t *testing.T) {
	ctx := contexttest.Context(t)
	fd, cleanup, err := newFileFD(ctx, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	rf := fd.Impl().(*regularFileFD).inode().impl.(*regularFile)
	fs := rf.inode.fs
	pgSize := uint64(hostarch.PageSize)

	rf.dataMu.Lock()
	rf.seals = linux.F_SEAL_GROW
	rf.dataMu.Unlock()

	if err := fd.Allocate(ctx, 0, 0, pgSize); err != linuxerr.EPERM {
		t.Fatalf("Allocate on empty grow-sealed file: got %v, want EPERM", err)
	}
	if got := rf.pages.Load(); got != 0 {
		t.Errorf("rf.pages = %d, want 0", got)
	}
	if got := fs.pagesUsed.Load(); got != 0 {
		t.Errorf("fs.pagesUsed = %d, want 0", got)
	}
	stat, err := fd.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_SIZE | linux.STATX_BLOCKS})
	if err != nil {
		t.Fatalf("fd.Stat: %v", err)
	}
	if stat.Size != 0 || stat.Blocks != 0 {
		t.Errorf("stat = (size=%d, blocks=%d), want (0, 0)", stat.Size, stat.Blocks)
	}

	// Grow sparsely to cover the entire first chunk (4 GiB) before sealing
	// growth, so chunk 1 has newSize <= rf.size < end and only the full-end
	// check rejects before reserving or filling chunk 1. Cap maxSizeInPages so
	// a regression fails with ENOSPC rather than allocating 4 GiB.
	const chunkSize = uint64(4 << 30)
	fs.maxSizeInPages = 16
	rf.dataMu.Lock()
	rf.seals = 0
	rf.dataMu.Unlock()
	if err := fd.SetStat(ctx, vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: chunkSize},
	}); err != nil {
		t.Fatalf("SetStat grow: %v", err)
	}
	rf.dataMu.Lock()
	rf.seals = linux.F_SEAL_GROW
	rf.dataMu.Unlock()

	if err := fd.Allocate(ctx, 0, 0, chunkSize+pgSize); err != linuxerr.EPERM {
		t.Fatalf("multi-chunk Allocate past EOF on grow-sealed file: got %v, want EPERM", err)
	}
	if got := rf.pages.Load(); got != 0 {
		t.Errorf("rf.pages after rejected multi-chunk Allocate = %d, want 0", got)
	}
	if got := fs.pagesUsed.Load(); got != 0 {
		t.Errorf("fs.pagesUsed after rejected multi-chunk Allocate = %d, want 0", got)
	}

	// An fallocate within the existing size still succeeds and accounts pages.
	if err := fd.Allocate(ctx, 0, 0, pgSize); err != nil {
		t.Fatalf("Allocate within size on grow-sealed file: %v", err)
	}
	if got := rf.pages.Load(); got != 1 {
		t.Errorf("rf.pages after in-bounds Allocate = %d, want 1", got)
	}
}

// BenchmarkDiskBackedWrite measures overwrites of populated pages of a file in
// a disk-backed MemoryFile. The writes are smaller than hostWriteThreshold, so
// they are copied through the internal mappings of the MemoryFile.
func BenchmarkDiskBackedWrite(b *testing.B) {
	for _, size := range []int{64, 4096, 32768} {
		b.Run(fmt.Sprintf("size=%d", size), func(b *testing.B) {
			ctx := contexttest.Context(b)
			fd, _ := newDiskBackedFileFD(ctx, b)
			src := usermem.BytesIOSequence(make([]byte, size))
			if _, err := fd.PWrite(ctx, src, 0, vfs.WriteOptions{}); err != nil {
				b.Fatalf("fd.PWrite failed: %v", err)
			}
			b.SetBytes(int64(size))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := fd.PWrite(ctx, src, 0, vfs.WriteOptions{}); err != nil {
					b.Fatalf("fd.PWrite failed: %v", err)
				}
			}
		})
	}
}
