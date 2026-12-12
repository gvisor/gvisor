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

package mm

import (
	"bytes"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/hostfd"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/kernel/shm"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/usermem"
)

func mapDeferredPages(t *testing.T, ctx *contexttest.TestContext, mm *MemoryManager) hostarch.Addr {
	t.Helper()
	r := testSysVShmRegistry(t, ctx, mm.policy)
	s, err := r.FindOrCreate(ctx, 1, linux.IPC_PRIVATE, 2*pageSize, 0600|linux.SHM_NORESERVE)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DecRef(ctx)
	opts, err := s.ConfigureAttach(ctx, 0, shm.AttachOpts{})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := mm.MMap(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

// TestCopyOutFromUnixStreamCommitLimit checks that faults leave unread bytes queued.
func TestCopyOutFromUnixStreamCommitLimit(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset int
		sent   int
		want   int
	}{
		{"SecondPageFault", pageSizeInt, pageSizeInt, 0},
		{"OnePageAvailable", 0, 2 * pageSizeInt, pageSizeInt},
		{"ShortRead", 0, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := contexttest.Context(t).(*contexttest.TestContext)
			mm := testMemoryManager(ctx, t)
			defer mm.DecUsers(ctx)
			addr := mapDeferredPages(t, ctx, mm)
			root := auth.ContextWithCredentials(ctx, auth.NewRootCredentials(auth.CredentialsFromContext(ctx).UserNamespace))
			mm.policy.OvercommitMemory.Store(2)
			limit := mm.policy.CommitLimit(usage.TotalMemory(mm.mf.TotalSize(), 0))
			reserved := limit - 2*pageSize
			if !mm.policy.Reserve(root, mm.mf, reserved) {
				t.Fatal("failed to leave one chargeable page")
			}
			defer mm.policy.Unreserve(reserved)
			if tc.offset != 0 {
				if _, err := mm.CopyOut(root, addr, []byte{1}, usermem.IOOpts{}); err != nil {
					t.Fatalf("charging the first page: %v", err)
				}
			}

			fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fds[0])
			defer unix.Close(fds[1])
			data := bytes.Repeat([]byte{0x5a}, tc.sent)
			data[0] = 0xa5
			if n, err := unix.Write(fds[0], data); n != len(data) || err != nil {
				t.Fatalf("socket write: got %d, %v, want %d, nil", n, err, len(data))
			}
			src := hostfd.GetReadWriterAt(int32(fds[1]), -1, 0)
			defer hostfd.PutReadWriterAt(src)
			dst := hostarch.AddrRange{Start: addr + hostarch.Addr(tc.offset), End: addr + 2*pageSizeAddr}
			n, err := mm.CopyOutFrom(root, hostarch.AddrRangeSeqOf(dst), src, usermem.IOOpts{})
			if n != int64(tc.want) {
				t.Fatalf("CopyOutFrom: got %d, %v, want %d bytes", n, err, tc.want)
			}
			if tc.want < tc.sent && !linuxerr.Equals(linuxerr.EFAULT, err) {
				t.Errorf("CopyOutFrom fault: got %v, want EFAULT", err)
			} else if tc.want == tc.sent && err != nil {
				t.Errorf("CopyOutFrom short read: got %v, want nil", err)
			}
			if tc.want != 0 {
				got := make([]byte, tc.want)
				if n, err := mm.CopyIn(root, dst.Start, got, usermem.IOOpts{}); n != tc.want || err != nil || !bytes.Equal(got, data[:tc.want]) {
					t.Errorf("destination: got %d bytes, %v, want the first %d bytes", n, err, tc.want)
				}
			}
			if tail := data[tc.want:]; len(tail) != 0 {
				got := make([]byte, len(data))
				if n, err := unix.Read(fds[1], got); err != nil || !bytes.Equal(got[:n], tail) {
					t.Errorf("stream after fault: got %d bytes, %v, want %d unread bytes", n, err, len(tail))
				}
			}
		})
	}
}

// TestCopyOutFromNoScratch checks that the reader writes directly to the mapped page.
func TestCopyOutFromNoScratch(t *testing.T) {
	ctx := contexttest.Context(t).(*contexttest.TestContext)
	mm := testMemoryManager(ctx, t)
	defer mm.DecUsers(ctx)
	addr := mapDeferredPages(t, ctx, mm)
	for _, mode := range []int32{0, 1} {
		mm.policy.OvercommitMemory.Store(mode)
		ars := hostarch.AddrRangeSeqOf(hostarch.AddrRange{Start: addr, End: addr + pageSizeAddr})
		var writtenAt uintptr
		src := safemem.ReaderFunc(func(dsts safemem.BlockSeq) (uint64, error) {
			writtenAt = dsts.Head().Addr()
			return safemem.ZeroSeq(dsts)
		})
		if n, err := mm.CopyOutFrom(ctx, ars, src, usermem.IOOpts{}); n != int64(pageSize) || err != nil {
			t.Fatalf("mode %d: CopyOutFrom got %d, %v, want %d, nil", mode, n, err, pageSize)
		}
		dst := safemem.WriterFunc(func(srcs safemem.BlockSeq) (uint64, error) {
			if got := srcs.Head().Addr(); got != writtenAt {
				t.Errorf("mode %d: reader wrote to scratch address %#x, want mapped address %#x", mode, writtenAt, got)
			}
			return srcs.NumBytes(), nil
		})
		if _, err := mm.CopyInTo(ctx, ars, dst, usermem.IOOpts{}); err != nil {
			t.Fatalf("mode %d: CopyInTo: %v", mode, err)
		}
		addr += pageSizeAddr
	}
}
