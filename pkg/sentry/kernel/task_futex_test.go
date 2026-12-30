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

package kernel

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/goid"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/kernel/futex"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

func newRobustListTestTask(t *testing.T, tid ThreadID) (*Task, hostarch.Addr) {
	t.Helper()

	ctx := contexttest.Context(t)
	p := platform.FromContext(ctx)
	mf := pgalloc.MemoryFileFromContext(ctx)
	t.Cleanup(mf.Destroy)
	lims := limits.FromContext(ctx)

	memMgr, err := mm.NewMemoryManager(p, mf)
	if err != nil {
		t.Fatalf("NewMemoryManager: %v", err)
	}
	t.Cleanup(func() { memMgr.DecUsers(ctx) })
	if _, err := memMgr.SetMmapLayout(&arch.Context64{}, lims); err != nil {
		t.Fatalf("SetMmapLayout: %v", err)
	}

	pageAddr, err := memMgr.MMap(ctx, memmap.MMapOpts{
		Length:   uint64(hostarch.PageSize),
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	})
	if err != nil {
		t.Fatalf("MMap: %v", err)
	}

	rootUNS := auth.NewRootUserNamespace()
	creds := auth.NewRootCredentials(rootUNS)
	rootPIDNS := NewRootPIDNamespace(rootUNS)
	_ = newTaskSet(rootPIDNS)
	tg := &ThreadGroup{
		threadGroupNode: threadGroupNode{
			pidns: rootPIDNS,
		},
		limits: lims,
	}
	task := &Task{
		taskNode: taskNode{
			tg: tg,
		},
		image: TaskImage{
			MemoryManager: memMgr,
			fu:            futex.NewManager(),
		},
	}
	task.goid.Store(goid.Get())
	task.creds.Store(creds)
	rootPIDNS.tasks[tid] = task
	rootPIDNS.tids[task] = tid

	return task, pageAddr
}

func TestExitRobustListSharedWakeup(t *testing.T) {
	for _, tc := range []struct {
		name string
		tid  ThreadID
	}{
		{name: "TIDBit7Clear", tid: 1},
		{name: "TIDBit7Set_128", tid: 128},
		{name: "TIDBit7Set_384", tid: 384},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task, base := newRobustListTestTask(t, tc.tid)

			// Layout:
			//   base+0x00: RobustListHead (List, FutexOffset, ListOpPending)
			//   base+0x40: entry0.next (= head)
			//   base+0x48: futex word (FutexOffset = +8)
			headAddr := base
			entryAddr := base + 0x40
			futexAddr := base + 0x48
			initWord := uint32(tc.tid) | linux.FUTEX_WAITERS

			var buf [0x60]byte
			hostarch.ByteOrder.PutUint64(buf[0x00:], uint64(entryAddr))
			hostarch.ByteOrder.PutUint64(buf[0x08:], 8)
			hostarch.ByteOrder.PutUint64(buf[0x10:], 0)
			hostarch.ByteOrder.PutUint64(buf[0x40:], uint64(headAddr))
			hostarch.ByteOrder.PutUint32(buf[0x48:], initWord)
			if _, err := task.CopyOutBytes(base, buf[:]); err != nil {
				t.Fatalf("CopyOutBytes: %v", err)
			}

			// Enqueue a shared waiter (private=false), matching glibc
			// PTHREAD_MUTEX_ROBUST and Linux handle_futex_death().
			w := futex.NewWaiter()
			if err := task.Futex().WaitPrepare(w, task, futexAddr, false /* private */, initWord, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
				t.Fatalf("WaitPrepare: %v", err)
			}
			defer task.Futex().WaitComplete(w, task)

			task.SetRobustList(headAddr)
			task.exitRobustList()

			if got := len(w.C); got != 1 {
				t.Errorf("TID=%d (%#x): shared waiter channel len = %d, want 1", tc.tid, uint32(tc.tid), got)
			}
			gotWord, err := task.LoadUint32(futexAddr)
			if err != nil {
				t.Fatalf("LoadUint32: %v", err)
			}
			wantWord := uint32(linux.FUTEX_WAITERS | linux.FUTEX_OWNER_DIED)
			if gotWord != wantWord {
				t.Errorf("futex word = %#x, want %#x", gotWord, wantWord)
			}
		})
	}
}

func TestExitRobustListUnmasksPIEntry(t *testing.T) {
	t.Run("TraversesPastPIEntryAndWakesSubsequentLock", func(t *testing.T) {
		const tid ThreadID = 129 // bit 7 set as well
		task, base := newRobustListTestTask(t, tid)

		// Layout with negative FutexOffset (-16, matching glibc):
		//   base+0x00: RobustListHead (List = entry0 | 1, FutexOffset = -16, ListOpPending = pending | 1)
		//   base+0x30: futex0 (PI entry's futex word)
		//   base+0x40: entry0.next (= entry1)
		//   base+0x70: futex1 (normal entry's futex word, contended)
		//   base+0x80: entry1.next (= head)
		//   base+0xb0: futexPending (pending PI entry's futex word)
		//   base+0xc0: pendingEntry
		headAddr := base
		futex0Addr := base + 0x30
		entry0Addr := base + 0x40
		futex1Addr := base + 0x70
		entry1Addr := base + 0x80
		futexPendingAddr := base + 0xb0
		pendingEntryAddr := base + 0xc0
		futexOffset := ^uint64(15) // -16 in two's complement

		var buf [0xe0]byte
		hostarch.ByteOrder.PutUint64(buf[0x00:], uint64(entry0Addr)|1)
		hostarch.ByteOrder.PutUint64(buf[0x08:], futexOffset)
		hostarch.ByteOrder.PutUint64(buf[0x10:], uint64(pendingEntryAddr)|1)
		hostarch.ByteOrder.PutUint32(buf[0x30:], uint32(tid))
		hostarch.ByteOrder.PutUint64(buf[0x40:], uint64(entry1Addr))
		hostarch.ByteOrder.PutUint32(buf[0x70:], uint32(tid)|linux.FUTEX_WAITERS)
		hostarch.ByteOrder.PutUint64(buf[0x80:], uint64(headAddr))
		hostarch.ByteOrder.PutUint32(buf[0xb0:], uint32(tid))
		if _, err := task.CopyOutBytes(base, buf[:]); err != nil {
			t.Fatalf("CopyOutBytes: %v", err)
		}

		w1 := futex.NewWaiter()
		if err := task.Futex().WaitPrepare(w1, task, futex1Addr, false /* private */, uint32(tid)|linux.FUTEX_WAITERS, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
			t.Fatalf("WaitPrepare: %v", err)
		}
		defer task.Futex().WaitComplete(w1, task)

		task.SetRobustList(headAddr)
		task.exitRobustList()

		got0, err := task.LoadUint32(futex0Addr)
		if err != nil {
			t.Fatalf("LoadUint32(futex0): %v", err)
		}
		if got0 != linux.FUTEX_OWNER_DIED {
			t.Errorf("futex0 = %#x, want %#x", got0, uint32(linux.FUTEX_OWNER_DIED))
		}

		got1, err := task.LoadUint32(futex1Addr)
		if err != nil {
			t.Fatalf("LoadUint32(futex1): %v", err)
		}
		want1 := uint32(linux.FUTEX_WAITERS | linux.FUTEX_OWNER_DIED)
		if got1 != want1 {
			t.Errorf("futex1 = %#x, want %#x", got1, want1)
		}
		if got := len(w1.C); got != 1 {
			t.Errorf("futex1 shared waiter channel len = %d, want 1", got)
		}

		gotPending, err := task.LoadUint32(futexPendingAddr)
		if err != nil {
			t.Fatalf("LoadUint32(futexPending): %v", err)
		}
		if gotPending != linux.FUTEX_OWNER_DIED {
			t.Errorf("futexPending = %#x, want %#x", gotPending, uint32(linux.FUTEX_OWNER_DIED))
		}
	})

	t.Run("TaggedPendingMatchesListEntry", func(t *testing.T) {
		const tid ThreadID = 5
		task, base := newRobustListTestTask(t, tid)

		// entry0 appears in both rl.List (tagged with PI bit) and
		// rl.ListOpPending (also tagged); traversal must still reach entry1
		// and mark both entries FUTEX_OWNER_DIED.
		headAddr := base
		entry0Addr := base + 0x40
		futex0Addr := base + 0x48
		entry1Addr := base + 0x80
		futex1Addr := base + 0x88

		var buf [0xa0]byte
		hostarch.ByteOrder.PutUint64(buf[0x00:], uint64(entry0Addr)|1)
		hostarch.ByteOrder.PutUint64(buf[0x08:], 8)
		hostarch.ByteOrder.PutUint64(buf[0x10:], uint64(entry0Addr)|1)
		hostarch.ByteOrder.PutUint64(buf[0x40:], uint64(entry1Addr))
		hostarch.ByteOrder.PutUint32(buf[0x48:], uint32(tid))
		hostarch.ByteOrder.PutUint64(buf[0x80:], uint64(headAddr)|1)
		hostarch.ByteOrder.PutUint32(buf[0x88:], uint32(tid))
		if _, err := task.CopyOutBytes(base, buf[:]); err != nil {
			t.Fatalf("CopyOutBytes: %v", err)
		}

		task.SetRobustList(headAddr)
		task.exitRobustList()

		for name, addr := range map[string]hostarch.Addr{"futex0": futex0Addr, "futex1": futex1Addr} {
			got, err := task.LoadUint32(addr)
			if err != nil {
				t.Fatalf("LoadUint32(%s): %v", name, err)
			}
			if got != linux.FUTEX_OWNER_DIED {
				t.Errorf("%s = %#x, want %#x", name, got, uint32(linux.FUTEX_OWNER_DIED))
			}
		}
	})
}
