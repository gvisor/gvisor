// Copyright 2018 The gVisor Authors.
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

package futex

import (
	"math"
	"runtime"
	"testing"
	"unsafe"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sync"
)

// testData implements the Target interface, and allows us to
// treat the address passed for futex operations as an index in
// a byte slice for testing simplicity.
type testData struct {
	context.Context
	data []byte
}

const sizeofInt32 = 4

func newTestData(size uint) testData {
	return testData{
		data: make([]byte, size),
	}
}

func (t testData) SwapUint32(addr hostarch.Addr, new uint32) (uint32, error) {
	val := (*atomicbitops.Uint32)(unsafe.Pointer(&t.data[addr])).Swap(new)
	return val, nil
}

func (t testData) CompareAndSwapUint32(addr hostarch.Addr, old, new uint32) (uint32, error) {
	if (*atomicbitops.Uint32)(unsafe.Pointer(&t.data[addr])).CompareAndSwap(old, new) {
		return old, nil
	}
	return (*atomicbitops.Uint32)(unsafe.Pointer(&t.data[addr])).Load(), nil
}

func (t testData) LoadUint32(addr hostarch.Addr) (uint32, error) {
	return (*atomicbitops.Uint32)(unsafe.Pointer(&t.data[addr])).Load(), nil
}

func (t testData) GetSharedKey(addr hostarch.Addr) (Key, error) {
	return Key{
		Kind:   KindSharedMappable,
		Offset: uint64(addr),
	}, nil
}

func futexKind(private bool) string {
	if private {
		return "private"
	}
	return "shared"
}

func newPreparedTestWaiter(t *testing.T, m *Manager, ta Target, addr hostarch.Addr, private bool, val uint32, bitmask uint32) *Waiter {
	w := NewWaiter()
	if err := m.WaitPrepare(w, ta, addr, private, val, bitmask); err != nil {
		t.Fatalf("WaitPrepare failed: %v", err)
	}
	return w
}

func TestFutexWake(t *testing.T) {
	for _, private := range []bool{false, true} {
		t.Run(futexKind(private), func(t *testing.T) {
			m := NewManager()
			d := newTestData(sizeofInt32)

			// Start waiting for wakeup.
			w := newPreparedTestWaiter(t, m, d, 0, private, 0, ^uint32(0))
			defer m.WaitComplete(w, d)

			// Perform a wakeup.
			if n, err := m.Wake(d, 0, private, ^uint32(0), 1); err != nil || n != 1 {
				t.Errorf("Wake: got (%d, %v), wanted (1, nil)", n, err)
			}

			// Expect the waiter to have been woken.
			if !w.woken() {
				t.Error("waiter not woken")
			}
		})
	}
}

func TestFutexWakeBitmask(t *testing.T) {
	for _, private := range []bool{false, true} {
		t.Run(futexKind(private), func(t *testing.T) {
			m := NewManager()
			d := newTestData(sizeofInt32)

			// Start waiting for wakeup.
			w := newPreparedTestWaiter(t, m, d, 0, private, 0, 0x0000ffff)
			defer m.WaitComplete(w, d)

			// Perform a wakeup using the wrong bitmask.
			if n, err := m.Wake(d, 0, private, 0xffff0000, 1); err != nil || n != 0 {
				t.Errorf("Wake with non-matching bitmask: got (%d, %v), wanted (0, nil)", n, err)
			}

			// Expect the waiter to still be waiting.
			if w.woken() {
				t.Error("waiter woken unexpectedly")
			}

			// Perform a wakeup using the right bitmask.
			if n, err := m.Wake(d, 0, private, 0x00000001, 1); err != nil || n != 1 {
				t.Errorf("Wake with matching bitmask: got (%d, %v), wanted (1, nil)", n, err)
			}

			// Expect that the waiter was woken.
			if !w.woken() {
				t.Error("waiter not woken")
			}
		})
	}
}

func TestFutexWakeTwo(t *testing.T) {
	for _, private := range []bool{false, true} {
		t.Run(futexKind(private), func(t *testing.T) {
			m := NewManager()
			d := newTestData(sizeofInt32)

			// Start three waiters waiting for wakeup.
			var ws [3]*Waiter
			for i := range ws {
				ws[i] = newPreparedTestWaiter(t, m, d, 0, private, 0, ^uint32(0))
				defer m.WaitComplete(ws[i], d)
			}

			// Perform two wakeups.
			const wakeups = 2
			if n, err := m.Wake(d, 0, private, ^uint32(0), 2); err != nil || n != wakeups {
				t.Errorf("Wake: got (%d, %v), wanted (%d, nil)", n, err, wakeups)
			}

			// Expect that exactly two waiters were woken.
			// We don't get guarantees about exactly which two,
			// (although we expect them to be w1 and w2).
			awake := 0
			for i := range ws {
				if ws[i].woken() {
					awake++
				}
			}
			if awake != wakeups {
				t.Errorf("got %d woken waiters, wanted %d", awake, wakeups)
			}
		})
	}
}

func TestFutexWakeUnrelated(t *testing.T) {
	for _, private := range []bool{false, true} {
		t.Run(futexKind(private), func(t *testing.T) {
			m := NewManager()
			d := newTestData(2 * sizeofInt32)

			// Start two waiters waiting for wakeup on different addresses.
			w1 := newPreparedTestWaiter(t, m, d, 0*sizeofInt32, private, 0, ^uint32(0))
			defer m.WaitComplete(w1, d)
			w2 := newPreparedTestWaiter(t, m, d, 1*sizeofInt32, private, 0, ^uint32(0))
			defer m.WaitComplete(w2, d)

			// Perform two wakeups on the second address.
			if n, err := m.Wake(d, 1*sizeofInt32, private, ^uint32(0), 2); err != nil || n != 1 {
				t.Errorf("Wake: got (%d, %v), wanted (1, nil)", n, err)
			}

			// Expect that only the second waiter was woken.
			if w1.woken() {
				t.Error("w1 woken unexpectedly")
			}
			if !w2.woken() {
				t.Error("w2 not woken")
			}
		})
	}
}

func TestWakeOpEmpty(t *testing.T) {
	for _, private := range []bool{false, true} {
		t.Run(futexKind(private), func(t *testing.T) {
			m := NewManager()
			d := newTestData(2 * sizeofInt32)

			// Perform wakeups with no waiters.
			if n, err := m.WakeOp(d, 0, sizeofInt32, private, 10, 10, 0); err != nil || n != 0 {
				t.Fatalf("WakeOp: got (%d, %v), wanted (0, nil)", n, err)
			}
		})
	}
}

func TestWakeOpFirstNonEmpty(t *testing.T) {
	for _, private := range []bool{false, true} {
		t.Run(futexKind(private), func(t *testing.T) {
			m := NewManager()
			d := newTestData(8)

			// Add two waiters on address 0.
			w1 := newPreparedTestWaiter(t, m, d, 0, private, 0, ^uint32(0))
			defer m.WaitComplete(w1, d)
			w2 := newPreparedTestWaiter(t, m, d, 0, private, 0, ^uint32(0))
			defer m.WaitComplete(w2, d)

			// Perform 10 wakeups on address 0.
			if n, err := m.WakeOp(d, 0, sizeofInt32, private, 10, 0, 0); err != nil || n != 2 {
				t.Errorf("WakeOp: got (%d, %v), wanted (2, nil)", n, err)
			}

			// Expect that both waiters were woken.
			if !w1.woken() {
				t.Error("w1 not woken")
			}
			if !w2.woken() {
				t.Error("w2 not woken")
			}
		})
	}
}

func TestWakeOpSecondNonEmpty(t *testing.T) {
	for _, private := range []bool{false, true} {
		t.Run(futexKind(private), func(t *testing.T) {
			m := NewManager()
			d := newTestData(8)

			// Add two waiters on address sizeofInt32.
			w1 := newPreparedTestWaiter(t, m, d, sizeofInt32, private, 0, ^uint32(0))
			defer m.WaitComplete(w1, d)
			w2 := newPreparedTestWaiter(t, m, d, sizeofInt32, private, 0, ^uint32(0))
			defer m.WaitComplete(w2, d)

			// Perform 10 wakeups on address sizeofInt32 (contingent on
			// d.Op(0), which should succeed).
			if n, err := m.WakeOp(d, 0, sizeofInt32, private, 0, 10, 0); err != nil || n != 2 {
				t.Errorf("WakeOp: got (%d, %v), wanted (2, nil)", n, err)
			}

			// Expect that both waiters were woken.
			if !w1.woken() {
				t.Error("w1 not woken")
			}
			if !w2.woken() {
				t.Error("w2 not woken")
			}
		})
	}
}

func TestWakeOpSecondNonEmptyFailingOp(t *testing.T) {
	for _, private := range []bool{false, true} {
		t.Run(futexKind(private), func(t *testing.T) {
			m := NewManager()
			d := newTestData(8)

			// Add two waiters on address sizeofInt32.
			w1 := newPreparedTestWaiter(t, m, d, sizeofInt32, private, 0, ^uint32(0))
			defer m.WaitComplete(w1, d)
			w2 := newPreparedTestWaiter(t, m, d, sizeofInt32, private, 0, ^uint32(0))
			defer m.WaitComplete(w2, d)

			// Perform 10 wakeups on address sizeofInt32 (contingent on
			// d.Op(1), which should fail).
			if n, err := m.WakeOp(d, 0, sizeofInt32, private, 0, 10, 1); err != nil || n != 0 {
				t.Errorf("WakeOp: got (%d, %v), wanted (0, nil)", n, err)
			}

			// Expect that neither waiter was woken.
			if w1.woken() {
				t.Error("w1 woken unexpectedly")
			}
			if w2.woken() {
				t.Error("w2 woken unexpectedly")
			}
		})
	}
}

func TestWakeOpAllNonEmpty(t *testing.T) {
	for _, private := range []bool{false, true} {
		t.Run(futexKind(private), func(t *testing.T) {
			m := NewManager()
			d := newTestData(8)

			// Add two waiters on address 0.
			w1 := newPreparedTestWaiter(t, m, d, 0, private, 0, ^uint32(0))
			defer m.WaitComplete(w1, d)
			w2 := newPreparedTestWaiter(t, m, d, 0, private, 0, ^uint32(0))
			defer m.WaitComplete(w2, d)

			// Add two waiters on address sizeofInt32.
			w3 := newPreparedTestWaiter(t, m, d, sizeofInt32, private, 0, ^uint32(0))
			defer m.WaitComplete(w3, d)
			w4 := newPreparedTestWaiter(t, m, d, sizeofInt32, private, 0, ^uint32(0))
			defer m.WaitComplete(w4, d)

			// Perform 10 wakeups on address 0 (unconditionally), and 10
			// wakeups on address sizeofInt32 (contingent on d.Op(0), which
			// should succeed).
			if n, err := m.WakeOp(d, 0, sizeofInt32, private, 10, 10, 0); err != nil || n != 4 {
				t.Errorf("WakeOp: got (%d, %v), wanted (4, nil)", n, err)
			}

			// Expect that all waiters were woken.
			if !w1.woken() {
				t.Error("w1 not woken")
			}
			if !w2.woken() {
				t.Error("w2 not woken")
			}
			if !w3.woken() {
				t.Error("w3 not woken")
			}
			if !w4.woken() {
				t.Error("w4 not woken")
			}
		})
	}
}

func TestWakeOpAllNonEmptyFailingOp(t *testing.T) {
	for _, private := range []bool{false, true} {
		t.Run(futexKind(private), func(t *testing.T) {
			m := NewManager()
			d := newTestData(8)

			// Add two waiters on address 0.
			w1 := newPreparedTestWaiter(t, m, d, 0, private, 0, ^uint32(0))
			defer m.WaitComplete(w1, d)
			w2 := newPreparedTestWaiter(t, m, d, 0, private, 0, ^uint32(0))
			defer m.WaitComplete(w2, d)

			// Add two waiters on address sizeofInt32.
			w3 := newPreparedTestWaiter(t, m, d, sizeofInt32, private, 0, ^uint32(0))
			defer m.WaitComplete(w3, d)
			w4 := newPreparedTestWaiter(t, m, d, sizeofInt32, private, 0, ^uint32(0))
			defer m.WaitComplete(w4, d)

			// Perform 10 wakeups on address 0 (unconditionally), and 10
			// wakeups on address sizeofInt32 (contingent on d.Op(1), which
			// should fail).
			if n, err := m.WakeOp(d, 0, sizeofInt32, private, 10, 10, 1); err != nil || n != 2 {
				t.Errorf("WakeOp: got (%d, %v), wanted (2, nil)", n, err)
			}

			// Expect that only the first two waiters were woken.
			if !w1.woken() {
				t.Error("w1 not woken")
			}
			if !w2.woken() {
				t.Error("w2 not woken")
			}
			if w3.woken() {
				t.Error("w3 woken unexpectedly")
			}
			if w4.woken() {
				t.Error("w4 woken unexpectedly")
			}
		})
	}
}

func TestWakeOpSameAddress(t *testing.T) {
	for _, private := range []bool{false, true} {
		t.Run(futexKind(private), func(t *testing.T) {
			m := NewManager()
			d := newTestData(8)

			// Add four waiters on address 0.
			var ws [4]*Waiter
			for i := range ws {
				ws[i] = newPreparedTestWaiter(t, m, d, 0, private, 0, ^uint32(0))
				defer m.WaitComplete(ws[i], d)
			}

			// Perform 1 wakeup on address 0 (unconditionally), and 1 wakeup
			// on address 0 (contingent on d.Op(0), which should succeed).
			const wakeups = 2
			if n, err := m.WakeOp(d, 0, 0, private, 1, 1, 0); err != nil || n != wakeups {
				t.Errorf("WakeOp: got (%d, %v), wanted (%d, nil)", n, err, wakeups)
			}

			// Expect that exactly two waiters were woken.
			awake := 0
			for i := range ws {
				if ws[i].woken() {
					awake++
				}
			}
			if awake != wakeups {
				t.Errorf("got %d woken waiters, wanted %d", awake, wakeups)
			}
		})
	}
}

func TestWakeOpSameAddressFailingOp(t *testing.T) {
	for _, private := range []bool{false, true} {
		t.Run(futexKind(private), func(t *testing.T) {
			m := NewManager()
			d := newTestData(8)

			// Add four waiters on address 0.
			var ws [4]*Waiter
			for i := range ws {
				ws[i] = newPreparedTestWaiter(t, m, d, 0, private, 0, ^uint32(0))
				defer m.WaitComplete(ws[i], d)
			}

			// Perform 1 wakeup on address 0 (unconditionally), and 1 wakeup
			// on address 0 (contingent on d.Op(1), which should fail).
			const wakeups = 1
			if n, err := m.WakeOp(d, 0, 0, private, 1, 1, 1); err != nil || n != wakeups {
				t.Errorf("WakeOp: got (%d, %v), wanted (%d, nil)", n, err, wakeups)
			}

			// Expect that exactly one waiter was woken.
			awake := 0
			for i := range ws {
				if ws[i].woken() {
					awake++
				}
			}
			if awake != wakeups {
				t.Errorf("got %d woken waiters, wanted %d", awake, wakeups)
			}
		})
	}
}

// TestCompleteWaitPreservesWake verifies that CompleteWait reports a wakeup
// that arrived before the block returned an error, and consumes that wakeup.
func TestCompleteWaitPreservesWake(t *testing.T) {
	const addr hostarch.Addr = 0
	const mask uint32 = 0xdeadbeef

	for _, private := range []bool{false, true} {
		for _, tc := range []struct {
			name     string
			blockErr error
		}{
			{name: "woken", blockErr: nil},
			{name: "interrupted", blockErr: linuxerr.ErrInterrupted},
			{name: "timed_out", blockErr: linuxerr.ETIMEDOUT},
		} {
			t.Run(futexKind(private)+"/"+tc.name, func(t *testing.T) {
				m := NewManager()
				d := newTestData(sizeofInt32)
				w := newPreparedTestWaiter(t, m, d, addr, private, 0, mask)

				if n, err := m.Wake(d, addr, private, mask, 1); err != nil || n != 1 {
					t.Fatalf("Wake: got (%d, %v), wanted (1, nil)", n, err)
				}
				if tc.blockErr == nil {
					// A successful block consumes the wakeup itself.
					<-w.C
				}
				if !m.CompleteWait(w, d, tc.blockErr) {
					t.Errorf("CompleteWait(%v) = false, wanted true after Wake", tc.blockErr)
				}
				if len(w.C) != 0 {
					t.Errorf("w.C has %d wakeups after CompleteWait, wanted 0", len(w.C))
				}
			})
		}
	}
}

// TestCompleteWaitReportsNoWake verifies that CompleteWait reports false when
// no wakeup arrived, and that a later Wake does not find the waiter.
func TestCompleteWaitReportsNoWake(t *testing.T) {
	const addr hostarch.Addr = 0
	const mask uint32 = 0xdeadbeef

	for _, private := range []bool{false, true} {
		t.Run(futexKind(private), func(t *testing.T) {
			for _, blockErr := range []error{linuxerr.ErrInterrupted, linuxerr.ETIMEDOUT} {
				m := NewManager()
				d := newTestData(sizeofInt32)
				w := newPreparedTestWaiter(t, m, d, addr, private, 0, mask)

				if m.CompleteWait(w, d, blockErr) {
					t.Errorf("CompleteWait(%v) = true without a wakeup, wanted false", blockErr)
				}
				if len(w.C) != 0 {
					t.Errorf("CompleteWait(%v) left %d wakeups in w.C, wanted 0", blockErr, len(w.C))
				}
				if n, err := m.Wake(d, addr, private, mask, 1); err != nil || n != 0 {
					t.Errorf("Wake after CompleteWait(%v): got (%d, %v), wanted (0, nil)", blockErr, n, err)
				}
			}
		})
	}
}

// TestCompleteWaitPreservesPIOwnership verifies that CompleteWait reports an
// acquired PI lock when UnlockPI transferred ownership before the block
// returned an error, and that the new owner can release the lock.
func TestCompleteWaitPreservesPIOwnership(t *testing.T) {
	const addr hostarch.Addr = 0
	const ownerTID uint32 = 101
	const waiterTID uint32 = 202

	for _, private := range []bool{false, true} {
		t.Run(futexKind(private), func(t *testing.T) {
			for _, blockErr := range []error{linuxerr.ErrInterrupted, linuxerr.ETIMEDOUT} {
				m := NewManager()
				d := newTestData(sizeofInt32)
				owner := NewWaiter()
				if locked, err := m.LockPI(owner, d, addr, ownerTID, private, false); err != nil || !locked {
					t.Fatalf("owner LockPI: got (%v, %v), wanted (true, nil)", locked, err)
				}
				waiter := NewWaiter()
				if locked, err := m.LockPI(waiter, d, addr, waiterTID, private, false); err != nil || locked {
					t.Fatalf("waiter LockPI: got (%v, %v), wanted (false, nil)", locked, err)
				}
				if err := m.UnlockPI(d, addr, ownerTID, private); err != nil {
					t.Fatalf("UnlockPI: %v", err)
				}

				if !m.CompleteWait(waiter, d, blockErr) {
					t.Errorf("CompleteWait(PI, %v) = false, wanted true after ownership transfer", blockErr)
				}
				if got, err := d.LoadUint32(addr); err != nil || got != waiterTID {
					t.Errorf("PI word after CompleteWait(PI, %v): got (%d, %v), wanted (%d, nil)", blockErr, got, err, waiterTID)
				}
				if len(waiter.C) != 0 {
					t.Errorf("waiter.C has %d wakeups after CompleteWait(PI, %v), wanted 0", len(waiter.C), blockErr)
				}
				// The new owner must be able to release the lock.
				if err := m.UnlockPI(d, addr, waiterTID, private); err != nil {
					t.Errorf("UnlockPI by new owner after CompleteWait(PI, %v): %v", blockErr, err)
				}
				if got, err := d.LoadUint32(addr); err != nil || got != 0 {
					t.Errorf("PI word after new owner UnlockPI: got (%d, %v), wanted (0, nil)", got, err)
				}
			}
		})
	}
}

// TestCompleteWaitConcurrentWakeAndRequeueRace verifies that every wakeup that
// a concurrent Wake counts is reported by exactly one CompleteWait.
func TestCompleteWaitConcurrentWakeAndRequeueRace(t *testing.T) {
	const addr1 hostarch.Addr = 0
	const addr2 hostarch.Addr = sizeofInt32
	const iterations = 500

	for _, private := range []bool{false, true} {
		t.Run(futexKind(private), func(t *testing.T) {
			m := NewManager()
			d := newTestData(2 * sizeofInt32)
			w := NewWaiter()
			woken := 0
			reported := 0

			for i := range iterations {
				if err := m.WaitPrepare(w, d, addr1, private, 0, ^uint32(0)); err != nil {
					t.Fatalf("WaitPrepare failed: %v", err)
				}

				// Each operation runs in its own goroutine, released
				// simultaneously by closing start.
				start := make(chan struct{})
				var ready, done sync.WaitGroup
				ready.Add(3)
				done.Add(3)
				spawn := func(f func()) {
					go func() {
						defer done.Done()
						ready.Done()
						<-start
						f()
					}()
				}
				wakes := make(chan int, 1)
				isWoken := make(chan bool, 1)

				spawn(func() {
					if _, err := m.Requeue(d, addr1, addr2, private, 0, 1); err != nil {
						t.Errorf("Requeue: %v", err)
					}
				})
				wake := func() {
					n1, err := m.Wake(d, addr1, private, ^uint32(0), 1)
					if err != nil {
						t.Errorf("Wake: %v", err)
					}
					n2, err := m.Wake(d, addr2, private, ^uint32(0), 1)
					if err != nil {
						t.Errorf("Wake: %v", err)
					}
					wakes <- n1 + n2
				}
				complete := func() {
					isWoken <- m.CompleteWait(w, d, linuxerr.ErrInterrupted)
				}
				// Alternate the spawn order so that either operation can
				// run first.
				if i%2 == 0 {
					spawn(wake)
					spawn(complete)
				} else {
					spawn(complete)
					spawn(wake)
				}
				ready.Wait()
				close(start)
				done.Wait()

				if n := <-wakes; n > 1 {
					t.Fatalf("iteration %d: %d waiters woken, wanted at most 1", i, n)
				} else {
					woken += n
				}
				if <-isWoken {
					reported++
				}
				if len(w.C) != 0 {
					t.Fatalf("iteration %d: w.C has %d wakeups after CompleteWait, wanted 0", i, len(w.C))
				}
			}

			if woken != reported {
				t.Fatalf("CompleteWait reported %d wakeups, but Wake counted %d", reported, woken)
			}
		})
	}
}

const (
	testMutexSize            = sizeofInt32
	testMutexLocked   uint32 = 1
	testMutexUnlocked uint32 = 0
)

// testMutex ties together a testData slice, an address, and a
// futex manager in order to implement the sync.Locker interface.
// Beyond being used as a Locker, this is a simple mechanism for
// changing the underlying values for simpler tests.
type testMutex struct {
	a hostarch.Addr
	d testData
	m *Manager
}

func newTestMutex(addr hostarch.Addr, d testData, m *Manager) *testMutex {
	return &testMutex{a: addr, d: d, m: m}
}

// Lock acquires the testMutex.
// This may wait for it to be available via the futex manager.
func (t *testMutex) Lock() {
	for {
		// Attempt to grab the lock.
		if (*atomicbitops.Uint32)(unsafe.Pointer(&t.d.data[t.a])).CompareAndSwap(
			testMutexUnlocked,
			testMutexLocked) {
			// Lock held.
			return
		}

		// Wait for it to be "not locked".
		w := NewWaiter()
		err := t.m.WaitPrepare(w, t.d, t.a, true, testMutexLocked, ^uint32(0))
		if linuxerr.Equals(linuxerr.EAGAIN, err) {
			continue
		}
		if err != nil {
			// Should never happen.
			panic("WaitPrepare returned unexpected error: " + err.Error())
		}
		<-w.C
		t.m.WaitComplete(w, t.d)
	}
}

// Unlock releases the testMutex.
// This will notify any waiters via the futex manager.
func (t *testMutex) Unlock() {
	// Unlock.
	(*atomicbitops.Uint32)(unsafe.Pointer(&t.d.data[t.a])).Store(testMutexUnlocked)

	// Notify all waiters.
	t.m.Wake(t.d, t.a, true, ^uint32(0), math.MaxInt32)
}

// This function was shamelessly stolen from mutex_test.go.
func HammerMutex(l sync.Locker, loops int, cdone chan bool) {
	for i := 0; i < loops; i++ {
		l.Lock()
		runtime.Gosched()
		l.Unlock()
	}
	cdone <- true
}

func TestMutexStress(t *testing.T) {
	m := NewManager()
	d := newTestData(testMutexSize)
	tm := newTestMutex(0*testMutexSize, d, m)
	c := make(chan bool)

	for i := 0; i < 10; i++ {
		go HammerMutex(tm, 1000, c)
	}

	for i := 0; i < 10; i++ {
		<-c
	}
}
