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

package timerfd

import (
	"math"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// testClock is a ktime.SampledClock that reads the host monotonic time.
type testClock struct {
	ktime.WallRateClock
	ktime.NoClockEvents
	start time.Time
}

// Now implements ktime.Clock.Now.
func (c *testClock) Now() ktime.Time {
	return ktime.FromNanoseconds(time.Since(c.start).Nanoseconds())
}

// NewTimer implements ktime.Clock.NewTimer.
func (c *testClock) NewTimer(l ktime.Listener) ktime.Timer {
	return ktime.NewSampledTimer(c, l)
}

func newEpoll(
	t *testing.T,
	ctx context.Context,
	vfsObj *vfs.VirtualFilesystem,
) (*vfs.FileDescription, *vfs.EpollInstance) {
	t.Helper()
	epfd, err := vfsObj.NewEpollInstanceFD(ctx)
	if err != nil {
		t.Fatalf("NewEpollInstanceFD: %v", err)
	}
	t.Cleanup(func() { epfd.DecRef(ctx) })
	return epfd, epfd.Impl().(*vfs.EpollInstance)
}

// countingFD is an epollable file that counts its event updates.
type countingFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
	updates int
}

// Release implements vfs.FileDescriptionImpl.Release.
func (*countingFD) Release(context.Context) {}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (*countingFD) Epollable() bool { return true }

// Readiness implements waiter.Waitable.Readiness.
func (*countingFD) Readiness(waiter.EventMask) waiter.EventMask { return 0 }

// UpdateEvents implements vfs.EventUpdater.UpdateEvents.
func (fd *countingFD) UpdateEvents(vfs.EventUpdateSeq) { fd.updates++ }

// An epoll instance updates its files only once for each EventUpdateSeq, and not
// for older ones.
func TestEpollUpdateEventsSeq(t *testing.T) {
	ctx := contexttest.Context(t)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	vd := vfsObj.NewAnonVirtualDentry("[counting]")
	defer vd.DecRef(ctx)
	fd := &countingFD{}
	if err := fd.vfsfd.Init(fd, linux.O_RDONLY, auth.CredentialsFromContext(ctx), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{UseDentryMetadata: true}); err != nil {
		t.Fatalf("FileDescription.Init: %v", err)
	}
	t.Cleanup(func() { fd.vfsfd.DecRef(ctx) })
	_, ep := newEpoll(t, ctx, vfsObj)
	if err := ep.AddInterest(&fd.vfsfd, 0, linux.EpollEvent{Events: linux.EPOLLIN}); err != nil {
		t.Fatalf("AddInterest: %v", err)
	}

	first := vfs.NextEventUpdateSeq()
	second := vfs.NextEventUpdateSeq()
	third := vfs.NextEventUpdateSeq()
	for _, tc := range []struct {
		name string
		seq  vfs.EventUpdateSeq
		want int
	}{
		{name: "new", seq: second, want: 1},
		{name: "repeated", seq: second, want: 1},
		{name: "older", seq: first, want: 1},
		{name: "newer", seq: third, want: 2},
	} {
		ep.UpdateEvents(tc.seq)
		if fd.updates != tc.want {
			t.Errorf("%s: got %d updates, want %d", tc.name, fd.updates, tc.want)
		}
	}

	fourth := vfs.NextEventUpdateSeq()
	ep.UpdateEventsNow()
	if want := 3; fd.updates != want {
		t.Errorf("now: got %d updates, want %d", fd.updates, want)
	}
	// The last update also covers each seq that was allocated before it.
	ep.UpdateEvents(fourth)
	if want := 3; fd.updates != want {
		t.Errorf("before now: got %d updates, want %d", fd.updates, want)
	}
}

// manualClock is a ktime.SampledClock that only the test advances. The
// goroutine of its timers never wakes up for an expiration.
type manualClock struct {
	ktime.NoClockEvents
	now atomicbitops.Int64
	// read receives a value when the clock is read, unless it is full.
	read chan struct{}
}

// Now implements ktime.Clock.Now.
func (c *manualClock) Now() ktime.Time {
	select {
	case c.read <- struct{}{}:
	default:
	}
	return ktime.FromNanoseconds(c.now.Load())
}

// NewTimer implements ktime.Clock.NewTimer.
func (c *manualClock) NewTimer(l ktime.Listener) ktime.Timer {
	return ktime.NewSampledTimer(c, l)
}

// WallTimeUntil implements ktime.SampledClock.WallTimeUntil.
func (*manualClock) WallTimeUntil(ktime.Time, ktime.Time) time.Duration {
	return math.MaxInt64
}

// A timer fd that is due again at each call notifies its waiters only once for
// each EventUpdateSeq, also if an epoll instance contains it many times.
func TestTimerUpdateEventsSeq(t *testing.T) {
	ctx := contexttest.Context(t)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	clock := &manualClock{read: make(chan struct{}, 1)}
	fd, err := New(ctx, vfsObj, clock, linux.O_RDONLY)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { fd.DecRef(ctx) })
	// The goroutine of a new timer reads the clock once. Wait for that, so
	// that it does not record an expiration below.
	<-clock.read
	tfd := fd.Impl().(*TimerFileDescription)
	tfd.SetTime(clock, ktime.Setting{Enabled: true, Next: ktime.FromNanoseconds(1), Period: 1})

	_, ep := newEpoll(t, ctx, vfsObj)
	const interests = 8
	for num := range int32(interests) {
		if err := ep.AddInterest(fd, num, linux.EpollEvent{Events: linux.EPOLLIN}); err != nil {
			t.Fatalf("AddInterest: %v", err)
		}
	}
	notifications := 0
	entry := waiter.NewFunctionEntry(waiter.ReadableEvents, func(waiter.EventMask) {
		// An expiration is due at the next clock read too.
		clock.now.Add(1)
		notifications++
	})
	if err := fd.EventRegister(&entry); err != nil {
		t.Fatalf("EventRegister: %v", err)
	}
	defer fd.EventUnregister(&entry)
	clock.now.Add(1)

	for _, tc := range []struct {
		name    string
		updater vfs.EventUpdater
	}{
		{name: "timer fd", updater: tfd},
		{name: "epoll instance", updater: ep},
	} {
		t.Run(tc.name, func(t *testing.T) {
			notifications = 0
			seq := vfs.NextEventUpdateSeq()
			for range 3 {
				tc.updater.UpdateEvents(seq)
				tfd.UpdateEvents(seq)
			}
			if notifications != 1 {
				t.Errorf("got %d notifications, want 1", notifications)
			}
		})
	}
}

// The first of two overlapping polls updates a timer fd directly before the
// timer expires, and then again through an epoll instance after that. The second
// poll must still find the expiration through the epoll instance.
func TestOverlappingUpdateEvents(t *testing.T) {
	ctx := contexttest.Context(t)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	clock := &manualClock{read: make(chan struct{}, 1)}
	fd, err := New(ctx, vfsObj, clock, linux.O_RDONLY)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { fd.DecRef(ctx) })
	// The goroutine of a new timer reads the clock once. Wait for that, so
	// that it does not record the expiration below.
	<-clock.read
	tfd := fd.Impl().(*TimerFileDescription)
	tfd.SetTime(clock, ktime.Setting{Enabled: true, Next: ktime.FromNanoseconds(1)})
	epfd, ep := newEpoll(t, ctx, vfsObj)
	if err := ep.AddInterest(fd, 0, linux.EpollEvent{Events: linux.EPOLLIN}); err != nil {
		t.Fatalf("AddInterest: %v", err)
	}

	first := vfs.NextEventUpdateSeq()
	tfd.UpdateEvents(first)
	clock.now.Store(1)
	second := vfs.NextEventUpdateSeq()
	ep.UpdateEvents(first)
	ep.UpdateEvents(second)
	if epfd.Readiness(waiter.ReadableEvents) == 0 {
		t.Errorf("epoll instance is not ready after the timer expired")
	}
}

// Epoll instances, a waiter like the one of O_ASYNC, and readers all use one
// periodic timer fd at the same time. Run with the race detector.
func TestConcurrentWaiters(t *testing.T) {
	ctx := contexttest.Context(t)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	clock := &testClock{start: time.Now()}
	fd, err := New(ctx, vfsObj, clock, linux.O_RDONLY)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { fd.DecRef(ctx) })
	tfd := fd.Impl().(*TimerFileDescription)

	type interest struct {
		ep     *vfs.EpollInstance
		file   *vfs.FileDescription
		events uint32
	}
	var interests []interest
	for _, events := range []uint32{
		linux.EPOLLIN,
		linux.EPOLLIN | linux.EPOLLET,
		linux.EPOLLIN | linux.EPOLLONESHOT,
		linux.EPOLLIN | linux.EPOLLET | linux.EPOLLONESHOT,
	} {
		for range 2 {
			_, ep := newEpoll(t, ctx, vfsObj)
			interests = append(interests, interest{ep, fd, events})
		}
	}
	// An epoll instance that watches another one.
	innerFD, inner := newEpoll(t, ctx, vfsObj)
	_, outer := newEpoll(t, ctx, vfsObj)
	interests = append(interests,
		interest{inner, fd, linux.EPOLLIN | linux.EPOLLET},
		interest{outer, innerFD, linux.EPOLLIN},
	)
	for _, i := range interests {
		if err := i.ep.AddInterest(i.file, 0, linux.EpollEvent{Events: i.events}); err != nil {
			t.Fatalf("AddInterest: %v", err)
		}
	}

	var asyncNotifications atomicbitops.Uint64
	asyncEntry := waiter.NewFunctionEntry(waiter.ReadableEvents, func(waiter.EventMask) {
		asyncNotifications.Add(1)
	})
	if err := fd.EventRegister(&asyncEntry); err != nil {
		t.Fatalf("EventRegister: %v", err)
	}
	defer fd.EventUnregister(&asyncEntry)

	const period = 50 * time.Microsecond
	s, err := ktime.SettingFromSpec(period, period, clock)
	if err != nil {
		t.Fatalf("SettingFromSpec: %v", err)
	}
	tfd.SetTime(clock, s)
	defer tfd.SetTime(clock, ktime.Setting{})

	const iterations = 200
	var wg sync.WaitGroup
	run := func(f func()) {
		wg.Go(func() {
			for range iterations {
				f()
			}
		})
	}
	for _, i := range interests {
		run(func() { i.ep.UpdateEvents(vfs.NextEventUpdateSeq()) })
		run(func() {
			if len(i.ep.ReadEvents(nil, 1)) != 0 && i.events&linux.EPOLLONESHOT != 0 {
				if err := i.ep.ModifyInterest(i.file, 0, linux.EpollEvent{Events: i.events}); err != nil {
					t.Errorf("ModifyInterest: %v", err)
				}
			}
		})
	}
	for range 4 {
		run(func() { fd.Readiness(waiter.ReadableEvents) })
	}
	// read returns true if it read an expiration.
	read := func() bool {
		var buf [8]byte
		_, err := fd.Read(ctx, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
		if err != nil && err != linuxerr.ErrWouldBlock {
			t.Errorf("Read: %v", err)
		}
		return err == nil
	}
	for range 2 {
		run(func() { read() })
	}
	wg.Wait()

	// The timer still works. The first read can return expirations from before
	// wg.Wait returned, but the second cannot.
	readEntry, readCh := waiter.NewChannelEntry(waiter.ReadableEvents)
	if err := fd.EventRegister(&readEntry); err != nil {
		t.Fatalf("EventRegister: %v", err)
	}
	defer fd.EventUnregister(&readEntry)
	for range 2 {
		for !read() && !t.Failed() {
			<-readCh
		}
	}
	if asyncNotifications.Load() == 0 {
		t.Errorf("waiter got no notifications")
	}
}
