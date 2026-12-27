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
	"math/rand"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// manualClock is a ktime.SampledClock that only the test advances. The
// goroutine of Timers does not wake up for expirations.
type manualClock struct {
	waiter.Queue
	now atomicbitops.Int64

	// wakeups is the number of times that a wakeup of the goroutine was set.
	wakeups atomicbitops.Int64
}

// Now implements ktime.Clock.Now.
func (c *manualClock) Now() ktime.Time {
	return ktime.FromNanoseconds(c.now.Load())
}

// NewTimer implements ktime.Clock.NewTimer.
func (c *manualClock) NewTimer(l ktime.Listener) ktime.Timer {
	return ktime.NewSampledTimer(c, l)
}

// WallTimeUntil implements ktime.SampledClock.WallTimeUntil.
func (c *manualClock) WallTimeUntil(ktime.Time, ktime.Time) time.Duration {
	c.wakeups.Add(1)
	return math.MaxInt64
}

// EventRegister implements waiter.Waitable.EventRegister.
func (c *manualClock) EventRegister(e *waiter.Entry) error {
	c.Queue.EventRegister(e)
	return nil
}

// Readiness implements waiter.Waitable.Readiness.
func (*manualClock) Readiness(waiter.EventMask) waiter.EventMask {
	return 0
}

// hostClock is a ktime.SampledClock that reads the host monotonic time.
type hostClock struct {
	ktime.WallRateClock
	ktime.NoClockEvents
	start time.Time
}

// Now implements ktime.Clock.Now.
func (c *hostClock) Now() ktime.Time {
	return ktime.FromNanoseconds(time.Since(c.start).Nanoseconds())
}

// NewTimer implements ktime.Clock.NewTimer.
func (c *hostClock) NewTimer(l ktime.Listener) ktime.Timer {
	return ktime.NewSampledTimer(c, l)
}

type testFiles struct {
	ctx    context.Context
	vfsObj *vfs.VirtualFilesystem
	timers *Timers

	// tfds are the open timer fds.
	tfds map[*TimerFileDescription]struct{}
}

func newTestFiles(t *testing.T, clocks ...ktime.SampledClock) *testFiles {
	t.Helper()
	ctx := contexttest.Context(t)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	timers := &Timers{}
	timers.Init(clocks...)
	t.Cleanup(timers.Destroy)
	f := &testFiles{
		ctx:    ctx,
		vfsObj: vfsObj,
		timers: timers,
		tfds:   make(map[*TimerFileDescription]struct{}),
	}
	t.Cleanup(func() {
		for tfd := range f.tfds {
			f.close(tfd)
		}
	})
	return f
}

func (f *testFiles) close(tfd *TimerFileDescription) {
	delete(f.tfds, tfd)
	tfd.vfsfd.DecRef(f.ctx)
}

func (f *testFiles) newTimer(t *testing.T, clock ktime.SampledClock) *TimerFileDescription {
	t.Helper()
	fd, err := New(f.ctx, f.vfsObj, f.timers, clock, linux.O_RDONLY)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	tfd := fd.Impl().(*TimerFileDescription)
	f.tfds[tfd] = struct{}{}
	return tfd
}

// newEpoll returns an epoll instance that watches file, if file is not nil.
func (f *testFiles) newEpoll(
	t *testing.T,
	file *vfs.FileDescription,
	events uint32,
) (*vfs.FileDescription, *vfs.EpollInstance) {
	t.Helper()
	epfd, err := f.vfsObj.NewEpollInstanceFD(f.ctx)
	if err != nil {
		t.Fatalf("NewEpollInstanceFD: %v", err)
	}
	t.Cleanup(func() { epfd.DecRef(f.ctx) })
	ep := epfd.Impl().(*vfs.EpollInstance)
	if file != nil {
		if err := ep.AddInterest(file, 0, linux.EpollEvent{Events: events}); err != nil {
			t.Fatalf("AddInterest: %v", err)
		}
	}
	return epfd, ep
}

// read returns the number of expirations that a read of tfd reports, or 0 if
// the read would block.
func (f *testFiles) read(t *testing.T, tfd *TimerFileDescription) uint64 {
	t.Helper()
	var val primitive.Uint64
	buf := make([]byte, val.SizeBytes())
	if _, err := tfd.vfsfd.Read(f.ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{}); err == linuxerr.ErrWouldBlock {
		return 0
	} else if err != nil {
		t.Errorf("Read: %v", err)
		return 0
	}
	val.UnmarshalBytes(buf)
	return uint64(val)
}

// ready returns whether tfd is readable after Expire.
func (f *testFiles) ready(tfd *TimerFileDescription) bool {
	f.timers.Expire()
	return tfd.Readiness(waiter.ReadableEvents) != 0
}

// events returns the number of events that ep reports after Expire.
func (f *testFiles) events(ep *vfs.EpollInstance) int {
	f.timers.Expire()
	return len(ep.ReadEvents(nil, 1))
}

func at(ns int64) ktime.Setting {
	return ktime.Setting{Enabled: true, Next: ktime.FromNanoseconds(ns)}
}

func every(ns int64) ktime.Setting {
	s := at(ns)
	s.Period = time.Duration(ns)
	return s
}

// An expiration is visible as soon as it is due.
func TestDueExpirationIsVisible(t *testing.T) {
	for _, tc := range []struct {
		name string
		// newObserver returns a function that reports whether tfd is readable.
		newObserver func(*testing.T, *testFiles, *TimerFileDescription) func() bool
	}{
		{
			name: "Readiness",
			newObserver: func(_ *testing.T, f *testFiles, tfd *TimerFileDescription) func() bool {
				return func() bool { return f.ready(tfd) }
			},
		},
		{
			name: "Read",
			newObserver: func(t *testing.T, f *testFiles, tfd *TimerFileDescription) func() bool {
				return func() bool { return f.read(t, tfd) != 0 }
			},
		},
		{
			name: "epoll",
			newObserver: func(t *testing.T, f *testFiles, tfd *TimerFileDescription) func() bool {
				_, ep := f.newEpoll(t, &tfd.vfsfd, linux.EPOLLIN)
				return func() bool { return f.events(ep) != 0 }
			},
		},
		{
			name: "nested epoll",
			newObserver: func(t *testing.T, f *testFiles, tfd *TimerFileDescription) func() bool {
				inner, _ := f.newEpoll(t, &tfd.vfsfd, linux.EPOLLIN)
				_, outer := f.newEpoll(t, inner, linux.EPOLLIN)
				return func() bool { return f.events(outer) != 0 }
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := &manualClock{}
			f := newTestFiles(t, clock)
			tfd := f.newTimer(t, clock)
			tfd.SetTime(clock, at(2))
			readable := tc.newObserver(t, f, tfd)
			clock.now.Store(1)
			if readable() {
				t.Errorf("readable before the expiration")
			}
			clock.now.Store(2)
			if !readable() {
				t.Errorf("not readable at the expiration")
			}
		})
	}
}

// Each timer fd expires when it is due, whatever happens to the others.
func TestExpireOrder(t *testing.T) {
	const maxTime = 100
	clock := &manualClock{}
	f := newTestFiles(t, clock)
	rnd := rand.New(rand.NewSource(1))
	type timer struct {
		tfd *TimerFileDescription
		// due is 0 if the timer is disarmed.
		due int64
	}
	timers := make([]timer, 200)
	for i := range timers {
		timers[i].tfd = f.newTimer(t, clock)
	}
	for now := range int64(maxTime) {
		clock.now.Store(now)
		for i := range timers {
			timer := &timers[i]
			if got, want := f.ready(timer.tfd), timer.due != 0 && timer.due <= now; got != want {
				t.Fatalf("timer %d, due at %d: readable is %t at %d, want %t", i, timer.due, got, now, want)
			}
			switch rnd.Intn(12) {
			case 0:
				timer.due = now + 1 + rnd.Int63n(maxTime)
				timer.tfd.SetTime(clock, at(timer.due))
			case 1:
				timer.due = 0
				timer.tfd.SetTime(clock, ktime.Setting{})
			case 2:
				// Close the timer fd, and use a new one.
				timer.due = 0
				f.close(timer.tfd)
				timer.tfd = f.newTimer(t, clock)
			}
		}
	}
}

// A read reports the expirations that became due after the timer fd became
// readable.
func TestReadCountsDueExpirations(t *testing.T) {
	clock := &manualClock{}
	f := newTestFiles(t, clock)
	tfd := f.newTimer(t, clock)
	tfd.SetTime(clock, every(1))
	clock.now.Store(1)
	if !f.ready(tfd) {
		t.Errorf("not readable at the first expiration")
	}
	clock.now.Store(3)
	tfd.GetTime()
	clock.now.Store(5)
	if got, want := f.read(t, tfd), uint64(5); got != want {
		t.Errorf("read got %d expirations, want %d", got, want)
	}
}

// An expiration of a periodic timer fd is one edge. The next edge follows only
// after an operation that arms the timer fd again.
func TestEdges(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rearm func(*testing.T, *testFiles, *manualClock, *TimerFileDescription)
	}{
		{
			name: "read",
			rearm: func(t *testing.T, f *testFiles, _ *manualClock, tfd *TimerFileDescription) {
				if f.read(t, tfd) == 0 {
					t.Errorf("read got no expirations")
				}
			},
		},
		{
			name: "gettime",
			rearm: func(_ *testing.T, _ *testFiles, _ *manualClock, tfd *TimerFileDescription) {
				tfd.GetTime()
			},
		},
		{
			name: "settime",
			rearm: func(_ *testing.T, _ *testFiles, clock *manualClock, tfd *TimerFileDescription) {
				tfd.SetTime(clock, every(1))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := &manualClock{}
			f := newTestFiles(t, clock)
			tfd := f.newTimer(t, clock)
			tfd.SetTime(clock, every(1))
			_, ep := f.newEpoll(t, &tfd.vfsfd, linux.EPOLLIN|linux.EPOLLET)
			for i := range 3 {
				for j, want := range []int{1, 0, 0} {
					clock.now.Add(1)
					if got := f.events(ep); got != want {
						t.Errorf("edge %d, call %d: got %d events, want %d", i, j, got, want)
					}
				}
				tc.rearm(t, f, clock, tfd)
			}
		})
	}
}

// An epoll instance that still lists a timer fd because of an expiration that
// was read directly reports the next expiration as only one edge.
func TestOneEdgeAfterRead(t *testing.T) {
	clock := &manualClock{}
	f := newTestFiles(t, clock)
	tfd := f.newTimer(t, clock)
	tfd.SetTime(clock, every(1))
	_, ep := f.newEpoll(t, &tfd.vfsfd, linux.EPOLLIN|linux.EPOLLET)
	clock.now.Add(1)
	if !f.ready(tfd) {
		t.Errorf("not readable at the first expiration")
	}
	if got, want := f.read(t, tfd), uint64(1); got != want {
		t.Errorf("read got %d expirations, want %d", got, want)
	}
	clock.now.Add(1)
	for i, want := range []int{1, 0} {
		if got := f.events(ep); got != want {
			t.Errorf("call %d: got %d events, want %d", i, got, want)
		}
	}
}

// A timer fd can be armed on another clock than the one it was created with.
func TestChangeClock(t *testing.T) {
	first, second := &manualClock{}, &manualClock{}
	f := newTestFiles(t, first, second)
	tfd := f.newTimer(t, first)
	tfd.SetTime(first, at(1))
	tfd.SetTime(second, at(1))
	first.now.Store(1)
	if f.ready(tfd) {
		t.Errorf("readable because of the previous clock")
	}
	second.now.Store(1)
	if !f.ready(tfd) {
		t.Errorf("not readable at the expiration")
	}
}

// timerfd_gettime notifies waiters of an expiration that is due before it arms
// the timer fd again.
func TestGetTimeWhenDue(t *testing.T) {
	clock := &manualClock{}
	f := newTestFiles(t, clock)
	tfd := f.newTimer(t, clock)
	tfd.SetTime(clock, every(1))
	_, ep := f.newEpoll(t, &tfd.vfsfd, linux.EPOLLIN|linux.EPOLLET)
	for i := range 3 {
		clock.now.Add(1)
		tfd.GetTime()
		for j, want := range []int{1, 0} {
			if got := f.events(ep); got != want {
				t.Errorf("edge %d, call %d: got %d events, want %d", i, j, got, want)
			}
		}
	}
}

// eventFunc is a waiter.EventListener that calls itself.
type eventFunc func()

// NotifyEvent implements waiter.EventListener.NotifyEvent.
func (f eventFunc) NotifyEvent(waiter.EventMask) { f() }

// Expire returns even if timer fds are always armed again with a time in the
// past.
func TestExpireIsBounded(t *testing.T) {
	clock := &manualClock{}
	clock.now.Store(2)
	f := newTestFiles(t, clock)
	tfd := f.newTimer(t, clock)
	calls := 0
	var entry waiter.Entry
	entry.Init(eventFunc(func() {
		if calls++; calls < 10 {
			tfd.SetTime(clock, at(1))
		}
	}), waiter.ReadableEvents)
	if err := tfd.EventRegister(&entry); err != nil {
		t.Fatalf("EventRegister: %v", err)
	}
	defer tfd.EventUnregister(&entry)
	tfd.SetTime(clock, at(1))
	for want := 1; want <= 3; want++ {
		f.timers.Expire()
		if calls != want {
			t.Fatalf("got %d expirations, want %d", calls, want)
		}
	}
}

// ReadyWithTime is true for epoll instances that watch a timer fd, in whatever
// order they are connected.
func TestReadyWithTime(t *testing.T) {
	clock := &manualClock{}
	f := newTestFiles(t, clock)
	tfd := f.newTimer(t, clock)
	event := linux.EpollEvent{Events: linux.EPOLLIN}
	other, _ := f.newEpoll(t, nil, 0)
	inner, innerEP := f.newEpoll(t, nil, 0)
	middle, middleEP := f.newEpoll(t, inner, linux.EPOLLIN)
	outer, _ := f.newEpoll(t, middle, linux.EPOLLIN)
	late, lateEP := f.newEpoll(t, nil, 0)
	if err := middleEP.AddInterest(other, 1, event); err != nil {
		t.Fatalf("AddInterest: %v", err)
	}
	check := func(want bool, files ...*vfs.FileDescription) {
		t.Helper()
		for i, file := range files {
			if got := file.ReadyWithTime(); got != want {
				t.Errorf("file %d: got %t, want %t", i, got, want)
			}
		}
	}
	check(true, &tfd.vfsfd)
	check(false, other, inner, middle, outer, late)
	if err := innerEP.AddInterest(&tfd.vfsfd, 0, event); err != nil {
		t.Fatalf("AddInterest: %v", err)
	}
	if err := lateEP.AddInterest(inner, 0, event); err != nil {
		t.Fatalf("AddInterest: %v", err)
	}
	check(true, inner, middle, outer, late)
	check(false, other)
}

// Arming a timer fd sets a wakeup of the goroutine, even if one was set for an
// earlier expiration.
func TestArmSetsWakeup(t *testing.T) {
	for _, tc := range []struct {
		name string
		// invalidate makes the earlier wakeup useless.
		invalidate func(*testFiles, *manualClock, *TimerFileDescription)
	}{
		{
			// The wakeup can happen while the timers are paused.
			name: "pause",
			invalidate: func(f *testFiles, clock *manualClock, tfd *TimerFileDescription) {
				tfd.SetTime(clock, ktime.Setting{})
				f.timers.Pause()
				f.timers.Resume()
			},
		},
		{
			// The wakeup is late if the clock jumps forward without an event.
			name: "clock step",
			invalidate: func(_ *testFiles, clock *manualClock, _ *TimerFileDescription) {
				clock.now.Store(5)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := &manualClock{}
			f := newTestFiles(t, clock)
			tfd := f.newTimer(t, clock)
			tfd.SetTime(clock, at(10))
			tc.invalidate(f, clock, tfd)
			before := clock.wakeups.Load()
			tfd.SetTime(clock, at(11))
			if got, want := clock.wakeups.Load()-before, int64(1); got != want {
				t.Errorf("got %d wakeups, want %d", got, want)
			}
		})
	}
}

// Resume wakes the goroutine, which then notifies waiters.
func TestResumeNotifies(t *testing.T) {
	clock := &hostClock{start: time.Now()}
	f := newTestFiles(t, clock)
	tfd := f.newTimer(t, clock)
	entry, notified := waiter.NewChannelEntry(waiter.ReadableEvents)
	if err := tfd.EventRegister(&entry); err != nil {
		t.Fatalf("EventRegister: %v", err)
	}
	defer tfd.EventUnregister(&entry)
	f.timers.Pause()
	tfd.SetTime(clock, at(1))
	f.timers.Resume()
	<-notified
}

// The goroutine expires a timer fd also if its last wakeup was set for another
// timer fd.
func TestNextWakeup(t *testing.T) {
	for _, tc := range []struct {
		name   string
		disarm bool
	}{
		{name: "expired", disarm: false},
		{name: "disarmed", disarm: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := &hostClock{start: time.Now()}
			f := newTestFiles(t, clock)
			first, second := f.newTimer(t, clock), f.newTimer(t, clock)
			entry, notified := waiter.NewChannelEntry(waiter.ReadableEvents)
			if err := second.EventRegister(&entry); err != nil {
				t.Fatalf("EventRegister: %v", err)
			}
			defer second.EventUnregister(&entry)
			now := clock.Now().Nanoseconds()
			second.SetTime(clock, at(now+20*time.Millisecond.Nanoseconds()))
			first.SetTime(clock, at(now+10*time.Millisecond.Nanoseconds()))
			if tc.disarm {
				first.SetTime(clock, ktime.Setting{})
			}
			<-notified
		})
	}
}

// Timer fds do not expire while the timers are paused, but do after Resume.
func TestPause(t *testing.T) {
	clock := &manualClock{}
	f := newTestFiles(t, clock)
	tfd := f.newTimer(t, clock)
	tfd.SetTime(clock, at(1))
	f.timers.Pause()
	clock.now.Store(1)
	if f.ready(tfd) {
		t.Errorf("readable while paused")
	}
	f.timers.Resume()
	if !f.ready(tfd) {
		t.Errorf("not readable after Resume")
	}
}

// Timer fds expire when an event of the clock reports that its time changed.
func TestClockEvent(t *testing.T) {
	clock := &manualClock{}
	f := newTestFiles(t, clock)
	tfd := f.newTimer(t, clock)
	entry, notified := waiter.NewChannelEntry(waiter.ReadableEvents)
	if err := tfd.EventRegister(&entry); err != nil {
		t.Fatalf("EventRegister: %v", err)
	}
	defer tfd.EventUnregister(&entry)
	tfd.SetTime(clock, at(1))
	clock.now.Store(1)
	clock.Notify(ktime.ClockEventSet)
	<-notified
	if got, want := f.read(t, tfd), uint64(1); got != want {
		t.Errorf("read got %d expirations, want %d", got, want)
	}
}

// All operations can run at the same time, and leave a working timer.
func TestConcurrentUse(t *testing.T) {
	const (
		period     = 50 * time.Microsecond
		iterations = 200
	)
	clock := &hostClock{start: time.Now()}
	f := newTestFiles(t, clock)
	tfd, other := f.newTimer(t, clock), f.newTimer(t, clock)
	periodic := func() ktime.Setting {
		return ktime.Setting{Enabled: true, Next: clock.Now(), Period: period}
	}
	entry, notified := waiter.NewChannelEntry(waiter.ReadableEvents)
	if err := tfd.EventRegister(&entry); err != nil {
		t.Fatalf("EventRegister: %v", err)
	}
	defer tfd.EventUnregister(&entry)
	tfd.SetTime(clock, periodic())

	var wg sync.WaitGroup
	repeat := func(f func()) {
		wg.Go(func() {
			for range iterations {
				f()
			}
		})
	}
	for _, flags := range []uint32{0, linux.EPOLLET} {
		inner, innerEP := f.newEpoll(t, &tfd.vfsfd, linux.EPOLLIN|flags)
		_, outerEP := f.newEpoll(t, inner, linux.EPOLLIN|flags)
		for _, ep := range []*vfs.EpollInstance{innerEP, outerEP} {
			repeat(func() { f.events(ep) })
			repeat(func() { ep.Readiness(waiter.ReadableEvents) })
		}
	}
	for range 2 {
		repeat(func() { f.read(t, tfd) })
		repeat(func() { tfd.GetTime() })
		repeat(func() { other.SetTime(clock, periodic()) })
		repeat(func() {
			f.timers.Pause()
			f.timers.Resume()
		})
	}
	wg.Wait()

	// The goroutine still notifies waiters. The first read can return
	// expirations from before wg.Wait returned, but the second cannot.
	for range 2 {
		for f.read(t, tfd) == 0 && !t.Failed() {
			<-notified
		}
	}
}
