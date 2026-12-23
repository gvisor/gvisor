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
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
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

func newEpoll(t *testing.T, ctx context.Context, vfsObj *vfs.VirtualFilesystem) (*vfs.FileDescription, *vfs.EpollInstance) {
	t.Helper()
	epfd, err := vfsObj.NewEpollInstanceFD(ctx)
	if err != nil {
		t.Fatalf("NewEpollInstanceFD: %v", err)
	}
	t.Cleanup(func() { epfd.DecRef(ctx) })
	return epfd, epfd.Impl().(*vfs.EpollInstance)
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
		interest{outer, innerFD, linux.EPOLLIN})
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
		run(func() { i.ep.UpdateEvents() })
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
