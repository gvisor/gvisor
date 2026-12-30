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
	"container/heap"
	"fmt"
	"math"
	"time"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/waiter"
)

// noExpiration is the value of clockTimers.next if no timer fd is armed.
const noExpiration = math.MaxInt64

// Timers makes timer fds readable when they expire.
//
// Lock order:
//
//	Timers.expireMu
//	  Timers.mu
//	  Locks taken by the waiters of timer fds
//
// +stateify savable
type Timers struct {
	// clocks has one element for each clock that timer fds can run on. The
	// slice is immutable after Init.
	clocks []*clockTimers

	// expireMu is locked while timer fds expire and until their waiters have
	// been notified.
	expireMu sync.Mutex `state:"nosave"`

	// mu protects which timer fds are armed, and their settings.
	mu sync.Mutex `state:"nosave"`

	// paused is true from Pause to Resume, and after Destroy.
	//
	// +checklocks:mu
	paused bool
}

// clockTimers is the set of armed timer fds that run on one clock.
//
// +stateify savable
type clockTimers struct {
	// timers contains this clockTimers. timers is immutable.
	timers *Timers

	// clock is the clock that the timer fds in armed run on. clock is immutable.
	clock ktime.SampledClock

	// next is a time in nanoseconds before which no timer fd is due, or
	// noExpiration. Only expire increases it, after the waiters of the timer fds
	// that expired have been notified, so that Expire waits for this. The zero
	// value makes Expire check armed.
	//
	// +checkatomic
	// +checklocks:timers.mu
	next atomicbitops.Int64 `state:"nosave"`

	// armed is a timerHeap.
	//
	// +checklocks:timers.mu
	armed []*TimerFileDescription

	// due is empty except while expire runs.
	//
	// +checklocks:timers.expireMu
	due []*TimerFileDescription `state:"nosave"`

	// kicker wakes the goroutine when the first timer fd in armed has to
	// expire. It is nil until the goroutine is started.
	//
	// +checklocks:timers.mu
	kicker *time.Timer `state:"nosave"`

	// entry sends the events of clock to events. It is set when the goroutine is
	// started.
	//
	// +checklocks:timers.mu
	entry waiter.Entry `state:"nosave"`

	// events is closed to stop the goroutine. It is set when the goroutine is
	// started.
	//
	// +checklocks:timers.mu
	events chan struct{} `state:"nosave"`
}

// Init initializes t for timer fds that run on clocks.
func (t *Timers) Init(clocks ...ktime.SampledClock) {
	for _, clock := range clocks {
		t.clocks = append(t.clocks, &clockTimers{timers: t, clock: clock})
	}
}

// Expire makes all timer fds readable that are due, and returns after their
// waiters have been notified. The goroutines of t also do this, but can run
// long after a timer fd is due. Call Expire before a check of the readiness of
// a file for which vfs.FileDescription.ReadyWithTime returns true, to see all
// expirations up to the time of the call.
//
// The caller must not hold locks that waiters take.
//
// +checklocksexclude:t.expireMu
// +checklocksexclude:t.mu
func (t *Timers) Expire() {
	for _, c := range t.clocks {
		if next := c.next.Load(); next != noExpiration && c.clock.Now().Nanoseconds() >= next {
			c.expire()
		}
	}
}

// Pause stops the expiration of timer fds until Resume is called.
//
// +checklocksexclude:t.expireMu
// +checklocksexclude:t.mu
func (t *Timers) Pause() {
	// Wait for waiters that are being notified.
	t.expireMu.Lock()
	defer t.expireMu.Unlock()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.paused = true
}

// Resume ends the effect of Pause.
//
// +checklocksexclude:t.mu
func (t *Timers) Resume() {
	t.mu.Lock()
	t.paused = false
	t.mu.Unlock()
	for _, c := range t.clocks {
		c.resume()
	}
}

// Destroy stops the goroutines of t. No timer fd expires afterwards.
//
// +checklocksexclude:t.expireMu
// +checklocksexclude:t.mu
func (t *Timers) Destroy() {
	t.Pause()
	for _, c := range t.clocks {
		c.stop()
	}
}

// find returns the element of t.clocks for clock.
func (t *Timers) find(clock ktime.SampledClock) *clockTimers {
	for _, c := range t.clocks {
		if c.clock == clock {
			return c
		}
	}
	panic(fmt.Sprintf("no timer fd can run on clock %v", clock))
}

// expire implements Timers.Expire for one clock, and sets when the goroutine
// of c calls it next.
//
// +checklocksexclude:c.timers.expireMu
// +checklocksexclude:c.timers.mu
func (c *clockTimers) expire() {
	c.timers.expireMu.Lock()
	defer c.timers.expireMu.Unlock()
	c.timers.mu.Lock()
	defer c.timers.mu.Unlock()
	if c.timers.paused {
		return
	}
	now := c.clock.Now()
	// Remove all timer fds that are due before any waiter is notified. Timer fds
	// that are armed with a time in the past from then on are left to the next
	// call, so that they cannot keep this one from returning.
	for len(c.armed) != 0 && !c.armed[0].next.After(now) {
		tfd := heap.Pop((*timerHeap)(&c.armed)).(*TimerFileDescription)
		tfd.expireLocked(now) // +checklocksforce: tfd.timers is c.timers.
		c.due = append(c.due, tfd)
	}
	c.timers.mu.Unlock()
	for _, tfd := range c.due {
		tfd.events.Notify(waiter.ReadableEvents)
	}
	clear(c.due)
	c.due = c.due[:0]
	c.timers.mu.Lock()
	if len(c.armed) == 0 {
		c.next.Store(noExpiration)
		return
	}
	next := c.armed[0].next
	c.next.Store(next.Nanoseconds())
	// Read the clock again: the notifications can take long.
	c.wakeLocked(c.clock.WallTimeUntil(next, c.clock.Now()))
}

// armLocked adds tfd, which is due at next, to c.armed, or moves it if it is
// already there.
//
// +checklocks:c.timers.mu
func (c *clockTimers) armLocked(tfd *TimerFileDescription, next, now ktime.Time) {
	tfd.next = next
	if tfd.index == notArmed {
		heap.Push((*timerHeap)(&c.armed), tfd)
	} else {
		heap.Fix((*timerHeap)(&c.armed), tfd.index)
	}
	// c.next may be too early, but not too late: see its comment.
	if ns := next.Nanoseconds(); ns < c.next.Load() {
		c.next.Store(ns)
	}
	// Always set the wakeup, also if tfd is not the first one: a change of
	// CLOCK_REALTIME, or a pause, can have made the previous wakeup useless.
	c.wakeLocked(c.clock.WallTimeUntil(c.armed[0].next, now))
}

// disarmLocked removes tfd from c.armed, if it is there. c.next and c.kicker
// may then be too early, which is harmless: the next call to expire corrects
// them.
//
// +checklocks:c.timers.mu
func (c *clockTimers) disarmLocked(tfd *TimerFileDescription) {
	if tfd.index != notArmed {
		heap.Remove((*timerHeap)(&c.armed), tfd.index)
	}
}

// +checklocksexclude:c.timers.mu
func (c *clockTimers) resume() {
	c.timers.mu.Lock()
	defer c.timers.mu.Unlock()
	if len(c.armed) != 0 {
		c.wakeLocked(0)
	}
}

// +checklocksexclude:c.timers.mu
func (c *clockTimers) stop() {
	c.timers.mu.Lock()
	defer c.timers.mu.Unlock()
	if c.kicker == nil {
		return
	}
	c.kicker.Stop()
	c.kicker = nil
	c.clock.EventUnregister(&c.entry)
	close(c.events)
}

// wakeLocked makes the goroutine of c call expire after d, and starts the
// goroutine if needed. It does nothing while c is paused.
//
// +checklocks:c.timers.mu
func (c *clockTimers) wakeLocked(d time.Duration) {
	if c.timers.paused {
		return
	}
	if c.kicker != nil {
		c.kicker.Reset(d)
		return
	}
	c.kicker = time.NewTimer(d)
	c.entry, c.events = waiter.NewChannelEntry(ktime.ClockEventSet | ktime.ClockEventRateIncrease)
	if err := c.clock.EventRegister(&c.entry); err != nil {
		panic(fmt.Sprintf("failed to register for events of clock %v: %v", c.clock, err))
	}
	go c.run(c.kicker.C, c.events) // S/R-SAFE: synchronized by Timers.Pause.
}

func (c *clockTimers) run(kicked <-chan time.Time, events <-chan struct{}) {
	for {
		select {
		case <-kicked:
		case _, ok := <-events:
			if !ok {
				return
			}
		}
		c.expire()
	}
}

// timerHeap implements heap.Interface for clockTimers.armed.
type timerHeap []*TimerFileDescription

// Len implements sort.Interface.Len.
func (h timerHeap) Len() int { return len(h) }

// Less implements sort.Interface.Less.
func (h timerHeap) Less(i, j int) bool { return h[i].next.Before(h[j].next) }

// Swap implements sort.Interface.Swap.
func (h timerHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index, h[j].index = i, j
}

// Push implements heap.Interface.Push.
func (h *timerHeap) Push(x any) {
	tfd := x.(*TimerFileDescription)
	tfd.index = len(*h)
	*h = append(*h, tfd)
}

// Pop implements heap.Interface.Pop.
func (h *timerHeap) Pop() any {
	last := len(*h) - 1
	tfd := (*h)[last]
	(*h)[last] = nil
	*h = (*h)[:last]
	tfd.index = notArmed
	return tfd
}
