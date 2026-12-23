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

package ktime

import (
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/atomicbitops"
)

// testSampledClock is a SampledClock whose time the test sets.
type testSampledClock struct {
	WallRateClock
	NoClockEvents
	now atomicbitops.Int64
}

func (c *testSampledClock) Now() Time {
	return FromNanoseconds(c.now.Load())
}

func (c *testSampledClock) NewTimer(l Listener) Timer {
	return NewSampledTimer(c, l)
}

// testListener counts expirations.
type testListener struct {
	exp atomicbitops.Uint64
}

func (l *testListener) NotifyTimer(exp uint64) {
	l.exp.Add(exp)
}

func TestSampledTimerUpdate(t *testing.T) {
	c := &testSampledClock{}
	l := &testListener{}
	timer := NewSampledTimer(c, l)
	defer timer.Destroy()
	timer.Set(Setting{Enabled: true, Next: FromNanoseconds(int64(time.Hour))}, nil)
	for _, test := range []struct {
		name string
		now  time.Duration
		want uint64
	}{
		{
			name: "before the expiration",
			now:  time.Hour - 1,
			want: 0,
		},
		{
			name: "at the expiration",
			now:  time.Hour,
			want: 1,
		},
		{
			name: "after the expiration",
			now:  2 * time.Hour,
			want: 1,
		},
	} {
		c.now.Store(int64(test.now))
		timer.Update()
		if got := l.exp.Load(); got != test.want {
			t.Errorf("%s: got %d expirations, want %d", test.name, got, test.want)
		}
	}
}

func TestSampledTimerUpdateNotResumed(t *testing.T) {
	c := &testSampledClock{}
	l := &testListener{}
	c.now.Store(int64(time.Hour))
	// This is the state of a SampledTimer that was not paused during save.
	timer := SampledTimer{
		clock:    c,
		listener: l,
		setting:  Setting{Enabled: true, Next: FromNanoseconds(int64(time.Hour))},
	}
	timer.Update()
	if got := l.exp.Load(); got != 0 {
		t.Errorf("got %d expirations, want 0", got)
	}
}

// lockCheckClock is a SampledClock that records whether its time was read
// without timer.mu locked.
type lockCheckClock struct {
	testSampledClock
	timer    atomic.Pointer[SampledTimer]
	unlocked atomicbitops.Bool
}

func (c *lockCheckClock) Now() Time {
	// timer is nil until NewSampledTimer returns, but the timer's goroutine
	// can already be running.
	if timer := c.timer.Load(); timer != nil {
		// With the checklocks build tag, a mutex panics if the goroutine that
		// holds it tries to lock it, so try from another goroutine.
		done := make(chan struct{})
		go func() {
			defer close(done)
			if timer.mu.TryLock() {
				timer.mu.Unlock()
				c.unlocked.Store(true)
			}
		}()
		<-done
	}
	return c.testSampledClock.Now()
}

// A time read before the timer is locked can be older than the one that a
// concurrent call used to set the timer's next wakeup.
func TestSampledTimerReadsClockLocked(t *testing.T) {
	setting := Setting{Enabled: true, Next: FromNanoseconds(int64(time.Hour))}
	for _, test := range []struct {
		name string
		call func(*SampledTimer, SampledClock)
	}{
		{
			name: "Get",
			call: func(timer *SampledTimer, _ SampledClock) { timer.Get() },
		},
		{
			name: "Set",
			call: func(timer *SampledTimer, _ SampledClock) { timer.Set(setting, nil) },
		},
		{
			name: "SetClock",
			call: func(timer *SampledTimer, c SampledClock) { timer.SetClock(c, setting) },
		},
		{
			name: "SetWithClock",
			call: func(timer *SampledTimer, c SampledClock) { timer.SetWithClock(c, setting, nil) },
		},
		{
			name: "Update",
			call: func(timer *SampledTimer, _ SampledClock) { timer.Update() },
		},
		{
			name: "tick",
			call: func(timer *SampledTimer, _ SampledClock) { timer.tick() },
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := &lockCheckClock{}
			timer := NewSampledTimer(c, &testListener{})
			defer timer.Destroy()
			timer.Set(setting, nil)
			c.timer.Store(timer)
			test.call(timer, c)
			if c.unlocked.Load() {
				t.Error("the clock was read without the timer locked")
			}
		})
	}
}
