// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package fragmentation

import (
	"bytes"
	"context"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type restoreClock struct {
	now   time.Duration
	ready bool
	timer *restoreTimer
}

var _ tcpip.Clock = (*restoreClock)(nil)

func (*restoreClock) StateTypeName() string {
	return "gvisor.dev/gvisor/pkg/tcpip/network/internal/fragmentation.restoreClock"
}

func (*restoreClock) StateFields() []string {
	return []string{"now"}
}

func (c *restoreClock) StateSave(s state.Sink) {
	s.Save(0, &c.now)
}

func (c *restoreClock) StateLoad(_ context.Context, s state.Source) {
	s.Load(0, &c.now)
}

func (c *restoreClock) Now() time.Time {
	if !c.ready {
		panic("clock read before restore setup")
	}
	return time.Unix(0, int64(c.now))
}

func (c *restoreClock) NowMonotonic() tcpip.MonotonicTime {
	return tcpip.MonotonicTime{}.Add(c.Now().Sub(time.Unix(0, 0)))
}

func (c *restoreClock) AfterFunc(d time.Duration, fn func()) tcpip.Timer {
	if !c.ready {
		panic("timer scheduled before restore setup")
	}
	t := &restoreTimer{
		clock:    c,
		deadline: c.now + d,
		fn:       fn,
		active:   true,
	}
	c.timer = t
	return t
}

// takeDueTimer marks the timer as fired and lets the caller decide when to
// dispatch its callback, including after the job has been canceled.
func (c *restoreClock) takeDueTimer() func() {
	t := c.timer
	if t == nil || !t.active || t.deadline > c.now {
		return nil
	}
	t.active = false
	return t.fn
}

func (c *restoreClock) runDueTimer(t *testing.T) {
	t.Helper()
	fn := c.takeDueTimer()
	if fn == nil {
		t.Fatalf("no release timer due at %s", c.now)
	}
	fn()
}

type restoreTimer struct {
	clock    *restoreClock
	deadline time.Duration
	fn       func()
	active   bool
}

var _ tcpip.Timer = (*restoreTimer)(nil)

func (t *restoreTimer) Stop() bool {
	wasActive := t.active
	t.active = false
	return wasActive
}

func (t *restoreTimer) Reset(d time.Duration) {
	t.deadline = t.clock.now + d
	t.active = true
	t.clock.timer = t
}

func init() {
	state.Register((*restoreClock)(nil))
}

type countingTimeoutHandler struct {
	notifications int
}

func (h *countingTimeoutHandler) OnReassemblyTimeout(*stack.PacketBuffer) {
	h.notifications++
}

func processFirstFragment(t *testing.T, f *Fragmentation, id FragmentID) {
	t.Helper()
	p := pkt(1, "x")
	defer p.DecRef()
	out, _, done, err := f.Process(id, 0, 0, true, 17, p)
	if out != nil {
		out.DecRef()
		t.Fatal("Process returned a packet; want nil")
	}
	if done || err != nil {
		t.Fatalf("Process returned done=%t, err=%v; want false, nil", done, err)
	}
}

func roundTripFragmentation(t *testing.T, f *Fragmentation) (*Fragmentation, *restoreClock) {
	t.Helper()
	var saved bytes.Buffer
	ctx := context.Background()
	if _, err := state.Save(ctx, &saved, f); err != nil {
		t.Fatalf("state.Save: %v", err)
	}

	loaded := new(Fragmentation)
	if _, err := state.Load(ctx, &saved, loaded); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	t.Cleanup(loaded.Release)

	loadedClock, ok := loaded.clock.(*restoreClock)
	if !ok {
		t.Fatalf("loaded.clock has type %T, want *restoreClock", loaded.clock)
	}
	if loadedClock.timer != nil {
		t.Fatal("release timer scheduled during state.Load")
	}
	return loaded, loadedClock
}

func hasReassembly(f *Fragmentation, id FragmentID) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.reassemblers[id]
	return ok
}

func TestFragmentationReleaseJobAfterLoad(t *testing.T) {
	const (
		start     = 7 * time.Second
		timeout   = time.Second
		ageAtSave = 250 * time.Millisecond
		deadline  = start + timeout
	)
	id := FragmentID{ID: 1}
	for _, tc := range []struct {
		name         string
		clockAdvance time.Duration
	}{
		{name: "remaining time"},
		{name: "already expired", clockAdvance: timeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := &restoreClock{now: start, ready: true}
			f := NewFragmentation(minBlockSize, HighFragThreshold, LowFragThreshold, timeout, clock, nil)
			defer f.Release()
			processFirstFragment(t, f, id)
			clock.now += ageAtSave
			loaded, loadedClock := roundTripFragmentation(t, f)
			handler := new(countingTimeoutHandler)
			loaded.timeoutHandler = handler
			if !hasReassembly(loaded, id) {
				t.Fatal("reassembly was removed before restart")
			}

			loadedClock.now += tc.clockAdvance
			loadedClock.ready = true
			loaded.RestartReleaseJob()
			if tc.clockAdvance == 0 {
				// A fresh timeout would expire at deadline + ageAtSave.
				loadedClock.now = deadline - 1
				if loadedClock.takeDueTimer() != nil || !hasReassembly(loaded, id) || handler.notifications != 0 {
					t.Fatal("reassembly expired before its original deadline")
				}
				loadedClock.now = deadline
				loadedClock.runDueTimer(t)
			} else if loadedClock.timer != nil {
				t.Fatal("restart scheduled a timer for an already expired reassembly")
			}
			if hasReassembly(loaded, id) || handler.notifications != 1 {
				t.Fatalf("want reassembly removed and one timeout notification, got %d notifications", handler.notifications)
			}
			loaded.RestartReleaseJob()
			if handler.notifications != 1 {
				t.Errorf("after second restart got %d notifications, want 1", handler.notifications)
			}
		})
	}
}

func TestFragmentationFirstProcessAfterLoad(t *testing.T) {
	const timeout = time.Second
	f := NewFragmentation(minBlockSize, HighFragThreshold, LowFragThreshold, timeout, &restoreClock{ready: true}, nil)
	defer f.Release()
	loaded, clock := roundTripFragmentation(t, f)
	clock.ready = true
	loaded.RestartReleaseJob()
	if clock.timer != nil {
		t.Fatal("restart scheduled a timer for an empty checkpoint")
	}
	id := FragmentID{ID: 1}
	processFirstFragment(t, loaded, id)
	clock.now = timeout
	clock.runDueTimer(t)
	if hasReassembly(loaded, id) {
		t.Error("first reassembly after restore did not expire")
	}
}

func TestFragmentationRestartCancelsReleaseTimer(t *testing.T) {
	const timeout = time.Second
	const spacing = 250 * time.Millisecond
	f := NewFragmentation(minBlockSize, HighFragThreshold, LowFragThreshold, timeout, &restoreClock{ready: true}, nil)
	defer f.Release()
	loaded, clock := roundTripFragmentation(t, f)
	clock.ready = true
	processFirstFragment(t, loaded, FragmentID{ID: 1})
	oldTimer := clock.timer
	if oldTimer == nil || !oldTimer.active {
		t.Fatal("Process did not schedule the release timer")
	}
	clock.now = spacing
	id := FragmentID{ID: 2}
	processFirstFragment(t, loaded, id)

	loaded.RestartReleaseJob()
	if oldTimer.active || clock.timer == oldTimer || clock.timer == nil || !clock.timer.active {
		t.Fatal("restart did not replace the active release timer")
	}

	clock.now = timeout
	pending := clock.takeDueTimer()
	if pending == nil {
		t.Fatal("expected the first reassembly's timer to be due")
	}
	loaded.RestartReleaseJob()
	newTimer := clock.timer
	// The timer has fired and Stop returns false, but the Job callback has not
	// yet acquired f.mu. It must return without scheduling another instance.
	pending()
	if newTimer == nil || !newTimer.active || clock.timer != newTimer {
		t.Fatal("stale callback scheduled another release timer")
	}
	clock.now = timeout + spacing
	clock.runDueTimer(t)
	if hasReassembly(loaded, id) || clock.timer.active {
		t.Error("remaining reassembly and its timer must be gone")
	}
}
