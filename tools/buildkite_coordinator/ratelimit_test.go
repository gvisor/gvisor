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

package main

import (
	"context"
	"testing"
	"time"
)

// TestAccountForTimeRejectsNonPositive checks that non-positive durations are
// rejected before Firestore is used, so the client may be nil.
func TestAccountForTimeRejectsNonPositive(t *testing.T) {
	ctx := context.Background()
	r := &RateLimitController{}
	for _, d := range []time.Duration{0, -time.Nanosecond, -153722858 * time.Minute} {
		if ok, _, _, err := r.AccountForTime(ctx, 1, time.Now(), d); err == nil || ok {
			t.Errorf("AccountForTime(%v) = %t, %v; want false, error", d, ok, err)
		}
		if err := r.UnaccountForTime(ctx, 1, time.Now(), d); err == nil {
			t.Errorf("UnaccountForTime(%v) succeeded, want error", d)
		}
	}
}

func TestUnusedMinutes(t *testing.T) {
	for _, timeout := range []time.Duration{time.Second, 15 * time.Minute, defaultJobTimeout, 450 * time.Minute, maxJobTimeoutLimit} {
		charged := toMinutes(timeout)
		for _, elapsed := range []time.Duration{-time.Minute, 0, time.Nanosecond, 30 * time.Second, time.Minute, time.Minute + time.Nanosecond, timeout / 2, timeout, timeout + time.Hour} {
			got := unusedMinutes(timeout, elapsed)
			if got < 0 || got > charged {
				t.Errorf("unusedMinutes(%v, %v) = %d, want in [0, %d]", timeout, elapsed, got, charged)
			}
			if elapsed >= timeout && got != 0 {
				t.Errorf("unusedMinutes(%v, %v) = %d, want 0", timeout, elapsed, got)
			}
		}
	}
	if got := unusedMinutes(time.Hour, 0); got != 60 {
		t.Errorf("unusedMinutes(1h, 0) = %d, want 60", got)
	}
	if got := unusedMinutes(time.Hour, 90*time.Second); got != 58 {
		t.Errorf("unusedMinutes(1h, 90s) = %d, want 58", got)
	}
}
