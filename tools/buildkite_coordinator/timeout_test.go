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
	"errors"
	"math"
	"strconv"
	"testing"
	"time"
)

func TestJobTimeout(t *testing.T) {
	for _, tc := range []struct {
		name       string
		bkTimeout  time.Duration
		maxTimeout time.Duration
		want       time.Duration
	}{
		{"no Buildkite timeout", 0, defaultJobTimeout, defaultJobTimeout},
		{"negative Buildkite timeout", -time.Minute, defaultJobTimeout, defaultJobTimeout},
		{"no Buildkite timeout, larger maximum", 0, 8 * time.Hour, defaultJobTimeout},
		{"short Buildkite timeout", 5 * time.Minute, defaultJobTimeout, 5*time.Minute + setupGracePeriod},
		{"long Buildkite timeout, default maximum", 440 * time.Minute, defaultJobTimeout, defaultJobTimeout},
		{"long Buildkite timeout, larger maximum", 440 * time.Minute, 8 * time.Hour, 440*time.Minute + setupGracePeriod},
		{"Buildkite timeout over maximum", 10 * time.Hour, 8 * time.Hour, 8 * time.Hour},
		{"Buildkite timeout near overflow", math.MaxInt64 - time.Minute, 8 * time.Hour, 8 * time.Hour},
		{"maximum Buildkite timeout", math.MaxInt64, defaultJobTimeout, defaultJobTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := jobTimeout(tc.bkTimeout, tc.maxTimeout); got != tc.want {
				t.Errorf("jobTimeout(%v, %v) = %v, want %v", tc.bkTimeout, tc.maxTimeout, got, tc.want)
			}
		})
	}
}

func TestMaxJobTimeout(t *testing.T) {
	for _, tc := range []struct {
		trusted    bool
		configured time.Duration
		want       time.Duration
	}{
		{trusted: true, configured: defaultJobTimeout, want: defaultJobTimeout},
		{trusted: false, configured: defaultJobTimeout, want: defaultJobTimeout},
		{trusted: true, configured: 8 * time.Hour, want: 8 * time.Hour},
		{trusted: false, configured: 8 * time.Hour, want: defaultJobTimeout},
	} {
		if got := maxJobTimeout(tc.trusted, tc.configured); got != tc.want {
			t.Errorf("maxJobTimeout(%t, %v) = %v, want %v", tc.trusted, tc.configured, got, tc.want)
		}
	}
	// An untrusted job with a long Buildkite timeout still gets one hour.
	if got := jobTimeout(440*time.Minute, maxJobTimeout(false, 8*time.Hour)); got != defaultJobTimeout {
		t.Errorf("untrusted job timeout = %v, want %v", got, defaultJobTimeout)
	}
	if got, want := jobTimeout(440*time.Minute, maxJobTimeout(true, 8*time.Hour)), 440*time.Minute+setupGracePeriod; got != want {
		t.Errorf("trusted job timeout = %v, want %v", got, want)
	}
}

// TestJobExpiry checks that a job does not outlive its artifact token, even if
// the time between the issue of the token and the start of the job is long.
func TestJobExpiry(t *testing.T) {
	for _, tc := range []struct {
		name    string
		timeout time.Duration
		delay   time.Duration
		// want is relative to the issue of the token.
		want time.Duration
	}{
		{"short job", 30 * time.Minute, 5 * time.Minute, 35 * time.Minute},
		{"one-hour job", time.Hour, 0, time.Hour},
		{"one-hour job, delayed", time.Hour, 5 * time.Minute, time.Hour},
		{"long job, delay within the margin", 450 * time.Minute, bucketTokenLifetimeMargin / 2, 450*time.Minute + bucketTokenLifetimeMargin/2},
		{"long job, delay over the margin", 450 * time.Minute, 5 * time.Minute, 450*time.Minute + bucketTokenLifetimeMargin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, err := newTestBucketTokenController(&fakeMinter{}).GetToken(t.Context(), "p/", tc.timeout)
			if err != nil {
				t.Fatalf("GetToken failed: %v", err)
			}
			lifetime, err := bucketTokenLifetime(tc.timeout)
			if err != nil {
				t.Fatalf("bucketTokenLifetime(%v) failed: %v", tc.timeout, err)
			}
			issued := token.Expiry.Add(-lifetime)
			if got := jobExpiry(issued.Add(tc.delay), tc.timeout, token.Expiry).Sub(issued); got != tc.want {
				t.Errorf("job expires %v after its token was issued, want %v", got, tc.want)
			}
		})
	}
}

func TestParseBuildkiteTimeout(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want time.Duration // 0 means nil.
	}{
		{raw: "440", want: 440 * time.Minute},
		{raw: "1", want: time.Minute},
		{raw: "719", want: maxJobTimeoutLimit},
		{raw: "720", want: maxJobTimeoutLimit},
		// time.Duration(minutes) * time.Minute overflows from here.
		{raw: "153722868", want: maxJobTimeoutLimit},
		{raw: strconv.FormatInt(math.MaxInt64, 10), want: maxJobTimeoutLimit},
		{raw: "99999999999999999999"},
		{raw: "0"},
		{raw: "-5"},
		{raw: strconv.FormatInt(math.MinInt64, 10)},
		{raw: "1.5"},
		{raw: ""},
	} {
		got := parseBuildkiteTimeout(tc.raw)
		switch {
		case got == nil && tc.want != 0:
			t.Errorf("parseBuildkiteTimeout(%q) = nil, want %v", tc.raw, tc.want)
		case got != nil && *got != tc.want:
			t.Errorf("parseBuildkiteTimeout(%q) = %v, want %v", tc.raw, *got, tc.want)
		}
	}
}

// TestJobTimeoutNoOverflow checks that BUILDKITE_TIMEOUT values whose
// conversion to time.Duration, or sum with setupGracePeriod, overflows int64
// yield a job timeout in (0, maxTimeout]. 153722858 through 153722867 and
// 461168592 are examples where the sum used to be negative.
func TestJobTimeoutNoOverflow(t *testing.T) {
	var raws []string
	for minutes := int64(153722850); minutes <= 153722930; minutes++ {
		raws = append(raws, strconv.FormatInt(minutes, 10))
	}
	raws = append(raws, "461168592", "768614327", "1076060061")
	raws = append(raws, strconv.FormatInt(math.MaxInt64, 10), strconv.FormatInt(math.MaxInt64/int64(time.Minute), 10))
	for _, maxTimeout := range []time.Duration{defaultJobTimeout, 450 * time.Minute, maxJobTimeoutLimit} {
		for _, raw := range raws {
			var bkTimeout time.Duration
			if d := parseBuildkiteTimeout(raw); d != nil {
				bkTimeout = *d
			}
			if got := jobTimeout(bkTimeout, maxTimeout); got <= 0 || got > maxTimeout {
				t.Errorf("BUILDKITE_TIMEOUT=%s, maximum %v: job timeout %v is not in (0, %v]", raw, maxTimeout, got, maxTimeout)
			}
		}
	}
}

func TestFetchJobTimeout(t *testing.T) {
	ctx := context.Background()
	errFetch := errors.New("fetch failed")
	d := func(x time.Duration) *time.Duration { return &x }
	for _, tc := range []struct {
		name      string
		results   []*time.Duration // nil entries after failures mean "no timeout".
		failures  int              // Number of leading failed attempts.
		want      time.Duration
		wantErr   bool
		wantCalls int
	}{
		{name: "no timeout", results: []*time.Duration{nil}, want: 0, wantCalls: 1},
		{name: "timeout", results: []*time.Duration{d(440 * time.Minute)}, want: 440 * time.Minute, wantCalls: 1},
		{name: "transient failure", failures: 2, results: []*time.Duration{d(440 * time.Minute)}, want: 440 * time.Minute, wantCalls: 3},
		{name: "persistent failure", failures: jobTimeoutFetchAttempts, wantErr: true, wantCalls: jobTimeoutFetchAttempts},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			got, err := fetchJobTimeout(ctx, func(ctx context.Context) (*time.Duration, error) {
				calls++
				if _, ok := ctx.Deadline(); !ok {
					t.Errorf("fetch has no deadline")
				}
				if calls <= tc.failures {
					return nil, errFetch
				}
				return tc.results[calls-tc.failures-1], nil
			})
			if gotErr := err != nil; gotErr != tc.wantErr || got != tc.want || calls != tc.wantCalls {
				t.Errorf("fetchJobTimeout() = %v, %v after %d calls; want %v, error: %t after %d calls", got, err, calls, tc.want, tc.wantErr, tc.wantCalls)
			}
		})
	}

	// A cancelled context stops the retries.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	calls := 0
	if _, err := fetchJobTimeout(cancelled, func(context.Context) (*time.Duration, error) {
		calls++
		return nil, errFetch
	}); err == nil || calls != 1 {
		t.Errorf("fetchJobTimeout() with a cancelled context = %v after %d calls, want error after 1", err, calls)
	}
}
