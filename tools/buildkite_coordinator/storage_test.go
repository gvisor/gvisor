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
	"testing"
	"time"

	"cloud.google.com/go/auth"
)

func TestBucketTokenLifetime(t *testing.T) {
	for _, tc := range []struct {
		minLifetime time.Duration
		want        time.Duration
		wantErr     bool
	}{
		{minLifetime: 0, want: BucketTokenLifetime},
		{minLifetime: 10 * time.Minute, want: BucketTokenLifetime},
		// Google Cloud allows tokens of BucketTokenLifetime without an
		// organization policy, so tokens for jobs of up to that long get no margin.
		{minLifetime: BucketTokenLifetime, want: BucketTokenLifetime},
		{minLifetime: BucketTokenLifetime + time.Second, want: BucketTokenLifetime + time.Second + bucketTokenLifetimeMargin},
		{minLifetime: 450 * time.Minute, want: 450*time.Minute + bucketTokenLifetimeMargin},
		{minLifetime: maxJobTimeoutLimit, want: maxBucketTokenLifetime},
		{minLifetime: maxJobTimeoutLimit + time.Second, wantErr: true},
	} {
		got, err := bucketTokenLifetime(tc.minLifetime)
		if gotErr := err != nil; gotErr != tc.wantErr || got != tc.want {
			t.Errorf("bucketTokenLifetime(%v) = %v, %v; want %v, error: %t", tc.minLifetime, got, err, tc.want, tc.wantErr)
		}
	}
}

// TestMaxJobTimeoutTokenLifetime checks that every accepted maximum job timeout
// yields artifact tokens that outlive the job.
func TestMaxJobTimeoutTokenLifetime(t *testing.T) {
	for _, s := range []string{"1h", "7h30m", "11h59m"} {
		configured, err := parseMaxJobTimeout(s)
		if err != nil {
			t.Fatalf("parseMaxJobTimeout(%q) failed: %v", s, err)
		}
		for _, trusted := range []bool{false, true} {
			for _, bkTimeout := range []time.Duration{0, time.Minute, 50 * time.Minute, 440 * time.Minute, 24 * time.Hour} {
				timeout := jobTimeout(bkTimeout, maxJobTimeout(trusted, configured))
				lifetime, err := bucketTokenLifetime(timeout)
				if err != nil {
					t.Errorf("max %v, trusted %t, Buildkite timeout %v: bucketTokenLifetime(%v) failed: %v", configured, trusted, bkTimeout, timeout, err)
				} else if lifetime < bucketTokenRemaining(timeout) {
					t.Errorf("max %v, trusted %t, Buildkite timeout %v: token lifetime %v is shorter than job timeout %v", configured, trusted, bkTimeout, lifetime, timeout)
				}
			}
		}
	}
}

func TestCheckBucketTokenExpiry(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name        string
		expiry      time.Time
		minLifetime time.Duration
		wantErr     bool
	}{
		{"exact", now.Add(450 * time.Minute), 450 * time.Minute, false},
		{"with margin, rounded down", now.Add(450*time.Minute + bucketTokenLifetimeMargin - time.Second), 450 * time.Minute, false},
		{"later", now.Add(2 * time.Hour), time.Hour, false},
		{"one second short", now.Add(450*time.Minute - time.Second), 450 * time.Minute, true},
		{"capped at one hour", now.Add(time.Hour), 450 * time.Minute, true},
		{"expired", now, time.Hour, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkBucketTokenExpiry(tc.expiry, now, tc.minLifetime)
			if gotErr := err != nil; gotErr != tc.wantErr {
				t.Errorf("checkBucketTokenExpiry(%v, %v, %v) = %v, want error: %t", tc.expiry, now, tc.minLifetime, err, tc.wantErr)
			}
		})
	}
}

// fakeMinter issues tokens that last as long as requested, or at most cap if
// cap is set.
type fakeMinter struct {
	calls int
	cap   time.Duration
	err   error
}

func (f *fakeMinter) mint(
	_ context.Context,
	_ string,
	lifetime time.Duration,
) (*auth.Token, error) {
	f.calls++
	if err := f.err; err != nil {
		return nil, err
	}
	if f.cap > 0 {
		lifetime = min(lifetime, f.cap)
	}
	return &auth.Token{Value: "new", Expiry: time.Now().Add(lifetime)}, nil
}

func newTestBucketTokenController(f *fakeMinter) *BucketTokenController {
	return &BucketTokenController{tokens: make(map[string]*auth.Token), mint: f.mint}
}

func TestGetTokenCache(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name        string
		cached      time.Duration // Remaining lifetime of the cached token, or 0 for none.
		minLifetime time.Duration
		wantReused  bool
	}{
		{"no cached token", 0, time.Hour, false},
		{"longer cached token", 2 * time.Hour, time.Hour, true},
		{"shorter cached token by one second", 3*time.Hour - time.Second, 3 * time.Hour, false},
		{"cached token inside the margin", 2*time.Hour + bucketTokenLifetimeMargin/2, 2 * time.Hour, false},
		{"cached token beyond the margin", 2*time.Hour + 2*bucketTokenLifetimeMargin, 2 * time.Hour, true},
		{"shorter cached token", 30 * time.Minute, time.Hour, false},
		{"shorter cached token, long job", 2 * time.Hour, 450 * time.Minute, false},
		{"expired cached token", -time.Minute, 10 * time.Minute, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeMinter{}
			b := newTestBucketTokenController(f)
			if tc.cached != 0 {
				b.mu.Lock()
				b.tokens["p/"] = &auth.Token{Value: "cached", Expiry: time.Now().Add(tc.cached)}
				b.mu.Unlock()
			}
			start := time.Now()
			token, err := b.GetToken(ctx, "p/", tc.minLifetime)
			if err != nil {
				t.Fatalf("GetToken failed: %v", err)
			}
			if reused := token.Value == "cached"; reused != tc.wantReused {
				t.Errorf("GetToken reused the cached token: %t, want %t", reused, tc.wantReused)
			}
			if want := start.Add(bucketTokenRemaining(tc.minLifetime)); token.Expiry.Before(want) {
				t.Errorf("GetToken returned a token that expires at %v, before %v", token.Expiry, want)
			}
			b.mu.Lock()
			cached := b.tokens["p/"]
			b.mu.Unlock()
			if cached != token {
				t.Errorf("GetToken did not cache the token it returned")
			}
		})
	}
}

func TestGetTokenTooShort(t *testing.T) {
	f := &fakeMinter{cap: time.Hour}
	b := newTestBucketTokenController(f)
	if _, err := b.GetToken(context.Background(), "p/", 450*time.Minute); err == nil {
		t.Errorf("GetToken succeeded with a token capped at %v", f.cap)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.tokens["p/"]; ok {
		t.Errorf("GetToken cached a token that expires too early")
	}
}

func TestCheckLifetime(t *testing.T) {
	ctx := context.Background()
	for _, lifetime := range []time.Duration{0, 10 * time.Minute, BucketTokenLifetime} {
		f := &fakeMinter{err: errors.New("unused")}
		if err := newTestBucketTokenController(f).CheckLifetime(ctx, lifetime); err != nil || f.calls != 0 {
			t.Errorf("CheckLifetime(%v) = %v with %d tokens, want nil with none", lifetime, err, f.calls)
		}
	}
	f := &fakeMinter{}
	if err := newTestBucketTokenController(f).CheckLifetime(ctx, 450*time.Minute); err != nil || f.calls != 1 {
		t.Errorf("CheckLifetime(%v) = %v with %d tokens, want nil with 1", 450*time.Minute, err, f.calls)
	}
	// A cancelled context stops the retries.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	f = &fakeMinter{cap: time.Hour}
	if err := newTestBucketTokenController(f).CheckLifetime(cancelled, 450*time.Minute); err == nil || f.calls != 1 {
		t.Errorf("CheckLifetime(%v) with tokens capped at %v = %v with %d tokens, want error with 1", 450*time.Minute, f.cap, err, f.calls)
	}
}
