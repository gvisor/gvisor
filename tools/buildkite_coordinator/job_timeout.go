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
	"errors"
	"strconv"
	"time"
)

const (
	// maxJobTimeout is the maximum time an instance is allowed to spend per job.
	// An instance will be killed if it exceeds the timeout.
	//
	// maxJobTimeout should be kept <= BucketTokenLifetime otherwise bucket tokens
	// may expire before the job is complete.
	maxJobTimeout = time.Hour

	// setupGracePeriod is the grace period added to a timeout specified by a
	// Buildkite job to account for agent setup, etc.
	setupGracePeriod = 10 * time.Minute
)

// jobTimeout returns the time an instance is allowed to spend on a job: its
// Buildkite timeout plus setupGracePeriod, but at most maxJobTimeout. If the job
// has no Buildkite timeout, it returns maxJobTimeout.
//
// buildkiteTimeout is the BUILDKITE_TIMEOUT of the job: a number of minutes, or
// "false" if the job has no timeout. It can be set by the PR author and should
// be treated as untrusted.
func jobTimeout(buildkiteTimeout string) time.Duration {
	// 16 bits of minutes, about 45 days, cannot overflow time.Duration. For a
	// larger number, ParseUint returns the largest 16-bit value and ErrRange.
	minutes, err := strconv.ParseUint(buildkiteTimeout, 10, 16)
	if (err != nil && !errors.Is(err, strconv.ErrRange)) || minutes == 0 {
		return maxJobTimeout
	}
	return min(time.Duration(minutes)*time.Minute+setupGracePeriod, maxJobTimeout)
}
