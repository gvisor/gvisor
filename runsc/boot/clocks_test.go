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

package boot

import (
	"fmt"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/sentry/time"
	"gvisor.dev/gvisor/runsc/config"
)

// TestNewClocksExplicitSource checks that newClocks uses an explicit
// --clock-source on every platform.
func TestNewClocksExplicitSource(t *testing.T) {
	for _, platform := range []string{"ptrace", "systrap", "kvm"} {
		for _, tc := range []struct {
			source config.ClockSource
			want   string
		}{
			{config.ClockSourceCounter, fmt.Sprintf("%T", &time.CalibratedClocks{})},
			{config.ClockSourceHost, fmt.Sprintf("%T", &time.HostClocks{})},
		} {
			conf := testConfig()
			conf.Platform = platform
			conf.ClockSource = tc.source
			if got := fmt.Sprintf("%T", newClocks(&specs.Spec{}, conf)); got != tc.want {
				t.Errorf("newClocks() with --platform=%s --clock-source=%v = %s, want %s", platform, tc.source, got, tc.want)
			}
		}
	}
}
