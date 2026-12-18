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

package hostsettings

import (
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"

	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

func TestShmemEnabledDelta(t *testing.T) {
	for _, tc := range []struct {
		name            string
		tpuProxyEnabled bool
		current         string
		wantNewValue    string
	}{
		{
			name:            "non-tpu never upgrades to advise",
			tpuProxyEnabled: false,
			current:         "always within_size advise [never] deny force",
			wantNewValue:    "advise",
		},
		{
			name:            "non-tpu advise is optimal",
			tpuProxyEnabled: false,
			current:         "always within_size [advise] never deny force",
			wantNewValue:    "",
		},
		{
			name:            "non-tpu within_size is optimal",
			tpuProxyEnabled: false,
			current:         "always [within_size] advise never deny force",
			wantNewValue:    "",
		},
		{
			name:            "non-tpu always is optimal",
			tpuProxyEnabled: false,
			current:         "[always] within_size advise never deny force",
			wantNewValue:    "",
		},
		{
			name:            "non-tpu deny is left unchanged",
			tpuProxyEnabled: false,
			current:         "always within_size advise never [deny] force",
			wantNewValue:    "",
		},
		{
			name:            "tpu never upgrades to always",
			tpuProxyEnabled: true,
			current:         "always within_size advise [never] deny force",
			wantNewValue:    "always",
		},
		{
			name:            "tpu advise upgrades to always",
			tpuProxyEnabled: true,
			current:         "always within_size [advise] never deny force",
			wantNewValue:    "always",
		},
		{
			name:            "tpu within_size upgrades to always",
			tpuProxyEnabled: true,
			current:         "always [within_size] advise never deny force",
			wantNewValue:    "always",
		},
		{
			name:            "tpu always is optimal",
			tpuProxyEnabled: true,
			current:         "[always] within_size advise never deny force",
			wantNewValue:    "",
		},
		{
			name:            "tpu force is optimal",
			tpuProxyEnabled: true,
			current:         "always within_size advise never deny [force]",
			wantNewValue:    "",
		},
		{
			name:            "tpu deny is left unchanged",
			tpuProxyEnabled: true,
			current:         "always within_size advise never [deny] force",
			wantNewValue:    "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotValue, mandatory, err := shmemEnabledDelta(tc.tpuProxyEnabled, tc.current)
			if err != nil {
				t.Fatalf("shmemEnabledDelta(%t, %q) unexpected error: %v", tc.tpuProxyEnabled, tc.current, err)
			}
			if mandatory {
				t.Errorf("shmemEnabledDelta(%t, %q) mandatory = true, want false", tc.tpuProxyEnabled, tc.current)
			}
			if gotValue != tc.wantNewValue {
				t.Errorf("shmemEnabledDelta(%t, %q) = %q, want %q", tc.tpuProxyEnabled, tc.current, gotValue, tc.wantNewValue)
			}
		})
	}
}

func TestIsTPUProxyEnabled(t *testing.T) {
	for _, tc := range []struct {
		name string
		conf *config.Config
		spec *specs.Spec
		want bool
	}{
		{
			name: "nil spec and flag false",
			conf: &config.Config{},
			spec: nil,
			want: false,
		},
		{
			name: "flag true with nil spec",
			conf: &config.Config{TPUProxy: true},
			spec: nil,
			want: true,
		},
		{
			name: "annotation true",
			conf: &config.Config{},
			spec: &specs.Spec{
				Annotations: map[string]string{
					specutils.AnnotationTPU: "true",
				},
			},
			want: true,
		},
		{
			name: "vfio device in spec",
			conf: &config.Config{},
			spec: &specs.Spec{
				Linux: &specs.Linux{
					Devices: []specs.LinuxDevice{{Path: "/dev/vfio/0"}},
				},
			},
			want: true,
		},
		{
			name: "non-tpu spec",
			conf: &config.Config{},
			spec: &specs.Spec{},
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isTPUProxyEnabled(tc.conf, tc.spec); got != tc.want {
				t.Errorf("isTPUProxyEnabled() = %t, want %t", got, tc.want)
			}
		})
	}
}
