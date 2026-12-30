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

package sandbox

import (
	"errors"
	"path/filepath"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	controlserver "gvisor.dev/gvisor/pkg/control/server"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/config"
)

func (cm *containerManager) RaiseCPUCount(args *sentryapi.RaiseCPUCountArgs, _ *struct{}) error {
	return cm.raiseCPUCount(args)
}

func TestUpdateCPUCount(t *testing.T) {
	quota, period := int64(300000), uint64(100000)
	for _, test := range []struct {
		name      string
		cg        cgroup.Cgroup
		limits    *CPULimits
		rpcErr    error
		want      *sentryapi.RaiseCPUCountArgs
		wantError bool
		noMethod  bool
	}{
		{
			name: "pod cgroup quota",
			cg:   &fakeCgroup{numCPU: 32, cpuQuota: 500000, cpuPeriod: 100000},
			want: &sentryapi.RaiseCPUCountArgs{NumCPU: 5, CPUQuota: 500000, CPUPeriod: 100000},
		},
		{
			name: "unlimited cgroup uses the cpuset",
			cg:   &fakeCgroup{numCPU: 8, cpuQuota: -1, cpuPeriod: 100000},
			want: &sentryapi.RaiseCPUCountArgs{NumCPU: 8, CPUQuota: -1, CPUPeriod: 100000},
		},
		{
			// The sandbox cgroup holds the lifecycle limit, not the application's.
			name:   "application limit over the cgroup's",
			cg:     &fakeCgroup{numCPU: 32, cpuQuota: 1600000, cpuPeriod: 100000},
			limits: &CPULimits{App: specs.LinuxCPU{Quota: &quota, Period: &period}},
			want:   &sentryapi.RaiseCPUCountArgs{NumCPU: 3, CPUQuota: 300000, CPUPeriod: 100000},
		},
		{
			name:      "rpc failure",
			cg:        &fakeCgroup{numCPU: 32, cpuQuota: 500000, cpuPeriod: 100000},
			rpcErr:    errors.New("sentry unavailable"),
			want:      &sentryapi.RaiseCPUCountArgs{NumCPU: 5, CPUQuota: 500000, CPUPeriod: 100000},
			wantError: true,
		},
		{
			name:      "cgroup read failure",
			cg:        &fakeCgroup{numCPU: 32, cpuQuotaErr: errors.New("no cpu controller")},
			wantError: true,
		},
		{
			name: "no sandbox cgroup",
		},
		{
			// A sandbox started by an older runsc.
			name:     "sentry without the rpc",
			cg:       &fakeCgroup{numCPU: 32, cpuQuota: 500000, cpuPeriod: 100000},
			noMethod: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			socketPath := filepath.Join(t.TempDir(), "control.sock")
			server, err := controlserver.Create(socketPath)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { server.Stop(0) })
			var got *sentryapi.RaiseCPUCountArgs
			if !test.noMethod {
				server.Register(&containerManager{raiseCPUCount: func(args *sentryapi.RaiseCPUCountArgs) error {
					got = args
					return test.rpcErr
				}})
			}
			server.StartServing()

			s := &Sandbox{ControlSocketPath: socketPath, CPULimits: test.limits}
			s.CgroupJSON.Cgroup = test.cg
			conf := &config.Config{CPUNumFromQuota: true}
			if err := s.UpdateCPUCount(conf); (err != nil) != test.wantError {
				t.Errorf("UpdateCPUCount() = %v, want error %t", err, test.wantError)
			}
			switch {
			case test.want == nil && got != nil:
				t.Errorf("RaiseCPUCount called with %+v, want no call", *got)
			case test.want != nil && got == nil:
				t.Errorf("RaiseCPUCount not called, want %+v", *test.want)
			case test.want != nil && *got != *test.want:
				t.Errorf("RaiseCPUCount args = %+v, want %+v", *got, *test.want)
			}
		})
	}
}
