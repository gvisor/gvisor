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
	"math"
	"path/filepath"
	"testing"

	controlserver "gvisor.dev/gvisor/pkg/control/server"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/cgroup"
)

type memoryLimitCgroup struct {
	cgroup.Cgroup
	limit uint64
	err   error
}

func (c *memoryLimitCgroup) MemoryLimit() (uint64, error) {
	return c.limit, c.err
}

func TestCgroupTotalMemory(t *testing.T) {
	const hostMem = uint64(16) << 30
	for _, test := range []struct {
		name    string
		cg      *memoryLimitCgroup
		want    uint64
		wantErr bool
	}{
		{name: "limit below host memory", cg: &memoryLimitCgroup{limit: 2 << 30}, want: 2 << 30},
		{name: "limit above host memory", cg: &memoryLimitCgroup{limit: 32 << 30}, want: hostMem},
		{name: "unlimited", cg: &memoryLimitCgroup{limit: math.MaxUint64}, want: hostMem},
		{name: "read error", cg: &memoryLimitCgroup{err: errors.New("no memory controller")}, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := cgroupTotalMemory(test.cg, hostMem)
			if (err != nil) != test.wantErr {
				t.Fatalf("cgroupTotalMemory() = %v, want error %t", err, test.wantErr)
			}
			if got != test.want {
				t.Errorf("cgroupTotalMemory() = %d, want %d", got, test.want)
			}
		})
	}
}

func (cm *containerManager) RaiseTotalMemory(args *sentryapi.RaiseTotalMemoryArgs, _ *struct{}) error {
	return cm.raiseTotalMemory(args)
}

func TestUpdateTotalMemory(t *testing.T) {
	for _, test := range []struct {
		name      string
		cg        cgroup.Cgroup
		rpcErr    error
		noMethod  bool
		wantCall  bool
		wantError bool
	}{
		{name: "raised", cg: &memoryLimitCgroup{limit: 2 << 20}, wantCall: true},
		{name: "rpc failure", cg: &memoryLimitCgroup{limit: 2 << 20}, rpcErr: errors.New("sentry unavailable"), wantCall: true, wantError: true},
		{name: "cgroup read failure", cg: &memoryLimitCgroup{err: errors.New("no memory controller")}, wantError: true},
		{name: "no sandbox cgroup"},
		// A sandbox started by an older runsc.
		{name: "sentry without the rpc", cg: &memoryLimitCgroup{limit: 2 << 20}, noMethod: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			socketPath := filepath.Join(t.TempDir(), "control.sock")
			server, err := controlserver.Create(socketPath)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { server.Stop(0) })
			var got *sentryapi.RaiseTotalMemoryArgs
			if !test.noMethod {
				server.Register(&containerManager{raiseTotalMemory: func(args *sentryapi.RaiseTotalMemoryArgs) error {
					got = args
					return test.rpcErr
				}})
			}
			server.StartServing()

			s := &Sandbox{ControlSocketPath: socketPath}
			s.CgroupJSON.Cgroup = test.cg
			if err := s.UpdateTotalMemory(); (err != nil) != test.wantError {
				t.Errorf("UpdateTotalMemory() = %v, want error %t", err, test.wantError)
			}
			if (got != nil) != test.wantCall {
				t.Fatalf("RaiseTotalMemory called = %t, want %t", got != nil, test.wantCall)
			}
			if got != nil && got.TotalMem != 2<<20 {
				t.Errorf("RaiseTotalMemory total = %d, want %d", got.TotalMem, 2<<20)
			}
		})
	}
}
