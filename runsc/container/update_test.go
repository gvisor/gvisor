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

package container

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/sandbox"
)

// The host cgroup is updated before the RPC, so the saved spec must match it
// even when the RPC fails, or a later update writes the old limit back.
func TestUpdateSavesResourcesWhenRPCFails(t *testing.T) {
	conf := testutil.TestConfig(t)
	cgDir := t.TempDir()
	memoryMax := filepath.Join(cgDir, "memory.max")
	for name, v := range map[string]string{"cpu.max": "max 100000", "memory.max": "536870912"} {
		if err := os.WriteFile(filepath.Join(cgDir, name), []byte(v), 0644); err != nil {
			t.Fatal(err)
		}
	}
	var cg cgroup.CgroupJSON
	cgJSON := fmt.Sprintf(`{"cgroupv2": {"mountpoint": %q, "path": "/", "controllers": ["cpu", "cpuset", "io", "memory", "pids", "hugetlb"], "own": [%q]}}`, cgDir, cgDir)
	if err := json.Unmarshal([]byte(cgJSON), &cg); err != nil {
		t.Fatal(err)
	}
	cm := &containerManager{err: errors.New("sentry unavailable")}
	sbID := testutil.RandomContainerID()
	memRes := func(limit int64) *specs.LinuxResources {
		return &specs.LinuxResources{Memory: &specs.LinuxMemory{Limit: &limit}}
	}
	root := &Container{
		ID:      sbID,
		Spec:    &specs.Spec{Linux: &specs.Linux{Resources: memRes(512 << 20)}},
		Status:  Running,
		Sandbox: &sandbox.Sandbox{ID: sbID, CgroupJSON: cg, ControlSocketPath: startFakeSentry(t, cm)},
		Saver:   StateFile{RootDir: t.TempDir(), ID: FullID{SandboxID: sbID, ContainerID: sbID}},

		allowWrite: true,
	}
	if err := root.Saver.lock(); err != nil {
		t.Fatal(err)
	}
	if err := root.saveLocked(); err != nil {
		t.Fatal(err)
	}
	root.Saver.unlock()

	if err := root.Update(conf, memRes(768<<20)); err == nil {
		t.Fatalf("Update() succeeded, want the RPC error")
	}
	b, err := os.ReadFile(memoryMax)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.TrimSpace(string(b)), "805306368"; got != want {
		t.Errorf("memory.max = %q, want %q", got, want)
	}
	saved, err := Load(root.Saver.RootDir, root.Saver.ID, LoadOpts{Exact: true, SkipCheck: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := saved.Spec.Linux.Resources.Memory; got == nil || got.Limit == nil || *got.Limit != 768<<20 {
		t.Errorf("saved memory resources = %+v, want limit %d", got, 768<<20)
	}
}
