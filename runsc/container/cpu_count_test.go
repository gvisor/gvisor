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
	"slices"
	"testing"

	"github.com/gofrs/flock"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/sandbox"
)

type cpuCountSandbox struct {
	rootDir string
	cpuMax  string
	cm      *containerManager
	root    *Container
	sub     *Container
}

// newCPUCountSandbox saves a running root container and returns it with a
// subcontainer whose sandbox copy has limits, as when it was created.
func newCPUCountSandbox(t *testing.T, conf *config.Config, limits *sandbox.CPULimits) *cpuCountSandbox {
	t.Helper()
	cgDir := t.TempDir()
	cpuMax := filepath.Join(cgDir, "cpu.max")
	if err := os.WriteFile(cpuMax, []byte("max 100000"), 0644); err != nil {
		t.Fatal(err)
	}
	var cg cgroup.CgroupJSON
	cgJSON := fmt.Sprintf(`{"cgroupv2": {"mountpoint": %q, "path": "/", "controllers": ["cpu", "cpuset", "io", "memory", "pids", "hugetlb"], "own": [%q]}}`, cgDir, cgDir)
	if err := json.Unmarshal([]byte(cgJSON), &cg); err != nil {
		t.Fatal(err)
	}
	cm := &containerManager{}
	socketPath := startFakeSentry(t, cm)
	rootDir := t.TempDir()
	sbID := testutil.RandomContainerID()
	newSandbox := func() *sandbox.Sandbox {
		return &sandbox.Sandbox{ID: sbID, CgroupJSON: cg, CPULimits: limits, ControlSocketPath: socketPath}
	}
	root := &Container{
		ID:      sbID,
		Spec:    &specs.Spec{Linux: &specs.Linux{Resources: &specs.LinuxResources{}}},
		Status:  Running,
		Sandbox: newSandbox(),
		Saver:   StateFile{RootDir: rootDir, ID: FullID{SandboxID: sbID, ContainerID: sbID}},

		allowWrite: true,
	}
	subID := testutil.RandomContainerID()
	sub := &Container{
		ID:      subID,
		Spec:    &specs.Spec{Linux: &specs.Linux{Resources: &specs.LinuxResources{}}},
		Status:  Running,
		Sandbox: newSandbox(),
		Saver:   StateFile{RootDir: rootDir, ID: FullID{SandboxID: sbID, ContainerID: subID}},

		allowWrite: true,
	}
	for _, c := range []*Container{root, sub} {
		if err := c.Saver.lock(); err != nil {
			t.Fatal(err)
		}
		if err := c.saveLocked(); err != nil {
			t.Fatal(err)
		}
		c.Saver.unlock()
	}
	return &cpuCountSandbox{rootDir: rootDir, cpuMax: cpuMax, cm: cm, root: root, sub: sub}
}

func cpuRes(quota int64) *specs.LinuxResources {
	return &specs.LinuxResources{CPU: &specs.LinuxCPU{Quota: &quota, Period: new(uint64(100000))}}
}

// A subcontainer created before the root container's update must send the
// updated application CPU budget, not its own stale copy.
func TestUpdateSubcontainerUsesRootCPULimits(t *testing.T) {
	conf := testutil.TestConfig(t)
	conf.CPUNumFromQuota = true
	if err := conf.SandboxLifecycleCPUPolicy.Set("max(4x,1000m)"); err != nil {
		t.Fatal(err)
	}
	sb := newCPUCountSandbox(t, conf, newCPULimits(conf, cpuRes(200000), false /* willRestore */))

	if err := sb.root.Update(conf, cpuRes(800000)); err != nil {
		t.Fatalf("root Update() failed: %v", err)
	}
	if err := sb.sub.Update(conf, cpuRes(100000)); err != nil {
		t.Fatalf("subcontainer Update() failed: %v", err)
	}
	if got, want := sb.cm.quotas(), []int64{800000, 800000}; !slices.Equal(got, want) {
		t.Errorf("RaiseCPUCount quotas = %v, want %v", got, want)
	}
}

// The root lock must be held from the budget read through the RPC, or a
// sibling update could slip in between them.
func TestUpdateSubcontainerHoldsRootLockAcrossRPC(t *testing.T) {
	conf := testutil.TestConfig(t)
	sb := newCPUCountSandbox(t, conf, nil /* limits */)
	rootLock := flock.New(sb.root.Saver.lockPath())
	// Set under sb.cm.mu, which RaiseCPUCount holds around onCall.
	var lockFree bool
	sb.cm.onCall = func() {
		locked, err := rootLock.TryLock()
		if err != nil {
			t.Errorf("TryLock(): %v", err)
			return
		}
		if locked {
			lockFree = true
			_ = rootLock.Unlock()
		}
	}

	if err := sb.sub.Update(conf, cpuRes(100000)); err != nil {
		t.Fatalf("subcontainer Update() failed: %v", err)
	}
	if got := sb.cm.quotas(); len(got) != 1 {
		t.Fatalf("RaiseCPUCount quotas = %v, want one call", got)
	}
	sb.cm.mu.Lock()
	defer sb.cm.mu.Unlock()
	if lockFree {
		t.Errorf("root container state lock was free during the RPC")
	}
}

func TestUpdateSubcontainerOfDeletedSandbox(t *testing.T) {
	conf := testutil.TestConfig(t)
	sb := newCPUCountSandbox(t, conf, nil /* limits */)
	if err := sb.root.Saver.Destroy(); err != nil {
		t.Fatal(err)
	}
	if err := sb.sub.Update(conf, cpuRes(100000)); err != nil {
		t.Fatalf("Update() failed: %v", err)
	}
	if got := sb.cm.quotas(); len(got) != 0 {
		t.Errorf("RaiseCPUCount called with quotas %v for a deleted sandbox", got)
	}
}

// The host cgroup is updated before the RPC, so the saved spec must match it
// even when the RPC fails.
func TestUpdateSavesResourcesWhenRPCFails(t *testing.T) {
	conf := testutil.TestConfig(t)
	sb := newCPUCountSandbox(t, conf, nil /* limits */)
	sb.cm.err = errors.New("sentry unavailable")

	if err := sb.root.Update(conf, cpuRes(300000)); err == nil {
		t.Fatalf("Update() succeeded, want the RPC error")
	}
	if got, want := readFile(t, sb.cpuMax), "300000 100000"; got != want {
		t.Errorf("cpu.max = %q, want %q", got, want)
	}
	saved, err := Load(sb.rootDir, sb.root.Saver.ID, LoadOpts{Exact: true, SkipCheck: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := saved.Spec.Linux.Resources.CPU; got == nil || got.Quota == nil || *got.Quota != 300000 {
		t.Errorf("saved CPU resources = %+v, want quota 300000", got)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
