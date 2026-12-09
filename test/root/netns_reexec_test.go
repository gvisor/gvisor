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

package root

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/container"
)

// TestStartWhileSandboxReexecs checks that a container starts when the start
// happens while the Sentry executes itself again.
//
// With directfs off, the Sentry drops all capabilities and then executes
// itself again, possibly from a thread other than its thread group leader.
// While a non-leader thread executes a new program, /proc/<pid>/ns/net of the
// process cannot be opened until the new program replaces the process. The
// test starts the container as soon as a Sentry thread has no capabilities,
// which is shortly before the Sentry executes itself again, or after. To make
// the window wide, it runs all Sentries on one CPU.
func TestStartWhileSandboxReexecs(t *testing.T) {
	if sync.RaceEnabled {
		t.Skip("The race detector build is dynamically linked and cannot re-exec in a minimal chroot")
	}
	stop := testutil.StartReaper()
	defer stop()

	// Use the last CPU that this process can use. The first CPU, often CPU 0,
	// usually has more other work, which makes the window less regular.
	var cpus, cpu unix.CPUSet
	if err := unix.SchedGetaffinity(0, &cpus); err != nil {
		t.Fatalf("Getting CPU affinity: %v", err)
	}
	last := len(cpus)*64 - 1
	for !cpus.IsSet(last) {
		last--
	}
	cpu.Set(last)

	conf := testutil.TestConfig(t)
	conf.DirectFS = false
	conf.Network = config.NetworkSandbox
	conf.TestOnlyAllowRunAsCurrentUserWithoutChroot = false

	// Only a small share of starts reach the window. Use enough starts that
	// the test reaches it reliably.
	const workers, startsPerWorker = 8, 25
	var wg sync.WaitGroup
	var failed atomic.Int32
	for range workers {
		wg.Go(func() {
			for range startsPerWorker {
				if err := startDuringReexec(*conf, &cpu); err != nil {
					t.Error(err)
					failed.Add(1)
				}
			}
		})
	}
	wg.Wait()
	if n := failed.Load(); n > 0 {
		t.Errorf("%d of %d container starts failed", n, workers*startsPerWorker)
	}
}

// startDuringReexec creates a root container with conf, runs its Sentry on
// cpu, and starts the container as soon as the Sentry drops its capabilities.
func startDuringReexec(conf config.Config, cpu *unix.CPUSet) error {
	spec := testutil.NewSpecWithArgs("/bin/true")
	_, bundleDir, cleanup, err := testutil.SetupContainer(spec, &conf)
	if err != nil {
		return fmt.Errorf("setting up container: %w", err)
	}
	defer cleanup()
	c, err := container.New(&conf, container.Args{
		ID:        testutil.RandomContainerID(),
		Spec:      spec,
		BundleDir: bundleDir,
	})
	if err != nil {
		return fmt.Errorf("creating container: %w", err)
	}
	defer c.Destroy()

	// Threads that the Sentry creates later inherit the CPU affinity. Errors
	// are ignored: a thread can exit at any time.
	pid := c.Sandbox.Getpid()
	tasks, _ := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	for _, task := range tasks {
		tid, _ := strconv.Atoi(task.Name())
		unix.SchedSetaffinity(tid, cpu)
	}
	// Poll without sleeping, so that the start happens as soon as possible.
	for start := time.Now(); !capsDropped(pid); {
		if time.Since(start) > 10*time.Second {
			return fmt.Errorf("sandbox process %d did not drop its capabilities", pid)
		}
	}

	if err := c.Start(&conf); err != nil {
		return fmt.Errorf("starting container: %w", err)
	}
	return nil
}

// capsDropped reports whether a thread of process pid has no effective
// capabilities. Errors are ignored: threads can exit at any time.
func capsDropped(pid int) bool {
	tasks, _ := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	for _, task := range tasks {
		status, _ := os.ReadFile(fmt.Sprintf("/proc/%d/task/%s/status", pid, task.Name()))
		if strings.Contains(string(status), "CapEff:\t0000000000000000\n") {
			return true
		}
	}
	return false
}
