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
	"os"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/fd"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/runsc/specutils"
)

func TestGoferMonitorNotArmedOnSetupFailure(t *testing.T) {
	l, stopGofer, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stopGofer)
	t.Cleanup(l.Destroy)

	// Fail after selecting a root transport, before handing it to a filesystem.
	tar, err := os.CreateTemp(t.TempDir(), "upper.tar")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tar.Close() })
	upper, err := fd.NewFromFile(tar)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { upper.Close() })
	l.root.goferMountConfs[0].Upper = specutils.NoOverlay
	l.root.rootfsUpperTarFD = upper

	drained := make(chan struct{})
	go func() {
		<-l.ctrl.manager.startResultChan
		close(drained)
	}()
	err = l.Run()
	<-drained
	if err == nil || !strings.Contains(err.Error(), "rootfs-upper-tar-fd is set when overlay is disabled") {
		t.Fatalf("Run: got %v, want rejection of upper tar without overlay", err)
	}
	l.mu.Lock()
	ep := l.processes[execID{cid: l.sandboxID}]
	armed := ep.goferMonitorCancel != nil
	l.mu.Unlock()
	if armed {
		t.Fatal("failed setup armed a loader gofer monitor")
	}
}

func TestGoferMonitorStopsOnLoaderDestroy(t *testing.T) {
	l, stopGofer, err := createLoader(testConfig(), testSpec())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stopGofer)
	var destroy sync.Once
	t.Cleanup(func() { destroy.Do(l.Destroy) })
	go func() { <-l.ctrl.manager.startResultChan }()
	if err := l.Run(); err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	canceled := l.processes[execID{cid: l.sandboxID}].goferMonitorCancel
	l.mu.Unlock()
	if canceled == nil {
		t.Fatal("no monitor after successful startup")
	}
	if status := l.WaitExit(); !status.Exited() || status.ExitStatus() != 0 {
		t.Fatalf("WaitExit: %v", status)
	}
	destroy.Do(l.Destroy)
	select {
	case <-canceled:
	default:
		t.Fatal("loader teardown left the gofer monitor armed")
	}
}

func TestGoferMonitorCancellationIdentityAndEarlyDisconnect(t *testing.T) {
	spec := testSpec()
	spec.Process.Args = []string{"/bin/sleep", "60"}
	l, stopGofer, err := createLoader(testConfig(), spec)
	if err != nil {
		t.Fatal(err)
	}
	var stopOnce sync.Once
	stop := func() { stopOnce.Do(stopGofer) }
	t.Cleanup(l.Destroy)
	t.Cleanup(stop)

	drained := make(chan struct{})
	go func() {
		<-l.ctrl.manager.startResultChan
		close(drained)
	}()
	err = l.Run()
	<-drained
	if err != nil {
		t.Fatal(err)
	}

	eid := execID{cid: l.sandboxID}
	l.mu.Lock()
	ep := l.processes[eid]
	disconnected, canceled := l.root.goferDisconnected, ep.goferMonitorCancel
	ep.cancelGoferMonitor()
	l.mu.Unlock()
	if disconnected == nil || canceled == nil {
		t.Fatal("running container has no gofer monitor")
	}
	l.goferMonitors.Wait()
	if !l.k.HasNonExitingContainerTasks(eid.cid) {
		t.Fatal("canceling the gofer monitor killed the live container")
	}

	stop()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	select {
	case <-disconnected:
	case <-deadline.C:
		t.Fatal("LISAFS watchdog did not publish disconnect")
	}
	if l.monitorGofer(eid, ep, disconnected, canceled) {
		t.Fatal("canceled monitor acted on a latched disconnect")
	}
	if l.monitorGofer(eid, &execProcess{tg: ep.tg}, disconnected, nil) {
		t.Fatal("monitor for a different record acted on the reused container ID")
	}
	if !l.k.HasNonExitingContainerTasks(eid.cid) {
		t.Fatal("canceled or stale monitor killed the live container")
	}

	l.mu.Lock()
	l.startGoferMonitor(eid, ep, disconnected)
	l.mu.Unlock()
	done := make(chan linux.WaitStatus, 1)
	go func() { done <- l.WaitExit() }()
	exitDeadline := time.NewTimer(5 * time.Second)
	defer exitDeadline.Stop()
	select {
	case status := <-done:
		if !status.Signaled() || status.TerminationSignal() != linux.SIGKILL {
			t.Fatalf("WaitExit() = %s, want SIGKILL", status)
		}
	case <-exitDeadline.C:
		t.Fatal("new monitor missed a disconnect published before arming")
	}
}
