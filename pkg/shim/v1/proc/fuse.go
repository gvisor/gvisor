// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package proc

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/containerd/log"
	"gvisor.dev/gvisor/pkg/shim/v1/utils"
)

// abortFuse aborts the FUSE connections of the container.
func (p *Init) abortFuse() {
	if err := p.abortContainerFuse(p.K8sPodUID, p.Bundle, p.id); err != nil {
		log.L.Warningf("Failed to abort FUSE connections for container %q: %v", p.id, err)
	}
}

// errFuseWatchdog is the cause that abortFuseAfter gives its context if the runsc
// call takes too long.
var errFuseWatchdog = errors.New("FUSE watchdog fired")

// abortFuseAfter aborts the FUSE connections of the container if FuseAbort is
// set, and within d neither ctx ends nor the returned function is called. A
// blocked FUSE request can keep the sandbox from pausing, which blocks a runsc
// call until the requests fail. The returned function waits for an abort that
// has started.
func (p *Init) abortFuseAfter(ctx context.Context, d time.Duration, operation string) func() {
	if !p.FuseAbort {
		return func() {}
	}
	ctx, cancel := context.WithTimeoutCause(ctx, d, errFuseWatchdog)
	var wg sync.WaitGroup
	wg.Go(func() {
		<-ctx.Done()
		if !errors.Is(context.Cause(ctx), errFuseWatchdog) {
			// The call returned, or it was canceled. A canceled call can return
			// much later, if another process holds the output of runsc open.
			return
		}
		log.L.Warningf("runsc %s of container %q takes longer than %v, aborting FUSE connections", operation, p.id, d)
		p.abortFuse()
	})
	return func() {
		cancel()
		wg.Wait()
	}
}

func (p *Init) isExited() bool {
	select {
	case <-p.waitBlock:
		return true
	default:
		return false
	}
}

// monitorGofer monitors the gofer process of the container.
// It waits for the gofer process to exit and if it does, it will escalate
// to FUSE abort and SIGKILL.
func (p *Init) monitorGofer(ctx context.Context) {
	if p.runtime == nil {
		return
	}
	var goferPid int
	for i := 0; i < 30; i++ {
		goferPid = utils.FindGoferPID(p.runtime.Root, p.Bundle, p.id)
		if goferPid > 0 {
			break
		}
		select {
		case <-p.waitBlock:
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
	if goferPid <= 0 {
		log.L.Debugf("monitorGofer: gofer PID not found for container %q, giving up", p.id)
		return
	}
	log.L.Debugf("Monitoring gofer (PID=%d) for container %q (pod %q)", goferPid, p.id, p.K8sPodUID)

	if err := utils.WaitForProcessExit(goferPid, p.waitBlock); err != nil {
		log.L.Debugf("monitorGofer: WaitForProcessExit returned err=%v", err)
		return
	}
	log.L.Debugf("monitorGofer: gofer PID %d exited for container %q", goferPid, p.id)

	if p.isExited() {
		return
	}

	log.L.Warningf("Gofer (PID=%d) for container %q died; starting H4 wedge escalation", goferPid, p.id)

	select {
	case <-p.waitBlock:
		log.L.Debugf("monitorGofer: Container %q exited naturally within 2s grace window", p.id)
		return
	case <-time.After(2 * time.Second):
	}

	if p.isExited() {
		return
	}

	log.L.Warningf("Container %q wedged in Kernel.Pause following gofer death (PID=%d); aborting FUSE connections", p.id, goferPid)
	p.abortFuse()

	select {
	case <-p.waitBlock:
		log.L.Infof("Container %q exited after FUSE abort following gofer death", p.id)
		return
	case <-time.After(1 * time.Second):
	}

	if p.isExited() {
		return
	}

	log.L.Warningf("Container %q did not exit after FUSE abort; escalating to SIGKILL", p.id)
	p.KillAll(context.Background())
}
