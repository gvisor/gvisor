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

package cgroup2fs

import (
	"bytes"
	"fmt"
	"math"
	"testing"
	"testing/synctest"
	"time"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/usermem"
)

func TestIOControlRoundTripAndRetirement(t *testing.T) {
	ctx := context.Background()
	devs := &vfs.VirtualFilesystem{}
	if err := devs.Init(ctx); err != nil {
		t.Fatal(err)
	}
	defer devs.Release(ctx)
	minor, err := devs.GetBackingDevMinor()
	if err != nil {
		t.Fatal(err)
	}
	defer devs.PutBackingDevMinor(minor)
	device := fmt.Sprintf("0:%d", minor)
	root := &ioController{scheduler: &ioScheduler{}, vfs: devs}
	group := &ioController{scheduler: root.scheduler, vfs: devs, parent: root, depth: 1}
	limits := &ioControl{io: group, name: "io.max"}
	weights := &ioControl{io: group, name: "io.weight"}
	write := func(f *ioControl, value string, want error) {
		t.Helper()
		n, err := f.Write(ctx, nil, usermem.BytesIOSequence([]byte(value)), 0)
		if err != want || (err == nil && n != int64(len(value))) || (err != nil && n != 0) {
			t.Fatalf("write %s %q = (%d, %v), want %v", f.name, value, n, err, want)
		}
	}
	read := func(f *ioControl, want string) {
		t.Helper()
		var buf bytes.Buffer
		if err := f.Generate(ctx, &buf); err != nil || buf.String() != want {
			t.Fatalf("read %s = %q, %v, want %q", f.name, buf.String(), err, want)
		}
	}
	write(limits, device+" riops=3 wbps=4096", nil)
	write(limits, device+" rbps=1024", nil)
	write(limits, device+" riops=max wbps=0", linuxerr.EINVAL)
	write(limits, fmt.Sprintf("0:%d wiops=1", minor+1), linuxerr.ENODEV)
	write(limits, "8:7 wiops=1", linuxerr.EINVAL)
	write(weights, device+" 10001", linuxerr.EINVAL)
	write(weights, device+" 200", nil)
	read(weights, "default 100\n"+device+" 200\n")
	read(limits, device+" rbps=1024 wbps=4096 riops=3 wiops=max\n")
	write(weights, device+" default", nil)
	if !root.ControlsIO(minor) || root.ControlsIO(minor+1) {
		t.Fatal("clearing weight lost a limit or admitted an unrelated device")
	}
	write(limits, device+" rbps=max wbps=max riops=max", nil)
	read(limits, "")
	if root.ControlsIO(minor) {
		t.Fatal("a fully cleared rule still throttles its device")
	}
	write(weights, "default 40", nil)
	if !root.ControlsIO(minor + 1) {
		t.Fatal("default weight does not apply to other devices")
	}
	group.detach()
	write(weights, "20", linuxerr.ENODEV)
	if root.ControlsIO(minor) {
		t.Fatal("detached weight still throttles siblings")
	}
}

func TestIOPolicyPinsUnchargedBackingDevice(t *testing.T) {
	ctx := context.Background()
	devs := &vfs.VirtualFilesystem{}
	if err := devs.Init(ctx); err != nil {
		t.Fatal(err)
	}
	defer devs.Release(ctx)
	first, err := devs.GetBackingDevMinor()
	if err != nil {
		t.Fatal(err)
	}
	group := &ioController{scheduler: &ioScheduler{}, vfs: devs}
	defer group.detach()
	write := func(name, rule string, want error) {
		t.Helper()
		f := &ioControl{io: group, name: name}
		value := fmt.Sprintf("0:%d %s", first, rule)
		if _, err := f.Write(ctx, nil, usermem.BytesIOSequence([]byte(value)), 0); err != want {
			t.Fatalf("%s %q: got %v, want %v", name, value, err, want)
		}
	}
	write("io.weight", "200", nil)
	write("io.max", "rbps=1", nil)
	devs.PutBackingDevMinor(first)
	next, err := devs.GetAnonBlockDevMinor()
	if err != nil {
		t.Fatal(err)
	}
	defer devs.PutAnonBlockDevMinor(next)
	if next == first {
		t.Fatalf("device %d reused under an active rule", first)
	}
	write("io.max", "rbps=max", nil)
	write("io.weight", "default", nil)
	reused, err := devs.GetAnonBlockDevMinor()
	if err != nil {
		t.Fatal(err)
	}
	defer devs.PutAnonBlockDevMinor(reused)
	if reused != first {
		t.Fatalf("minor after removing both rules = %d, want %d", reused, first)
	}
	write("io.max", "rbps=1", linuxerr.ENODEV)
}

func TestIORateUsesCompletedWork(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		bytes, ops, bps, iops uint64
		want                  time.Duration
	}{
		{128, 1, 512, 10, time.Second / 4},
		{128, 1, 1024, 2, time.Second / 2},
		{0, 0, 1, 1, 0},
		{1, 1, math.MaxUint64, 0, time.Nanosecond},
		{math.MaxUint64, 1, 1, 0, math.MaxInt64},
	} {
		got := nextIOTime(now, now, tc.bytes, tc.ops, tc.bps, tc.iops).Sub(now)
		if got != tc.want {
			t.Errorf("%+v: charged %v", tc, got)
		}
	}
}

func TestIOWeightedSiblingService(t *testing.T) {
	ctx := context.Background()
	s := &ioScheduler{}
	root := &ioController{scheduler: s}
	light := &ioController{parent: root, scheduler: s, depth: 1}
	heavy := &ioController{parent: root, scheduler: s, depth: 1}
	leaf := &ioController{parent: heavy, scheduler: s, depth: 2}
	s.setPolicy(heavy, 7, ioPolicy{weight: 300})
	a := &ioRequest{group: light, minor: 7}
	b := &ioRequest{group: leaf, minor: 7}
	d := &ioDevice{queue: []*ioRequest{a, b}}
	s.devices = map[uint32]*ioDevice{7: d}
	var lightBytes, heavyBytes int
	for range 700 {
		req, _ := d.selectNext(time.Now())
		d.busy++
		if req == a {
			lightBytes += 512
			req.complete(ctx, kernel.BackingIOStats{Reads: 1, ReadBytes: 512})
		} else {
			heavyBytes += 256
			req.complete(ctx, kernel.BackingIOStats{Reads: 1, ReadBytes: 256})
		}
	}
	if delta := heavyBytes - 3*lightBytes; delta < -1536 || delta > 1536 {
		t.Errorf("300:100 subtree weights delivered %d:%d bytes", heavyBytes, lightBytes)
	}
}

// Each synctest bubble needs its own cancellation channel. Background
// shares one NoTask across all callers.
type dispatchContextBase struct{ context.Context }

type dispatchContext struct {
	context.NoTask
	dispatchContextBase
}

func TestIOAsyncDrainAtAncestorRate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &ioScheduler{}
		parent := &ioController{scheduler: s}
		child := &ioController{parent: parent, scheduler: s, depth: 1}
		s.setPolicy(parent, 7, ioPolicy{limits: ioLimits{wbps: 1024}})
		s.setPolicy(child, 7, ioPolicy{limits: ioLimits{wiops: 2}})
		ctx := &dispatchContext{dispatchContextBase: dispatchContextBase{context.Background()}}
		start := time.Now()
		for range 2 {
			complete, err := child.AcquireIO(ctx, 7, kernel.BackingWrite)
			if err != nil {
				t.Fatal(err)
			}
			complete(ctx, kernel.BackingIOStats{Writes: 1, WriteBytes: 768})
		}
		if elapsed := time.Since(start); elapsed != 1500*time.Millisecond {
			t.Fatalf("finished two accepted writes in %v, want 1.5s including the final transfer", elapsed)
		}
	})
}

func TestIOPauseDrainsAcceptedWritesAndPreservesDebt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &ioScheduler{}
		group := &ioController{scheduler: s}
		s.setPolicy(group, 7, ioPolicy{limits: ioLimits{wbps: 1}})
		drain := make(chan struct{})
		ctx := context.WithValue(&dispatchContext{dispatchContextBase: dispatchContextBase{context.Background()}}, kernel.CtxAIODrain, (<-chan struct{})(drain))
		start := time.Now()
		done := make(chan error, 2)
		for range 2 {
			go func() {
				complete, err := group.AcquireIO(ctx, 7, kernel.BackingWrite)
				if err == nil {
					complete(ctx, kernel.BackingIOStats{Writes: 1, WriteBytes: 4096})
				}
				done <- err
			}()
			synctest.Wait()
		}
		select {
		case err := <-done:
			t.Fatalf("write returned before pause: %v", err)
		default:
		}
		close(drain)
		for range 2 {
			if err := <-done; err != nil {
				t.Fatalf("lost accepted write: %v", err)
			}
		}
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("checkpoint waited %v for write debt", elapsed)
		}
		if debt := time.Until(group.service[7].nextWrite); debt != 8192*time.Second {
			t.Fatalf("unpaid write service = %v, want 8192s", debt)
		}
	})
}

func TestIOReadPolicyChangePreservesWriteService(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &ioScheduler{}
		root := &ioController{scheduler: s}
		group := &ioController{parent: root, scheduler: s, depth: 1}
		leaf := &ioController{parent: group, scheduler: s, depth: 2}
		ctx := &dispatchContext{dispatchContextBase: dispatchContextBase{context.Background()}}
		policy := ioPolicy{limits: ioLimits{wbps: 1}}
		s.setPolicy(group, 7, policy)
		for range 2 {
			complete, err := leaf.AcquireIO(ctx, 7, kernel.BackingRead)
			if err != nil {
				t.Fatal(err)
			}
			complete(ctx, kernel.BackingIOStats{Reads: 1, ReadBytes: 8})
		}
		start := time.Now()
		complete, err := leaf.AcquireIO(ctx, 7, kernel.BackingWrite)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			complete(ctx, kernel.BackingIOStats{Writes: 1, WriteBytes: 4096})
			close(done)
		}()
		synctest.Wait()
		s.mu.Lock()
		before := group.service[7]
		policy.limits.riops = 10
		s.setPolicy(group, 7, policy)
		after := group.service[7]
		s.mu.Unlock()
		<-done
		if elapsed := time.Since(start); elapsed != 4096*time.Second {
			t.Errorf("read policy changed write wait to %v, want 4096s", elapsed)
		}
		if before.pass == 0 || before.floor == 0 || after.pass != before.pass || after.floor != before.floor {
			t.Errorf("read policy changed service history: %+v -> %+v", before, after)
		}
	})
}

func TestIOCappingChangeWakesPendingTransfers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &ioScheduler{}
		group := &ioController{scheduler: s}
		s.setPolicy(group, 7, ioPolicy{limits: ioLimits{rbps: 1}})
		ctx := &dispatchContext{dispatchContextBase: dispatchContextBase{context.Background()}}
		complete, err := group.AcquireIO(ctx, 7, kernel.BackingRead)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			complete(ctx, kernel.BackingIOStats{Reads: 1, ReadBytes: 4096})
			close(done)
		}()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("read bypassed its rate limit")
		default:
		}
		start := time.Now()
		s.mu.Lock()
		s.setPolicy(group, 7, ioPolicy{})
		s.mu.Unlock()
		<-done
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("removing the cap left the read waiting for %v", elapsed)
		}
	})
}

type ioInterrupt struct {
	context.Context
}

func (*ioInterrupt) Block(<-chan struct{}) error { return linuxerr.EINTR }

func (*ioInterrupt) BlockWithTimeout(_ chan struct{}, _ bool, delay time.Duration) (time.Duration, error) {
	return delay, linuxerr.EINTR
}

func TestMaintenanceDebtSurvivesRestore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := &dispatchContext{dispatchContextBase: dispatchContextBase{context.Background()}}
		s := &ioScheduler{}
		parent := &ioController{scheduler: s}
		group := &ioController{parent: parent, depth: 1, scheduler: s}
		s.setPolicy(parent, 7, ioPolicy{limits: ioLimits{wbps: 1024}})
		s.setPolicy(group, 7, ioPolicy{limits: ioLimits{wiops: 1}})
		start := time.Now()
		group.ChargeIO(7, kernel.BackingIOStats{WriteBytes: 2048, Writes: 1})
		if time.Since(start) != 0 || s.devices[7] != nil {
			t.Fatal("writeback waited or occupied a dispatch slot")
		}
		var saved bytes.Buffer
		if _, err := state.Save(ctx, &saved, &group); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Hour)
		var restored *ioController
		if _, err := state.Load(ctx, &saved, &restored); err != nil {
			t.Fatal(err)
		}
		start = time.Now()
		release, err := restored.AcquireIO(ctx, 7, kernel.BackingWrite)
		if err != nil {
			t.Fatal(err)
		}
		release(ctx, kernel.BackingIOStats{})
		if got := time.Since(start); got != 2*time.Second {
			t.Fatalf("restored write delayed %v, want 2s", got)
		}
	})
}

func TestIORestoreRebasesUnpaidService(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := &dispatchContext{dispatchContextBase: dispatchContextBase{context.Background()}}
		group := &ioController{scheduler: &ioScheduler{}}
		group.scheduler.setPolicy(group, 7, ioPolicy{limits: ioLimits{rbps: 2, wbps: 1}})
		for _, op := range []kernel.BackingIOOperation{kernel.BackingRead, kernel.BackingWrite} {
			complete, err := group.AcquireIO(ctx, 7, op)
			if err != nil {
				t.Fatal(err)
			}
			stats := kernel.BackingIOStats{Reads: 1, ReadBytes: 8}
			if op == kernel.BackingWrite {
				stats = kernel.BackingIOStats{Writes: 1, WriteBytes: 8}
			}
			complete(&ioInterrupt{ctx}, stats)
		}
		time.Sleep(time.Second)
		var saved bytes.Buffer
		if _, err := state.Save(ctx, &saved, &group); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Hour)
		var restored *ioController
		if _, err := state.Load(ctx, &saved, &restored); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		for _, tc := range []struct {
			op   kernel.BackingIOOperation
			want time.Duration
		}{
			{kernel.BackingRead, 3 * time.Second},
			{kernel.BackingWrite, 7 * time.Second},
		} {
			complete, err := restored.AcquireIO(ctx, 7, tc.op)
			if err != nil {
				t.Fatal(err)
			}
			complete(ctx, kernel.BackingIOStats{})
			if got := time.Since(start); got != tc.want {
				t.Fatalf("operation %v admitted after %v, want %v", tc.op, got, tc.want)
			}
		}
	})
}

func TestUserCopyFaultDefersReadService(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := &dispatchContext{dispatchContextBase: dispatchContextBase{context.Background()}}
		group := &ioController{scheduler: &ioScheduler{}}
		group.scheduler.setPolicy(group, 7, ioPolicy{limits: ioLimits{rbps: 1}})
		busy, err := group.AcquireIO(ctx, 7, kernel.BackingRead)
		if err != nil {
			t.Fatal(err)
		}
		fault := context.WithValue(&ioInterrupt{ctx}, memmap.UserCopyIOKey{}, true)
		start := time.Now()
		complete, err := group.AcquireIO(fault, 7, kernel.BackingRead)
		if err != nil {
			t.Fatalf("fault waited for a busy device: %v", err)
		}
		complete(fault, kernel.BackingIOStats{Reads: 1, ReadBytes: 4096})
		busy(ctx, kernel.BackingIOStats{})
		if time.Since(start) != 0 {
			t.Fatal("fault paid service under the caller's lock")
		}
		next, err := group.AcquireIO(ctx, 7, kernel.BackingRead)
		if err != nil {
			t.Fatal(err)
		}
		next(ctx, kernel.BackingIOStats{})
		if got := time.Since(start); got != 4096*time.Second {
			t.Fatalf("read after fault waited %v, want 4096s", got)
		}
	})
}

func TestAIOUserCopyCompetesAndPaysReadService(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base := &dispatchContext{dispatchContextBase: dispatchContextBase{context.Background()}}
		ctx := context.WithValue(base, kernel.CtxAIODrain, (<-chan struct{})(make(chan struct{})))
		fault := context.WithValue(ctx, memmap.UserCopyIOKey{}, true)
		group := &ioController{scheduler: &ioScheduler{}}
		group.scheduler.setPolicy(group, 7, ioPolicy{limits: ioLimits{rbps: 1024}})
		busy, err := group.AcquireIO(ctx, 7, kernel.BackingRead)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := group.AcquireIO(&ioInterrupt{fault}, 7, kernel.BackingRead); err != linuxerr.EINTR {
			t.Fatalf("AIO fault on busy device returned %v, want interruption", err)
		}
		busy(ctx, kernel.BackingIOStats{})

		start := time.Now()
		complete, err := group.AcquireIO(fault, 7, kernel.BackingRead)
		if err != nil {
			t.Fatal(err)
		}
		complete(fault, kernel.BackingIOStats{Reads: 1, ReadBytes: 4096})
		if elapsed := time.Since(start); elapsed != 4*time.Second {
			t.Fatalf("AIO fault completed after %v, want 4s", elapsed)
		}
	})
}

func TestIOAdmissionBoundAndCancellation(t *testing.T) {
	ctx := context.Background()
	root := &ioController{scheduler: &ioScheduler{}}
	root.scheduler.setDefaultWeight(root, 1)
	for range maxOutstandingIO {
		release, err := root.AcquireIO(ctx, 7, kernel.BackingRead)
		if err != nil {
			t.Fatal(err)
		}
		defer release(ctx, kernel.BackingIOStats{})
	}
	if _, err := root.AcquireIO(&ioInterrupt{ctx}, 7, kernel.BackingWrite); err != linuxerr.EINTR {
		t.Fatalf("additional transfer on saturated device returned %v, want interruption", err)
	}
	if len(root.scheduler.devices[7].queue) != 0 {
		t.Fatal("interrupted transfer remains queued")
	}
	release, err := root.AcquireIO(&ioInterrupt{ctx}, 8, kernel.BackingWrite)
	if err != nil {
		t.Fatalf("other device blocked by saturated device: %v", err)
	}
	release(ctx, kernel.BackingIOStats{})
}
