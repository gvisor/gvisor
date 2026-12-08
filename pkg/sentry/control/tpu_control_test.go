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

package control

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/context"
	tpu_pb "gvisor.dev/gvisor/pkg/sentry/control/tpu_control_proto_go_proto"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/pipefs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

func TestExtractTPUTaskInfo(t *testing.T) {
	tests := []struct {
		hexFd     string
		wantReqFd int32
		wantRspFd int32
		wantErr   bool
	}{
		{hexFd: "00030004", wantReqFd: 3, wantRspFd: 4},
		{hexFd: "001a002b", wantReqFd: 0x1a, wantRspFd: 0x2b},
		{hexFd: "BAD", wantErr: true},
		{hexFd: "ZZZZ0004", wantErr: true},
		{hexFd: "0003ZZZZ", wantErr: true},
	}

	for _, tc := range tests {
		info, err := extractTPUTaskInfo(nil /* task */, tc.hexFd)
		if (err != nil) != tc.wantErr {
			t.Errorf("extractTPUTaskInfo(%q) err = %v, wantErr = %v", tc.hexFd, err, tc.wantErr)
			continue
		}
		if tc.wantErr {
			continue
		}
		if info.reqWriteFd != tc.wantReqFd || info.rspReadFd != tc.wantRspFd {
			t.Errorf("extractTPUTaskInfo(%q) = (%d, %d), want (%d, %d)", tc.hexFd, info.reqWriteFd, info.rspReadFd, tc.wantReqFd, tc.wantRspFd)
		}
	}
}

func newTPUControlTask(t *testing.T) (*kernel.Kernel, *kernel.Task, context.Context) {
	t.Helper()
	k, err := testutil.Boot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Timekeeper().Destroy)
	ctx := k.SupervisorContext()
	t.Cleanup(func() { k.GlobalInit().Release(ctx) })
	mntns, err := k.VFS().NewMountNamespace(ctx, auth.CredentialsFromContext(ctx), "", tmpfs.Name, &vfs.MountOptions{}, k)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mntns.DecRef(ctx) })
	root := mntns.Root(ctx)
	t.Cleanup(func() { root.DecRef(ctx) })
	const cid = "tpu-test"
	k.RegisterContainerCPU(cid)
	owner, err := k.ContainerCPUOwner(cid)
	if err != nil {
		t.Fatal(err)
	}
	task, err := testutil.CreateTask(ctx, "libtpu00030004", k.GlobalInit(), nil, root, root, func(cfg *kernel.TaskConfig) {
		cfg.ContainerID = cid
		cfg.ContainerCPUOwner = owner
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, n := range []int32{3, 4} {
			if file := task.FDTable().Remove(ctx, n); file != nil {
				file.DecRef(ctx)
			}
		}
	})
	return k, task, ctx
}

func tpuControlPipes(t *testing.T, k *kernel.Kernel, task *kernel.Task, ctx context.Context) (reqR, respW *vfs.FileDescription) {
	t.Helper()
	r, w, err := pipefs.NewConnectedPipeFDs(ctx, k.PipeMount(), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		r.DecRef(ctx)
		w.DecRef(ctx)
	})
	rspR, rspW, err := pipefs.NewConnectedPipeFDs(ctx, k.PipeMount(), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rspR.DecRef(ctx) })
	transferred := false
	defer func() {
		if !transferred {
			rspW.DecRef(ctx)
		}
	}()
	if _, err := task.FDTable().NewFDAt(ctx, 3, w, kernel.FDFlags{}); err != nil {
		t.Fatal(err)
	}
	if _, err := task.FDTable().NewFDAt(ctx, 4, rspR, kernel.FDFlags{}); err != nil {
		t.Fatal(err)
	}
	transferred = true
	return r, rspW
}

func TestTPUValidationPrecedesAllActions(t *testing.T) {
	k, task, ctx := newTPUControlTask(t)
	reqR, respW := tpuControlPipes(t, k, task, ctx)
	defer respW.DecRef(ctx)
	// Let an incorrectly launched first action finish, so the request-byte
	// assertion also catches sends that bypass the preparation callback.
	if err := writeDelimitedProto(ctx, respW, &tpu_pb.ControlResponse{}); err != nil {
		t.Fatal(err)
	}
	prepared := false
	err := controlTPUTasks(k, tpu_pb.ControlAction_ACTION_CHECKPOINT, []*tpuTaskInfo{
		{task: task, reqWriteFd: 3, rspReadFd: 4},
		{task: task, reqWriteFd: 999, rspReadFd: 4},
	}, false, func() { prepared = true })
	if err == nil || prepared {
		t.Fatalf("invalid second participant: error=%v prepared=%t", err, prepared)
	}
	if err := readExactly(ctx, reqR, make([]byte, 1), 100*time.Millisecond); err == nil || !strings.Contains(err.Error(), "timeout waiting for read") {
		t.Fatalf("validation emitted a request or broke its stream: %v", err)
	}
}

func TestTPUPostSkipsRetiredBeforePinning(t *testing.T) {
	k, task, _ := newTPUControlTask(t)
	k.BeginContainerCPURetirement(task.ContainerID())
	err := controlTPUTasks(k, tpu_pb.ControlAction_ACTION_RESTORE, []*tpuTaskInfo{{task: task, reqWriteFd: 999, rspReadFd: 998}}, true, nil)
	if err != nil {
		t.Fatalf("retired participant tried to pin streams: %v", err)
	}
}

func TestTPUPostStreamFailureCause(t *testing.T) {
	for _, tc := range []struct {
		name               string
		teardown, protocol bool
		wantError          bool
	}{
		{"independent EOF", false, false, true},
		{"deliberate teardown EOF", true, false, false},
		{"protocol error after teardown", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, task, ctx := newTPUControlTask(t)
			reqR, respW := tpuControlPipes(t, k, task, ctx)
			writerOpen := true
			defer func() {
				if writerOpen {
					respW.DecRef(ctx)
				}
			}()
			done := make(chan error, 1)
			go func() {
				done <- controlTPUTasks(k, tpu_pb.ControlAction_ACTION_RESTORE, []*tpuTaskInfo{{task: task, reqWriteFd: 3, rspReadFd: 4}}, true, nil)
			}()
			var request tpu_pb.ControlRequest
			if err := readDelimitedProto(ctx, reqR, &request, time.Second); err != nil {
				t.Fatal(err)
			}
			if request.GetAction() != tpu_pb.ControlAction_ACTION_RESTORE {
				t.Fatalf("action=%v", request.GetAction())
			}
			if tc.teardown {
				k.BeginContainerCPURetirement(task.ContainerID())
				if err := k.KillContainerTasks(task.ContainerID()); err != nil {
					t.Fatal(err)
				}
				if !task.ThreadGroup().KilledByContainerTeardown() {
					t.Fatal("teardown cause missing")
				}
			}
			if tc.protocol {
				if err := writeDelimitedProto(ctx, respW, &tpu_pb.ControlResponse{}); err != nil {
					t.Fatal(err)
				}
			} else {
				respW.DecRef(ctx)
				writerOpen = false
			}
			select {
			case err := <-done:
				if (err != nil) != tc.wantError {
					t.Fatalf("result=%v wantError=%t", err, tc.wantError)
				}
				if !tc.teardown && !errors.Is(err, io.EOF) {
					t.Fatalf("independent EOF lost: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("TPU post action did not return")
			}
		})
	}
}
