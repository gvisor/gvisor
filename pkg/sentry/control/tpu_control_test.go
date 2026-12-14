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
	"fmt"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	tpu_pb "gvisor.dev/gvisor/pkg/sentry/control/tpu_control_proto_go_proto"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/pipefs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

func TestRunTPURequests(t *testing.T) {
	first := &tpuTaskInfo{}
	second := &tpuTaskInfo{}
	third := &tpuTaskInfo{}
	firstErr := errors.New("first request failed")
	thirdErr := errors.New("third request failed")

	for _, tc := range []struct {
		name       string
		tasks      []*tpuTaskInfo
		failures   map[*tpuTaskInfo]error
		want       []*tpuTaskInfo
		wantErrors []error
	}{
		{name: "no tasks"},
		{
			name:  "mixed response",
			tasks: []*tpuTaskInfo{first, second, third},
			failures: map[*tpuTaskInfo]error{
				second: firstErr,
			},
			want:       []*tpuTaskInfo{first, third},
			wantErrors: []error{firstErr},
		},
		{
			name:  "all failed",
			tasks: []*tpuTaskInfo{first, third},
			failures: map[*tpuTaskInfo]error{
				first: firstErr,
				third: thirdErr,
			},
			wantErrors: []error{firstErr, thirdErr},
		},
		{
			name:  "all acknowledged",
			tasks: []*tpuTaskInfo{first, second},
			want:  []*tpuTaskInfo{first, second},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			acknowledged, err := runTPURequests(tc.tasks, func(info *tpuTaskInfo) error {
				return tc.failures[info]
			})
			if len(acknowledged) != len(tc.want) {
				t.Fatalf("acknowledged = %v, want %v", acknowledged, tc.want)
			}
			for i, info := range acknowledged {
				if info != tc.want[i] {
					t.Errorf("acknowledged[%d] = %p, want %p", i, info, tc.want[i])
				}
			}
			if (err == nil) != (len(tc.wantErrors) == 0) {
				t.Fatalf("error = %v, want errors %v", err, tc.wantErrors)
			}
			for _, want := range tc.wantErrors {
				if !errors.Is(err, want) {
					t.Errorf("error = %v, missing %v", err, want)
				}
			}
		})
	}
}

func TestRunTPURequestsWaitsForAll(t *testing.T) {
	first := &tpuTaskInfo{}
	second := &tpuTaskInfo{}
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	requestErr := errors.New("request failed")
	go func() {
		defer close(done)
		acknowledged, err := runTPURequests([]*tpuTaskInfo{first, second}, func(info *tpuTaskInfo) error {
			if info == first {
				close(started)
				<-release
				return nil
			}
			return requestErr
		})
		if len(acknowledged) != 1 || acknowledged[0] != first || !errors.Is(err, requestErr) {
			t.Errorf("runTPURequests() = (%v, %v), want ([first], %v)", acknowledged, err, requestErr)
		}
	}()
	<-started
	select {
	case <-done:
		t.Fatal("runTPURequests returned before the first request completed")
	default:
	}
	close(release)
	<-done
}

func TestRecordTPUCheckpointResult(t *testing.T) {
	first := &kernel.Task{}
	second := &kernel.Task{}
	requestErr := errors.New("checkpoint failed")
	for _, tc := range []struct {
		name          string
		acknowledged  []*tpuTaskInfo
		err           error
		wantSavedTask []*kernel.Task
	}{
		{name: "none acknowledged", err: requestErr},
		{
			name:          "partial checkpoint",
			acknowledged:  []*tpuTaskInfo{{task: first}},
			err:           requestErr,
			wantSavedTask: []*kernel.Task{first},
		},
		{
			name:          "complete checkpoint",
			acknowledged:  []*tpuTaskInfo{{task: first}, {task: second}},
			wantSavedTask: []*kernel.Task{first, second},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := &kernel.Kernel{}
			err := recordTPUCheckpointResult(k, tc.acknowledged, tc.err)
			if !errors.Is(err, tc.err) {
				t.Errorf("recordTPUCheckpointResult() = %v, want %v", err, tc.err)
			}
			got := k.PopCheckpointState(tpuTasksStateKey)
			if len(tc.wantSavedTask) == 0 {
				if got != nil {
					t.Errorf("saved tasks = %v, want none", got)
				}
				return
			}
			tasks, ok := got.([]*kernel.Task)
			if !ok || len(tasks) != len(tc.wantSavedTask) {
				t.Fatalf("saved tasks = %v, want %v", got, tc.wantSavedTask)
			}
			for i, task := range tasks {
				if task != tc.wantSavedTask[i] {
					t.Errorf("saved task[%d] = %p, want %p", i, task, tc.wantSavedTask[i])
				}
			}
		})
	}
}

func TestTPUPreparationWhilePaused(t *testing.T) {
	k, err := testutil.Boot()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Timekeeper().Destroy()
	defer k.GlobalInit().Release(k.SupervisorContext())
	k.Pause()
	defer k.Unpause()
	// An unusable task ensures that rejection precedes FD lookup or dispatch.
	tasks := []*tpuTaskInfo{{}}
	released := false
	err = prepareTPUTasks(k, tasks, func(prepare func() error) error {
		defer func() { released = true }()
		return prepare()
	})
	if !errors.Is(err, linuxerr.EBUSY) || !released {
		t.Fatalf("prepareTPUTasks() = %v, released=%t", err, released)
	}
	if got := k.PopCheckpointState(tpuTasksStateKey); got != nil {
		t.Errorf("checkpoint state = %v, want nil", got)
	}
}

func TestPausedWithoutTPUTasks(t *testing.T) {
	k, err := testutil.Boot()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Timekeeper().Destroy()
	defer k.GlobalInit().Release(k.SupervisorContext())
	k.Pause()
	defer k.Unpause()
	err = preSaveTPU(k, func(func() error) error {
		t.Fatal("pause coordination called without TPU tasks")
		return linuxerr.EBUSY
	})
	if err != nil {
		t.Fatalf("preSaveTPU() = %v, want nil", err)
	}
}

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

func TestTPUCheckpointRollback(t *testing.T) {
	for _, tc := range []struct {
		name    string
		success [2]bool
	}{
		{name: "partial first", success: [2]bool{true, false}},
		{name: "partial second", success: [2]bool{false, true}},
		{name: "complete", success: [2]bool{true, true}},
		{name: "none", success: [2]bool{false, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, err := testutil.Boot()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(k.Timekeeper().Destroy)
			ctx := k.SupervisorContext()
			t.Cleanup(func() { k.GlobalInit().Release(ctx) })
			mntns, err := k.VFS().NewMountNamespace(ctx, auth.CredentialsFromContext(ctx), "", "tmpfs", &vfs.MountOptions{}, k)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { mntns.DecRef(ctx) })
			root := mntns.Root(ctx)
			t.Cleanup(func() { root.DecRef(ctx) })
			var tasks []*tpuTaskInfo
			var requests []*vfs.FileDescription
			for _, success := range tc.success {
				task, err := testutil.CreateTask(ctx, "libtpu", k.GlobalInit(), mntns, root, root)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					task.MemoryManager().DecUsers(ctx)
					task.FDTable().DecRef(ctx)
				})
				newPipe := func() (*vfs.FileDescription, *vfs.FileDescription) {
					t.Helper()
					r, w, err := pipefs.NewConnectedPipeFDs(ctx, k.PipeMount(), 0)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						r.DecRef(ctx)
						w.DecRef(ctx)
					})
					return r, w
				}
				reqRead, reqWrite := newPipe()
				rspRead, rspWrite := newPipe()
				reqFD, err := task.NewFDFrom(1, reqWrite, kernel.FDFlags{})
				if err != nil {
					t.Fatal(err)
				}
				rspFD, err := task.NewFDFrom(1, rspRead, kernel.FDFlags{})
				if err != nil {
					t.Fatal(err)
				}
				task.SetName(fmt.Sprintf("libtpu%04x%04x", reqFD, rspFD))
				tasks = append(tasks, &tpuTaskInfo{task: task, reqWriteFd: reqFD, rspReadFd: rspFD})
				requests = append(requests, reqRead)
				// Queue replies for checkpoint and restore. A reply on a failed
				// worker also lets an unexpected restore finish and be detected.
				for _, ok := range []bool{success, true} {
					response := tpu_pb.ControlResponse_builder{Success: proto.Bool(ok)}.Build()
					if err := writeDelimitedProto(ctx, rspWrite, response); err != nil {
						t.Fatal(err)
					}
				}
			}
			wantPrepared := tc.success[0] || tc.success[1]
			err = prepareTPUTasks(k, tasks, func(prepare func() error) error {
				err := prepare()
				if got := k.HasCheckpointState(tpuTasksStateKey); got != wantPrepared {
					t.Errorf("checkpoint state under pause guard = %t, want %t", got, wantPrepared)
				}
				return err
			})
			if wantErr := !tc.success[0] || !tc.success[1]; (err != nil) != wantErr {
				t.Fatalf("prepareTPUTasks() = %v, wantErr %t", err, wantErr)
			}
			readAction := func(file *vfs.FileDescription, want tpu_pb.ControlAction) {
				t.Helper()
				request := &tpu_pb.ControlRequest{}
				if err := readDelimitedProto(ctx, file, request, time.Second); err != nil {
					t.Fatal(err)
				}
				if got := request.GetAction(); got != want {
					t.Errorf("request action = %v, want %v", got, want)
				}
			}
			for _, file := range requests {
				readAction(file, tpu_pb.ControlAction_ACTION_CHECKPOINT)
			}
			if err := PostResume(k); err != nil {
				t.Fatalf("PostResume() = %v", err)
			}
			if k.HasCheckpointState(tpuTasksStateKey) {
				t.Error("PostResume left TPU checkpoint state")
			}
			if err := PostResume(k); err != nil {
				t.Fatalf("second PostResume() = %v", err)
			}
			for i, file := range requests {
				if tc.success[i] {
					readAction(file, tpu_pb.ControlAction_ACTION_RESTORE)
				}
				var buf [1]byte
				if n, err := file.Read(ctx, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{}); n != 0 || !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
					t.Errorf("worker %d has unexpected request bytes: n=%d, err=%v", i, n, err)
				}
			}
			if k.TaskSet().IsExiting() {
				t.Error("rollback killed the sandbox")
			}
		})
	}
}
