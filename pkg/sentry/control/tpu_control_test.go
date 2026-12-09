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
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/fspath"
	tpu_pb "gvisor.dev/gvisor/pkg/sentry/control/tpu_control_proto_go_proto"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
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

// Verifies controlTPUTasks reports whether any worker was dispatched.
func TestControlTPUTasksDispatched(t *testing.T) {
	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("testutil.Boot() failed: %v", err)
	}
	t.Cleanup(k.Timekeeper().Destroy)

	ctx := k.SupervisorContext()
	creds := auth.CredentialsFromContext(ctx)
	mntns, err := k.VFS().NewMountNamespace(ctx, creds, "" /* source */, "tmpfs", &vfs.MountOptions{}, k)
	if err != nil {
		t.Fatalf("NewMountNamespace() failed: %v", err)
	}
	t.Cleanup(func() {
		mntns.DecRef(ctx)
	})
	root := mntns.Root(ctx)
	t.Cleanup(func() {
		root.DecRef(ctx)
	})

	mntns.IncRef()
	task, err := testutil.CreateTask(ctx, "init", k.GlobalInit(), mntns, root, root)
	if err != nil {
		t.Fatalf("CreateTask() failed: %v", err)
	}
	t.Cleanup(func() {
		task.FDTable().RemoveIf(ctx, func(*vfs.FileDescription, kernel.FDFlags) bool {
			return true
		})
	})

	openFD := func(path string, flags uint32) int32 {
		t.Helper()
		f, err := k.VFS().OpenAt(ctx, creds, &vfs.PathOperation{
			Root:  root,
			Start: root,
			Path:  fspath.Parse(path),
		}, &vfs.OpenOptions{Flags: flags | linux.O_CREAT, Mode: 0644})
		if err != nil {
			t.Fatalf("OpenAt(%s) failed: %v", path, err)
		}
		t.Cleanup(func() {
			f.DecRef(ctx)
		})
		fd, err := task.FDTable().NewFD(ctx, 0 /* minFD */, f, kernel.FDFlags{})
		if err != nil {
			t.Fatalf("NewFD(%s) failed: %v", path, err)
		}
		return fd
	}

	// Open request and empty response files so /rsp reads return EOF.
	reqFD := openFD("/req", linux.O_RDWR)
	rspFD := openFD("/rsp", linux.O_RDONLY)

	for _, tc := range []struct {
		name           string
		reqFD          int32
		rspFD          int32
		wantDispatched bool
	}{
		{name: "missing_req_fd", reqFD: 99, rspFD: 100, wantDispatched: false},
		{name: "missing_rsp_fd", reqFD: reqFD, rspFD: 100, wantDispatched: false},
		{name: "valid_fds_eof", reqFD: reqFD, rspFD: rspFD, wantDispatched: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dispatched, err := controlTPUTasks(k, tpu_pb.ControlAction_ACTION_CHECKPOINT, []*tpuTaskInfo{{
				task:       task,
				reqWriteFd: tc.reqFD,
				rspReadFd:  tc.rspFD,
			}})
			if err == nil || dispatched != tc.wantDispatched {
				t.Fatalf("controlTPUTasks() = (%t, %v), want (%t, error)", dispatched, err, tc.wantDispatched)
			}
		})
	}
}
