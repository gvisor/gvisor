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
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

func TestGetContainerInitRootPIDErrors(t *testing.T) {
	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("testutil.Boot() failed: %v", err)
	}
	defer k.Timekeeper().Destroy()

	l := &Lifecycle{Kernel: k}

	// Freshly booted kernel has a GlobalInit thread group with no leader task yet.
	var pid int32
	if err := l.GetContainerInitRootPID(&ContainerArgs{}, &pid); err == nil || !strings.Contains(err.Error(), "global init process has exited") {
		t.Errorf("GetContainerInitRootPID(empty, nil leader) = %v, want global init exited error", err)
	}

	if err := l.GetContainerInitRootPID(&ContainerArgs{ContainerID: "nonexistent"}, &pid); err == nil || !strings.Contains(err.Error(), "failed to find process associated with container") {
		t.Errorf("GetContainerInitRootPID(nonexistent) = %v, want container not found error", err)
	}

	k.GlobalInit().Release(k.SupervisorContext())
	k.TestOnlySetGlobalInit(nil)
	if err := l.GetContainerInitRootPID(&ContainerArgs{}, &pid); err == nil || !strings.Contains(err.Error(), "sandbox has no global init process") {
		t.Errorf("GetContainerInitRootPID(empty, nil global init) = %v, want no global init error", err)
	}
}

func TestGetContainerInitRootPIDRegisteredContainer(t *testing.T) {
	k, err := testutil.Boot()
	if err != nil {
		t.Fatalf("testutil.Boot() failed: %v", err)
	}
	defer k.Timekeeper().Destroy()

	ctx := k.SupervisorContext()
	creds := auth.CredentialsFromContext(ctx)
	mntns, err := k.VFS().NewMountNamespace(ctx, creds, "", "tmpfs", &vfs.MountOptions{}, k)
	if err != nil {
		t.Fatalf("NewMountNamespace() failed: %v", err)
	}
	defer mntns.DecRef(ctx)
	root := mntns.Root(ctx)
	defer root.DecRef(ctx)

	mntns.IncRef()
	if _, err := testutil.CreateTask(ctx, "init", k.GlobalInit(), mntns, root, root); err != nil {
		t.Fatalf("CreateTask(global init) failed: %v", err)
	}

	// Place the registered container's init in a child PID namespace so its
	// child PID is 1 while its root PID namespace ID is 2.
	childPIDNS := k.RootPIDNamespace().NewChild(ctx, k, k.RootUserNamespace())
	defer childPIDNS.DecRef(ctx)
	tgRegistered := k.NewThreadGroup(childPIDNS, kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
	mntns.IncRef()
	if _, err := testutil.CreateTask(ctx, "registered", tgRegistered, mntns, root, root); err != nil {
		t.Fatalf("CreateTask(registered) failed: %v", err)
	}
	wantRegisteredPID := int32(k.RootPIDNamespace().IDOfThreadGroup(tgRegistered))
	if wantRegisteredPID <= 1 {
		t.Fatalf("registered container root PID = %d, want > 1", wantRegisteredPID)
	}

	// Create an additional thread group in the root PID namespace to ensure
	// registered containers resolve to their containerMap entry, while an empty
	// ContainerID always resolves to GlobalInit.
	tgOther := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
	mntns.IncRef()
	if _, err := testutil.CreateTask(ctx, "other", tgOther, mntns, root, root); err != nil {
		t.Fatalf("CreateTask(other) failed: %v", err)
	}

	tgExited := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
	defer tgExited.Release(ctx)

	l := &Lifecycle{
		Kernel: k,
		containerMap: map[string]*Container{
			"cid":    {containerID: "cid", tg: tgRegistered, state: stateRunning},
			"":       {containerID: "", tg: tgOther, state: stateRunning},
			"exited": {containerID: "exited", tg: tgExited, state: stateStopped},
		},
	}

	var gotPID int32
	if err := l.GetContainerInitRootPID(&ContainerArgs{ContainerID: "cid"}, &gotPID); err != nil {
		t.Fatalf("GetContainerInitRootPID(cid) failed: %v", err)
	}
	if gotPID != wantRegisteredPID {
		t.Errorf("GetContainerInitRootPID(cid) = %d, want %d", gotPID, wantRegisteredPID)
	}

	gotPID = 0
	if err := l.GetContainerInitRootPID(&ContainerArgs{}, &gotPID); err != nil {
		t.Fatalf("GetContainerInitRootPID(empty) failed: %v", err)
	}
	if gotPID != 1 {
		t.Errorf("GetContainerInitRootPID(empty) = %d, want 1 (global init)", gotPID)
	}

	if err := l.GetContainerInitRootPID(&ContainerArgs{ContainerID: "exited"}, &gotPID); err == nil || !strings.Contains(err.Error(), "init process has exited") {
		t.Errorf("GetContainerInitRootPID(exited) = %v, want exited error", err)
	}

	if err := l.GetContainerInitRootPID(&ContainerArgs{ContainerID: "unknown"}, &gotPID); err == nil || !strings.Contains(err.Error(), "failed to find process associated with container") {
		t.Errorf("GetContainerInitRootPID(unknown) = %v, want container not found error", err)
	}
}
