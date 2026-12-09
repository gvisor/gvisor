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

	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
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
