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

package cgroupfs

import (
	"bytes"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/state"
)

func TestCgroupCreatorOwnerSaveRestore(t *testing.T) {
	owner := &kernel.ContainerCPUOwner{}
	roots := []any{owner, &cgroupInode{creator: owner}}
	var buf bytes.Buffer
	if _, err := state.Save(context.Background(), &buf, &roots); err != nil {
		t.Fatal(err)
	}
	var restored []any
	if _, err := state.Load(context.Background(), &buf, &restored); err != nil {
		t.Fatal(err)
	}
	restoredOwner := restored[0].(*kernel.ContainerCPUOwner)
	cg := restored[1].(*cgroupInode)
	if restoredOwner == owner || cg.creator != restoredOwner {
		t.Fatal("cgroup creator lost shared logical owner identity across restore")
	}
	if !cg.HasContainerCPUOwner(restoredOwner) {
		t.Fatal("empty restored cgroup rejected its logical creator")
	}
}
