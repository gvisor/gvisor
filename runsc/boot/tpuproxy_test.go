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
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
	"gvisor.dev/gvisor/pkg/sentry/devices/tpuproxy/vfio"
)

func TestGetTPUBDFsInGroupFromSysfsChrootLayout(t *testing.T) {
	// Mirror the sentry chroot layout built by tpuProxyUpdateChroot: only
	// /sys/devices/pci* and /sys/kernel/iommu_groups/<group> exist (no /sys/bus).
	sysfsRoot := filepath.Join(t.TempDir(), "sys")

	type devSpec struct {
		group  string
		bdf    string
		vendor string
	}
	devs := []devSpec{
		{group: "0", bdf: "0000:00:08.0", vendor: "0x1ae0\n"},
		{group: "1", bdf: "0000:00:07.0", vendor: "0x1ae0\n"},
		{group: "1", bdf: "0000:00:06.0", vendor: "0x8086\n"},
	}

	for _, d := range devs {
		devDir := filepath.Join(sysfsRoot, "devices", "pci0000:00", d.bdf)
		if err := os.MkdirAll(devDir, 0755); err != nil {
			t.Fatalf("MkdirAll(%q): %v", devDir, err)
		}
		if err := os.WriteFile(filepath.Join(devDir, "vendor"), []byte(d.vendor), 0444); err != nil {
			t.Fatalf("WriteFile vendor: %v", err)
		}
		groupDevsDir := filepath.Join(sysfsRoot, "kernel", "iommu_groups", d.group, "devices")
		if err := os.MkdirAll(groupDevsDir, 0755); err != nil {
			t.Fatalf("MkdirAll(%q): %v", groupDevsDir, err)
		}
		target := filepath.Join("..", "..", "..", "..", "devices", "pci0000:00", d.bdf)
		if err := os.Symlink(target, filepath.Join(groupDevsDir, d.bdf)); err != nil {
			t.Fatalf("Symlink(%q): %v", target, err)
		}
	}

	got0, err := getTPUBDFsInGroupFromSysfs(sysfsRoot, 0)
	if err != nil {
		t.Fatalf("getTPUBDFsInGroupFromSysfs(0) failed: %v", err)
	}
	if diff := cmp.Diff([]string{"0000:00:08.0"}, got0); diff != "" {
		t.Errorf("group 0 BDFs mismatch (-want +got):\n%s", diff)
	}

	got1, err := getTPUBDFsInGroupFromSysfs(sysfsRoot, 1)
	if err != nil {
		t.Fatalf("getTPUBDFsInGroupFromSysfs(1) failed: %v", err)
	}
	if diff := cmp.Diff([]string{"0000:00:07.0"}, got1); diff != "" {
		t.Errorf("group 1 BDFs mismatch (-want +got):\n%s", diff)
	}
}

func TestMakeTPUDeviceRemappingSwappedGroups(t *testing.T) {
	oldIDs := []vfio.TPUDeviceRemapID{
		{BDF: "0000:00:07.0", GroupNum: 2},
		{BDF: "0000:00:08.0", GroupNum: 1},
		{BDF: "0000:00:09.0", GroupNum: 3},
		{BDF: "0000:00:0a.0", GroupNum: 0},
	}
	newIDs := []vfio.TPUDeviceRemapID{
		{BDF: "0000:00:07.0", GroupNum: 2},
		{BDF: "0000:00:08.0", GroupNum: 3},
		{BDF: "0000:00:09.0", GroupNum: 1},
		{BDF: "0000:00:0a.0", GroupNum: 0},
	}

	dr, err := makeTPUDeviceRemapping(oldIDs, newIDs)
	if err != nil {
		t.Fatalf("makeTPUDeviceRemapping failed: %v", err)
	}
	wantNewByOld := map[uint32]uint32{0: 0, 1: 3, 2: 2, 3: 1}
	if diff := cmp.Diff(wantNewByOld, dr.NewGroupByOldGroup); diff != "" {
		t.Errorf("NewGroupByOldGroup mismatch (-want +got):\n%s", diff)
	}
	wantOldByNew := map[uint32]uint32{0: 0, 1: 3, 2: 2, 3: 1}
	if diff := cmp.Diff(wantOldByNew, dr.OldGroupByNewGroup); diff != "" {
		t.Errorf("OldGroupByNewGroup mismatch (-want +got):\n%s", diff)
	}
}

func TestMakeTPUDeviceRemappingRespectsContainerAllocations(t *testing.T) {
	// Container A had group 0 and is restored with group 5 (higher BDF);
	// Container B had group 1 and is restored with group 4 (lower BDF).
	// Pairing must stay within each container's allocation (0->5, 1->4)
	// rather than crossing containers in global BDF order (0->4, 1->5).
	oldIDs := []vfio.TPUDeviceRemapID{
		{ContainerName: "a", BDF: "0000:00:01.0", GroupNum: 0},
		{ContainerName: "b", BDF: "0000:00:02.0", GroupNum: 1},
	}
	newIDs := []vfio.TPUDeviceRemapID{
		{ContainerName: "a", BDF: "0000:00:08.0", GroupNum: 5},
		{ContainerName: "b", BDF: "0000:00:07.0", GroupNum: 4},
	}

	dr, err := makeTPUDeviceRemapping(oldIDs, newIDs)
	if err != nil {
		t.Fatalf("makeTPUDeviceRemapping failed: %v", err)
	}
	wantNewByOld := map[uint32]uint32{0: 5, 1: 4}
	if diff := cmp.Diff(wantNewByOld, dr.NewGroupByOldGroup); diff != "" {
		t.Errorf("NewGroupByOldGroup mismatch (-want +got):\n%s", diff)
	}
	wantOldByNew := map[uint32]uint32{5: 0, 4: 1}
	if diff := cmp.Diff(wantOldByNew, dr.OldGroupByNewGroup); diff != "" {
		t.Errorf("OldGroupByNewGroup mismatch (-want +got):\n%s", diff)
	}
}

func TestMakeTPUDeviceRemappingRejectsCrossContainerConflict(t *testing.T) {
	// Container A and B both saved different groups, but restore assigns the
	// same host group to both containers.
	oldIDs := []vfio.TPUDeviceRemapID{
		{ContainerName: "a", BDF: "0000:00:01.0", GroupNum: 0},
		{ContainerName: "b", BDF: "0000:00:02.0", GroupNum: 1},
	}
	newIDs := []vfio.TPUDeviceRemapID{
		{ContainerName: "a", BDF: "0000:00:08.0", GroupNum: 5},
		{ContainerName: "b", BDF: "0000:00:08.0", GroupNum: 5},
	}

	if _, err := makeTPUDeviceRemapping(oldIDs, newIDs); err == nil {
		t.Fatal("makeTPUDeviceRemapping succeeded, want error on cross-container merge conflict")
	}
}

func TestMakeTPUDeviceRemappingLegacyMetadata(t *testing.T) {
	// Checkpoints saved before ContainerName was recorded have empty
	// ContainerName in oldIDs, while restore populates ContainerName in newIDs.
	oldIDs := []vfio.TPUDeviceRemapID{
		{BDF: "0000:00:07.0", GroupNum: 1},
		{BDF: "0000:00:08.0", GroupNum: 2},
	}
	newIDs := []vfio.TPUDeviceRemapID{
		{ContainerName: "vllm", BDF: "0000:00:07.0", GroupNum: 4},
		{ContainerName: "vllm", BDF: "0000:00:08.0", GroupNum: 5},
	}

	dr, err := makeTPUDeviceRemapping(oldIDs, newIDs)
	if err != nil {
		t.Fatalf("makeTPUDeviceRemapping failed: %v", err)
	}
	wantNewByOld := map[uint32]uint32{1: 4, 2: 5}
	if diff := cmp.Diff(wantNewByOld, dr.NewGroupByOldGroup); diff != "" {
		t.Errorf("NewGroupByOldGroup mismatch (-want +got):\n%s", diff)
	}
}
