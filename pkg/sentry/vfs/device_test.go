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

package vfs

import (
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
)

func TestGetSharedDynamicCharDevMajor(t *testing.T) {
	ctx := contexttest.Context(t)
	vfsObj := &VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}

	first, err := vfsObj.GetSharedDynamicCharDevMajor(CheckpointDeviceMajorKey)
	if err != nil {
		t.Fatalf("GetSharedDynamicCharDevMajor(%d) failed: %v", CheckpointDeviceMajorKey, err)
	}
	// Repeated allocations for the same key must return the same major number
	// without consuming additional ones; in particular, many more allocations
	// than the number of dynamic major numbers available must succeed.
	for i := 0; i < 1000; i++ {
		got, err := vfsObj.GetSharedDynamicCharDevMajor(CheckpointDeviceMajorKey)
		if err != nil {
			t.Fatalf("GetSharedDynamicCharDevMajor(%d) failed after %d calls: %v", CheckpointDeviceMajorKey, i+1, err)
		}
		if got != first {
			t.Fatalf("GetSharedDynamicCharDevMajor(%d) = %d, want %d", CheckpointDeviceMajorKey, got, first)
		}
	}

	// Distinct keys must get distinct major numbers.
	second, err := vfsObj.GetSharedDynamicCharDevMajor(FSCheckpointDeviceMajorKey)
	if err != nil {
		t.Fatalf("GetSharedDynamicCharDevMajor(%d) failed: %v", FSCheckpointDeviceMajorKey, err)
	}
	if second == first {
		t.Errorf("GetSharedDynamicCharDevMajor(%d) = %d, want != %d", FSCheckpointDeviceMajorKey, second, first)
	}

	// Shared major numbers must not be handed out by
	// GetDynamicCharDevMajor().
	for {
		major, err := vfsObj.GetDynamicCharDevMajor()
		if err != nil {
			break
		}
		if major == first || major == second {
			t.Fatalf("GetDynamicCharDevMajor() = %d, which is already reserved for a shared key", major)
		}
	}
}

type testCharDevice struct {
	id     int
	openFn func(ctx context.Context) (*FileDescription, error)
}

func (d *testCharDevice) Open(ctx context.Context, _ *Mount, _ *Dentry, _ OpenOptions) (*FileDescription, error) {
	if d.openFn != nil {
		return d.openFn(ctx)
	}
	return nil, nil
}

func TestUnregisterDevice(t *testing.T) {
	ctx := contexttest.Context(t)
	vfsObj := &VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}

	dev1 := &testCharDevice{id: 1}
	dev2 := &testCharDevice{id: 2}
	if vfsObj.UnregisterDevice(CharDevice, 240, 1, dev1) {
		t.Fatalf("UnregisterDevice on missing device = true, want false")
	}
	if err := vfsObj.RegisterDevice(CharDevice, 240, 1, dev1, &RegisterDeviceOptions{}); err != nil {
		t.Fatalf("RegisterDevice: %v", err)
	}
	if vfsObj.UnregisterDevice(CharDevice, 240, 1, dev2) {
		t.Fatalf("UnregisterDevice with mismatched device = true, want false")
	}
	if !vfsObj.IsDeviceRegistered(CharDevice, 240, 1) {
		t.Fatalf("device missing after mismatched UnregisterDevice")
	}
	if !vfsObj.UnregisterDevice(CharDevice, 240, 1, dev1) {
		t.Fatalf("UnregisterDevice with matching device = false, want true")
	}
	if vfsObj.IsDeviceRegistered(CharDevice, 240, 1) {
		t.Fatalf("device still registered after UnregisterDevice")
	}
	if err := vfsObj.RegisterDevice(CharDevice, 240, 1, dev2, &RegisterDeviceOptions{}); err != nil {
		t.Fatalf("RegisterDevice after unregister: %v", err)
	}
}

func TestGetSharedDynamicCharDevNumber(t *testing.T) {
	ctx := contexttest.Context(t)
	vfsObj := &VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}

	// Allocate more devices than total dynamic majors (149) to verify all share
	// one major and receive distinct minors.
	var sharedMajor uint32
	for i := uint32(0); i < 200; i++ {
		major, minor, err := vfsObj.GetSharedDynamicCharDevNumber(CUSEDeviceMajorKey)
		if err != nil {
			t.Fatalf("GetSharedDynamicCharDevNumber iter %d: %v", i, err)
		}
		if i == 0 {
			sharedMajor = major
		} else if major != sharedMajor {
			t.Fatalf("iter %d: major = %d, want %d", i, major, sharedMajor)
		}
		if minor != i {
			t.Fatalf("iter %d: minor = %d, want %d", i, minor, i)
		}
	}

	// Mismatched major is ignored.
	vfsObj.PutSharedDynamicCharDevNumber(CUSEDeviceMajorKey, sharedMajor+1, 5)
	if major, minor, err := vfsObj.GetSharedDynamicCharDevNumber(CUSEDeviceMajorKey); err != nil || major != sharedMajor || minor != 200 {
		t.Fatalf("after mismatched put: got (%d, %d, %v), want (%d, 200, nil)", major, minor, err, sharedMajor)
	}

	// Releasing a lower minor makes it reusable.
	vfsObj.PutSharedDynamicCharDevNumber(CUSEDeviceMajorKey, sharedMajor, 5)
	if major, minor, err := vfsObj.GetSharedDynamicCharDevNumber(CUSEDeviceMajorKey); err != nil || major != sharedMajor || minor != 5 {
		t.Fatalf("after put(5): got (%d, %d, %v), want (%d, 5, nil)", major, minor, err, sharedMajor)
	}
}

func TestOpenDeviceSpecialFileDropsDevicesMu(t *testing.T) {
	ctx := contexttest.Context(t)
	vfsObj := &VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}

	other := &testCharDevice{id: 2}
	reentrant := &testCharDevice{
		id: 1,
		openFn: func(context.Context) (*FileDescription, error) {
			if err := vfsObj.RegisterDevice(CharDevice, 241, 2, other, &RegisterDeviceOptions{}); err != nil {
				return nil, err
			}
			if !vfsObj.UnregisterDevice(CharDevice, 241, 2, other) {
				t.Errorf("UnregisterDevice inside Open = false, want true")
			}
			return nil, linuxerr.EAGAIN
		},
	}
	if err := vfsObj.RegisterDevice(CharDevice, 241, 1, reentrant, &RegisterDeviceOptions{}); err != nil {
		t.Fatalf("RegisterDevice: %v", err)
	}
	if _, err := vfsObj.OpenDeviceSpecialFile(ctx, nil, nil, CharDevice, 241, 1, &OpenOptions{}); err != linuxerr.EAGAIN {
		t.Fatalf("OpenDeviceSpecialFile = %v, want EAGAIN", err)
	}
}
