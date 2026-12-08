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

package nvproxy

import (
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// registerForTest registers nvproxy.
func registerForTest(t *testing.T) (*vfs.VirtualFilesystem, *DeviceInfo) {
	t.Helper()
	Init()
	ctx := context.Background()
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init(): %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	devInfo, err := Register(vfsObj, &Options{
		DriverVersion: LatestDriver(),
		DriverCaps:    nvconf.CapCompute,
		HostSettings:  &nvconf.HostSettings{ProcDriverNvidiaParams: "ModifyDeviceFiles: 1\n"},
	})
	if err != nil {
		t.Fatalf("Register(): %v", err)
	}
	return vfsObj, devInfo
}

// nvcapFiles returns the paths of the nvcaps in /proc/driver/nvidia.
func nvcapFiles(vfsObj *vfs.VirtualFilesystem) []string {
	files := ProcfsInfoFromVFS(vfsObj).StaticFiles
	delete(files, "params")
	return slices.Sorted(maps.Keys(files))
}

func TestRegisterNVCaps(t *testing.T) {
	fabric := nvconf.NVCap{Path: "fabric-imex-mgmt", Minor: 7, Mode: 0o400}
	gi1 := nvconf.NVCap{Path: "gpu0/mig/gi1/access", Minor: 11, Mode: 0o444}
	gi2 := nvconf.NVCap{Path: "gpu0/mig/gi2/access", Minor: 12, Mode: 0o444}
	vfsObj, devInfo := registerForTest(t)
	if devInfo.CapsDevMajor == 0 {
		t.Fatalf("Register() allocated no major number for the nvcap devices")
	}
	if err := RegisterNVCaps(vfsObj, "a", []nvconf.NVCap{fabric, gi1}); err != nil {
		t.Fatalf("RegisterNVCaps(): %v", err)
	}
	// An nvcap can be registered again, and twice in one list.
	if err := RegisterNVCaps(vfsObj, "a", []nvconf.NVCap{gi1, gi2, gi2}); err != nil {
		t.Fatalf("RegisterNVCaps(): %v", err)
	}

	for _, c := range []nvconf.NVCap{fabric, gi1, gi2} {
		dev, ok := vfsObj.GetRegisteredDevice(vfs.CharDevice, devInfo.CapsDevMajor, c.Minor).(*openOnlyDevice)
		if !ok {
			t.Errorf("the device of the nvcap %q is not registered", c.Path)
			continue
		}
		if dev.nvcapPath != c.Path || dev.relpath != c.DevicePath() {
			t.Errorf("the device of the nvcap %q is of %q, at %q", c.Path, dev.nvcapPath, dev.relpath)
		}
	}
	want := []string{"capabilities/fabric-imex-mgmt", "capabilities/gpu0/mig/gi1/access", "capabilities/gpu0/mig/gi2/access"}
	if got := nvcapFiles(vfsObj); !slices.Equal(got, want) {
		t.Errorf("/proc/driver/nvidia has the nvcaps %v, want %v", got, want)
	}
	// The file never lets the application change the device's file.
	wantFile := "DeviceFileMinor: 11\nDeviceFileMode: 292\nDeviceFileModify: 0\n"
	if got := ProcfsInfoFromVFS(vfsObj).StaticFiles["capabilities/gpu0/mig/gi1/access"]; got != wantFile {
		t.Errorf("the file of the nvcap is %q, want %q", got, wantFile)
	}
}

func TestRegisterNVCapsSameMinor(t *testing.T) {
	// Two nvcaps can't have the same device.
	vfsObj, _ := registerForTest(t)
	if err := RegisterNVCaps(vfsObj, "a", []nvconf.NVCap{{Path: "fabric-imex-mgmt", Minor: 7, Mode: 0o400}}); err != nil {
		t.Fatalf("RegisterNVCaps(): %v", err)
	}
	err := RegisterNVCaps(vfsObj, "a", []nvconf.NVCap{{Path: "gpu0/mig/gi1/access", Minor: 7, Mode: 0o444}})
	if err == nil {
		t.Errorf("RegisterNVCaps() of an nvcap with the minor number of another succeeded")
	}
	// Neither can two nvcaps of one list, and none of the list is registered.
	err = RegisterNVCaps(vfsObj, "a", []nvconf.NVCap{{Path: "gpu0/mig/gi1/access", Minor: 11, Mode: 0o444}, {Path: "gpu0/mig/gi2/access", Minor: 11, Mode: 0o444}})
	if err == nil {
		t.Errorf("RegisterNVCaps() of two nvcaps with the same minor number succeeded")
	}
	if got, want := nvcapFiles(vfsObj), []string{"capabilities/fabric-imex-mgmt"}; !slices.Equal(got, want) {
		t.Errorf("/proc/driver/nvidia has the nvcaps %v, want %v", got, want)
	}
}

func TestCheckNVCapFile(t *testing.T) {
	fabric := nvconf.NVCap{Path: "fabric-imex-mgmt", Minor: 7, Mode: 0o400}
	gi1 := nvconf.NVCap{Path: "gpu0/mig/gi1/access", Minor: 11, Mode: 0o444}
	vfsObj, devInfo := registerForTest(t)
	if err := RegisterNVCaps(vfsObj, "a", []nvconf.NVCap{fabric, gi1}); err != nil {
		t.Fatalf("RegisterNVCaps(): %v", err)
	}
	nvp := nvproxyFromVFS(vfsObj)
	// fileOf returns a file of the nvcap's device that the container opened.
	fileOf := func(c nvconf.NVCap, containerName string) *openOnlyFD {
		return &openOnlyFD{
			dev:           vfsObj.GetRegisteredDevice(vfs.CharDevice, devInfo.CapsDevMajor, c.Minor).(*openOnlyDevice),
			containerName: containerName,
		}
	}
	otherVFS, _ := registerForTest(t)
	for _, tc := range []struct {
		name      string
		file      vfs.FileDescriptionImpl
		isAllowed func(nvcapPath string) bool
		wantErr   bool
	}{
		{name: "nvcap that the container opened", file: fileOf(fabric, "a"), isAllowed: nvcapPathIs(fabric.Path)},
		// Another container opened the file and passed it on.
		{name: "nvcap that another container opened", file: fileOf(fabric, "b"), isAllowed: nvcapPathIs(fabric.Path), wantErr: true},
		{name: "nvcap that the request does not need", file: fileOf(gi1, "a"), isAllowed: nvcapPathIs(fabric.Path), wantErr: true},
		{name: "device that is not of an nvcap", file: &openOnlyFD{dev: &openOnlyDevice{nvp: nvp, relpath: "nvidia-caps-imex-channels/channel0"}, containerName: "a"}, isAllowed: nvcapPathIs(fabric.Path), wantErr: true},
		{name: "device of another nvproxy", file: &openOnlyFD{dev: &openOnlyDevice{nvp: nvproxyFromVFS(otherVFS), relpath: fabric.DevicePath(), nvcapPath: fabric.Path}, containerName: "a"}, isAllowed: nvcapPathIs(fabric.Path), wantErr: true},
		{name: "file that is not of a device", file: &frontendFD{containerName: "a"}, isAllowed: nvcapPathIs(fabric.Path), wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := nvp.checkNVCapFile("a", "a", tc.file, tc.isAllowed)
			if (err != nil) != tc.wantErr {
				t.Fatalf("checkNVCapFile() = %v, want error: %t", err, tc.wantErr)
			}
			if err == nil && got != tc.file {
				t.Errorf("checkNVCapFile() returned another file")
			}
		})
	}
	// The container opened the file, but no longer has the nvcap.
	nvp.useDevGofer = true
	if _, err := nvp.checkNVCapFile("a", "a", fileOf(fabric, "a"), nvcapPathIs(fabric.Path)); err != nil {
		t.Errorf("checkNVCapFile() = %v for a container that has the nvcap", err)
	}
	// Another container opened the frontend device and the nvcap device, and
	// passed both on.
	if _, err := nvp.checkNVCapFile("b", "a", fileOf(fabric, "a"), nvcapPathIs(fabric.Path)); err == nil {
		t.Errorf("checkNVCapFile() succeeded for a container that opened neither device")
	}
	if err := RegisterNVCaps(vfsObj, "a", []nvconf.NVCap{gi1}); err != nil {
		t.Fatalf("RegisterNVCaps(): %v", err)
	}
	if _, err := nvp.checkNVCapFile("a", "a", fileOf(fabric, "a"), nvcapPathIs(fabric.Path)); err == nil {
		t.Errorf("checkNVCapFile() succeeded for a container that does not have the nvcap")
	}
}

func TestContainerHasNVCap(t *testing.T) {
	fabric := nvconf.NVCap{Path: "fabric-imex-mgmt", Minor: 7, Mode: 0o400}
	gi1 := nvconf.NVCap{Path: "gpu0/mig/gi1/access", Minor: 11, Mode: 0o444}
	gi2 := nvconf.NVCap{Path: "gpu0/mig/gi2/access", Minor: 12, Mode: 0o444}
	vfsObj, _ := registerForTest(t)
	nvp := nvproxyFromVFS(vfsObj)
	nvp.useDevGofer = true
	for name, nvcaps := range map[string][]nvconf.NVCap{"a": {fabric, gi1}, "b": {gi2}, "c": nil} {
		if err := RegisterNVCaps(vfsObj, name, nvcaps); err != nil {
			t.Fatalf("RegisterNVCaps(): %v", err)
		}
	}
	for _, tc := range []struct {
		containerName string
		nvcap         nvconf.NVCap
		want          bool
	}{
		{containerName: "a", nvcap: fabric, want: true},
		{containerName: "a", nvcap: gi1, want: true},
		// The device of the nvcap of another container is registered, and
		// may be in the device gofer of this one.
		{containerName: "a", nvcap: gi2},
		{containerName: "b", nvcap: gi2, want: true},
		{containerName: "b", nvcap: gi1},
		{containerName: "c", nvcap: gi1},
		{containerName: "unknown", nvcap: gi1},
	} {
		if got := nvp.containerHasNVCap(tc.containerName, tc.nvcap.Path); got != tc.want {
			t.Errorf("containerHasNVCap(%q, %q) = %t, want %t", tc.containerName, tc.nvcap.Path, got, tc.want)
		}
	}
}

func TestUnregisterContainerNVCaps(t *testing.T) {
	gi1 := nvconf.NVCap{Path: "gpu0/mig/gi1/access", Minor: 11, Mode: 0o444}
	vfsObj, _ := registerForTest(t)
	nvp := nvproxyFromVFS(vfsObj)
	nvp.useDevGofer = true
	for _, name := range []string{"a", "b"} {
		if err := RegisterNVCaps(vfsObj, name, []nvconf.NVCap{gi1}); err != nil {
			t.Fatalf("RegisterNVCaps(): %v", err)
		}
	}
	UnregisterContainerNVCaps(vfsObj, "a")
	if nvp.containerHasNVCap("a", gi1.Path) {
		t.Errorf("container a has the nvcap %q after UnregisterContainerNVCaps()", gi1.Path)
	}
	if !nvp.containerHasNVCap("b", gi1.Path) {
		t.Errorf("container b does not have the nvcap %q", gi1.Path)
	}
	if _, ok := nvp.containerNVCaps["a"]; ok {
		t.Errorf("containerNVCaps still has container a")
	}
	// The device stays registered for the other containers.
	if got, want := nvcapFiles(vfsObj), []string{"capabilities/" + gi1.Path}; !slices.Equal(got, want) {
		t.Errorf("nvcap files = %v, want %v", got, want)
	}
}

func TestRestoreContainerNVCaps(t *testing.T) {
	gi1 := nvconf.NVCap{Path: "gpu0/mig/gi1/access", Minor: 11, Mode: 0o444}
	gi2 := nvconf.NVCap{Path: "gpu0/mig/gi2/access", Minor: 12, Mode: 0o444}
	gi2Moved := gi2
	gi2Moved.Minor = 13
	for _, tc := range []struct {
		name string
		now  ContainerNVCaps
		// want has the nvcaps of the containers a and b.
		want [2][]string
	}{
		{name: "same", now: ContainerNVCaps{"a": {gi1, gi2}, "b": {gi2}}, want: [2][]string{{gi1.Path, gi2.Path}, {gi2.Path}}},
		// A container does not get an nvcap that it does not have in the
		// checkpoint.
		{name: "more", now: ContainerNVCaps{"a": {gi1, gi2}, "b": {gi1, gi2}}, want: [2][]string{{gi1.Path, gi2.Path}, {gi2.Path}}},
		{name: "fewer", now: ContainerNVCaps{"a": {gi1}, "b": {gi2}}, want: [2][]string{{gi1.Path}, {gi2.Path}}},
		{name: "another container's", now: ContainerNVCaps{"a": {gi1, gi2}, "c": {gi2}}, want: [2][]string{{gi1.Path, gi2.Path}, nil}},
		{name: "another minor", now: ContainerNVCaps{"a": {gi1, gi2}, "b": {gi2Moved}}, want: [2][]string{{gi1.Path, gi2.Path}, nil}},
		{name: "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vfsObj, _ := registerForTest(t)
			nvp := nvproxyFromVFS(vfsObj)
			nvp.useDevGofer = true
			for name, nvcaps := range map[string][]nvconf.NVCap{"a": {gi1, gi2}, "b": {gi2}, "c": nil} {
				if err := RegisterNVCaps(vfsObj, name, nvcaps); err != nil {
					t.Fatalf("RegisterNVCaps(): %v", err)
				}
			}
			nvp.restoreContainerNVCaps(tc.now)
			for i, name := range []string{"a", "b"} {
				if got := slices.Sorted(maps.Keys(nvp.containerNVCaps[name])); !slices.Equal(got, tc.want[i]) {
					t.Errorf("container %q has the nvcaps %v, want %v", name, got, tc.want[i])
				}
			}
			if got := len(nvp.containerNVCaps["c"]); got != 0 {
				t.Errorf("container c has %d nvcaps, want none", got)
			}
		})
	}
}

func TestCheckRestoredNVCapDevice(t *testing.T) {
	gi1 := nvconf.NVCap{Path: "gpu0/mig/gi1/access", Minor: 11, Mode: 0o444}
	gi1Moved := gi1
	gi1Moved.Minor = 13
	vfsObj, _ := registerForTest(t)
	nvp := nvproxyFromVFS(vfsObj)
	dev := &openOnlyDevice{nvp: nvp, relpath: gi1.DevicePath(), nvcapPath: gi1.Path}
	for _, tc := range []struct {
		name        string
		now         ContainerNVCaps
		useDevGofer bool
		wantErr     bool
	}{
		{name: "has", now: ContainerNVCaps{"a": {gi1}}, useDevGofer: true},
		{name: "another container has", now: ContainerNVCaps{"b": {gi1}}, useDevGofer: true, wantErr: true},
		{name: "another device", now: ContainerNVCaps{"a": {gi1Moved}}, useDevGofer: true, wantErr: true},
		{name: "none", useDevGofer: true, wantErr: true},
		// Without device gofers, there is one container.
		{name: "one container", now: ContainerNVCaps{"b": {gi1}}},
		{name: "one container without the nvcap", now: ContainerNVCaps{"b": {gi1Moved}}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nvp.useDevGofer = tc.useDevGofer
			ctx := context.Background()
			if tc.now != nil {
				ctx = context.WithValue(ctx, CtxContainerNVCaps, tc.now)
			}
			if err := checkRestoredNVCapDevice(ctx, "a", dev); (err != nil) != tc.wantErr {
				t.Errorf("checkRestoredNVCapDevice() = %v, want error: %t", err, tc.wantErr)
			}
		})
	}
}

// panics returns true if f panics.
func panics(f func()) (panicked bool) {
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	f()
	return false
}

func TestSaveRestoreChecksNVCaps(t *testing.T) {
	gi1 := nvconf.NVCap{Path: "gpu0/mig/gi1/access", Minor: 11, Mode: 0o444}
	gi2 := nvconf.NVCap{Path: "gpu0/mig/gi2/access", Minor: 12, Mode: 0o444}
	vfsObj, devInfo := registerForTest(t)
	nvp := nvproxyFromVFS(vfsObj)
	nvp.useDevGofer = true
	if err := RegisterNVCaps(vfsObj, "a", []nvconf.NVCap{gi1, gi2}); err != nil {
		t.Fatalf("RegisterNVCaps(): %v", err)
	}
	file := &openOnlyFD{
		dev:           vfsObj.GetRegisteredDevice(vfs.CharDevice, devInfo.CapsDevMajor, gi2.Minor).(*openOnlyDevice),
		containerName: "a",
	}
	if panics(file.beforeSave) {
		t.Errorf("beforeSave() panicked for a file of an nvcap that the container has")
	}

	// The container is assigned fewer nvcaps when the sandbox is restored.
	// It keeps those, but a file of another one cannot be restored.
	ctx := context.WithValue(context.Background(), CtxContainerNVCaps, ContainerNVCaps{"a": {gi1}})
	nvp.afterLoad(ctx)
	if !nvp.containerHasNVCap("a", gi1.Path) || nvp.containerHasNVCap("a", gi2.Path) {
		t.Errorf("the container has the nvcaps %v after afterLoad(), want only %q", nvp.containerNVCaps["a"], gi1.Path)
	}
	if !panics(func() { file.afterLoad(ctx) }) {
		t.Errorf("openOnlyFD.afterLoad() succeeded for a container that does not have the nvcap")
	}
	nvp.afterLoad(context.Background())
	if nvp.containerHasNVCap("a", gi1.Path) {
		t.Errorf("the container has the nvcap %q after afterLoad() without the nvcaps of the containers", gi1.Path)
	}
	if err := RegisterNVCaps(vfsObj, "a", []nvconf.NVCap{gi1, gi2}); err != nil {
		t.Fatalf("RegisterNVCaps(): %v", err)
	}

	// The container is destroyed, and another one has its file.
	UnregisterContainerNVCaps(vfsObj, "a")
	if !panics(file.beforeSave) {
		t.Errorf("beforeSave() succeeded for a file of an nvcap that the container no longer has")
	}
	obj := &nvcapObject{nvcapDevice: file.dev, containerName: "a"}
	client := &rootClient{resources: map[nvgpu.Handle]*object{{Val: 1}: &obj.object}}
	obj.impl = obj
	obj.nvp = nvp
	nvp.clients[nvgpu.Handle{Val: 1}] = client
	if !panics(nvp.beforeSave) {
		t.Errorf("nvproxy.beforeSave() succeeded for an object of an nvcap that the container no longer has")
	}
	ctx = context.WithValue(context.Background(), CtxContainerNVCaps, ContainerNVCaps{"a": {gi1}})
	if err := obj.Restore(ctx); err == nil || !strings.Contains(err.Error(), "does not have it now") {
		t.Errorf("nvcapObject.Restore() = %v for a container that does not have the nvcap", err)
	}
}

func TestRegisterNVCapsWithoutNvproxy(t *testing.T) {
	ctx := context.Background()
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init(): %v", err)
	}
	defer vfsObj.Release(ctx)
	if err := RegisterNVCaps(vfsObj, "a", []nvconf.NVCap{{Path: "fabric-imex-mgmt", Minor: 7}}); err == nil {
		t.Errorf("RegisterNVCaps() succeeded before Register()")
	}
}

// Containers that start at the same time can register their nvcaps.
func TestRegisterNVCapsConcurrent(t *testing.T) {
	vfsObj, _ := registerForTest(t)
	var wg sync.WaitGroup
	for _, c := range []nvconf.NVCap{{Path: "cap7", Minor: 7, Mode: 0o400}, {Path: "cap8", Minor: 8, Mode: 0o400}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := RegisterNVCaps(vfsObj, "a", []nvconf.NVCap{c}); err != nil {
				t.Errorf("RegisterNVCaps(%s): %v", c.Path, err)
			}
		}()
	}
	wg.Wait()
	if got, want := nvcapFiles(vfsObj), []string{"capabilities/cap7", "capabilities/cap8"}; !slices.Equal(got, want) {
		t.Errorf("/proc/driver/nvidia has the nvcaps %v, want %v", got, want)
	}
}

func TestIsMNCCNVCap(t *testing.T) {
	for path, want := range map[string]bool{
		nvconf.NVCapMNCCManagement:       true,
		nvconf.NVCapFabricIMEXManagement: true,
		"mig/monitor":                    false,
		"":                               false,
	} {
		if got := isMNCCNVCap(path); got != want {
			t.Errorf("isMNCCNVCap(%q) = %t, want %t", path, got, want)
		}
	}
}
