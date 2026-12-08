// Copyright 2023 The gVisor Authors.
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
	"bytes"
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvconf"
)

// TestCapSetUsage changes global log state, so it must not run in parallel.
func TestCapSetUsage(t *testing.T) {
	oldEmitter := log.Log().Emitter
	oldLevel := log.Warning
	if log.Log().IsLogging(log.Debug) {
		oldLevel = log.Debug
	} else if log.Log().IsLogging(log.Info) {
		oldLevel = log.Info
	}
	t.Cleanup(func() {
		log.SetTarget(oldEmitter)
		log.SetLevel(oldLevel)
	})
	var output strings.Builder
	log.SetTarget(&log.Writer{Next: &output})
	log.SetLevel(log.Info)

	nvp := &nvproxy{capsEnabled: nvconf.CapCompute | nvconf.CapUtility | nvconf.CapVideo}
	fi := &frontendIoctlState{fd: &frontendFD{dev: &frontendDevice{nvp: nvp}}}
	ui := &uvmIoctlState{nvp: nvp}
	// An operation that passes the capability check counts as used even if
	// the handler then fails.
	errHandler := errors.New("handler failed")
	fe := feHandler(func(*frontendIoctlState) (uintptr, error) {
		return 0, errHandler
	}, nvconf.CapGraphics|nvconf.CapVideo)
	ctrl := ctrlHandler(func(*frontendIoctlState, *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
		return 0, errHandler
	}, nvconf.CapCompute)
	alloc := allocHandler(func(*frontendIoctlState, *nvgpu.NVOS64_PARAMETERS, bool) (uintptr, error) {
		return 0, errHandler
	}, nvconf.CapUtility)
	uvm := uvmHandler(func(*uvmIoctlState) (uintptr, error) {
		return 0, errHandler
	}, nvconf.CapCompute|nvconf.CapUtility)
	for range 2 {
		for _, handle := range []func() (uintptr, error){
			func() (uintptr, error) { return fe.handle(fi) },
			func() (uintptr, error) { return ctrl.handle(fi, nil) },
			func() (uintptr, error) { return alloc.handle(fi, nil, false) },
			func() (uintptr, error) { return uvm.handle(ui) },
		} {
			if _, err := handle(); err != errHandler {
				t.Fatalf("got error %v, want %v", err, errHandler)
			}
		}
	}
	if _, err := feHandler(fe.handler, nvconf.CapProfiling).handle(fi); err == errHandler {
		t.Fatal("handle called the handler without CapProfiling")
	}

	const prefix = "nvproxy: driver capability set used: "
	if got, want := strings.Count(output.String(), prefix), 4; got != want {
		t.Errorf("got %d capability set messages, want %d; logs: %q", got, want, output.String())
	}
	for _, capSet := range []string{"[graphics,video]", "[compute]", "[utility]", "[compute,utility]"} {
		if want := prefix + capSet + "\n"; !strings.Contains(output.String(), want) {
			t.Errorf("logs %q do not contain %q", output.String(), want)
		}
	}
}

func TestInit(t *testing.T) {
	// Test that initializing all driverABI works (does not panic or anything).
	Init()
	for _, abi := range abis {
		abi.cons()
	}
}

func TestMIGDriverABI(t *testing.T) {
	Init()
	for version, entry := range abis {
		t.Run(version.String(), func(t *testing.T) {
			abi := entry.cons()
			for _, class := range []nvgpu.ClassID{
				nvgpu.AMPERE_SMC_PARTITION_REF,
				nvgpu.AMPERE_SMC_EXEC_PARTITION_REF,
			} {
				if handler := abi.allocationClass[class]; handler.handler == nil || handler.capSet&nvconf.CapCompute == 0 {
					t.Errorf("MIG allocation class %#x is unavailable to compute workloads", class)
				}
			}
			for _, command := range []uint32{
				nvgpu.NV0000_CTRL_CMD_CLIENT_GET_HANDLE_INFO,
				nvgpu.NV2080_CTRL_CMD_GPU_GET_PARTITIONS,
				nvgpu.NV2080_CTRL_CMD_GPU_DESCRIBE_PARTITIONS,
				nvgpu.NV2080_CTRL_CMD_GPU_GET_COMPUTE_PROFILES,
				nvgpu.NVC637_CTRL_CMD_EXEC_PARTITIONS_GET,
				nvgpu.NVC637_CTRL_EXEC_PARTITIONS_GET_ACTIVE_IDS,
				nvgpu.NVC638_CTRL_CMD_GET_UUID,
			} {
				if handler := abi.controlCmd[command]; handler.handler == nil || handler.capSet&nvconf.CapCompute == 0 {
					t.Errorf("MIG control command %#x is unavailable to compute workloads", command)
				}
			}
			_, haveGPUInstanceUUID := abi.controlCmd[nvgpu.NVC637_CTRL_CMD_GET_UUID]
			if want := version.Major() >= 550; haveGPUInstanceUUID != want {
				t.Errorf("GPU instance UUID support = %t, want %t", haveGPUInstanceUUID, want)
			}
			// The control commands of NVC637 that change compute instances,
			// from src/common/sdk/nvidia/inc/ctrl/ctrlc637.h.
			const (
				execPartitionsCreate = 0xc6370101
				execPartitionsDelete = 0xc6370102
				execPartitionsExport = 0xc6370105
				execPartitionsImport = 0xc6370106
			)
			for _, managementCommand := range []uint32{execPartitionsCreate, execPartitionsDelete, execPartitionsExport, execPartitionsImport} {
				if _, ok := abi.controlCmd[managementCommand]; ok {
					t.Errorf("privileged MIG management command %#x was exposed", managementCommand)
				}
			}
		})
	}
}

func TestClientOfContainer(t *testing.T) {
	clientOfA := nvgpu.Handle{Val: 0xc1d00001}
	clientOfNone := nvgpu.Handle{Val: 0xc1d00002}
	unknown := nvgpu.Handle{Val: 0xc1d00003}
	nvp := &nvproxy{
		clients: map[nvgpu.Handle]*rootClient{
			clientOfA:    {containerID: "a"},
			clientOfNone: {},
		},
	}
	for _, tc := range []struct {
		name        string
		containerID string
		clientH     nvgpu.Handle
		want        bool
	}{
		{name: "own client", containerID: "a", clientH: clientOfA, want: true},
		{name: "client of another container", containerID: "b", clientH: clientOfA},
		{name: "client of no container", containerID: "a", clientH: clientOfNone},
		{name: "no container", clientH: clientOfNone},
		// An unknown client can be a client outside the sandbox.
		{name: "unknown client", containerID: "a", clientH: unknown},
		{name: "null handle", containerID: "a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := nvp.clientOfContainer(tc.containerID, tc.clientH) != nil; got != tc.want {
				t.Errorf("clientOfContainer(%q, %v) found a client: %t, want %t", tc.containerID, tc.clientH, got, tc.want)
			}
		})
	}
}

func TestDisownClients(t *testing.T) {
	h1 := nvgpu.Handle{Val: 0xc1d00001}
	h2 := nvgpu.Handle{Val: 0xc1d00002}
	nvp := &nvproxy{
		clients: map[nvgpu.Handle]*rootClient{
			h1: {containerID: "a"},
			h2: {containerID: "b"},
		},
	}
	nvp.disownClients("a")
	if nvp.clientOfContainer("a", h1) != nil {
		t.Errorf("a container with the ID of a destroyed container can use its client %v", h1)
	}
	if nvp.clientOfContainer("b", h2) == nil {
		t.Errorf("container %q cannot use its client %v", "b", h2)
	}
}

func TestRestoreClientContainerIDs(t *testing.T) {
	h1 := nvgpu.Handle{Val: 0xc1d00001}
	h2 := nvgpu.Handle{Val: 0xc1d00002}
	h3 := nvgpu.Handle{Val: 0xc1d00003}
	nvp := &nvproxy{
		clients: map[nvgpu.Handle]*rootClient{
			h1: {containerID: "old-a"},
			h2: {containerID: "old-gone"},
			h3: {},
		},
	}
	nvp.restoreClientContainerIDs(func(oldContainerID string) string {
		return map[string]string{"old-a": "new-a"}[oldContainerID]
	})
	for clientH, want := range map[nvgpu.Handle]string{h1: "new-a", h2: "", h3: ""} {
		if got := nvp.clients[clientH].containerID; got != want {
			t.Errorf("client %v has the container ID %q after restore, want %q", clientH, got, want)
		}
	}
	if nvp.clientOfContainer("old-a", h1) != nil {
		t.Errorf("the container ID of the checkpoint can use the client %v", h1)
	}
}

func TestLockClients(t *testing.T) {
	ctx := context.Background()
	h1 := nvgpu.Handle{Val: 0xc1d00001}
	h2 := nvgpu.Handle{Val: 0xc1d00002}
	nvp := &nvproxy{
		clients: map[nvgpu.Handle]*rootClient{
			h1: {containerID: "a"},
			h2: {containerID: "a", freed: true},
		},
	}
	unlock, ok := nvp.lockClientsOfContainer(ctx, "a", h1, h1)
	if !ok {
		t.Fatalf("lockClientsOfContainer(%v, %v) failed for a client of the container", h1, h1)
	}
	// The host driver cannot free the client now.
	if nvp.clients[h1].freeMu.TryLock() {
		t.Fatalf("the client %v is not locked", h1)
	}
	// Another request that names the client does not wait for this one.
	done := make(chan bool)
	go func() {
		unlockOther, ok := nvp.lockClientsOfContainer(ctx, "a", h1)
		if ok {
			unlockOther()
		}
		done <- ok
	}()
	if !<-done {
		t.Errorf("lockClientsOfContainer(%v) failed while the client was locked", h1)
	}
	unlock()
	if !nvp.clients[h1].freeMu.TryLock() {
		t.Fatalf("the client %v is locked after unlock", h1)
	}
	nvp.clients[h1].freeMu.Unlock()
	for _, containerID := range []string{"a", "b"} {
		if _, ok := nvp.lockClientsOfContainer(ctx, containerID, h1, h2); ok {
			t.Errorf("lockClientsOfContainer(%q, %v, %v) succeeded, want a refusal", containerID, h1, h2)
		}
		for _, clientH := range []nvgpu.Handle{h1, h2} {
			if !nvp.clients[clientH].freeMu.TryLock() {
				t.Fatalf("the client %v is locked after a refusal", clientH)
			}
			nvp.clients[clientH].freeMu.Unlock()
		}
	}
	// A context without a task has no container.
	if _, ok := nvp.lockClients(ctx, h1); ok {
		t.Errorf("lockClients(%v) succeeded for a context with no container", h1)
	}
}

func TestMIGSubscriptionDeps(t *testing.T) {
	ctx := context.Background()
	nvp := &nvproxy{}
	client := &rootClient{resources: make(map[nvgpu.Handle]*object)}
	add := func(h uint32, class nvgpu.ClassID, parent uint32) {
		nvp.objAdd(ctx, client, nvgpu.Handle{Val: h}, class, &miscObject{}, nvgpu.Handle{Val: parent})
	}
	const (
		device = iota + 1
		subdevice
		before
		gpuInstance
		computeInstance
		after
		otherDevice
		otherObject
	)
	add(device, nvgpu.NV01_DEVICE_0, 0)
	add(subdevice, nvgpu.NV20_SUBDEVICE_0, device)
	add(before, nvgpu.FERMI_VASPACE_A, device)
	add(otherDevice, nvgpu.NV01_DEVICE_0, 0)
	add(otherObject, nvgpu.FERMI_VASPACE_A, otherDevice)
	add(gpuInstance, nvgpu.AMPERE_SMC_PARTITION_REF, subdevice)
	add(computeInstance, nvgpu.AMPERE_SMC_EXEC_PARTITION_REF, gpuInstance)
	add(after, nvgpu.KEPLER_CHANNEL_GROUP_A, device)

	dependsOn := func(h, dep uint32) bool {
		_, ok := client.resources[nvgpu.Handle{Val: h}].deps[client.resources[nvgpu.Handle{Val: dep}]]
		return ok
	}
	for _, h := range []uint32{before, after} {
		for _, sub := range []uint32{gpuInstance, computeInstance} {
			if !dependsOn(h, sub) {
				t.Errorf("object %d does not depend on the subscription %d", h, sub)
			}
		}
	}
	for _, h := range []uint32{device, subdevice, otherDevice, otherObject} {
		for _, sub := range []uint32{gpuInstance, computeInstance} {
			if dependsOn(h, sub) {
				t.Errorf("object %d depends on the subscription %d", h, sub)
			}
		}
	}

	// The driver frees the objects of the device with the subscription.
	nvp.objFree(ctx, client, nvgpu.Handle{Val: computeInstance})
	for _, h := range []uint32{before, after, computeInstance} {
		if _, ok := client.resources[nvgpu.Handle{Val: h}]; ok {
			t.Errorf("object %d was not freed with the compute instance subscription", h)
		}
	}
	for _, h := range []uint32{device, subdevice, gpuInstance, otherDevice, otherObject} {
		if _, ok := client.resources[nvgpu.Handle{Val: h}]; !ok {
			t.Errorf("object %d was freed with the compute instance subscription", h)
		}
	}
	if _, ok := client.migSubscriptions[client.resources[nvgpu.Handle{Val: gpuInstance}]]; !ok || len(client.migSubscriptions) != 1 {
		t.Errorf("the client has the subscriptions %v, want only the GPU instance", client.migSubscriptions)
	}
}

func TestEventParent(t *testing.T) {
	client := nvgpu.Handle{Val: 0xc1d00001}
	subdevice := nvgpu.Handle{Val: 2}
	ioctlParams := &nvgpu.NVOS64_PARAMETERS{HRoot: client, HObjectParent: subdevice}
	for _, tc := range []struct {
		name         string
		parentClient nvgpu.Handle
		want         nvgpu.Handle
	}{
		{name: "the client", parentClient: client, want: subdevice},
		{name: "no client", want: client},
		{name: "another client", parentClient: nvgpu.Handle{Val: 0xc1d00002}, want: client},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := eventParent(ioctlParams, &nvgpu.NV0005_ALLOC_PARAMETERS{HParentClient: tc.parentClient}); got != tc.want {
				t.Errorf("eventParent() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSharesDeviceOf(t *testing.T) {
	ctx := context.Background()
	nvp := &nvproxy{}
	client := &rootClient{resources: make(map[nvgpu.Handle]*object)}
	client.handle = nvgpu.Handle{Val: 0xc1d00001}
	// addDevice adds a device that shares the client hClientShare, with a
	// subdevice and a subscription to a MIG GPU instance.
	addDevice := func(device uint32, hClientShare nvgpu.Handle) *object {
		allocParams := nvgpu.NV0080_ALLOC_PARAMETERS{HClientShare: hClientShare}
		impl := &rmAllocObject{}
		impl.params.allocParams = make([]byte, allocParams.SizeBytes())
		allocParams.MarshalBytes(impl.params.allocParams)
		nvp.objAdd(ctx, client, nvgpu.Handle{Val: device}, nvgpu.NV01_DEVICE_0, impl, nvgpu.Handle{})
		nvp.objAdd(ctx, client, nvgpu.Handle{Val: device + 1}, nvgpu.NV20_SUBDEVICE_0, &miscObject{}, nvgpu.Handle{Val: device})
		nvp.objAdd(ctx, client, nvgpu.Handle{Val: device + 2}, nvgpu.AMPERE_SMC_PARTITION_REF, &miscObject{}, nvgpu.Handle{Val: device + 1})
		return client.resources[nvgpu.Handle{Val: device + 2}]
	}
	for _, tc := range []struct {
		name         string
		device       uint32
		hClientShare nvgpu.Handle
		want         bool
	}{
		{name: "no client", device: 0x10},
		{name: "the client", device: 0x20, hClientShare: client.handle},
		{name: "another client", device: 0x30, hClientShare: nvgpu.Handle{Val: 0xc1d00002}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := client.sharesDeviceOf(addDevice(tc.device, tc.hClientShare)); got != tc.want {
				t.Errorf("sharesDeviceOf() = %t, want %t", got, tc.want)
			}
		})
	}
}

// marshalNVCapAllocParams returns the bytes of params.
func marshalNVCapAllocParams(params nvcapAllocParams) []byte {
	buf := make([]byte, params.SizeBytes())
	params.MarshalBytes(buf)
	return buf
}

func TestNVCapObjectRestoreParams(t *testing.T) {
	for _, tc := range []struct {
		name  string
		class nvgpu.ClassID
		// params are the saved parameters. want are the parameters that
		// restoreParams(23) returns.
		params, want nvcapAllocParams
	}{
		{
			name:   "GPU instance",
			class:  nvgpu.AMPERE_SMC_PARTITION_REF,
			params: &nvgpu.NVC637_ALLOCATION_PARAMETERS{CapDescriptor: 7, SwizzID: 3},
			want:   &nvgpu.NVC637_ALLOCATION_PARAMETERS{CapDescriptor: 23, SwizzID: 3},
		},
		{
			name:   "compute instance",
			class:  nvgpu.AMPERE_SMC_EXEC_PARTITION_REF,
			params: &nvgpu.NVC638_ALLOCATION_PARAMETERS{CapDescriptor: 7, ExecPartitionID: 2},
			want:   &nvgpu.NVC638_ALLOCATION_PARAMETERS{CapDescriptor: 23, ExecPartitionID: 2},
		},
		{
			name:   "MIG monitor session",
			class:  nvgpu.AMPERE_SMC_MONITOR_SESSION,
			params: &nvgpu.NVC640_ALLOCATION_PARAMETERS{CapDescriptor: 7},
			want:   &nvgpu.NVC640_ALLOCATION_PARAMETERS{CapDescriptor: 23},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			saved := marshalNVCapAllocParams(tc.params)
			obj := &nvcapObject{
				object: object{class: tc.class},
				params: capturedRmAllocParams{allocParams: bytes.Clone(saved)},
			}
			restored, err := obj.restoreParams(23)
			if err != nil {
				t.Fatalf("restoreParams(23) failed: %v", err)
			}
			if want := marshalNVCapAllocParams(tc.want); !bytes.Equal(restored.allocParams, want) {
				t.Errorf("restoreParams(23) returned the parameters %x, want %x", restored.allocParams, want)
			}
			if got := obj.params.allocParams; !bytes.Equal(got, saved) {
				t.Errorf("restoreParams(23) changed the saved parameters to %x, want %x", got, saved)
			}
		})
	}
}

func TestNVCapObjectRestoreParamsRejectInvalid(t *testing.T) {
	for _, tc := range []struct {
		name   string
		class  nvgpu.ClassID
		params []byte
	}{
		{name: "unknown allocation class", class: nvgpu.NV01_DEVICE_0, params: make([]byte, 16)},
		{name: "short GPU instance parameters", class: nvgpu.AMPERE_SMC_PARTITION_REF, params: make([]byte, 8)},
		{name: "short compute instance parameters", class: nvgpu.AMPERE_SMC_EXEC_PARTITION_REF, params: make([]byte, 8)},
		{name: "short MIG monitor session parameters", class: nvgpu.AMPERE_SMC_MONITOR_SESSION, params: make([]byte, 4)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj := &nvcapObject{
				object: object{class: tc.class},
				params: capturedRmAllocParams{allocParams: tc.params},
			}
			if got, err := obj.restoreParams(23); err == nil {
				t.Errorf("restoreParams(23) = %+v, want an error", got)
			}
		})
	}
}

// TestAllSupportedHashesPresent tests that all the supported versions in nvproxy have hash entries
// in this tool's map. If you're here because of failures run:
// `make sudo TARGETS=//tools/gpu:main ARGS="validate_checksum"`and fix mismatches.
func TestAllSupportedHashesPresent(t *testing.T) {
	Init()
	for version, abi := range abis {
		if !abi.supported {
			continue
		}
		if abi.checksums.X86_64 == "" || abi.checksums.ARM64 == "" {
			t.Errorf("unexpected empty value for driver %q", version.String())
		}
	}
}

func TestPublicInstallerUnavailable(t *testing.T) {
	digest := strings.Repeat("a", 64)
	public := NewChecksums(digest, digest)
	noPublicAMD := public
	noPublicAMD.NoPublicX86_64Installer = true
	noPublicARM := public
	noPublicARM.NoPublicARM64Installer = true
	emptyAMD := noPublicAMD
	emptyAMD.X86_64 = ""
	emptyARM := noPublicARM
	emptyARM.ARM64 = ""
	for _, test := range []struct {
		name        string
		checksums   Checksums
		arch        string
		unavailable bool
		wantErr     bool
	}{
		{"public_amd", public, "amd64", false, false},
		{"public_arm", public, "arm64", false, false},
		{"no_driver", NewChecksums(ChecksumNoDriver, ChecksumNoDriver), "amd64", true, false},
		{"unavailable_amd", noPublicAMD, "amd64", true, false},
		{"unavailable_arm", noPublicARM, "arm64", true, false},
		{"only_amd_unavailable", noPublicAMD, "arm64", false, false},
		{"only_arm_unavailable", noPublicARM, "amd64", false, false},
		{"empty_amd", emptyAMD, "amd64", false, true},
		{"empty_arm", emptyARM, "arm64", false, true},
		{"unknown_architecture", noPublicARM, "unknown", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			unavailable, err := test.checksums.PublicInstallerUnavailable(test.arch)
			if got, want := err != nil, test.wantErr; got != want {
				t.Fatalf("PublicInstallerUnavailable error = %v, want error %t", err, want)
			}
			if got, want := unavailable, test.unavailable; got != want {
				t.Errorf("PublicInstallerUnavailable = %t, want %t", got, want)
			}
		})
	}
}

// TestABIStructNamesInSync tests that all the supported ioctls in an ABI version are also mapped
// by GetStructNames.
func TestABIStructNamesInSync(t *testing.T) {
	Init()
	for version, abiEntry := range abis {
		t.Run(version.String(), func(t *testing.T) {
			abi := abiEntry.cons()
			info := abi.getInfo()

			for ioctl := range abi.frontendIoctl {
				if _, ok := info.FrontendInfos[ioctl]; !ok {
					t.Errorf("Frontend ioctl %#x not found in struct names for version %s", ioctl, version)
				}
			}
			if len(abi.frontendIoctl) != len(info.FrontendInfos) {
				t.Errorf("Frontend ioctl count mismatch for version %s: %d != %d", version, len(abi.frontendIoctl), len(info.FrontendInfos))
			}
			for ioctl := range abi.uvmIoctl {
				if _, ok := info.UvmInfos[ioctl]; !ok {
					t.Errorf("UVM ioctl %#x not found in struct names for version %s", ioctl, version)
				}
			}
			if len(abi.uvmIoctl) != len(info.UvmInfos) {
				t.Errorf("UVM ioctl count mismatch for version %s: %d != %d", version, len(abi.uvmIoctl), len(info.UvmInfos))
			}
			for ioctl := range abi.controlCmd {
				if _, ok := info.ControlInfos[ioctl]; !ok {
					t.Errorf("Control command %#x not found in struct names for version %s", ioctl, version)
				}
			}
			if len(abi.controlCmd) != len(info.ControlInfos) {
				t.Errorf("Control command count mismatch for version %s: %d != %d", version, len(abi.controlCmd), len(info.ControlInfos))
			}
			for ioctl := range abi.allocationClass {
				if _, ok := info.AllocationInfos[ioctl]; !ok {
					t.Errorf("Alloc class %#x not found in struct names for version %s", ioctl, version)
				}
			}
			if len(abi.allocationClass) != len(info.AllocationInfos) {
				t.Errorf("Alloc class count mismatch for version %s: %d != %d", version, len(abi.allocationClass), len(info.AllocationInfos))
			}
		})
	}
}

// testHandler is a helper function to test an ioctl handler type.
// `handleFn` must call the `Handler`'s `handle` method with the given `Input`.
// `validHandler` must accept `CapCompute` and return 42.
// `validInput` must be a valid input for the handler that enables `CapCompute`.
// `invalidInput` must not enable `CapCompute`.
func testHandler[Handler, Input any](
	t *testing.T,
	handleFn func(Handler, Input) (uintptr, error),
	validHandler Handler,
	validInput, invalidInput Input,
) {
	t.Helper()
	for _, test := range []struct {
		name       string
		handler    Handler
		input      Input
		wantResult uintptr
		wantErr    error
	}{
		{
			name:       "valid",
			handler:    validHandler,
			input:      validInput,
			wantResult: 42,
		},
		{
			name:    "undefined handler",
			wantErr: &errUndefinedHandler,
		},
		{
			name:    "missing capability",
			handler: validHandler,
			input:   invalidInput,
			wantErr: &errMissingCapability,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := handleFn(test.handler, test.input)
			if err != test.wantErr {
				t.Errorf("handle returned err=%v wantErr=%t", err, test.wantErr)
			}
			if got != test.wantResult {
				t.Errorf("handle returned got=%v want=%v", got, test.wantResult)
			}
		})
	}
}

func TestHandlers(t *testing.T) {
	capComputeNVP := &nvproxy{
		capsEnabled: nvconf.CapCompute,
	}
	capComputeState := &frontendIoctlState{
		fd: &frontendFD{
			dev: &frontendDevice{nvp: capComputeNVP},
		},
	}
	capUtilityNVP := &nvproxy{
		capsEnabled: nvconf.CapUtility,
	}
	capUtilityState := &frontendIoctlState{
		fd: &frontendFD{
			dev: &frontendDevice{nvp: capUtilityNVP},
		},
	}
	capCompute := nvconf.CapCompute
	t.Run("frontend", func(t *testing.T) {
		testHandler(
			t,
			func(handler frontendIoctlHandler, fi *frontendIoctlState) (uintptr, error) {
				return handler.handle(fi)
			},
			feHandler(func(*frontendIoctlState) (uintptr, error) {
				return 42, nil
			}, capCompute),
			capComputeState,
			capUtilityState,
		)
	})
	t.Run("control command", func(t *testing.T) {
		type controlCmdInput struct {
			fi     *frontendIoctlState
			params *nvgpu.NVOS54_PARAMETERS
		}
		testHandler(
			t,
			func(handler controlCmdHandler, input controlCmdInput) (uintptr, error) {
				return handler.handle(input.fi, input.params)
			},
			ctrlHandler(func(*frontendIoctlState, *nvgpu.NVOS54_PARAMETERS) (uintptr, error) {
				return 42, nil
			}, capCompute),
			controlCmdInput{fi: capComputeState},
			controlCmdInput{fi: capUtilityState},
		)
	})
	t.Run("allocation class", func(t *testing.T) {
		type allocClassInput struct {
			fi          *frontendIoctlState
			ioctlParams *nvgpu.NVOS64_PARAMETERS
			isNVOS64    bool
		}
		testHandler(
			t,
			func(handler allocationClassHandler, input allocClassInput) (uintptr, error) {
				return handler.handle(input.fi, input.ioctlParams, input.isNVOS64)
			},
			allocHandler(func(*frontendIoctlState, *nvgpu.NVOS64_PARAMETERS, bool) (uintptr, error) {
				return 42, nil
			}, capCompute),
			allocClassInput{fi: capComputeState},
			allocClassInput{fi: capUtilityState},
		)
	})
	t.Run("uvm", func(t *testing.T) {
		testHandler(
			t,
			func(handler uvmIoctlHandler, ui *uvmIoctlState) (uintptr, error) {
				return handler.handle(ui)
			},
			uvmHandler(func(*uvmIoctlState) (uintptr, error) {
				return 42, nil
			}, capCompute),
			&uvmIoctlState{nvp: capComputeNVP},
			&uvmIoctlState{nvp: capUtilityNVP},
		)
	})
}

// TestFilterCapabilities loosely verifies that the seccomp filters have the
// expected number of entries relative to the capabilities that are enabled
// by comparing them against what the ABI handlers would suggest.
// This also acts as a useful reminder to keep the seccomp filters in sync
// with the ABI handers.
func TestFilterCapabilities(t *testing.T) {
	var (
		// Set of frontend ioctls that nvproxy accepts but does not forward to the
		// host.
		nonForwardedFrontendIoctls = map[uint32]struct{}{
			nvgpu.NV_ESC_NUMA_INFO:      struct{}{},
			nvgpu.NV_ESC_IOCTL_XFER_CMD: struct{}{},
		}

		// Set of frontend ioctls that nvproxy makes but does not accept from the
		// application.
		nvproxyOnlyFrontendIoctls = map[uint32]struct{}{ /* Empty right now. */ }

		// Set of UVM ioctls that nvproxy accepts but does not forward to the host.
		nonForwardedUVMIoctls = map[uint32]struct{}{ /* Empty right now. */ }

		// Set of UVM ioctls that nvproxy makes but does not accept from the
		// application.
		nvproxyOnlyUVMIoctls = map[uint32]struct{}{
			// UVM_TOOLS_READ_PROCESS_MEMORY is manually invoked by
			// nvproxy when handling reads for UVM memory-mapped data.
			nvgpu.UVM_TOOLS_READ_PROCESS_MEMORY: struct{}{},
			// Similar deal for writing to UVM memory-mapped data.
			nvgpu.UVM_TOOLS_WRITE_PROCESS_MEMORY: struct{}{},
		}
	)

	// Build list of interesting capability sets.
	capSets := []nvconf.DriverCaps{
		0,
		nvconf.ValidCapabilities,
		nvconf.SupportedDriverCaps,
		nvconf.DefaultDriverCaps,
	}
	for _, capName := range strings.Split(nvconf.ValidCapabilities.String(), ",") {
		individualCap, _, err := nvconf.DriverCapsFromString(capName)
		if err != nil {
			t.Fatalf("nvconf.DriverCapsFromString(%q) failed: %v", capName, err)
		}
		capSets = append(capSets, individualCap)
	}
	capSets = append(capSets, nvconf.PopularCapabilitySets()...)

	// Build all the ABIs.
	Init()
	allAbis := make(map[string]*driverABI, len(abis))
	for version, abiEntry := range abis {
		allAbis[version.String()] = abiEntry.cons()
	}

	// Check that the filters are correct for each capability set.
	// Dedupe the capability sets to avoid redundant tests.
	tried := make(map[nvconf.DriverCaps]struct{}, len(capSets))
	for _, caps := range capSets {
		if _, ok := tried[caps]; ok {
			continue
		}
		tried[caps] = struct{}{}
		testName := caps.String()
		if testName == "" {
			testName = "no_capabilities"
		}
		t.Run(testName, func(t *testing.T) {
			frontendIoctls := map[uint32]struct{}{}
			uvmIoctls := map[uint32]struct{}{}
			if caps != 0 {
				for frontendIoctl := range nvproxyOnlyFrontendIoctls {
					frontendIoctls[frontendIoctl] = struct{}{}
				}
				for uvmIoctl := range nvproxyOnlyUVMIoctls {
					uvmIoctls[uvmIoctl] = struct{}{}
				}
				for _, abi := range allAbis {
					for ioctl, feHandler := range abi.frontendIoctl {
						if _, nonForwarded := nonForwardedFrontendIoctls[ioctl]; nonForwarded {
							continue
						}
						if feHandler.capSet&caps != 0 {
							frontendIoctls[ioctl] = struct{}{}
						}
					}
					for ioctl, uvmHandler := range abi.uvmIoctl {
						if _, nonForwarded := nonForwardedUVMIoctls[ioctl]; nonForwarded {
							continue
						}
						if uvmHandler.capSet&caps != 0 {
							uvmIoctls[ioctl] = struct{}{}
						}
					}
				}
			}
			wantFrontendIoctls := len(frontendIoctls)
			if gotFrontendIoctls := len(frontendIoctlFilters(caps)); gotFrontendIoctls != wantFrontendIoctls {
				t.Errorf("frontendIoctlFilters(%q) returned %d frontend ioctls, expected %d", caps.String(), gotFrontendIoctls, wantFrontendIoctls)
			}
			wantUvmIoctls := len(uvmIoctls)
			if gotUvmIoctls := len(uvmIoctlFilters(caps)); gotUvmIoctls != wantUvmIoctls {
				t.Errorf("uvmIoctlFilters(%q) returned %d UVM ioctls, expected %d", caps.String(), gotUvmIoctls, wantUvmIoctls)
			}
			if t.Failed() {
				return
			}
			// Check that the total adds up too.
			ioctlRules := Filters(caps).Get(unix.SYS_IOCTL)
			if ioctlRules == nil {
				t.Fatalf("Filters(%q) returned no SYS_IOCTL rules", caps.String())
			}
			ioctlOr, isOr := ioctlRules.(seccomp.Or)
			if !isOr {
				t.Fatalf("Filters(%q) returned a non-Or rule for SYS_IOCTL: %v (type: %T)", caps.String(), ioctlRules, ioctlRules)
			}
			wantTotalIoctls := wantFrontendIoctls + wantUvmIoctls
			if gotTotalIoctls := len(ioctlOr); gotTotalIoctls != wantTotalIoctls {
				t.Errorf("Filters(%q) returned %d total ioctl rules, expected %d", caps.String(), gotTotalIoctls, wantTotalIoctls)
			}
		})
	}
}

func BenchmarkFrontendIoctlHandle(b *testing.B) {
	fi := &frontendIoctlState{fd: &frontendFD{dev: &frontendDevice{nvp: &nvproxy{capsEnabled: nvconf.CapCompute}}}}
	h := feHandler(func(*frontendIoctlState) (uintptr, error) { return 0, nil }, nvconf.CapCompute)
	if _, err := h.handle(fi); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			h.handle(fi)
		}
	})
}
